<?php
declare(strict_types=1);

namespace Ovos\Codesafe;

use Throwable;

use function add_action;
use function add_option;
use function add_query_arg;
use function admin_url;
use function check_admin_referer;
use function class_exists;
use function current_user_can;
use function defined;
use function delete_option;
use function esc_html__;
use function fastcgi_finish_request;
use function function_exists;
use function get_option;
use function ini_get;
use function is_admin;
use function is_array;
use function is_object;
use function is_scalar;
use function is_wp_error;
use function json_decode;
use function json_encode;
use function max;
use function method_exists;
use function min;
use function register_shutdown_function;
use function time;
use function update_option;
use function wp_cache_delete;
use function wp_die;
use function wp_remote_post;
use function wp_remote_retrieve_body;
use function wp_remote_retrieve_response_code;
use function wp_safe_redirect;

use const JSON_INVALID_UTF8_SUBSTITUTE;
use const JSON_PARTIAL_OUTPUT_ON_ERROR;
use const PHP_SAPI;

/**
 * Runs the integrity scan (Scan) in two ways over one persisted position:
 *
 * - SCAN NOW: a button on the settings page. The admin who just installed
 *   the plugin on a site they suspect wants the answer in this sitting, so
 *   an admin-post request spends up to fifteen seconds on the walk and
 *   redirects back; the page shows the progress and re-submits itself until
 *   the pass is complete.
 * - BACKGROUND: the `scan` setting (on by default), a shutdown-time chunk of half a
 *   second per request after the response went out, one full pass per
 *   interval — the Inventory idiom, no WP-Cron, not gated on APCu (shared
 *   hosting, this plugin's audience, has neither reliably).
 *
 * Both persist the walk's position in ONE option between requests and hold
 * a lock while they advance it, so a button press and a shutdown chunk
 * never walk the same pass twice. A completed pass becomes the report: kept
 * here for wp-admin, posted to the console when one is connected.
 */
class ScanRunner
{
	public const ACTION = 'ovos_codesafe_scan';
	
	/**
	 * The field the Continue form adds to ACTION's post: it only carries a
	 * pass in progress on (round())
	 */
	public const FIELD_CONTINUE = 'ovos_codesafe_scan_continue';
	
	/**
	 * {state: <the pass in progress or null>, last: {finished, sent, report},
	 * resume: <where the last pass's bounded walks and content pages stopped>}
	 */
	public const OPTION = 'ovos_codesafe_scan';
	
	public const LOCK = 'ovos_codesafe_scan_lock';
	
	/**
	 * {area, path, size}: the file a chunk is judging while it judges a large
	 * one, or the database's checks (Scan::$checkpoint) — what a chunk that
	 * died there leaves for the next
	 */
	public const JUDGING = 'ovos_codesafe_scan_judging';
	
	/**
	 * A lock older than this was left by a request that died mid-chunk
	 */
	protected const LOCK_TTL = 90;
	
	protected const BUDGET_BACKGROUND_MS = 500;
	
	protected const BUDGET_MANUAL_MS = 15000;
	
	protected const DAY = 86400;
	
	/** The bytes of a files answer that are read */
	protected const ANSWER_BYTES = 65536;
	
	/** @var ?callable what hears a files answer's `flagged_wanted` (Flagged::hear()) */
	protected static $flagged = null;
	
	public function __construct(
		protected Config $config,
		protected Scan $scan,
	)
	{
	}
	
	public function register(): void
	{
		if($this->config->scan() && $this->config->enabled())
		{
			// after the Sender, the Rollup and the Inventory: the walk is
			// the least urgent thing a shutdown does, and it runs after the
			// response is gone
			register_shutdown_function(self::behindGuard([$this, 'maybeContinue']));
		}
		
		if(is_admin())
		{
			add_action('admin_post_' . self::ACTION, self::behindGuard([$this, 'handleManual']));
		}
	}
	
	/**
	 * The pass in progress, or null
	 */
	public function state(): ?array
	{
		$state = $this->option()['state'] ?? null;
		
		return is_array($state) ? $state : null;
	}
	
	/**
	 * The last completed pass: {finished, sent, report}, or null
	 *
	 * @return array{finished: int, sent: int, report: array}|null
	 */
	public function last(): ?array
	{
		$last = $this->option()['last'] ?? null;
		
		return is_array($last) && is_array($last['report'] ?? null) ? $last : null;
	}
	
	/**
	 * When the next background pass is due — null while the feature is off
	 */
	public function dueAt(): ?int
	{
		if($this->config->scan() === false)
		{
			return null;
		}
		
		$last = $this->last();
		$now = time();
		
		// a pass finished ahead of the clock never finished: the next one is due now
		if($last === null || Clock::ahead((int)$last['finished'], $now))
		{
			return $now;
		}
		
		return (int)$last['finished'] + $this->config->scanInterval() * self::DAY;
	}
	
	/**
	 * The shutdown chunk: continue a pass in progress, or start one when the
	 * interval has elapsed. Never on the CLI, never when another request
	 * holds the pass, never past its half-second.
	 */
	public function maybeContinue(): void
	{
		try
		{
			if(PHP_SAPI === 'cli' || $this->config->scan() === false || $this->config->enabled() === false)
			{
				return;
			}
			
			$stored = $this->option();
			$running = is_array($stored['state'] ?? null);
			$due = $this->dueAt();
			
			if($running === false && ($due === null || $due > time()))
			{
				return;
			}
			
			if($this->lock() === false)
			{
				return;
			}
			
			try
			{
				// the plugin's one release; an older Sender.php, met while an update copies the files, has none
				method_exists(Sender::class, 'releaseVisitor') ? Sender::releaseVisitor() : (function_exists('fastcgi_finish_request') && @fastcgi_finish_request());
				
				$this->run('background', self::BUDGET_BACKGROUND_MS);
			}
			finally
			{
				// released only by the request that took it — a failed
				// lock() above returned before this block
				$this->unlock();
			}
		}
		catch(Throwable)
		{
			// telemetry must never break the host site
		}
	}
	
	/**
	 * Whether this request's user may press Scan now: whoever may open the
	 * settings on a single site; on a network a super admin on the main site
	 * alone — the walk covers the one docroot every site of it shares
	 */
	public function mayRunManually(): bool
	{
		return current_user_can('manage_options') && $this->config->mayChangeNetworkKeys();
	}
	
	/**
	 * admin-post: one round of the manual scan (round()), then back to the
	 * settings page with the outcome in the query (running | done | busy |
	 * failed)
	 */
	public function handleManual(): void
	{
		if($this->mayRunManually() === false)
		{
			wp_die(esc_html__('Insufficient permissions.', 'ovos-codesafe'));
		}
		
		// a Settings older than this file, met while an update copies the files, names no field of the plugin's own: the check then
		// fails as for a form of another version, never on a constant that is not there
		check_admin_referer(self::ACTION, defined(Settings::class . '::NONCE') ? Settings::NONCE : '');
		
		$outcome = $this->round(isset($_POST[self::FIELD_CONTINUE]));
		
		wp_safe_redirect(add_query_arg('ovos-codesafe-scan', $outcome,
			admin_url('options-general.php?page=' . Settings::PAGE)));
		
		exit;
	}
	
	/**
	 * One round of the manual scan under the lock, `busy` where another
	 * request holds it. A Continue ($continuing) only carries a pass in
	 * progress on: one a background chunk finished in the moment before the
	 * page sent itself is shown (`done`, '' where none ever finished), never
	 * started again; Scan now starts one
	 */
	protected function round(
		bool $continuing,
	): string
	{
		if($this->lock() === false)
		{
			return 'busy';
		}
		
		try
		{
			if($continuing && $this->state() === null)
			{
				return $this->last() === null ? '' : 'done';
			}
			
			return $this->run('manual', $this->manualBudget());
		}
		catch(Throwable)
		{
			return 'failed';
		}
		finally
		{
			$this->unlock();
		}
	}
	
	/**
	 * Advance the pass (starting one when none is in progress, from where the
	 * last one's bounded walks stopped) within the budget and persist the
	 * position; a completed pass is finished into the report. A button press
	 * takes over a background pass — same walk, more time per round. The
	 * scan's checkpoint keeps the large file it is judging in JUDGING, a row
	 * of its own and small, and drops it once the file is judged, so a chunk
	 * that dies there — out of memory, out of time, past this try/finally —
	 * leaves the file's name: the next chunk hands it to the pass it resumes
	 * from where the dead chunk began, or begins, which names the file
	 * instead of dying on it again
	 */
	protected function run(
		string $mode,
		int $budgetMs,
	): string
	{
		$stored = $this->option();
		$state = is_array($stored['state'] ?? null) ? $stored['state'] : $this->scan->start($mode, (array)($stored['resume'] ?? []));
		$judging = get_option(self::JUDGING, null);
		
		// what the last chunk died judging, handed on once
		if(is_array($judging))
		{
			$state['judging'] = $judging;
			delete_option(self::JUDGING);
		}
		
		$this->scan->checkpoint = static function(?array $judging): void
		{
			if($judging === null)
			{
				delete_option(self::JUDGING);
				
				return;
			}
			
			update_option(self::JUDGING, $judging, false);
		};
		
		if($mode === 'manual')
		{
			$state['mode'] = 'manual';
		}
		
		$state = $this->scan->advance($state, $budgetMs);
		
		if($state['done'] === true)
		{
			$this->finish($stored, $state);
			
			return 'done';
		}
		
		$stored['state'] = $state;
		
		update_option(self::OPTION, $stored, false);
		
		return 'running';
	}
	
	protected function finish(
		array $stored,
		array $state,
	): void
	{
		$report = $this->scan->report($state, 'wordpress/' . Plugin::VERSION);
		
		$stored['state'] = null;
		$stored['resume'] = (array)($state['resume_next'] ?? []);
		$stored['last'] = [
			'finished' => time(),
			'sent' => $this->send($report),
			'report' => $report,
		];
		
		update_option(self::OPTION, $stored, false);
	}
	
	/**
	 * The report to the console's files ingest: the HTTP status back, -1
	 * when no console is configured, 0 when it is out of reach. Synchronous
	 * through the WP HTTP API — the manual round wants the status for its
	 * notice, and the background round runs after fastcgi_finish_request.
	 */
	protected function send(
		array $report,
	): int
	{
		return self::post($this->config, $report);
	}
	
	/** a files answer's `flagged_wanted` is handed to $listener, as it came; null hands it to nobody */
	public static function onFlagged(
		?callable $listener,
	): void
	{
		self::$flagged = $listener;
	}
	
	/**
	 * One integrity report to the console's files ingest — the walk's and
	 * the executed-file watch's (Entries) alike: the HTTP status back, -1
	 * when no console is configured, 0 when it is out of reach. The answer
	 * to a report that was taken is handed on (heard())
	 */
	public static function post(
		Config $config,
		array $report,
	): int
	{
		if($config->url() === '' || $config->apiKey() === '')
		{
			return -1;
		}
		
		$response = wp_remote_post($config->url() . '/api/v1/ingest/files', [
			'timeout' => 5,
			// never followed: a redirect would carry the key on to wherever it points, and a 3xx is a send that failed
			'redirection' => 0,
			'limit_response_size' => self::ANSWER_BYTES,
			'headers' => [
				'Content-Type' => 'application/json',
				'X-Codesafe-Key' => $config->apiKey(),
				'X-Console-Key' => $config->apiKey(),
			],
			'body' => (string)json_encode($report,
				JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR),
			'sslverify' => (bool)Legacy::filter('ovos_codesafe_sslverify', true),
		]);
		
		if(is_wp_error($response))
		{
			return 0;
		}
		
		$status = (int)wp_remote_retrieve_response_code($response);
		
		if($status === 202)
		{
			self::heard((string)wp_remote_retrieve_body($response));
		}
		
		return $status;
	}
	
	/**
	 * A files answer's `flagged_wanted` handed to who listens, as it came;
	 * an answer that is no JSON object, or names none, hands on nothing.
	 * Never throws: the report's status stands whatever the listener does
	 */
	protected static function heard(
		string $body,
	): void
	{
		try
		{
			$answer = self::$flagged === null ? null : json_decode($body, true);
			
			if(is_array($answer) && isset($answer['flagged_wanted']))
			{
				(self::$flagged)($answer['flagged_wanted']);
			}
		}
		catch(Throwable)
		{
			// telemetry must never break the host site
		}
	}
	
	/**
	 * Up to fifteen seconds, and always five short of max_execution_time
	 */
	protected function manualBudget(): int
	{
		$limit = (int)ini_get('max_execution_time');
		
		return $limit > 0
			? max(2000, min(self::BUDGET_MANUAL_MS, ($limit - 5) * 1000))
			: self::BUDGET_MANUAL_MS;
	}
	
	protected function option(): array
	{
		$stored = get_option(self::OPTION);
		
		return is_array($stored) ? $stored : [];
	}
	
	/**
	 * The scan's lock, one request's at a time: two presses of Scan now in
	 * the same instant run one pass. A row of the options table made by an
	 * INSERT that does nothing where the row is there (the table's unique
	 * name), and a stale one taken over by an UPDATE of the time it was read
	 * at: of two requests one changes the row, and the database counts it.
	 * Core's add_option() is no lock: it inserts with ON DUPLICATE KEY
	 * UPDATE, so both would hold it. A lock older than LOCK_TTL belongs to a
	 * request that died and is taken over, and so does one dated more than
	 * LOCK_TTL ahead of the clock, which no request took: within that margin
	 * a server whose clock runs ahead keeps its lock. Without $wpdb (a
	 * database layer that replaced it) add_option() as before
	 */
	protected function lock(): bool
	{
		global $wpdb;
		$now = time();
		$database = isset($wpdb) && is_object($wpdb) && method_exists($wpdb, 'query') && method_exists($wpdb, 'get_var');
		// read past the options cache: the row as the database holds it now
		$held = $database
			? $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::LOCK))
			: get_option(self::LOCK, null);
		$held = is_scalar($held) ? (string)$held : null;
		
		if($held !== null && $now - (int)$held < self::LOCK_TTL && Clock::ahead((int)$held, $now, self::LOCK_TTL) === false)
		{
			return false;
		}
		
		if($database === false)
		{
			if($held !== null)
			{
				delete_option(self::LOCK);
			}
			
			return add_option(self::LOCK, $now, '', false);
		}
		
		$taken = $held === null
			? $wpdb->query($wpdb->prepare("INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')", self::LOCK, (string)$now))
			: $wpdb->query($wpdb->prepare("UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s", (string)$now, self::LOCK, $held));
		// what get_option() cached of the row is no longer so
		wp_cache_delete(self::LOCK, 'options');
		
		return $taken === 1;
	}
	
	protected function unlock(): void
	{
		delete_option(self::LOCK);
	}
	
	/**
	 * $callback behind a Guard, or as it is where Guard's file is not there:
	 * an update that copies the files one by one can bring this file before
	 * it, beside a Plugin of the version before, and the request then runs
	 * as that version did, without the Guard
	 */
	protected static function behindGuard(
		callable $callback,
	): callable
	{
		return class_exists(Guard::class) ? new Guard($callback) : $callback;
	}
}

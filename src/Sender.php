<?php
declare(strict_types=1);
// phpcs:disable WordPress.PHP.DevelopmentFunctions -- error_reporting()/set_error_handler() are this plugin's purpose: it captures PHP errors, chaining any previous handler
// phpcs:disable WordPress.WP.AlternativeFunctions.curl_curl_init, WordPress.WP.AlternativeFunctions.curl_curl_setopt_array, WordPress.WP.AlternativeFunctions.curl_curl_exec -- the fire-and-forget ingest call needs millisecond timeouts (300 ms connect / 1 s total) the WP HTTP API cannot express; wp_remote_post() is the fallback when curl is missing

namespace Ovos\Codesafe;

use ErrorException;
use Throwable;

use function apcu_enabled;
use function array_chunk;
use function array_fill_keys;
use function array_filter;
use function array_is_list;
use function array_keys;
use function array_map;
use function array_replace;
use function array_slice;
use function array_values;
use function class_exists;
use function constant;
use function count;
use function curl_exec;
use function curl_getinfo;
use function curl_init;
use function curl_setopt_array;
use function current_user_can;
use function defined;
use function error_get_last;
use function error_reporting;
use function fastcgi_finish_request;
use function file_get_contents;
use function function_exists;
use function get_current_user_id;
use function get_stylesheet;
use function get_theme_root;
use function get_transient;
use function gethostname;
use function gmdate;
use function home_url;
use function http_response_code;
use function in_array;
use function intdiv;
use function is_array;
use function is_int;
use function is_multisite;
use function is_scalar;
use function is_string;
use function is_wp_error;
use function json_decode;
use function json_encode;
use function litespeed_finish_request;
use function max;
use function mb_substr;
use function microtime;
use function min;
use function preg_match;
use function preg_replace;
use function register_shutdown_function;
use function rtrim;
use function sanitize_text_field;
use function session_id;
use function session_status;
use function set_error_handler;
use function set_transient;
use function spl_object_id;
use function sprintf;
use function str_replace;
use function str_starts_with;
use function stripos;
use function strlen;
use function strpos;
use function strtolower;
use function strtoupper;
use function substr;
use function time;
use function trim;
use function usleep;
use function wp_get_upload_dir;
use function wp_parse_url;
use function wp_remote_post;
use function wp_remote_retrieve_body;
use function wp_remote_retrieve_response_code;
use function wp_unslash;

use const ABSPATH;
use const CURLINFO_RESPONSE_CODE;
use const CURLINFO_SIZE_UPLOAD_T;
use const CURLOPT_CONNECTTIMEOUT_MS;
use const CURLOPT_HTTPHEADER;
use const CURLOPT_NOSIGNAL;
use const CURLOPT_POST;
use const CURLOPT_POSTFIELDS;
use const CURLOPT_PROTOCOLS;
use const CURLOPT_REDIR_PROTOCOLS;
use const CURLOPT_RETURNTRANSFER;
use const CURLOPT_SSL_VERIFYHOST;
use const CURLOPT_SSL_VERIFYPEER;
use const CURLOPT_TIMEOUT_MS;
use const CURLPROTO_HTTP;
use const CURLPROTO_HTTPS;
use const DAY_IN_SECONDS;
use const E_COMPILE_ERROR;
use const E_CORE_ERROR;
use const E_ERROR;
use const E_PARSE;
use const E_RECOVERABLE_ERROR;
use const JSON_INVALID_UTF8_SUBSTITUTE;
use const JSON_PARTIAL_OUTPUT_ON_ERROR;
use const PHP_SAPI;
use const PHP_SESSION_ACTIVE;
use const PHP_URL_HOST;
use const WPMU_PLUGIN_DIR;
use const WP_CONTENT_DIR;
use const WP_PLUGIN_DIR;

/**
 * Reports collected errors to a central ovos/console instance —
 * standalone WordPress port of the php-library Console\Sender.
 *
 * Fire-and-forget by contract: every public method swallows all
 * failures and the single HTTP call happens once per request from
 * the shutdown handler with a hard timeout — the console must never
 * break or noticeably slow the host site.
 *
 * Non-fatal errors are captured via a chained set_error_handler
 * (error_reporting() and the @ operator are respected, behavior is
 * never altered); fatals — uncaught exceptions included — via
 * error_get_last() at shutdown. There is deliberately no
 * set_exception_handler: replacing it would change WordPress'
 * fatal handling (recovery mode, display).
 */
class Sender
{
	/**
	 * The closed security-event vocabulary — must mirror the console's
	 * App::SECURITY_KINDS exactly; the console refuses unknown kinds
	 * wholesale, so this list only grows in a deliberate two-sided change
	 */
	public const SECURITY_KINDS = [
		'auth_failure',
		'auth_success',
		'csrf_reject',
		'permission_denied',
		'rate_limited',
		'validation_refused',
		'privileged_action',
		// the Shield's own (Shield\Adapter): a request a rule matched and let
		// through, one it refused, and a rate rule past its limit — observed,
		// or answered with 429
		'shield_observe',
		'shield_block',
		'shield_rate',
		// a request the Shield let pass and then saw land: what the site did with it
		'shield_landed',
		// a request the Shield would hold, or held and asked codesafe about
		'shield_hold',
		// the executed-file watch (Entries): a PHP file nobody shipped ran
		Entries::KIND,
		// the sensor's own words (Sensors): the goodbye a deactivation says,
		// and a change of this plugin's settings — which keys, never values
		Sensors::KIND_GOODBYE,
		Sensors::KIND_SETTINGS,
	];
	
	/**
	 * Per-KIND 60-second caps on security-event reports, so a credential-
	 * stuffing run cannot turn this reporter into the flood it is meant to
	 * surface — and cannot silence the event that matters next: until 1.0.3
	 * one budget served every kind, and sixty bad logins in a minute swallowed
	 * the privilege grant that followed them (security audit 2026-10-03 M17).
	 *
	 * A kind missing here has no cap: privileged_action needs an administrator
	 * to happen at all, and the executed-file watch reports a path once. A
	 * kind past its cap is never dropped silently: the excess is counted and
	 * goes out as ONE summary event of that kind when its window closes
	 * (summariseSecurity) — and shield_block, whose every refusal is also in
	 * the rollups' per-rule counts, gets the widest budget of all
	 */
	public const SECURITY_BUDGETS = [
		'auth_failure' => 30,
		'auth_success' => 30,
		'csrf_reject' => 30,
		'permission_denied' => 30,
		'rate_limited' => 30,
		'validation_refused' => 30,
		'shield_observe' => 60,
		'shield_rate' => 30,
		'shield_block' => 120,
		// what the kernel lets a pool send in a minute
		'shield_landed' => 20,
		// what the kernel lets a pool hold in a minute
		'shield_hold' => 6,
		// one per save by hand; a script flipping options in a loop must not flood
		Sensors::KIND_SETTINGS => 10,
	];
	
	/** the window every budget counts in, in seconds */
	protected const SECURITY_WINDOW = 60;
	
	/** the one transient that holds every kind's window: {kind: {start, count, over}} */
	protected const SECURITY_RATE_KEY = 'ovos_codesafe_security_rate';
	
	/**
	 * The context keys only the request itself can answer: a report another
	 * request queued (its context carries `at`) takes none of them from the
	 * request sending it — host and dir are the site's and stay
	 */
	protected const REQUEST_BOUND = ['uri', 'method', 'referer', 'ip', 'ua', 'status', 'sessionId', 'userId', 'traceId', 'request', 'route'];
	
	protected const MAX_QUEUE = 100;
	
	/** events in one batch at most: codesafe refuses a bigger batch whole, and a 4xx is never sent again */
	public const MAX_BATCH = 50;
	
	/** a batch's body at most, bytes: codesafe answers a bigger one 413, so one over it goes in halves */
	protected const MAX_BODY = 262144;
	
	/**
	 * Batches one flush posts at most once the visitor has the page. A full
	 * queue (MAX_QUEUE) is two, and four leave room for batches halved for
	 * their size. Each post waits 1 s at most (transmit()); once codesafe
	 * has not taken one, the rest are kept without a post (holdBack())
	 */
	protected const MAX_POSTS = 4;
	
	/**
	 * Where the visitor's connection waits for the flush (mod_php, CGI): one
	 * post of the request's own a flush, the rest kept for a later request;
	 * one kept batch after it once codesafe took it (carry())
	 */
	protected const MAX_POSTS_WAITING = 1;
	
	/** how long a flush nobody waits for posts, ms: no post, retry or carried batch starts past it, the rest is kept */
	protected const POSTING_BOUND_MS = 2000;
	
	/**
	 * How long a batch codesafe did not take waits before its one retry, ms —
	 * after fastcgi_finish_request() only, so the visitor never waits for it
	 */
	protected const RETRY_DELAY_MS = 1000;
	
	/**
	 * What the console's REPLAY needs to re-issue the request that failed
	 * (docs/SENDER.md §context.request): the raw body, its content type and
	 * the headers that change what the site answers. The caps are the
	 * console's own — a longer body is CUT, not dropped, since the head of a
	 * body is still a body.
	 */
	protected const BODY_MAX = 16384;
	
	protected const CONTENT_TYPE_MAX = 128;
	
	protected const HEADER_VALUE_MAX = 1024;
	
	protected const HEADERS_MAX = 24;
	
	/** the standard names worth sending; the site's own `x-…` go too (buildHeaders) */
	protected const REQUEST_HEADERS = ['accept', 'accept-language', 'accept-charset', 'accept-encoding',
		'content-type', 'x-requested-with'];
	
	/**
	 * The browser's Fetch Metadata, sent first and as tokens (fetchHeaders()):
	 * codesafe reads them to tell a request a page on another site made a
	 * visitor's browser send (an image, a script) from one the visitor or a
	 * scanner sent. They say how the request was made, nothing about who made
	 * it. Shield\Prepend::FETCH_HEADERS restates them for the layer that runs
	 * before WordPress; Tests\FetchMetadata holds both equal
	 */
	public const FETCH_HEADERS = ['sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest', 'sec-fetch-user'];
	
	/** a Fetch Metadata value's characters at most: each is a short token */
	public const FETCH_VALUE_MAX = 32;
	
	/**
	 * Never sent. The forwarding family describes the VISITOR — their address,
	 * the host they asked for — and a replay carrying them would claim to come
	 * from that person, through headers plugins routinely trust for rate
	 * limits, geo and access rules.
	 */
	protected const HEADERS_NEVER = ['x-forwarded-for', 'x-forwarded-host', 'x-forwarded-port',
		'x-forwarded-proto', 'x-forwarded-server', 'x-real-ip', 'forwarded'];
	
	
	/**
	 * The PHP files WordPress itself puts in the document root. A `.php` file
	 * sitting beside them that is NOT on this list was put there by somebody,
	 * which is the whole point of sourceFor()'s `unknown`.
	 */
	public const CORE_ROOT_FILES = ['index.php', 'wp-activate.php', 'wp-blog-header.php',
		'wp-comments-post.php', 'wp-config.php', 'wp-config-sample.php', 'wp-cron.php',
		'wp-links-opml.php', 'wp-load.php', 'wp-login.php', 'wp-mail.php', 'wp-settings.php',
		'wp-signup.php', 'wp-trackback.php', 'xmlrpc.php'];
	
	/**
	 * The drop-ins WordPress loads out of `wp-content/` by name. A caching
	 * plugin installs `advanced-cache.php` on half the sites in the world, so
	 * they get their own label rather than reading as `unknown` forever.
	 */
	public const CONTENT_DROPINS = ['advanced-cache.php', 'object-cache.php', 'db.php',
		'db-error.php', 'install.php', 'maintenance.php', 'fatal-error-handler.php',
		'php-error.php', 'sunrise.php', 'blog-deleted.php', 'blog-inactive.php',
		'blog-suspended.php'];
	
	
	protected const FATAL_TYPES = [
		E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_RECOVERABLE_ERROR,
	];
	
	/**
	 * Queued payloads, keyed by spl_object_id for throwables so one
	 * object is never double-reported
	 */
	protected array $queue = [];
	
	protected bool $flushing = false;
	
	/** whether this request posts no more: codesafe has not taken one of its batches */
	protected bool $holding = false;
	
	/** whether this request took a kept batch along already: one a request */
	protected bool $carried = false;
	
	/** the posts this flush started */
	protected int $posts = 0;
	
	/** when this flush started its first post (clock()); null before */
	protected ?float $postingSince = null;
	
	/** the plugin's one answer from the release, asked once a request (releaseVisitor()) */
	protected static ?bool $visitorReleased = null;
	
	/** whether a call to the spool threw this request: it then reads as none */
	protected bool $spoolFailed = false;
	
	/** whether the visitor's connection was released, asked once: fastcgi_finish_request() answers false to a second call */
	protected ?bool $releasedOnce = null;
	
	/**
	 * The security events this request could not send, by kind: counted into
	 * their kind's window at the end of the flush, as a budget's excess is,
	 * so codesafe hears how many in one summary event (summariseSecurity())
	 *
	 * @var array<string, int>
	 */
	protected array $unsent = [];
	
	/**
	 * The budgets' windows as this request counts them: read from their
	 * transient at the first security event, counted here, and written once
	 * at the flush (saveSecurity()); null until an event asks. A drain that
	 * hands on a flood's reports reads and writes the transient once, not
	 * once for each report
	 *
	 * @var ?array<string, mixed>
	 */
	protected ?array $windows = null;
	
	/** the windows as the transient held them when read: the flush writes only a change */
	protected array $windowsRead = [];
	
	/**
	 * @var callable|null
	 */
	protected $previousErrorHandler = null;
	
	/**
	 * What hears the body of a batch's 2xx answer — the Shield adapter's and
	 * the inventory's nudge (Plugin::register); null = nothing listens
	 *
	 * @var callable(string): mixed|null
	 */
	protected $answered = null;
	
	public function __construct(
		protected Config $config,
	)
	{
	}
	
	/** a batch's 2xx answer goes to $hook — the Shield's ruleset version and the software version ride it */
	public function onAnswer(
		callable $hook,
	): void
	{
		$this->answered = $hook;
	}
	
	/**
	 * Pure: the Shield ruleset version an ingest answer carries (`shield`,
	 * ovos/codesafe docs/plans/shield-auto-deploy.md P7.d), '' when it says none
	 */
	public static function shieldVersion(
		string $answer,
	): string
	{
		$decoded = json_decode($answer, true, 4);
		
		return self::token(is_array($decoded) && is_string($decoded['shield'] ?? null) ? $decoded['shield'] : '');
	}
	
	/**
	 * Pure: the project's software version an ingest answer carries
	 * (`software`) — a changed one means codesafe has an auto-update pick for
	 * this site (Inventory::nudge); '' when it says none
	 */
	public static function softwareVersion(
		string $answer,
	): string
	{
		$decoded = json_decode($answer, true, 4);
		
		return self::token(is_array($decoded) && is_string($decoded['software'] ?? null) ? $decoded['software'] : '');
	}
	
	/**
	 * Pure: a version codesafe sends (the ruleset digest, the software
	 * version) as it may be stored — the shape both have, at most 64
	 * characters — '' for anything else: whatever an answer or a proxy in
	 * front of it carries ends up in the site's options
	 */
	public static function token(
		string $value,
	): string
	{
		return preg_match('~^[A-Za-z0-9._-]{1,64}$~', $value) === 1 ? $value : '';
	}
	
	public function register(): void
	{
		// a handler PHP cannot set (a disabled function) leaves the other one set and the plugin's load going
		try
		{
			$this->previousErrorHandler = set_error_handler([$this, 'handleError']);
		}
		catch(Throwable)
		{
			$this->previousErrorHandler = null;
		}
		try
		{
			register_shutdown_function(self::behindGuard([$this, 'handleShutdown']));
		}
		catch(Throwable)
		{
			// nothing is flushed at shutdown then: a later flush of the request still posts
		}
	}
	
	public function isEnabled(): bool
	{
		return $this->config->enabled()
			&& $this->config->url() !== ''
			&& $this->config->apiKey() !== '';
	}
	
	/**
	 * Pointed at a console with a key, whatever the enabled box says — the
	 * hello's gate: a switched-off plugin still says which switches are on,
	 * `errors` among them off, so codesafe reads the switch-off instead of
	 * a day of silence
	 */
	public function isConnected(): bool
	{
		return $this->config->url() !== ''
			&& $this->config->apiKey() !== '';
	}
	
	public function captureException(
		Throwable $event,
		array $extra = [],
		?int $priority = null,
	): static
	{
		try
		{
			$this->queue[spl_object_id($event)] =
				Payload::fromThrowable($event, $priority, $extra);
		}
		catch(Throwable)
		{
			// never break the host site
		}
		
		return $this;
	}
	
	public function captureMessage(
		string $message,
		int $priority = 5,
		array $extra = [],
	): static
	{
		try
		{
			$this->queue[] = Payload::fromMessage($message, $priority, $extra);
		}
		catch(Throwable)
		{
			// never break the host site
		}
		
		return $this;
	}
	
	/**
	 * Reports a not-found access event as a type=404 report (priority 6, INFO).
	 * The console groups these apart from real errors, never turns them into
	 * issues, and its per-project report_404 switch decides acceptance. No-op
	 * unless report_404 is enabled here. The path (query stripped and scrubbed
	 * with the request patterns) is the message so distinct probes stay distinct
	 * while one hammered path folds together; the report ships from the shutdown
	 * flush like any other. $keepQuery keeps the query: the one caller that does
	 * is the admin-ajax miss, whose path names nothing and whose `action`
	 * parameter is the resource asked for.
	 */
	public function capture404(
		string $path = '',
		array $extra = [],
		bool $keepQuery = false,
	): void
	{
		try
		{
			if($this->config->report404() === false
				|| count($this->queue) >= self::MAX_QUEUE)
			{
				return;
			}
			
			// secrets out, the people in: codesafe masks an address in the line
			// on arrival and keeps the original (Redactor::scrub())
			$path = $path !== ''
				? Redactor::scrubUrl(Redactor::rawUrl($path), identities: false)
				: $this->url('REQUEST_URI');
			
			$mark = $keepQuery ? false : strpos($path, '?');
			if($mark !== false)
			{
				$path = substr($path, 0, $mark);
			}
			
			$payload = Payload::fromMessage('404 Not Found: ' . mb_substr($path, 0, 512), 6, $extra);
			// the KIND (console ≥ 2026-09: runtime · entry · kind); `type` is the
			// legacy slot older consoles read — kept for the transition
			$payload['kind'] = 'not_found';
			$payload['type'] = '404';
			
			$this->queue[] = $payload;
		}
		catch(Throwable)
		{
			// never break the host site
		}
	}
	
	/**
	 * Reports a refused action as a kind=security event — what was REFUSED,
	 * beside what broke: failed logins, rejected nonce checks, forbidden REST
	 * calls, sensitive admin changes. $kind must come from SECURITY_KINDS (the
	 * console refuses unknown kinds; anything else is a silent no-op) and rides
	 * events[0].className, the same slot an exception's class occupies. No-op
	 * unless the security_events setting is on; rate-capped so an attack cannot
	 * flood its own report channel. The console accepts these apart from the
	 * project's severity threshold (a kind, not a severity) but has its own
	 * per-project off switch.
	 *
	 * $priority is the site's word that THIS one matters: codesafe stores the
	 * event at its kind's default (a refusal INFO) unless a MORE severe value
	 * (0-7) is named here, and never below the default (codesafe
	 * docs/plans/sender-security-priority.md). Without one the event goes out
	 * at INFO, below every kind's default.
	 */
	public function reportRefusal(
		string $kind,
		string $message = '',
		array $extra = [],
		array $context = [],
		?int $priority = null,
	): void
	{
		try
		{
			// a shield kind rides on "Exploit detection" alone: detection is its own
			// consent, and an unreported match is a shield nobody can see; the
			// executed-file watch's kind rides on its own switch the same way
			$gate = match(true)
			{
				str_starts_with($kind, 'shield_') => $this->config->shieldDetect(),
				$kind === Entries::KIND => $this->config->entryWatch(),
				// the sensor's own words pass whatever the box says: they are about this plugin, not the site
				str_starts_with($kind, 'sensor_') => true,
				default => $this->config->securityEvents(),
			};
			if($gate === false || in_array($kind, self::SECURITY_KINDS, true) === false)
			{
				return;
			}
			// a full queue counts the event where a budget's excess is counted, never drops it unseen
			if(count($this->queue) >= self::MAX_QUEUE)
			{
				$this->unsent[$kind] = ($this->unsent[$kind] ?? 0) + 1;
				
				return;
			}
			if($this->allowSecurity($kind) === false)
			{
				return;
			}
			
			$this->queueSecurity($kind, $message, $extra, $context, $priority);
		}
		catch(Throwable)
		{
			// never break the host site: the event is lost, the request goes on
		}
	}
	
	/**
	 * reportRefusal()'s per-event context for an action no visitor's request
	 * caused — codesafe's own word applied at the end of whatever request read
	 * it: every request-bound key unanswered, so the event names no address,
	 * page or account that had nothing to do with it
	 *
	 * @return array<string, null>
	 */
	public static function withoutRequest(): array
	{
		return array_fill_keys(self::REQUEST_BOUND, null);
	}
	
	/**
	 * One security event onto the queue, past every gate — reportRefusal's
	 * own, and summariseSecurity's for a window that closed over its budget
	 */
	protected function queueSecurity(
		string $kind,
		string $message,
		array $extra,
		array $context,
		?int $priority,
	): void
	{
		try
		{
			$this->queue[] = $this->securityPayload($kind, $message, $extra, $context, $priority);
		}
		catch(Throwable)
		{
			// never break the host site
		}
	}
	
	/**
	 * One security event's payload, before the flush decorates it with the
	 * request context
	 */
	protected function securityPayload(
		string $kind,
		string $message,
		array $extra,
		array $context,
		?int $priority,
	): array
		{
			// an e-mail address in the line travels as written since 1.0.6:
			// codesafe finds one anywhere in a text, masks it on arrival and
			// keeps the original for an audited reveal. A bare login name in
			// prose is the caller's to mask (Redactor::proseName()) — codesafe
			// could not recognise it
			$message = $message !== ''
				? mb_substr($message, 0, 512)
				: $kind;
			
			$payload = Payload::fromMessage($message, $priority === null ? 6 : max(0, min(7, $priority)), $extra);
			$payload['kind'] = 'security';
			$payload['type'] = 'security';
			$payload['events'] = [
				[
					'message' => $message,
					'className' => $kind,
					'file' => '',
					'line' => 0,
					'backtrace' => '',
					'previous' => false,
				],
			];
			// the caller's word on the request context — the account it holds
			// before the session does (wp_login fires before the current user
			// is set); the flush merges it over the base it builds. Its word on
			// WHEN too: a report the prepend layer queued is sent from a later
			// request, and the row's time is the refused request's
			$at = $context['at'] ?? null;
			unset($context['at']);
			if(is_int($at) && $at > 0)
			{
				$payload['timestamp'] = gmdate('c', $at);
				// what that request did not carry stays unanswered: a null
				// keeps decorate() from filling it with the sender's own
				$context += array_fill_keys(self::REQUEST_BOUND, null);
			}
			if($context !== [])
			{
				$payload['context'] = $context;
			}
			
		return $payload;
	}
	
	/**
	 * One security event told to a named console now, synchronously, with
	 * the key given — the word a site pointed away from a console owes that
	 * console, which the shutdown queue would carry to the new one instead
	 * (Sensors::settingsChanged). Best effort: the status back, 0 when the
	 * kind is unknown, the console unnamed or out of reach
	 */
	public function tell(
		string $url,
		string $key,
		string $kind,
		string $message,
		array $extra = [],
	): int
	{
		try
		{
			$url = rtrim(trim($url), '/');
			$key = trim($key);
			if($url === '' || $key === '' || in_array($kind, self::SECURITY_KINDS, true) === false)
			{
				return 0;
			}
			// no request on it: the word is about switches, and the request that saved them carries the form
			$payload = $this->decorate($this->securityPayload($kind, $message, $extra, self::withoutRequest(), null), $this->buildContext());
			$response = wp_remote_post($url . '/api/v1/ingest', [
				'timeout' => 5,
				// never followed: a redirect would carry the key on to wherever it points, and a 3xx is a send that failed
				'redirection' => 0,
				'headers' => [
					'Content-Type' => 'application/json',
					'X-Codesafe-Key' => $key,
					'X-Console-Key' => $key,
				],
				'body' => $this->encode([$payload]),
				'sslverify' => $this->verifyTls(),
			]);
			
			return is_wp_error($response) ? 0 : (int)wp_remote_retrieve_response_code($response);
		}
		catch(Throwable)
		{
			return 0;
		}
	}
	
	/**
	 * Whether one more $kind event may go out in its window (SECURITY_BUDGETS).
	 * Every kind counts in its own window, kept in one transient; a kind
	 * without a budget always may. A refusal is counted, never forgotten: the
	 * windows that closed over their budget are summarised first, whatever
	 * kind this call is for
	 */
	protected function allowSecurity(
		string $kind,
	): bool
	{
		$now = $this->now();
		$windows = $this->summariseSecurity($this->windows(), $now);
		$budget = self::SECURITY_BUDGETS[$kind] ?? null;
		$allowed = true;
		
		if($budget !== null)
		{
			$window = is_array($windows[$kind] ?? null)
				? $windows[$kind]
				: ['start' => $now, 'count' => 0, 'over' => 0];
			
			if((int)$window['count'] >= $budget)
			{
				$window['over'] = (int)$window['over'] + 1;
				$allowed = false;
			}
			else
			{
				$window['count'] = (int)$window['count'] + 1;
			}
			
			$windows[$kind] = $window;
		}
		$this->windows = $windows;
		
		return $allowed;
	}
	
	/**
	 * The budgets' windows this request counts in: read from the transient
	 * the first time, then as counted since
	 *
	 * @return array<string, mixed>
	 */
	protected function windows(): array
	{
		if($this->windows === null)
		{
			$stored = get_transient(self::SECURITY_RATE_KEY);
			// 1.0.2 kept one plain count here
			$this->windowsRead = is_array($stored) ? $stored : [];
			$this->windows = $this->windowsRead;
		}
		
		return $this->windows;
	}
	
	/**
	 * The windows this request counted, written to their transient where
	 * they changed, once a flush, and read again by the next event. A day,
	 * not a minute: the count of a window that closed over its budget must
	 * survive until the next security event carries it. Never throws
	 */
	protected function saveSecurity(): void
	{
		try
		{
			if($this->windows !== null && $this->windows !== $this->windowsRead)
			{
				set_transient(self::SECURITY_RATE_KEY, $this->windows, DAY_IN_SECONDS);
			}
		}
		catch(Throwable)
		{
			// a lost count never breaks the host site
		}
		$this->windows = null;
	}
	
	/**
	 * The windows that closed: each one that refused events goes out as ONE
	 * event of its kind saying how many — a flood summarised, not a silence —
	 * and every closed window is dropped. Returns the windows still open
	 *
	 * @param array<string, mixed> $windows
	 * @return array<string, array{start: int, count: int, over: int}>
	 */
	protected function summariseSecurity(
		array $windows,
		int $now,
	): array
	{
		$open = [];
		
		foreach($windows as $kind => $window)
		{
			if(is_array($window) === false || in_array($kind, self::SECURITY_KINDS, true) === false)
			{
				continue;
			}
			
			$start = (int)($window['start'] ?? 0);
			// a start ahead of the clock was planted, never opened: it closes like an old one
			if($now - $start < self::SECURITY_WINDOW && Clock::ahead($start, $now) === false)
			{
				$open[$kind] = $window;
				
				continue;
			}
			
			$over = (int)($window['over'] ?? 0);
			if($over > 0)
			{
				$this->queueSecurity((string)$kind,
					sprintf('%1$d more %2$s events within %3$d seconds were over this site\'s budget and are counted here, not sent one by one',
						$over, $kind, self::SECURITY_WINDOW),
					['summary' => true, 'suppressed' => $over, 'sent' => (int)($window['count'] ?? 0), 'window' => self::SECURITY_WINDOW],
					// a closed window ends in the past; a planted one is dated now, never in the future
					['at' => min($start + self::SECURITY_WINDOW, $now)],
					null);
			}
		}
		
		return $open;
	}
	
	/** the clock the security budgets count by — a method so a test can move it */
	protected function now(): int
	{
		return time();
	}
	
	/**
	 * The visitor's address: REMOTE_ADDR, unless the site named a trusted
	 * proxy and REMOTE_ADDR is one of its ranges — then the address the proxy
	 * forwarded in the header the site named (security audit 2026-10-03 M5;
	 * Shield\Prepend::clientIp holds the rule, the prepend layer and this read
	 * it alike). Opt-in: no header named, REMOTE_ADDR it is, whatever arrives
	 */
	public function clientIp(): string
	{
		$ip = Shield\Prepend::clientIp($_SERVER, $this->config->trustedProxyHeader(), $this->config->trustedProxies());
		
		return sanitize_text_field(wp_unslash($ip));
	}
	
	/**
	 * set_error_handler callback — captures, then hands over to the
	 * previous handler (or to PHP's own, by returning false)
	 */
	public function handleError(
		int $severity,
		string $message,
		string $file = '',
		int $line = 0,
	): bool
	{
		try
		{
			if((error_reporting() & $severity) !== 0
				&& Payload::severityPriority($severity) <= $this->config->logLevel()
				&& count($this->queue) < self::MAX_QUEUE)
			{
				$this->captureException(
					new ErrorException($message, 0, $severity, $file, $line));
			}
		}
		catch(Throwable)
		{
			// never break the host site
		}
		
		if($this->previousErrorHandler !== null)
		{
			return (bool)($this->previousErrorHandler)($severity, $message, $file, $line);
		}
		
		return false;
	}
	
	public function handleShutdown(): void
	{
		try
		{
			$error = error_get_last();
			
			if($error !== null
				&& in_array((int)($error['type'] ?? 0), self::FATAL_TYPES, true))
			{
				$this->queue[] = Payload::fromFatal($error);
			}
		}
		catch(Throwable)
		{
			// never break the host site
		}
		
		$this->flush();
	}
	
	/**
	 * Builds and posts the batches — called from the shutdown handler after
	 * the response went out, and again by a later flush of the request.
	 * Every queued event goes: in batches of MAX_BATCH events and MAX_BODY
	 * bytes at most, MAX_POSTS of them posted (maxPosts()) where nobody
	 * waits, none started past POSTING_BOUND_MS of posting, one a flush where
	 * the visitor waits (MAX_POSTS_WAITING); the rest wait in the spool for a
	 * later request, or are counted (holdBack()). A kept batch is never
	 * merged with the request's own events: it goes alone, after a post of
	 * the request's own was taken (carry()), or on a request with nothing of
	 * its own that keeps nobody waiting
	 */
	public function flush(): void
	{
		try
		{
			// a console and a key: a switched-off plugin still posts the sensor's own words; the outer flush writes the windows
			if($this->flushing)
			{
				return;
			}
			if($this->isConnected() === false)
			{
				$this->countUnsent();
				
				return;
			}
		}
		catch(Throwable)
		{
			// settings that cannot be read post nothing: the request goes on
			return;
		}
		
		$this->flushing = true;
		
		try
		{
			$logLevel = $this->config->logLevel();
			$enabled = $this->isEnabled();
			$context = null;
			
			$errors = [];
			
			foreach($this->queue as $payload)
			{
				// 404 access events and security events ride the INFO band but
				// are KINDS, not severities — the log_level gate (a severity
				// filter) must not drop them; only errors are judged by it
				$kind = (string)($payload['kind'] ?? 'error');
				if($kind === 'error' && $payload['priority'] > $logLevel)
				{
					continue;
				}
				// switched off, only the sensor's own words leave: the goodbye of a disabled plugin is still said
				if($enabled === false && str_starts_with((string)($payload['events'][0]['className'] ?? ''), 'sensor_') === false)
				{
					continue;
				}
				
				$context ??= $this->buildContext(ended: true);
				
				$errors[] = $this->decorate($payload, $context);
			}
			
			$this->posts = 0;
			$this->postingSince = null;
			// without a spool nothing is kept and nothing backs off: a stop lasts the flush, and the next flush posts
			if($this->spooled() === null)
			{
				$this->holding = false;
			}
			
			// nothing of its own: a kept batch goes alone, only where nobody waits for it
			if($errors === [])
			{
				if($enabled)
				{
					$this->carry(true);
				}
				
				return;
			}
			
			foreach(array_chunk($errors, self::MAX_BATCH) as $batch)
			{
				foreach($this->bodies($batch) as $json)
				{
					// past the bound, past the posting time, or once codesafe did not take a batch: kept for a later request
					if($this->holding || $this->posts >= $this->maxPosts() || $this->late())
					{
						$this->holdBack($json);
						
						continue;
					}
					$this->posts++;
					$this->postingSince ??= $this->clock();
					try
					{
						$this->send($json);
					}
					catch(Throwable)
					{
						// a post that threw may have gone out: unknown, never sent again, and the rest kept
						$this->unknown();
					}
				}
			}
		}
		catch(Throwable)
		{
			// silence is the contract
		}
		finally
		{
			$this->queue = [];
			$this->countUnsent();
			$this->flushing = false;
		}
	}
	
	/**
	 * One batch's bodies: the batch whole, or halved until each part is
	 * within MAX_BODY or holds one event — nothing of it is cut
	 *
	 * @param list<array> $errors
	 * @return list<string>
	 */
	protected function bodies(
		array $errors,
	): array
	{
		$json = $this->encode($errors);
		if(count($errors) < 2 || strlen($json) <= self::MAX_BODY)
		{
			return [$json];
		}
		$half = intdiv(count($errors), 2);
		
		return [...$this->bodies(array_slice($errors, 0, $half)), ...$this->bodies(array_slice($errors, $half))];
	}
	
	/**
	 * How many batches this flush may post: MAX_POSTS once the visitor has
	 * the page or from the CLI, MAX_POSTS_WAITING where the visitor's
	 * connection waits for every post
	 */
	protected function maxPosts(): int
	{
		return $this->waits() ? self::MAX_POSTS_WAITING : self::MAX_POSTS;
	}
	
	/** whether the visitor's connection waits for this flush's posts: not released, and no CLI */
	protected function waits(): bool
	{
		return $this->released() === false && $this->isCli() === false;
	}
	
	/**
	 * One kept batch posted alone, byte for byte as it was kept, once a
	 * request: after a post of the request's own was taken, or on a request
	 * with nothing of its own that keeps nobody waiting. The oldest batch,
	 * kept before this point of the flush, so never this flush's own
	 * overflow. Nothing while the posts are held back, past the posting
	 * time, or where nothing is kept; $alone, nothing where the visitor waits
	 */
	protected function carry(
		bool $alone = false,
	): void
	{
		if($this->carried || $this->holding || $this->late())
		{
			return;
		}
		// the spool asked first: a request with nothing to post never asks the release
		if($this->onSpool(static fn(Spool $spool): int => $spool->size(), 0) === 0
			|| $this->onSpool(static fn(Spool $spool): bool => $spool->backingOff(), true)
			|| ($alone && $this->waits()))
		{
			return;
		}
		$at = null;
		$kept = $this->take($at);
		if($kept === null)
		{
			return;
		}
		$this->carried = true;
		$this->postingSince ??= $this->clock();
		try
		{
			[$status, $sent] = $this->transmit($kept);
		}
		catch(Throwable)
		{
			$this->unknown();
			
			return;
		}
		if(self::retryable($status, $sent))
		{
			// back in the spool with the hour it was first kept, never a new one
			$this->keep($kept, $at);
			$this->backOff();
			
			return;
		}
		$this->answered($kept, $status);
	}
	
	/**
	 * The spool's oldest batch, taken, and the time it was first kept ($at);
	 * the security events of the batches it passed over for their age
	 * (Spool::TTL) are counted, as an evicted batch's are
	 */
	protected function take(
		?int &$at = null,
	): ?string
	{
		$expired = [];
		$at = null;
		$json = $this->onSpool(static function(Spool $spool) use (&$expired, &$at): ?string
		{
			return $spool->take($expired, $at);
		}, null);
		foreach($expired as $gone)
		{
			$this->countUnsentIn($gone);
		}
		
		return $json;
	}
	
	/**
	 * Whether PHP can release this request's visitor before the flush posts:
	 * php-fpm's fastcgi_finish_request(), LiteSpeed's
	 * litespeed_finish_request(), or WordPress's cron, which nobody waits
	 * for (cron()); not on the CLI
	 */
	public static function releasable(): bool
	{
		return PHP_SAPI !== 'cli' && (self::cron() || function_exists('fastcgi_finish_request') || function_exists('litespeed_finish_request'));
	}
	
	/**
	 * Whether WordPress runs its cron in a request nobody waits for: DOING_CRON
	 * defined and ALTERNATE_WP_CRON not on. WordPress spawned it with a
	 * non-blocking post, or a system cron called it; under ALTERNATE_WP_CRON
	 * wp-cron.php runs inside a visitor's own request
	 */
	public static function cron(): bool
	{
		return defined('DOING_CRON') && (bool)constant('DOING_CRON')
			&& (defined('ALTERNATE_WP_CRON') && (bool)constant('ALTERNATE_WP_CRON')) === false;
	}
	
	/**
	 * The visitor released, asked once for the whole plugin: the first answer
	 * stands for every later caller, since PHP answers a second call false.
	 * False where neither release exists, where it threw, or on the CLI
	 */
	public static function releaseVisitor(): bool
	{
		if(self::$visitorReleased !== null)
		{
			return self::$visitorReleased;
		}
		self::$visitorReleased = false;
		try
		{
			if(PHP_SAPI !== 'cli')
			{
				self::$visitorReleased = (function_exists('fastcgi_finish_request') && @fastcgi_finish_request() === true)
					|| (function_exists('litespeed_finish_request') && @litespeed_finish_request() === true);
			}
		}
		catch(Throwable)
		{
			// a release that threw released nobody: the visitor waits
		}
		
		return self::$visitorReleased;
	}
	
	/** release(), asked once a request; WordPress's cron is released whatever the release answers */
	protected function released(): bool
	{
		if($this->releasedOnce === null)
		{
			try
			{
				$this->releasedOnce = $this->cronRuns() || $this->release();
			}
			catch(Throwable)
			{
				// a release that threw released nobody: the visitor waits
				$this->releasedOnce = false;
			}
		}
		
		return $this->releasedOnce;
	}
	
	/** cron(), the seam a test sets */
	protected function cronRuns(): bool
	{
		return self::cron();
	}
	
	/**
	 * Whether this flush may start no more posts $ahead ms from now: nobody
	 * waits, and POSTING_BOUND_MS of posting will have gone by
	 */
	protected function late(
		int $ahead = 0,
	): bool
	{
		return $this->postingSince !== null && $this->waits() === false
			&& ($this->clock() - $this->postingSince) * 1000 + $ahead >= self::POSTING_BOUND_MS;
	}
	
	/** the clock the posting time is read by, in seconds; the seam a test moves */
	protected function clock(): float
	{
		return microtime(true);
	}
	
	/**
	 * A batch this flush does not post: kept in the spool for a later
	 * request, halved until each part fits it; the security events of what
	 * the spool cannot keep (no APCu, APCu full, one event over its size)
	 * are counted (unsent); an error or a 404 is lost there, as the sender
	 * keeps no count of them
	 */
	protected function holdBack(
		string $json,
	): void
	{
		if($this->keep($json))
		{
			return;
		}
		$events = json_decode($json, true);
		if(is_array($events) === false || array_is_list($events) === false)
		{
			return;
		}
		// the spool refused it for its size: each half may fit
		if($this->spooled() !== null && count($events) > 1 && strlen($json) > Spool::MAX_BATCH_BYTES)
		{
			$half = intdiv(count($events), 2);
			$this->holdBack($this->encode(array_slice($events, 0, $half)));
			$this->holdBack($this->encode(array_slice($events, $half)));
			
			return;
		}
		$this->countUnsentOf($events);
	}
	
	/**
	 * A batch into the spool, kept at $at (a batch kept again keeps its first
	 * time) or now; false when it was not kept. The security events
	 * of the batches the spool deleted to keep it (past Spool::MAX_BATCHES)
	 * are counted as unsent, as a batch the spool cannot keep is
	 */
	protected function keep(
		string $json,
		?int $at = null,
	): bool
	{
		$evicted = [];
		$kept = $this->onSpool(static function(Spool $spool) use ($json, $at, &$evicted): bool
		{
			return $spool->keep($json, $evicted, $at);
		}, false);
		foreach($evicted as $gone)
		{
			$this->countUnsentIn($gone);
		}
		
		return $kept;
	}
	
	/** the security events of a batch the spool gave up, as JSON, counted into unsent (countUnsentOf()) */
	protected function countUnsentIn(
		string $json,
	): void
	{
		$events = json_decode($json, true);
		$this->countUnsentOf(is_array($events) && array_is_list($events) ? $events : []);
	}
	
	/**
	 * The security events of a batch that leaves no other way, counted into
	 * unsent by their kind; errors and 404s are not counted
	 *
	 * @param list<mixed> $events
	 */
	protected function countUnsentOf(
		array $events,
	): void
	{
		foreach($events as $event)
		{
			$kind = is_array($event) ? ($event['events'][0]['className'] ?? null) : null;
			// a security event names its kind where an error names its class, and no class is a kind
			if(in_array($kind, self::SECURITY_KINDS, true))
			{
				// a summary lost stands for the events it counted and itself
				$extra = $event['context']['extra'] ?? $event['extra'] ?? null;
				$summary = is_array($extra) && ($extra['summary'] ?? false) === true;
				$this->unsent[$kind] = ($this->unsent[$kind] ?? 0) + 1 + ($summary ? max(0, (int)($extra['suppressed'] ?? 0)) : 0);
			}
		}
	}
	
	/**
	 * The events this request could not send (unsent) into their kind's
	 * window, once: the next security event after the window closed carries
	 * them as one summary (summariseSecurity()). Never throws
	 */
	protected function countUnsent(): void
	{
		try
		{
			if($this->unsent !== [])
			{
				$now = $this->now();
				$windows = $this->windows();
				foreach($this->unsent as $kind => $count)
				{
					$window = is_array($windows[$kind] ?? null) ? $windows[$kind] : ['start' => $now, 'count' => 0, 'over' => 0];
					$window['over'] = (int)($window['over'] ?? 0) + $count;
					$windows[$kind] = $window;
				}
				$this->unsent = [];
				$this->windows = $windows;
			}
		}
		catch(Throwable)
		{
			// a lost count never breaks the host site
		}
		// what this request counted, in one write
		$this->saveSecurity();
	}
	
	/**
	 * Posts one synchronous test error and returns the HTTP status —
	 * used by the settings page, the only non-silent path
	 */
	public function sendTest(): int
	{
		$payload = $this->decorate(
			Payload::fromMessage('Test error from the ovos codesafe WordPress plugin', 3),
			$this->buildContext());
		
		$response = wp_remote_post($this->config->url() . '/api/v1/ingest', [
			'timeout' => 5,
			// never followed: a redirect would carry the key on to wherever it points, and a 3xx is a send that failed
			'redirection' => 0,
			// a site's administrator on a network reaches public hosts alone, as wp_safe_remote_post() asks: the address an
			// earlier save kept is held to that too
			'reject_unsafe_urls' => self::reachesPrivateHosts() === false,
			'headers' => [
				'Content-Type' => 'application/json',
				'X-Codesafe-Key' => $this->config->apiKey(),
				'X-Console-Key' => $this->config->apiKey(),
			],
			'body' => $this->encode([$payload]),
			'sslverify' => $this->verifyTls(),
		]);
		
		if(is_wp_error($response))
		{
			return 0;
		}
		
		return (int)wp_remote_retrieve_response_code($response);
	}
	
	/**
	 * The extra bag by key, identities kept for codesafe's vault, and the
	 * Shield's matched fragment by text too: it is the request's own text, so
	 * a pattern that matched a form carries the pairs around the match, and
	 * the key walk sees only the key `matched`
	 */
	protected static function scrubExtra(
		array $extra,
	): array
	{
		$extra = Redactor::scrub($extra, identities: false);
		if(is_string($extra['matched'] ?? null))
		{
			$extra['matched'] = Redactor::scrubText($extra['matched'], identities: false);
		}
		
		return $extra;
	}
	
	/**
	 * Merges context, WP extras and the release label into a payload
	 */
	protected function decorate(
		array $payload,
		array $context,
	): array
	{
		// the three axes every console ≥ 2026-09 reads: what ran the code, how
		// it was entered, what the event is. A kind the payload already carries
		// (not_found, security) stands; everything else is an error. `type` is
		// the legacy slot older consoles still read — kept until every console
		// this plugin may talk to has updated
		$payload['runtime'] = 'php';
		$payload['entry'] = $context['entry'];
		$payload['kind'] ??= 'error';
		$payload['type'] ??= $context['type'];
		// the sender naming itself: the console shows the last one per
		// project and the row's in META, so a misbehaving plugin version can
		// be told apart from a healthy one without opening the site
		$payload['client'] = 'wordpress/' . Plugin::VERSION;
		// a per-event context (reportRefusal's fourth argument) wins over the
		// base built at the flush — the identity a caller knew at its moment;
		// its null removes the base's answer (a report another request queued)
		$payload['context'] = array_filter(array_replace($context['context'], $payload['context'] ?? []),
				static fn(mixed $value): bool => $value !== null)
			+ ['extra' => self::scrubExtra($payload['extra']) + $this->buildWpExtra($payload)];
		unset($payload['extra']);
		
		$release = $this->config->release();
		
		if($release !== '')
		{
			$payload['release'] = $release;
		}
		
		$environment = $this->config->environment();
		
		if($environment !== '')
		{
			$payload['environment'] = $environment;
		}
		
		// the tags this site stamps on every report (the Tags setting or
		// CODESAFE_TAGS) — the console's TAGS column, one filter per tag
		$tags = $this->config->tags();
		
		if($tags !== [])
		{
			$payload['tags'] = $tags;
		}
		
		return $payload;
	}
	
	/**
	 * @return array{type: string, context: array}
	 */
	protected function buildContext(
		bool $ended = false,
	): array
	{
		$isCli = $this->isCli();
		
		$context = [
			'dir' => defined('ABSPATH') ? rtrim(ABSPATH, '/\\') : '',
			// correlates every error of this request in the console — across
			// services when an inbound traceparent is propagated
			'traceId' => Trace::id(),
		];
		
		if($isCli)
		{
			$context['host'] = $this->homeHost();
			$context['args'] = isset($_SERVER['argv'])
				? Redactor::scrubArgs(array_values(
					array_map('sanitize_text_field', wp_unslash((array)$_SERVER['argv']))), identities: false)
				: [];
		}
		else
		{
			$host = $this->server('HTTP_HOST');
			
			$context['host'] = $host !== '' ? $host : $this->homeHost();
			$context['uri'] = $this->url('REQUEST_URI');
			$context['method'] = $this->server('REQUEST_METHOD');
			$context['referer'] = $this->url('HTTP_REFERER');
			$context['ip'] = $this->clientIp();
			$context['ua'] = $this->server('HTTP_USER_AGENT');
			// the response status: final when the shutdown flush builds this,
			// after the response went out (WordPress' own 404 page has set 404
			// by then); tell() and sendTest() run mid-request and read the
			// status so far. Only an HTTP status counts; false (none decided)
			// sends nothing rather than a guess — the console indexes it as the
			// STATUS filter
			$status = http_response_code();
			
			if(is_int($status) && $status >= 100 && $status <= 599)
			{
				$context['status'] = $status;
			}
			
			$context+= $this->routeContext($ended, $status);
			
			if(session_status() === PHP_SESSION_ACTIVE)
			{
				$context['sessionId'] = (string)session_id();
			}
			
			if(function_exists('get_current_user_id'))
			{
				$userId = (int)get_current_user_id();
				
				if($userId > 0)
				{
					$context['userId'] = (string)$userId;
				}
			}
			
			$context['request'] = $this->buildRequest();
		}
		
		return [
			'type' => $isCli ? 'cli' : 'http',
			'entry' => $isCli ? 'cli' : 'web',
			'context' => $context,
		];
	}
	
	/**
	 * The request's `route` for the context: the rollup's name for it before
	 * its per-minute cap, only once the response is over, when the status is
	 * final and the conditional tags are resolved. Mid-request there is no
	 * honest answer, so none is sent (nor when naming it fails: no route
	 * rather than a broken report)
	 *
	 * @return array{route?: string}
	 */
	protected function routeContext(
		bool $ended,
		int|false $status,
	): array
	{
		if($ended === false)
		{
			return [];
		}
		
		try
		{
			$route = $this->routes()->route($status);
		}
		catch(Throwable)
		{
			return [];
		}
		
		// is_404() under a 2xx answer: plugin code may have answered on
		// template_redirect, and codesafe reads __unmatched as its error page
		// answering, which would hide a served attack. A 404, and admin-ajax's
		// 400 for an action nobody handles, keep the name
		if($route === '__unmatched' && is_int($status) && $status >= 200 && $status <= 299)
		{
			return [];
		}
		
		return ['route' => $route];
	}
	
	/**
	 * The route namer: the rollup's own, so an event's route is the name the
	 * rollup gives its request before the per-minute cap (past it, the traffic
	 * row counts a REST namespace or an ajax action under its family). Only
	 * its naming is used, nothing is counted
	 */
	protected function routes(): Rollup
	{
		return new Rollup($this->config);
	}
	
	/** a WP-CLI run or another CLI process, whose context is its argv — a method so a test can take the web branch */
	protected function isCli(): bool
	{
		return PHP_SAPI === 'cli' || defined('WP_CLI');
	}
	
	/**
	 * One $_SERVER URL (the uri, the referer), scrubbed the way request.get
	 * is: secrets travel in query strings and paths too and are dropped, the
	 * e-mails and usernames stay for codesafe to mask on arrival and keep in
	 * its vault (Redactor::scrub()). Read RAW, never through server():
	 * sanitize_text_field() strips every percent-encoded octet, which turned
	 * `email=anna%40example.com` into a bare name neither side could
	 * recognise (Redactor::rawUrl())
	 */
	protected function url(
		string $key,
	): string
	{
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a URL for the report, not for use: Redactor::rawUrl() drops control characters and caps it, scrubUrl() drops its secrets
		$value = isset($_SERVER[$key]) ? wp_unslash((string)$_SERVER[$key]) : '';
		
		return Redactor::scrubUrl(Redactor::rawUrl($value), identities: false);
	}
	
	/**
	 * One $_SERVER string, unslashed and sanitized
	 */
	protected function server(
		string $key,
	): string
	{
		return isset($_SERVER[$key])
			? sanitize_text_field(wp_unslash((string)$_SERVER[$key]))
			: '';
	}
	
	/**
	 * Request variables, redacted before sending (the console scrubs
	 * again server-side as a backstop).
	 *
	 * Beside get/post this logs what the console's REPLAY needs to re-issue
	 * the request that failed (docs/SENDER.md §context.request): the raw
	 * BODY with its content type, and the request headers that change what
	 * the site answers. A REST or admin-ajax call carrying JSON has an EMPTY
	 * $_POST — the body is a stream PHP never parses into fields — so
	 * without these the console can only replay such a write as a bare
	 * method and URL, which is a different request wearing the same name.
	 */
	protected function buildRequest(): array
	{
		// phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- request variables are collected as diagnostic payload, never processed; secrets are redacted here and again server-side
		$request = [];
		
		// the request data keeps its e-mail addresses and usernames: the
		// console masks them on arrival and keeps the original encrypted for
		// an audited reveal and a replay (console docs/plans/reveal-everything.md).
		// Secrets are dropped here exactly as always; src/Body.php does the same.
		// A credential route is no exception (1.0.3 masked wp-login's `log`
		// there, which codesafe could then never reveal): its reset key and
		// password are secrets and dropped, the name beside them travels
		
		if(!empty($_GET))
		{
			$request['get'] = Redactor::scrub(wp_unslash((array)$_GET), identities: false, request: true);
		}
		
		if(!empty($_POST))
		{
			$request['post'] = Redactor::scrub(wp_unslash((array)$_POST), identities: false, request: true);
		}
		// phpcs:enable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput
		
		$contentType = $this->server('CONTENT_TYPE');
		if($contentType !== '')
		{
			$request['contentType'] = substr($contentType, 0, self::CONTENT_TYPE_MAX);
		}
		
		// PARSED, not pattern-matched (src/Body.php). The flat regex this
		// replaces had six holes, and the two worst were the shapes WordPress
		// posts in: `opts[api_key]` from every settings form, and XML-RPC,
		// which names its credentials not at all. The URI decides first —
		// wp-login.php and xmlrpc.php send no body whatever the mode says.
		$body = $this->readBody($contentType);
		if($body !== '')
		{
			$reduced = Body::redact(
				$body,
				$contentType,
				$this->config->requestBody(),
				$this->server('REQUEST_URI'),
			);
			
			if($reduced !== null)
			{
				$request['body'] = $reduced;
			}
		}
		
		$headers = $this->buildHeaders();
		if($headers !== [])
		{
			$request['headers'] = $headers;
		}
		
		return $request;
	}
	
	/**
	 * The raw request body, capped. php://input is re-readable for every
	 * content type EXCEPT multipart/form-data, which is skipped anyway: an
	 * upload's body is megabytes of binary and $_POST already carries its
	 * fields. A GET never has one worth reading.
	 */
	protected function readBody(
		string $contentType,
	): string
	{
		if($this->server('REQUEST_METHOD') === 'GET'
			|| stripos($contentType, 'multipart/form-data') !== false)
		{
			return '';
		}
		
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- php://input is the request body, not a filesystem read; WP_Filesystem does not address it
		$body = @file_get_contents('php://input', false, null, 0, self::BODY_MAX);
		
		return is_string($body) ? $body : '';
	}
	
	/**
	 * The request headers worth sending: the ones that change what the site
	 * ANSWERS, plus its own X- names — never a cookie, an authorization or
	 * anything else secret by name, and never the forwarding family, which
	 * describes the VISITOR (their address, the host they asked for): a
	 * replay carrying those would claim to come from that person, through
	 * headers plugins routinely trust for rate limits, geo and access. The
	 * browser's Fetch Metadata goes first, so the cap never pushes it out.
	 *
	 * @return array<string, string>
	 */
	protected function buildHeaders(): array
	{
		$headers = self::fetchHeaders($_SERVER);
		
		foreach(array_keys($_SERVER) as $key)
		{
			if(count($headers) >= self::HEADERS_MAX)
			{
				break;
			}
			
			$key = (string)$key;
			if(strpos($key, 'HTTP_') !== 0)
			{
				continue;
			}
			
			$name = strtolower(str_replace('_', '-', substr($key, 5)));
			if(!in_array($name, self::REQUEST_HEADERS, true) && strpos($name, 'x-') !== 0)
			{
				continue;
			}
			
			// the secret names are the Redactor's one list, never a copy of it
			if(in_array($name, self::HEADERS_NEVER, true) || Redactor::isSecretName($name))
			{
				continue;
			}
			
			$headers[$name] = substr($this->server($key), 0, self::HEADER_VALUE_MAX);
		}
		
		return $headers;
	}
	
	/**
	 * FETCH_HEADERS out of a $_SERVER-shaped array, each value a token:
	 * lowercase, nothing but `[a-z0-9?-]` (a slash WordPress added goes too),
	 * FETCH_VALUE_MAX characters; a header without a token is left out
	 *
	 * @param array<mixed> $server
	 * @return array<string, string>
	 */
	public static function fetchHeaders(
		array $server,
	): array
	{
		$headers = [];
		foreach(self::FETCH_HEADERS as $name)
		{
			$value = $server['HTTP_' . strtoupper(str_replace('-', '_', $name))] ?? null;
			$token = is_scalar($value) ? substr((string)preg_replace('~[^a-z0-9?-]~', '', strtolower((string)$value)), 0, self::FETCH_VALUE_MAX) : '';
			if($token !== '')
			{
				$headers[$name] = $token;
			}
		}
		
		return $headers;
	}
	
	/**
	 * WordPress diagnostics per payload: core version, active theme, source
	 * attribution — which plugin/theme the error file lives in — and the
	 * machine's name. A key the report's own extra carries stays
	 */
	protected function buildWpExtra(
		array $payload,
	): array
	{
		$extra = [
			'wpVersion' => (string)($GLOBALS['wp_version'] ?? ''),
		];
		
		if(function_exists('get_stylesheet'))
		{
			$extra['theme'] = (string)get_stylesheet();
		}
		
		$source = $this->sourceFor((string)($payload['events'][0]['file'] ?? ''));
		
		if($source !== '')
		{
			$extra['source'] = $source;
		}
		
		// the machine under the name its rollups come under (Rollup::payload()): codesafe tells by it
		// on which of a site's servers an error is; a machine without a usable name says none
		$server = Rollup::hostName((string)gethostname());
		if($server !== '')
		{
			$extra['server'] = $server;
		}
		
		return $extra;
	}
	
	/**
	 * Attributes an error's file to the component that shipped it: a plugin,
	 * a mu-plugin, a theme, WordPress core — or nobody.
	 *
	 * That last case is why this method matters beyond tidy reporting. The
	 * fallback used to be `core` for every path outside a plugin or theme
	 * root, so a PHP error thrown from `wp-content/uploads/2026/09/x.php` was
	 * filed as an error in WordPress itself. A dropped webshell is precisely
	 * the file that throws once and never again, and `core` is the one label
	 * that makes it invisible.
	 *
	 * The vocabulary is closed:
	 *
	 *   plugin:<slug>, mu-plugin:<slug>, theme:<slug>   it lives there
	 *   core      wp-admin/, wp-includes/, or one of core's own root files
	 *   dropin    a wp-content/ drop-in WordPress loads by name
	 *   uploads   under the uploads directory, where no PHP belongs
	 *   unknown   under the site and shipped by nobody — the interesting one
	 *
	 * `uploads` and `unknown` are not accusations. They are the two labels
	 * worth a second look, and the console is where that look happens.
	 */
	protected function sourceFor(
		string $file,
	): string
	{
		if($file === '')
		{
			return '';
		}
		
		$file = str_replace('\\', '/', $file);
		
		$roots = [
			'plugin' => defined('WP_PLUGIN_DIR') ? (string)WP_PLUGIN_DIR : '',
			'mu-plugin' => defined('WPMU_PLUGIN_DIR') ? (string)WPMU_PLUGIN_DIR : '',
			'theme' => function_exists('get_theme_root') ? (string)get_theme_root() : '',
		];
		
		foreach($roots as $type => $root)
		{
			if($root === '')
			{
				continue;
			}
			
			$root = rtrim(str_replace('\\', '/', $root), '/') . '/';
			
			if(str_starts_with($file, $root))
			{
				$segment = substr($file, strlen($root));
				$slash = strpos($segment, '/');
				
				return $type . ':' . ($slash === false ? $segment : substr($segment, 0, $slash));
			}
		}
		
		// wp_get_upload_dir() is the variant that does NOT create the directory
		// as a side effect the way wp_upload_dir() does — an error path must
		// never write to disk
		$uploads = function_exists('wp_get_upload_dir')
			? (string)(wp_get_upload_dir()['basedir'] ?? '')
			: '';
		
		if($uploads !== ''
			&& str_starts_with($file, rtrim(str_replace('\\', '/', $uploads), '/') . '/'))
		{
			return 'uploads';
		}
		
		return $this->coreOrUnknown($file);
	}
	
	/**
	 * Core's tree is `wp-admin/`, `wp-includes/` and a fixed set of root
	 * files. Anything else under the document root arrived some other way,
	 * and anything outside it is not ours to label at all.
	 */
	protected function coreOrUnknown(
		string $file,
	): string
	{
		$root = defined('ABSPATH')
			? rtrim(str_replace('\\', '/', (string)ABSPATH), '/') . '/'
			: '';
		
		if($root === '' || str_starts_with($file, $root) === false)
		{
			// a system include, a symlinked library, an eval'd frame: outside
			// the site, so "unknown" states the truth without accusing anyone
			return 'unknown';
		}
		
		$relative = substr($file, strlen($root));
		
		if(str_starts_with($relative, 'wp-admin/') || str_starts_with($relative, 'wp-includes/'))
		{
			return 'core';
		}
		
		if(in_array($relative, self::CORE_ROOT_FILES, true))
		{
			return 'core';
		}
		
		$content = defined('WP_CONTENT_DIR')
			? rtrim(str_replace('\\', '/', (string)WP_CONTENT_DIR), '/') . '/'
			: '';
		
		if($content !== '' && str_starts_with($file, $content)
			&& in_array(substr($file, strlen($content)), self::CONTENT_DROPINS, true))
		{
			return 'dropin';
		}
		
		return 'unknown';
	}
	
	protected function homeHost(): string
	{
		if(function_exists('home_url') === false)
		{
			return '';
		}
		
		$host = wp_parse_url((string)home_url(), PHP_URL_HOST);
		
		return $host === false || $host === null ? '' : (string)$host;
	}
	
	protected function encode(
		array $errors,
	): string
	{
		return (string)json_encode($errors,
			JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
	}
	
	/**
	 * TLS peer verification for the ingest call — on by default; a console
	 * behind a self-signed certificate (intranet instances) opts out via
	 * add_filter('ovos_codesafe_sslverify', '__return_false')
	 */
	protected function verifyTls(): bool
	{
		return (bool)Legacy::filter('ovos_codesafe_sslverify', true);
	}
	
	/**
	 * Tells the console a release shipped — the deploy step a WordPress site
	 * rarely has (SENDER.md §7): POST /api/v1/ingest/release with the key,
	 * the configured release label unless one is given, optional at / ref /
	 * source / environment. Synchronous through the WP HTTP API — an admin
	 * request or a deploy hook, never the front end — and best-effort: the
	 * response code back, 0 when the sender is off, no label is known or the
	 * console is out of reach. Plugin::announceRelease() calls it when the
	 * configured label changes.
	 *
	 * @param array{at?: int|string, ref?: string, source?: string, environment?: string} $options
	 */
	public function announceRelease(
		string $release = '',
		array $options = [],
	): int
	{
		if($this->isEnabled() === false)
		{
			return 0;
		}
		$label = mb_substr(trim($release !== '' ? $release : $this->config->release()), 0, 64);
		if($label === '')
		{
			return 0;
		}
		
		$payload = [
			'release' => $label,
			'source' => mb_substr(trim((string)($options['source'] ?? 'wordpress-plugin')), 0, 32),
		];
		$at = $options['at'] ?? null;
		if(is_int($at) || (is_string($at) && trim($at) !== ''))
		{
			$payload['at'] = is_int($at) ? $at : trim($at);
		}
		$ref = trim((string)($options['ref'] ?? ''));
		if($ref !== '')
		{
			$payload['ref'] = mb_substr($ref, 0, 128);
		}
		$environment = trim((string)($options['environment'] ?? $this->config->environment()));
		if($environment !== '')
		{
			$payload['environment'] = mb_substr($environment, 0, 64);
		}
		
		$response = wp_remote_post($this->config->url() . '/api/v1/ingest/release', [
			'timeout' => 5,
			// never followed: a redirect would carry the key on to wherever it points, and a 3xx is a send that failed
			'redirection' => 0,
			'headers' => [
				'Content-Type' => 'application/json',
				'X-Codesafe-Key' => $this->config->apiKey(),
				'X-Console-Key' => $this->config->apiKey(),
			],
			'body' => (string)json_encode($payload),
			'sslverify' => $this->verifyTls(),
		]);
		
		if(is_wp_error($response))
		{
			return 0;
		}
		
		return (int)wp_remote_retrieve_response_code($response);
	}
	
	/**
	 * Tells codesafe which of this plugin's own switches are on (codesafe
	 * docs/plans/project-features-live.md, SENDER.md §7 "Hello"): POST
	 * /api/v1/ingest/hello with the key — the client and its version, the
	 * platform, the environment (Config::environment(), as every report
	 * carries it), the switches in codesafe's words. Synchronous through the WP
	 * HTTP API and best-effort: the response code back, 0 when the sender is
	 * off or codesafe is out of reach. Hello::maybeSend() calls it.
	 *
	 * @param array<string, bool> $features Hello::features()
	 */
	public function hello(
		array $features,
	): int
	{
		// connected, not enabled: a switched-off plugin says so in its words (Hello::features)
		if($this->isConnected() === false)
		{
			return 0;
		}
		
		$hello = [
			'v' => 1,
			'client' => 'wordpress/' . Plugin::VERSION,
			'platform' => 'wordpress',
		];
		
		// codesafe keys a site's facts by it: a developer's copy on the production key stays apart
		$environment = $this->config->environment();
		
		if($environment !== '')
		{
			$hello['environment'] = $environment;
		}
		// and by the host: two senders on one key — a second server, a copy — are told apart
		$host = $this->homeHost();
		if($host !== '')
		{
			$hello['host'] = $host;
		}
		
		$response = wp_remote_post($this->config->url() . '/api/v1/ingest/hello', [
			'timeout' => 5,
			// never followed: a redirect would carry the key on to wherever it points, and a 3xx is a send that failed
			'redirection' => 0,
			'headers' => [
				'Content-Type' => 'application/json',
				'X-Codesafe-Key' => $this->config->apiKey(),
			],
			'body' => (string)json_encode($hello + ['features' => $features]),
			'sslverify' => $this->verifyTls(),
		]);
		
		if(is_wp_error($response))
		{
			return 0;
		}
		
		return (int)wp_remote_retrieve_response_code($response);
	}
	
	protected function send(
		string $json,
	): void
	{
		// the response is already sent — release the connection so the
		// HTTP call is invisible to the end user
		$released = $this->released();
		
		// held back after a failure: kept, never a connect timeout per request
		if($this->onSpool(static fn(Spool $spool): bool => $spool->backingOff(), false))
		{
			$this->holdBack($json);
			
			return;
		}
		
		[$status, $sent] = $this->transmit($json);
		
		// once more, a moment later, where the visitor already has the page:
		// a codesafe restart's blip passes here, only a longer outage reaches
		// the spool; never without a pause, and only where the retry starts,
		// after its pause, within the posting time
		if(self::retryable($status, $sent) && $released && $this->canPause() && $this->late(self::RETRY_DELAY_MS) === false)
		{
			$this->pause();
			[$status, $sent] = $this->transmit($json);
		}
		if(self::retryable($status, $sent))
		{
			// this request posts nothing more: without APCu each post would wait for the same answer
			$this->holding = true;
			$this->holdBack($json);
			$this->backOff();
			
			return;
		}
		if($this->answered($json, $status))
		{
			// codesafe took it: one kept batch follows, once a request
			$this->carry();
		}
	}
	
	/**
	 * What an answer that is no "certainly not taken" does to a batch: true
	 * when taken (2xx); a refusal for good (4xx) is never sent again; any
	 * other answer is unknown (unknown())
	 */
	protected function answered(
		string $json,
		int $status,
	): bool
	{
		if($status >= 200 && $status < 300)
		{
			return true;
		}
		if($status >= 400 && $status < 500)
		{
			// refused for good: dropped, its security events counted
			$this->countUnsentIn($json);
			
			return false;
		}
		$this->unknown();
		
		return false;
	}
	
	/**
	 * Whether a batch's answer says codesafe CERTAINLY did not take it, so
	 * it is kept and posted again: it never got there whole (no resolve, no
	 * connection, no TLS, a body cut short), or 429/502/503/504 — codesafe,
	 * or what stands in front of it, said "later". A 2xx is done and a 4xx
	 * final; an answer lost AFTER the batch went out — a read timeout — may
	 * have been stored, and sent again it would be stored twice, so it is not
	 */
	public static function retryable(
		int $status,
		bool $sent,
	): bool
	{
		return $sent === false || in_array($status, [429, 502, 503, 504], true);
	}
	
	/**
	 * Releases the visitor's connection — true when fastcgi_finish_request()
	 * did, or LiteSpeed's litespeed_finish_request() where PHP runs as
	 * lsphp, and only then may the sender take its time (the retry); under
	 * mod_php or a CLI nothing is released and nothing waits
	 */
	protected function release(): bool
	{
		return PHP_SAPI !== 'cli' && self::releaseVisitor();
	}
	
	/** the moment before the retry — RETRY_DELAY_MS; the seam a test skips */
	protected function pause(): void
	{
		usleep(self::RETRY_DELAY_MS * 1000);
	}
	
	/** whether pause() can wait: without usleep() there is no retry, and the batch is kept */
	protected function canPause(): bool
	{
		return function_exists('usleep');
	}
	
	/**
	 * This site's spool (Spool), null without APCu — the seam a test points
	 * at a fixture prefix. Every flush asks it: without APCu the answer
	 * comes without loading the spool's class
	 */
	protected function spool(): ?Spool
	{
		return function_exists('apcu_enabled') && apcu_enabled() ? Spool::forSite() : null;
	}
	
	/** spool(), or null once a call to it threw this request: a failing spool is no spool */
	protected function spooled(): ?Spool
	{
		if($this->spoolFailed)
		{
			return null;
		}
		try
		{
			return $this->spool();
		}
		catch(Throwable)
		{
			$this->spoolFailed = true;
			
			return null;
		}
	}
	
	/**
	 * One call to the spool, its answer; $none where there is no spool, or
	 * the call threw: the spool then reads as none for the rest of the request
	 *
	 * @param callable(Spool): mixed $call
	 */
	protected function onSpool(
		callable $call,
		mixed $none,
	): mixed
	{
		$spool = $this->spooled();
		if($spool === null)
		{
			return $none;
		}
		try
		{
			return $call($spool);
		}
		catch(Throwable)
		{
			$this->spoolFailed = true;
			
			return $none;
		}
	}
	
	/** the posts held back for Spool::BACKOFF seconds, where a spool exists */
	protected function backOff(): void
	{
		$this->onSpool(static function(Spool $spool): bool
		{
			$spool->backOff();
			
			return true;
		}, false);
	}
	
	/**
	 * An outcome nobody can tell (a post that threw, a lost answer, a 5xx
	 * but the "later" ones, a 3xx): taken as delivered, never sent again.
	 * This request posts nothing more, and where a spool exists the posts
	 * back off: a slow codesafe would cost every waiting visitor its timeout
	 */
	protected function unknown(): void
	{
		$this->holding = true;
		$this->backOff();
	}
	
	/**
	 * One POST of a batch: the answer's status (0 — none) and whether
	 * codesafe may have it (an answer came, or the whole body went out —
	 * libcurl's upload count is 0 when the name, the connection or TLS
	 * failed first). Without curl, WordPress's HTTP API cannot say which: a
	 * failure there counts as possibly sent, never retried
	 *
	 * @return array{int, bool}
	 */
	protected function transmit(
		string $json,
	): array
	{
		$endpoint = $this->config->url() . '/api/v1/ingest';
		$verify = $this->verifyTls();
		
		// every curl call this post makes, or none: a host may disable one of them alone
		if(function_exists('curl_init') && function_exists('curl_setopt_array') && function_exists('curl_exec') && function_exists('curl_getinfo'))
		{
			$handle = curl_init($endpoint);
			
			curl_setopt_array($handle, [
				CURLOPT_POST => true,
				CURLOPT_POSTFIELDS => $json,
				CURLOPT_HTTPHEADER => [
					'Content-Type: application/json',
					'X-Codesafe-Key: ' . $this->config->apiKey(),
					'X-Console-Key: ' . $this->config->apiKey(),
				],
				CURLOPT_RETURNTRANSFER => true,
				// a libcurl without the threaded resolver times sub-second
				// timeouts via SIGALRM, which cannot do sub-second at all —
				// it refuses with errno 28 BEFORE even resolving, losing
				// every batch. NOSIGNAL switches to poll-based timing, where
				// the 300ms connect bound works; only the DNS phase itself
				// is then bounded by the system resolver instead.
				CURLOPT_NOSIGNAL => true,
				CURLOPT_CONNECTTIMEOUT_MS => 300,
				CURLOPT_TIMEOUT_MS => 1000,
				CURLOPT_SSL_VERIFYPEER => $verify,
				CURLOPT_SSL_VERIFYHOST => $verify ? 2 : 0,
				// codesafe is http(s): a gopher:// or dict:// URL would send raw bytes to any host and port it names
				CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
				CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
			]);
			
			$body = curl_exec($handle);
			$status = (int)curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
			$this->heard($status, is_string($body) ? $body : '');
			
			return [
				$status,
				// an answer, or the whole body out: codesafe may have it
				$status > 0 || (int)curl_getinfo($handle, CURLINFO_SIZE_UPLOAD_T) >= strlen($json),
			];
		}
		
		$response = wp_remote_post($endpoint, [
			'timeout' => 1,
			// never followed: a redirect would carry the key on to wherever it points, and a 3xx is a send that failed, as curl above follows none
			'redirection' => 0,
			'headers' => [
				'Content-Type' => 'application/json',
				'X-Codesafe-Key' => $this->config->apiKey(),
				'X-Console-Key' => $this->config->apiKey(),
			],
			'body' => $json,
			'sslverify' => $verify,
		]);
		
		if(is_wp_error($response))
		{
			return [0, true];
		}
		$status = (int)wp_remote_retrieve_response_code($response);
		$this->heard($status, (string)wp_remote_retrieve_body($response));
		
		return [$status, true];
	}
	
	/** a 2xx answer's body to whatever listens (onAnswer) — never a reason for the batch to fail */
	protected function heard(
		int $status,
		string $body,
	): void
	{
		if($this->answered === null || $status < 200 || $status >= 300)
		{
			return;
		}
		try
		{
			($this->answered)($body);
		}
		catch(Throwable)
		{
			// silence is the contract
		}
	}
	
	/**
	 * Whether this user may point codesafe's address at a private or
	 * reserved host, or a port core's check refuses (wp_http_validate_url()):
	 * on a single site its administrator, whose console may sit on the same
	 * private network; on a network whoever manages the network alone, so a
	 * site's administrator cannot make the server probe the hosts beside it
	 */
	protected static function reachesPrivateHosts(): bool
	{
		return is_multisite() === false || current_user_can('manage_network_options');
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

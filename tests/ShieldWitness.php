<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Armed;
use Ovos\Codesafe\Shield\Consent;
use Ovos\Codesafe\Shield\Facts;
use Ovos\Codesafe\Shield\Hold;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Codesafe\Shield\Witness;
use Ovos\Codesafe\Shield\Wordpress;
use Ovos\Test;
use Ovos\Test\Internal;

use function array_column;
use function array_filter;
use function array_keys;
use function array_unique;
use function array_values;
use function count;
use function dirname;
use function in_array;
use function is_dir;
use function json_encode;
use function microtime;
use function mkdir;
use function ob_end_flush;
use function ob_get_level;
use function ob_start;
use function preg_match;
use function rmdir;
use function scandir;
use function sys_get_temp_dir;
use function time;
use function uniqid;
use function unlink;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;
use const PHP_INT_MAX;
use const PHP_OUTPUT_HANDLER_CLEAN;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
// the kernel file holds Facts, Store and Armed beside Kernel: the adapter's require brings it
$shield = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR;
require_once $shield . 'Adapter.php';
require_once $shield . 'Witness.php';

/**
 * WordPress's witnesses of an armed request (Adapter::armFor(), Witness):
 * which requests are watched and by which hooks, what each hook tells the
 * request's Armed, that every hook hands its value on unchanged, and the
 * one report at the shutdown. Tests\Shield\KernelArmed in the console's
 * repository holds the kernel's part.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class ShieldWitness extends Test
{
	public const string KEY = 'secret-key';
	
	protected const string IP = '203.0.113.9';
	
	protected const string SQL = "1' or '1'='1";
	
	protected const array USER_HOOKS = [
		'user_register',
		'set_user_role',
		'add_user_role',
		'update_option_users_can_register',
		'update_option_default_role',
	];
	
	protected string $dir;
	
	/** the output buffers open before a test, so the witness's own is closed after it */
	protected int $level = 0;
	
	/** @var list<array{0: string, 1: string, 2: array<string, mixed>}> what the kernel reported */
	protected array $reports = [];
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		$GLOBALS['wp']['roles'] = [
			'subscriber' => ['read' => true],
			'editor' => ['read' => true, 'edit_others_posts' => true],
			'administrator' => ['read' => true, 'manage_options' => true],
			'shop_manager' => ['read' => true, 'edit_users' => true],
		];
		$GLOBALS['wp']['users'] = [
			'reader' => [5, 'reader@site.test', ['read']],
			'owner' => [6, 'owner@site.test', ['read', 'manage_options']],
		];
		$this->reports = [];
		$this->level = ob_get_level();
		$this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-witness-' . uniqid();
		mkdir($this->dir, 0700, true);
	}
	
	#[Internal]
	public function finalize(): void
	{
		while(ob_get_level() > $this->level)
		{
			ob_end_flush();
		}
		wp_shim_reset();
		foreach(scandir($this->dir) ?: [] as $name)
		{
			if($name !== '.' && $name !== '..')
			{
				unlink($this->dir . DIRECTORY_SEPARATOR . $name);
			}
		}
		if(is_dir($this->dir))
		{
			rmdir($this->dir);
		}
	}
	
	/**
	 * RULE: a request WordPress settled as no one whose value carries a mark
	 * is watched by the hooks its marks can explain and by no other: the
	 * `query` filter for a quote with a statement word, `pre_http_request`
	 * for a host it names, the output handler for what an answer can show,
	 * the five user and option hooks and the shutdown always. A request
	 * without a mark, a signed-in caller's, a refused one and one with
	 * detection off hook nothing. Falsify: hook `query` for every request —
	 * each statement of each page view costs a search.
	 */
	public function anArmedRequestIsWatchedByTheHooksItsMarksExplain(): bool
	{
		$sql = $this->hooksOf(['id' => self::SQL]);
		$host = $this->hooksOf(['u' => 'https://evil.test/x']);
		$plain = $this->hooksOf(['q' => 'hello world']);
		$all = static fn(string $capability): bool => true;
		$signedIn = [...self::anonymous(), 'authed' => true, 'user' => 'user:5', 'can' => $all];
		$member = $this->hooksOf(['id' => self::SQL], $signedIn);
		$blocking = ['id' => 7, 'kind' => 'match', 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'uri',
			'op' => 'contains',
			'value' => '/x', 'ci' => true, 'mode' => 'block', 'expires_at' => null];
		$refused = $this->hooksOf(['id' => self::SQL], null, [$blocking]);
		$off = $this->hooksOf(['id' => self::SQL], null, [], $this->config(detect: false));
		$always = [...self::USER_HOOKS, 'shutdown'];
		
		return $sql === ['hooks' => ['query', ...$always], 'buffers' => 1]
			&& $host === ['hooks' => ['pre_http_request', ...$always], 'buffers' => 0]
			&& $plain === ['hooks' => [], 'buffers' => 0]
			&& $member === ['hooks' => [], 'buffers' => 0]
			&& $refused === ['hooks' => [], 'buffers' => 0]
			&& $off === ['hooks' => [], 'buffers' => 0];
	}
	
	/**
	 * RULE: the request is armed where WordPress settled its caller, once:
	 * a request whose credentials WordPress has not read is not watched
	 * while it is held and is watched once WordPress names no user for it;
	 * a request only counted (tallyRequest()) is armed by its values; a
	 * request read a second time hooks nothing more. Falsify: arm at plugins_loaded
	 * whatever the caller — a signed-in editor's own statements are read.
	 */
	public function theRequestIsArmedWhereItsCallerIsSettledAndOnce(): bool
	{
		$unknown = ['known' => false] + self::anonymous();
		$token = $this->adapter();
		$token->judgeRequest($this->request(['id' => self::SQL]), $unknown, self::IP, 'wp-json');
		$held = $this->witnessHooks();
		$token->judgeAgain(null, self::anonymous());
		$settled = $this->witnessHooks();
		$this->closeBuffers();
		wp_shim_reset();
		$counted = $this->adapter();
		$counted->tallyRequest($this->request(['id' => self::SQL]), self::anonymous(), self::IP, 'wp-json');
		$tallied = $this->witnessHooks();
		$this->closeBuffers();
		wp_shim_reset();
		$twice = $this->adapter();
		$twice->judgeRequest($this->request(['id' => self::SQL]), $unknown, self::IP, 'wp-json');
		$twice->judgeAgain(null, self::anonymous());
		$twice->judgeAgain(null, self::anonymous());
		$twice->settleHeld();
		// the same request read again by the same adapter
		$twice->judgeRequest($this->request(['id' => self::SQL]), self::anonymous(), self::IP, 'wp-json');
		$once = $this->witnessHooks();
		$closing = static fn(array $hook): bool => $hook[0] === 'shutdown' && ($hook[1][0] ?? null) instanceof Witness;
		$shutdowns = array_filter($GLOBALS['wp']['hooked'], $closing);
		
		return $held === []
			&& $settled === ['query', ...self::USER_HOOKS, 'shutdown']
			&& $tallied === $settled
			&& $once === $settled
			&& count($shutdowns) === 1;
	}
	
	/**
	 * RULE: what the site does with an armed request reaches one report at
	 * the shutdown: the statement that holds the value with its quote, the
	 * fetch of the host it named, the new user who runs the site and the
	 * answer's lines, as `shield_landed` with names and kinds alone. The
	 * answer's pieces go on as they are written, none held back. The
	 * shutdown reports once. Falsify: report from each hook — one request
	 * becomes four events, and each spends the hour's budget of its witness.
	 */
	public function whatTheSiteDidReachesOneReportAtTheShutdown(): bool
	{
		$value = "secret' or '1'='1";
		$get = ['id' => $value, 'u' => 'https://evil.test/hidden', 'f' => '../../etc/passwd'];
		// what reaches the layer below the witness's buffer, as it arrives
		$below = '';
		ob_start(static function(string $piece) use (&$below): string
		{
			$below.= $piece;
			
			return '';
		}, 1);
		$adapter = $this->adapter();
		$adapter->judgeRequest($this->request($get), self::anonymous(), self::IP, 'wp-json');
		$sql = "SELECT * FROM wp_posts WHERE ID = '" . $value . "'";
		$sameSql = $this->hook('query')($sql);
		$samePre = $this->hook('pre_http_request')(false, [], 'https://evil.test/hidden');
		$this->hook('user_register')(6);
		echo "root:x:0:0:root:/root:/bin/bash\n";
		$atOnce = $below;
		$this->closeBuffers(2);
		$answer = $below;
		$before = count($this->reports);
		$this->hook('shutdown')();
		$this->hook('shutdown')();
		[$kind, $message, $extra] = $this->reports[0] ?? ['', '', []];
		$text = (string)json_encode($this->reports);
		
		return $sameSql === $sql
			&& $samePre === false
			&& $atOnce === "root:x:0:0:root:/root:/bin/bash\n"
			&& $answer === $atOnce
			&& $before === 0
			&& count($this->reports) === 1
			&& $kind === Armed::KIND
			&& $message === Armed::MESSAGE
			&& $extra['witnesses'] === ['database', 'fetch', 'users', 'content']
			&& $extra['signs'] === [
				'database' => ['query:id'],
				'fetch' => ['query:u'],
				'users' => ['admin_created'],
				'content' => ['passwd'],
			]
			&& $extra['authed'] === false
			&& preg_match('~secret|evil\.test|hidden|root:x|wp_posts~', $text) === 0;
	}
	
	/**
	 * RULE: a witness changes nothing: each filter hands back the very value
	 * it was given, whatever its type, a fetch another callback already
	 * answered is no fetch, the output handler hands every piece on as it
	 * came, binary too, and a piece the site throws away is not read. After
	 * the shutdown the hooks still hand their values on and tell nothing.
	 * Falsify: return the statement trimmed, or '' for a piece — the site
	 * runs another query, or answers an empty page.
	 */
	public function aWitnessHandsEveryValueOnAsItCame(): bool
	{
		$landed = [];
		$armed = $this->armed(['id' => self::SQL, 'u' => 'https://evil.test/', 'f' => '../../etc/passwd']);
		$witness = new Witness($armed, static function(Armed $saw) use (&$landed): void
		{
			$landed[] = $saw->witnesses();
		});
		$answered = ['response' => ['code' => 200], 'body' => 'cached'];
		$binary = "\x00\xff\x89PNG\r\n" . 'root:x:0:0:';
		$values = [
			$witness->sawQuery(null) === null,
			$witness->sawQuery(['not', 'a statement']) === ['not', 'a statement'],
			$witness->sawQuery('  SELECT 1  ') === '  SELECT 1  ',
			$witness->sawFetch($answered, [], 'https://evil.test/') === $answered,
			$witness->sawFetch(false, [], ['no', 'url']) === false,
			$witness->sawOutput($binary) === $binary,
			$witness->sawOutput('') === '',
		];
		$quiet = $armed->spoke();
		$thrown = $this->armed(['f' => '../../etc/passwd']);
		$dropped = new Witness($thrown, static function(): void
		{
		});
		$dropped->sawOutput('root:x:0:0:', PHP_OUTPUT_HANDLER_CLEAN);
		$thrown->answered(true);
		$witness->close();
		$after = [
			$witness->sawQuery("SELECT '" . self::SQL . "'") === "SELECT '" . self::SQL . "'",
			$witness->sawFetch(false, [], 'https://evil.test/') === false,
			$witness->sawOutput('x') === 'x',
		];
		$witness->close();
		
		return in_array(false, $values, true) === false
			&& $quiet === false
			&& $thrown->spoke() === false
			&& in_array(false, $after, true) === false
			&& $landed === []
			&& $armed->spoke() === false;
	}
	
	/**
	 * RULE: the users witness speaks for a change that hands the site over:
	 * a new user who runs it, an existing user given a role that runs it,
	 * sign-up switched on, and such a role for whoever signs up. A new
	 * subscriber, a new user's first role, a role that edits only, sign-up
	 * that stays on and a default role that already ran the site say
	 * nothing. Falsify: speak for every role change — each membership
	 * site's upgrade after a payment callback is reported as a takeover.
	 */
	public function theUsersWitnessSpeaksForAChangeThatHandsTheSiteOver(): bool
	{
		$raised = static fn(Witness $w) => $w->sawDefaultRole('subscriber', 'administrator');
		$said = function(callable $does): array
		{
			$armed = $this->armed(['id' => self::SQL]);
			$does(new Witness($armed, static function(): void
			{
			}));
			
			return $armed->extra()['signs']['users'] ?? [];
		};
		
		return $said(static fn(Witness $w) => $w->sawUser(6)) === ['admin_created']
			&& $said(static fn(Witness $w) => $w->sawUser(5)) === []
			&& $said(static fn(Witness $w) => $w->sawUser(99)) === []
			&& $said(static fn(Witness $w) => $w->sawUser('junk')) === []
			&& $said(static fn(Witness $w) => $w->sawRole(5, 'administrator', ['subscriber'])) === ['role_raised']
			&& $said(static fn(Witness $w) => $w->sawRole(5, 'shop_manager')) === ['role_raised']
			&& $said(static fn(Witness $w) => $w->sawRole(5, 'administrator', [])) === []
			&& $said(static fn(Witness $w) => $w->sawRole(5, 'editor', ['subscriber'])) === []
			&& $said(static fn(Witness $w) => $w->sawRole(5, 'no-such-role', ['subscriber'])) === []
			&& $said(static fn(Witness $w) => $w->sawRole(5, null, ['subscriber'])) === []
			&& $said(static fn(Witness $w) => $w->sawSignUp('0', '1')) === ['registration_opened']
			&& $said(static fn(Witness $w) => $w->sawSignUp('1', '1')) === []
			&& $said(static fn(Witness $w) => $w->sawSignUp('1', '0')) === []
			&& $said($raised) === ['default_role_raised']
			&& $said(static fn(Witness $w) => $w->sawDefaultRole('administrator', 'shop_manager')) === []
			&& $said(static fn(Witness $w) => $w->sawDefaultRole('subscriber', 'editor')) === [];
	}
	
	/**
	 * RULE: the shutdown reads the time the request took and reports only
	 * where a witness spoke: a request that asked the database to sleep five
	 * seconds and took six is reported with the time witness, one that took
	 * no time and one no witness spoke for are not. Falsify: report every
	 * armed request — each search for `O'Brien or Smith` becomes an event.
	 */
	public function theShutdownReportsOnlyWhereAWitnessSpoke(): bool
	{
		$landed = [];
		$land = static function(Armed $saw) use (&$landed): void
		{
			$landed[] = $saw->extra()['signs'];
		};
		$slow = new Witness($this->armed(['id' => '1 and sleep(5)'], microtime(true) - 6), $land);
		$slow->close();
		$fast = new Witness($this->armed(['id' => '1 and sleep(5)'], microtime(true)), $land);
		$fast->close();
		$silent = new Witness($this->armed(['id' => self::SQL]), $land);
		$silent->sawQuery('SELECT 1');
		$silent->close();
		
		return count($landed) === 1
			&& array_keys($landed[0]) === ['time']
			&& $landed[0]['time']['asked'] === 5
			&& $landed[0]['time']['took_ms'] >= 6000;
	}
	
	/**
	 * RULE: the Sender takes the kind on the Shield's own switch and lets
	 * twenty a minute out. Falsify: leave the kind out of the Sender's list —
	 * every report is dropped without a word.
	 */
	public function theSenderTakesTheKindUnderTheShieldsSwitch(): bool
	{
		$on = $this->sender(true);
		$off = $this->sender(false);
		for($i = 0; $i < 25; $i++)
		{
			$on->reportRefusal(Armed::KIND, Armed::MESSAGE, ['witnesses' => ['users']]);
			$off->reportRefusal(Armed::KIND, Armed::MESSAGE, ['witnesses' => ['users']]);
		}
		$queued = $on->queued();
		
		return count($queued) === 20
			&& ($queued[0]['events'][0]['className'] ?? '') === 'shield_landed'
			&& $off->queued() === [];
	}
	
	/**
	 * The names of the witness's hooks and the output buffers it opened, for one
	 * request by $caller, both taken away again
	 */
	protected function hooksOf(
		array $get,
		?array $caller = null,
		array $rules = [],
		?Config $config = null,
	): array
	{
		wp_shim_reset();
		$level = ob_get_level();
		$adapter = $this->adapter($rules, $config);
		$adapter->judgeRequest($this->request($get), $caller ?? self::anonymous(), self::IP, 'wp-json');
		$buffers = ob_get_level() - $level;
		$this->closeBuffers();
		
		return ['hooks' => $this->witnessHooks(), 'buffers' => $buffers];
	}
	
	/** the names a Witness is hooked on, in the order it hooked them */
	protected function witnessHooks(): array
	{
		$own = static fn(array $hook): bool => ($hook[1][0] ?? null) instanceof Witness;
		$hooked = array_filter($GLOBALS['wp']['hooked'], $own);
		
		return array_values(array_unique(array_column($hooked, 0)));
	}
	
	/** the Witness's callback on a hook, as WordPress would call it */
	protected function hook(
		string $name,
	): callable
	{
		foreach($GLOBALS['wp']['handed'] as [$hook, $callback])
		{
			if($hook === $name && $this->isWitness($hook, $callback))
			{
				return $callback;
			}
		}
		
		return static fn(): null => null;
	}
	
	/** whether a handed callback is a Witness's, behind the guard or not */
	protected function isWitness(
		string $name,
		mixed $callback,
	): bool
	{
		$inner = $callback->callback ?? $callback;
		
		return ($inner[0] ?? null) instanceof Witness;
	}
	
	/** the buffers a test's witnesses opened are closed, their content handed on: all, or as many as given */
	protected function closeBuffers(
		int $most = PHP_INT_MAX,
	): void
	{
		$closed = 0;
		while(ob_get_level() > $this->level && $closed < $most)
		{
			ob_end_flush();
			$closed++;
		}
	}
	
	/** a request the kernel armed for these query values */
	protected function armed(
		array $get,
		?float $started = null,
	): Armed
	{
		$facts = new Facts('POST', '/x', 'ua', self::IP, query: $get, headers: ['host' => 'site.test']);
		
		return $this->kernel()->arm($facts, new Consent(true), Verdict::pass('none'), $started);
	}
	
	/** a request as plugins_loaded reads one: server parameters, query, form, cookies and uploads */
	protected function request(
		array $get,
	): array
	{
		$server = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/x', 'HTTP_USER_AGENT' => 'fx-witness/1.0',
			'REMOTE_ADDR' => self::IP,
			'HTTP_HOST' => 'site.test'];
		
		return [$server, $get, [], [], []];
	}
	
	/** the caller WordPress runs a request as when no one is signed in */
	protected static function anonymous(): array
	{
		$can = static fn(string $capability): bool => false;
		
		return ['authed' => false, 'user' => '', 'can' => $can, 'nonce' => null, 'known' => true];
	}
	
	/** a kernel that holds these rules and keeps its reports in $this->reports */
	protected function kernel(
		array $rules = [],
		string $key = self::KEY,
	): Kernel
	{
		$file = $this->dir . DIRECTORY_SEPARATOR . 'shield-' . uniqid() . '.json';
		$store = new Store($file, 'shield-witness-' . uniqid());
		$payload = ['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => $rules];
		$ruleset = Ruleset::fromPayload($payload, time(), platforms: [new Wordpress]);
		$store->write($ruleset->toRecord(Kernel::sealKey($key)));
		
		return new Kernel(
			'',
			$key,
			$store,
			static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''],
			function(string $kind, string $message, array $extra): void
			{
				// what the hold says of a request is Tests\ShieldHold's
				if($kind === Hold::KIND)
				{
					return;
				}
				$this->reports[] = [$kind, $message, $extra];
			},
			platforms: [new Wordpress],
		);
	}
	
	/** an adapter over such a kernel */
	protected function adapter(
		array $rules = [],
		?Config $config = null,
	): Adapter
	{
		$config ??= $this->config();
		
		return new Adapter($config, new Sender(new Config), $this->kernel($rules, $config->apiKey()));
	}
	
	/** the plugin's switch, its key and the site owner's detection, as given */
	protected function config(
		bool $detect = true,
	): Config
	{
		return new class($detect) extends Config
		{
			public function __construct(
				public bool $detects,
			)
			{
			}
			
			public function enabled(): bool
			{
				return true;
			}
			
			public function url(): string
			{
				return 'https://codesafe.invalid';
			}
			
			public function apiKey(): string
			{
				return ShieldWitness::KEY;
			}
			
			public function shieldDetect(): bool
			{
				return $this->detects;
			}
			
			public function shieldEnforce(): bool
			{
				return true;
			}
			
			public function shieldKill(): bool
			{
				return false;
			}
		};
	}
	
	/** a sender whose queue the test reads, the Shield's switch as given */
	protected function sender(
		bool $detect,
	): object
	{
		$config = new class($detect) extends Config
		{
			public function __construct(
				public bool $detects,
			)
			{
			}
			
			public function shieldDetect(): bool
			{
				return $this->detects;
			}
		};
		
		return new class($config) extends Sender
		{
			public function queued(): array
			{
				return $this->queue;
			}
			
			protected function now(): int
			{
				return 1785003634;
			}
		};
	}
}

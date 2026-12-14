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
use function array_diff;
use function array_filter;
use function array_keys;
use function array_splice;
use function array_unique;
use function array_values;
use function count;
use function dirname;
use function file_get_contents;
use function implode;
use function in_array;
use function ini_get;
use function ini_parse_quantity;
use function ini_set;
use function is_array;
use function is_dir;
use function json_encode;
use function ltrim;
use function memory_get_usage;
use function microtime;
use function mkdir;
use function ob_end_clean;
use function ob_end_flush;
use function ob_flush;
use function ob_get_contents;
use function ob_get_level;
use function ob_get_status;
use function ob_list_handlers;
use function ob_start;
use function preg_match;
use function restore_error_handler;
use function rmdir;
use function scandir;
use function set_error_handler;
use function str_contains;
use function str_repeat;
use function str_starts_with;
use function strrchr;
use function strtolower;
use function sys_get_temp_dir;
use function time;
use function token_get_all;
use function uniqid;
use function unlink;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;
use const PHP_INT_MAX;
use const PHP_INT_MIN;
use const PHP_OUTPUT_HANDLER_CLEAN;
use const T_NAME_FULLY_QUALIFIED;
use const T_NAME_QUALIFIED;
use const T_STRING;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
// the kernel file holds Facts, Store and Armed beside Kernel: the adapter's require brings it
$shield = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR;
require_once $shield . 'Adapter.php';
require_once $shield . 'Witness.php';

/**
 * WordPress's witnesses of an armed request (Adapter::armFor(), Witness):
 * which requests are watched and by which hooks, what each hook tells the
 * request's Armed, that every hook hands its value on unchanged, the look
 * at the site's own buffer that opens none, and the one report at the
 * shutdown. Tests\Shield\KernelArmed in the console's
 * repository holds the kernel's part.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class ShieldWitness extends Test
{
	public const string KEY = 'secret-key';
	
	protected const string IP = '203.0.113.9';
	
	protected const string SQL = "1' or '1'='1";
	
	protected const string PASSWD = "root:x:0:0:root:/root:/bin/bash\n";
	
	/** the only output-buffer functions the witness may call: each reads */
	protected const array READS = ['ob_get_level', 'ob_get_length', 'ob_get_contents'];
	
	/** the tokens a function's name is written as, with and without a namespace's backslash */
	protected const array NAME_TOKENS = [T_STRING, T_NAME_FULLY_QUALIFIED, T_NAME_QUALIFIED];
	
	/**
	 * PHP's memory limit as a php.ini may write it, and its bytes where PHP
	 * takes the spelling whole: -1 for no limit, null where it cannot be told
	 */
	protected const array LIMITS = [
		'-1' => -1,
		' -1 ' => -1,
		'128M' => 134217728,
		'128m' => 134217728,
		'1G' => 1073741824,
		'64K' => 65536,
		'512 M' => 536870912,
		" 256M\n" => 268435456,
		'268435456' => 268435456,
		'8589934591G' => 9223372035781033984,
		'1.5G' => null,
		'268435456.0' => null,
		'128.' => null,
		'128M.' => null,
		'128MB' => null,
		'1T' => null,
		'1 2M' => null,
		'' => null,
		' ' => null,
		'0' => null,
		'010' => null,
		'0x10' => null,
		'+128M' => null,
		'-2' => null,
		'--1' => null,
		'abc' => null,
		'8589934592G' => null,
		'9223372036854775808' => null,
		'99999999999999999999' => null,
	];
	
	protected const array USER_HOOKS = [
		'user_register',
		'set_user_role',
		'add_user_role',
		'update_option_users_can_register',
		'update_option_default_role',
	];
	
	protected string $dir;
	
	/** the output buffers open before a test, so a test's own are closed after it */
	protected int $level = 0;
	
	/** PHP's memory limit before a test */
	protected string $memory = '-1';
	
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
		$this->memory = (string)ini_get('memory_limit');
		$this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-witness-' . uniqid();
		mkdir($this->dir, 0700, true);
	}
	
	#[Internal]
	public function finalize(): void
	{
		while(ob_get_level() > $this->level)
		{
			ob_end_clean();
		}
		ini_set('memory_limit', $this->memory);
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
	 * for a host it names, the look as the shutdown's first hook for what an
	 * answer can show, the five user and option hooks and the shutdown always. No
	 * request opens an output buffer. A request without a mark, a signed-in
	 * caller's, a refused one and one with detection off hook nothing.
	 * Falsify: hook `query` for every request — each statement of each page
	 * view costs a search; or open a buffer for the answer — a download that
	 * clears its buffer first sends two blank lines before the file.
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
		
		$looks = $this->looksOf(['id' => self::SQL]);
		$noLook = $this->looksOf(['u' => 'https://evil.test/x']);
		
		return $sql === ['hooks' => ['query', ...$always], 'buffers' => 0]
			&& $looks === [PHP_INT_MIN]
			&& $noLook === []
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
		$closing = static fn(array $hook): bool => $hook[0] === 'shutdown'
			&& ($hook[1][0] ?? null) instanceof Witness
			&& ($hook[1][1] ?? '') === 'close';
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
	 * lines the site's own buffer holds when the look comes, as
	 * `shield_landed` with names and kinds alone. The site's buffer gets
	 * every byte as it is written and sends the same bytes on. The shutdown
	 * reports once. Falsify: report from each hook — one request becomes
	 * four events, and each spends the hour's budget of its witness.
	 */
	public function whatTheSiteDidReachesOneReportAtTheShutdown(): bool
	{
		$value = "secret' or '1'='1";
		$get = ['id' => $value, 'u' => 'https://evil.test/hidden', 'f' => '../../etc/passwd'];
		// what the site's own buffer sends on when it is closed; bytes thrown away are not sent
		$sent = '';
		ob_start(static function(string $piece, int $phase) use (&$sent): string
		{
			$sent.= ($phase & PHP_OUTPUT_HANDLER_CLEAN) === 0 ? $piece : '';
			
			return '';
		});
		$adapter = $this->adapter();
		$adapter->judgeRequest($this->request($get), self::anonymous(), self::IP, 'wp-json');
		$sql = "SELECT * FROM wp_posts WHERE ID = '" . $value . "'";
		$sameSql = $this->hook('query')($sql);
		$samePre = $this->hook('pre_http_request')(false, [], 'https://evil.test/hidden');
		$this->hook('user_register')(6);
		echo self::PASSWD;
		$held = ob_get_contents();
		$this->hook('shutdown', 'look')();
		$this->closeBuffers(1);
		$before = count($this->reports);
		$this->hook('shutdown', 'close')();
		$this->hook('shutdown', 'close')();
		[$kind, $message, $extra] = $this->reports[0] ?? ['', '', []];
		$text = (string)json_encode($this->reports);
		
		return $sameSql === $sql
			&& $samePre === false
			&& $held === self::PASSWD
			&& $sent === self::PASSWD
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
	 * RULE: the look reads and does nothing else. With the site's buffers
	 * open, one with a handler and one above it, their number, their status,
	 * their handlers and their bytes are after the look what they were
	 * before it, and the bytes the site then sends are the bytes it wrote.
	 * With no buffer open the look reads nothing and opens none. The
	 * witness's source calls no output-buffer function but the three that
	 * read, and none that flushes. Falsify: read with ob_get_clean() — the
	 * page the site was about to send is gone; or open a buffer to read
	 * through — a plugin that counts its buffers closes the wrong one.
	 */
	public function theLookReadsTheSitesBufferAndTouchesNone(): bool
	{
		$sent = '';
		ob_start(static function(string $piece, int $phase) use (&$sent): string
		{
			$sent.= ($phase & PHP_OUTPUT_HANDLER_CLEAN) === 0 ? strtolower($piece) : '';
			
			return '';
		});
		echo 'BELOW ';
		ob_start();
		echo self::PASSWD;
		$witness = $this->witness(['f' => '../../etc/passwd'], $landed);
		$before = [ob_get_level(), ob_get_status(true), ob_list_handlers(), ob_get_contents()];
		$witness->look();
		$after = [ob_get_level(), ob_get_status(true), ob_list_handlers(), ob_get_contents()];
		$this->closeBuffers();
		$witness->close();
		$level = ob_get_level();
		$none = $this->witness(['f' => '../../etc/passwd'], $silent);
		$none->look();
		$opened = ob_get_level() - $level;
		$none->close();
		$calls = self::outputCalls();
		
		return $before === $after
			&& $before[0] === $this->level + 2
			&& $sent === 'below ' . self::PASSWD
			&& $landed === [['content' => ['passwd']]]
			&& $opened === 0
			&& $silent === []
			&& $calls !== []
			&& array_diff($calls, self::READS) === [];
	}
	
	/**
	 * RULE: the look speaks only of what it read. Lines the site sent on
	 * before the look are not seen and not reported; a sign the buffer's edge
	 * cut is no sign; a buffer another shutdown hook flushed first holds
	 * less, and only what it then holds is read; a buffer its owner emptied
	 * says nothing. The look runs once: a second call reads nothing more, so
	 * two reads never join into lines no answer held. Falsify: read a second
	 * time — `root:` at the end of one read and `x:0:0:` at the start of the
	 * next make a password file's line out of a page that has none.
	 */
	public function theLookSpeaksOnlyOfWhatItRead(): bool
	{
		$path = ['f' => '../../etc/passwd'];
		// the head of the answer is sent on before the look, the buffer holds the tail
		$tail = $this->lookAt($path, static function(): void
		{
			echo self::PASSWD;
			ob_flush();
			echo 'the last lines of the page';
		});
		// the buffer's edge cut the line: what is left is not a password file's line
		$cut = $this->lookAt($path, static function(): void
		{
			echo 'root:x:0';
			ob_flush();
			echo ":0:root:/root:/bin/bash\n";
		});
		// another plugin's shutdown hook flushed the page and wrote its own last words
		$flushed = $this->lookAt($path, static function(): void
		{
			echo self::PASSWD;
			ob_flush();
			echo '<!-- served by a cache -->';
		});
		$emptied = $this->lookAt($path, static function(): void
		{
			echo self::PASSWD;
			ob_flush();
		});
		$whole = $this->lookAt($path, static function(): void
		{
			echo 'a page ' . self::PASSWD . ' and its end';
		});
		// two reads of a buffer that ends in a line's head and begins with its tail
		$joined = [];
		ob_start();
		echo 'x:0:0: is how a line goes on after root:';
		$twice = $this->witness($path, $joined);
		$twice->look();
		$twice->look();
		ob_end_clean();
		$twice->close();
		
		return $tail === []
			&& $cut === []
			&& $flushed === []
			&& $emptied === []
			&& $whole === [['content' => ['passwd']]]
			&& $joined === [];
	}
	
	/**
	 * RULE: the look is bounded. PHP hands a buffer only whole, as a copy: a
	 * buffer of Witness::HELD_MAX bytes is read, one byte more is not read
	 * at all, and none is read where PHP's memory limit leaves no room for
	 * the copy beside Witness::SPARE. Of what is read the kernel keeps
	 * Armed::ANSWER_MAX bytes: a line behind them is not seen. Falsify: read
	 * whatever the buffer holds — a site that buffers an export of 100 MB
	 * meets its memory limit in the shutdown, and the visitor gets a fatal
	 * error for a file.
	 */
	public function theLookIsBounded(): bool
	{
		$path = ['f' => '../../etc/passwd'];
		$fill = static fn(int $bytes): string => self::PASSWD . str_repeat('a', $bytes - 32);
		$most = $this->lookAt($path, static function() use ($fill): void
		{
			echo $fill(Witness::HELD_MAX);
		});
		$over = $this->lookAt($path, static function() use ($fill): void
		{
			echo $fill(Witness::HELD_MAX + 1);
		});
		$behind = $this->lookAt($path, static function(): void
		{
			echo str_repeat('a', Armed::ANSWER_MAX) . self::PASSWD;
		});
		$length = 65536;
		$need = 2 * $length + Witness::SPARE;
		$tight = $this->lookAt($path, static function() use ($fill, $length, $need): void
		{
			echo $fill($length);
			ini_set('memory_limit', (string)(memory_get_usage(true) + $need - 1));
		});
		ini_set('memory_limit', $this->memory);
		$room = $this->lookAt($path, static function() use ($fill, $length, $need): void
		{
			echo $fill($length);
			ini_set('memory_limit', (string)(memory_get_usage(true) + $need + 2097152));
		});
		ini_set('memory_limit', $this->memory);
		
		return Witness::HELD_MAX === 1048576
			&& $most === [['content' => ['passwd']]]
			&& $over === []
			&& $behind === []
			&& $tight === []
			&& $room === [['content' => ['passwd']]];
	}
	
	/**
	 * RULE: the look raises no warning, notice or deprecation whatever
	 * php.ini holds as PHP's memory limit. A spelling PHP takes whole is read
	 * as PHP reads it; any other (a fraction, a trailing dot, another letter,
	 * a sign, a leading zero, nothing, a value past an integer) cannot be
	 * told, and the look then reads nothing. Falsify: read the limit with
	 * ini_parse_quantity() — on a server whose php.ini says 1.5G every
	 * watched request gets PHP's warning printed into its answer.
	 */
	public function theLookRaisesNothingWhateverTheLimitIsWritten(): bool
	{
		$raised = [];
		set_error_handler(static function(int $level, string $text) use (&$raised): bool
		{
			$raised[] = $text;
			
			return true;
		});
		$read = true;
		foreach(self::LIMITS as $written => $bytes)
		{
			$mine = Witness::limitOf((string)$written);
			$quiet = $raised === [];
			$php = ini_parse_quantity((string)$written);
			// what PHP's own reader raised is not the look's
			$whole = array_splice($raised, 0) === [];
			$read = $read && $quiet && $mine === $bytes && ($mine === null || ($whole && $mine === $php));
		}
		$looks = [];
		foreach(['1.5G', '268435456.0', '0x40000000', '1G', '-1'] as $written)
		{
			$witness = $this->witness(['f' => '../../etc/passwd'], $landed);
			ob_start(static fn(string $piece): string => '');
			echo self::PASSWD;
			$set = ini_set('memory_limit', $written) !== false;
			// what setting the limit raised is PHP's own
			array_splice($raised, 0);
			$witness->look();
			$quiet = array_splice($raised, 0) === [];
			ini_set('memory_limit', $this->memory);
			ob_end_clean();
			$witness->close();
			$looks[] = $set && $quiet ? $landed : null;
		}
		restore_error_handler();
		$source = (string)file_get_contents(implode(DIRECTORY_SEPARATOR, [dirname(__DIR__), 'src', 'Shield', 'Witness.php']));
		$seen = [['content' => ['passwd']]];
		
		return $read
			&& str_contains($source, 'ini_parse_quantity(') === false
			&& $looks === [[], [], [], $seen, $seen];
	}
	
	/**
	 * RULE: a witness changes nothing: each filter hands back the very value
	 * it was given, whatever its type, and a fetch another callback already
	 * answered is no fetch. After the shutdown the hooks still hand their
	 * values on and tell nothing, and the look reads nothing. Falsify:
	 * return the statement trimmed — the site runs another query.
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
		$values = [
			$witness->sawQuery(null) === null,
			$witness->sawQuery(['not', 'a statement']) === ['not', 'a statement'],
			$witness->sawQuery('  SELECT 1  ') === '  SELECT 1  ',
			$witness->sawFetch($answered, [], 'https://evil.test/') === $answered,
			$witness->sawFetch(false, [], ['no', 'url']) === false,
		];
		$quiet = $armed->spoke();
		$witness->close();
		ob_start();
		echo self::PASSWD;
		$witness->look();
		ob_end_clean();
		$after = [
			$witness->sawQuery("SELECT '" . self::SQL . "'") === "SELECT '" . self::SQL . "'",
			$witness->sawFetch(false, [], 'https://evil.test/') === false,
		];
		$witness->close();
		
		return in_array(false, $values, true) === false
			&& $quiet === false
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
	
	/** the priorities a request's Witness hooked its look at, taken away again */
	protected function looksOf(
		array $get,
	): array
	{
		wp_shim_reset();
		$adapter = $this->adapter();
		$adapter->judgeRequest($this->request($get), self::anonymous(), self::IP, 'wp-json');
		$looks = static fn(array $hook): bool => $hook[0] === 'shutdown'
			&& ($hook[1][0] ?? null) instanceof Witness
			&& ($hook[1][1] ?? '') === 'look';
		$hooked = array_filter($GLOBALS['wp']['hooked'], $looks);
		
		return array_values(array_column($hooked, 2));
	}
	
	/**
	 * A Witness of a request armed for these values, hooked as the adapter
	 * hooks it, whose reports' signs are kept in $landed
	 *
	 * @param list<array<string, mixed>>|null $landed
	 */
	protected function witness(
		array $get,
		?array &$landed,
	): Witness
	{
		$landed = [];
		$witness = new Witness($this->armed($get), static function(Armed $saw) use (&$landed): void
		{
			$landed[] = $saw->extra()['signs'];
		});
		$witness->watch();
		
		return $witness;
	}
	
	/**
	 * What a request's witness reported after the site, with one buffer of its
	 * own open, did $site, the look came and the request ended
	 *
	 * @return list<array<string, mixed>> the signs of each report
	 */
	protected function lookAt(
		array $get,
		callable $site,
	): array
	{
		$witness = $this->witness($get, $landed);
		ob_start(static fn(string $piece): string => '');
		$site();
		$witness->look();
		ob_end_clean();
		$witness->close();
		
		return $landed;
	}
	
	/**
	 * The output-buffer and flush functions the witness's source names
	 *
	 * @return list<string>
	 */
	protected static function outputCalls(): array
	{
		$file = implode(DIRECTORY_SEPARATOR, [dirname(__DIR__), 'src', 'Shield', 'Witness.php']);
		$calls = [];
		foreach(token_get_all((string)file_get_contents($file)) as $token)
		{
			// a name written with its namespace's backslash is one token of another kind
			$named = is_array($token) && in_array($token[0], self::NAME_TOKENS, true);
			$last = $named ? strrchr('\\' . $token[1], '\\') : '';
			$name = strtolower(ltrim((string)$last, '\\'));
			if(str_starts_with($name, 'ob_') || str_starts_with($name, 'output_') || $name === 'flush')
			{
				$calls[] = $name;
			}
		}
		
		return array_values(array_unique($calls));
	}
	
	/** the names a Witness is hooked on, in the order it hooked them */
	protected function witnessHooks(): array
	{
		$own = static fn(array $hook): bool => ($hook[1][0] ?? null) instanceof Witness;
		$hooked = array_filter($GLOBALS['wp']['hooked'], $own);
		
		return array_values(array_unique(array_column($hooked, 0)));
	}
	
	/** the Witness's callback on a hook, as WordPress would call it: its first, or the one to $method */
	protected function hook(
		string $name,
		?string $method = null,
	): callable
	{
		foreach($GLOBALS['wp']['handed'] as [$hook, $callback])
		{
			$inner = $callback->callback ?? $callback;
			$wanted = $method === null || ($inner[1] ?? '') === $method;
			if($hook === $name && $wanted && $this->isWitness($hook, $callback))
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
	
	/** the buffers a test opened are closed, their content handed on: all, or as many as given */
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

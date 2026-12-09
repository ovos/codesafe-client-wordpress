<?php
declare(strict_types=1);

namespace Tests;

use Closure;
use ErrorException;
use Ovos\Codesafe\Config;
use Ovos\Codesafe\Legacy;
use Ovos\Codesafe\Redactor;
use Ovos\Codesafe\Rollup;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Facts;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend as BasePrepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;
use Ovos\Test\Internal;
use ReflectionClass;
use ReflectionProperty;
use RuntimeException;
use Tests\Files\StoreProbe;
use Throwable;

use function apcu_enabled;
use function array_column;
use function array_diff;
use function array_diff_key;
use function array_fill;
use function array_intersect;
use function array_key_exists;
use function array_keys;
use function array_map;
use function array_slice;
use function array_unique;
use function array_values;
use function base64_encode;
use function basename;
use function chmod;
use function clearstatcache;
use function constant;
use function copy;
use function count;
use function dirname;
use function end;
use function escapeshellarg;
use function exec;
use function explode;
use function fclose;
use function file_get_contents;
use function file_put_contents;
use function fileinode;
use function filemtime;
use function filesize;
use function flock;
use function fopen;
use function function_exists;
use function getenv;
use function glob;
use function implode;
use function in_array;
use function intdiv;
use function is_array;
use function is_dir;
use function is_file;
use function is_int;
use function is_resource;
use function is_string;
use function json_decode;
use function json_encode;
use function md5;
use function microtime;
use function min;
use function mkdir;
use function preg_match;
use function preg_match_all;
use function preg_replace;
use function proc_close;
use function proc_open;
use function property_exists;
use function range;
use function rawurldecode;
use function realpath;
use function realpath_cache_size;
use function restore_error_handler;
use function rmdir;
use function scandir;
use function set_error_handler;
use function sha1;
use function sleep;
use function sort;
use function sprintf;
use function str_contains;
use function str_ends_with;
use function str_repeat;
use function str_replace;
use function str_starts_with;
use function stream_get_contents;
use function stream_wrapper_register;
use function stream_wrapper_unregister;
use function strlen;
use function strpos;
use function strtoupper;
use function substr;
use function substr_count;
use function symlink;
use function sys_get_temp_dir;
use function time;
use function touch;
use function trim;
use function uniqid;
use function unlink;
use function var_export;

use const DIRECTORY_SEPARATOR;
use const LOCK_EX;
use const LOCK_NB;
use const LOCK_UN;
use const PHP_BINARY;
use const PHP_OS_FAMILY;

// the kernel file holds Store, Ruleset and Verdict beside Kernel, so no
// class-per-file autoloader finds them: the layer's own require brings it
require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Adapter.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'store-probe.file.php';
// the WordPress the must-use stage asks whether it loads the plugin
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';

/**
 * The auto_prepend_file layer, without WordPress: a temp store directory holds
 * a ruleset (a proven UA rule, an observe URI rule) and a consent file; the
 * layer is driven through Prepend::judge() with fabricated request arrays.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class Prepend extends Test
{
	protected const string BOT = 'zz-prepend-bot/1.0';
	
	protected const string PROBE = '/wp-admin/admin-ajax.php?action=x&include=../../etc/passwd';
	
	/** a staged core copy as WP_Upgrader::unpack_package() leaves it, below the site root */
	protected const string STAGED = 'wp-content/upgrade/wordpress-7.1.3-a1b2c3/wordpress/wp-admin/setup-config.php';
	
	/** the ruleset's name the consent carries — drawn by writeConsent() when none is given */
	protected const string RULES_NAME = 'shield-abababababababababababab.json';
	
	/** the API key the ruleset is sealed under */
	protected const string KEY = 'harness-key';
	
	/** Kernel::sealKey(self::KEY): what the adapter writes into the consent, never the key itself */
	protected const string SEAL = '7c7a00e4abca682d0f5c8a4e2f46c29f036b9f508e73f10e47198eeb605b1099';
	
	protected const array ENFORCE = ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => '', 'content' => '', 'plugins' => '',
		'uploads' => [], 'uploads_guard' => true, 'entries' => false,
		'rules' => self::RULES_NAME, 'proxy_header' => '', 'proxies' => [], 'rest_prefix' => 'wp-json', 'seal' => self::SEAL, 'login_cookie' => ''];
	
	protected string $dir;
	
	#[Internal]
	public function prepare(): void
	{
		$this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-prepend-' . uniqid();
		mkdir($this->dir, 0700, true);
		
		$rules = [
			['id' => 7, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'ua', 'op' => 'contains', 'value' => 'zz-prepend-bot', 'ci' => true, 'mode' => 'proven', 'expires_at' => null],
			['id' => 8, 'origin' => 'finding', 'finding' => 'f', 'cve' => 'CVE-2099-0001', 'field' => 'uri', 'op' => 'regex', 'value' => '[?&]include=[^&]*\.\./', 'ci' => true, 'mode' => 'observe', 'expires_at' => null],
		];
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => $rules,
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		
		unset($GLOBALS[BasePrepend::STASH]);
		// what the layer keeps for one request starts over with each test, as with each request
		foreach(['seenWaited' => false, 'consentWaitedMs' => 0.0, 'unusable' => []] as $name => $value)
		{
			if(property_exists(BasePrepend::class, $name))
			{
				(new ReflectionProperty(BasePrepend::class, $name))->setValue(null, $value);
			}
		}
	}
	
	#[Internal]
	public function finalize(): void
	{
		unset($GLOBALS[BasePrepend::STASH]);
		
		$this->remove($this->dir);
	}
	
	public function withoutConsentFileTheLayerSaysNothing(): bool
	{
		return BasePrepend::judge($this->dir, $this->server(self::BOT)) === null;
	}
	
	public function consentIsWrittenOnceAndNotAgainWhileUnchanged(): bool
	{
		$written = BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$again = BasePrepend::writeConsent($this->dir, self::ENFORCE);
		
		return $written === true
			&& $again === false
			&& BasePrepend::consent($this->dir) === self::ENFORCE;
	}
	
	public function provenRuleUnderEnforceBlocksWithTheKernelsReport(): bool
	{
		$blocked = $this->blocked();
		
		return $blocked !== null
			&& $blocked['verdict']->outcome === Verdict::BLOCK
			&& (int)$blocked['verdict']->rule['id'] === 7
			&& ($blocked['report'][0] ?? '') === Verdict::KIND_BLOCK
			&& ($blocked['report'][2]['rule'] ?? 0) === 7
			&& str_contains((string)$blocked['report'][1], 'refused GET /wp-content/plugins/some-plugin/file.php');
	}
	
	public function observeRuleObservesAndReportsShieldObserve(): bool
	{
		$observed = $this->observed();
		
		return $observed !== null
			&& $observed['verdict']->outcome === Verdict::OBSERVE
			&& ($observed['report'][0] ?? '') === Verdict::KIND_OBSERVE;
	}
	
	public function plainRequestIsNothing(): bool
	{
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		
		return BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/')) === null;
	}
	
	/**
	 * RULE: a proven vpatch whose nonce this layer cannot check is left to the
	 * plugins_loaded adapter where WordPress loads — not judged here, so the
	 * adapter judges it with wp_verify_nonce — and observed here where no
	 * adapter will ever run (a direct hit on a plugin file); a request without
	 * the nonce is refused here, there is nothing to check. Falsify: settle
	 * the unanswered verdict as an observe — a junk nonce walks past the
	 * block on every page WordPress serves.
	 */
	public function anUnansweredVpatchIsLeftToTheAdapterWhereWordPressLoads(): bool
	{
		$rules = [['id' => 12, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null,
			'who' => 'anyone', 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_save'],
			['target' => 'query:_wpnonce', 'test' => 'nonce_invalid', 'value' => 'fx_save_settings']]]];
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => $rules,
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$root = $this->site();
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$request = fn(string $uri, string $script, array $get): array => [$this->server(self::BOT, $uri, $script), $get];
		[$page, $pageGet] = $request('/?action=fx_save&_wpnonce=abc123', $root . '/index.php', ['action' => 'fx_save', '_wpnonce' => 'abc123']);
		[$file, $fileGet] = $request('/wp-content/plugins/some-plugin/file.php?action=fx_save&_wpnonce=abc123', $root . '/wp-content/plugins/some-plugin/file.php',
			['action' => 'fx_save', '_wpnonce' => 'abc123']);
		[$bare, $bareGet] = $request('/?action=fx_save', $root . '/index.php', ['action' => 'fx_save']);
		$ran = null;
		$left = BasePrepend::judge($this->dir, $page, [], [], null, null, $ran, $pageGet);
		$leftRan = $ran;
		$observed = BasePrepend::judge($this->dir, $file, [], [], null, null, $ran, $fileGet);
		$refused = BasePrepend::judge($this->dir, $bare, [], [], null, null, $ran, $bareGet);
		
		return $left === null && $leftRan === false
			&& ($observed['verdict'] ?? null)?->outcome === Verdict::OBSERVE && $observed['verdict']->reason === Verdict::REASON_UNANSWERED
			&& ($refused['verdict'] ?? null)?->outcome === Verdict::BLOCK;
	}
	
	/**
	 * RULE: this layer finds a REST route after the site's own prefix, the one
	 * the consent carries — not after wp-json on a site that moved it.
	 * Falsify: build the facts without the prefix — a `rest` vpatch on a
	 * site with another prefix never holds before WordPress.
	 */
	public function aRestRouteIsFoundAfterTheSitesOwnPrefix(): bool
	{
		$rules = [['id' => 14, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null,
			'who' => 'anyone', 'conditions' => [['target' => 'rest', 'test' => 'prefix', 'value' => '/fx/v1/settings']]]];
		// kept as the site's pull keeps it, with WordPress's module
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => $rules,
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$root = $this->site();
		BasePrepend::writeConsent($this->dir, ['root' => $root, 'rest_prefix' => 'api'] + self::ENFORCE);
		$moved = BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/api/fx/v1/settings', $root . '/index.php'));
		$default = BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/wp-json/fx/v1/settings', $root . '/index.php'));
		
		return ($moved['verdict'] ?? null)?->outcome === Verdict::BLOCK && (int)$moved['verdict']->rule['id'] === 14
			&& $default === null;
	}
	
	/**
	 * RULE: this layer reads the request's path as the kernel reads
	 * REQUEST_URI (Facts::decodeUri()): an encoded `?` stays part of the
	 * path, in either case, so a vpatch on a script meets it behind
	 * `/x%3F/..` as the server runs it, while a raw `?` still starts the
	 * query; and the name a wp-login.php POST tries is counted where the
	 * path, decoded once, is the sign-in script. Falsify: decode the URI
	 * whole before cutting it — the vpatch is dodged with /x%3F/../<script>;
	 * read the login name off the raw path — /wp-login%2Ephp sprays
	 * passwords uncounted
	 */
	public function anEncodedQueryMarkStaysInThePath(): bool
	{
		$script = '/wp-content/plugins/some-plugin/file.php';
		$rules = [['id' => 15, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null,
			'who' => 'anyone', 'conditions' => [['target' => 'path', 'test' => 'suffix', 'value' => $script]]]];
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => $rules,
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$refused = array_map(fn(string $uri): bool => (BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', $uri))['verdict'] ?? null)?->outcome === Verdict::BLOCK,
			['/x%3F/..' . $script, '/x%3f/..' . $script, $script . '?next=%3F', '/x?/..' . $script]);
		
		return $refused === [true, true, true, false]
			&& BasePrepend::loginName(['REQUEST_URI' => '/wp-login%2Ephp?action=login'], ['log' => 'Anna']) === 'login:anna'
			&& BasePrepend::loginName(['REQUEST_URI' => '/wp-login.php%3F/../xmlrpc.php'], ['log' => 'anna']) === ''
			&& BasePrepend::isRest(['REQUEST_URI' => '/x%3F/wp-json/fx/v1/save'], [], [], 'wp-json');
	}
	
	/**
	 * RULE: this layer reads the path as the kernel reads REQUEST_URI, and
	 * beside a kernel older than this file — one without decodeUri(), which
	 * another plugin's php-library may load first — decoded once, as that
	 * kernel reads it, never a call that throws; a raw `#` ends it either
	 * way, as nginx ends it. Falsify: call decodeUri() whatever the kernel —
	 * beside an older one every request this layer judges throws
	 */
	public function thePathIsReadBesideAnOlderKernelToo(): bool
	{
		$older = new class
		{
			public static function decodeOnce(
				string $value,
			): string
			{
				return rawurldecode($value);
			}
		};
		
		return BasePrepend::pathOf(['REQUEST_URI' => '/x%3F/wp-json/a#b?c'], $older::class) === '/x?/wp-json/a'
			&& BasePrepend::pathOf(['REQUEST_URI' => '/x%3F/wp-json/a#b?c']) === '/x%3F/wp-json/a';
	}
	
	/**
	 * RULE: where the host hands no parsed query, this layer reads the one
	 * nginx hands PHP: from a raw `?` before any raw `#` to the next `#`.
	 * Falsify: parse all past the first `?` — /x?a=evil#y passes a vpatch on
	 * the `evil` PHP reads, and /x#?a=evil is refused for one it never sees
	 */
	public function theQueryIsReadAsTheServerHandsIt(): bool
	{
		$rules = [['id' => 16, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null,
			'who' => 'anyone', 'conditions' => [['target' => 'path', 'test' => 'prefix', 'value' => '/x'], ['target' => 'query:a', 'test' => 'equals', 'value' => 'evil']]]];
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => $rules,
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$refused = array_map(fn(string $uri): bool => (BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', $uri))['verdict'] ?? null)?->outcome === Verdict::BLOCK,
			['/x?a=evil#y', '/x#?a=evil', '/x?a=evil']);
		
		return $refused === [true, false, true];
	}
	
	/**
	 * RULE: the name a wp-login.php POST tries is counted where the script
	 * that runs is wp-login.php, as the kernel's scriptPath() reads it —
	 * /wp-login.php/x runs it with PATH_INFO on Apache, //wp-login.php and
	 * /wp-login.php#x run it too — in every reading of the path, a raw `#`
	 * read both ways (LiteSpeed runs wp-login.php for /x#/../wp-login.php,
	 * nginx /x), and the path resolved before it is decoded (Apache runs
	 * wp-login.php for /a.php/x%2Fy/../../wp-login.php), never where another
	 * script runs. Falsify: match the end of the path — a spray at
	 * /wp-login.php/x goes uncounted; read the path cut at the `#` alone — a
	 * spray at /x#/../wp-login.php goes uncounted on LiteSpeed; or decode
	 * before resolving alone — one at /a.php/x%2Fy/../../wp-login.php goes
	 * uncounted on Apache beside a kernel that cannot say the script
	 */
	public function aLoginNameIsReadOffTheScriptThatRuns(): bool
	{
		$name = static fn(string $uri): string => BasePrepend::loginName(['REQUEST_URI' => $uri], ['log' => 'Anna']);
		
		return $name('/wp-login.php/x') === 'login:anna' && $name('//wp-login.php') === 'login:anna' && $name('/wp-login.php#x') === 'login:anna'
			&& $name('/blog/wp-login.php/./x?a=1') === 'login:anna' && $name('/xmlrpc.php#/../wp-login.php') === 'login:anna'
			&& $name('/x#/../wp-login.php') === 'login:anna' && $name('/x#/../wp-login.php?a=1#/../../y') === 'login:anna'
			&& $name('/a.php/x%2Fy/../../wp-login.php') === 'login:anna' && $name('/a.php/x%2Fy/wp-login.php') === ''
			&& $name('/xmlrpc.php/wp-login.php') === '' && $name('/x?a=#/../wp-login.php') === '';
	}
	
	/**
	 * RULE: a blocking body match rule never lets a padded body pass unseen
	 * before WordPress, and each engine gives its own verdict. A form value
	 * of 400 KB, every byte a start of the pattern, its payload in the value
	 * after it, hides nothing: both engines read past it and refuse the
	 * payload as a match. A padding of the pattern's own literal (`aselect`,
	 * 140 KB) is one the interpreter cannot read through within the
	 * request's budget (REGEX_WHOLE_BUDGET_INTERPRETED): without the JIT the
	 * request is refused `unread` and its report says so, with no fragment —
	 * a blocking match rule refuses what it could not read whole (the
	 * kernel's REFUSE_UNREAD names UNREAD_MATCH); the JIT reads it whole and
	 * refuses the payload as a match. The payload alone is refused as a
	 * match on both.
	 * Falsify: call the part read clean — the literal's padding passes
	 * unseen without the JIT; or swap the engines' verdicts.
	 */
	public function aBodyTheRuleMayNotReadWholeNeverPassesUnseen(): bool
	{
		$rules = [['id' => 21, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'body', 'op' => 'regex', 'value' => '\w{0,1000}\sselect',
			'ci' => true, 'mode' => 'proven', 'expires_at' => null]];
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => $rules,
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$server = ['REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded'] + $this->server('Mozilla/5.0');
		$read = BasePrepend::judge($this->dir, $server, ['q' => 'union select']);
		// the payload in the value after a padding
		$post = static fn(string $pad): array => ['pad' => $pad, 'q' => 'union select'];
		// every byte a start of the pattern
		$padded = BasePrepend::judge($this->dir, $server, $post(str_repeat('a', 400000)));
		// every seventh byte the pattern's literal: past what the request's regex budget reads without the JIT
		$dense = BasePrepend::judge($this->dir, $server, $post(str_repeat('aselect', 20000)));
		// the request's one report, by rule 21
		$reported = static fn(?array $judged): array => count($judged['reports'] ?? []) === 1
			? $judged['reports'][0]
			: [null, '', []];
		// refused as a match on the payload
		$matched = static fn(?array $judged): bool => ($judged['verdict'] ?? null)?->outcome === Verdict::BLOCK
			&& $judged['verdict']->reason === ''
			&& $reported($judged)[0] === Verdict::KIND_BLOCK
			&& ($reported($judged)[2]['matched'] ?? null) === 'union select';
		// refused `unread`, the report saying so with no fragment
		$unread = static fn(?array $judged): bool => ($judged['verdict'] ?? null)?->outcome === Verdict::BLOCK
			&& $judged['verdict']->reason === Verdict::REASON_UNREAD
			&& $reported($judged)[0] === Verdict::KIND_BLOCK
			&& ($reported($judged)[2]['reason'] ?? null) === Verdict::REASON_UNREAD
			&& ($reported($judged)[2]['matched'] ?? null) === '';
		
		return ($read['verdict'] ?? null)?->outcome === Verdict::BLOCK
			&& $read['verdict']->reason !== Verdict::REASON_UNREAD
			&& $matched($padded)
			&& (Facts::jit() ? $matched($dense) : $unread($dense))
			&& ($reported($padded)[2]['rule'] ?? null) === 21
			&& ($reported($dense)[2]['rule'] ?? null) === 21;
	}
	
	/**
	 * RULE: the name is counted where a Windows host runs wp-login.php,
	 * every reading as the kernel's path readings take it
	 * (Facts::routedPaths()): `\` a `/`, a segment's trailing dots and
	 * spaces and `::$DATA` gone, any case — never for a file whose name only
	 * begins so; beside a kernel without those readings the path as read.
	 * Falsify: read the path alone — a spray at /wp-login.php. goes
	 * uncounted where Windows runs it; compare with case — one at
	 * /WP-Login.php does.
	 */
	public function aLoginNameIsReadAsWindowsRunsTheScript(): bool
	{
		$name = static fn(string $uri, string $facts = Facts::class): string => BasePrepend::loginName(['REQUEST_URI' => $uri], ['log' => 'Anna'], $facts);
		$older = new class
		{
			public static function decodeOnce(
				string $value,
			): string
			{
				return rawurldecode($value);
			}
			
			public static function normalPath(
				string $path,
			): string
			{
				return Facts::normalPath($path);
			}
		};
		$counted = array_map($name, ['/wp-login.php.', '/wp-login.php%20', '/wp-login.php::$DATA', '/blog\\wp-login.php', '/WP-Login.php', '/wp-login.php./x']);
		
		return $counted === array_fill(0, 6, 'login:anna') && $name('/wp-login.php.bak') === '' && $name('/wp-login.phpx') === ''
			&& $name('/wp-login.php.', $older::class) === '';
	}
	
	/**
	 * RULE: the script the server says runs (SCRIPT_NAME, where
	 * SCRIPT_FILENAME agrees, as the kernel's serverScriptOf() reads it)
	 * counts beside the readings of the path, and so does every reading for
	 * a REST request (isRest()); beside a kernel older than this file — one
	 * without decodeUri() or serverScriptOf(), which another plugin's
	 * php-library may load first — the path is read decoded once and the
	 * server's script is unknown, never a call that throws. Falsify: leave
	 * the server's script unread — a spray at a wp-login.php the URI does not
	 * name goes uncounted; call serverScriptOf() whatever the kernel — beside
	 * an older one every POST with a `log` field throws
	 */
	public function aLoginNameIsReadOffTheServersScriptToo(): bool
	{
		$older = new class
		{
			public static function decodeOnce(
				string $value,
			): string
			{
				return rawurldecode($value);
			}
			
			public static function normalPath(
				string $path,
			): string
			{
				return Facts::normalPath($path);
			}
		};
		$ran = ['REQUEST_URI' => '/x', 'SCRIPT_NAME' => '/wp-login.php', 'SCRIPT_FILENAME' => '/var/www/html/wp-login.php'];
		
		return BasePrepend::loginName($ran, ['log' => 'Anna']) === 'login:anna'
			&& BasePrepend::loginName(['SCRIPT_FILENAME' => '/var/www/html/index.php'] + $ran, ['log' => 'Anna']) === ''
			&& BasePrepend::loginName($ran, ['log' => 'Anna'], $older::class) === ''
			&& BasePrepend::loginName(['REQUEST_URI' => '/x#/../wp-login.php'], ['log' => 'Anna'], $older::class) === 'login:anna'
			&& BasePrepend::loginName(['REQUEST_URI' => '/wp-login%2Ephp'], ['log' => 'Anna'], $older::class) === 'login:anna'
			&& BasePrepend::loginName(['REQUEST_URI' => '/x#/../wp-login%2Ephp'], ['log' => 'Anna'], $older::class) === 'login:anna'
			&& BasePrepend::loginName(['REQUEST_URI' => '/a.php/x%2Fy/../../wp-login.php'], ['log' => 'Anna'], $older::class) === 'login:anna'
			&& BasePrepend::isRest(['REQUEST_URI' => '/x#/../wp-json/fx/v1/save'], [], [], 'wp-json')
			&& BasePrepend::isRest(['REQUEST_URI' => '/x#/../wp-json/fx/v1/save'], [], [], 'wp-json', $older::class)
			&& BasePrepend::isRest(['REQUEST_URI' => '/x?a=#/../wp-json/fx/v1/save'], [], [], 'wp-json') === false;
	}
	
	/**
	 * RULE: this layer hands the kernel the script the server runs
	 * (SCRIPT_NAME, where SCRIPT_FILENAME agrees), so a listed address passes
	 * only through the sign-in page that runs: /zz/wp-login.php, which Apache
	 * runs as index.php on a site without it, is refused, the real one
	 * passes. Falsify: leave SCRIPT_NAME unread — a listed address reaches
	 * index.php behind any /<folder>/wp-login.php
	 */
	public function aListedAddressPassesOnlyTheSignInPageThatRuns(): bool
	{
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => [],
			'threats' => ['mode' => 'block', 'pass' => ['/wp-login.php'], 'addresses' => ['203.0.113.9']],
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$judged = fn(string $uri, string $script): ?string => (BasePrepend::judge($this->dir,
			['SCRIPT_NAME' => $script, 'SCRIPT_FILENAME' => '/srv/www' . $script] + $this->server('Mozilla/5.0', $uri))['verdict'] ?? null)?->outcome;
		
		return $judged('/zz/wp-login.php', '/index.php') === Verdict::BLOCK && $judged('/wp-login.php', '/wp-login.php') === null;
	}
	
	/**
	 * RULE: this layer hands a standing caller only to a kernel and module
	 * that read one — Facts::stood() and the module's behindSignIn() — so a
	 * copy older than this file, mid-upgrade, judges as it reads. Falsify:
	 * hand any kernel the argument — an older fromServer() throws, and the
	 * request goes unjudged before WordPress.
	 */
	public function aStandingCallerIsHandedOnlyToAKernelThatReadsIt(): bool
	{
		$older = new class
		{
			public static function fromServer(): void
			{
			}
		};
		$module = new class
		{
			public function behindSignIn(): bool
			{
				return false;
			}
		};
		
		return BasePrepend::stands() && BasePrepend::stands($older::class, $module::class) === false && BasePrepend::stands(Facts::class, $older::class) === false
			&& BasePrepend::stands(Facts::class, $module::class);
	}
	
	/**
	 * RULE: where WordPress loads, a caller it tells only later — a REST
	 * request with a token (Bearer) — is unknown here: a rule for anonymous
	 * callers on its REST handler waits for the adapter, unjudged, while a
	 * rule for anyone still blocks before WordPress. An XML-RPC call is no one
	 * until a method signs its caller in: a rule for anonymous callers that
	 * names no method refuses it here, before any plugin's code. Falsify:
	 * judge the token request as anonymous — a JWT integration is refused
	 * before its plugin signs it in; or leave the XML-RPC call unknown — its
	 * init hooks run before anything refuses it.
	 */
	public function aTokenOrAnXmlRpcCallerIsLeftToTheAdapter(): bool
	{
		$rule = static fn(int $id, string $who, array $condition): array => ['id' => $id, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '',
			'mode' => 'proven', 'expires_at' => null, 'who' => $who, 'conditions' => [$condition]];
		$write = function(array ...$rules): void
		{
			// kept as the site's pull keeps them, with WordPress's module
			(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
				'contract' => 1,
				'dialect' => 're2-2026',
				'project' => 'harness',
				'rules' => $rules,
			], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		};
		$root = $this->site();
		file_put_contents($root . '/xmlrpc.php', "<?php\n");
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$token = ['HTTP_AUTHORIZATION' => 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.x'] + $this->server('Mozilla/5.0', '/wp-json/fx/v1/save', $root . '/index.php');
		$xmlrpc = $this->server('Mozilla/5.0', '/xmlrpc.php', $root . '/xmlrpc.php');
		
		$write($rule(31, 'anonymous', ['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save']),
			$rule(32, 'anonymous', ['target' => 'path', 'test' => 'suffix', 'value' => '/xmlrpc.php']));
		$ran = null;
		$leftToken = BasePrepend::judge($this->dir, $token, [], [], null, null, $ran);
		$tokenRan = $ran;
		$refusedXmlrpc = BasePrepend::judge($this->dir, $xmlrpc, [], [], null, null, $ran);
		$xmlrpcRan = $ran;
		// the same request with no token is the anonymous caller it is
		$anonymous = BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/wp-json/fx/v1/save', $root . '/index.php'));
		$write($rule(33, 'anyone', ['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save']));
		$anyone = BasePrepend::judge($this->dir, $token);
		
		return $leftToken === null && $tokenRan === false && $xmlrpcRan === true
			&& ($refusedXmlrpc['verdict'] ?? null)?->isBlock() === true && (int)$refusedXmlrpc['verdict']->rule['id'] === 32
			&& ($anonymous['verdict'] ?? null)?->isBlock() === true
			&& ($anyone['verdict'] ?? null)?->isBlock() === true && (int)$anyone['verdict']->rule['id'] === 33;
	}
	
	/**
	 * RULE: a token another plugin may sign in at determine_current_user
	 * makes the caller unknown wherever WordPress loads, on the front page
	 * and admin-ajax as on REST: a rule for anonymous callers waits for the
	 * adapter, which reads the caller WordPress holds at plugins_loaded,
	 * before any init code; a rule for anyone still refuses here, and a
	 * direct hit on a plugin's file, where no WordPress signs anyone in, is
	 * judged whole. Falsify: judge the token as no one off REST — a caller
	 * the plugin signs in is refused before WordPress could name them.
	 */
	public function aTokenIsLeftToTheAdapterWhereverWordPressLoads(): bool
	{
		$rule = static fn(int $id, string $who): array => ['id' => $id, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '',
			'mode' => 'proven', 'expires_at' => null, 'who' => $who, 'conditions' => [['target' => 'request:fx_hook', 'test' => 'equals', 'value' => 'evil']]];
		$write = function(array $rule): void
		{
			(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
				'contract' => 1,
				'dialect' => 're2-2026',
				'project' => 'harness',
				'rules' => [$rule],
			], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		};
		$root = $this->site();
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$token = ['HTTP_AUTHORIZATION' => 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.x'];
		$query = ['fx_hook' => 'evil'];
		$ran = null;
		$judged = function(array $server) use (&$ran, $query): ?array
		{
			return BasePrepend::judge($this->dir, $server, [], [], null, null, $ran, $query, [], null, $query);
		};
		$front = $token + $this->server('Mozilla/5.0', '/?fx_hook=evil', $root . '/index.php');
		$ajax = $token + $this->server('Mozilla/5.0', '/wp-admin/admin-ajax.php?fx_hook=evil', $root . '/wp-admin/admin-ajax.php');
		$file = $token + $this->server('Mozilla/5.0', '/wp-content/plugins/some-plugin/file.php?fx_hook=evil', $root . '/wp-content/plugins/some-plugin/file.php');
		
		$write($rule(34, 'anonymous'));
		$leftFront = $judged($front);
		$frontRan = $ran;
		$leftAjax = $judged($ajax);
		$ajaxRan = $ran;
		$direct = $judged($file);
		// the same page with no token is the anonymous caller it is
		$anonymous = $judged($this->server('Mozilla/5.0', '/?fx_hook=evil', $root . '/index.php'));
		$write($rule(35, 'anyone'));
		$anyone = $judged($front);
		
		return $leftFront === null && $frontRan === false && $leftAjax === null && $ajaxRan === false
			&& ($direct['verdict'] ?? null)?->isBlock() === true && (int)$direct['verdict']->rule['id'] === 34
			&& ($anonymous['verdict'] ?? null)?->isBlock() === true
			&& ($anyone['verdict'] ?? null)?->isBlock() === true && (int)$anyone['verdict']->rule['id'] === 35;
	}
	
	/**
	 * RULE: a listed address sending a token, on a page WordPress loads, is
	 * left to the adapter, which refuses it unless WordPress has signed the
	 * token's user in by plugins_loaded; without a token, or on a file
	 * WordPress never loads, the address is refused here. Falsify: judge the
	 * token as no one here — a listed address's signed-in integration is
	 * refused before WordPress could name its user.
	 */
	public function aListedAddressWithATokenIsLeftToTheAdapter(): bool
	{
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => [],
			'threats' => ['mode' => 'block', 'pass' => ['/wp-login.php'], 'addresses' => ['203.0.113.9']],
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$root = $this->site();
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$token = ['HTTP_AUTHORIZATION' => 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.x'];
		$front = BasePrepend::judge($this->dir, $token + $this->server('Mozilla/5.0', '/', $root . '/index.php'));
		$file = BasePrepend::judge($this->dir, $token + $this->server('Mozilla/5.0', '/wp-content/plugins/some-plugin/file.php', $root . '/wp-content/plugins/some-plugin/file.php'));
		$plain = BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/', $root . '/index.php'));
		
		return $front === null && ($file['verdict'] ?? null)?->isBlock() === true && (int)$file['verdict']->rule['id'] === 0
			&& ($plain['verdict'] ?? null)?->isBlock() === true && (int)$plain['verdict']->rule['id'] === 0;
	}
	
	/**
	 * RULE: a token waits for the adapter only where one will run, and only a
	 * token. Told no adapter will run, the early layer judges a token as no
	 * one, before WordPress and at the must-use stage: rule 36 for anonymous
	 * callers refuses it. Told nothing, the prepend asks the plugin's own
	 * files, which are there, and leaves the token; the must-use stage also
	 * asks whether WordPress loads the plugin: active for the site or for the
	 * network leaves it, switched off refuses it, an option that throws
	 * leaves it. On a network only the main site has an adapter: on another
	 * site the must-use stage refuses a network-active plugin's token, which
	 * the prepend, before WordPress, cannot tell and leaves, its consent
	 * naming no must-use directory. A token left is
	 * said so, for the must-use stage to ask again; a refusal is not. A login
	 * cookie and Basic credentials on REST wait in every one of these states.
	 * Falsify: ask whether an adapter runs for the cookie too — an editor
	 * signed in while the plugin updates is refused as no one; read
	 * network-active as an adapter on every site — a token on a subsite skips
	 * every rule that asks who calls.
	 */
	public function aTokenIsNoOneWhereNoAdapterWillRun(): bool
	{
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => [['id' => 36, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null,
				'who' => 'anonymous', 'conditions' => [['target' => 'request:fx_hook', 'test' => 'equals', 'value' => 'evil']]]],
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$root = $this->site();
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$query = ['fx_hook' => 'evil'];
		$token = ['HTTP_AUTHORIZATION' => 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.x'] + $this->server('Mozilla/5.0', '/?fx_hook=evil', $root . '/index.php');
		$basic = ['HTTP_AUTHORIZATION' => 'Basic ' . base64_encode('x:y')] + $this->server('Mozilla/5.0', '/wp-json/fx/v1/save?fx_hook=evil', $root . '/index.php');
		$cookie = ['wordpress_logged_in_x' => '1'];
		// one judgement, before WordPress ($wordpress null) or at the must-use stage (true): [refused by rule 36, left for a token]
		$judged = function(array $server, ?bool $wordpress, ?bool $adapter, array $cookies = []) use ($query): array
		{
			$ran = null;
			$left = null;
			$waits = null;
			$verdict = BasePrepend::judge($this->dir, $server, [], $cookies, null, null, $ran, $query, [], $wordpress, $query, null, $left, $adapter, $waits);
			
			return [($verdict['verdict'] ?? null)?->isBlock() === true && (int)$verdict['verdict']->rule['id'] === 36, $waits];
		};
		// the token, the cookie and Basic credentials in one state
		$state = static fn(?bool $wordpress, ?bool $adapter): array => [$judged($token, $wordpress, $adapter), $judged($token, $wordpress, $adapter, $cookie),
			$judged($basic, $wordpress, $adapter)];
		$refused = [[true, false], [false, false], [false, false]];
		$left = [[false, true], [false, false], [false, false]];
		$saved = $GLOBALS['wp'];
		try
		{
			$told = [$state(null, false), $state(true, false), $state(null, true), $state(true, true)];
			$asked = [$state(null, null)];
			$GLOBALS['wp']['options']['active_plugins'] = ['akismet/akismet.php', 'ovos-codesafe/' . BasePrepend::MAIN_FILE];
			$asked[] = $state(true, null);
			$GLOBALS['wp']['options']['active_plugins'] = ['akismet/akismet.php'];
			$asked[] = $state(true, null);
			$GLOBALS['wp']['multisite'] = true;
			$GLOBALS['wp']['site_options']['active_sitewide_plugins'] = ['ovos-codesafe/' . BasePrepend::MAIN_FILE => time()];
			$asked[] = $state(true, null);
			// a network's other site: the must-use stage, then the prepend
			$GLOBALS['wp']['main_site'] = false;
			$asked[] = $state(true, null);
			$asked[] = $state(null, null);
			$GLOBALS['wp']['main_site'] = true;
			$GLOBALS['wp']['multisite'] = false;
			$GLOBALS['wp']['filters']['option_active_plugins'] = [static fn(): never => throw new RuntimeException('unreadable')];
			$asked[] = $state(true, null);
		}
		finally
		{
			$GLOBALS['wp'] = $saved;
		}
		
		return $told === [$refused, $refused, $left, $left] && $asked === [$left, $left, $refused, $left, $refused, $left, $left];
	}
	
	/**
	 * RULE: before WordPress nothing tells which site of a network a request
	 * is for, and only the main site has an adapter: a token waits there only
	 * where the must-use stage runs next and can tell. The consent names the
	 * network's must-use directory. With the plugin's must-use file in it the
	 * token is left and said so, the main site and another alike; without
	 * it, with another plugin's file by that name, or with one that loads
	 * another copy of this layer, rule 36 for anonymous callers refuses the
	 * token here, on every site. A consent without the field, a single
	 * site's or one an older version wrote, leaves the token as before, and
	 * so does a check that throws. A login cookie and Basic credentials on
	 * REST wait in every one of these states. Falsify: leave the token on a
	 * network whatever the must-use file — where it cannot be written, a
	 * token on a site with no adapter skips every rule that asks who calls.
	 */
	public function aTokenBeforeWordPressOnANetworkWaitsOnlyForTheMustUseStage(): bool
	{
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => [['id' => 36, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null,
				'who' => 'anonymous', 'conditions' => [['target' => 'request:fx_hook', 'test' => 'equals', 'value' => 'evil']]]],
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$root = $this->site();
		$mu = $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins';
		$file = $mu . DIRECTORY_SEPARATOR . BasePrepend::MU_PLUGIN;
		$network = ['root' => $root, 'network_mu' => $mu] + self::ENFORCE;
		$query = ['fx_hook' => 'evil'];
		$token = ['HTTP_AUTHORIZATION' => 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.x'] + $this->server('Mozilla/5.0', '/?fx_hook=evil', $root . '/index.php');
		$basic = ['HTTP_AUTHORIZATION' => 'Basic ' . base64_encode('x:y')] + $this->server('Mozilla/5.0', '/wp-json/fx/v1/save?fx_hook=evil', $root . '/index.php');
		$cookie = ['wordpress_logged_in_x' => '1'];
		// one judgement before WordPress: [refused by rule 36, left for a token]
		$judged = function(array $server, array $cookies = []) use ($query): array
		{
			$ran = null;
			$left = null;
			$waits = null;
			$verdict = BasePrepend::judge($this->dir, $server, [], $cookies, null, null, $ran, $query, [], null, $query, null, $left, null, $waits);
			
			return [($verdict['verdict'] ?? null)?->isBlock() === true && (int)$verdict['verdict']->rule['id'] === 36, $waits];
		};
		// the token, the cookie and Basic credentials in one state
		$state = static fn(): array => [$judged($token), $judged($token, $cookie), $judged($basic)];
		$refused = [[true, false], [false, false], [false, false]];
		$left = [[false, true], [false, false], [false, false]];
		$saved = $GLOBALS['wp'];
		$registered = @stream_wrapper_register(StoreProbe::SCHEME, StoreProbe::class);
		try
		{
			$GLOBALS['wp']['multisite'] = true;
			BasePrepend::writeConsent($this->dir, $network);
			BasePrepend::ensureMuPlugin($this->dir, $mu);
			// in place, then the same on another site: before WordPress the site is not asked
			$seen = [$state()];
			$GLOBALS['wp']['main_site'] = false;
			$seen[] = $state();
			// not in place, as where its directory cannot be written
			unlink($file);
			$seen[] = $state();
			$GLOBALS['wp']['main_site'] = true;
			$seen[] = $state();
			// another plugin's file by that name, then the plugin's file loading another copy of this layer
			file_put_contents($file, "<?php\n// another plugin's own file by this name\n");
			$seen[] = $state();
			file_put_contents($file, BasePrepend::muPluginText('/elsewhere/ovos-codesafe/src/Shield/Prepend.php', var_export($this->dir, true)));
			$seen[] = $state();
			// a consent without the field: a single site's, or one an older version wrote
			BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
			$seen[] = $state();
			// the check throws, as a stream layer of the host may
			BasePrepend::writeConsent($this->dir, ['network_mu' => StoreProbe::SCHEME . '://' . $mu] + $network);
			StoreProbe::$throws = BasePrepend::MU_PLUGIN;
			$seen[] = $state();
		}
		finally
		{
			StoreProbe::$throws = '';
			if($registered)
			{
				stream_wrapper_unregister(StoreProbe::SCHEME);
			}
			$GLOBALS['wp'] = $saved;
		}
		
		return $seen === [$left, $left, $refused, $refused, $refused, $refused, $left, $left];
	}
	
	/**
	 * RULE: the plugin's adapter runs where its main file and its Adapter.php
	 * are both there, measured from the plugin's directory, and, asked inside
	 * WordPress, where WordPress loads the plugin: listed active for the site
	 * under whatever directory name, or for the whole network; a plugin whose
	 * file only ends in the same letters is another. On a network only the
	 * main site has an adapter, active for the network or for the site alone,
	 * as Config tells where the plugin builds one. An option that throws
	 * throws, which the layer reads as an adapter that runs. Falsify: ask for
	 * Adapter.php alone — while an update has taken the main file away the
	 * early layer still leaves a token to an adapter that never runs; read
	 * network-active as an adapter on every site — a subsite has none.
	 */
	public function theAdapterRunsWhereItsFilesAreAndWordPressLoadsThePlugin(): bool
	{
		$plugin = $this->dir . DIRECTORY_SEPARATOR . 'plugin';
		$main = $plugin . DIRECTORY_SEPARATOR . BasePrepend::MAIN_FILE;
		$adapter = $plugin . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Adapter.php';
		mkdir(dirname($adapter), 0700, true);
		file_put_contents($main, "<?php\n");
		file_put_contents($adapter, "<?php\n");
		$both = static fn(): array => [BasePrepend::adapterRuns(false, $plugin), BasePrepend::adapterRuns(true, $plugin)];
		$saved = $GLOBALS['wp'];
		try
		{
			$files = BasePrepend::adapterRuns(false, $plugin);
			$none = BasePrepend::adapterRuns(true, $plugin);
			// a directory of another name, as a link may give it
			$GLOBALS['wp']['options']['active_plugins'] = ['akismet/akismet.php', 'codesafe-link/' . BasePrepend::MAIN_FILE];
			$active = BasePrepend::adapterRuns(true, $plugin);
			$GLOBALS['wp']['options']['active_plugins'] = ['akismet/akismet.php', 'other/not-' . BasePrepend::MAIN_FILE];
			$lookalike = BasePrepend::adapterRuns(true, $plugin);
			$GLOBALS['wp']['multisite'] = true;
			$GLOBALS['wp']['site_options']['active_sitewide_plugins'] = ['akismet/akismet.php' => time()];
			$otherNetwork = BasePrepend::adapterRuns(true, $plugin);
			$GLOBALS['wp']['site_options']['active_sitewide_plugins']['ovos-codesafe/' . BasePrepend::MAIN_FILE] = time();
			$network = BasePrepend::adapterRuns(true, $plugin);
			// a network's other site, the plugin active for the network, then for that site as well
			$GLOBALS['wp']['main_site'] = false;
			$subsite = BasePrepend::adapterRuns(true, $plugin);
			$GLOBALS['wp']['options']['active_plugins'] = ['ovos-codesafe/' . BasePrepend::MAIN_FILE];
			$subsiteActive = BasePrepend::adapterRuns(true, $plugin);
			// the answer is Config's, where the plugin builds its adapter: a single site, a network's main site, another site
			$agrees = [];
			foreach([[false, true], [true, true], [true, false]] as [$isNetwork, $isMain])
			{
				$GLOBALS['wp']['multisite'] = $isNetwork;
				$GLOBALS['wp']['main_site'] = $isMain;
				$agrees[] = BasePrepend::adapterRuns(true, $plugin) === (new Config())->ownsSharedStore();
			}
			$GLOBALS['wp']['main_site'] = true;
			$GLOBALS['wp']['multisite'] = true;
			unlink($adapter);
			$noAdapter = $both();
			file_put_contents($adapter, "<?php\n");
			unlink($main);
			$noMain = $both();
			file_put_contents($main, "<?php\n");
			$GLOBALS['wp']['multisite'] = false;
			$GLOBALS['wp']['options']['active_plugins'] = ['ovos-codesafe/' . BasePrepend::MAIN_FILE];
			$GLOBALS['wp']['filters']['option_active_plugins'] = [static fn(): never => throw new RuntimeException('unreadable')];
			try
			{
				BasePrepend::adapterRuns(true, $plugin);
				$threw = false;
			}
			catch(RuntimeException)
			{
				$threw = true;
			}
		}
		finally
		{
			$GLOBALS['wp'] = $saved;
		}
		
		// this plugin's own files, where the layer measures them
		return $files && $none === false && $active && $lookalike === false && $otherNetwork === false && $network
			&& $subsite === false && $subsiteActive === false && $agrees === [true, true, true]
			&& $noAdapter === [false, false] && $noMain === [false, false] && $threw && BasePrepend::adapterRuns(false);
	}
	
	/**
	 * RULE: the mu-plugin stage runs inside WordPress, so what a signed-in
	 * request's verdict waits on is the adapter's there whatever the script —
	 * a file outside the stored root, as on a WordPress-in-a-subdirectory
	 * install or a wp-load.php include — while the prepend layer, before
	 * WordPress, judges such a script itself. Falsify: tell it by the script
	 * in the mu-plugin stage too — a signed-in editor on a subdirectory
	 * install is judged anonymous.
	 */
	public function theMuPluginStageIsInsideWordPress(): bool
	{
		$root = $this->site();
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$cookie = ['wordpress_logged_in_abc123' => 'x'];
		// rule 8 observes it: nothing this layer refuses whoever asks
		$outside = $this->server('Mozilla/5.0', '/x.php?include=../../etc/passwd', $this->dir . '/outside.php');
		
		return BasePrepend::judge($this->dir, $outside, [], $cookie) !== null
			&& BasePrepend::judge($this->dir, $outside, [], $cookie, null, null, $ran, null, [], true) === null;
	}
	
	/**
	 * What a signed-in request to a file WordPress runs through observes is
	 * the plugins_loaded judge's, not this layer's, which reports it with the
	 * user — WordPress's test cookie is not a login
	 */
	public function loginCookieDefersToPluginsLoadedWhereWordPressRuns(): bool
	{
		$root = $this->site();
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$cookie = ['wordpress_logged_in_abc123' => 'x'];
		$probe = '?include=../../etc/passwd';
		
		return BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/' . $probe, $root . '/index.php'), [], $cookie) === null
			&& BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/wp-admin/admin-ajax.php' . $probe, $root . '/wp-admin/admin-ajax.php'), [], $cookie) === null
			&& BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/wp-admin/network/sites.php' . $probe, $root . '/wp-admin/network/sites.php'), [], $cookie) === null
			&& BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/' . $probe, $root . '/index.php'), [], ['wordpress_test_cookie' => 'WP Cookie check']) !== null;
	}
	
	/**
	 * RULE: a login cookie, or Basic credentials on a REST request, is a NAME
	 * anyone can send, and WordPress's mu-plugins, drop-ins and plugin files
	 * run before plugins_loaded: this layer still refuses what holds
	 * whoever asks — a match rule, a vpatch for anyone — judging the caller
	 * as one it cannot tell, and leaves to the adapter what waits on who (a
	 * vpatch for anonymous callers) unjudged, a rate rule uncounted. Falsify:
	 * step aside for the cookie — `Cookie: wordpress_logged_in_x=1` walks a
	 * blocked exploit past this layer to code that runs before the adapter.
	 */
	public function aLoginCookieOrBasicCredentialsSkipNoBlockForAnyone(): bool
	{
		$rules = [
			['id' => 7, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'ua', 'op' => 'contains', 'value' => 'zz-prepend-bot', 'ci' => true, 'mode' => 'proven', 'expires_at' => null],
			['id' => 41, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null,
				'who' => 'anonymous', 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_save']]],
			['id' => 42, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'uri', 'op' => 'prefix', 'value' => '/shop/', 'ci' => true,
				'mode' => 'proven', 'expires_at' => null, 'kind' => 'rate', 'rate' => ['key' => 'ip', 'limit' => 1, 'window' => 60]],
		];
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => $rules,
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$root = $this->site();
		$apcu = function_exists('apcu_enabled') && apcu_enabled();
		BasePrepend::writeConsent($this->dir, ['root' => $root, 'prefix' => 'tests:prepend-deferred:' . uniqid()] + self::ENFORCE);
		$cookie = ['wordpress_logged_in_x' => '1'];
		$basic = ['HTTP_AUTHORIZATION' => 'Basic ' . base64_encode('x:y')];
		$ran = null;
		$bot = BasePrepend::judge($this->dir, $this->server(self::BOT, '/', $root . '/index.php'), [], $cookie, null, null, $ran);
		$botRan = $ran;
		$rest = BasePrepend::judge($this->dir, $basic + $this->server(self::BOT, '/wp-json/fx/v1/save', $root . '/index.php'));
		$anonymous = BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/?action=fx_save', $root . '/index.php'), [], $cookie, null, null, $ran);
		$anonymousRan = $ran;
		// the same request without the cookie is the anonymous caller it is
		$plain = BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/?action=fx_save', $root . '/index.php'));
		// two requests the adapter judges again count nothing here: the first one judged here is the rule's first
		$shop = fn(array $cookies): ?array => BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/shop/', $root . '/index.php'), [], $cookies);
		$deferred = [$shop($cookie), $shop($cookie)];
		$counted = [$shop([]), $shop([])];
		
		return ($bot['verdict'] ?? null)?->isBlock() === true && (int)$bot['verdict']->rule['id'] === 7 && $botRan === true
			&& ($rest['verdict'] ?? null)?->isBlock() === true
			&& $anonymous === null && $anonymousRan === false
			&& ($plain['verdict'] ?? null)?->isBlock() === true && (int)$plain['verdict']->rule['id'] === 41
			&& $deferred === [null, null]
			&& ($apcu === false || ($counted[0] === null && ($counted[1]['verdict'] ?? null)?->status() === 429));
	}
	
	/**
	 * RULE: past the ceiling this layer still refuses what a blocking rule
	 * matches, and lets pass what a rule that only observes matched — a site
	 * cut off from codesafe keeps its virtual patches before WordPress too —
	 * and the report says the ruleset is stale. Falsify: pass past the
	 * ceiling — a day without codesafe walks every exploit past the earliest
	 * layer.
	 */
	public function pastTheCeilingABlockingRuleStillRefuses(): bool
	{
		$rules = [
			['id' => 7, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'ua', 'op' => 'contains', 'value' => 'zz-prepend-bot', 'ci' => true, 'mode' => 'proven', 'expires_at' => null],
			['id' => 8, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'uri', 'op' => 'contains', 'value' => 'zz-observed', 'ci' => true, 'mode' => 'observe', 'expires_at' => null],
		];
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => $rules,
		], time() - Kernel::CEILING - 60, platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$root = $this->site();
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$bot = BasePrepend::judge($this->dir, $this->server(self::BOT, '/', $root . '/index.php'));
		$observed = BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/zz-observed', $root . '/index.php'));
		
		return ($bot['verdict'] ?? null)?->isBlock() === true && (int)$bot['verdict']->rule['id'] === 7
			&& ($bot['report'][2]['tags'] ?? null) === ['stale'] && $observed === null;
	}
	
	/**
	 * M12: a login cookie's NAME is anyone's to send, and on a file WordPress
	 * never loads for no adapter will judge — so this layer does: a plugin's
	 * own PHP file, wp-admin's load-styles.php (no plugins), a file outside
	 * the site root, and any file while the root is unknown
	 */
	public function loginCookieDoesNotSkipAFileWordPressNeverLoadsFor(): bool
	{
		$root = $this->site();
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$cookie = ['wordpress_logged_in_abc123' => 'x'];
		$plugin = BasePrepend::judge($this->dir, $this->server(self::BOT, '/wp-content/plugins/some-plugin/file.php',
			$root . '/wp-content/plugins/some-plugin/file.php'), [], $cookie);
		$styles = BasePrepend::judge($this->dir, $this->server(self::BOT, '/wp-admin/load-styles.php', $root . '/wp-admin/load-styles.php'), [], $cookie);
		$outside = BasePrepend::judge($this->dir, $this->server(self::BOT, '/x.php', $this->dir . '/outside.php'), [], $cookie);
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$unknownRoot = BasePrepend::judge($this->dir, $this->server(self::BOT, '/', $root . '/index.php'), [], $cookie);
		
		return $plugin !== null && $plugin['verdict']->isBlock()
			&& $styles !== null
			&& $outside !== null
			&& $unknownRoot !== null;
	}
	
	public function sameRuleWithoutBlockingBoxObserves(): bool
	{
		BasePrepend::writeConsent($this->dir, ['enforce' => false] + self::ENFORCE);
		$softened = BasePrepend::judge($this->dir, $this->server(self::BOT));
		
		return $softened !== null
			&& $softened['verdict']->outcome === Verdict::OBSERVE;
	}
	
	public function detectionOffIsNothing(): bool
	{
		BasePrepend::writeConsent($this->dir, ['detect' => false] + self::ENFORCE);
		
		return BasePrepend::judge($this->dir, $this->server(self::BOT)) === null;
	}
	
	public function killIsNothing(): bool
	{
		BasePrepend::writeConsent($this->dir, ['kill' => true] + self::ENFORCE);
		
		return BasePrepend::judge($this->dir, $this->server(self::BOT)) === null;
	}
	
	public function drainHandsQueuedBlocksOnWithTheLayerNamedThenIsEmpty(): bool
	{
		$handed = $this->queueTwoBlocksAndDrain($drained);
		
		return $drained === 2
			&& count($handed) === 2
			&& $handed[0][0] === Verdict::KIND_BLOCK
			&& ($handed[0][2]['layer'] ?? '') === 'prepend'
			&& ($handed[0][2]['rule'] ?? 0) === 7
			&& BasePrepend::drain($this->dir, static fn(): null => null) === 0;
	}
	
	/**
	 * Its uri, address, user agent, the 403 and the time
	 */
	public function queuedBlockCarriesTheRefusedRequestsOwnFacts(): bool
	{
		$context = $this->queueTwoBlocksAndDrain($drained)[0][3] ?? [];
		
		return ($context['uri'] ?? '') === '/wp-content/plugins/some-plugin/file.php'
			&& ($context['ip'] ?? '') === '203.0.113.9'
			&& ($context['ua'] ?? '') === self::BOT
			&& ($context['method'] ?? '') === 'GET'
			&& ($context['status'] ?? 0) === 403
			&& is_int($context['at'] ?? null)
			&& $context['at'] > time() - 60;
	}
	
	/**
	 * RULE: a refusal here of a caller this layer cannot tell — a login
	 * cookie (before WordPress never proven), Basic credentials on a REST
	 * request, a token another plugin may read — says so beside the kernel's
	 * word (`known` false, `authed` false) and names no user; a refusal of a
	 * caller it told says neither, and what a rule only observes keeps the
	 * kernel's extras as they are. Falsify: leave the reports as the kernel
	 * made them — codesafe reads a signed-in editor's refused request as an
	 * anonymous one; or say `known` false on an observe too — the evidence a
	 * rule's promotion is weighed on changes.
	 */
	public function aRefusalHereSaysWhetherItsCallerCouldBeTold(): bool
	{
		$root = $this->site();
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$cookie = ['wordpress_logged_in_x' => '1'];
		$basic = ['HTTP_AUTHORIZATION' => 'Basic ' . base64_encode('x:y')];
		$bearer = ['HTTP_AUTHORIZATION' => 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.x'];
		$bot = fn(string $uri = '/'): array => $this->server(self::BOT, $uri, $root . '/index.php');
		$ran = null;
		$cases = [
			'cookie' => BasePrepend::judge($this->dir, $bot(), [], $cookie),
			'basic' => BasePrepend::judge($this->dir, $basic + $bot('/wp-json/fx/v1/save')),
			'token' => BasePrepend::judge($this->dir, $bearer + $bot(), adapter: true),
			'plain' => BasePrepend::judge($this->dir, $bot()),
			'observed' => BasePrepend::judge($this->dir, $bearer + $this->server('Mozilla/5.0', '/?include=../../etc/passwd', $root . '/index.php'), adapter: true,
				judged: $ran),
		];
		$said = array_map(static fn(?array $judged): array => [$judged['verdict']->outcome ?? '', array_key_exists('user', (array)$judged) ? $judged['user'] : 'none',
			$judged['report'][2]['authed'] ?? 'none', $judged['report'][2]['known'] ?? 'none'], $cases);
			
		return $ran === true && $said === [
			'cookie' => [Verdict::BLOCK, null, false, false],
			'basic' => [Verdict::BLOCK, null, false, false],
			'token' => [Verdict::BLOCK, null, false, false],
			'plain' => [Verdict::BLOCK, null, false, 'none'],
			'observed' => [Verdict::OBSERVE, null, false, 'none'],
		];
	}
	
	/**
	 * RULE: the queue names a user only by a positive whole id, and the drain
	 * hands the Sender only such an id, as the string the Sender sends: the
	 * queue file is read back, never trusted — a string, 0, a negative id, a
	 * float, a list, a boolean name no one. Falsify: hand on whatever
	 * `userId` the file holds — an edited queue names any account, or a list
	 * lands in the event's context.
	 */
	public function theQueueAndTheDrainNameAUserOnlyByAPositiveId(): bool
	{
		$server = $this->server(self::BOT);
		foreach([8, 0, -3, null] as $userId)
		{
			BasePrepend::queueRefused($this->dir, [[Verdict::KIND_BLOCK, 'shield rule 7 refused GET /x', ['rule' => 7]]], $server, 403, '203.0.113.9', $userId);
		}
		$named = [];
		BasePrepend::drain($this->dir, static function(string $kind, string $message, array $extra, array $context) use (&$named): void
		{
			$named[] = $context['userId'] ?? 'none';
		});
		$drained = array_map(static fn(mixed $userId): mixed => Adapter::drained(['uri' => '/x', 'userId' => $userId])['userId'] ?? 'none',
			[8, 4294967296, '8', 0, -3, 8.0, [8], true, null]);
			
		return $named === [8, 'none', 'none', 'none']
			&& $drained === ['8', '4294967296', 'none', 'none', 'none', 'none', 'none', 'none', 'none'];
	}
	
	/**
	 * RULE: a queued refusal names the route of the WordPress entry it was
	 * sent to, in the rollup's word and never the URI, by the script's place
	 * under the consent's site root and by nothing else: the layer's own
	 * status says nothing of what the site serves. Any other script (the
	 * front controller, a plugin's file of an entry's name, a file outside
	 * the root, an asset loader) names none, and so does every script where
	 * the consent tells no root. Falsify: name the route by the script's base
	 * name — a plugin's own wp-login.php reads as the sign-in page; read the
	 * refusal's status — a refusal answered 404 reads as the site's error
	 * page; name wp-admin by its directory — an asset loader, which runs no
	 * plugin, reads as an admin page.
	 */
	public function aQueuedRefusalNamesTheWordPressEntryItReached(): bool
	{
		$root = $this->site();
		$plugin = 'wp-content/plugins/some-plugin/wp-login.php';
		foreach(['xmlrpc.php', 'wp-login.php', 'wp-cron.php', 'wp-admin/edit.php', $plugin] as $file)
		{
			$this->stage($root, $file);
		}
		$scripts = ['xmlrpc.php', 'wp-login.php', 'wp-cron.php', 'wp-admin/admin-ajax.php', 'wp-admin/edit.php',
			'wp-admin/network/sites.php', 'index.php', 'wp-admin/load-styles.php', $plugin, '../outside.php'];
		$refuse = function(string $uri, string $script, int $status): void
		{
			$reports = [[Verdict::KIND_BLOCK, 'shield rule 7 refused GET ' . $uri, ['rule' => 7]]];
			$server = $this->server(self::BOT, $uri, $script);
			BasePrepend::queueRefused($this->dir, $reports, $server, $status, '203.0.113.9');
		};
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		foreach($scripts as $at => $script)
		{
			$refuse('/' . $at, $root . '/' . $script, $script === 'index.php' ? 404 : 403);
		}
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$refuse('/rootless', $root . '/xmlrpc.php', 403);
		$named = [];
		BasePrepend::drain($this->dir, $this->routeNamer($named));
		
		return $named === ['/0' => '/xmlrpc', '/1' => '/login', '/2' => '/cron', '/3' => '/admin/ajax',
			'/4' => '/admin', '/5' => '/admin', '/6' => 'none', '/7' => 'none', '/8' => 'none', '/9' => 'none',
			'/rootless' => 'none'];
	}
	
	/**
	 * RULE: an observe's report queued at the request's end names the site's
	 * error page where the request ended 404, the entry's route where it ran
	 * one of WordPress's, and no route for any other answered request.
	 * Falsify: leave the status out — a probe the site answered with its 404
	 * page reaches codesafe as a handler's answer; name the error page for
	 * every request the layer cannot name — an attack a plugin's own file
	 * answered reads as one that reached nothing.
	 */
	public function aQueuedObserveNamesTheErrorPageByTheStatusItEndedWith(): bool
	{
		$observed = $this->observed();
		$root = $this->site();
		$this->stage($root, 'wp-login.php');
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$plugin = 'wp-content/plugins/some-plugin/file.php';
		$ended = [['/gone', 'index.php', 404], ['/page', 'index.php', 200], ['/sign-in', 'wp-login.php', 200],
			['/direct', $plugin, 200], ['/direct-gone', $plugin, 404]];
		foreach($ended as [$uri, $script, $status])
		{
			$stash = ['verdict' => $observed['verdict'], 'reports' => $observed['reports'], 'claimed' => false];
			$GLOBALS[BasePrepend::STASH] = $stash;
			BasePrepend::settle($this->dir, $this->server('Mozilla/5.0', $uri, $root . '/' . $script), $status);
		}
		$named = [];
		BasePrepend::drain($this->dir, $this->routeNamer($named));
		
		return $named === ['/gone' => '__unmatched', '/page' => 'none', '/sign-in' => '/login', '/direct' => 'none',
			'/direct-gone' => '__unmatched'];
	}
	
	/**
	 * RULE: the layer's route words are the rollup's own (it references no
	 * other plugin class), and the drain hands the Sender one of them or
	 * none: the queue file is read back, never trusted. Falsify: change a
	 * word in one place — the queued reports and the plugin's own name one
	 * surface twice; hand on whatever `route` the file holds — an edited
	 * queue puts a URI, or a list, into the event's context.
	 */
	public function theLayersRoutesAreTheRollupsAndTheDrainHandsOnNoOther(): bool
	{
		// loads the queue's part
		BasePrepend::contextOf([], null);
		$queue = BasePrepend::class . 'Queue';
		$words = array_values(constant($queue . '::ROUTES'));
		$words[] = constant($queue . '::ROUTE_ADMIN');
		$words[] = constant($queue . '::ROUTE_UNMATCHED');
		$rollup = (string)file_get_contents(dirname(__DIR__) . '/src/Rollup.php');
		$known = true;
		foreach($words as $word)
		{
			$known = $known && ($word === Rollup::AJAX_FAMILY || str_contains($rollup, "return '" . $word . "';"));
		}
		$held = ['/login', '__unmatched', '/admin/ajax', '/wp-login.php?x=1', '__other', '/rest/x', '', 8, ['/login'],
			true, null];
		$handed = static fn(mixed $route): mixed => Adapter::drained(['uri' => '/x', 'route' => $route])['route']
			?? 'none';
		$drained = array_map($handed, $held);
			
		return $known
			&& $words === Adapter::QUEUED_ROUTES
			&& $drained === ['/login', '__unmatched', '/admin/ajax', ...array_fill(0, 8, 'none')]
			&& isset(Adapter::drained(['uri' => '/x'])['route']) === false;
	}
	
	/**
	 * RULE: a queue an earlier release wrote — its entries carry no `userId`
	 * — drains as it did: each report handed on with its own facts and the
	 * layer named, and the Sender's context names no one. Falsify: name a
	 * user for every drained report (an entry without one as user 0) — a
	 * refusal queued before the upgrade reaches codesafe as signed in.
	 */
	public function aQueueAnEarlierReleaseWroteDrainsAsBefore(): bool
	{
		$context = ['uri' => '/wp-content/plugins/some-plugin/file.php', 'method' => 'GET', 'ip' => '203.0.113.9', 'ua' => self::BOT, 'host' => 'site.test',
			'at' => 1789390120, 'status' => 403];
		BasePrepend::write($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, [['kind' => Verdict::KIND_BLOCK,
			'message' => 'shield rule 7 refused GET /wp-content/plugins/some-plugin/file.php', 'extra' => ['rule' => 7, 'authed' => false],
			'context' => $context, 'at' => 1789390120]]);
		$handed = [];
		$count = BasePrepend::drain($this->dir, static function(string $kind, string $message, array $extra, array $context) use (&$handed): void
		{
			$handed[] = [$kind, $extra, $context];
		});
		$clean = Adapter::drained($handed[0][2] ?? []);
		
		return $count === 1
			&& ($handed[0][1] ?? null) === ['rule' => 7, 'authed' => false, 'layer' => 'prepend'] && ($handed[0][2] ?? null) === $context
			&& $clean === ['uri' => '/wp-content/plugins/some-plugin/file.php', 'method' => 'GET', 'ip' => '203.0.113.9', 'ua' => self::BOT,
				'host' => 'site.test', 'request' => [], 'status' => 403, 'at' => 1789390120];
	}
	
	/**
	 * RULE: a drain renames and removes nothing, so the page that hands the
	 * queued reports on keeps PHP's realpath cache; with an interval, a page
	 * drains once in it at most, counted from the last drain that took the
	 * lock, and a page within it pays a stat. Falsify: remove an emptied
	 * slot, or write the queue file by rename — the draining page's cache is
	 * emptied; count from the lock file's making — an old store drains on
	 * every page again; leave the interval out — the second page hands its
	 * refusal on.
	 */
	public function aDrainingPageKeepsItsRealpathCacheAndDrainsOnceInItsInterval(): bool
	{
		$refuse = function(string $uri): void
		{
			BasePrepend::queueRefused($this->dir, [[Verdict::KIND_BLOCK, 'shield rule 7 refused GET ' . $uri, ['rule' => 7]]], $this->server(self::BOT, $uri), 403,
				'203.0.113.9');
		};
		$drain = fn(): int => BasePrepend::drain($this->dir, static fn(): null => null, 0, 5);
		$lock = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_LOCK;
		// a store whose last drain is long past
		touch($lock, time() - 60);
		$refuse('/a');
		// paths in the cache, as a page's run puts them there
		realpath(__FILE__);
		realpath(__DIR__);
		$cached = realpath_cache_size();
		$first = $drain();
		$kept = $cached > 0 && realpath_cache_size() >= $cached;
		$refuse('/b');
		$within = $drain();
		touch($lock, time() - 6);
		$after = $drain();
		
		return $first === 1 && $kept && $within === 0 && $after === 1;
	}
	
	public function contextOfLeavesStatusOutWhenNoneDecided(): bool
	{
		return isset(BasePrepend::contextOf($this->server('x'), null)['status']) === false;
	}
	
	/**
	 * RULE: a refused request's facts are capped before the queue and the
	 * seen list hold them — the uri at CONTEXT_URI_MAX bytes, the user agent,
	 * the referer and the host at CONTEXT_FIELD_MAX — never inside a UTF-8
	 * character, so the file stays JSON. Falsify: keep them whole — 8 KB of
	 * each per hit grows the rewritten queue to megabytes, a cost the sender
	 * pays on every request it sends.
	 */
	public function contextOfCapsEveryField(): bool
	{
		$long = str_repeat('a', 9000);
		$server = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/' . $long, 'HTTP_USER_AGENT' => $long, 'HTTP_REFERER' => 'https://x.test/' . $long,
			'HTTP_HOST' => $long, 'REMOTE_ADDR' => '203.0.113.9'];
		$context = BasePrepend::contextOf($server, 403);
		// an umlaut across the cut: the whole character goes
		$umlaut = BasePrepend::contextOf(['HTTP_USER_AGENT' => str_repeat('a', BasePrepend::CONTEXT_FIELD_MAX - 1) . "\u{e4}x"], null);
		
		return strlen($context['uri']) === BasePrepend::CONTEXT_URI_MAX
			&& strlen($context['ua']) === BasePrepend::CONTEXT_FIELD_MAX
			&& strlen($context['referer']) === BasePrepend::CONTEXT_FIELD_MAX
			&& strlen($context['host']) === BasePrepend::CONTEXT_FIELD_MAX
			&& $umlaut['ua'] === str_repeat('a', BasePrepend::CONTEXT_FIELD_MAX - 1)
			&& json_encode($umlaut) !== false;
	}
	
	/**
	 * RULE: requests refused at once, in processes of their own, each queue
	 * their report and none is lost: every queue() reads, adds and writes the
	 * queue under one lock. Falsify: read and write without it — two
	 * requests read the same queue and the second write drops the first's
	 * report.
	 */
	public function a27ReportsQueuedAtOnceAreAllKept(): bool
	{
		$this->race(['queuer', 'queuer', 'queuer', 'queuer'], 25);
		$messages = $this->drained();
		
		return count($messages) === 100 && count(array_unique($messages)) === 100;
	}
	
	/**
	 * RULE: pages draining the queue at once while requests keep queuing hand
	 * every report on once: one drain at a time takes the drain's lock, and
	 * each slot is read and emptied under its own lock, so a report queued
	 * meanwhile waits for the next drain and none is handed on twice.
	 * Falsify: drain without the drain's lock and read a slot without its
	 * own — two drainers read the same slot and a report is sent twice.
	 */
	public function a28DrainersAtOnceHandEveryReportOnce(): bool
	{
		for($i = 0; $i < 60; $i++)
		{
			BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'early ' . $i, ['rule' => 7]]);
		}
		$seen = $this->race(['drainer', 'drainer', 'drainer', 'queuer'], 20);
		$handed = [];
		foreach($seen as $one)
		{
			$handed = [...$handed, ...($one['handed'] ?? [])];
		}
		$handed = [...$handed, ...$this->drained()];
		
		return count($handed) === 80 && count(array_unique($handed)) === 80;
	}
	
	/**
	 * RULE: a drain's limit given as a Closure is asked only where reports
	 * wait, once, and holds as the number would: over an empty queue it is
	 * never asked (the adapter's asks for the spool, a class no quiet page
	 * loads); over 70 queued it is asked once and 50 are handed on. Falsify:
	 * ask it before the queue is known to hold anything — the empty drain
	 * asks it; or ignore its answer — all 70 are handed on.
	 */
	public function aDrainAsksItsLimitOnlyWhereReportsWait(): bool
	{
		$asked = 0;
		$limit = static function() use (&$asked): int
		{
			$asked++;
			
			return 50;
		};
		$empty = BasePrepend::drain($this->dir, static fn(): null => null, $limit);
		$before = $asked;
		for($i = 0; $i < 70; $i++)
		{
			BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'report ' . $i, ['rule' => 7]]);
		}
		$handed = BasePrepend::drain($this->dir, static fn(): null => null, $limit);
		
		return $empty === 0 && $before === 0 && $handed === 50 && $asked === 1;
	}
	
	/**
	 * RULE: the record judge() judged a request by is kept for the rest of
	 * the request under the file it was read from, and judgedBy() answers it
	 * for that file alone: the adapter, which reads the same file, asks it
	 * before reading again. A judge that found no record keeps none.
	 * Falsify: keep nothing — judgedBy() answers null and the adapter reads
	 * the record a second time; answer it for any file — the adapter takes a
	 * record of another store for its own.
	 */
	public function theRecordAJudgeReadIsKeptForItsFileAlone(): bool
	{
		$judged = new ReflectionProperty(BasePrepend::class, 'judged');
		$judged->setValue(null, null);
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$file = BasePrepend::rules($this->dir);
		try
		{
			$verdict = BasePrepend::judge($this->dir, $this->server(self::BOT));
			$kept = BasePrepend::judgedBy($file);
			$other = BasePrepend::judgedBy($file . '.other');
			$none = BasePrepend::judgedBy('');
			// a store without a record: nothing kept
			$judged->setValue(null, null);
			$empty = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-prepend-empty-' . uniqid();
			mkdir($empty, 0700, true);
			BasePrepend::writeConsent($empty, self::ENFORCE);
			BasePrepend::judge($empty, $this->server(self::BOT));
			$unread = $judged->getValue();
			$this->remove($empty);
		}
		finally
		{
			$judged->setValue(null, null);
		}
		
		return $file !== '' && $verdict !== null && $kept instanceof Ruleset && array_column($kept->rules, 'id') === [7, 8]
			&& $other === null && $none === null && $unread === null;
	}
	
	/**
	 * RULE: a drain given a limit hands on that many, the oldest of them
	 * first, and leaves the rest queued for the next drain, which hands on
	 * them and the reports queued since: none lost, none twice. Falsify:
	 * hand on the whole queue — a page whose visitor waits for the post
	 * carries every queued report.
	 */
	public function aDrainWithALimitLeavesTheRestQueued(): bool
	{
		for($i = 0; $i < 70; $i++)
		{
			BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'report ' . $i, ['rule' => 7]]);
		}
		$first = [];
		$handed = BasePrepend::drain($this->dir, static function(string $kind, string $message) use (&$first): void
		{
			$first[] = $message;
		}, 50);
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'report 70', ['rule' => 7]]);
		$rest = $this->drained();
		$numbers = static fn(array $messages): array => array_map(static fn(string $message): int => (int)substr($message, 7), $messages);
		$sorted = static function(array $numbers): array
		{
			sort($numbers);
			
			return $numbers;
		};
		$all = [...$numbers($first), ...$numbers($rest)];
		
		return $handed === 50 && count($first) === 50 && $numbers($first) === $sorted($numbers($first)) && $numbers($rest) === $sorted($numbers($rest))
			&& $sorted($all) === range(0, 70);
	}
	
	/**
	 * RULE: a queue an earlier build's drainer took by rename and never read
	 * — it died between the two — is carried into a slot by the tidy, where
	 * no visitor waits, and handed on by the next drain before what was
	 * queued after it; then it is gone. Falsify: leave the claim — its
	 * reports are never sent.
	 */
	public function aClaimLeftBehindIsCarriedByTheTidy(): bool
	{
		BasePrepend::write($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_CLAIM, [
			['kind' => Verdict::KIND_BLOCK, 'message' => 'claimed 1', 'extra' => ['rule' => 7], 'context' => [], 'at' => time() - 1],
			['kind' => Verdict::KIND_BLOCK, 'message' => 'claimed 2', 'extra' => ['rule' => 7], 'context' => [], 'at' => time() - 1],
		]);
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'queued', ['rule' => 7]]);
		BasePrepend::tidyQueue($this->dir);
		
		return $this->drained() === ['claimed 1', 'claimed 2', 'queued'] && is_file($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_CLAIM) === false
			&& $this->drained() === [];
	}
	
	/**
	 * RULE: a drain lock file this process may only read — another
	 * account's PHP, or a CLI run, made it — still locks the drain: the
	 * report is queued and drained. Falsify: open it for writing alone — the
	 * drain runs without its lock beside every other.
	 */
	public function aLockFileOfAnotherAccountStillLocks(): bool
	{
		$lock = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_LOCK;
		file_put_contents($lock, '');
		chmod($lock, 0444);
		try
		{
			BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'kept', ['rule' => 7]]);
			$drained = $this->drained();
		}
		finally
		{
			chmod($lock, 0644);
		}
		
		return $drained === ['kept'];
	}
	
	/**
	 * RULE: a drain's lock another process holds never holds a request: a
	 * refusal's queue() appends its report to a slot without asking for that
	 * lock, and drain() asks once and hands on nothing this time, so neither
	 * a refused visitor nor a page waits. Each bound is read off the fastest
	 * of three tries, so a busy machine's pause in one try fails nothing.
	 * Falsify: queue a refusal under the drain's lock — a stuck process costs
	 * every refusal its report; let drain() wait — every page waits.
	 */
	public function aLockAnotherHoldsHoldsNoRequest(): bool
	{
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'kept', ['rule' => 7]]);
		$lock = fopen($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_LOCK, 'c');
		flock($lock, LOCK_EX);
		$queued = [];
		$drains = [];
		$drained = [];
		try
		{
			for($try = 0; $try < 3; $try++)
			{
				$started = microtime(true);
				BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'meanwhile', ['rule' => 7]]);
				$queued[] = microtime(true) - $started;
				$started = microtime(true);
				$drained[] = BasePrepend::drain($this->dir, static fn(): null => null);
				$drains[] = microtime(true) - $started;
			}
		}
		finally
		{
			flock($lock, LOCK_UN);
			fclose($lock);
		}
		
		return $drained === [0, 0, 0] && min($queued) < 0.3 && min($drains) < 0.3
			&& $this->drained() === ['kept', 'meanwhile', 'meanwhile', 'meanwhile'];
	}
	
	/**
	 * RULE: on a store that cannot lock at all — flock() fails with no one
	 * holding the lock, as on some network file systems — an observe's
	 * report is queued without the lock and without a wait, read off the
	 * fastest of three. Falsify: take every failed flock() for a lock
	 * another process holds — each observe's report is given up.
	 */
	public function aStoreThatCannotLockQueuesWithoutWaiting(): bool
	{
		stream_wrapper_register(StoreProbe::SCHEME, StoreProbe::class);
		StoreProbe::$locks = false;
		$took = [];
		try
		{
			for($index = 0; $index < 3; $index++)
			{
				$started = microtime(true);
				BasePrepend::queue(StoreProbe::SCHEME . '://' . $this->dir, [Verdict::KIND_OBSERVE, 'kept ' . $index, ['rule' => 8]], [], false);
				$took[] = microtime(true) - $started;
			}
		}
		finally
		{
			StoreProbe::$locks = true;
			stream_wrapper_unregister(StoreProbe::SCHEME);
		}
		
		return $this->drained() === ['kept 0', 'kept 1', 'kept 2'] && min($took) < 0.3;
	}
	
	/**
	 * RULE: a refusal never waits on its report: where queueing it throws
	 * (here a PHP whose fflush() is disabled, met as the report is appended
	 * to its slot), the guard's refusal and a rule's still answer 403 and the
	 * script never runs. Through php-cgi. Falsify: let queueRefused()'s
	 * throw reach run()'s catch-all — the request that was to be refused is
	 * served.
	 */
	public function aReportThatCannotBeQueuedNeverServesTheRefusedRequest(): bool
	{
		$cgi = $this->cgiBinary();
		$root = $this->site();
		$staged = $this->stage($root, self::STAGED, "<?php\necho 'staged ran';\n");
		$plugin = $this->stage($root, 'wp-content/plugins/some-plugin/run.php', "<?php\necho 'plugin ran';\n");
		$stub = BasePrepend::ensureStub($this->dir);
		BasePrepend::writeConsent($this->dir, ['content' => $root . '/wp-content'] + self::ENFORCE);
		$guarded = $this->runCgi($cgi, $stub, $staged, '/' . self::STAGED, ['disable_functions=fflush']);
		$ruled = $this->runCgi($cgi, $stub, $plugin, '/wp-content/plugins/some-plugin/run.php', ['disable_functions=fflush'], self::BOT);
		
		return str_contains($guarded, 'Status: 403') && str_contains($guarded, 'X-Shield-Guard: upgrade_dir') && str_contains($guarded, 'staged ran') === false
			&& str_contains($ruled, 'Status: 403') && str_contains($ruled, 'X-Shield-Rule: 7') && str_contains($ruled, 'plugin ran') === false;
	}
	
	/**
	 * RULE: a refusal never waits on the part that writes its report: where
	 * that part cannot be used (here a class of its name that holds nothing,
	 * as a part of another version would be), the guard's refusal and a
	 * rule's still answer 403 and the script never runs; a quiet request
	 * loads none of the parts. Through php-cgi. Falsify: let the part's throw
	 * reach run()'s catch-all — the request that was to be refused is
	 * served; load a part on every request — the quiet one lists it.
	 */
	public function aPartThatCannotBeUsedNeverServesTheRefusedRequest(): bool
	{
		$cgi = $this->cgiBinary();
		$root = $this->site();
		$staged = $this->stage($root, self::STAGED, "<?php\necho 'staged ran';\n");
		$plugin = $this->stage($root, 'wp-content/plugins/some-plugin/run.php', "<?php\necho 'plugin ran';\n");
		// what the request compiled, the parts by name
		$quiet = $this->stage($root, 'wp-content/plugins/some-plugin/quiet.php', "<?php\necho 'quiet ran: ', implode(',', array_map('basename', get_included_files()));\n");
		$stub = BasePrepend::ensureStub($this->dir);
		BasePrepend::writeConsent($this->dir, ['content' => $root . '/wp-content'] + self::ENFORCE);
		// the class the report's part declares, there before it: empty, as no part of this version is
		$wrapper = $this->dir . DIRECTORY_SEPARATOR . 'other-part.php';
		file_put_contents($wrapper, "<?php\nnamespace Ovos\\Codesafe\\Shield;\nclass PrependQueue\n{\n}\nrequire " . var_export($stub, true) . ";\n");
		$guarded = $this->runCgi($cgi, $wrapper, $staged, '/' . self::STAGED);
		$ruled = $this->runCgi($cgi, $wrapper, $plugin, '/wp-content/plugins/some-plugin/run.php', [], self::BOT);
		$served = $this->runCgi($cgi, $stub, $quiet, '/wp-content/plugins/some-plugin/quiet.php');
		$listed = explode(',', (string)substr($served, (int)strpos($served, 'quiet ran: ') + strlen('quiet ran: ')));
		
		return str_contains($guarded, 'Status: 403') && str_contains($guarded, 'X-Shield-Guard: upgrade_dir') && str_contains($guarded, 'staged ran') === false
			&& str_contains($ruled, 'Status: 403') && str_contains($ruled, 'X-Shield-Rule: 7') && str_contains($ruled, 'plugin ran') === false
			&& str_contains($served, 'quiet ran: ') && in_array('Prepend.php', $listed, true)
			&& array_intersect(['PrependQueue.php', 'PrependSeen.php', 'PrependFiles.php'], $listed) === [];
	}
	
	/**
	 * RULE: each part declares its class only under the PARTS its own file
	 * names, and PARTS is the hash of the signatures of Prepend's forwarders
	 * into the parts: a forwarder changed without PARTS, which a part of the
	 * version before would no longer match, fails here; a part naming another
	 * PARTS stays undeclared. Falsify: change a forwarder's signature — the
	 * hash differs; name another PARTS in a part's file — its class is
	 * declared nowhere.
	 */
	public function aPartIsDeclaredOnlyBesideThePrependItMatches(): bool
	{
		$source = (string)file_get_contents(dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php');
		preg_match_all('~/\*\* Prepend\w+::\w+\(\), loaded on first use \(inPart\(\)\) \*/\n(\t(?:public|protected) static function .*?)\t\{\n~s', $source, $forwarders);
		$signatures = array_map(static fn(string $signature): string => (string)preg_replace('~\s+~', ' ', trim($signature)), $forwarders[1]);
		sort($signatures);
		$hash = substr(sha1(implode("\n", $signatures)), 0, 12);
		$checks = [];
		foreach(['PrependQueue', 'PrependSeen', 'PrependFiles'] as $part)
		{
			$file = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . $part . '.php';
			$text = (string)file_get_contents($file);
			$checks[$part] = substr_count($text, "\nif(Prepend::PARTS === '" . BasePrepend::PARTS . "')\n{\n") === 1;
			// the same file under another PARTS, in a process of its own: its class stays undeclared
			$other = $this->dir . DIRECTORY_SEPARATOR . $part . '.php';
			file_put_contents($other, str_replace("Prepend::PARTS === '" . BasePrepend::PARTS . "'", "Prepend::PARTS === 'another'", $text));
			$script = $this->dir . DIRECTORY_SEPARATOR . 'declared.php';
			file_put_contents($script, "<?php\nrequire " . var_export(dirname($file) . DIRECTORY_SEPARATOR . 'Prepend.php', true) . ";\ninclude " . var_export($other, true)
				. ";\necho class_exists(" . var_export('Ovos\\Codesafe\\Shield\\' . $part, true) . ", false) ? 'declared' : 'undeclared';\n");
			$output = [];
			exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' 2>&1', $output);
			$checks[$part . ' other'] = implode('', $output) === 'undeclared';
		}
		
		return count($signatures) > 30 && $hash === BasePrepend::PARTS && count($checks) === 6 && in_array(false, $checks, true) === false;
	}
	
	/**
	 * RULE: a refusal's reports are queued with the refused request's facts,
	 * or not at all: where reading those facts throws (here a host error
	 * handler that throws on a warning), the reports are given up and the
	 * caller still refuses. Falsify: let contextOf()'s throw out — the
	 * request that was to be refused is served.
	 */
	public function aRefusalWhoseFactsCannotBeReadQueuesNothing(): bool
	{
		set_error_handler(static function(int $severity, string $message): bool
		{
			throw new ErrorException($message, 0, $severity);
		});
		try
		{
			BasePrepend::queueRefused($this->dir, [[Verdict::KIND_BLOCK, 'shield rule 7 refused GET /', ['rule' => 7]]],
				['REQUEST_URI' => ['not', 'a', 'string']] + $this->server(self::BOT), 403, '203.0.113.9');
			$survived = true;
		}
		catch(Throwable)
		{
			$survived = false;
		}
		finally
		{
			restore_error_handler();
		}
		BasePrepend::queueRefused($this->dir, [[Verdict::KIND_BLOCK, 'shield rule 7 refused GET /x', ['rule' => 7]]], $this->server(self::BOT), 403, '203.0.113.9');
		
		return $survived && $this->drained() === ['shield rule 7 refused GET /x'];
	}
	
	/**
	 * RULE: write() puts a store file in place whole, a new file renamed over
	 * the old, so a reader without a lock — every layer reading the consent —
	 * finds the old file or the new one, never a part; no temp file is left.
	 * Falsify: write it in place — the file keeps its inode, and a reader
	 * can meet it empty or half-written.
	 */
	public function aStoreFileIsReplacedNeverRewrittenInPlace(): bool
	{
		$path = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
		BasePrepend::write($path, ['n' => 1]);
		clearstatcache();
		$before = fileinode($path);
		$written = BasePrepend::write($path, ['n' => 2]);
		clearstatcache();
		
		return $written && fileinode($path) !== $before && BasePrepend::read($path) === ['n' => 2]
			&& glob($this->dir . DIRECTORY_SEPARATOR . '*.tmp.php') === [];
	}
	
	/**
	 * RULE: a store file caught while a writer writes it in place (write()'s
	 * fallback, an older copy of this file) reads as none for that request,
	 * on one read: the request goes on unjudged, as with no consent, and the
	 * next one reads the file written; a whole file reads as written. Falsify:
	 * read it again a few ms apart — a file that stays unusable costs every
	 * request the pauses.
	 */
	public function aStoreFileCaughtMidWriteIsReadAgain(): bool
	{
		$path = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
		BasePrepend::write($path, ['n' => 1, 'pad' => str_repeat('x', 64)]);
		stream_wrapper_register(StoreProbe::SCHEME, StoreProbe::class);
		try
		{
			StoreProbe::$torn = 1;
			StoreProbe::$reads = [];
			$caught = BasePrepend::read(StoreProbe::SCHEME . '://' . $path);
			$reads = StoreProbe::$reads[$path] ?? 0;
			StoreProbe::$torn = 0;
			$next = BasePrepend::read(StoreProbe::SCHEME . '://' . $path);
		}
		finally
		{
			StoreProbe::$torn = 0;
			stream_wrapper_unregister(StoreProbe::SCHEME);
		}
		
		return $caught === null && $reads === 1 && $next === ['n' => 1, 'pad' => str_repeat('x', 64)];
	}
	
	/**
	 * RULE: an observe queued at a request's end takes a slot only while it
	 * holds fewer than half SLOT_MAX bytes, a refusal while it holds fewer
	 * than SLOT_MAX: with every slot past half, an observe's report is given
	 * up and a refusal's kept. Falsify: give an observe the refusal's cap — a
	 * few dozen observed requests between two drains fill the room the
	 * blocks Shield\Alarm reads need.
	 */
	public function a21AFullQueueGivesUpObservesBeforeBlocks(): bool
	{
		for($slot = 0; $slot < BasePrepend::QUEUE_SLOTS; $slot++)
		{
			file_put_contents(sprintf('%s%s%s%02d.php', $this->dir, DIRECTORY_SEPARATOR, BasePrepend::QUEUE_PART, $slot), BasePrepend::GUARD . "\n"
				. (string)json_encode([['kind' => Verdict::KIND_BLOCK, 'message' => 'half ' . $slot, 'extra' => ['pad' => str_repeat('x', intdiv(BasePrepend::SLOT_MAX, 2))],
					'context' => [], 'at' => time() - 1]]));
		}
		// their writers' mark
		file_put_contents($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, BasePrepend::QUEUE_WAITING);
		BasePrepend::queue($this->dir, [Verdict::KIND_OBSERVE, 'shield rule 8 observed GET /late', ['rule' => 8]], [], false);
		BasePrepend::queueRefused($this->dir, [[Verdict::KIND_BLOCK, 'shield rule 7 refused GET /late', ['rule' => 7]]], $this->server(self::BOT, '/late'), 403,
			'203.0.113.9');
		$drained = $this->drained();
		
		return count($drained) === BasePrepend::QUEUE_SLOTS + 1 && end($drained) === 'shield rule 7 refused GET /late'
			&& in_array('shield rule 8 observed GET /late', $drained, true) === false;
	}
	
	public function claimHandsTheStashOnceAndSettleThenQueuesNothing(): bool
	{
		$observed = $this->observed();
		$GLOBALS[BasePrepend::STASH] = ['verdict' => $observed['verdict'], 'reports' => $observed['reports'], 'claimed' => false];
		$claimed = BasePrepend::claimAll();
		
		return $claimed === [$observed['report']]
			&& BasePrepend::claimAll() === [] && BasePrepend::claim() === null
			&& BasePrepend::settle($this->dir) === false
			&& BasePrepend::drain($this->dir, static fn(): null => null) === 0;
	}
	
	/**
	 * A request WordPress never loaded for leaves the stash to shutdown, which
	 * queues it with the status the request ended with
	 */
	public function settleQueuesTheUnclaimedObserveReportWithFactsAndStatus(): bool
	{
		$observed = $this->observed();
		$GLOBALS[BasePrepend::STASH] = ['verdict' => $observed['verdict'], 'reports' => $observed['reports'], 'claimed' => false];
		$settled = BasePrepend::settle($this->dir, $this->server('Mozilla/5.0', self::PROBE), 200);
		$handed = [];
		BasePrepend::drain($this->dir, static function(
			string $kind,
			string $message,
			array $extra,
			array $context,
		) use (&$handed): void
		{
			$handed[] = [$kind, $message, $extra, $context];
		});
		
		return $settled === true
			&& count($handed) === 1
			&& $handed[0][0] === Verdict::KIND_OBSERVE
			&& ($handed[0][2]['layer'] ?? '') === 'prepend'
			&& ($handed[0][2]['rule'] ?? 0) === 8
			&& ($handed[0][3]['uri'] ?? '') === self::PROBE
			&& ($handed[0][3]['status'] ?? 0) === 200;
	}
	
	public function withoutStashClaimAndSettleAreNothing(): bool
	{
		return BasePrepend::claim() === null && BasePrepend::claimAll() === []
			&& BasePrepend::settle($this->dir) === false;
	}
	
	/**
	 * RULE: an adapter older than this file claims one report (claim()): it
	 * gets the first stashed, in the one-report shape it reads, and the
	 * others stay for shutdown, which queues them for the site's next request;
	 * a stash of one is claimed whole. Falsify: claim the whole stash for the
	 * first report — while an upgrade has copied Prepend.php and not yet
	 * Adapter.php, every other rule's report of the request is lost.
	 */
	public function anOlderAdaptersClaimTakesTheFirstReportAndShutdownQueuesTheRest(): bool
	{
		$first = [Verdict::KIND_OBSERVE, 'shield rule 8 observed GET /x.php', ['rule' => 8]];
		$second = [Verdict::KIND_OBSERVE, 'shield rule 9 observed GET /x.php', ['rule' => 9]];
		$GLOBALS[BasePrepend::STASH] = ['verdict' => new Verdict(Verdict::OBSERVE), 'reports' => [$first, $second], 'claimed' => false];
		$claimed = BasePrepend::claim();
		$settled = BasePrepend::settle($this->dir, $this->server('Mozilla/5.0', self::PROBE), 200);
		$handed = $this->drained();
		$GLOBALS[BasePrepend::STASH] = ['verdict' => new Verdict(Verdict::OBSERVE), 'reports' => [$first], 'claimed' => false];
		$alone = BasePrepend::claim();
		
		return $claimed === $first && $settled === true && $handed === ['shield rule 9 observed GET /x.php']
			&& $alone === $first && BasePrepend::settle($this->dir) === false;
	}
	
	/**
	 * RULE: a request two observing rules match before WordPress — which then
	 * never loads for it — leaves both reports: the layer's judgement keeps
	 * every report the kernel makes, the stash holds them, and settle() at
	 * shutdown queues each for the site's next request to drain. Falsify: let
	 * the layer's reporter keep one slot — the second rule's report is lost.
	 */
	public function twoObservingRulesQueueBothReports(): bool
	{
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => [
				['id' => 8, 'origin' => 'finding', 'finding' => 'f', 'cve' => 'CVE-2099-0001', 'field' => 'uri', 'op' => 'regex', 'value' => '[?&]include=[^&]*\.\./', 'ci' => true,
					'mode' => 'observe', 'expires_at' => null],
				['id' => 9, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'uri', 'op' => 'contains', 'value' => 'admin-ajax.php', 'ci' => true,
					'mode' => 'observe', 'expires_at' => null],
			],
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$observed = $this->observed();
		$GLOBALS[BasePrepend::STASH] = ['verdict' => $observed['verdict'], 'reports' => $observed['reports'], 'claimed' => false];
		$settled = BasePrepend::settle($this->dir, $this->server('Mozilla/5.0', self::PROBE), 200);
		$handed = [];
		BasePrepend::drain($this->dir, static function(
			string $kind,
			string $message,
			array $extra,
			array $context,
		) use (&$handed): void
		{
			$handed[] = [$kind, $extra['rule'] ?? 0, $context['status'] ?? 0];
		});
		
		return ($observed['report'][2]['rule'] ?? 0) === 8
			&& $settled === true
			&& $handed === [[Verdict::KIND_OBSERVE, 8, 200], [Verdict::KIND_OBSERVE, 9, 200]];
	}
	
	/**
	 * The stub names this plugin's Prepend.php, the interpreter accepts it, and
	 * a current one is left alone
	 */
	public function ensureStubWritesAnAcceptedStubAndLeavesCurrentOneAlone(): bool
	{
		$stub = BasePrepend::ensureStub($this->dir);
		$content = (string)file_get_contents($stub);
		$mtime = filemtime($stub);
		sleep(1);
		$again = BasePrepend::ensureStub($this->dir);
		exec(PHP_BINARY . ' -l ' . escapeshellarg($stub) . ' 2>&1', $output, $lint);
		
		return $stub === $this->dir . DIRECTORY_SEPARATOR . BasePrepend::STUB
			&& $lint === 0
			&& str_contains($content, str_replace('\\', '/', realpath(__DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php')))
			&& str_contains($content, 'shield prepend v' . BasePrepend::STUB_VERSION)
			&& str_contains($content, 'Prepend::run(__DIR__)')
			&& $again === $stub
			&& filemtime($stub) === $mtime;
	}
	
	/** the stub guards its call with class_exists(): a name that is not this class leaves the layer silently off */
	public function stubChecksForTheClassItCalls(): bool
	{
		$content = (string)file_get_contents(BasePrepend::ensureStub($this->dir));
		
		return str_contains($content, "class_exists('" . str_replace('\\', '\\\\', BasePrepend::class) . "', false)")
			&& str_contains($content, '\\' . BasePrepend::class . '::run(__DIR__)');
	}
	
	/**
	 * The stub ovos-console left, which a site's PHP configuration may still
	 * name: written where it is, judging against the new store directory
	 */
	public function legacyStubRunsThisPluginAgainstTheNewStore(): bool
	{
		mkdir($this->dir . DIRECTORY_SEPARATOR . 'ovos-console');
		$legacy = $this->dir . DIRECTORY_SEPARATOR . 'ovos-console' . DIRECTORY_SEPARATOR . 'prepend.php';
		$stub = BasePrepend::ensureStub($this->dir, $legacy);
		$content = (string)file_get_contents($stub);
		$mtime = filemtime($stub);
		sleep(1);
		$again = BasePrepend::ensureStub($this->dir, $legacy);
		exec(PHP_BINARY . ' -l ' . escapeshellarg($stub) . ' 2>&1', $output, $lint);
		
		return $stub === $legacy
			&& $lint === 0
			&& str_contains($content, '::run(' . var_export($this->dir, true) . ')')
			&& $again === $legacy
			&& filemtime($stub) === $mtime
			&& BasePrepend::status($this->dir, $legacy, $legacy)['state'] === 'legacy'
			&& BasePrepend::status($this->dir, $legacy)['state'] === 'other';
	}
	
	/**
	 * RULE: a new setup gets codesafe-shield.php — named for the product and
	 * its job — and the two lines the settings page prints name it; no
	 * prepend.php appears. Falsify: keep the bare prepend.php as the name —
	 * the directive an operator pastes reads as malware persistence.
	 */
	public function aNewSetupWritesTheNamedStub(): bool
	{
		$stub = BasePrepend::ensureStub($this->dir);
		$lines = BasePrepend::lines($this->dir);
		
		return basename($stub) === 'codesafe-shield.php' && is_file($stub)
			&& is_file($this->dir . DIRECTORY_SEPARATOR . 'prepend.php') === false
			&& str_ends_with($lines['ini'], DIRECTORY_SEPARATOR . 'codesafe-shield.php"')
			&& str_ends_with($lines['htaccess'], DIRECTORY_SEPARATOR . 'codesafe-shield.php"');
	}
	
	/**
	 * RULE: a configuration still naming the store's prepend.php is `legacy`
	 * — live, the file it names reported — and the plugin keeps that file
	 * current, rewritten when it is out of date and judging against the data
	 * beside it (`__DIR__`, as the scan expects). Falsify: leave the store's
	 * own old name out of status() — the site reads `other` and the hello
	 * says no layer.
	 */
	public function aConfigurationNamingTheOldStubKeepsItCurrent(): bool
	{
		$old = $this->dir . DIRECTORY_SEPARATOR . 'prepend.php';
		file_put_contents($old, "<?php\n// ovos codesafe shield prepend v0 — an older plugin's\n");
		$status = BasePrepend::status($this->dir, $old);
		$rewritten = BasePrepend::tendOldStub($this->dir, $this->dir, $status);
		$content = (string)file_get_contents($old);
		
		return $status['state'] === 'legacy' && $status['named'] === $old
			&& BasePrepend::status($this->dir, str_replace('/', '\\', $old))['state'] === 'legacy'
			&& $rewritten === 'kept'
			&& str_contains($content, 'shield prepend v' . BasePrepend::STUB_VERSION)
			&& str_contains($content, 'Prepend::run(__DIR__)');
	}
	
	/**
	 * RULE: the store's prepend.php is kept current while it is there, whatever
	 * this request's configuration names — the new stub, nothing, another
	 * file — and never deleted: another directory's php.ini or .user.ini may
	 * still name it, and PHP fails every request there once it is gone. A
	 * file by that name the plugin did not write is left as it is. Falsify:
	 * tend the old stub only while this request's configuration names it —
	 * a site that moved the root's line runs wp-admin through a stale stub;
	 * delete it once the new stub is named — wp-admin fails on a missing
	 * prepend file; drop the marker check — a host's own file is overwritten.
	 */
	public function anOldStubNoLongerNamedIsKeptCurrentNeverDeleted(): bool
	{
		$stub = BasePrepend::ensureStub($this->dir);
		$old = $this->dir . DIRECTORY_SEPARATOR . 'prepend.php';
		$seen = [];
		foreach([$stub, '', '/srv/wordfence-waf.php'] as $ini)
		{
			file_put_contents($old, "<?php\n// ovos codesafe shield prepend v0 — an older plugin's\n");
			$seen[] = BasePrepend::tendOldStub($this->dir, $this->dir, BasePrepend::status($this->dir, $ini));
			$content = is_file($old) ? (string)file_get_contents($old) : '';
			$seen[] = str_contains($content, 'shield prepend v' . BasePrepend::STUB_VERSION) && str_contains($content, 'Prepend::run(__DIR__)');
		}
		file_put_contents($old, "<?php\n// a host's own file\n");
		$foreign = BasePrepend::tendOldStub($this->dir, $this->dir, BasePrepend::status($this->dir, $stub));
		
		return $seen === ['kept', true, 'kept', true, 'kept', true]
			&& $foreign === '' && file_get_contents($old) === "<?php\n// a host's own file\n"
			&& is_file($stub);
	}
	
	public function olderStubIsRewritten(): bool
	{
		$stub = BasePrepend::ensureStub($this->dir);
		file_put_contents($stub, "<?php\n// ovos codesafe shield prepend v0 — an older plugin's\n");
		BasePrepend::ensureStub($this->dir);
		
		return str_contains((string)file_get_contents($stub), 'shield prepend v' . BasePrepend::STUB_VERSION);
	}
	
	public function statusReadsInactiveActiveAndOther(): bool
	{
		$stub = BasePrepend::ensureStub($this->dir);
		
		return BasePrepend::status($this->dir, '')['state'] === 'inactive'
			&& BasePrepend::status($this->dir, 'none')['state'] === 'inactive'
			&& BasePrepend::status($this->dir, $stub)['state'] === 'active'
			&& BasePrepend::status($this->dir, str_replace('/', '\\', $stub))['state'] === 'active'
			&& BasePrepend::status($this->dir, '/srv/wordfence-waf.php')['state'] === 'other'
			&& BasePrepend::lines($this->dir)['htaccess'] === 'php_value auto_prepend_file "' . $stub . '"';
	}
	
	/**
	 * A rate rule on wp-login.php keyed by the login name: the spray against
	 * one account from many addresses trips it, another name does not, a
	 * request that is not a login POST is not counted, and a proven rule
	 * under enforce is a 429 with the seconds to the window's end. Counting
	 * needs APCu — the consent's prefix names it; without one the rule is
	 * skipped and the request passes.
	 */
	public function rateRuleOnTheLoginCountsTheNameTriedAndIsA429(): bool
	{
		if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
		{
			throw new SkipException('APCu is not enabled for this SAPI (apc.enable_cli).');
		}
		$rules = [['id' => 9, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'uri', 'op' => 'prefix', 'value' => '/wp-login.php',
			'ci' => true, 'mode' => 'proven', 'expires_at' => null, 'kind' => 'rate', 'rate' => ['key' => 'user', 'limit' => 2, 'window' => 60]]];
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => $rules,
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		BasePrepend::writeConsent($this->dir, ['prefix' => 'tests:prepend-rate:' . uniqid()] + self::ENFORCE);
		$login = fn(string $ip, string $name): ?array => BasePrepend::judge($this->dir,
			['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-login.php', 'HTTP_USER_AGENT' => 'Mozilla/5.0', 'REMOTE_ADDR' => $ip],
			['log' => $name, 'pwd' => 'x']);
		
		$spray = [$login('198.51.100.1', 'admin'), $login('198.51.100.2', 'Admin '), $login('198.51.100.3', 'admin')];
		$other = $login('198.51.100.4', 'editor');
		$page = BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/wp-login.php'));
		$limited = $spray[2]['verdict'] ?? null;
		
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$withoutApcu = true;
		for($i = 0; $i < 4; $i++)
		{
			$withoutApcu = $withoutApcu && $login('198.51.100.5', 'admin') === null;
		}
		
		return $spray[0] === null && $spray[1] === null
			&& $limited !== null && $limited->isBlock() && $limited->status() === 429 && $limited->kind() === Verdict::KIND_RATE
			&& $limited->retryAfter >= 1 && $limited->retryAfter <= 60
			&& ($spray[2]['report'][0] ?? '') === Verdict::KIND_RATE
			&& $other === null && $page === null
			&& $withoutApcu
			&& BasePrepend::loginName(['REQUEST_URI' => '/wp-login.php?action=login'], ['log' => ' Anna ']) === 'login:anna'
			&& BasePrepend::loginName(['REQUEST_URI' => '/wp-admin/'], ['log' => 'anna']) === ''
			&& BasePrepend::loginName(['REQUEST_URI' => '/wp-login.php'], []) === '';
	}
	
	// ---- the store's files (M13) ---------------------------------------------
	
	/**
	 * Every file the layer and the plugin write opens with the PHP exit: run
	 * by a web server that ignores the .htaccess, it prints nothing — the
	 * consent, the queue, the known set and the seen list alike
	 */
	public function everyStoreFileIsGuardedAndPrintsNothingWhenRun(): bool
	{
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'shield rule 7 refused GET /', ['rule' => 7]], ['ip' => '203.0.113.9']);
		BasePrepend::writeKnown($this->dir, '6.8', '1.0.3', ['wp-admin/index.php' => 'core']);
		BasePrepend::forget($this->dir, []);
		$printed = '';
		foreach([BasePrepend::CONSENT, BasePrepend::QUEUE, BasePrepend::ENTRIES, BasePrepend::SEEN] as $name)
		{
			$path = $this->dir . DIRECTORY_SEPARATOR . $name;
			if(str_starts_with((string)file_get_contents($path), BasePrepend::GUARD) === false || str_ends_with($name, '.php') === false)
			{
				return false;
			}
			$output = [];
			exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($path), $output);
			$printed .= implode('', $output);
		}
		
		return $printed === ''
			&& BasePrepend::consent($this->dir)['detect'] === true
			&& BasePrepend::known($this->dir)['known'] === ['wp-admin/index.php' => 'core']
			&& BasePrepend::drain($this->dir, static fn(): null => null) === 1;
	}
	
	/**
	 * The kernel writes its ruleset as plain JSON, so its NAME is what keeps
	 * it from the web: drawn at random the first time, kept on every rewrite,
	 * never the old fixed shield.json
	 */
	public function theRulesetsNameIsDrawnOnceAndKept(): bool
	{
		$consent = self::ENFORCE;
		unset($consent['rules']);
		BasePrepend::writeConsent($this->dir, $consent);
		$drawn = BasePrepend::consent($this->dir)['rules'];
		BasePrepend::writeConsent($this->dir, ['enforce' => false] + $consent);
		$kept = BasePrepend::consent($this->dir)['rules'];
		
		return preg_match(BasePrepend::RULES_PATTERN, $drawn) === 1
			&& $drawn !== BasePrepend::RULES
			&& $kept === $drawn
			&& BasePrepend::rules($this->dir) === $this->dir . DIRECTORY_SEPARATOR . $drawn;
	}
	
	/**
	 * RULE: a consent caught half-written, or empty, still has its ruleset:
	 * the path the adapter judges by is the store's ruleset file, and the
	 * next rewrite keeps that file's name instead of drawing a new one,
	 * which would leave every layer without rules until the next pull.
	 * Falsify: read an unreadable consent as no ruleset — the request is
	 * judged by nothing; or draw a name for it — the store grows a ruleset
	 * file a rewrite.
	 */
	public function aConsentCaughtMidWriteKeepsItsRuleset(): bool
	{
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		// an older ruleset beside the store's: the newest is the one a consent that cannot be read stood for
		$older = $this->dir . DIRECTORY_SEPARATOR . 'shield-cdcdcdcdcdcdcdcdcdcdcdcd.json';
		file_put_contents($older, (string)file_get_contents($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME));
		touch($older, time() - 120);
		$path = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
		$whole = (string)file_get_contents($path);
		file_put_contents($path, substr($whole, 0, intdiv(strlen($whole), 2)));
		$judgedBy = BasePrepend::rules($this->dir);
		$consent = self::ENFORCE;
		unset($consent['rules']);
		$rewritten = BasePrepend::writeConsent($this->dir, ['enforce' => false] + $consent);
		$kept = BasePrepend::consent($this->dir)['rules'] ?? '';
		file_put_contents($path, '');
		BasePrepend::writeConsent($this->dir, $consent);
		$keptEmpty = BasePrepend::consent($this->dir)['rules'] ?? '';
		
		return $judgedBy === $this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME && $rewritten === true
			&& $kept === self::RULES_NAME && $keptEmpty === self::RULES_NAME
			&& count(glob($this->dir . DIRECTORY_SEPARATOR . 'shield-*.json') ?: []) === 1;
	}
	
	/**
	 * RULE: a rewrite of the consent leaves the store one ruleset, the one it
	 * names, and no temp file a writer left behind a minute ago; a temp file
	 * younger than that is a writer still at work and stays. Falsify: keep
	 * every ruleset file — the store of a site that once drew names keeps
	 * them all.
	 */
	public function aRewriteLeavesTheStoreOneRuleset(): bool
	{
		$rules = (string)file_get_contents($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME);
		for($drawn = 0; $drawn < 10; $drawn++)
		{
			file_put_contents($this->dir . DIRECTORY_SEPARATOR . sprintf('shield-%024x.json', $drawn + 1), $rules);
		}
		$stale = $this->dir . DIRECTORY_SEPARATOR . 'shield-consent.php.0123456789abcdef.tmp.php';
		$fresh = $this->dir . DIRECTORY_SEPARATOR . 'shield-consent.php.fedcba9876543210.tmp.php';
		file_put_contents($stale, BasePrepend::GUARD . '{}');
		touch($stale, time() - 120);
		file_put_contents($fresh, BasePrepend::GUARD . '{}');
		$written = BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$left = array_map('basename', glob($this->dir . DIRECTORY_SEPARATOR . 'shield-*.json') ?: []);
		
		return $written === true && $left === [self::RULES_NAME] && is_file($stale) === false && is_file($fresh)
			&& BasePrepend::consent($this->dir)['rules'] === self::RULES_NAME;
	}
	
	/**
	 * RULE: writers rewriting the consent while readers read it, in
	 * processes of their own at once, as requests under two host names do:
	 * no reader finds it unreadable, every reader and writer keeps the one
	 * ruleset name, and the adapter's path to it never changes. Falsify:
	 * write the file in place — a reader between the truncation and the
	 * write reads nothing, and a writer that does draws a new name.
	 */
	public function a10AConsentRewrittenUnderReadersIsAlwaysWhole(): bool
	{
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$seen = $this->race(['writer', 'writer', 'writer', 'reader', 'reader', 'reader'], 150);
		$unreadable = 0;
		$names = [];
		$paths = [];
		foreach($seen as $one)
		{
			$unreadable+= (int)($one['unreadable'] ?? 1);
			$names = [...$names, ...($one['rules'] ?? [])];
			$paths = [...$paths, ...($one['paths'] ?? [])];
		}
		
		return count($seen) === 6 && $unreadable === 0 && array_values(array_unique($names)) === [self::RULES_NAME]
			&& array_values(array_unique($paths)) === [$this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME]
			&& BasePrepend::consent($this->dir)['rules'] === self::RULES_NAME;
	}
	
	/**
	 * 1.0.2's plain-JSON store, brought over: the queue and the seen list keep
	 * what was not sent yet, the ruleset is renamed to the drawn name, and no
	 * old file is left for a web server to serve
	 */
	public function migrateBringsThe102StoreBehindTheGuard(): bool
	{
		$old = $this->dir . DIRECTORY_SEPARATOR;
		$rules = (string)file_get_contents($old . self::RULES_NAME);
		unlink($old . self::RULES_NAME);
		file_put_contents($old . 'shield.json', $rules);
		file_put_contents($old . 'shield-consent.json', '{"detect":true}');
		file_put_contents($old . 'shield-reports.json', '[{"kind":"shield_block","message":"m","extra":{"rule":7},"context":{"ip":"203.0.113.9"}}]');
		file_put_contents($old . 'entries-seen.json', '{"paths":{"evil.php":{"n":1}},"dropped":0}');
		file_put_contents($old . 'entries.json', '{"core":"6.8","plugin":"1.0.2","known":{"wp-admin/index.php":"core"}}');
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$moved = BasePrepend::migrate($this->dir);
		$left = glob($old . '*.json');
		
		return $moved === 5
			&& $left === [$old . self::RULES_NAME]
			&& file_get_contents($old . self::RULES_NAME) === $rules
			&& BasePrepend::judge($this->dir, $this->server(self::BOT)) !== null
			&& isset(BasePrepend::seen($this->dir)['paths']['evil.php'])
			&& BasePrepend::known($this->dir)['plugin'] === '1.0.2'
			&& BasePrepend::drain($this->dir, static fn(): null => null) === 1;
	}
	
	/**
	 * CODESAFE_STORE_DIR: the data carried to the new directory, the stub's
	 * directory emptied of it — the consent, the queue file, a slot's records
	 * and the ruleset
	 */
	public function migrateCarriesTheStoreToAnotherDirectory(): bool
	{
		$to = $this->dir . DIRECTORY_SEPARATOR . 'outside';
		mkdir($to);
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'm', ['rule' => 7]], []);
		BasePrepend::writeConsent($to, self::ENFORCE);
		$moved = BasePrepend::migrate($this->dir, $to);
		
		return $moved === 4
			&& glob($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_PART . '*') === []
			&& is_file($this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT) === false
			&& is_file($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE) === false
			&& is_file($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME) === false
			&& is_file($to . DIRECTORY_SEPARATOR . self::RULES_NAME)
			&& BasePrepend::drain($to, static fn(): null => null) === 1;
	}
	
	/**
	 * The uri a queued report carries is scrubbed BEFORE the file holds it: a
	 * password-reset key never reaches the disk, encoded or carried inside a
	 * redirect. The login name and the e-mail stay as written since 1.0.6 —
	 * codesafe masks them on arrival and keeps the original for a reveal
	 */
	public function aQueuedUriIsScrubbedBeforeItIsWritten(): bool
	{
		$uri = '/wp-login.php?action=rp&key=Zx9SecretResetKey20&login=marcin&email=john.doe%40example.com&rp_key=Other1Secret'
			. '&%74oken%3DEncodedSecret9&redirect_to=https%3A%2F%2Fsite.test%2F%3Fpwd%3DNestedSecret8';
		$server = ['HTTP_REFERER' => 'https://site.test/?pass=hunter2&user=john.doe@example.com'] + $this->server(self::BOT, $uri);
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'm', ['rule' => 7]], BasePrepend::contextOf($server, 403));
		// every file the queue keeps: the refusal's own one holds the report
		$raw = implode('', array_map(file_get_contents(...), glob($this->dir . DIRECTORY_SEPARATOR . 'shield-reports*.php') ?: []));
		$context = BasePrepend::contextOf($server, 403);
		
		return str_contains($raw, 'login=marcin')
			&& str_contains($raw, 'Zx9SecretResetKey20') === false
			&& str_contains($raw, 'Other1Secret') === false
			&& str_contains($raw, 'hunter2') === false
			&& str_contains($raw, 'EncodedSecret9') === false
			&& str_contains($raw, 'NestedSecret8') === false
			&& $context['uri'] === '/wp-login.php?action=rp&key=[redacted]&login=marcin&email=john.doe%40example.com&rp_key=[redacted]'
				. '&token=[redacted]&redirect_to=https%3A%2F%2Fsite.test%2F%3Fpwd%3D[redacted]'
			&& $context['referer'] === 'https://site.test/?pass=[redacted]&user=john.doe@example.com';
	}
	
	/**
	 * The layer restates the Redactor's lists and its query scrub — it may
	 * load no other class — so the copies are held to the originals here: a
	 * name added to one and not the other, or a decoding rule, fails this, not
	 * a site. On a query the two answer alike; the path is the Redactor's
	 * alone (token-shaped segments, on the drain)
	 */
	public function theLayersCopiesOfTheRedactorsListsAreTheRedactors(): bool
	{
		$redactor = new ReflectionClass(Redactor::class);
		$corpus = [
			'/wp-login.php?action=rp&key=K9&login=marcin&email=john.doe%40example.com',
			'/?%74oken=abc&a=1',
			'/?token%3Dabc&b=2',
			'/?x=1&%2574oken%253Dabc',
			'/wp-login.php?redirect_to=https%3A%2F%2Fsite.test%2Fwp-admin%2F%3Fpwd%3Dhunter2%26user%3Dmarcin',
			'/?redirect_to=%2Fwp-admin%2F%3Faction%3Dx%26_wpnonce%3Dabc123',
			'/?opts[api_key]=x&opts[name]=y&card_number=4111',
			'/?q=a%3Db&empty=&&lone',
			'/?pass=x#frag',
			'/plain/path',
			'',
		];
		foreach($corpus as $uri)
		{
			if(BasePrepend::scrubUri($uri) !== Redactor::scrubUrl($uri, identities: false))
			{
				return false;
			}
		}
		
		return BasePrepend::SECRET_NAMES === $redactor->getConstant('SECRET_NAMES')
			&& BasePrepend::QUERY_NAMES === Redactor::QUERY_NAMES;
	}
	
	// ---- the visitor's address (M5) -----------------------------------------
	
	/**
	 * REMOTE_ADDR unless a header is named AND REMOTE_ADDR is a trusted proxy;
	 * a list is walked from the right past the trusted hops; anything that is
	 * not an address falls back
	 */
	public function clientIpTakesTheHeaderOnlyFromATrustedProxy(): bool
	{
		$cf = ['REMOTE_ADDR' => '173.245.48.7', 'HTTP_CF_CONNECTING_IP' => '198.51.100.23'];
		$spoof = ['REMOTE_ADDR' => '203.0.113.9', 'HTTP_CF_CONNECTING_IP' => '198.51.100.23'];
		$chain = ['REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => '192.0.2.66, 198.51.100.23, 10.0.0.7'];
		$ranges = ['173.245.48.0/20', '10.0.0.0/8'];
		
		return BasePrepend::clientIp($cf) === '173.245.48.7'
			&& BasePrepend::clientIp($cf, 'CF-Connecting-IP') === '173.245.48.7'
			&& BasePrepend::clientIp($cf, 'CF-Connecting-IP', $ranges) === '198.51.100.23'
			&& BasePrepend::clientIp($spoof, 'CF-Connecting-IP', $ranges) === '203.0.113.9'
			&& BasePrepend::clientIp($chain, 'X-Forwarded-For', $ranges) === '198.51.100.23'
			&& BasePrepend::clientIp(['HTTP_X_FORWARDED_FOR' => 'not-an-ip'] + $chain, 'X-Forwarded-For', $ranges) === '10.0.0.2'
			&& BasePrepend::clientIp(['HTTP_X_FORWARDED_FOR' => '[2001:db8::5]:443'] + $chain, 'X-Forwarded-For', $ranges) === '2001:db8::5'
			&& BasePrepend::clientIp(['HTTP_CF_CONNECTING_IP' => ''] + $cf, 'CF-Connecting-IP', $ranges) === '173.245.48.7';
	}
	
	/**
	 * The layer judges and queues with the address the consent's proxy names:
	 * an ip rule on the visitor matches behind the proxy, and the queued row
	 * carries the visitor, not the edge
	 */
	public function theLayerJudgesAndQueuesTheForwardedVisitor(): bool
	{
		$rules = [['id' => 11, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'ip', 'op' => 'cidr', 'value' => '198.51.100.0/24',
			'ci' => true, 'mode' => 'proven', 'expires_at' => null]];
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => $rules,
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$server = ['REMOTE_ADDR' => '173.245.48.7', 'HTTP_CF_CONNECTING_IP' => '198.51.100.23'] + $this->server('Mozilla/5.0', '/');
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$direct = BasePrepend::judge($this->dir, $server);
		BasePrepend::writeConsent($this->dir, ['proxy_header' => 'CF-Connecting-IP', 'proxies' => ['173.245.48.0/20']] + self::ENFORCE);
		$proxied = BasePrepend::judge($this->dir, $server);
		$consent = BasePrepend::consent($this->dir);
		$ip = BasePrepend::clientIp($server, $consent['proxy_header'], $consent['proxies']);
		
		return $direct === null
			&& $proxied !== null && $proxied['verdict']->isBlock()
			&& BasePrepend::contextOf($server, 403, $ip)['ip'] === '198.51.100.23'
			&& BasePrepend::contextOf($server, 403)['ip'] === '173.245.48.7';
	}
	
	/**
	 * RULE: the mu-plugin (ovos/codesafe docs/plans/shield-auto-deploy.md P7.g)
	 * is written once into a directory it makes, lints, names this layer's
	 * Prepend.php and store and a Plugin Name, is left alone while current
	 * and rewritten when not; a file by its name it did not write is never
	 * overwritten nor removed, its own is removed. Falsify: overwrite any file
	 * by that name — a site's own mu-plugin of that name is gone on the
	 * plugin's next request.
	 */
	public function theMuPluginIsKeptCurrentAndNeverOverAnotherFile(): bool
	{
		$mu = $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins';
		$path = BasePrepend::ensureMuPlugin($this->dir, $mu);
		$first = is_file($path) ? (string)file_get_contents($path) : '';
		exec(PHP_BINARY . ' -l ' . escapeshellarg($path) . ' 2>&1', $output, $lint);
		$mtime = filemtime($path);
		sleep(1);
		$kept = BasePrepend::ensureMuPlugin($this->dir, $mu) === $path && filemtime($path) === $mtime;
		file_put_contents($path, str_replace(var_export($this->dir, true), var_export('/elsewhere', true), $first));
		$rewritten = BasePrepend::ensureMuPlugin($this->dir, $mu) === $path && (string)file_get_contents($path) === $first;
		
		$foreign = $this->dir . DIRECTORY_SEPARATOR . 'mu-foreign';
		mkdir($foreign, 0700, true);
		$theirs = $foreign . DIRECTORY_SEPARATOR . BasePrepend::MU_PLUGIN;
		file_put_contents($theirs, "<?php // a site's own\n");
		$untouched = BasePrepend::ensureMuPlugin($this->dir, $foreign) === ''
			&& BasePrepend::removeMuPlugin($foreign) === false
			&& (string)file_get_contents($theirs) === "<?php // a site's own\n";
		
		return $path === $mu . DIRECTORY_SEPARATOR . BasePrepend::MU_PLUGIN
			&& $lint === 0
			&& str_contains($first, 'Plugin Name:')
			&& str_contains($first, BasePrepend::MU_MARKER . ' v' . BasePrepend::MU_VERSION)
			&& str_contains($first, str_replace('\\', '/', realpath(__DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php')))
			&& str_contains($first, 'Prepend::run(' . var_export($this->dir, true) . ')')
			&& str_contains($first, 'PHP_VERSION_ID >= 80300')
			&& $kept && $rewritten && $untouched
			&& BasePrepend::removeMuPlugin($mu) && is_file($path) === false
			&& BasePrepend::removeMuPlugin($mu) === false;
	}
	
	/**
	 * RULE: judge() says whether the kernel judged the request — true for a
	 * request it judged, a passed one included; false where the layer left it
	 * alone (no consent, a login cookie where WordPress runs). run() reads it
	 * to tell the plugins_loaded adapter not to judge a passed request again.
	 * Falsify: answer true for a signed-in request — the adapter skips it and
	 * nothing judges it at all.
	 */
	public function theJudgeSaysWhetherItJudged(): bool
	{
		$root = $this->site();
		$without = null;
		BasePrepend::judge($this->dir, $this->server(self::BOT), [], [], null, null, $without);
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$passed = null;
		$plain = BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/', $root . '/index.php'), [], [], null, null, $passed);
		$blocked = null;
		BasePrepend::judge($this->dir, $this->server(self::BOT), [], [], null, null, $blocked);
		$signedIn = null;
		BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/?include=../../etc/passwd', $root . '/index.php'), [], ['wordpress_logged_in_abc123' => 'x'],
			null, null, $signedIn);
		
		return $without === false && $plain === null && $passed === true && $blocked === true && $signedIn === false;
	}
	
	/**
	 * RULE: what a REST request carrying Basic credentials to a file
	 * WordPress runs through waits on — a rule for anonymous callers — is the
	 * plugins_loaded judge's, not this layer's: an application password makes
	 * it a user's only once WordPress checks it — whether the server parsed
	 * the credentials or the header still holds them, addressed by path or by
	 * rest_route, under the REST prefix the consent keeps; anything else is
	 * judged here as before. Falsify: judge it as anonymous — an
	 * integration's REST call is refused before WordPress could tell who it is.
	 */
	public function aRestRequestWithBasicCredentialsIsLeftToTheAdapter(): bool
	{
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => [['id' => 43, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null,
				'who' => 'anonymous', 'conditions' => [['target' => 'query:probe', 'test' => 'equals', 'value' => '1']]]],
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$root = $this->site();
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$basic = ['HTTP_AUTHORIZATION' => 'Basic ' . base64_encode('integration:abcd 1234')];
		$request = fn(string $uri, array $extra = [], string $script = '/index.php'): array => $extra + $this->server('Mozilla/5.0', $uri, $root . $script);
		$ran = null;
		$header = BasePrepend::judge($this->dir, $request('/wp-json/fx/v1/save?probe=1', $basic), [], [], null, null, $ran);
		$headerRan = $ran;
		$parsed = BasePrepend::judge($this->dir, $request('/wp-json/fx/v1/save?probe=1', ['PHP_AUTH_USER' => 'integration', 'PHP_AUTH_PW' => 'abcd']));
		$route = BasePrepend::judge($this->dir, $request('/?rest_route=/fx/v1/save&probe=1', $basic));
		$posted = BasePrepend::judge($this->dir, $request('/?probe=1', $basic), ['rest_route' => '/fx/v1/save']);
		$without = BasePrepend::judge($this->dir, $request('/wp-json/fx/v1/save?probe=1'));
		$page = BasePrepend::judge($this->dir, $request('/shop/?probe=1', $basic));
		$file = BasePrepend::judge($this->dir, $request('/wp-content/plugins/some-plugin/file.php/wp-json/x?probe=1', $basic,
			'/wp-content/plugins/some-plugin/file.php'));
		// the site's own prefix: /api/ is the REST API, /wp-json/ no longer is
		BasePrepend::writeConsent($this->dir, ['root' => $root, 'rest_prefix' => 'api'] + self::ENFORCE);
		$custom = BasePrepend::judge($this->dir, $request('/api/fx/v1/save?probe=1', $basic));
		$default = BasePrepend::judge($this->dir, $request('/wp-json/fx/v1/save?probe=1', $basic));
		
		return $header === null && $headerRan === false
			&& $parsed === null && $route === null && $posted === null
			&& ($without['verdict'] ?? null)?->isBlock() === true
			&& ($page['verdict'] ?? null)?->isBlock() === true
			&& ($file['verdict'] ?? null)?->isBlock() === true
			&& $custom === null
			&& ($default['verdict'] ?? null)?->isBlock() === true;
	}
	
	/**
	 * RULE: wp-admin's installer and upgrader and the network's activation
	 * page define WP_INSTALLING, under which WordPress loads no site plugin:
	 * no adapter will judge them, so this layer does, a login cookie or not;
	 * the rest of wp-admin and the root entries load WordPress whole.
	 * Falsify: count them as loading WordPress — a login cookie's NAME walks
	 * an exploit past both layers on install.php.
	 */
	public function theInstallerAndTheActivationPageLoadNoPlugins(): bool
	{
		$root = $this->site();
		foreach(['wp-admin/install.php', 'wp-admin/upgrade.php', 'wp-admin/setup-config.php', 'wp-activate.php'] as $file)
		{
			file_put_contents($root . '/' . $file, "<?php\n");
			if(BasePrepend::loadsWordPress(['SCRIPT_FILENAME' => $root . '/' . $file], $root))
			{
				return false;
			}
		}
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$observed = BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', '/wp-admin/install.php?include=../../etc/passwd', $root . '/wp-admin/install.php'), [],
			['wordpress_logged_in_x' => '1']);
		
		return BasePrepend::loadsWordPress(['SCRIPT_FILENAME' => $root . '/wp-admin/admin-ajax.php'], $root)
			&& BasePrepend::loadsWordPress(['SCRIPT_FILENAME' => $root . '/index.php'], $root)
			&& ($observed['verdict'] ?? null)?->outcome === Verdict::OBSERVE;
	}
	
	/**
	 * RULE: where WordPress lives in its own directory the site's index.php
	 * lies above the site root, and a request through it runs WordPress as
	 * one through the root's own index.php does: once a request through it
	 * told the plugin of the file, this layer leaves a caller with a login
	 * cookie on it to the adapter, which knows the user, and still refuses
	 * there what holds whoever asks. Before it is told, and on any other
	 * script outside the root, the caller is judged as no one. Falsify: never
	 * take the front controller told — an editor's own request to a route
	 * patched for anonymous callers is refused; take any index.php above the
	 * root — a login cookie's NAME walks past the patch on a script no
	 * adapter judges.
	 */
	public function aSignedInCallerThroughAFrontControllerAboveTheRootIsLeftToTheAdapter(): bool
	{
		$rules = [
			['id' => 7, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'ua', 'op' => 'contains',
				'value' => 'zz-prepend-bot', 'ci' => true, 'mode' => 'proven', 'expires_at' => null],
			['id' => 41, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven',
				'expires_at' => null, 'who' => 'anonymous',
				'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_save']]],
		];
		$ruleset = Ruleset::fromPayload(
			['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => $rules],
			time(),
			platforms: BasePrepend::platforms(),
		);
		$store = new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, '');
		$store->write($ruleset->toRecord(Kernel::sealKey(self::KEY)));
		[$front, $root] = $this->ownDirectory();
		$cookie = ['wordpress_logged_in_x' => '1'];
		$consent = ['root' => $root, 'prefix' => 'tests:prepend-front:' . uniqid()] + self::ENFORCE;
		$save = fn(string $script, array $cookies, string $agent = 'Mozilla/5.0'): ?array => BasePrepend::judge(
			$this->dir,
			$this->server($agent, '/?action=fx_save', $script),
			[],
			$cookies,
		);
		// the rule a request was refused by, 0 for a request not refused
		$refusedBy = static fn(?array $judged): int => ($judged['verdict'] ?? null)?->isBlock() === true
			? (int)$judged['verdict']->rule['id']
			: 0;
		BasePrepend::writeConsent($this->dir, $consent);
		$untold = $save($front, $cookie);
		$told = Adapter::frontSeen(['SCRIPT_FILENAME' => $front], $root, true);
		BasePrepend::writeConsent($this->dir, $consent + $told);
		$left = $save($front, $cookie);
		$visitor = $save($front, []);
		$bot = $save($front, $cookie, self::BOT);
		// scripts that are not the one told: beside it, below it outside the root, and outside the site
		$others = [];
		$scripts = [dirname($front) . '/other.php', dirname($front) . '/tools/index.php', $this->dir . '/outside.php'];
		foreach($scripts as $script)
		{
			$others[] = $refusedBy($save($script, $cookie));
		}
		
		return $refusedBy($untold) === 41
			&& $left === null
			&& $refusedBy($visitor) === 41
			&& $refusedBy($bot) === 7
			&& $others === [41, 41, 41];
	}
	
	/**
	 * RULE: the front controller the plugin tells of is the script of a
	 * request that runs WordPress as a front controller does, an index.php
	 * outside the site root in a directory above it — nothing else; and this
	 * layer takes it only while it is that file: one put in its place, a
	 * front told for another root, or a field that is not one, proves
	 * nothing. Falsify: tell of any script that loaded WordPress — a tool
	 * beside the site that includes wp-load.php makes every request to it
	 * skip the rules for anonymous callers on a login cookie's name; keep a
	 * front whose file changed — the script that replaced WordPress's
	 * index.php is left to an adapter that never runs.
	 */
	public function theFrontControllerToldIsOneFileAsItWas(): bool
	{
		[$front, $root] = $this->ownDirectory();
		$elsewhere = $this->site();
		$tool = dirname($front) . '/tools/index.php';
		$seen = static fn(string $script, bool $themed = true, ?string $from = null): array => Adapter::frontSeen(
			['SCRIPT_FILENAME' => $script],
			$from ?? $root,
			$themed,
		);
		$loads = static fn(string $script, mixed $told, ?string $from = null): bool => BasePrepend::loadsWordPress(
			['SCRIPT_FILENAME' => $script],
			$from ?? $root,
			$told,
		);
		$told = $seen($front);
		$shape = $told === ['front' => ['file' => $front, 'size' => filesize($front), 'mtime' => filemtime($front)]];
		// not run as a front controller runs it; the root's own; beside the root; below the front's directory;
		// no root; another root
		$none = [
			$seen($front, false),
			$seen($root . '/index.php'),
			$seen(dirname($front) . '/other.php'),
			$seen($tool),
			$seen($front, true, ''),
			$seen($front, true, $elsewhere),
		];
		$mark = ['size' => filesize($tool), 'mtime' => filemtime($tool)];
		// the same bytes of the same time under the same name, one directory further up
		$twin = dirname($front, 2) . '/index.php';
		copy($front, $twin);
		touch($twin, filemtime($front));
		clearstatcache();
		$refused = [
			$loads($front, $told['front'] ?? null, $elsewhere),
			$loads($front, $front),
			$loads($front, ['file' => $front]),
			$loads($front, ['file' => $front, 'size' => (string)filesize($front), 'mtime' => filemtime($front)]),
			$loads($front, null),
			$loads($tool, ['file' => $tool] + $mark),
			$loads(dirname($front) . '/other.php', ['file' => $front] + ($told['front'] ?? [])),
			$loads($twin, $told['front'] ?? null),
		];
		$taken = $loads($front, $told['front'] ?? null);
		// the same bytes at another time
		touch($front, filemtime($front) - 60);
		clearstatcache();
		$touched = $loads($front, $told['front'] ?? null);
		$retold = $seen($front);
		$again = $loads($front, $retold['front'] ?? null);
		// another file in its place, at the time the plugin was told of
		file_put_contents($front, "<?php\n// another application\n");
		touch($front, $retold['front']['mtime'] ?? 0);
		clearstatcache();
		$replaced = $loads($front, $retold['front'] ?? null);
		
		return $shape
			&& $none === [[], [], [], [], [], []]
			&& $refused === [false, false, false, false, false, false, false, false]
			&& $taken
			&& $touched === false
			&& $again
			&& $replaced === false;
	}
	
	/**
	 * RULE: the consent keeps the front controller a request told it of
	 * through every write that names none — only a request through that
	 * file can tell — takes a newer telling, and drops what is no front; a
	 * site that told none keeps a file without the field. Falsify: write
	 * only what is given — the next request to wp-admin rewrites the consent
	 * without it and the editor is refused again.
	 */
	public function theConsentKeepsTheFrontControllerItWasTold(): bool
	{
		[$front, $root] = $this->ownDirectory();
		$consent = ['root' => $root] + self::ENFORCE;
		$file = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
		$kept = fn(): mixed => BasePrepend::consent($this->dir)['front'] ?? null;
		BasePrepend::writeConsent($this->dir, $consent);
		$without = array_key_exists('front', (array)BasePrepend::consent($this->dir)) === false
			&& str_contains((string)file_get_contents($file), 'front') === false;
		$told = Adapter::frontSeen(['SCRIPT_FILENAME' => $front], $root, true);
		$wrote = BasePrepend::writeConsent($this->dir, $consent + $told);
		$with = $kept();
		// a request through another file tells none: nothing to write, and the field stays
		$rewrote = BasePrepend::writeConsent($this->dir, $consent);
		$stays = $kept();
		$newer = $told['front'] ?? [];
		$newer['mtime'] = ($newer['mtime'] ?? 0) + 5;
		BasePrepend::writeConsent($this->dir, $consent + ['front' => $newer]);
		$replaced = $kept();
		$other = ['file' => 'C:\\site\\index.php', 'size' => 1, 'mtime' => 1];
		BasePrepend::writeConsent($this->dir, $consent + ['front' => $other]);
		$dropped = array_key_exists('front', (array)BasePrepend::consent($this->dir)) === false;
		BasePrepend::writeConsent($this->dir, $consent + $told);
		$mistyped = ['size' => (string)($told['front']['size'] ?? 0)] + ($told['front'] ?? []);
		BasePrepend::writeConsent($this->dir, $consent + ['front' => $mistyped]);
		$dropped = $dropped && array_key_exists('front', (array)BasePrepend::consent($this->dir)) === false;
		
		return $without
			&& $told !== []
			&& $wrote
			&& $with === $told['front']
			&& $rewrote === false
			&& $stays === $told['front']
			&& $replaced === $newer
			&& $dropped;
	}
	
	/**
	 * RULE: the consent the plugin builds for a request names the front
	 * controller where the request runs WordPress through an index.php above
	 * the site root, and none on a request through any other file or one
	 * that does not run WordPress as a front controller does. Falsify: build
	 * the consent without it — no request ever tells the layer before
	 * WordPress of the file, and a signed-in caller stays judged as no one.
	 */
	public function thePluginTellsTheConsentOfTheFrontControllerARequestRanThrough(): bool
	{
		[$front, $root] = $this->ownDirectory();
		$given = ['dir' => $this->dir, 'root' => $root, 'wp' => [], 'call' => 'front'];
		$built = fn(string $script, bool $themed): mixed => json_decode(
			$this->fixture(PHP_BINARY, $given + ['script' => $script, 'themed' => $themed]),
			true,
		);
		$expected = ['file' => $front, 'size' => filesize($front), 'mtime' => filemtime($front)];
		
		return $built($front, true) === $expected
			&& $built($front, false) === ['none' => true]
			&& $built($root . '/wp-admin/admin-ajax.php', true) === ['none' => true]
			&& $built($root . '/index.php', true) === ['none' => true];
	}
	
	/**
	 * RULE: the kill switch the stages inside WordPress read is the one the
	 * plugin's configuration reads, under both its names. Falsify: read
	 * another name — the switch stops the plugin and not the stage before
	 * it.
	 */
	public function theKillSwitchTheEarlyStagesReadIsTheConfigurationsOwn(): bool
	{
		$name = (new Config())->constantName('shield_kill');
		
		return BasePrepend::KILL_CONSTANTS === [$name, Legacy::CONSTANT_PREFIX . 'SHIELD_KILL'];
	}
	
	/**
	 * RULE: the layer hands the kernel the host's request bag ($_REQUEST)
	 * beside the query and the form, so a request: rule meets a value a
	 * cookie put there. Falsify: build the facts without it — a handler that
	 * reads $_REQUEST before WordPress rebuilds it gets the cookie's value
	 * past the rule.
	 */
	public function theRequestBagReachesTheKernel(): bool
	{
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => [['id' => 44, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null,
				'who' => 'anyone', 'conditions' => [['target' => 'path', 'test' => 'suffix', 'value' => '/file.php'],
				['target' => 'request:action', 'test' => 'equals', 'value' => 'fx_delete']]]],
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$server = $this->server('Mozilla/5.0', '/wp-content/plugins/some-plugin/file.php?action=benign');
		$bag = BasePrepend::judge($this->dir, $server, [], ['action' => 'fx_delete'], null, null, $ran, ['action' => 'benign'], [], null, ['action' => 'fx_delete']);
		$none = BasePrepend::judge($this->dir, $server, [], ['action' => 'fx_delete'], null, null, $ran, ['action' => 'benign']);
		
		return ($bag['verdict'] ?? null)?->isBlock() === true && $none === null;
	}
	
	/**
	 * RULE: the consent carries the site's REST prefix — read back without its
	 * slashes, unknown ('') from a consent that never had one — and a writer that
	 * does not know it (the plugin before plugins_loaded, the deactivation)
	 * keeps the one there. Falsify: default it on every write — the early
	 * layers lose a custom prefix on the next request.
	 */
	public function theConsentCarriesTheRestPrefixAndKeepsIt(): bool
	{
		$consent = self::ENFORCE;
		unset($consent['rest_prefix']);
		BasePrepend::write($this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT, $consent);
		$older = BasePrepend::consent($this->dir)['rest_prefix'];
		$unchanged = BasePrepend::writeConsent($this->dir, $consent);
		$written = BasePrepend::writeConsent($this->dir, ['rest_prefix' => '/api/v2/'] + $consent);
		$read = BasePrepend::consent($this->dir)['rest_prefix'];
		$kept = BasePrepend::writeConsent($this->dir, $consent);
		$changed = BasePrepend::writeConsent($this->dir, ['enforce' => false] + $consent);
		
		return $older === '' && $unchanged === false
			&& $written === true && $read === 'api/v2'
			&& $kept === false
			&& $changed === true && BasePrepend::consent($this->dir)['rest_prefix'] === 'api/v2';
	}
	
	/**
	 * RULE: writeRestPrefix() rewrites the consent only when the prefix changed
	 * — a slash more or less is no change — keeps everything else in it, and
	 * writes nothing where there is no consent yet. Falsify: write on every
	 * call — the init hook writes a file on every request.
	 */
	public function theRestPrefixIsWrittenOnlyWhenItChanged(): bool
	{
		$none = BasePrepend::writeRestPrefix($this->dir, 'api');
		$noFile = is_file($this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT) === false;
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$same = BasePrepend::writeRestPrefix($this->dir, 'wp-json');
		$slashed = BasePrepend::writeRestPrefix($this->dir, '/wp-json/');
		$changed = BasePrepend::writeRestPrefix($this->dir, 'api');
		$again = BasePrepend::writeRestPrefix($this->dir, 'api/');
		$expected = self::ENFORCE;
		$expected['rest_prefix'] = 'api';
		
		return $none === false && $noFile
			&& $same === false && $slashed === false
			&& $changed === true && $again === false
			&& BasePrepend::consent($this->dir) === $expected;
	}
	
	/**
	 * RULE: the writers that change one field of the consent keep a network's
	 * must-use directory. Falsify: write the field anew without the current
	 * one — the next sign-in or upload takes it out of a network's consent,
	 * and a token before WordPress is left again whatever the must-use file.
	 */
	public function theOneFieldWritersKeepTheNetworksMustUseDirectory(): bool
	{
		$mu = $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins';
		BasePrepend::writeConsent($this->dir, ['network_mu' => $mu] + self::ENFORCE);
		$kept = fn(): bool => (BasePrepend::consent($this->dir)['network_mu'] ?? null) === $mu;
		$prefix = BasePrepend::writeRestPrefix($this->dir, 'api') && $kept();
		$cookie = BasePrepend::writeLoginCookie($this->dir, 'wordpress_logged_in_' . md5('alpha.test')) && $kept();
		$uploads = BasePrepend::writeUploads($this->dir, ['/srv/a/uploads']) && $kept();
		
		return $prefix && $cookie && $uploads;
	}
	
	/**
	 * RULE: a consent write asks whether the request's view of the active
	 * plugins is out of date only where it switches the early layers on: the
	 * file is missing or unreadable, or has detection and the executed-file
	 * watch both off, and the consent wanted has either on. Asked under the
	 * consent's lock: answered yes, nothing is written, answered no, the
	 * write is made. A change between two consents that are on, a switch-off
	 * and a write that leaves the layers off ask nothing. Falsify: ask on
	 * every write — every settings change pays a database query; ask only
	 * where there is no file — a request that loaded the plugin before a
	 * deactivation was saved switches the off consent on again; ask before
	 * the lock — a deactivation's last write can fall between the answer and
	 * the write.
	 */
	public function aConsentWriteAsksWhetherTheRequestIsStaleOnlyWhereItSwitchesTheLayersOn(): bool
	{
		$path = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
		$off = ['detect' => false, 'enforce' => false, 'entries' => false] + self::ENFORCE;
		$watch = ['entries' => true] + $off;
		[$stale, $asked, $locked] = $this->staleAnswer();
		// from no file, a file's bytes or a consent written first, the write of $wanted: whether it wrote, how often it asked
		$case = function(array|string|null $from, array $wanted, bool $answer) use ($path, $stale, $asked): array
		{
			if(is_file($path))
			{
				unlink($path);
			}
			if(is_string($from))
			{
				file_put_contents($path, $from);
			}
			elseif($from !== null)
			{
				BasePrepend::writeConsent($this->dir, $from);
			}
			$before = $asked();
			$written = BasePrepend::writeConsent($this->dir, $wanted, $stale($answer));
			
			return [$written, $asked() - $before];
		};
		$seen = [
			'none' => $case(null, self::ENFORCE, true),
			'unreadable' => $case(BasePrepend::GUARD . '{"cut', self::ENFORCE, true),
			'off' => $case($off, self::ENFORCE, true),
			'watch' => $case($off, $watch, true),
			'current' => $case($off, self::ENFORCE, false),
			'between' => $case(self::ENFORCE, ['enforce' => false] + self::ENFORCE, true),
			'watch-on' => $case($watch, ['detect' => true] + $watch, true),
			'switch-off' => $case(self::ENFORCE, $off, true),
			'stays-off' => $case($off, ['prefix' => 'other:'] + $off, true),
			'unchanged' => $case(self::ENFORCE, self::ENFORCE, true),
		];
		
		return $seen === ['none' => [false, 1], 'unreadable' => [false, 1], 'off' => [false, 1], 'watch' => [false, 1], 'current' => [true, 1],
			'between' => [true, 0], 'watch-on' => [true, 0], 'switch-off' => [true, 0], 'stays-off' => [true, 0], 'unchanged' => [false, 0]]
			&& BasePrepend::consent($this->dir)['detect'] === true && $locked();
	}
	
	/**
	 * RULE: writing the must-use file where there is none switches that
	 * stage on: it asks, under the consent's lock, whether the request's
	 * view of the active plugins is out of date, and writes nothing where it
	 * is. A file in place, or another version's file rewritten, asks
	 * nothing. Falsify: write it on the request's settings alone — a request
	 * that loaded the plugin before a deactivation was saved puts the file
	 * back; ask for every file — every request pays a database query.
	 */
	public function aMustUseFileWrittenWhereThereIsNoneAsksWhetherTheRequestIsStale(): bool
	{
		$muDir = $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins';
		$file = $muDir . DIRECTORY_SEPARATOR . BasePrepend::MU_PLUGIN;
		[$stale, $asked, $locked] = $this->staleAnswer();
		// from the file given (null for none), the must-use step: whether it is there after, and how often it asked
		$case = function(?string $from, bool $answer) use ($muDir, $file, $stale, $asked): array
		{
			if(is_file($file))
			{
				unlink($file);
			}
			if($from !== null)
			{
				file_put_contents($file, $from);
			}
			$before = $asked();
			$written = BasePrepend::ensureMuPlugin($this->dir, $muDir, $stale($answer));
			
			return [$written === $file, is_file($file), $asked() - $before];
		};
		$current = BasePrepend::muPluginText(BasePrepend::source(), var_export($this->dir, true));
		$seen = [
			'stale' => $case(null, true),
			'current' => $case(null, false),
			'in-place' => $case($current, true),
			'other-version' => $case(str_replace('::run(', '::run(/* older */ ', $current), true),
		];
		
		return $seen === ['stale' => [false, false, 1], 'current' => [true, true, 1], 'in-place' => [true, true, 0], 'other-version' => [true, true, 0]]
			&& (string)file_get_contents($file) === $current && $locked();
	}
	
	/**
	 * RULE: a write that would switch the early layers on asks whether the
	 * request's view of the active plugins is out of date only once its new
	 * file is written beside the old one. Where the store or the must-use
	 * directory cannot be written it asks nothing, and the must-use file
	 * takes no lock: the write fails and the consent stays as it was. Where
	 * they can be written it asks once for each. A refused write leaves no
	 * temp file behind, and the consent as it was, also where the write
	 * would have switched something off besides. Falsify: ask before the
	 * temp is written — a store or a must-use directory that cannot be
	 * written costs a query on every request, the must-use file a lock too;
	 * keep the temp of a refused write — every refused request leaves a
	 * file; treat a refused write as a failed one — the consent it would
	 * have switched off is removed or emptied.
	 */
	public function aSwitchOnIsAskedAboutOnlyOnceItsFileIsWritten(): bool
	{
		$muDir = $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins';
		$consent = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
		$lock = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT_LOCK;
		$probe = StoreProbe::SCHEME . '://';
		mkdir($muDir);
		[$stale, $asked] = $this->staleAnswer();
		// the temps left in the store and in the must-use directory
		$temps = fn(): array => [...(glob($this->dir . DIRECTORY_SEPARATOR . '*.tmp*') ?: []), ...(glob($muDir . DIRECTORY_SEPARATOR . '*.tmp') ?: [])];
		$registered = @stream_wrapper_register(StoreProbe::SCHEME, StoreProbe::class);
		try
		{
			// the consent emptied in place, as a deactivation leaves it where the store cannot be written; both directories read-only
			file_put_contents($consent, '');
			if(is_file($lock))
			{
				unlink($lock);
			}
			StoreProbe::$readOnly = true;
			$before = $asked();
			$readOnly = [
				BasePrepend::writeConsent($probe . $this->dir, self::ENFORCE, $stale(false)),
				BasePrepend::ensureMuPlugin($this->dir, $probe . $muDir, $stale(false)),
				$asked() - $before,
				is_file($lock),
				(string)file_get_contents($consent),
			];
			StoreProbe::$readOnly = false;
			// the same where both can be written: asked once each, both written
			$before = $asked();
			$writable = [
				BasePrepend::writeConsent($probe . $this->dir, self::ENFORCE, $stale(false)),
				BasePrepend::ensureMuPlugin($this->dir, $probe . $muDir, $stale(false)) === $probe . $muDir . DIRECTORY_SEPARATOR . BasePrepend::MU_PLUGIN,
				$asked() - $before,
			];
			// refused: a consent with blocking on and both boxes off, the write turning the watch on and blocking off; no must-use file
			BasePrepend::writeConsent($this->dir, ['detect' => false, 'entries' => false] + self::ENFORCE);
			BasePrepend::removeMuPlugin($muDir);
			$kept = (string)file_get_contents($consent);
			$before = $asked();
			$refused = [
				BasePrepend::writeConsent($this->dir, ['detect' => false, 'entries' => true, 'enforce' => false] + self::ENFORCE, $stale(true)),
				BasePrepend::ensureMuPlugin($this->dir, $muDir, $stale(true)),
				$asked() - $before,
				(string)file_get_contents($consent) === $kept,
				is_file($muDir . DIRECTORY_SEPARATOR . BasePrepend::MU_PLUGIN),
				$temps(),
			];
		}
		finally
		{
			StoreProbe::$readOnly = false;
			if($registered)
			{
				stream_wrapper_unregister(StoreProbe::SCHEME);
			}
		}
		
		return $readOnly === [false, '', 0, false, ''] && $writable === [true, true, 2] && $refused === [false, '', 2, true, false, []];
	}
	
	/**
	 * A gate for writeConsent() and ensureMuPlugin(): a closure that answers
	 * the given answer to whether the request is stale, how often one was
	 * asked, and whether every one was asked while another could not take
	 * the consent's lock
	 *
	 * @return array{0: Closure(bool): Closure(): bool, 1: Closure(): int, 2: Closure(): bool}
	 */
	protected function staleAnswer(): array
	{
		$asked = 0;
		$locked = true;
		$lock = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT_LOCK;
		$stale = static function(bool $answer) use (&$asked, &$locked, $lock): Closure
		{
			return static function() use ($answer, &$asked, &$locked, $lock): bool
			{
				$asked++;
				$handle = fopen($lock, 'c');
				$locked = $locked && flock($handle, LOCK_EX | LOCK_NB) === false;
				fclose($handle);
				
				return $answer;
			};
		};
		
		return [$stale, static function() use (&$asked): int
		{
			return $asked;
		}, static function() use (&$locked): bool
		{
			return $locked;
		}];
	}
	
	// ---- the guard: WordPress's update working directories -------------------
	
	/**
	 * RULE: a script under wp-content/upgrade/ or upgrade-temp-backup/ is
	 * refused before any rule, measured on its resolved path — a staged core
	 * copy, a parked plugin, one reached through `..`, the content directory
	 * spelled in another case — and reported as a shield_block with the
	 * guard's fixed message and its path below the content directory. A
	 * plugin's file, upgrade.php beside the directory, a directory merely
	 * starting with its name, a file outside the site, a missing file and an
	 * unknown content directory are left to the rules. Falsify: compare the
	 * top directory as a prefix — upgraded/ is refused; compare with case —
	 * the content directory spelled in upper case lets the staged copy run.
	 */
	public function theGuardRefusesAScriptInTheUpgradeWorkingDirectories(): bool
	{
		$root = $this->site();
		$content = $root . '/wp-content';
		$consent = ['content' => $content] + self::ENFORCE;
		$staged = $this->stage($root, self::STAGED);
		$parked = $this->stage($root, 'wp-content/upgrade-temp-backup/plugins/akismet/akismet.php');
		$beside = $this->stage($root, 'wp-content/upgrade.php');
		$prefixed = $this->stage($root, 'wp-content/upgraded/x.php');
		$guard = static fn(string $script, array $with = []): ?array => BasePrepend::guard(['SCRIPT_FILENAME' => $script], $with + $consent);
		$refused = $guard($staged);
		
		return $refused !== null && $refused['block'] === true
			&& $refused['report'] === [Verdict::KIND_BLOCK, BasePrepend::GUARD_REFUSED,
				['guard' => 'upgrade_dir', 'action' => 'upgrade_dir', 'matched' => 'upgrade/wordpress-7.1.3-a1b2c3/wordpress/wp-admin/setup-config.php']]
			&& ($guard($parked)['report'][2]['matched'] ?? '') === 'upgrade-temp-backup/plugins/akismet/akismet.php'
			&& ($guard($content . '/plugins/../upgrade/wordpress-7.1.3-a1b2c3/wordpress/wp-admin/setup-config.php')['block'] ?? false) === true
			&& ($guard($staged, ['content' => strtoupper($content)])['block'] ?? false) === true
			&& $guard($root . '/wp-content/plugins/some-plugin/file.php') === null
			&& $guard($beside) === null
			&& $guard($prefixed) === null
			&& $guard($this->dir . DIRECTORY_SEPARATOR . 'outside.php') === null
			&& $guard($content . '/upgrade/gone.php') === null
			&& $guard($staged, ['content' => '']) === null;
	}
	
	/**
	 * RULE: the guard meets the consent a rule set to block meets — refused
	 * with the blocking box ticked, observed (a shield_observe with the
	 * guard's other fixed message) with it unticked, nothing with detection
	 * off or the kill constant set. Falsify: refuse without the blocking box
	 * — a site that only observes turns requests away; or skip the kill
	 * check — the server's off switch leaves the guard on.
	 */
	public function theGuardFollowsTheLayersConsent(): bool
	{
		$root = $this->site();
		$server = ['SCRIPT_FILENAME' => $this->stage($root, self::STAGED)];
		$consent = ['content' => $root . '/wp-content'] + self::ENFORCE;
		$observed = BasePrepend::guard($server, ['enforce' => false] + $consent);
		
		return $observed !== null && $observed['block'] === false
			&& $observed['report'][0] === Verdict::KIND_OBSERVE
			&& $observed['report'][1] === BasePrepend::GUARD_OBSERVED
			&& BasePrepend::guard($server, ['detect' => false] + $consent) === null
			&& BasePrepend::guard($server, ['kill' => true] + $consent) === null
			&& BasePrepend::GUARD_KINDS === ['block' => Verdict::KIND_BLOCK, 'observe' => Verdict::KIND_OBSERVE];
	}
	
	/**
	 * RULE: the consent carries the content directory the guard measures
	 * against, and a change of it is written. Falsify: leave `content` out of
	 * writeConsent() — every guard reads '' and says nothing.
	 */
	public function theConsentCarriesTheContentDirectory(): bool
	{
		$written = BasePrepend::writeConsent($this->dir, ['content' => '/srv/site/wp-content'] + self::ENFORCE);
		$read = BasePrepend::consent($this->dir)['content'];
		$moved = BasePrepend::writeConsent($this->dir, ['content' => '/srv/other/wp-content'] + self::ENFORCE);
		
		return $written && $read === '/srv/site/wp-content'
			&& $moved && BasePrepend::consent($this->dir)['content'] === '/srv/other/wp-content';
	}
	
	/**
	 * RULE: the plugin hands the layer WP_CONTENT_DIR resolved — `..` and a
	 * link followed, forward slashes, no trailing one — the spelling the
	 * guard's realpath of the script is measured against; '' without the
	 * constant. In a process of its own: the constant would reach every other
	 * class. Falsify: hand WP_CONTENT_DIR over as written — a content
	 * directory named through `..` never matches and the guard says nothing.
	 */
	public function thePluginHandsTheLayerTheContentDirectoryResolved(): bool
	{
		$root = $this->site();
		$script = $this->dir . DIRECTORY_SEPARATOR . 'content-root.php';
		$adapter = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Adapter.php';
		file_put_contents($script, "<?php\nrequire " . var_export($adapter, true) . ";\n"
			. "echo '[', Ovos\\Codesafe\\Shield\\Adapter::contentRoot(), ']';\n"
			. "define('WP_CONTENT_DIR', " . var_export($root . '/wp-content/plugins/../', true) . ");\n"
			. "echo '[', Ovos\\Codesafe\\Shield\\Adapter::contentRoot(), ']';\n");
		$output = [];
		exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' 2>&1', $output);
		
		return implode('', $output) === '[][' . $root . '/wp-content]';
	}
	
	/**
	 * RULE: the stub, as PHP's auto_prepend_file runs it, refuses a staged
	 * script with 403 and X-Shield-Guard before a byte of it runs, and queues
	 * the shield_block with the refused request's own facts; with the
	 * blocking box unticked the script runs and the shield_observe is queued
	 * with the status the request ended with; under the kill constant the
	 * script runs and nothing is queued; a plugin's file meets no guard.
	 * Through php-cgi (the CLI never judges). Falsify: drop the guard from
	 * run() — the staged script prints; drop the refusal — it prints after
	 * the report; drop the observe's shutdown queue — nothing is reported.
	 */
	public function theStubRefusesAStagedScriptAndQueuesTheGuardsReport(): bool
	{
		$cgi = $this->cgiBinary();
		$root = $this->site();
		$staged = $this->stage($root, self::STAGED, "<?php\necho 'staged ran';\n");
		$plugin = $this->stage($root, 'wp-content/plugins/some-plugin/run.php', "<?php\necho 'plugin ran';\n");
		$stub = BasePrepend::ensureStub($this->dir);
		$uri = '/' . self::STAGED;
		$consent = ['content' => $root . '/wp-content'] + self::ENFORCE;
		$run = function(array $with, string $script, string $uri) use ($cgi, $stub, $consent): array
		{
			BasePrepend::writeConsent($this->dir, $with + $consent);
			$output = $this->runCgi($cgi, $stub, $script, $uri);
			$queued = [];
			BasePrepend::drain($this->dir, static function(string $kind, string $message, array $extra, array $context) use (&$queued): void
			{
				$queued[] = [$kind, $message, $extra, $context];
			});
			
			return [$output, $queued];
		};
		[$refused, $blocks] = $run([], $staged, $uri);
		[$observed, $observes] = $run(['enforce' => false], $staged, $uri);
		[$killed, $none] = $run(['kill' => true], $staged, $uri);
		[$plain, $nothing] = $run([], $plugin, '/wp-content/plugins/some-plugin/run.php');
		
		return str_contains($refused, 'Status: 403') && str_contains($refused, 'X-Shield-Guard: upgrade_dir')
			&& str_contains($refused, 'X-Shield-Layer: prepend') && str_contains($refused, 'staged ran') === false
			&& count($blocks) === 1 && $blocks[0][0] === Verdict::KIND_BLOCK && $blocks[0][1] === BasePrepend::GUARD_REFUSED
			&& ($blocks[0][2]['guard'] ?? '') === 'upgrade_dir' && ($blocks[0][2]['layer'] ?? '') === 'prepend'
			&& ($blocks[0][3]['uri'] ?? '') === $uri && ($blocks[0][3]['ip'] ?? '') === '203.0.113.9' && ($blocks[0][3]['status'] ?? 0) === 403
			&& str_contains($observed, 'staged ran') && str_contains($observed, 'Status: 403') === false
			&& count($observes) === 1 && $observes[0][0] === Verdict::KIND_OBSERVE && $observes[0][1] === BasePrepend::GUARD_OBSERVED
			&& ($observes[0][3]['status'] ?? 0) === 200
			&& str_contains($killed, 'staged ran') && $none === []
			&& str_contains($plain, 'plugin ran') && $nothing === [];
	}
	
	// ---- the guard: uploads -----------------------------------------------------
	
	/**
	 * RULE: any script run from under uploads is refused before any rule,
	 * whatever its name (`.php`, `.phtml`, a `.jpg` a handler runs as PHP):
	 * the prepend runs only once PHP is running the file. Matched on the
	 * spelling the server gave as well as the resolved path, so a path-info
	 * spelling and a missing file are refused too, and reported as a
	 * shield_block with the guard's fixed message and the path below the
	 * uploads directory. The site's index.php, a plugin's file, a sibling
	 * merely starting with the name and the directory itself are left to the
	 * rules. Falsify: match the resolved path alone — the path-info spelling
	 * runs; compare the directory as a bare prefix — uploadsx/ is refused.
	 */
	public function theUploadsGuardRefusesAnyScriptUnderUploads(): bool
	{
		$root = $this->site();
		$content = $root . '/wp-content';
		$consent = ['root' => $root, 'content' => $content, 'plugins' => $content . '/plugins'] + self::ENFORCE;
		$php = $this->stage($root, 'wp-content/uploads/2026/08/x.php');
		$phtml = $this->stage($root, 'wp-content/uploads/2026/08/x.phtml');
		$jpg = $this->stage($root, 'wp-content/uploads/2026/08/cat.jpg');
		$sibling = $this->stage($root, 'wp-content/uploadsx/y.php');
		$guard = static fn(string $script, array $with = []): ?array => BasePrepend::guard(['SCRIPT_FILENAME' => $script], $with + $consent);
		$refused = $guard($php);
		
		return $refused !== null && $refused['block'] === true && $refused['guard'] === BasePrepend::GUARD_UPLOADS
			&& $refused['report'] === [Verdict::KIND_BLOCK, BasePrepend::GUARD_UPLOADS_REFUSED,
				['guard' => 'uploads', 'action' => 'uploads', 'matched' => 'uploads/2026/08/x.php']]
			&& ($guard($phtml)['report'][2]['matched'] ?? '') === 'uploads/2026/08/x.phtml'
			&& ($guard($jpg)['report'][2]['matched'] ?? '') === 'uploads/2026/08/cat.jpg'
			&& ($guard($jpg . '/shell.php')['report'][2]['matched'] ?? '') === 'uploads/2026/08/cat.jpg/shell.php'
			&& ($guard($content . '/uploads/gone.php')['guard'] ?? '') === 'uploads'
			&& ($guard($content . '/plugins/../uploads/2026/08/x.php')['guard'] ?? '') === 'uploads'
			&& $guard($root . '/index.php') === null
			&& $guard($content . '/plugins/some-plugin/file.php') === null
			&& $guard($sibling) === null
			&& $guard($content . '/uploads') === null;
	}
	
	/**
	 * RULE: a script spelled to slip past the comparison is still under
	 * uploads — the Windows stream suffix (`uploads::$INDEX_ALLOCATION`), a
	 * trailing dot or space on a segment, a doubled slash, `..`, backslashes,
	 * another case; pure, on paths that do not exist, so every OS runs it.
	 * Falsify: drop the colon cut, the trailing-dot trim or the `..`
	 * collapse from lexicalPath() — each spelling runs.
	 */
	public function aScriptSpelledToSlipPastIsStillUnderUploads(): bool
	{
		$consent = ['root' => '/srv/site', 'content' => '/srv/site/wp-content', 'plugins' => '/srv/site/wp-content/plugins'] + self::ENFORCE;
		$under = static fn(string $script): bool => (BasePrepend::guard(['SCRIPT_FILENAME' => $script], $consent)['guard'] ?? '') === 'uploads';
		
		return BasePrepend::lexicalPath('C:\\site\\wp-content\\uploads::$INDEX_ALLOCATION\\x.php::$DATA') === 'C:/site/wp-content/uploads/x.php'
			&& BasePrepend::lexicalPath('/srv/site//wp-content/./uploads.../2026/../x.php. ') === '/srv/site/wp-content/uploads/x.php'
			&& BasePrepend::lexicalPath('C:/../x') === 'C:/x'
			&& BasePrepend::lexicalPath('//host/share/uploads/') === '//host/share/uploads'
			&& $under('/srv/site/wp-content/uploads::$INDEX_ALLOCATION/x.php')
			&& $under('/srv/site/wp-content/uploads./x.php')
			&& $under('/srv/site/wp-content/uploads . /x.php')
			&& $under('/srv/site/wp-content//uploads/x.php')
			&& $under('/srv/site/wp-content/plugins/../uploads/x.php')
			&& $under('\\srv\\site\\wp-content\\uploads\\x.php')
			&& $under('/srv/site/wp-content/UPLOADS/x.php')
			&& $under('/srv/site/wp-content/uploadsx/x.php') === false
			&& $under('/srv/site/wp-content/uploads/../index.php') === false
			&& $under('/srv/site/index.php') === false;
	}
	
	/**
	 * RULE: an uploads directory that is empty, relative, the site root, the
	 * content or plugins directory, wp-admin, wp-includes or any directory
	 * above them never refuses the site: not index.php, not wp-admin, not a
	 * plugin's file — read straight from a consent no writer filtered, as
	 * the mu-plugin stage reads it too. A good directory beside them still
	 * guards, and without the site root or the content directory the guard
	 * says nothing at all. Falsify: drop safeBase() from the match — every
	 * request to the site is refused and WordPress never boots to heal the
	 * consent; drop wp-admin or the plugins directory from what it keeps —
	 * the dashboard or a plugin's endpoint is refused.
	 */
	public function aBadUploadsDirectoryNeverRefusesTheSite(): bool
	{
		$root = $this->site();
		$content = $root . '/wp-content';
		$plugins = $content . '/plugins';
		$shell = $this->stage($root, 'wp-content/uploads/2026/08/x.php');
		$this->stage($root, 'wp-includes/ms-files.php');
		$site = [$root . '/index.php', $root . '/wp-admin/admin-ajax.php', $root . '/wp-admin/network/sites.php', $root . '/wp-includes/ms-files.php',
			$plugins . '/some-plugin/file.php', $root . '/wp-login.php'];
		$drive = preg_match('~^[A-Za-z]:~', $root) === 1 ? substr($root, 0, 2) . '/' : '/';
		$bad = ['', 'wp-content/uploads', $root, $root . '/', $content, $plugins, dirname($root), dirname($root, 2), '/', $drive,
			$root . '/wp-admin', $root . '/wp-includes', $root . '/./wp-content/', $plugins . '/..', strtoupper($root), $root . '::$INDEX_ALLOCATION'];
		// read back from a file the writer never touched, every bad directory and one good one
		file_put_contents($this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT, BasePrepend::GUARD . json_encode(['detect' => true, 'enforce' => true,
			'root' => $root, 'content' => $content, 'plugins' => $plugins, 'uploads' => [...$bad, $content . '/uploads']]));
		$read = (array)BasePrepend::consent($this->dir);
		$consent = ['root' => $root, 'content' => $content, 'plugins' => $plugins] + self::ENFORCE;
		$refusesTheSite = false;
		foreach([...array_map(static fn(string $base): array => ['uploads' => [$base]] + $consent, $bad), $read] as $with)
		{
			foreach($site as $script)
			{
				$refusesTheSite = $refusesTheSite || BasePrepend::guard(['SCRIPT_FILENAME' => $script], $with) !== null;
			}
		}
		
		return $refusesTheSite === false
			&& (BasePrepend::guard(['SCRIPT_FILENAME' => $shell], $read)['guard'] ?? '') === 'uploads'
			&& BasePrepend::guard(['SCRIPT_FILENAME' => $shell], ['root' => ''] + $read) === null
			&& BasePrepend::guard(['SCRIPT_FILENAME' => $shell], ['content' => ''] + $read) === null
			&& BasePrepend::guard(['SCRIPT_FILENAME' => $plugins . '/some-plugin/file.php'], ['content' => '', 'plugins' => '', 'uploads' => [$content]] + $consent) === null
			&& BasePrepend::guard(['SCRIPT_FILENAME' => $shell], ['root' => 'relative/site'] + $read) === null
			&& BasePrepend::safeBase($content . '/uploads', $root, $content, $plugins)
			&& BasePrepend::safeBase('', $root, $content, $plugins) === false
			&& BasePrepend::safeBase($content . '/uploads', '', $content, $plugins) === false;
	}
	
	/**
	 * RULE: the plugin hands the layer only an uploads directory that is
	 * safe, as written and as resolved: the site's upload base; on a network
	 * the base without `/sites/N`, and the old network's blogs.dir where
	 * given; nothing for an empty base (a broken upload_dir filter), an
	 * `upload_path` of `wp-content`, the root, a directory above it, the
	 * plugins directory or wp-admin, and nothing without the site root.
	 * Falsify: drop safeBase() from the writer — the consent carries the
	 * root; keep `/sites/N` — on a network only the main site's files are
	 * guarded.
	 */
	public function theWriterHandsTheLayerOnlyASafeUploadsDirectory(): bool
	{
		$root = $this->site();
		$content = $root . '/wp-content';
		$plugins = $content . '/plugins';
		$this->stage($root, 'wp-content/uploads/index.php');
		$bases = static fn(string $basedir, bool $network = false, string $blogs = '', ?string $at = null): array
			=> Adapter::uploadBases($basedir, $network, $blogs, $at ?? $root, $content, $plugins);
		$expected = [$content . '/blogs.dir', $content . '/uploads'];
		
		return $bases($content . '/uploads') === [$content . '/uploads']
			&& $bases($content . '/uploads/') === [$content . '/uploads']
			&& $bases('') === []
			&& $bases('wp-content/uploads') === []
			&& $bases($content) === []
			&& $bases($root) === []
			&& $bases(dirname($root)) === []
			&& $bases($plugins) === []
			&& $bases($root . '/wp-admin') === []
			&& $bases($content . '/uploads/sites/3', true) === [$content . '/uploads']
			&& $bases($content . '/uploads/sites/3') === [$content . '/uploads/sites/3']
			&& $bases($content . '/uploads', true, $content . '/blogs.dir') === $expected
			&& $bases('', true, $content . '/blogs.dir') === [$content . '/blogs.dir']
			&& $bases($content . '/uploads', false, '', '') === []
			&& Adapter::uploadBases($content, false, '', $root, '', '') === [];
	}
	
	/**
	 * RULE: at init the plugin writes the site's upload base into the
	 * consent — on a network the base without `/sites/N`, with blogs.dir
	 * where ms_files_rewriting is on, ABSPATH . UPLOADBLOGSDIR where the old
	 * network defines it — and only the main network's main site writes: a
	 * subsite, or a second network's main site, leaves the file as it is,
	 * so two sites never rewrite it in turn. A broken upload_dir filter or
	 * an `upload_path` of `wp-content` writes nothing. In processes of their
	 * own: ABSPATH and WP_CONTENT_DIR would reach every other test. Falsify:
	 * drop the main-network check — a second network rewrites the file with
	 * its own directory; ignore UPLOADBLOGSDIR — an old network that moved
	 * its sites' files keeps them unguarded.
	 */
	public function atInitOnlyTheMainNetworksMainSiteWritesTheUploads(): bool
	{
		$root = $this->site();
		$content = $root . '/wp-content';
		$plugins = $content . '/plugins';
		$this->stage($root, 'wp-content/uploads/index.php');
		$sync = function(array $wp, ?string $blogs = null) use ($root): mixed
		{
			BasePrepend::writeConsent($this->dir, self::ENFORCE);
			
			return json_decode($this->fixture(PHP_BINARY, ['dir' => $this->dir, 'root' => $root, 'wp' => $wp, 'call' => 'uploads']
				+ ($blogs === null ? [] : ['blogsdir' => $blogs])), true);
		};
		$network = ['multisite' => true, 'upload_basedir' => $content . '/uploads/sites/2'];
		
		return $sync(['upload_basedir' => $content . '/uploads']) === [true, [$content . '/uploads'], $plugins]
			&& $sync($network) === [true, [$content . '/uploads'], $plugins]
			&& $sync(['site_options' => ['ms_files_rewriting' => 1]] + $network) === [true, [$content . '/blogs.dir', $content . '/uploads'], $plugins]
			&& $sync(['site_options' => ['ms_files_rewriting' => 1]] + $network, 'wp-content/old-blogs') === [true, [$content . '/old-blogs', $content . '/uploads'], $plugins]
			&& $sync(['main_site' => false] + $network) === [false, [], $plugins]
			&& $sync(['main_network' => false] + $network) === [false, [], $plugins]
			&& $sync(['upload_basedir' => '']) === [false, [], $plugins]
			&& $sync(['upload_basedir' => $content]) === [false, [], $plugins];
	}
	
	/**
	 * RULE: syncPrepend() hooks the uploads writer at the end of init, beside
	 * the REST prefix's and the login cookie's. Through php-cgi, since it
	 * does nothing on the CLI. Falsify: never hook it — the consent keeps
	 * <content>/uploads whatever the site's upload base.
	 */
	public function theUploadsWriterIsHookedAtInit(): bool
	{
		$hooked = json_decode($this->fixture($this->cgiBinary(), ['dir' => '', 'root' => $this->site(), 'call' => 'prepend',
			'wp' => ['options' => ['ovos_codesafe' => ['enabled' => true, 'url' => 'https://codesafe.invalid', 'api_key' => 'k']]]]), true);
		
		return is_array($hooked) && in_array('syncUploads', $hooked, true) && in_array('syncRestPrefix', $hooked, true);
	}
	
	/**
	 * RULE: the consent keeps the uploads directories sorted and without
	 * duplicates, as written and as read, so the writer's comparison holds
	 * still whatever order WordPress hands them in; the plugin-load writer,
	 * which cannot know them, keeps them; writeUploads() writes only a
	 * change, and nothing without a consent. Falsify: drop the sort — two
	 * orders rewrite the file on every request; drop the keep-unless-given —
	 * every request writes [] at plugin load and the list again at init.
	 */
	public function theUploadsListHoldsStillInTheConsent(): bool
	{
		BasePrepend::writeConsent($this->dir, ['uploads' => ['/srv/b/uploads', '/srv/a/uploads', '/srv/b/uploads/', 'relative/x', '']] + self::ENFORCE);
		$read = BasePrepend::consent($this->dir)['uploads'] ?? null;
		$same = BasePrepend::writeUploads($this->dir, ['/srv/a/uploads', '/srv/b/uploads']);
		$reordered = BasePrepend::writeUploads($this->dir, ['/srv/b/uploads', '/srv/a/uploads', '/srv/a/uploads']);
		$atLoad = BasePrepend::writeConsent($this->dir, array_diff_key(self::ENFORCE, ['uploads' => true]));
		$kept = BasePrepend::consent($this->dir)['uploads'] ?? null;
		$changed = BasePrepend::writeUploads($this->dir, ['/srv/c/uploads']);
		$nowhere = $this->dir . DIRECTORY_SEPARATOR . 'nowhere';
		mkdir($nowhere);
		
		return $read === ['/srv/a/uploads', '/srv/b/uploads']
			&& $same === false && $reordered === false
			&& $atLoad === false && $kept === $read
			&& $changed === true && (BasePrepend::consent($this->dir)['uploads'] ?? null) === ['/srv/c/uploads']
			&& BasePrepend::writeUploads($nowhere, ['/srv/c/uploads']) === false;
	}
	
	/**
	 * RULE: the init writer keeps a directory the consent already names
	 * while it exists and is still safe to guard, beside the ones it is
	 * given, so an upload_dir filter that runs on some requests only cannot
	 * swap the list back and forth; one gone from the disk, or one that is
	 * the content directory, goes. Past UPLOADS_MAX the given ones stay and
	 * the kept ones fill the room, and uploadsOf() keeps the first
	 * UPLOADS_MAX in sort order. Falsify: replace the list — the filter's two
	 * answers rewrite the file in turn; skip is_dir() or safeBase() — a gone
	 * or unsafe directory stays; sort before the cut — a given directory that
	 * sorts last is lost; drop the cut in uploadsOf() — twenty ride along.
	 */
	public function theUploadsWriterKeepsADirectoryStillThere(): bool
	{
		$root = $this->site();
		$content = $root . '/wp-content';
		$site = ['root' => $root, 'content' => $content, 'plugins' => $content . '/plugins'] + self::ENFORCE;
		$this->stage($root, 'wp-content/uploads/index.php');
		$this->stage($root, 'media/index.php');
		BasePrepend::writeConsent($this->dir, ['uploads' => [$content . '/uploads', $root . '/gone', $content]] + $site);
		$first = BasePrepend::writeUploads($this->dir, [$root . '/media']);
		$both = BasePrepend::consent($this->dir)['uploads'] ?? null;
		$back = BasePrepend::writeUploads($this->dir, [$content . '/uploads']);
		$again = BasePrepend::writeUploads($this->dir, [$root . '/media']);
		// a full list of kept directories, every one sorting ahead of the given one
		$kept = array_map(fn(int $at): string => dirname($this->stage($root, sprintf('old/a%02d/index.php', $at))), range(1, BasePrepend::UPLOADS_MAX));
		BasePrepend::writeConsent($this->dir, ['uploads' => $kept] + $site);
		$crowded = BasePrepend::writeUploads($this->dir, [$root . '/zz-media']);
		$many = array_map(static fn(int $at): string => sprintf('/srv/u%02d', $at), range(20, 1, -1));
		
		return $first === true && $both === [$root . '/media', $content . '/uploads']
			&& $back === false && $again === false
			&& $crowded === true
			&& (BasePrepend::consent($this->dir)['uploads'] ?? null) === [...array_slice($kept, 0, BasePrepend::UPLOADS_MAX - 1), $root . '/zz-media']
			&& BasePrepend::uploadsOf($many) === array_map(static fn(int $at): string => sprintf('/srv/u%02d', $at), range(1, BasePrepend::UPLOADS_MAX));
	}
	
	/**
	 * RULE: an uploads directory is resolved as it is written and spelled
	 * for the comparison after: lexicalPath() first would collapse `link/..`
	 * before realpath() follows the link (and on Linux rename a directory
	 * whose name ends in a dot or holds a colon), so the writer would miss
	 * the directory it resolves to, and safeBase() would pass a spelling
	 * that resolves to wp-content. A junction stands in for the link where
	 * Windows grants no symlink. Falsify: resolve lexicalPath()'s spelling
	 * in uploadBases() — the real uploads directory is not written; in
	 * safeBase() — a base resolving to wp-content passes.
	 */
	public function anUploadsDirectoryIsResolvedAsWritten(): bool
	{
		$root = $this->site();
		$content = $root . '/wp-content';
		$plugins = $content . '/plugins';
		$this->stage($root, 'wp-content/uploads/2026/index.php');
		$outside = str_replace('\\', '/', sys_get_temp_dir()) . '/ovos-shield-outside-' . uniqid();
		mkdir($outside);
		$links = [$outside . '/into-uploads' => $content . '/uploads/2026', $outside . '/into-plugins' => $plugins];
		try
		{
			foreach($links as $link => $target)
			{
				if($this->makeLink($target, $link) === false)
				{
					throw new SkipException('Neither a symlink nor a junction can be made here.');
				}
			}
			
			return in_array($content . '/uploads', Adapter::uploadBases($outside . '/into-uploads/..', false, '', $root, $content, $plugins), true)
				&& BasePrepend::safeBase($outside . '/into-plugins/..', $root, $content, $plugins) === false
				&& BasePrepend::safeBase($outside . '/into-uploads/..', $root, $content, $plugins);
		}
		finally
		{
			// a link is taken away as a link, never walked: remove() would follow it
			foreach(array_keys($links) as $link)
			{
				$this->dropLink($link);
			}
			$this->remove($outside);
		}
	}
	
	/**
	 * RULE: a consent an older plugin wrote, with no uploads directories and
	 * no switch, guards <content>/uploads: the old consent never leaves the
	 * guard dead. Falsify: drop the fallback — an updated plugin's first
	 * requests, or a site whose init never ran, guard nothing; default the
	 * switch to off — every older consent turns the guard off.
	 */
	public function anOlderConsentStillGuardsUploads(): bool
	{
		$root = $this->site();
		$shell = $this->stage($root, 'wp-content/uploads/2026/08/x.php');
		file_put_contents($this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT, BasePrepend::GUARD . json_encode(['detect' => true, 'enforce' => true,
			'kill' => false, 'prefix' => '', 'root' => $root, 'content' => $root . '/wp-content', 'entries' => false, 'rules' => self::RULES_NAME]));
		$consent = (array)BasePrepend::consent($this->dir);
		
		return ($consent['uploads'] ?? null) === [] && ($consent['uploads_guard'] ?? null) === true && ($consent['plugins'] ?? null) === ''
			&& (BasePrepend::guard(['SCRIPT_FILENAME' => $shell], $consent)['report'][2]['matched'] ?? '') === 'uploads/2026/08/x.php';
	}
	
	/**
	 * RULE: a site whose uploads live elsewhere is guarded there and only
	 * there: <content>/uploads is no longer uploads once the consent names
	 * another directory. Falsify: always add <content>/uploads — a site
	 * that keeps a script-serving directory by that name loses it.
	 */
	public function aCustomUploadsDirectoryIsTheOneGuarded(): bool
	{
		$root = $this->site();
		$media = $this->stage($root, 'media/2026/x.php');
		$default = $this->stage($root, 'wp-content/uploads/x.php');
		$consent = ['root' => $root, 'content' => $root . '/wp-content', 'uploads' => [$root . '/media']] + self::ENFORCE;
		
		return (BasePrepend::guard(['SCRIPT_FILENAME' => $media], $consent)['report'][2]['matched'] ?? '') === 'media/2026/x.php'
			&& BasePrepend::guard(['SCRIPT_FILENAME' => $default], $consent) === null;
	}
	
	/**
	 * RULE: the uploads guard meets the consent a rule set to block meets —
	 * refused with the blocking box, observed (shield_observe, its own fixed
	 * message) without it, nothing with detection off or the kill constant
	 * set — and its own switch turns it off while the upgrade guard stays.
	 * Falsify: skip the switch — CODESAFE_UPLOADS_GUARD false still refuses;
	 * read the switch for the upgrade guard too — a staged copy runs.
	 */
	public function theUploadsGuardFollowsTheConsentAndItsOwnSwitch(): bool
	{
		$root = $this->site();
		$shell = ['SCRIPT_FILENAME' => $this->stage($root, 'wp-content/uploads/x.php')];
		$staged = ['SCRIPT_FILENAME' => $this->stage($root, self::STAGED)];
		$consent = ['root' => $root, 'content' => $root . '/wp-content'] + self::ENFORCE;
		$observed = BasePrepend::guard($shell, ['enforce' => false] + $consent);
		BasePrepend::writeConsent($this->dir, ['uploads_guard' => false] + $consent);
		$off = (array)BasePrepend::consent($this->dir);
		
		return $observed !== null && $observed['block'] === false && $observed['guard'] === 'uploads'
			&& $observed['report'][0] === Verdict::KIND_OBSERVE && $observed['report'][1] === BasePrepend::GUARD_UPLOADS_OBSERVED
			&& BasePrepend::guard($shell, ['detect' => false] + $consent) === null
			&& BasePrepend::guard($shell, ['kill' => true] + $consent) === null
			&& ($off['uploads_guard'] ?? null) === false
			&& BasePrepend::guard($shell, $off) === null
			&& (BasePrepend::guard($staged, $off)['guard'] ?? '') === 'upgrade_dir';
	}
	
	/**
	 * RULE: CODESAFE_UPLOADS_GUARD false turns the guard off through the
	 * consent the plugin writes, read as a boolean: the string 'false', 'off'
	 * or 0 turns it off too; unset, true, or a value that is no boolean
	 * ('maybe', an array) keeps it on. In a process of its own: the constant
	 * would reach every other class. Falsify: read the switch nowhere in
	 * consentOf() — the constant changes nothing; cast it with (bool) — the
	 * string 'false' keeps the guard on.
	 */
	public function theUploadsGuardConstantReachesTheConsent(): bool
	{
		$run = function(string $define): string
		{
			$script = $this->dir . DIRECTORY_SEPARATOR . 'uploads-guard-' . uniqid() . '.php';
			$src = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR;
			file_put_contents($script, "<?php\nspl_autoload_register(static function(string \$class): void\n{\n"
				. "\t\$file = " . var_export($src, true) . " . str_replace('\\\\', '/', substr(\$class, 14)) . '.php';\n"
				. "\tif(str_starts_with(\$class, 'Ovos\\\\Codesafe\\\\') && is_file(\$file))\n\t{\n\t\trequire \$file;\n\t}\n});\n"
				. "require " . var_export(__DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php', true) . ";\n"
				. $define
				. "\$config = new Ovos\\Codesafe\\Config();\n"
				. "echo json_encode([\$config->uploadsGuard(), Ovos\\Codesafe\\Shield\\Adapter::consentOf(\$config)['uploads_guard']]);\n");
			$output = [];
			exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' 2>&1', $output);
			
			return implode('', $output);
		};
		
		return $run('') === '[true,true]'
			&& $run("define('CODESAFE_UPLOADS_GUARD', false);\n") === '[false,false]'
			&& $run("define('CODESAFE_UPLOADS_GUARD', 'false');\n") === '[false,false]'
			&& $run("define('CODESAFE_UPLOADS_GUARD', 'off');\n") === '[false,false]'
			&& $run("define('CODESAFE_UPLOADS_GUARD', 0);\n") === '[false,false]'
			&& $run("define('CODESAFE_UPLOADS_GUARD', true);\n") === '[true,true]'
			&& $run("define('CODESAFE_UPLOADS_GUARD', 'maybe');\n") === '[true,true]'
			&& $run("define('CODESAFE_UPLOADS_GUARD', ['x']);\n") === '[true,true]';
	}
	
	/**
	 * RULE: the stub, as PHP's auto_prepend_file runs it, refuses a script
	 * under uploads — a .php, a .jpg PHP runs — with 403, X-Shield-Guard:
	 * uploads and X-Shield-Layer: prepend before a byte of it runs, queues
	 * the shield_block, and the executed-file watch records the hit as
	 * refused; with the blocking box off the script runs, a shield_observe
	 * is queued and the hit counts as a run. A consent of bad directories
	 * leaves index.php running. Through php-cgi. Falsify: name the upgrade
	 * guard in the refusal — the header says upgrade_dir; record every hit
	 * as a run — the watch says the shell ran.
	 */
	public function theStubRefusesAScriptUnderUploadsAndTheWatchCountsTheRefusal(): bool
	{
		$cgi = $this->cgiBinary();
		$root = $this->site();
		$index = $this->stage($root, 'index.php', "<?php\necho 'site ran';\n");
		$shell = $this->stage($root, 'wp-content/uploads/2026/08/x.php', "<?php\necho 'shell ran';\n");
		$jpg = $this->stage($root, 'wp-content/uploads/2026/08/cat.jpg', "<?php\necho 'jpg ran';\n");
		$stub = BasePrepend::ensureStub($this->dir);
		BasePrepend::writeKnown($this->dir, '7.1.2', '1.0.3', ['wp-admin/admin-ajax.php' => 'core']);
		$consent = ['root' => $root, 'content' => $root . '/wp-content', 'plugins' => $root . '/wp-content/plugins', 'entries' => true] + self::ENFORCE;
		$relative = 'wp-content/uploads/2026/08/x.php';
		$run = function(array $with, string $script) use ($cgi, $stub, $consent, $root): array
		{
			BasePrepend::writeConsent($this->dir, $with + $consent);
			$output = $this->runCgi($cgi, $stub, $script, '/' . substr($script, strlen($root) + 1));
			$queued = [];
			BasePrepend::drain($this->dir, static function(string $kind, string $message, array $extra, array $context) use (&$queued): void
			{
				$queued[] = [$kind, $message, $extra, $context];
			});
			
			return [$output, $queued];
		};
		[$refused, $blocks] = $run([], $shell);
		$afterBlock = BasePrepend::seen($this->dir)['paths'][$relative] ?? [];
		[$image] = $run([], $jpg);
		[$observed, $observes] = $run(['enforce' => false], $shell);
		$afterObserve = BasePrepend::seen($this->dir)['paths'][$relative] ?? [];
		[$switchedOff, $none] = $run(['uploads_guard' => false], $shell);
		[$site, $nothing] = $run(['uploads' => [$root, $root . '/wp-content', dirname($root)]], $index);
		
		return str_contains($refused, 'Status: 403') && str_contains($refused, 'X-Shield-Guard: uploads')
			&& str_contains($refused, 'X-Shield-Layer: prepend') && str_contains($refused, 'shell ran') === false
			&& count($blocks) === 1 && $blocks[0][0] === Verdict::KIND_BLOCK && $blocks[0][1] === BasePrepend::GUARD_UPLOADS_REFUSED
			&& ($blocks[0][2]['guard'] ?? '') === 'uploads' && ($blocks[0][2]['matched'] ?? '') === 'uploads/2026/08/x.php'
			&& ($blocks[0][3]['status'] ?? 0) === 403
			&& ($afterBlock['n'] ?? 0) === 1 && ($afterBlock['refused'] ?? -1) === 1
			&& str_contains($image, 'Status: 403') && str_contains($image, 'jpg ran') === false
			&& str_contains($observed, 'shell ran') && count($observes) === 1 && $observes[0][1] === BasePrepend::GUARD_UPLOADS_OBSERVED
			&& ($afterObserve['n'] ?? 0) === 2 && ($afterObserve['refused'] ?? -1) === 1
			&& str_contains($switchedOff, 'shell ran') && $none === []
			&& str_contains($site, 'site ran') && str_contains($site, 'Status: 403') === false && $nothing === [];
	}
	
	/**
	 * RULE: the stub fetched as a page of its own — a store under the web
	 * root whose .htaccess the server does not read — does nothing: the
	 * executed-file watch records nothing and no file of the store is
	 * written; a plugin's script through the same stub is recorded.
	 * Through php-cgi. Falsify: run the layer for the stub's own request —
	 * the watch writes its seen list.
	 */
	public function theStubFetchedDirectlyDoesNothing(): bool
	{
		$cgi = $this->cgiBinary();
		$root = $this->site();
		$store = $root . DIRECTORY_SEPARATOR . 'wp-content' . DIRECTORY_SEPARATOR . 'ovos-codesafe';
		mkdir($store, 0700, true);
		$stub = BasePrepend::ensureStub($store);
		BasePrepend::writeKnown($store, '7.1.2', '1.0.3', ['wp-admin/admin-ajax.php' => 'core']);
		BasePrepend::writeConsent($store, ['root' => $root, 'content' => $root . '/wp-content', 'plugins' => $root . '/wp-content/plugins', 'entries' => true] + self::ENFORCE);
		$files = static fn(): array => array_values(array_diff(scandir($store) ?: [], ['.', '..']));
		$before = $files();
		$fetched = $this->runCgi($cgi, $stub, $stub, '/wp-content/ovos-codesafe/' . BasePrepend::STUB);
		$untouched = $files() === $before;
		$this->runCgi($cgi, $stub, $root . '/wp-content/plugins/some-plugin/file.php', '/wp-content/plugins/some-plugin/file.php');
		
		return $untouched && str_contains($fetched, 'Status: 403') === false && is_file($store . DIRECTORY_SEPARATOR . BasePrepend::SEEN);
	}
	
	/**
	 * RULE: a link from elsewhere into uploads is refused by its resolved
	 * path, a link under uploads pointing out by its spelling; on a
	 * `current → releases/N` deploy the plugin hands both spellings of the
	 * upload base, so a script reached through `current` is refused, while a
	 * base whose resolved path is the site root — written through `current`
	 * — never refuses index.php. A directory junction stands in for the
	 * link where Windows grants no symlink. Falsify: drop the resolved arm
	 * — the link into uploads runs; drop the resolved spelling from the
	 * writer or from safeBase() — the deploy's spelling, or a root named
	 * through it, slips by.
	 */
	public function linksIntoAndOutOfUploadsAreBothCaught(): bool
	{
		$root = $this->site();
		$content = $root . '/wp-content';
		$plugins = $content . '/plugins';
		$this->stage($root, 'wp-content/uploads/2026/08/x.php');
		$outside = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-outside-' . uniqid();
		mkdir($outside);
		file_put_contents($outside . DIRECTORY_SEPARATOR . 'out.php', "<?php\n");
		$links = [$root . '/elsewhere' => $content . '/uploads/2026/08', $content . '/uploads/out' => $outside, $this->dir . '/current' => $root];
		try
		{
			foreach($links as $link => $target)
			{
				if($this->makeLink($target, $link) === false)
				{
					throw new SkipException('Neither a symlink nor a junction can be made here.');
				}
			}
			$current = $this->dir . '/current';
			$consent = ['root' => $root, 'content' => $content, 'plugins' => $plugins] + self::ENFORCE;
			$written = Adapter::uploadBases($current . '/wp-content/uploads', false, '', $root, $content, $plugins);
			$deploy = ['uploads' => $written] + $consent;
			$guard = static fn(string $script, array $with): ?array => BasePrepend::guard(['SCRIPT_FILENAME' => $script], $with);
			
			return ($guard($root . '/elsewhere/x.php', $consent)['report'][2]['matched'] ?? '') === 'uploads/2026/08/x.php'
				&& ($guard($content . '/uploads/out/out.php', $consent)['guard'] ?? '') === 'uploads'
				&& $written === BasePrepend::uploadsOf([$current . '/wp-content/uploads', $content . '/uploads'])
				&& ($guard($current . '/wp-content/uploads/2026/08/x.php', $deploy)['guard'] ?? '') === 'uploads'
				&& ($guard($content . '/uploads/2026/08/x.php', $deploy)['guard'] ?? '') === 'uploads'
				&& $guard($current . '/index.php', $deploy) === null
				&& $guard($current . '/index.php', ['uploads' => [$current]] + $consent) === null
				&& $guard($current . '/wp-content/plugins/some-plugin/file.php', ['uploads' => [$current . '/wp-content']] + $consent) === null
				&& Adapter::uploadBases($current, false, '', $root, $content, $plugins) === [];
		}
		finally
		{
			// a link is taken away as a link, never walked: remove() would follow it
			foreach(array_keys($links) as $link)
			{
				$this->dropLink($link);
			}
			$this->remove($outside);
		}
	}
	
	/**
	 * RULE: both early layers judge by the record as the adapter's kernel
	 * keeps it, before WordPress and at the must-use stage alike. A sign-in
	 * to wp-login.php whose password holds a quote passes a machine's block
	 * on that field (rule 61), observed with the reason `sign_in`; the same
	 * quote in another field of such a request (rule 62) is refused. A step
	 * back sealed into the record makes the machine's block on
	 * ?action=fx_trial (rule 63) observe for anyone, its report naming the
	 * decision; a person's block (rule 64) still refuses, and so does one on
	 * the sign-in form's own field (rule 65). Falsify: hand the layers' kernel
	 * the request without its form — no sign-in field is told apart and a
	 * quoted password is refused; drop the record's step backs — the site
	 * refuses everyone again after an editor stepped the block back; or set
	 * a person's block aside for the sign-in fields — rule 65 lets the sign-in
	 * it was written for through.
	 */
	public function bothLayersHonourAStepBackAndTheSignInFormsOwnFields(): bool
	{
		$root = $this->site();
		$this->stage($root, 'wp-login.php');
		$trial = ['at' => 1789990000, 'can' => 'edit_posts'];
		$vpatch = static fn(int $id, array $conditions, ?array $trial): array => ['id' => $id, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '',
			'cve' => '', 'mode' => 'proven', 'expires_at' => null, 'who' => 'anyone', 'conditions' => $conditions] + ($trial === null ? [] : ['trial' => $trial]);
		$login = ['target' => 'path', 'test' => 'suffix', 'value' => '/wp-login.php'];
		$record = Ruleset::fromPayload(['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'harness', 'rules' => [
			$vpatch(61, [$login, ['target' => 'body:pwd', 'test' => 'has_quote']], $trial),
			$vpatch(62, [$login, ['target' => 'body:redirect_to', 'test' => 'has_quote']], $trial),
			$vpatch(63, [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_trial']], $trial),
			$vpatch(64, [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_person']], null),
			$vpatch(65, [$login, ['target' => 'body:log', 'test' => 'equals', 'value' => 'probe']], null),
		], 'sign_in' => ['pass' => ['/wp-login.php'], 'fields' => ['log', 'pwd']]], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY));
		// the step back the adapter's kernel took for rule 63, sealed as it seals one
		$record['stepped'] = [['rule' => 63, 'at' => $trial['at'], 'since' => time()]];
		$record['seal'] = Ruleset::seal($record, Kernel::sealKey(self::KEY));
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write($record);
		BasePrepend::writeConsent($this->dir, ['root' => $root] + self::ENFORCE);
		$signIn = ['REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded'] + $this->server('Mozilla/5.0', '/wp-login.php', $root . '/wp-login.php');
		$stages = [];
		foreach(['before' => null, 'inside' => true] as $stage => $wordpress)
		{
			// one request at this stage: the rule, whether refused, the reason, the step back its report names
			$said = function(array $server, array $post = []) use ($wordpress): array
			{
				$ran = null;
				$judged = BasePrepend::judge($this->dir, $server, $post, [], null, null, $ran, null, [], $wordpress);
				
				return [(int)($judged['verdict']->rule['id'] ?? 0), ($judged['verdict'] ?? null)?->isBlock(), $judged['verdict']->reason ?? null,
					$judged['report'][2]['stepped'] ?? null];
			};
			$stages[$stage] = [
				$said($signIn, ['log' => 'admin', 'pwd' => "pa'ss", 'redirect_to' => '/wp-admin/']),
				$said($signIn, ['log' => 'admin', 'pwd' => 'secret', 'redirect_to' => "/wp-admin/'x"]),
				$said($this->server('Mozilla/5.0', '/?action=fx_trial', $root . '/index.php')),
				$said($this->server('Mozilla/5.0', '/?action=fx_person', $root . '/index.php')),
				$said($signIn, ['log' => 'probe', 'pwd' => 'secret']),
			];
		}
		$expected = [[61, false, Verdict::REASON_SIGN_IN, null], [62, true, '', null], [63, false, '', $trial['at']], [64, true, '', null],
			[65, true, '', null]];
		
		return $stages === ['before' => $expected, 'inside' => $expected];
	}
	
	// ---- helpers --------------------------------------------------------------
	
	/**
	 * A drain's callback that keeps each report's route under its uri in $named, `none` for a report without one
	 *
	 * @param array<string, string> $named
	 */
	protected function routeNamer(
		array &$named,
	): Closure
	{
		return static function(string $kind, string $message, array $extra, array $context) use (&$named): void
		{
			$named[(string)$context['uri']] = $context['route'] ?? 'none';
		};
	}
	
	protected function server(
		string $ua,
		string $uri = '/wp-content/plugins/some-plugin/file.php',
		?string $script = null,
	): array
	{
		return [
			'REQUEST_METHOD' => 'GET',
			'REQUEST_URI' => $uri,
			'HTTP_USER_AGENT' => $ua,
			'REMOTE_ADDR' => '203.0.113.9',
		] + ($script === null ? [] : ['SCRIPT_FILENAME' => $script]);
	}
	
	/**
	 * A site root under the store's temp directory, with the files a request
	 * may run: WordPress's index.php, wp-admin's ajax, network and
	 * load-styles entries, and a plugin's own PHP file
	 */
	protected function site(): string
	{
		$root = $this->dir . DIRECTORY_SEPARATOR . 'site';
		foreach(['index.php', 'wp-admin/admin-ajax.php', 'wp-admin/load-styles.php', 'wp-admin/network/sites.php',
			'wp-content/plugins/some-plugin/file.php'] as $file)
		{
			$path = $root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $file);
			if(is_dir(dirname($path)) === false)
			{
				mkdir(dirname($path), 0700, true);
			}
			file_put_contents($path, "<?php\n");
		}
		file_put_contents($this->dir . DIRECTORY_SEPARATOR . 'outside.php', "<?php\n");
		
		return str_replace('\\', '/', (string)realpath($root));
	}
	
	/**
	 * A site with WordPress in a directory of its own: the front controller
	 * above the site root, the root below it with its own index.php, and two
	 * scripts beside the root that are neither. The front controller's path
	 * and the root, resolved, with forward slashes
	 *
	 * @return array{0: string, 1: string}
	 */
	protected function ownDirectory(): array
	{
		$base = $this->dir . DIRECTORY_SEPARATOR . 'own';
		$body = "<?php\ndefine('WP_USE_THEMES', true);\nrequire __DIR__ . '/wp/wp-blog-header.php';\n";
		$this->stage($base, 'index.php', $body);
		$files = ['other.php', 'tools/index.php', 'wp/index.php', 'wp/wp-admin/admin-ajax.php'];
		foreach($files as $file)
		{
			$this->stage($base, $file);
		}
		// the root other tests use, with the script outside every site
		$this->site();
		$base = str_replace('\\', '/', (string)realpath($base));
		
		return [$base . '/index.php', $base . '/wp'];
	}
	
	/** one file below the site root, made with its directories; its path */
	protected function stage(
		string $root,
		string $relative,
		string $body = "<?php\n",
	): string
	{
		$path = $root . '/' . $relative;
		if(is_dir(dirname($path)) === false)
		{
			mkdir(dirname($path), 0700, true);
		}
		file_put_contents($path, $body);
		
		return $path;
	}
	
	/**
	 * A link at $link to the directory $target: a symlink, or on Windows
	 * without the right to make one, a directory junction, which PHP's
	 * realpath() resolves the same way. False when neither can be made
	 */
	protected function makeLink(
		string $target,
		string $link,
	): bool
	{
		if(@symlink($target, $link))
		{
			return true;
		}
		if(PHP_OS_FAMILY !== 'Windows')
		{
			return false;
		}
		$output = [];
		exec('cmd /c mklink /J ' . escapeshellarg(str_replace('/', '\\', $link)) . ' ' . escapeshellarg(str_replace('/', '\\', $target)) . ' 2>&1', $output, $status);
		
		return $status === 0 && is_dir($link);
	}
	
	/**
	 * tests/files/uploads-sync.file.php run by $binary — the CLI, or php-cgi,
	 * which takes the file as its script — with $given in its environment:
	 * what it printed, the CGI headers left out
	 *
	 * @param array{dir: string, root: string, wp: array<string, mixed>, call: string} $given
	 */
	protected function fixture(
		string $binary,
		array $given,
	): string
	{
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'uploads-sync.file.php';
		$cgi = str_contains(basename($binary), 'cgi');
		$environment = ['OVOS_UPLOADS_SYNC' => (string)json_encode($given)]
			+ ($cgi ? ['GATEWAY_INTERFACE' => 'CGI/1.1', 'SCRIPT_FILENAME' => $file, 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'] : []);
		// Windows' own libraries need it in any process
		if(getenv('SYSTEMROOT') !== false)
		{
			$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
		}
		$command = $cgi ? [$binary, '-n', '-d', 'cgi.force_redirect=0'] : [$binary, $file];
		// stdin from the null device: php-cgi takes an inherited pipe for a FastCGI server and answers nothing
		$process = proc_open($command, [0 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $this->dir, $environment);
		if(is_resource($process) === false)
		{
			return '';
		}
		$output = (string)stream_get_contents($pipes[1]) . (string)stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		proc_close($process);
		
		return $cgi ? (explode("\r\n\r\n", $output, 2)[1] ?? '') : $output;
	}
	
	/**
	 * tests/files/store-race.file.php, one CLI process a role, all started
	 * before any is waited for and running their rounds from the same moment,
	 * the barrier file made once every process runs: what each saw, in the
	 * order of $roles
	 *
	 * @param list<string> $roles
	 * @return list<array<string, mixed>>
	 */
	protected function race(
		array $roles,
		int $rounds,
		int $limit = 0,
	): array
	{
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'store-race.file.php';
		$barrier = $this->dir . DIRECTORY_SEPARATOR . 'race-barrier';
		$running = [];
		foreach($roles as $role)
		{
			$environment = ['OVOS_STORE_RACE' => (string)json_encode(['dir' => $this->dir, 'role' => $role, 'rounds' => $rounds, 'limit' => $limit, 'barrier' => $barrier])];
			// Windows' own libraries need it in any process
			if(getenv('SYSTEMROOT') !== false)
			{
				$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
			}
			// what a process prints goes to a file: a pipe nobody reads yet fills (on Windows at 4 KB) and stalls it
			$out = $this->dir . DIRECTORY_SEPARATOR . 'race-' . count($running) . '.out';
			$process = proc_open([PHP_BINARY, '-d', 'opcache.enable_cli=0', $file], [1 => ['file', $out, 'w'], 2 => ['file', $out . '.err', 'w']], $pipes,
				$this->dir, $environment);
			if(is_resource($process))
			{
				$running[] = [$process, $out];
			}
		}
		touch($barrier);
		$seen = [];
		foreach($running as [$process, $out])
		{
			proc_close($process);
			$output = (string)file_get_contents($out);
			$decoded = json_decode($output, true);
			$seen[] = is_array($decoded) ? $decoded : ['error' => $output . (string)file_get_contents($out . '.err')];
		}
		
		return $seen;
	}
	
	/** a link made by makeLink() taken away, never what it points at: a junction goes with rmdir(), a symlink with unlink() */
	protected function dropLink(
		string $link,
	): void
	{
		if(@rmdir($link) === false)
		{
			@unlink($link);
		}
	}
	
	/** php-cgi beside this PHP — the SAPI a site's prepend runs in; the test is skipped without one */
	protected function cgiBinary(): string
	{
		$dir = dirname(PHP_BINARY);
		// Windows ships php-cgi.exe beside php.exe; Debian's packages name it php-cgi8.x beside php8.x
		foreach([$dir . DIRECTORY_SEPARATOR . 'php-cgi.exe', $dir . DIRECTORY_SEPARATOR . str_replace('php', 'php-cgi', basename(PHP_BINARY)),
			$dir . DIRECTORY_SEPARATOR . 'php-cgi'] as $candidate)
		{
			if(is_file($candidate))
			{
				return $candidate;
			}
		}
		
		throw new SkipException('No php-cgi beside ' . PHP_BINARY . '.');
	}
	
	/**
	 * One request through php-cgi with the stub as auto_prepend_file, no
	 * php.ini but the $ini settings given, and $agent as its user agent:
	 * what it printed, headers and body
	 *
	 * @param list<string> $ini
	 */
	protected function runCgi(
		string $cgi,
		string $stub,
		string $script,
		string $uri,
		array $ini = [],
		string $agent = 'Mozilla/5.0',
	): string
	{
		$environment = ['GATEWAY_INTERFACE' => 'CGI/1.1', 'SCRIPT_FILENAME' => $script, 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => $uri,
			'REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => $agent];
		// Windows' own libraries need it in any process
		if(getenv('SYSTEMROOT') !== false)
		{
			$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
		}
		// no OPcache: on Windows a php-cgi runs the code another php-cgi alive at that moment cached, and code cached while other functions
		// were disabled calls the wrong ones
		$command = [$cgi, '-n', '-d', 'cgi.force_redirect=0', '-d', 'opcache.enable=0', '-d', 'auto_prepend_file=' . $stub];
		foreach($ini as $setting)
		{
			$command[] = '-d';
			$command[] = $setting;
		}
		// stdin from the null device: php-cgi takes an inherited pipe for a FastCGI server and answers nothing
		$process = proc_open($command, [0 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $this->dir, $environment);
		if(is_resource($process) === false)
		{
			return '';
		}
		$output = (string)stream_get_contents($pipes[1]) . (string)stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		proc_close($process);
		
		return $output;
	}
	
	/** a temp directory and everything under it */
	protected function remove(
		string $dir,
	): void
	{
		if(is_dir($dir) === false)
		{
			return;
		}
		foreach(scandir($dir) ?: [] as $name)
		{
			if($name === '.' || $name === '..')
			{
				continue;
			}
			$path = $dir . DIRECTORY_SEPARATOR . $name;
			is_dir($path) ? $this->remove($path) : unlink($path);
		}
		rmdir($dir);
	}
	
	protected function blocked(): ?array
	{
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		
		return BasePrepend::judge($this->dir, $this->server(self::BOT));
	}
	
	protected function observed(): ?array
	{
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		
		return BasePrepend::judge($this->dir, $this->server('Mozilla/5.0', self::PROBE));
	}
	
	/** the queued reports' messages, oldest first, the queue drained */
	protected function drained(): array
	{
		$messages = [];
		BasePrepend::drain($this->dir, static function(
			string $kind,
			string $message,
		) use (&$messages): void
		{
			$messages[] = $message;
		});
		
		return $messages;
	}
	
	protected function queueTwoBlocksAndDrain(
		?int &$drained,
	): array
	{
		$blocked = $this->blocked();
		BasePrepend::queue($this->dir, $blocked['report'], BasePrepend::contextOf($this->server(self::BOT), 403));
		BasePrepend::queue($this->dir, $blocked['report'], BasePrepend::contextOf($this->server(self::BOT), 403));
		
		$handed = [];
		$drained = BasePrepend::drain($this->dir, static function(
			string $kind,
			string $message,
			array $extra,
			array $context,
		) use (&$handed): void
		{
			$handed[] = [$kind, $message, $extra, $context];
		});
		
		return $handed;
	}
}

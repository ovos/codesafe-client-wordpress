<?php
declare(strict_types=1);

/**
 * The Shield's two stages over a store the web server can no longer write
 * or read, one request a process, through php-cgi (judge() and tick() do
 * nothing on the command line). OVOS_STALE_STAGE carries a JSON of the
 * scratch directory (`dir`), the store the layer before WordPress reads
 * (`store`), the options the requests before left (`options`), what
 * codesafe answers a pull with (`payload`, with the HTTP status `answer`,
 * 200 where not given), and:
 *
 * - `probe`: CODESAFE_STORE_DIR names the store through the store probe,
 *   whose directories read as ones the web server cannot write where
 *   `frozen`; its ruleset's file and the copy beside it are another user's
 *   where `foreign` — not written in place while they hold what they hold
 *   now, nor read either where `hidden` —, refuse every write and every
 *   rename onto them where `sealed`, as a file made read-only on Windows,
 *   and open for nothing where `closed`;
 * - `missing`: a content directory whose store is a file, and no
 *   CODESAFE_STORE_DIR: no store directory at all, no layer before
 *   WordPress;
 * - `temp`: a record ([rules, seconds ago]) in the adapter's temp copy
 *   first.
 *
 * The layer before WordPress runs over `store` as the stub runs it, then
 * the adapter at plugins_loaded and at the end of the request. Printed:
 * what the layer left (`mark`, `judged` or ''), the adapter's ruleset file
 * before the pull and after it, the temp copy's name, the status a refusal
 * ended the request with, the adapter's reports (kind, rule, layer),
 * whether the layer's stash was claimed, how often codesafe was asked, the
 * Shield's options at the end and how often the store's note was written,
 * storeState() and its folder, the rules the store's ruleset file holds,
 * the hello's two fields before the pull and after it, Site Health's
 * status and the status line before the pull, and after it the status
 * line and the status of Site Health's test as the filter register() hooks
 * hands it on.
 *
 * Under tests/files/, so the runner never takes it for a test.
 */

namespace Tests\Files;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Hello;
use Ovos\Codesafe\Plugin;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;

use function array_column;
use function array_filter;
use function array_intersect_key;
use function class_exists;
use function count;
use function define;
use function defined;
use function dirname;
use function file_get_contents;
use function file_put_contents;
use function getenv;
use function in_array;
use function is_array;
use function is_file;
use function json_decode;
use function json_encode;
use function mkdir;
use function register_shutdown_function;
use function sha1_file;
use function spl_autoload_register;
use function str_contains;
use function str_replace;
use function str_starts_with;
use function stream_wrapper_register;
use function substr;
use function time;

use const ARRAY_FILTER_USE_KEY;
use const DIRECTORY_SEPARATOR;

$given = (array)json_decode((string)getenv('OVOS_STALE_STAGE'), true);
$src = dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR;
spl_autoload_register(static function(string $class) use ($src): void
{
	$file = $src . str_replace('\\', '/', substr($class, 14)) . '.php';
	if(str_starts_with($class, 'Ovos\\Codesafe\\') && is_file($file))
	{
		require $file;
	}
});
require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
require __DIR__ . DIRECTORY_SEPARATOR . 'wp-die.file.php';
// esc_html() and its kin, which Site Health's answer escapes with
require __DIR__ . DIRECTORY_SEPARATOR . 'escape.file.php';
require __DIR__ . DIRECTORY_SEPARATOR . 'store-probe.file.php';
// the kernel is one file: its Store and Ruleset have none of their own to autoload
class_exists(Kernel::class);

/**
 * The store probe, where single files are not the web server's to write:
 * $foreign another user's, by the bytes they held when the stage began (a
 * rename over one leaves the web server's own file), unreadable as well
 * where $hidden; $sealed refusing every write and every rename onto it;
 * $closed opening for nothing. Each by its real path
 */
final class ForeignProbe extends StoreProbe
{
	/** @var array<string, string> real path => sha1 of the bytes another user's file holds */
	public static array $foreign = [];
	
	public static bool $hidden = false;
	
	/** @var list<string> */
	public static array $sealed = [];
	
	/** @var list<string> */
	public static array $closed = [];
	
	public function stream_open(
		string $path,
		string $mode,
		int $options,
		?string &$opened,
	): bool
	{
		$real = self::real($path);
		$writes = str_contains($mode, 'r') === false || str_contains($mode, '+');
		$theirs = isset(self::$foreign[$real]) && is_file($real) && sha1_file($real) === self::$foreign[$real];
		$refused = in_array($real, self::$closed, true)
			|| ($writes && in_array($real, self::$sealed, true))
			|| ($theirs && ($writes || self::$hidden));
		
		return $refused === false && parent::stream_open($path, $mode, $options, $opened);
	}
	
	public function rename(
		string $from,
		string $to,
	): bool
	{
		return in_array(self::real($to), self::$sealed, true) === false && parent::rename($from, $to);
	}
}

stream_wrapper_register(StoreProbe::SCHEME, ForeignProbe::class);

// connected, the Shield on, and the pull this version owes made already
$GLOBALS['wp']['options'][Config::OPTION] = [
	'enabled' => true,
	'url' => 'https://console.invalid',
	'api_key' => 'stage-key',
	'shield_detect' => true,
	'shield_enforce' => true,
];
$GLOBALS['wp']['options'][Adapter::PULLED] = Plugin::VERSION;
foreach((array)($given['options'] ?? []) as $name => $value)
{
	$GLOBALS['wp']['options'][$name] = $value;
}
$GLOBALS['wp']['api'] = $given['payload'] ?? null;
$GLOBALS['wp']['get_status'] = (int)($given['answer'] ?? 200);
$GLOBALS['wp']['get_headers'] = [];
$config = new Config();
// what the adapter reports, as [kind, rule, layer]
$sender = new class($config) extends Sender
{
	/** @var list<array{0: string, 1: int, 2: ?string}> */
	public array $said = [];
	
	public function reportRefusal(
		string $kind,
		string $message = '',
		array $extra = [],
		array $context = [],
		?int $priority = null,
	): void
	{
		$this->said[] = [$kind, (int)($extra['rule'] ?? 0), $extra['layer'] ?? null];
	}
	
	public function clientIp(): string
	{
		return '203.0.113.9';
	}
	
	public function flush(): void
	{
	}
};
// the Shield's options as the next request finds them
$shield = static fn(): array => array_filter($GLOBALS['wp']['options'],
	static fn(string $name): bool => str_starts_with($name, 'ovos_codesafe_shield_'), ARRAY_FILTER_USE_KEY);
// the hello's word on the store, the stub prepended
$hello = static fn(): array => array_intersect_key(
	(new Hello($config, $sender, false, 'active', false))->features(),
	['shield_prepend' => true, 'shield_store' => true],
);

$answer = [];
// registered during the shutdown, so it runs after the layer's own, which queues a stash nobody claimed
register_shutdown_function(static function() use (&$answer, $sender, $shield): void
{
	register_shutdown_function(static function() use (&$answer, $sender, $shield): void
	{
		echo json_encode($answer + [
			'refused' => $GLOBALS['stage_refused'] ?? '',
			'said' => $sender->said,
			'claimed' => $GLOBALS[Prepend::STASH]['claimed'] ?? null,
			'asked' => count($GLOBALS['wp']['got']),
			'options' => $shield(),
			'writes' => $GLOBALS['wp']['writes'][Adapter::STORE_NOTED] ?? 0,
		]);
	});
});
if($given['missing'] ?? false)
{
	// a file where the store directory would be: no directory can be made there
	$content = $given['dir'] . DIRECTORY_SEPARATOR . 'wp-content';
	mkdir($content, 0700, true);
	file_put_contents($content . DIRECTORY_SEPARATOR . Adapter::DIR, 'a file');
	define('WP_CONTENT_DIR', $content);
}
else
{
	// the layer before WordPress, as the stub runs it over its own directory
	Prepend::run($given['store']);
	// the store as wp-config.php names it to the adapter; through the probe its folder and files can read as ones the
	// web server cannot write
	define('CODESAFE_STORE_DIR', $given['probe'] ? StoreProbe::SCHEME . '://' . $given['store'] : $given['store']);
}
$answer['early'] = defined(Prepend::MARK) ? 'mark' : (defined(Prepend::JUDGED) ? 'judged' : '');
$record = Prepend::rules($given['store']);
$files = [$record, $record . Store::SECOND];
StoreProbe::$readOnly = $given['frozen'] ?? false;
foreach(($given['foreign'] ?? false) ? $files : [] as $file)
{
	ForeignProbe::$foreign[$file] = is_file($file) ? (string)sha1_file($file) : '';
}
ForeignProbe::$hidden = $given['hidden'] ?? false;
ForeignProbe::$sealed = ($given['sealed'] ?? false) ? $files : [];
ForeignProbe::$closed = ($given['closed'] ?? false) ? $files : [];
if(isset($given['temp']))
{
	[$rules, $ago] = $given['temp'];
	$payload = [
		'contract' => Ruleset::CONTRACT,
		'dialect' => Ruleset::DIALECT,
		'project' => 'stage',
		'rules' => $rules,
	];
	$ruleset = Ruleset::fromPayload($payload, time() - $ago, platforms: Prepend::platforms());
	$temp = new Store(Adapter::tempFile(Adapter::prefixOf(), 'stage-key'), '');
	$temp->write($ruleset->toRecord(Kernel::sealKey('stage-key')));
}
$adapter = new Adapter($config, $sender);
$answer['file'] = $adapter->file();
$answer['hello'] = [$hello()];
// what Site Health and the status line say before this request's pull
$answer['before'] = [Adapter::storeHealth()['status'], (new Adapter($config, $sender))->status()];
$adapter->judge();
$adapter->tick();
$answer['hello'][] = $hello();
$answer['after'] = (new Adapter($config, $sender))->file();
$answer['temp'] = Adapter::tempFile(Adapter::prefixOf(), 'stage-key');
$state = Adapter::storeState();
$answer['state'] = $state['state'];
$answer['dir'] = $state['dir'];
// the rules the store's own file holds, read past the probe
$stored = is_file($record) ? json_decode((string)file_get_contents($record), true) : null;
$answer['stored'] = is_array($stored) ? array_column((array)($stored['rules'] ?? []), 'id') : null;
$answer['status'] = (new Adapter($config, $sender))->status();
// Site Health's tests as the filter register() hooks hands them on, and the store's run as Site Health runs it. The
// adapter hooked so is switched off, so the end-of-request tick register() adds does nothing: the request's own ran
// above
$GLOBALS['wp']['options'][Config::OPTION]['enabled'] = false;
$hooked = new Adapter(new Config(), $sender);
$hooked->register();
$tests = ['direct' => [], 'async' => []];
foreach($GLOBALS['wp']['handed'] as [$hook, $callback])
{
	$tests = $hook === 'site_status_tests' ? $callback($tests) : $tests;
}
$health = $tests['direct'][Adapter::HEALTH_TEST]['test'] ?? static fn(): array => [];
$answer['health'] = $health()['status'] ?? null;

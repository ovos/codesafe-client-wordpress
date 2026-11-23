<?php
declare(strict_types=1);

/**
 * The Shield adapter in a process of its own, where a class can be declared
 * that the harness's one process already holds, and a constant defined that
 * it must never see. OVOS_ADAPTER_STAGE carries a JSON of the scratch
 * directory and the mode:
 *
 * - `marked` (php-cgi, since judge() does nothing on the CLI): Prepend::MARK
 *   defined and two reports stashed, as the prepend layer leaves an observed
 *   request, then judge() at plugins_loaded;
 * - `older-kernel`: the plugin's Kernel.php loaded with rejudge() cut out, as
 *   a kernel older than the adapter is (another plugin's php-library, loaded
 *   first), then a REST request whose token the kernel cannot tell, held and
 *   settled: refused once WordPress has an anonymous caller, observed when
 *   settled at shutdown;
 * - `older-prepend`: an older Prepend, without claimAll() —
 *   claim() answering the one stashed report — and the adapter claiming twice;
 * - `older-verdict`: the plugin's kernel shaped as one before 1.0.3 — no
 *   Verdict::$also or $rated, no rejudge() or routed() — and its module
 *   without OPTION_ROUTE: a block, an observe, a held request and the
 *   prepend layer's claim, each with the REST handler hooks after it;
 * - `older-module`: the kernel as it is beside a module without
 *   OPTION_ROUTE: the URL judged at plugins_loaded, the handler's route not;
 * - `marked-route` (php-cgi): as `marked`, an observe the prepend layer
 *   reported, then the REST handler that observe names.
 *
 * Prints what reached the Sender, or the kernel's reporter, as JSON.
 *
 * Under tests/files/, so the runner never takes it for a test.
 */

namespace Tests\Files;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Codesafe\Shield\Wordpress;
use WP_REST_Request;

use function class_exists;
use function define;
use function defined;
use function dirname;
use function file_get_contents;
use function file_put_contents;
use function getenv;
use function getmypid;
use function is_file;
use function json_decode;
use function json_encode;
use function method_exists;
use function preg_replace;
use function property_exists;
use function spl_autoload_register;
use function str_replace;
use function str_starts_with;
use function substr;
use function time;
use function unlink;

use const DIRECTORY_SEPARATOR;

$given = json_decode((string)getenv('OVOS_ADAPTER_STAGE'), true);
$src = dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR;

if($given['mode'] === 'older-kernel')
{
	// an older kernel: every class, no rejudge()
	$older = $given['dir'] . DIRECTORY_SEPARATOR . 'older-kernel-' . getmypid() . '.php';
	file_put_contents($older, (string)preg_replace('~\t/\*\*\n(?:\t \*[^\n]*\n)*\t \*/\n\tpublic function rejudge\(.*?\n\t\}\n~s', '',
		(string)file_get_contents($src . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel.php'), 1));
	require $older;
	unlink($older);
}
if($given['mode'] === 'older-prepend')
{
	require __DIR__ . DIRECTORY_SEPARATOR . 'older-prepend.file.php';
}
// the members a kernel or a module before the route reading lacks, renamed out of reach; the rest of the file works as it is
$renamed = match($given['mode'])
{
	'older-verdict' => ['Kernel' => '~\b(also|rated|rejudge|routed)\b~', 'Wordpress' => '~\b(OPTION_ROUTE|OPTION_METHODS)\b~'],
	'older-module' => ['Wordpress' => '~\b(OPTION_ROUTE|OPTION_METHODS)\b~'],
	default => [],
};
// the module implements its kernel's Platform: the kernel comes first
if($renamed !== [] && isset($renamed['Kernel']) === false)
{
	require $src . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel.php';
}
foreach($renamed as $name => $members)
{
	$copy = $given['dir'] . DIRECTORY_SEPARATOR . 'older-' . $name . '-' . getmypid() . '.php';
	file_put_contents($copy, (string)preg_replace($members, '$1Gone', (string)file_get_contents($src . 'Shield' . DIRECTORY_SEPARATOR . $name . '.php')));
	require $copy;
	unlink($copy);
}

spl_autoload_register(static function(string $class) use ($src): void
{
	$file = $src . str_replace('\\', '/', substr($class, 14)) . '.php';
	if(str_starts_with($class, 'Ovos\\Codesafe\\') && is_file($file))
	{
		require $file;
	}
});

require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
// the kernel is one multi-class file: its Store and Ruleset have no file of their own to autoload
if(class_exists(Kernel::class, false) === false)
{
	require $src . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel.php';
}

// the switches on, without the options table
$config = new class extends Config
{
	public function __construct()
	{
	}
	
	public function enabled(): bool
	{
		return true;
	}
	
	public function url(): string
	{
		return 'https://console.invalid';
	}
	
	public function apiKey(): string
	{
		return 'stage-key';
	}
	
	public function shieldDetect(): bool
	{
		return true;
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
// what the Sender is handed, as [kind, extra]
$sender = new class extends Sender
{
	public array $said = [];
	
	public function __construct()
	{
	}
	
	public function reportRefusal(
		string $kind,
		string $message = '',
		array $extra = [],
		array $context = [],
		?int $priority = null,
	): void
	{
		$this->said[] = [$kind, $extra];
	}
	
	public function clientIp(): string
	{
		return '203.0.113.9';
	}
};
$reports = [];
$vpatch = static fn(int $id, string $mode, string $target, string $value, string $who = 'anyone'): array => ['id' => $id, 'kind' => 'vpatch', 'origin' => 'finding',
	'finding' => '', 'cve' => '', 'mode' => $mode, 'expires_at' => null, 'who' => $who,
	'conditions' => [['target' => $target, 'test' => $target === 'rest' ? 'equals' : 'prefix', 'value' => $value], ['target' => 'body:x', 'test' => 'contains', 'value' => 'evil']]];
$rules = match($given['mode'])
{
	'older-verdict' => [$vpatch(31, 'block', 'path', '/wp-json/fx/v1/save'), $vpatch(32, 'observe', 'path', '/wp-json/fx/v1/obs'),
		$vpatch(33, 'block', 'path', '/wp-json/fx/v1/held', 'anonymous')],
	'older-module' => [$vpatch(34, 'block', 'rest', '/fx/v1/save')],
	'marked-route' => [$vpatch(22, 'observe', 'rest', '/fx/v1/save')],
	// rule 21 refuses an anonymous caller on the REST route
	default => [['id' => 21, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'block', 'expires_at' => null, 'who' => 'anonymous',
		'conditions' => [['target' => 'path', 'test' => 'prefix', 'value' => '/wp-json/fx/v1/']]]],
};
// the modes that judge REST handlers judge with WordPress's module, as Adapter::kernel() builds the kernel
$platforms = isset($rules[0]['conditions'][1]) ? [new Wordpress()] : [];
$store = new Store($given['dir'] . DIRECTORY_SEPARATOR . 'shield-stage-' . getmypid() . '.json', '');
$store->write(Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'stage', 'rules' => $rules], time(), platforms: $platforms)
	->toRecord(Kernel::sealKey('stage-key')));
$kernel = new Kernel('', '', $store, static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''],
	static function(
		string $kind,
		string $message,
		array $extra,
	) use (&$reports): void
	{
		$reports[] = [$kind, $extra['rule'] ?? 0];
	}, sealKey: Kernel::sealKey('stage-key'), platforms: $platforms);
$adapter = new Adapter($config, $sender, $kernel);
$anonymous = ['authed' => false, 'user' => '', 'can' => static fn(string $capability): bool => false, 'nonce' => null, 'known' => true];
$handler = ['methods' => ['POST' => true]];
$server = static fn(string $uri, array $extra = []): array => $extra + ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => $uri, 'HTTP_USER_AGENT' => 'fx/2.1',
	'REMOTE_ADDR' => '203.0.113.9'];

if($given['mode'] === 'marked')
{
	define('CODESAFE_STORE_DIR', $given['dir']);
	define(Prepend::MARK, true);
	$GLOBALS[Prepend::STASH] = ['verdict' => new Verdict(Verdict::OBSERVE), 'reports' => [
		[Verdict::KIND_OBSERVE, 'shield rule 8 observed GET /x.php', ['rule' => 8]],
		[Verdict::KIND_OBSERVE, 'shield rule 9 observed GET /x.php', ['rule' => 9]],
	], 'claimed' => false];
	$adapter->judge();
	echo json_encode(['said' => $sender->said, 'claimed' => $GLOBALS[Prepend::STASH]['claimed']]);
}
elseif($given['mode'] === 'older-kernel')
{
	$request = [['HTTP_AUTHORIZATION' => 'Bearer forged', 'REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-json/fx/v1/save', 'HTTP_USER_AGENT' => 'fx/2.1',
		'REMOTE_ADDR' => '203.0.113.9'], [], [], [], []];
	$unknown = Adapter::caller($request[0], [], [], false, true);
	$anonymous = ['authed' => false, 'user' => '', 'can' => static fn(string $capability): bool => false, 'nonce' => null, 'known' => true];
	$held = $adapter->judgeRequest($request, $unknown, '203.0.113.9', 'wp-json');
	$adapter->judgeAgain(null, $anonymous);
	$refused = $reports;
	$reports = [];
	$adapter->judgeRequest($request, $unknown, '203.0.113.9', 'wp-json');
	$adapter->settleHeld();
	echo json_encode(['rejudge' => method_exists(Kernel::class, 'rejudge'), 'held' => $held === null, 'refused' => $refused, 'settled' => $reports]);
}
elseif($given['mode'] === 'older-verdict')
{
	// what the adapter meets of the older shape
	$shape = ['also' => property_exists(Verdict::class, 'also'), 'rated' => property_exists(Verdict::class, 'rated'), 'rejudge' => method_exists(Kernel::class, 'rejudge'),
		'routed' => method_exists(Kernel::class, 'routed'), 'route' => defined(Wordpress::class . '::OPTION_ROUTE'), 'ready' => Adapter::routeReady()];
	$save = new WP_REST_Request('POST', '/fx/v1/save', [], ['x' => 'evil']);
	$block = $adapter->judgeRequest([$server('/wp-json/fx/v1/save'), [], ['x' => 'evil'], [], []], $anonymous, '203.0.113.9', 'wp-json');
	$hooks = [$adapter->judgeRoute('kept', $handler, $save), $adapter->holdRoute('kept', $handler, $save)];
	$blocked = $reports;
	$reports = [];
	// each request its own adapter, as WordPress builds one per request
	$adapter = new Adapter($config, $sender, $kernel);
	$adapter->judgeRequest([$server('/wp-json/fx/v1/obs'), [], ['x' => 'evil'], [], []], $anonymous, '203.0.113.9', 'wp-json');
	$hooks[] = $adapter->judgeRoute('kept', $handler, new WP_REST_Request('POST', '/fx/v1/obs', [], ['x' => 'evil']));
	$hooks[] = $adapter->judgeRoute('kept', $handler, new WP_REST_Request('POST', '/batch/v1', [], [], ['Content-Type' => 'application/json'],
		(string)json_encode(['requests' => [['path' => '/fx/v1/obs', 'body' => ['x' => 'evil']]]])));
	$observed = $reports;
	$reports = [];
	$adapter = new Adapter($config, $sender, $kernel);
	$token = [$server('/wp-json/fx/v1/held', ['HTTP_AUTHORIZATION' => 'Bearer forged']), [], ['x' => 'evil'], [], []];
	$held = $adapter->judgeRequest($token, Adapter::caller($token[0], [], ['x' => 'evil'], false, true), '203.0.113.9', 'wp-json') === null;
	$adapter->judgeAgain(null, $anonymous);
	$settled = $reports;
	$reports = [];
	// the prepend layer reported the observe, its verdict built by this kernel
	$adapter = new Adapter($config, $sender, $kernel);
	$adapter->tallyRequest([$server('/wp-json/fx/v1/obs'), [], ['x' => 'evil'], [], []], $anonymous, '203.0.113.9', 'wp-json');
	$GLOBALS[Prepend::STASH] = ['verdict' => new Verdict(Verdict::OBSERVE, $rules[1], 'evil'), 'reports' => [
		[Verdict::KIND_OBSERVE, 'shield rule 32 observed POST /wp-json/fx/v1/obs', ['rule' => 32]],
	], 'claimed' => false];
	$sent = $adapter->sendClaimed();
	$hooks[] = $adapter->judgeRoute('kept', $handler, new WP_REST_Request('POST', '/fx/v1/obs', [], ['x' => 'evil']));
	echo json_encode(['shape' => $shape, 'block' => $block?->outcome, 'blocked' => $blocked, 'observed' => $observed, 'held' => $held, 'settled' => $settled,
		'sent' => $sent, 'said' => $sender->said, 'after' => $reports, 'hooks' => $hooks]);
}
elseif($given['mode'] === 'older-module')
{
	$shape = ['routed' => method_exists(Kernel::class, 'routed'), 'route' => defined(Wordpress::class . '::OPTION_ROUTE'), 'ready' => Adapter::routeReady()];
	$block = $adapter->judgeRequest([$server('/wp-json/fx/v1/save'), [], ['x' => 'evil'], [], []], $anonymous, '203.0.113.9', 'wp-json');
	$blocked = $reports;
	$reports = [];
	// a NUL Caddy cuts PATH_INFO at: the URL names no route, the handler WordPress matched is the patched one
	$adapter = new Adapter($config, $sender, $kernel);
	$cut = $adapter->judgeRequest([$server('/index.php/wp-json/fx/v1/save%00x'), [], ['x' => 'evil'], [], []], $anonymous, '203.0.113.9', 'wp-json');
	$hook = $adapter->judgeRoute('kept', $handler, new WP_REST_Request('POST', '/fx/v1/save', [], ['x' => 'evil']));
	echo json_encode(['shape' => $shape, 'block' => $block?->outcome, 'blocked' => $blocked, 'cut' => $cut?->outcome, 'hook' => $hook, 'after' => $reports]);
}
elseif($given['mode'] === 'marked-route')
{
	define('CODESAFE_STORE_DIR', $given['dir']);
	define(Prepend::MARK, true);
	$GLOBALS[Prepend::STASH] = ['verdict' => new Verdict(Verdict::OBSERVE, $rules[0], 'evil'), 'reports' => [
		[Verdict::KIND_OBSERVE, 'shield rule 22 observed POST /wp-json/fx/v1/save', ['rule' => 22]],
	], 'claimed' => false];
	$adapter->judge();
	$hook = $adapter->judgeRoute(null, $handler, new WP_REST_Request('POST', '/fx/v1/save', [], ['x' => 'evil']));
	echo json_encode(['said' => $sender->said, 'hook' => $hook, 'route' => $reports]);
}
else
{
	$GLOBALS[Prepend::STASH] = ['report' => [Verdict::KIND_OBSERVE, 'shield rule 8 observed GET /x.php', ['rule' => 8]], 'claimed' => false];
	$first = $adapter->sendClaimed();
	$again = $adapter->sendClaimed();
	echo json_encode(['claimAll' => method_exists(Prepend::class, 'claimAll'), 'sent' => [$first, $again], 'said' => $sender->said]);
}
if(is_file($store->file))
{
	unlink($store->file);
}

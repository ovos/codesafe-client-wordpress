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
 *   reported, then the REST handler that observe names;
 * - `too-old`: the kernel and module shaped as plugin 1.0.0's and
 *   php-library's up to v8.5.47 — no Facts::fromServer() `request`,
 *   normalPath(), Kernel::BODY_MAX, sealKey(), isRefused(), decodeUri(),
 *   originForm(), nor the route reading — loaded from another plugin's
 *   folder under wp-content: every hook of the adapter, and the settings
 *   line;
 * - `too-old-judge` (php-cgi): the same kernel, then judge() at
 *   plugins_loaded on a REST request with a report the prepend layer
 *   queued, and tick();
 * - `older-fits`: the kernel and module shaped as php-library v8.5.48's —
 *   the `too-old` shape with fromServer()'s `request`, normalPath() and
 *   BODY_MAX — judging a block, the settings line, the hits and a nudge.
 *
 * Prints what reached the Sender, or the kernel's reporter, as JSON.
 *
 * Under tests/files/, so the runner never takes it for a test.
 */

namespace Tests\Files;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Facts;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Codesafe\Shield\Wordpress;
use ReflectionMethod;
use ReflectionParameter;
use Throwable;
use WP_REST_Request;

use function array_diff;
use function array_keys;
use function array_map;
use function array_values;
use function class_exists;
use function define;
use function defined;
use function dirname;
use function file_get_contents;
use function file_put_contents;
use function getenv;
use function getmypid;
use function implode;
use function in_array;
use function intdiv;
use function is_dir;
use function is_file;
use function json_decode;
use function json_encode;
use function method_exists;
use function mkdir;
use function preg_replace;
use function preg_replace_callback;
use function property_exists;
use function rmdir;
use function scandir;
use function spl_autoload_register;
use function str_ends_with;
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
// the members a kernel or a module of an older shape lacks, renamed out of reach; the rest of the file works as it is
$gone = static fn(string ...$members): string => '~\b(' . implode('|', $members) . ')\b~';
$tooOld = in_array($given['mode'], ['too-old', 'too-old-judge'], true);
$renamed = match($given['mode'])
{
	'older-verdict' => ['Kernel' => [$gone('also', 'rated', 'rejudge', 'routed') => '$1Gone'], 'Wordpress' => [$gone('OPTION_ROUTE', 'OPTION_METHODS') => '$1Gone']],
	'older-module' => ['Wordpress' => [$gone('OPTION_ROUTE', 'OPTION_METHODS') => '$1Gone']],
	// sealKey() by its calls alone: the stage hands the constructor its seal by that argument's name
	'older-fits' => [
		'Kernel' => [$gone('isRefused', 'also', 'rated', 'rejudge', 'routed', 'decodeUri', 'originForm') => '$1Gone', '~\bsealKey\(~' => 'sealKeyGone('],
		'Wordpress' => [$gone('decodeUri', 'originForm', 'OPTION_ROUTE', 'OPTION_METHODS') => '$1Gone'],
	],
	'too-old', 'too-old-judge' => [
		'Kernel' => [$gone('normalPath', 'BODY_MAX', 'isRefused', 'also', 'rated', 'rejudge', 'routed', 'decodeUri', 'originForm') => '$1Gone',
			'~\bsealKey\(~' => 'sealKeyGone('],
		'Wordpress' => [$gone('normalPath', 'decodeUri', 'originForm', 'OPTION_ROUTE', 'OPTION_METHODS') => '$1Gone'],
	],
	default => [],
};
// the module implements its kernel's Platform: the kernel comes first
if($renamed !== [] && isset($renamed['Kernel']) === false)
{
	require $src . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel.php';
}
// the older copy where another plugin's vendor folder keeps it, under a content directory one level below the site
// root: the settings line names it from wp-content/ on
$site = $given['dir'] . DIRECTORY_SEPARATOR . 'site';
$copies = $tooOld ? $site . '/wp-content/plugins/other/vendor/ovos/php-library/src/Codesafe/Shield' : $given['dir'];
if($tooOld)
{
	define('WP_CONTENT_DIR', $site . DIRECTORY_SEPARATOR . 'wp-content');
	define('ABSPATH', $given['dir'] . DIRECTORY_SEPARATOR);
	mkdir($copies, 0700, true);
}
foreach($renamed as $name => $members)
{
	$text = (string)preg_replace(array_keys($members), array_values($members), (string)file_get_contents($src . 'Shield' . DIRECTORY_SEPARATOR . $name . '.php'));
	if($tooOld && $name === 'Kernel')
	{
		// fromServer() without its `request` argument, the body reading the renamed one
		$text = (string)preg_replace_callback('~\tpublic static function fromServer\(.*?\n\t\}\n~s',
			static fn(array $method): string => (string)preg_replace('~\$request\b~', '$requestGone', $method[0]), $text, 1);
	}
	$copy = $copies . DIRECTORY_SEPARATOR . ($tooOld ? $name . '.php' : 'older-' . $name . '-' . getmypid() . '.php');
	file_put_contents($copy, $text);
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

// the switches on, without the options table; the key a stage may take away, and what the consent the early layers read asks
$config = new class extends Config
{
	public string $key = 'stage-key';
	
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
		return $this->key;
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
	
	public function ownsSharedStore(): bool
	{
		return true;
	}
	
	public function uploadsGuard(): bool
	{
		return true;
	}
	
	public function entryWatch(): bool
	{
		return false;
	}
	
	public function trustedProxyHeader(): string
	{
		return '';
	}
	
	public function trustedProxies(): array
	{
		return [];
	}
};
// what the Sender is handed, as [kind, extra], and how often the visitor's address was asked: once the request is read
$sender = new class extends Sender
{
	public array $said = [];
	
	public int $asked = 0;
	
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
		$this->asked++;
		
		return '203.0.113.9';
	}
};
$reports = [];
// the pulls the kernel asked its transport for
$pulled = 0;
$vpatch = static fn(int $id, string $mode, string $target, string $value, string $who = 'anyone'): array => ['id' => $id, 'kind' => 'vpatch', 'origin' => 'finding',
	'finding' => '', 'cve' => '', 'mode' => $mode, 'expires_at' => null, 'who' => $who,
	'conditions' => [['target' => $target, 'test' => $target === 'rest' ? 'equals' : 'prefix', 'value' => $value], ['target' => 'body:x', 'test' => 'contains', 'value' => 'evil']]];
$rules = match($given['mode'])
{
	'older-verdict', 'older-fits', 'too-old', 'too-old-judge' => [$vpatch(31, 'block', 'path', '/wp-json/fx/v1/save'), $vpatch(32, 'observe', 'path', '/wp-json/fx/v1/obs'),
		$vpatch(33, 'block', 'path', '/wp-json/fx/v1/held', 'anonymous')],
	'older-module' => [$vpatch(34, 'block', 'rest', '/fx/v1/save')],
	'marked-route' => [$vpatch(22, 'observe', 'rest', '/fx/v1/save')],
	// rule 21 refuses an anonymous caller on the REST route
	default => [['id' => 21, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'block', 'expires_at' => null, 'who' => 'anonymous',
		'conditions' => [['target' => 'path', 'test' => 'prefix', 'value' => '/wp-json/fx/v1/']]]],
};
// the modes that judge REST handlers judge with WordPress's module, as Adapter::kernel() builds the kernel
$platforms = isset($rules[0]['conditions'][1]) ? [new Wordpress()] : [];
// a shape before sealKey() keeps it under its renamed name: the store is sealed all the same
$seal = method_exists(Kernel::class, 'sealKey') ? Kernel::sealKey('stage-key') : Kernel::sealKeyGone('stage-key');
// the hits are counted in APCu, which a prefix switches on
$store = new Store($given['dir'] . DIRECTORY_SEPARATOR . 'shield-stage-' . getmypid() . '.json', in_array($given['mode'], ['too-old', 'older-fits'], true) ? 'shield-stage:' : '');
// the version a nudge compares against
$store->write(Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'stage', 'rules' => $rules], time(), version: str_repeat('a', 64),
	platforms: $platforms)->toRecord($seal));
$kernel = new Kernel('https://console.invalid', 'stage-key', $store, static function() use (&$pulled): array
{
	$pulled++;
	
	return ['status' => 0, 'headers' => [], 'body' => ''];
},
	static function(
		string $kind,
		string $message,
		array $extra,
	) use (&$reports): void
	{
		$reports[] = [$kind, $extra['rule'] ?? 0];
	}, sealKey: $seal, platforms: $platforms);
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
elseif($given['mode'] === 'too-old')
{
	$minute = intdiv(time(), 60);
	// a hit an earlier layer counted this minute, and a file under the site root outside the content directory
	$store->hit($minute, 31, Verdict::BLOCK);
	mkdir($given['dir'] . '/vendor/probe', 0700, true);
	file_put_contents($given['dir'] . '/vendor/probe/Probe.php', "<?php\nnamespace Tests\\Files;\nfinal class LoadedFromProbe\n{\n}\n");
	require $given['dir'] . '/vendor/probe/Probe.php';
	try
	{
		$judged = $adapter->judgeRequest([$server('/wp-json/fx/v1/save'), [], ['x' => 'evil'], [], []], $anonymous, '203.0.113.9', 'wp-json');
	}
	catch(Throwable $thrown)
	{
		$judged = 'thrown: ' . $thrown->getMessage();
	}
	// a token's REST request, whose caller WordPress tells later: held, it would add WordPress hooks
	$token = [$server('/wp-json/fx/v1/held', ['HTTP_AUTHORIZATION' => 'Bearer forged']), [], ['x' => 'evil'], [], []];
	$adapter->tallyRequest($token, Adapter::caller($token[0], [], ['x' => 'evil'], false, true), '203.0.113.9', 'wp-json');
	echo json_encode(['shape' => ['request' => in_array('request', array_map(static fn(ReflectionParameter $parameter): string => $parameter->getName(),
		(new ReflectionMethod(Facts::class, 'fromServer'))->getParameters()), true), 'normalPath' => method_exists(Facts::class, 'normalPath'),
		'BODY_MAX' => defined(Kernel::class . '::BODY_MAX'), 'sealKey' => method_exists(Kernel::class, 'sealKey')],
		'lacks' => Adapter::tooOld(), 'status' => $adapter->status(), 'site' => Adapter::loadedFrom(LoadedFromProbe::class),
		'elsewhere' => Adapter::loadedFrom($config::class) === str_replace('\\', '/', __FILE__), 'judged' => $judged, 'hooked' => $GLOBALS['wp']['hooked'],
		'route' => $adapter->judgeRoute('kept', $handler, new WP_REST_Request('POST', '/fx/v1/save', [], ['x' => 'evil'])), 'hits' => $adapter->hits($minute),
		'nudged' => $adapter->nudge(str_repeat('b', 64)), 'asked' => $sender->asked, 'reports' => $reports, 'said' => $sender->said]);
}
elseif($given['mode'] === 'too-old-judge')
{
	define('CODESAFE_STORE_DIR', $given['dir']);
	Prepend::queue($given['dir'], [Verdict::KIND_BLOCK, 'shield rule 9 refused GET /x.php', ['rule' => 9]], ['uri' => '/x.php', 'method' => 'GET']);
	// a REST request by its query alone: the path reading is not asked to tell it
	$_GET['rest_route'] = '/fx/v1/save';
	// the next tick pulls whatever the interval says
	$store->forcePull();
	$adapter->judge();
	$adapter->tick();
	// a site not connected yet: its consent needs no seal, and the early layers get it beside any kernel
	$config->key = '';
	Adapter::syncPrepend($config);
	echo json_encode(['said' => $sender->said, 'asked' => $sender->asked, 'pulled' => $pulled, 'reports' => $reports,
		'consent' => Prepend::consent($given['dir'])['detect'] ?? null]);
}
elseif($given['mode'] === 'older-fits')
{
	$block = $adapter->judgeRequest([$server('/wp-json/fx/v1/save'), [], ['x' => 'evil'], [], []], $anonymous, '203.0.113.9', 'wp-json');
	$status = $adapter->status();
	// the minute the judgement ran in, and the one either side should the clock turn
	$hits = 0;
	foreach([-1, 0, 1] as $off)
	{
		$hits += $adapter->hits(intdiv(time(), 60) + $off)['sb:31'] ?? 0;
	}
	echo json_encode(['shape' => ['request' => in_array('request', array_map(static fn(ReflectionParameter $parameter): string => $parameter->getName(),
		(new ReflectionMethod(Facts::class, 'fromServer'))->getParameters()), true), 'normalPath' => method_exists(Facts::class, 'normalPath'),
		'BODY_MAX' => defined(Kernel::class . '::BODY_MAX'), 'sealKey' => method_exists(Kernel::class, 'sealKey'), 'isRefused' => method_exists(Ruleset::class, 'isRefused'),
		'routed' => method_exists(Kernel::class, 'routed')], 'fits' => Adapter::tooOld(), 'route' => str_ends_with($status, Adapter::routeLine(false)),
		'block' => $block?->outcome, 'reports' => $reports, 'hits' => $hits, 'nudged' => $adapter->nudge(str_repeat('b', 64))]);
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
// the folders an older copy was placed in: the harness removes the files beside this stage's own alone
$clear = static function(string $folder) use (&$clear): void
{
	foreach(array_diff((array)scandir($folder), ['.', '..']) as $name)
	{
		$path = $folder . DIRECTORY_SEPARATOR . $name;
		if(is_dir($path))
		{
			$clear($path);
		}
		else
		{
			unlink($path);
		}
	}
	rmdir($folder);
};
foreach([$site, $given['dir'] . DIRECTORY_SEPARATOR . 'vendor'] as $folder)
{
	if(is_dir($folder))
	{
		$clear($folder);
	}
}

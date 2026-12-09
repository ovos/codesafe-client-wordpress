<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Guard;
use Ovos\Codesafe\Lifecycle;
use Ovos\Codesafe\Plugin;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Facts;
use Ovos\Codesafe\Shield\Hold;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Codesafe\Shield\Wordpress;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;
use Ovos\Test\Internal;
use ReflectionMethod;
use ReflectionProperty;
use Error;
use RuntimeException;
use stdClass;
use Throwable;
use WP_Error;
use WP_REST_Request;
use WP_REST_Response;
use WP_REST_Server;

use function apcu_delete;
use function apcu_enabled;
use function apcu_fetch;
use function apcu_store;
use function array_column;
use function array_diff;
use function array_filter;
use function array_intersect_key;
use function array_key_exists;
use function array_map;
use function array_reverse;
use function array_slice;
use function array_unique;
use function array_values;
use function basename;
use function constant;
use function count;
use function defined;
use function dirname;
use function explode;
use function fclose;
use function file_get_contents;
use function file_put_contents;
use function function_exists;
use function fwrite;
use function filesize;
use function get_site_option;
use function getenv;
use function glob;
use function hash;
use function in_array;
use function ini_set;
use function intdiv;
use function is_array;
use function is_dir;
use function is_file;
use function is_resource;
use function is_string;
use function json_decode;
use function json_encode;
use function ksort;
use function md5;
use function method_exists;
use function mkdir;
use function parse_url;
use function preg_match_all;
use function proc_close;
use function proc_open;
use function realpath;
use function rename;
use function rest_send_allow_header;
use function rmdir;
use function scandir;
use function sort;
use function str_contains;
use function str_ends_with;
use function str_replace;
use function str_starts_with;
use function strlen;
use function stream_get_contents;
use function substr_count;
use function sys_get_temp_dir;
use function time;
use function token_get_all;
use function uniqid;
use function unlink;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;
use const PHP_BINARY;
use const PHP_INT_MAX;
use const PHP_INT_MIN;
use const PHP_OS_FAMILY;
use const PHP_URL_QUERY;
use const T_COMMENT;
use const T_DOC_COMMENT;
use const T_FUNCTION;
use const T_STRING;
use const T_WHITESPACE;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
// the kernel file holds Facts, Store and Ruleset beside Kernel: the adapter's require brings it
require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Adapter.php';

/**
 * The Shield at each REST handler WordPress dispatches
 * (rest_request_before_callbacks): judged on the route WordPress's REST
 * server matched, whatever the URL spelled — a server that cut PATH_INFO, a
 * home path, a NUL — by the vpatches naming a REST route, a block refused
 * with WordPress's REST error that a later callback cannot drop; counted,
 * reported and tallied once with what plugins_loaded found; never beside a
 * kernel or module that cannot read the route, and never failing the site.
 * A WP_REST_Request stand-in carries the route, the parameters and the
 * headers WordPress hands the hook.
 */
class ShieldRoute extends Test
{
	/** the project key the store is sealed under */
	public const string KEY = 'route-key';
	
	protected const string IP = '203.0.113.9';
	
	protected string $dir;
	
	/** @var list<string> the temp files a test's adapter wrote its store to */
	protected array $files = [];
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		$this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-route-' . uniqid();
		mkdir($this->dir, 0700, true);
	}
	
	#[Internal]
	public function finalize(): void
	{
		wp_shim_reset();
		foreach($this->files as $file)
		{
			if(is_file($file))
			{
				unlink($file);
			}
		}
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
	 * RULE: a blocking vpatch on a REST route refuses the handler WordPress
	 * matched, however the URL spelled the route — PATH_INFO a server cut off
	 * (`/%77p-js/0on/fx/v1/save%0A/../../../../../index.php/0`), a home path
	 * WordPress strips (`/blog/index.php/blogwp-json/fx/v1/save` at /blog), a
	 * NUL Caddy cuts at (`/index.php/wp-json/fx/v1/save%00x`) — and a
	 * batch's handler, at the batch's call for any item and at the item's own
	 * call, with WordPress's REST error: 403, code ovos_codesafe_shield,
	 * never wp_die(). The same handler with an honest body runs. Falsify:
	 * judge the dispatch's URI in place of the matched route — a route the
	 * URI does not spell is never refused; or refuse with wp_die() — a batch
	 * dies whole for one item and an internal dispatch ends its page.
	 */
	public function aBlockingRuleRefusesTheHandlerWordPressMatched(): bool
	{
		$reports = [];
		$store = $this->store([$this->vpatch(41, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()])]);
		$handler = ['methods' => ['POST' => true]];
		foreach(['/%77p-js/0on/fx/v1/save%0A/../../../../../index.php/0', '/blog/index.php/blogwp-json/fx/v1/save', '/index.php/wp-json/fx/v1/save%00x'] as $uri)
		{
			$evil = $this->adapter($reports, $store);
			$evil->judgeRequest([$this->server('POST', $uri), [], ['x' => 'evil'], [], []], self::anonymous(), self::IP, 'wp-json');
			// the handler also reads the superglobals: an honest request is honest in both
			$plain = $this->adapter($reports, $store);
			$plain->judgeRequest([$this->server('POST', $uri), [], ['x' => 'plain'], [], []], self::anonymous(), self::IP, 'wp-json');
			if(self::refused($evil->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'evil']))) === false
				|| $plain->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'plain'])) !== null)
			{
				return false;
			}
		}
		// HEAD runs the GET handler where the handler has no HEAD of its own; a JSON body is read as sent
		$group = static fn(array $methods): array => ['any' => [['target' => 'method', 'test' => 'in', 'value' => $methods],
			['target' => 'query:_method', 'test' => 'in', 'value' => $methods], ['target' => 'header:X-HTTP-Method-Override', 'test' => 'in', 'value' => $methods]]];
		$more = $this->store([
			$this->vpatch(45, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/get'], $group(['GET']), ['target' => 'query:q', 'test' => 'contains', 'value' => 'evil']]),
			$this->vpatch(46, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/json'], ['target' => 'json:x', 'test' => 'contains', 'value' => 'evil']]),
		]);
		$adapter = $this->adapter($reports, $more);
		$adapter->judgeRequest([$this->server('HEAD', '/index.php/wp-json/fx/v1/get%00x?q=evil'), ['q' => 'evil'], [], [], []], self::anonymous(), self::IP, 'wp-json');
		$head = $this->route('HEAD', '/fx/v1/get', [], [], '', ['q' => 'evil']);
		if(self::refused($adapter->judgeRoute(null, ['methods' => ['GET' => true]], $head)) === false
			|| $adapter->judgeRoute(null, ['methods' => ['GET' => true, 'HEAD' => true]], $this->route('HEAD', '/fx/v1/get', [], [], '', ['q' => 'evil'])) !== null
			|| self::refused($adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/json', [], ['Content-Type' => 'application/json'], '{"x":"evil"}'))) === false)
		{
			return false;
		}
		// a batch: at its own call, its items as sent; at an item's own call, that item
		$adapter = $this->adapter($reports, $store);
		$batch = json_encode(['requests' => [['path' => '/fx/v1/other', 'body' => ['x' => 'plain']], ['path' => '/fx/v1/save', 'body' => ['x' => 'evil']]]]);
		$adapter->judgeRequest([$this->server('POST', '/%77p-json/batch/v1%0A'), [], [], [], []], self::anonymous(), self::IP, 'wp-json');
		
		return self::refused($adapter->judgeRoute(null, $handler, $this->route('POST', '/batch/v1', [], ['Content-Type' => 'application/json'], (string)$batch)))
			&& self::refused($adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'evil'])))
			&& $adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/other', ['x' => 'plain'])) === null;
	}
	
	/**
	 * RULE: an init hook runs before WordPress reads the REST method
	 * override, with the method sent: `POST /?rest_route=/&_method=GET`
	 * carrying action=evil_init is a POST to a vpatch naming no REST
	 * handler, refused at plugins_loaded, while the editor's PUT sent as a
	 * POST stays no POST to a vpatch naming the posts route by its path.
	 * Falsify: read the override alone for every vpatch — the init exploit
	 * passes; or the method sent for every vpatch — the editor's save is
	 * refused.
	 */
	public function anInitHookIsJudgedByTheMethodSent(): bool
	{
		$reports = [];
		$post = ['target' => 'method', 'test' => 'equals', 'value' => 'POST'];
		$store = $this->store([
			$this->vpatch(42, 'block', [$post, ['target' => 'body:action', 'test' => 'equals', 'value' => 'evil_init']]),
			$this->vpatch(43, 'block', [['target' => 'path', 'test' => 'prefix', 'value' => '/wp-json/wp/v2/posts/'], $post,
				['target' => 'header:X-Fx-Title', 'test' => 'contains', 'value' => 'Honest']]),
		]);
		$init = $this->adapter($reports, $store)->judgeRequest([$this->server('POST', '/?rest_route=/&_method=GET'), ['rest_route' => '/', '_method' => 'GET'],
			['action' => 'evil_init'], [], []], self::anonymous(), self::IP, 'wp-json');
		$save = $this->adapter($reports, $store)->judgeRequest([$this->server('POST', '/wp-json/wp/v2/posts/1', ['HTTP_X_HTTP_METHOD_OVERRIDE' => 'PUT',
			'HTTP_X_FX_TITLE' => 'Honest title']), [], [], [], []], self::anonymous(), self::IP, 'wp-json');
		
		return $init?->isBlock() === true && $init->rule['id'] === 42 && $save?->isPass() === true;
	}
	
	/**
	 * RULE: a refusal stands whatever a later rest_request_before_callbacks
	 * callback answers: the last callback hands back the refusal of that very
	 * request, and leaves every other request's answer alone. Falsify: keep
	 * no refusal by its request — a plugin's filter answering null runs the
	 * handler judgeRoute() refused.
	 */
	public function aRefusalSurvivesALaterCallback(): bool
	{
		$reports = [];
		$adapter = $this->adapter($reports, $this->store([$this->vpatch(44, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()])]));
		$adapter->judgeRequest([$this->server('POST', '/wp-json/fx/v1/save'), [], [], [], []], self::anonymous(), self::IP, 'wp-json');
		$request = $this->route('POST', '/fx/v1/save', ['x' => 'evil']);
		$refusal = $adapter->judgeRoute(null, ['methods' => ['POST' => true]], $request);
		
		return self::refused($refusal)
			&& $adapter->holdRoute(null, [], $request) === $refusal
			&& $adapter->holdRoute('kept', [], $this->route('POST', '/fx/v1/save', ['x' => 'evil'])) === 'kept'
			&& $adapter->holdRoute('kept', [], null) === 'kept';
	}
	
	/**
	 * RULE: one request is counted, reported and tallied once for each rule
	 * and outcome, whichever reading found it: an observe plugins_loaded
	 * reported is not reported or counted again at the handler, nor at a
	 * batch's call and its item's; a block found at a handler alone is a new
	 * outcome, reported once — `shield rule N refused` with the method
	 * dispatched and the route under the REST prefix — however often a page
	 * dispatches that handler; evidence the URL reading tallied is not
	 * tallied again, and the heartbeat is the URL reading's alone. Falsify:
	 * count and report what judgeRoute() finds as it finds it — every
	 * observed REST exploit is two events, a batch three; or tally it as
	 * plugins_loaded does — every REST request counts its heartbeat twice.
	 */
	public function oneRequestIsCountedReportedAndTalliedOnce(): bool
	{
		$reports = [];
		$store = $this->store([
			$this->vpatch(51, 'observe', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()]),
			$this->vpatch(53, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/other'], self::evil()]),
		]);
		$handler = ['methods' => ['POST' => true]];
		$this->taken($store);
		$adapter = $this->adapter($reports, $store);
		$adapter->judgeRequest([$this->server('POST', '/wp-json/fx/v1/save'), [], ['x' => 'evil'], [], []], self::anonymous(), self::IP, 'wp-json');
		$early = [$this->reported($reports), $this->taken($store)];
		$adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
		$batch = json_encode(['requests' => [['path' => '/fx/v1/save', 'body' => ['x' => 'evil']]]]);
		$adapter->judgeRoute(null, $handler, $this->route('POST', '/batch/v1', [], ['Content-Type' => 'application/json'], (string)$batch));
		$adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
		$again = [$this->reported($reports), $this->taken($store)];
		// a block the URL reading missed: once, however often a page dispatches the handler
		$reports = [];
		$adapter = $this->adapter($reports, $store);
		$adapter->judgeRequest([$this->server('POST', '/index.php/wp-json/fx/v1/other%00x'), [], ['x' => 'evil'], [], []], self::anonymous(), self::IP, 'wp-json');
		$this->taken($store);
		$first = $adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/other', ['x' => 'evil']));
		$second = $adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/other', ['x' => 'evil']));
		$blocked = $this->taken($store);
		
		return $early === [[[Verdict::KIND_OBSERVE, 51]], [0 => $this->heartbeat(), 51 => $this->counts(observe: 1, entry: 1, match: 1)]]
			&& $again === [[[Verdict::KIND_OBSERVE, 51]], []]
			&& self::refused($first) && self::refused($second)
			&& $this->reported($reports) === [[Verdict::KIND_BLOCK, 53]]
			&& str_contains($reports[0][1], 'shield rule 53 refused POST /wp-json/fx/v1/other')
			&& $blocked === [53 => $this->counts(block: 1, entry: 1, match: 1)];
	}
	
	/**
	 * RULE: a REST handler is judged as the user WordPress has settled by its
	 * dispatch: a vpatch for callers lacking a capability refuses an
	 * anonymous caller there and spares a signed-in editor holding it,
	 * whoever plugins_loaded took the caller for. Falsify: judge the handler
	 * as anonymous — every editor's save at a patched route is refused.
	 */
	public function theHandlerIsJudgedAsTheUserWordPressSettled(): bool
	{
		$reports = [];
		$store = $this->store([$this->vpatch(57, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()], 'lacks:edit_posts')]);
		$request = [$this->server('POST', '/index.php/wp-json/fx/v1/save%00x'), [], ['x' => 'evil'], [], []];
		$anonymous = $this->adapter($reports, $store);
		$anonymous->judgeRequest($request, self::anonymous(), self::IP, 'wp-json');
		$refused = $anonymous->judgeRoute(null, ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
		$editor = $this->adapter($reports, $store);
		$editor->judgeRequest($request, self::anonymous(), self::IP, 'wp-json');
		// signed in by the dispatch, holding the capability
		$GLOBALS['wp']['logged_in'] = true;
		$GLOBALS['wp']['current_caps'] = ['edit_posts'];
		$spared = $editor->judgeRoute(null, ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
		
		return self::refused($refused) && $spared === null;
	}
	
	/**
	 * RULE: what the layer before WordPress counted and reported is not
	 * counted or reported again at a REST handler: the verdict it stashed
	 * for the adapter enters the request's count as the adapter claims it.
	 * Falsify: claim the layer's reports alone — the handler counts and
	 * reports the layer's observe a second time.
	 */
	public function whatTheLayerBeforeWordPressReportedIsNotReportedAgain(): bool
	{
		$reports = [];
		$rule = $this->vpatch(55, 'observe', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()]);
		$store = $this->store([$rule]);
		$adapter = $this->adapter($reports, $store);
		$adapter->tallyRequest([$this->server('POST', '/wp-json/fx/v1/save'), [], ['x' => 'evil'], [], []], self::anonymous(), self::IP, 'wp-json');
		$GLOBALS[Prepend::STASH] = ['verdict' => new Verdict(Verdict::OBSERVE, $rule, 'evil'), 'reports' => [], 'claimed' => false];
		$adapter->sendClaimed();
		$this->taken($store);
		$adapter->judgeRoute(null, ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
		unset($GLOBALS[Prepend::STASH]);
		
		return $reports === [] && $this->taken($store) === [];
	}
	
	/**
	 * RULE: what the URL reading counts the handler does not count again: a
	 * rate rule counts the HTTP request once, at plugins_loaded, so a batch
	 * and its items, judged at their calls, charge it nothing more. Falsify:
	 * judge every rule at the handler — the batch's own call charges the rule
	 * again and its item is refused 429 within the limit.
	 */
	public function aBatchChargesARateRuleOnce(): bool
	{
		$reports = [];
		$store = $this->store([['id' => 61, 'kind' => 'rate', 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'uri', 'op' => 'prefix',
			'value' => '/wp-json/', 'ci' => true, 'mode' => 'block', 'expires_at' => null, 'rate' => ['key' => 'ip', 'limit' => 2, 'window' => 3600]]]);
		$handler = ['methods' => ['POST' => true]];
		$batch = json_encode(['requests' => [['path' => '/fx/v1/save', 'body' => ['x' => 'a']], ['path' => '/fx/v1/save', 'body' => ['x' => 'b']]]]);
		$request = [$this->server('POST', '/wp-json/batch/v1'), [], [], [], []];
		$adapter = $this->adapter($reports, $store);
		$first = $adapter->judgeRequest($request, self::anonymous(), self::IP, 'wp-json');
		$calls = [
			$adapter->judgeRoute(null, $handler, $this->route('POST', '/batch/v1', [], ['Content-Type' => 'application/json'], (string)$batch)),
			$adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'a'])),
			$adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'b'])),
		];
		$second = $this->adapter($reports, $store)->judgeRequest($request, self::anonymous(), self::IP, 'wp-json');
		$third = $this->adapter($reports, $store)->judgeRequest($request, self::anonymous(), self::IP, 'wp-json');
		
		return $first?->isPass() === true && $calls === [null, null, null] && $second?->isPass() === true
			&& $third?->isBlock() === true && $third->status() === 429;
	}
	
	/**
	 * RULE: a kernel or a module that throws, or a request that does, refuses
	 * nothing: the hook hands back what it was given. Falsify: let the hook's
	 * own catch go — a request WordPress hands over that throws takes the
	 * whole dispatch down.
	 */
	public function aThrowRefusesNothing(): bool
	{
		$reports = [];
		$adapter = $this->adapter($reports, $this->store([$this->vpatch(71, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()])]));
		$adapter->judgeRequest([$this->server('POST', '/wp-json/fx/v1/save'), [], [], [], []], self::anonymous(), self::IP, 'wp-json');
		$throwing = new class('POST', '/fx/v1/save', [], ['x' => 'evil']) extends WP_REST_Request
		{
			public function get_headers(): array
			{
				throw new RuntimeException('a request that cannot be read');
			}
		};
		
		return $adapter->judgeRoute('kept', ['methods' => ['POST' => true]], $throwing) === 'kept' && $reports === [];
	}
	
	/**
	 * RULE: the route is judged only beside a kernel and a module that read
	 * it — Kernel::routed() and the module's OPTION_ROUTE and OPTION_METHODS
	 * (routeReady()) — another plugin's older copy loaded first leaving the
	 * URL reading alone, which the settings line then says; and only for a
	 * request plugins_loaded judged. Falsify: let routeReady() answer true
	 * without any one of the three — the settings line says nothing of the
	 * URL reading beside such a copy; or read a dispatch plugins_loaded did
	 * not judge — it is read against no request. The hook's own routeReady()
	 * gate changes no answer here: without it the dispatch's reading throws
	 * beside such a copy, and the hook's catch hands the response back.
	 */
	public function theRouteIsJudgedOnlyWhereTheKernelAndModuleReadIt(): bool
	{
		$olderKernel = new class
		{
			public function judge(): void
			{
			}
		};
		$olderModule = new class
		{
			public const OPTION_REST_PREFIX = 'rest_prefix';
		};
		$routeOnly = new class
		{
			public const OPTION_REST_PREFIX = 'rest_prefix';
			
			public const OPTION_ROUTE = 'route';
		};
		$reports = [];
		$store = $this->store([$this->vpatch(72, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()])]);
		$adapter = $this->adapter($reports, $store);
		// plugins_loaded judged nothing: no request to read the dispatch against
		$unjudged = $adapter->judgeRoute('kept', ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
		// beside the kernel and module loaded here a NUL Caddy cut the URL at hides nothing from the handler's route
		$adapter->judgeRequest([$this->server('POST', '/index.php/wp-json/fx/v1/save%00x'), [], ['x' => 'evil'], [], []], self::anonymous(), self::IP, 'wp-json');
		$ready = $adapter->judgeRoute('kept', ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
		// beside a module without the route option the same request: judged on the URL at plugins_loaded, handed back at the handler
		$older = $this->stage('older-module');
		
		return Adapter::routeReady() && Adapter::routeReady(Kernel::class, Wordpress::class)
			&& Adapter::routeReady($olderKernel::class, Wordpress::class) === false
			&& Adapter::routeReady(Kernel::class, $olderModule::class) === false
			&& Adapter::routeReady(Kernel::class, $routeOnly::class) === false
			&& Adapter::routeLine(true) === '' && str_contains(Adapter::routeLine(false), 'URL alone')
			&& $unjudged === 'kept' && self::refused($ready)
			&& $older === ['shape' => ['routed' => true, 'route' => false, 'ready' => false], 'block' => Verdict::BLOCK, 'blocked' => [[Verdict::KIND_BLOCK, 34]],
				'cut' => Verdict::PASS, 'hook' => 'kept', 'after' => []];
	}
	
	/**
	 * RULE: beside a kernel older than the route reading — its Verdict
	 * without `also` and `rated`, no rejudge(), no routed(), its module
	 * without OPTION_ROUTE (another plugin's php-library up to v8.5.52, this
	 * plugin's 1.0.0 to 1.0.2) — a request is judged as the adapter before
	 * the route reading judged it: a block refused with one report, an
	 * observe reported once, a held request refused once WordPress names its
	 * caller, the prepend layer's report sent once; each REST handler hook
	 * hands its response back; and that kernel, which has no decoy, leaves
	 * the robots answer and the status as they came and hands no header.
	 * Falsify: read the verdict's `also` as every kernel had it — the read
	 * throws, the hook's catch swallows it, and nothing is counted, reported
	 * or refused; or ask that kernel for its bait — the request ends there.
	 */
	public function anOlderKernelIsJudgedAsBefore(): bool
	{
		$answer = $this->stage('older-verdict');
		
		return $answer === [
			'shape' => ['also' => false, 'rated' => false, 'rejudge' => false, 'routed' => false, 'route' => false, 'ready' => false,
				'bait' => false],
			'block' => Verdict::BLOCK, 'blocked' => [[Verdict::KIND_BLOCK, 31]], 'observed' => [[Verdict::KIND_OBSERVE, 32]],
			'held' => true, 'settled' => [[Verdict::KIND_BLOCK, 33]],
			'sent' => 1, 'said' => [[Verdict::KIND_OBSERVE, ['rule' => 32, 'layer' => 'prepend']]], 'after' => [],
			'hooks' => ['kept', 'kept', 'kept', 'kept', 'kept', 'kept', 'kept'],
		];
	}
	
	/**
	 * RULE: a kernel is too old for the adapter when it lacks any one member
	 * the adapter reads without asking — Facts::fromServer()'s `request`
	 * argument, Facts::normalPath(), Kernel::BODY_MAX — and the class that
	 * lacks it is named; one with all three is not, nor is a kernel not
	 * loaded at all; the kernel loaded here has them all. While the module
	 * loaded is this plugin's own file, Facts lacking any one member that
	 * module reads unasked — appMethod(), kept(), raw(), RAW_CAP — is too old
	 * too; beside another copy's module, or none, it is not. Falsify: drop
	 * any one of them — a kernel without it is judged and throws on every
	 * request; or ask the module's members whatever module is loaded —
	 * php-library v8.5.48 to v8.5.50 beside their own module go off; or
	 * answer for a kernel that is not loaded — a site whose upgrade is still
	 * copying the files is told another plugin's copy is too old.
	 */
	public function aKernelIsTooOldByAnyMemberItLacks(): bool
	{
		$module = new class
		{
		};
		$reads = [
			'appMethod' => new class
			{
				public const RAW_CAP = 1;
				
				public static function fromServer(
					array $server,
					?array $request = null,
				): void
				{
				}
				
				public static function normalPath(
					string $path,
				): string
				{
					return $path;
				}
				
				public function kept(): void
				{
				}
				
				public function raw(): void
				{
				}
			},
			'kept' => new class
			{
				public const RAW_CAP = 1;
				
				public static function fromServer(
					array $server,
					?array $request = null,
				): void
				{
				}
				
				public static function normalPath(
					string $path,
				): string
				{
					return $path;
				}
				
				public function appMethod(): void
				{
				}
				
				public function raw(): void
				{
				}
			},
			'raw' => new class
			{
				public const RAW_CAP = 1;
				
				public static function fromServer(
					array $server,
					?array $request = null,
				): void
				{
				}
				
				public static function normalPath(
					string $path,
				): string
				{
					return $path;
				}
				
				public function appMethod(): void
				{
				}
				
				public function kept(): void
				{
				}
			},
			'RAW_CAP' => new class
			{
				public static function fromServer(
					array $server,
					?array $request = null,
				): void
				{
				}
				
				public static function normalPath(
					string $path,
				): string
				{
					return $path;
				}
				
				public function appMethod(): void
				{
				}
				
				public function kept(): void
				{
				}
				
				public function raw(): void
				{
				}
			},
			'none' => new class
			{
				public const RAW_CAP = 1;
				
				public static function fromServer(
					array $server,
					?array $request = null,
				): void
				{
				}
				
				public static function normalPath(
					string $path,
				): string
				{
					return $path;
				}
				
				public function appMethod(): void
				{
				}
				
				public function kept(): void
				{
				}
				
				public function raw(): void
				{
				}
			},
		];
		$lacking = [];
		foreach($reads as $lacks => $facts)
		{
			// the stand-in module is declared in this file: the module loaded from it is "this plugin's own", from any other another copy's
			$lacking[$lacks] = [Adapter::tooOld(Kernel::class, $facts::class, $module::class, __FILE__) !== '',
				Adapter::tooOld(Kernel::class, $facts::class, $module::class, __DIR__ . DIRECTORY_SEPARATOR . 'Shield.php') !== '',
				Adapter::tooOld(Kernel::class, $facts::class, 'Tests\\NoModuleLoaded', __FILE__) !== ''];
		}
		if($lacking !== ['appMethod' => [true, false, false], 'kept' => [true, false, false], 'raw' => [true, false, false], 'RAW_CAP' => [true, false, false],
			'none' => [false, false, false]])
		{
			return false;
		}
		$kernel = new class
		{
			public const BODY_MAX = 1;
		};
		$olderKernel = new class
		{
		};
		$facts = new class
		{
			public static function fromServer(
				array $server,
				?array $request = null,
			): void
			{
			}
			
			public static function normalPath(
				string $path,
			): string
			{
				return $path;
			}
		};
		$withoutRequest = new class
		{
			public static function fromServer(
				array $server,
				?array $get = null,
			): void
			{
			}
			
			public static function normalPath(
				string $path,
			): string
			{
				return $path;
			}
		};
		$withoutNormalPath = new class
		{
			public static function fromServer(
				array $server,
				?array $request = null,
			): void
			{
			}
		};
		$withoutFromServer = new class
		{
			public static function normalPath(
				string $path,
			): string
			{
				return $path;
			}
		};
		
		// the adapter's own reads, beside another copy's module
		$other = 'Tests\\NoModuleLoaded';
		
		return Adapter::tooOld() === '' && Adapter::tooOld(Kernel::class, Facts::class) === ''
			&& Adapter::tooOld($kernel::class, $facts::class, $other) === ''
			&& Adapter::tooOld($kernel::class, $withoutRequest::class, $other) === $withoutRequest::class
			&& Adapter::tooOld($kernel::class, $withoutNormalPath::class, $other) === $withoutNormalPath::class
			&& Adapter::tooOld($kernel::class, $withoutFromServer::class, $other) === $withoutFromServer::class
			&& Adapter::tooOld($olderKernel::class, $facts::class, $other) === $olderKernel::class
			&& Adapter::tooOld('Tests\\NoKernelLoaded', $facts::class) === ''
			&& Adapter::tooOld($kernel::class, 'Tests\\NoFactsLoaded') === '';
	}
	
	/**
	 * RULE: beside another plugin's kernel too old for the adapter (plugin
	 * 1.0.0's, php-library's up to v8.5.47) no hook throws and none judges,
	 * holds, counts, reports, takes hits or nudges a pull; the settings line
	 * says the Shield is off because of that copy and names the file it was
	 * loaded from — from the content directory's name on, else from the
	 * site root, else whole. Falsify: drop the gate at judgeRequest() — the
	 * kernel throws on the request; at tallyRequest() — a token's request is
	 * held and WordPress hooks are added for it; at hits() or nudge() — the
	 * minute's hits are taken and a pull is forced through the older kernel;
	 * or keep the store's line — the owner reads of rules a Shield that is
	 * not running holds.
	 */
	public function aKernelTooOldIsSaidAndNothingIsJudged(): bool
	{
		$answer = $this->stage('too-old');
		
		return $answer === [
			'shape' => ['request' => false, 'normalPath' => false, 'BODY_MAX' => false, 'sealKey' => false],
			'lacks' => Facts::class,
			'status' => Adapter::tooOldLine('wp-content/plugins/other/vendor/ovos/php-library/src/Codesafe/Shield/Kernel.php'),
			'site' => 'vendor/probe/Probe.php', 'elsewhere' => true,
			'judged' => null, 'hooked' => [], 'route' => 'kept', 'hits' => [], 'nudged' => false, 'asked' => 0, 'reports' => [], 'said' => [],
		] && Adapter::loadedFrom('Tests\\NoClassLoaded') === '' && str_ends_with(Adapter::loadedFrom(self::class), 'tests/ShieldRoute.php')
			&& str_contains(Adapter::tooOldLine('wp-content/plugins/x/Kernel.php'), 'first (wp-content/plugins/x/Kernel.php), too old for this plugin')
			&& str_contains(Adapter::tooOldLine(''), 'too old for this plugin') && str_contains(Adapter::tooOldLine(''), '(') === false;
	}
	
	/**
	 * RULE: at plugins_loaded beside a kernel too old for the adapter the
	 * reports the prepend layer queued still reach the Sender — that layer
	 * runs its own kernel — but nothing of the request is read, and the
	 * shutdown tick asks for no pull; a site not connected yet still gets
	 * the consent the early layers read, which needs no seal. Falsify: drop
	 * the gate at judge() — the request is read up to a kernel member that
	 * is not there; or at tick() — the older kernel pulls; or put the gate
	 * before the drain — the queued report waits for a request that never
	 * comes; or keep every site's consent back — one not connected yet never
	 * gets one.
	 */
	public function aKernelTooOldIsNotJudgedAtPluginsLoaded(): bool
	{
		$answer = $this->stage('too-old-judge', $this->cgiBinary());
		
		return $answer === ['said' => [[Verdict::KIND_BLOCK, ['rule' => 9, 'layer' => 'prepend']]], 'asked' => 0, 'pulled' => 0, 'reports' => [],
			'consent' => false];
	}
	
	/**
	 * RULE: a kernel older than the adapter that still has what it reads —
	 * php-library v8.5.48's shape: no sealKey(), isRefused(), decodeUri(),
	 * originForm() or route reading, but fromServer()'s `request`,
	 * normalPath() and BODY_MAX — beside a module of its own, loaded from its
	 * own copy, is not too old: a block is refused with one report, its hit
	 * is counted, a nudge forces the pull, and the settings line keeps the
	 * route sentence. Falsify: count sealKey() or isRefused() among the
	 * members asked — beside php-library v8.5.48 to v8.5.50 and plugin 1.0.1
	 * with their own module the Shield goes off.
	 */
	public function aWorkingOlderKernelIsNotTooOld(): bool
	{
		$answer = $this->stage('older-fits');
		
		return $answer === [
			'shape' => ['request' => true, 'normalPath' => true, 'BODY_MAX' => true, 'sealKey' => false, 'isRefused' => false, 'routed' => false],
			'fits' => '', 'route' => true, 'block' => Verdict::BLOCK, 'reports' => [[Verdict::KIND_BLOCK, 31]], 'hits' => 1, 'nudged' => true,
		];
	}
	
	/**
	 * RULE: beside a released kernel loaded first — the plugin's own 1.0.0
	 * to 1.0.3 as their git tags hold them, each in a process of its own —
	 * with this plugin's module, as the adapter loads it where the other copy
	 * brought none, the Shield judges what the pair can judge and says off
	 * where it cannot: 1.0.0 lacks what the adapter reads, 1.0.1 what the
	 * module reads on every request (Facts::appMethod()), and nothing is
	 * judged beside either; 1.0.1 beside its own module, 1.0.2 and 1.0.3
	 * block with one report. Beside 1.0.1 the consent carries no seal and
	 * the settings line counts the rules the store holds, unsealed; every
	 * line ends its sentence before the route sentence; no request raises a
	 * warning. Falsify: leave the module's reads out of tooOld() — beside
	 * 1.0.1 every request passes through a module that throws; call
	 * sealKey() whatever the kernel — the consent throws and the line says
	 * no ruleset; read a tally that answers nothing as a list — a warning on
	 * every request beside 1.0.2.
	 */
	public function aReleasedKernelIsJudgedOrSaidTooOld(): bool
	{
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-route-released-' . uniqid();
		mkdir($dir, 0700, true);
		try
		{
			$answers = [];
			foreach([['v1.0.0', false], ['v1.0.1', false], ['v1.0.1', true], ['v1.0.2', false], ['v1.0.3', false]] as [$tag, $own])
			{
				$answers[$tag . ($own ? ' own' : '')] = $this->stage('real-older', PHP_BINARY, ['kernel' => $this->released($tag, 'src/Shield/Kernel.php', $dir),
					'module' => $own ? $this->released($tag, 'src/Shield/Wordpress.php', $dir) : ''], $dir);
			}
		}
		finally
		{
			self::clear($dir);
		}
		$off = static fn(array $answer): bool => str_starts_with($answer['status'], 'off — another plugin, a must-use plugin or a drop-in loaded an older copy');
		$judged = static fn(array $answer): bool => str_starts_with($answer['status'], '3 rules live, 2 of them set to BLOCK — ')
			&& str_contains($answer['status'], ' is answered 403.' . Adapter::routeLine(false));
		$nothing = ['block' => null, 'reports' => [], 'warnings' => []];
		$blocked = ['lacks' => '', 'block' => Verdict::BLOCK, 'reports' => [[Verdict::KIND_BLOCK, 31]], 'warnings' => []];
		$read = static fn(array $answer): array => self::sorted(array_intersect_key($answer, ['kernel' => 0, 'module' => 0, 'lacks' => 0, 'block' => 0, 'reports' => 0,
			'sealed' => 0, 'warnings' => 0]));
		
		return $read($answers['v1.0.0']) === self::sorted(['kernel' => 'older', 'module' => 'plugin', 'lacks' => Facts::class, 'sealed' => false] + $nothing)
			&& $off($answers['v1.0.0'])
			&& $read($answers['v1.0.1']) === self::sorted(['kernel' => 'older', 'module' => 'plugin', 'lacks' => Facts::class, 'sealed' => false] + $nothing)
			&& $off($answers['v1.0.1'])
			&& $read($answers['v1.0.1 own']) === self::sorted(['kernel' => 'older', 'module' => 'older', 'sealed' => false] + $blocked) && $judged($answers['v1.0.1 own'])
			&& $read($answers['v1.0.2']) === self::sorted(['kernel' => 'older', 'module' => 'plugin', 'sealed' => true] + $blocked) && $judged($answers['v1.0.2'])
			&& $read($answers['v1.0.3']) === self::sorted(['kernel' => 'older', 'module' => 'plugin', 'sealed' => true] + $blocked) && $judged($answers['v1.0.3']);
	}
	
	/**
	 * RULE: a request that loaded 1.0.3's must-use stage — its Prepend.php,
	 * which requires its own kernel and module — before an update replaced
	 * the plugin runs this version's classes beside it and does not die: the
	 * plugin starts, telling that stage nothing it cannot hold, the settings
	 * line reads, a request a rule refuses is answered 403, and a
	 * deactivation at its shutdown still writes the early layers' consent off
	 * and removes the must-use file. The release is taken from git; skipped
	 * without it. Falsify: read a member 1.0.3's Prepend lacks without
	 * asking — Prepend::ADAPTER at the start, the offers on the settings
	 * line, the consent's lock or its wait on deactivation: the request dies,
	 * or the layers stay on.
	 */
	public function aRequestThatLoadedTheReleasedPrependRunsThisVersionBesideIt(): bool
	{
		$cgi = $this->cgiBinary();
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-route-prepend-' . uniqid();
		mkdir($dir . DIRECTORY_SEPARATOR . 'v1.0.3', 0700, true);
		try
		{
			// the release's three files in one folder: its Prepend requires the other two beside it
			foreach(['Prepend', 'Kernel', 'Wordpress'] as $name)
			{
				rename($this->released('v1.0.3', 'src/Shield/' . $name . '.php', $dir), $dir . DIRECTORY_SEPARATOR . 'v1.0.3' . DIRECTORY_SEPARATOR . $name . '.php');
			}
			$answer = $this->stage('released-prepend', $cgi, ['prepend' => $dir . DIRECTORY_SEPARATOR . 'v1.0.3'], $dir . DIRECTORY_SEPARATOR . 'stage');
		}
		finally
		{
			self::clear($dir);
		}
		
		return is_array($answer) && $answer['told'] === false && $answer['synced'] === [true, true]
			&& str_starts_with($answer['status'], '1 rule live, 1 of them set to BLOCK — ') && $answer['refused'] === '403' && $answer['off'] === false
			&& $answer['mu'] === false;
	}
	
	/**
	 * RULE: where an opcode cache still serves 1.0.3's Adapter — with its
	 * Prepend, kernel and module — beside this version's Settings and
	 * Lifecycle, the settings page prints its Shield rows without the
	 * offers 1.0.3 does not keep, and a deactivation, then the end of its
	 * request after a request switched the Shield on again, each write the
	 * early layers' consent off and remove the must-use file; the uninstall
	 * reads its names and leaves the stub inert. The release is taken from
	 * git; skipped without it. Falsify: call an Adapter or Prepend member
	 * 1.0.3 lacks without asking — offersShown() or networkOfferLine() on the
	 * settings page, activeInDatabase() or prependHas() on deactivation,
	 * Adapter::SESSIONS among the uninstall's names, Prepend::replaceFile()
	 * for the stub: the page dies, the layers stay on, or the uninstall
	 * stops.
	 */
	public function aReleasedAdapterAnOpcodeCacheKeepsLeavesSettingsAndDeactivationWhole(): bool
	{
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-route-adapter-' . uniqid();
		mkdir($dir . DIRECTORY_SEPARATOR . 'v1.0.3', 0700, true);
		try
		{
			// the release's four files in one folder: its Prepend and Adapter require the kernel and module beside them
			foreach(['Prepend', 'Adapter', 'Kernel', 'Wordpress'] as $name)
			{
				rename($this->released('v1.0.3', 'src/Shield/' . $name . '.php', $dir), $dir . DIRECTORY_SEPARATOR . 'v1.0.3' . DIRECTORY_SEPARATOR . $name . '.php');
			}
			$answer = $this->stage('released-adapter', PHP_BINARY, ['released' => $dir . DIRECTORY_SEPARATOR . 'v1.0.3'], $dir . DIRECTORY_SEPARATOR . 'stage');
		}
		finally
		{
			self::clear($dir);
		}
		
		return is_array($answer) && $answer['released'] === true && $answer['renderShieldOffers'] === ''
			&& str_contains($answer['shieldStatusRow'], '<th scope="row">Shield status</th>') && str_contains($answer['storeStatusRow'], '<th scope="row">Store</th>')
			&& str_contains($answer['prependStatusRow'], '<th scope="row">Shield coverage</th>')
			&& $answer['on'] === [true, true] && $answer['deactivate'] === [false, false] && $answer['deactivated'] === [false, false]
			&& $answer['names'] === true && $answer['inert'] === true;
	}
	
	/**
	 * RULE: beside a kernel too old for the adapter, loaded first, the
	 * plugin still writes its must-use file while the Shield is on — it
	 * needs no kernel — and the next request, which WordPress starts with
	 * that file, loads the plugin's own kernel and module before the older
	 * copy, which php-library's loader then leaves out: that request is
	 * judged, a block refused with one report. Falsify: write the file only
	 * after the too-old gate, or after the consent — beside plugin 1.0.1's
	 * kernel it is never written, and every request stays unjudged.
	 */
	public function theMustUseFileCuresAKernelTooOld(): bool
	{
		$binary = $this->cgiBinary();
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-route-cure-' . uniqid();
		mkdir($dir, 0700, true);
		try
		{
			$kernel = $this->released('v1.0.1', 'src/Shield/Kernel.php', $dir);
			// a site of its own: the stage clears its `site` folder on the way out, and the next request needs the must-use file
			$written = $this->stage('real-older-sync', $binary, ['kernel' => $kernel, 'site' => $dir . DIRECTORY_SEPARATOR . 'cured'], $dir);
			$next = is_string($written['mu'] ?? null) && $written['mu'] !== '' ? $this->stage('real-older-cured', PHP_BINARY, ['kernel' => $kernel, 'mu' => $written['mu']], $dir) : null;
		}
		finally
		{
			self::clear($dir);
		}
		
		return ($written['lacks'] ?? null) === Facts::class && is_array($next)
			&& self::sorted(array_intersect_key($next, ['kernel' => 0, 'module' => 0, 'lacks' => 0, 'block' => 0, 'reports' => 0, 'warnings' => 0]))
				=== self::sorted(['kernel' => 'plugin', 'module' => 'plugin', 'lacks' => '', 'block' => Verdict::BLOCK, 'reports' => [[Verdict::KIND_BLOCK, 31]],
					'warnings' => []]);
	}
	
	/**
	 * RULE: the must-use file is kept while the Shield judges — detection
	 * on, the kill constant not set, the site connected — and taken away
	 * as soon as any one of them is not. Falsify: keep it under the kill
	 * constant, with detection off or before the site is connected — the
	 * layer before the other plugins loads where the owner switched it off.
	 */
	public function theMustUseFileIsKeptWhileTheShieldJudges(): bool
	{
		return $this->stage('mu-switches', $this->cgiBinary()) === [true, false, true, false, false];
	}
	
	/**
	 * RULE: the settings line reads the must-use directory WordPress names
	 * (WPMU_PLUGIN_DIR): with the file the plugin wrote there it says
	 * nothing of wp-activate.php; with another plugin's file by that name,
	 * which the plugin never writes over, and no auto_prepend_file, it says
	 * nothing judges it. Falsify: read no directory by default — the line
	 * never says it on a site.
	 */
	public function theSettingsLineReadsWordPresssMustUseDirectory(): bool
	{
		return $this->stage('mu-line', $this->cgiBinary()) === ['written' => false, 'foreign' => true];
	}
	
	/**
	 * RULE: beside a kernel without Platform (php-library up to v8.5.46),
	 * neither the adapter nor Prepend.php includes the plugin's module, which
	 * implements Platform: no Error is thrown and caught on every request.
	 * Falsify: drop either guard — that file includes the module, and its
	 * class declaration throws.
	 */
	public function aKernelWithoutPlatformLoadsNoModule(): bool
	{
		return $this->stage('no-platform') === ['platform' => false, 'included' => false, 'module' => false];
	}
	
	/**
	 * RULE: a header the handler is handed is read as WordPress reads it
	 * (WP_REST_Request::get_header()): its values joined with `,` — a batch's
	 * item may send a list — as the module reads the item at the batch's
	 * call. Falsify: read the first value alone — `["a", "evil"]` hides `evil`
	 * from a header rule at the item's own call.
	 */
	public function aDispatchsHeaderIsItsValuesJoined(): bool
	{
		$reports = [];
		$adapter = $this->adapter($reports, $this->store([$this->vpatch(58, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'],
			['target' => 'header:X-Foo', 'test' => 'contains', 'value' => 'evil']])]));
		$adapter->judgeRequest([$this->server('GET', '/'), [], [], [], []], self::anonymous(), self::IP, 'wp-json');
		$handler = ['methods' => ['POST' => true]];
		
		return self::refused($adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', [], ['X-Foo' => ['a', 'evil']])))
			&& $adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', [], ['X-Foo' => ['a', 'b']])) === null
			&& $this->reported($reports) === [[Verdict::KIND_BLOCK, 58]] && $reports[0][2]['matched'] === 'a,evil';
	}
	
	/**
	 * RULE: a batch's item carries its body as parameters, no JSON of its
	 * own: at the item's call a json: condition reads them, as the module
	 * reads the item at the batch's call (Wordpress::subRequest()). Falsify:
	 * read the body and WordPress's JSON alone — the item's `json:` payload
	 * is never read at its own call.
	 */
	public function aBatchItemsJsonIsItsBodyAtItsCall(): bool
	{
		$reports = [];
		$adapter = $this->adapter($reports, $this->store([$this->vpatch(59, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'],
			['target' => 'json:x', 'test' => 'contains', 'value' => 'evil']])]));
		$adapter->judgeRequest([$this->server('GET', '/'), [], [], [], []], self::anonymous(), self::IP, 'wp-json');
		$handler = ['methods' => ['POST' => true]];
		
		return self::refused($adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'evil'])))
			&& $adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'fine'])) === null;
	}
	
	/**
	 * RULE: a verdict at the handler that is new in part — one rule of it
	 * reported at plugins_loaded, two found only on the route — reports each
	 * rule it has not reported yet, the rest beside the first. Falsify: keep
	 * the first new rule alone — the third rule's observe never reaches
	 * codesafe.
	 */
	public function aVerdictNewInPartReportsEachNewRule(): bool
	{
		$reports = [];
		$route = ['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'];
		$adapter = $this->adapter($reports, $this->store([
			$this->vpatch(71, 'observe', [['any' => [$route, ['target' => 'query:k', 'test' => 'equals', 'value' => 'evil']]], self::evil()]),
			$this->vpatch(72, 'observe', [$route, self::evil()]),
			$this->vpatch(73, 'observe', [$route, self::evil()]),
		]));
		// a NUL Caddy cuts PATH_INFO at: the URL names no route, the query names rule 71 alone
		$adapter->judgeRequest([$this->server('POST', '/index.php/wp-json/fx/v1/save%00x?k=evil'), ['k' => 'evil'], ['x' => 'evil'], [], []], self::anonymous(), self::IP,
			'wp-json');
		$early = $this->reported($reports);
		$reports = [];
		$adapter->judgeRoute(null, ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
		
		return $early === [[Verdict::KIND_OBSERVE, 71]] && $this->reported($reports) === [[Verdict::KIND_OBSERVE, 72], [Verdict::KIND_OBSERVE, 73]];
	}
	
	/**
	 * RULE: the adapter hooks rest_request_before_callbacks twice, its
	 * judgement first of all callbacks and its refusal's keeper last, each
	 * handed the response, the handler and the request; and
	 * rest_post_dispatch before WordPress's rest_send_allow_header() at 10;
	 * and it tells the must-use stage that an adapter judges this request
	 * (Prepend::ADAPTER), so what that stage left is not judged at
	 * plugins_loaded a second time. Falsify: hook the judgement at the
	 * default priority — a plugin's callback before it sees the request
	 * first, and one that answers a response skips the Shield; or close the
	 * route at 10 or later — WordPress asks the refused handler's permission
	 * callback first; or leave the word out — a signed-in request the
	 * must-use stage left is judged again before the adapter: an observed
	 * match reported twice, a rate rule counting it twice.
	 */
	public function theHandlerHooksAreRegistered(): bool
	{
		$reports = [];
		$adapter = $this->adapter($reports, $this->store([]));
		$adapter->register();
		$hooked = $GLOBALS['wp']['hooked'];
		
		return in_array(['rest_request_before_callbacks', [$adapter, 'judgeRoute'], PHP_INT_MIN, 3], $hooked, true)
			&& in_array(['rest_request_before_callbacks', [$adapter, 'holdRoute'], PHP_INT_MAX, 3], $hooked, true)
			&& in_array(['rest_post_dispatch', [$adapter, 'closeRoute'], Adapter::ROUTE_CLOSE_PRIORITY, 3], $hooked, true)
			&& Adapter::ROUTE_CLOSE_PRIORITY < 10 && defined(Prepend::ADAPTER) && constant(Prepend::ADAPTER) === true;
	}
	
	/**
	 * RULE: a REST handler the hook refused never has its permission callback
	 * asked: its response names no matched route by the time WordPress's
	 * rest_send_allow_header() reads one for the Allow header, while an
	 * honest response keeps its route and its Allow. The response that is
	 * the refusal itself carries X-Shield-Rule and the no-cache headers
	 * wp_die() sent — a batch's item inside its envelope, never the batch's
	 * own 207 or a response a later callback put in the refusal's place.
	 * Falsify: leave the matched route — WordPress calls the refused
	 * handler's permission callback once per method; or put the rule on
	 * every response of a refused request — a batch answered 207 names a
	 * rule that refused one item.
	 */
	public function aRefusedHandlersPermissionCheckNeverRuns(): bool
	{
		$asked = 0;
		$GLOBALS['wp']['rest_routes'] = ['/fx/v1/save' => [['methods' => ['POST' => true, 'PUT' => true],
			'permission_callback' => static function() use (&$asked): bool
			{
				$asked++;
				
				return true;
			}]]];
		$reports = [];
		$adapter = $this->adapter($reports, $this->store([$this->vpatch(47, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()])]));
		// the page's own form is read behind each dispatch's: it carries nothing here
		$adapter->judgeRequest([$this->server('POST', '/index.php/wp-json/fx/v1/save%00x'), [], [], [], []], self::anonymous(), self::IP, 'wp-json');
		$server = new WP_REST_Server();
		$handler = ['methods' => ['POST' => true]];
		// rest_post_dispatch: the Shield's callback, then WordPress's at 10
		$dispatched = static fn(WP_REST_Response $response, WP_REST_Request $request): WP_REST_Response
			=> rest_send_allow_header($adapter->closeRoute($response, $server, $request), $server, $request);
		$evil = $this->route('POST', '/fx/v1/save', ['x' => 'evil']);
		$refused = $dispatched($this->answered($adapter->judgeRoute(null, $handler, $evil), '/fx/v1/save'), $evil);
		$askedRefused = $asked;
		$plain = $this->route('POST', '/fx/v1/save', ['x' => 'plain']);
		$honest = $dispatched($this->answered($adapter->judgeRoute(null, $handler, $plain) ?? new WP_REST_Response(['id' => 1]), '/fx/v1/save'), $plain);
		// a batch that passed, one of its items refused at the item's own call
		$batch = $this->route('POST', '/batch/v1', [], ['Content-Type' => 'application/json'],
			(string)json_encode(['requests' => [['path' => '/fx/v1/save', 'body' => ['x' => 'plain']]]]));
		$batchPassed = $adapter->judgeRoute(null, $handler, $batch);
		$item = $this->route('POST', '/fx/v1/save', ['x' => 'evil']);
		$itemResponse = $adapter->closeRoute($this->answered($adapter->judgeRoute(null, $handler, $item), '/fx/v1/save'), $server, $item);
		$batchResponse = $adapter->closeRoute($this->answered(new WP_REST_Response(['responses' => []], 207), '/batch/v1'), $server, $batch);
		// a later rest_request_after_callbacks answered in the refusal's place
		$replaced = $this->route('POST', '/fx/v1/save', ['x' => 'evil']);
		$adapter->judgeRoute(null, $handler, $replaced);
		$other = $adapter->closeRoute($this->answered(new WP_REST_Response(['id' => 2]), '/fx/v1/save'), $server, $replaced);
		$refusedHeaders = $refused->get_headers();
		
		return $askedRefused === 0 && $refused->get_status() === 403 && $refused->get_matched_route() === ''
			&& ($refusedHeaders[Adapter::HEADER_RULE] ?? null) === '47' && str_contains($refusedHeaders['Cache-Control'] ?? '', 'no-store')
			&& isset($refusedHeaders['Expires']) && isset($refusedHeaders['Allow']) === false
			&& $asked === 2 && $honest->get_matched_route() === '/fx/v1/save' && $honest->get_headers() === ['Allow' => 'POST, PUT']
			&& $batchPassed === null && ($itemResponse->get_headers()[Adapter::HEADER_RULE] ?? null) === '47'
			&& $batchResponse->get_headers() === [] && $batchResponse->get_matched_route() === '/batch/v1'
			&& $other->get_headers() === [] && $other->get_matched_route() === '';
	}
	
	/**
	 * RULE: a REST handler is judged as the user WordPress has signed in by
	 * its own dispatch, not by an earlier one's: a caller an application
	 * password signs in after an internal dispatch ran anonymous, or one
	 * wp_set_current_user() switches, meets the rules as that user — a `who:
	 * anonymous` rule and `lacks:edit_posts` spare them once they hold the
	 * capability, and refuse them once they are signed out. Falsify: read the
	 * caller once per request — the signed-in editor is refused for the
	 * anonymous dispatch before them, and a signed-out caller passes as the
	 * editor.
	 */
	public function theCallerIsReadForEachDispatch(): bool
	{
		$reports = [];
		$store = $this->store([
			$this->vpatch(58, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()], 'anonymous'),
			$this->vpatch(59, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/edit'], self::evil()], 'lacks:edit_posts'),
		]);
		$request = [$this->server('POST', '/index.php/wp-json/fx/v1/save%00x'), [], ['x' => 'evil'], [], []];
		$handler = ['methods' => ['POST' => true]];
		$dispatch = fn(Adapter $adapter): array => [
			self::refused($adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'evil']))),
			self::refused($adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/edit', ['x' => 'evil']))),
		];
		$signIn = static function(int $id, array $capabilities): void
		{
			$GLOBALS['wp']['logged_in'] = $id > 0;
			$GLOBALS['wp']['user_id'] = $id;
			$GLOBALS['wp']['current_caps'] = $capabilities;
		};
		$adapter = $this->adapter($reports, $store);
		$adapter->judgeRequest($request, self::anonymous(), self::IP, 'wp-json');
		$anonymous = $dispatch($adapter);
		$signIn(5, ['edit_posts']);
		$editor = $dispatch($adapter);
		// signed in from the start, signed out between two dispatches
		$adapter = $this->adapter($reports, $store);
		$adapter->judgeRequest($request, ['authed' => true, 'user' => 'user:5', 'can' => static fn(string $capability): bool => true, 'nonce' => null, 'known' => true],
			self::IP, 'wp-json');
		$before = $dispatch($adapter);
		$signIn(0, []);
		$after = $dispatch($adapter);
		
		return $anonymous === [true, true] && $editor === [false, false] && $before === [false, false] && $after === [true, true];
	}
	
	/**
	 * RULE: a header the handler is handed is read by its name as sent, `-`
	 * and all, though WordPress keeps it as `x_fx_token`: a vpatch on a
	 * header only an internal dispatch carries refuses it. Falsify: keep
	 * WordPress's names — `header:X-Fx-Token` reads nothing at the handler.
	 */
	public function theHandlersHeadersAreReadByTheirNames(): bool
	{
		$reports = [];
		$adapter = $this->adapter($reports, $this->store([$this->vpatch(48, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'],
			['target' => 'header:X-Fx-Token', 'test' => 'contains', 'value' => 'evil']])]));
		$adapter->judgeRequest([$this->server('GET', '/'), [], [], [], []], self::anonymous(), self::IP, 'wp-json');
		
		return self::refused($adapter->judgeRoute(null, ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', [], ['X-Fx-Token' => 'evil'])))
			&& $adapter->judgeRoute(null, ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', [], ['X-Fx-Token' => 'plain'])) === null;
	}
	
	/**
	 * RULE: the query a dispatch carries is read at its handler, beside the
	 * page's own: an internal dispatch with `q=evil` on a page that has none
	 * is refused. Falsify: hand the handler no query of its own — only the
	 * page's query is read, and the dispatch's goes unjudged.
	 */
	public function theDispatchsOwnQueryIsRead(): bool
	{
		$reports = [];
		$adapter = $this->adapter($reports, $this->store([$this->vpatch(49, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/get'],
			['target' => 'query:q', 'test' => 'contains', 'value' => 'evil']])]));
		$adapter->judgeRequest([$this->server('GET', '/'), [], [], [], []], self::anonymous(), self::IP, 'wp-json');
		
		return self::refused($adapter->judgeRoute(null, ['methods' => ['GET' => true]], $this->route('GET', '/fx/v1/get', [], [], '', ['q' => 'evil'])))
			&& $adapter->judgeRoute(null, ['methods' => ['GET' => true]], $this->route('GET', '/fx/v1/get', [], [], '', ['q' => 'shoes'])) === null;
	}
	
	/**
	 * RULE: a JSON body is read as sent, never as the copy WordPress keeps
	 * after the route's sanitize callback rewrote a value: `<evil>` the
	 * callback stripped is still what the handler's own json_decode() of the
	 * body reads, and refused. Falsify: read WordPress's parsed copy — a
	 * sanitize callback hides the payload from the rule.
	 */
	public function theJsonIsReadAsSent(): bool
	{
		$reports = [];
		$adapter = $this->adapter($reports, $this->store([$this->vpatch(50, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/json'],
			['target' => 'json:x', 'test' => 'contains', 'value' => '<evil']])]));
		$adapter->judgeRequest([$this->server('POST', '/index.php/wp-json/fx/v1/json%00x'), [], [], [], []], self::anonymous(), self::IP, 'wp-json');
		$sent = new WP_REST_Request('POST', '/fx/v1/json', [], [], ['Content-Type' => 'application/json'], '{"x":"<evil>"}', ['x' => '']);
		
		return $sent->get_json_params() === ['x' => ''] && self::refused($adapter->judgeRoute(null, ['methods' => ['POST' => true]], $sent));
	}
	
	/**
	 * RULE: a `?` or `#` in the route WordPress matched is a character of its
	 * path (`?rest_route=/fx/v1/save%3Fevil` matches a route pattern taking
	 * any character): a rule on the path reads it whole. Falsify: hand the
	 * route on as written — the path ends at the `?` or `#`, and what follows
	 * is read as a query or dropped.
	 */
	public function aQuestionMarkOrHashInTheRouteIsPartOfItsPath(): bool
	{
		$reports = [];
		$adapter = $this->adapter($reports, $this->store([$this->vpatch(52, 'block', [['target' => 'rest', 'test' => 'regex', 'value' => '^/fx/v1/'],
			['any' => [['target' => 'path', 'test' => 'contains', 'value' => 'save?evil'], ['target' => 'path', 'test' => 'contains', 'value' => 'save#evil']]]])]));
		$adapter->judgeRequest([$this->server('GET', '/?rest_route=/fx/v1/save%3Fevil'), ['rest_route' => '/fx/v1/save?evil'], [], [], []], self::anonymous(), self::IP, 'wp-json');
		$handler = ['methods' => ['GET' => true]];
		
		return self::refused($adapter->judgeRoute(null, $handler, $this->route('GET', '/fx/v1/save?evil')))
			&& self::refused($adapter->judgeRoute(null, $handler, $this->route('GET', '/fx/v1/save#evil')))
			&& $adapter->judgeRoute(null, $handler, $this->route('GET', '/fx/v1/save')) === null;
	}
	
	/**
	 * RULE: the hook judges nothing while the Shield is off for this request
	 * — the plugin switched off, its URL or key gone, the kill switch, or
	 * detection off, any of them turned while the request runs — and with
	 * enforcement off it observes and refuses nothing; none of them throws.
	 * Falsify: drop the hook's own isEnabled() gate — a site owner who
	 * switched the plugin off still has REST handlers refused.
	 */
	public function theHookJudgesNothingWhileTheShieldIsOff(): bool
	{
		$store = $this->store([$this->vpatch(73, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()])]);
		$this->taken($store);
		$off = [];
		foreach(['switchedOn' => false, 'at' => '', 'key' => '', 'killed' => true, 'detects' => false] as $switch => $value)
		{
			$reports = [];
			$config = $this->config();
			$adapter = $this->adapter($reports, $store, $config);
			$adapter->judgeRequest([$this->server('POST', '/index.php/wp-json/fx/v1/save%00x'), [], ['x' => 'evil'], [], []], self::anonymous(), self::IP, 'wp-json');
			// turned off by this very request, before its REST handler runs
			$config->$switch = $value;
			$off[$switch] = [$adapter->judgeRoute('kept', ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', ['x' => 'evil'])), $reports];
		}
		$reports = [];
		$adapter = $this->adapter($reports, $store, $this->config(enforce: false));
		$adapter->judgeRequest([$this->server('POST', '/index.php/wp-json/fx/v1/save%00x'), [], ['x' => 'evil'], [], []], self::anonymous(), self::IP, 'wp-json');
		$observed = $adapter->judgeRoute('kept', ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
		$counted = $this->taken($store);
		
		return $off === ['switchedOn' => ['kept', []], 'at' => ['kept', []], 'key' => ['kept', []], 'killed' => ['kept', []], 'detects' => ['kept', []]]
			&& $observed === 'kept' && $this->reported($reports) === [[Verdict::KIND_OBSERVE, 73]]
			&& ($counted[73]['block'] ?? 0) === 0 && ($counted[73]['observe'] ?? 0) === 1;
	}
	
	/**
	 * RULE: another request read by the same adapter starts anew: the
	 * cookies its handlers are judged with, the evidence it tallies and the
	 * refusals it keeps are its own, never the request before it. Falsify:
	 * keep the first request's reading — its cookies stand in for the
	 * second's; keep its tallies — the second request's evidence goes
	 * uncounted; keep its refusals — a request object met again is refused
	 * for the request before.
	 */
	public function anotherRequestStartsItsOwnReading(): bool
	{
		$reports = [];
		$store = $this->store([
			$this->vpatch(54, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], ['target' => 'cookie:fx', 'test' => 'equals', 'value' => 'evil']]),
			$this->vpatch(56, 'observe', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/obs'], self::evil()]),
			$this->vpatch(60, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/other'], self::evil()]),
		]);
		$handler = ['methods' => ['POST' => true]];
		$adapter = $this->adapter($reports, $store);
		$adapter->judgeRequest([$this->server('POST', '/index.php/wp-json/fx/v1/obs%00x'), [], ['x' => 'evil'], [], []], self::anonymous(), self::IP, 'wp-json');
		$cookieless = $adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save'));
		$adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/obs', ['x' => 'evil']));
		$kept = $this->route('POST', '/fx/v1/other', ['x' => 'evil']);
		$first = $adapter->judgeRoute(null, $handler, $kept);
		$this->taken($store);
		// the next request: a cookie, the same observed handler, the refused request object met again
		$adapter->judgeRequest([$this->server('POST', '/index.php/wp-json/fx/v1/obs%00y'), [], ['x' => 'evil'], ['fx' => 'evil'], []], self::anonymous(), self::IP, 'wp-json');
		$cookied = $adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save'));
		$adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/obs', ['x' => 'evil']));
		
		return $cookieless === null && self::refused($cookied) && self::refused($first)
			&& $adapter->holdRoute('kept', $handler, $kept) === 'kept'
			&& ($this->taken($store)[56] ?? null) === $this->counts(observe: 1, entry: 1, match: 1);
	}
	
	/**
	 * RULE: the prepend layer's reports count for the request by their rule
	 * and kind even when its stash holds no verdict (an older Prepend.php
	 * met mid-upgrade): a handler that observes the same rule reports it no
	 * second time. Falsify: count only the stash's verdict — each such report
	 * reaches codesafe twice.
	 */
	public function aClaimWithoutItsVerdictStillCountsItsReports(): bool
	{
		$reports = [];
		$store = $this->store([$this->vpatch(55, 'observe', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()])]);
		$sender = $this->recorder();
		$adapter = $this->adapter($reports, $store, null, $sender);
		$adapter->tallyRequest([$this->server('POST', '/wp-json/fx/v1/save'), [], ['x' => 'evil'], [], []], self::anonymous(), self::IP, 'wp-json');
		$GLOBALS[Prepend::STASH] = ['reports' => [[Verdict::KIND_OBSERVE, 'shield rule 55 observed POST /wp-json/fx/v1/save', ['rule' => 55]]], 'claimed' => false];
		$sent = $adapter->sendClaimed();
		unset($GLOBALS[Prepend::STASH]);
		$this->taken($store);
		$adapter->judgeRoute(null, ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
		
		return $sent === 1 && $sender->said === [[Verdict::KIND_OBSERVE, ['rule' => 55, 'layer' => 'prepend']]] && $reports === []
			&& ($this->taken($store)[55]['observe'] ?? 0) === 0;
	}
	
	/**
	 * RULE: what the prepend layer reported is not reported again at a REST
	 * handler of the request judge() claimed it for: the claim enters the
	 * request's count before anything else reads the request. Falsify: read
	 * the request only after the claim — the reading starts the request's
	 * count anew, and the handler reports the layer's observe again.
	 */
	public function aMarkedRequestsObserveIsNotReportedAgainAtItsHandler(): bool
	{
		$answer = $this->stage('marked-route', $this->cgiBinary());
		
		return $answer === ['said' => [[Verdict::KIND_OBSERVE, ['rule' => 22, 'layer' => 'prepend']]], 'hook' => null, 'route' => []];
	}
	
	/**
	 * RULE: a REST handler WordPress dispatches while the request waits for
	 * its caller (an internal dispatch before WordPress authenticates a
	 * token) is tallied after the request's own tally, never beside it: each
	 * rule's evidence is counted once — the URL's and the handler's reading
	 * of one rule once, a rule only the handler reaches once, whether
	 * plugins_loaded judged the request or an earlier layer did — and never
	 * for another request the same adapter reads before this one is settled.
	 * Falsify: tally the handler as it is dispatched — the request's tally,
	 * which counts every rule, counts the handler's rule a second time; or
	 * drop what waits — a rule only the handler reached goes uncounted.
	 */
	public function aRouteTallyMadeWhileHeldCountsOnce(): bool
	{
		$reports = [];
		$store = $this->store([$this->vpatch(57, 'observe', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()])]);
		$this->taken($store);
		$handler = ['methods' => ['POST' => true]];
		$held = [];
		$counted = [];
		// the URL names the route; then a NUL Caddy cuts at hides it from the URL, judged at plugins_loaded and by an earlier layer
		foreach(['/wp-json/fx/v1/save' => 'judge', '/index.php/wp-json/fx/v1/save%00x' => 'judge', '/index.php/wp-json/fx/v1/save%00y' => 'tally'] as $uri => $how)
		{
			$adapter = $this->adapter($reports, $store);
			$token = $this->server('POST', $uri, ['HTTP_AUTHORIZATION' => 'Bearer fx-token']);
			$caller = Adapter::caller($token, [], ['x' => 'evil'], false, true);
			$held[] = $how === 'judge' ? $adapter->judgeRequest([$token, [], ['x' => 'evil'], [], []], $caller, self::IP, 'wp-json') : null;
			if($how === 'tally')
			{
				$adapter->tallyRequest([$token, [], ['x' => 'evil'], [], []], $caller, self::IP, 'wp-json');
			}
			$adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
			$adapter->judgeAgain(null, self::anonymous());
			$counted[] = $this->taken($store)[57] ?? [];
		}
		// a handler that waits, then another request read before the first is settled
		$adapter = $this->adapter($reports, $store);
		$token = $this->server('POST', '/index.php/wp-json/fx/v1/save%00z', ['HTTP_AUTHORIZATION' => 'Bearer fx-token']);
		$adapter->judgeRequest([$token, [], ['x' => 'evil'], [], []], Adapter::caller($token, [], ['x' => 'evil'], false, true), self::IP, 'wp-json');
		$adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
		$this->taken($store);
		$adapter->judgeRequest([$this->server('GET', '/'), [], [], [], []], self::anonymous(), self::IP, 'wp-json');
		// matched every time: a request the rule matched is none it spared
		$once = $this->counts(observe: 1, entry: 1, match: 1);
		
		return $held === [null, null, null] && $counted === [$once, $once, $once]
			&& isset($this->taken($store)[57]) === false;
	}
	
	/**
	 * RULE: a request a vpatch on a REST handler lets pass counts as spared
	 * once, whichever reading found it: the URL's and then the handler's, a
	 * batch's call and a second dispatch of the handler; the handler's alone
	 * where the URL hides the route; and a handler dispatched while the
	 * request waits for its caller, after the request's own tally. Falsify:
	 * keep no spared among what the request counted — every dispatch counts
	 * the request spared once more; or tally a waiting handler as it is
	 * dispatched — the request's own tally counts it a second time.
	 */
	public function aSparedRequestIsTalliedOnceWhicheverReadingFoundIt(): bool
	{
		$reports = [];
		$store = $this->store([$this->vpatch(59, 'observe', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()])]);
		$this->taken($store);
		$handler = ['methods' => ['POST' => true]];
		$batch = (string)json_encode(['requests' => [['path' => '/fx/v1/save', 'body' => ['x' => 'plain']]]]);
		$counted = [];
		// the URL names the route, or a NUL Caddy cuts at hides it from the URL; each again with a token, which holds the request
		$token = ['HTTP_AUTHORIZATION' => 'Bearer fx-token'];
		$requests = [['/wp-json/fx/v1/save', []], ['/index.php/wp-json/fx/v1/save%00x', []], ['/wp-json/fx/v1/save', $token], ['/index.php/wp-json/fx/v1/save%00y', $token]];
		foreach($requests as [$uri, $extra])
		{
			$adapter = $this->adapter($reports, $store);
			$server = $this->server('POST', $uri, $extra);
			$adapter->judgeRequest([$server, [], ['x' => 'plain'], [], []], Adapter::caller($server, [], ['x' => 'plain'], false, true), self::IP, 'wp-json');
			$adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'plain']));
			$adapter->judgeRoute(null, $handler, $this->route('POST', '/batch/v1', [], ['Content-Type' => 'application/json'], $batch));
			$adapter->judgeRoute(null, $handler, $this->route('POST', '/fx/v1/save', ['x' => 'plain']));
			$adapter->judgeAgain(null, self::anonymous());
			$counted[] = $this->taken($store)[59] ?? [];
		}
		$once = $this->counts(entry: 1, spared: 1);
		
		return $counted === [$once, $once, $once, $once] && $reports === [];
	}
	
	/**
	 * RULE: a report found at a REST handler says so — `layer: route` beside
	 * the kernel's extras, as the prepend's say `layer: prepend` — and a
	 * report plugins_loaded found says no layer. Falsify: send the kernel's
	 * extras alone — codesafe cannot tell a refusal the route found from one
	 * the URL did.
	 */
	public function aRouteReportSaysItsLayer(): bool
	{
		$GLOBALS['wp']['options']['home'] = 'https://route-' . uniqid() . '.invalid';
		$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://codesafe.invalid', 'api_key' => self::KEY,
			'shield_detect' => true, 'shield_enforce' => true];
		$sender = new class(new Config()) extends Sender
		{
			/** @var list<array{0: string, 1: string, 2: array}> */
			public array $sent = [];
			
			public function reportRefusal(
				string $kind,
				string $message = '',
				array $extra = [],
				array $context = [],
				?int $priority = null,
			): void
			{
				// what the hold says of a request is Tests\ShieldHold's
				if($kind === Hold::KIND)
				{
					return;
				}
				$this->sent[] = [$kind, $message, $extra];
			}
		};
		$adapter = new Adapter(new Config(), $sender);
		$this->files[] = $adapter->file();
		$adapter->kernel()->store()->write(Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => [
			$this->vpatch(81, 'observe', [['target' => 'path', 'test' => 'suffix', 'value' => '/fx/v1/save'], self::evil()]),
			$this->vpatch(82, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()]),
		]], time(), platforms: [new Wordpress])->toRecord(Kernel::sealKey(self::KEY)));
		$adapter->judgeRequest([$this->server('POST', '/x/fx/v1/save'), [], ['x' => 'evil'], [], []], self::anonymous(), self::IP, 'wp-json');
		$refused = $adapter->judgeRoute(null, ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
		
		return self::refused($refused) && count($sender->sent) === 2
			&& $sender->sent[0][2]['rule'] === 81 && isset($sender->sent[0][2]['layer']) === false
			&& $sender->sent[1][2]['rule'] === 82 && $sender->sent[1][2]['layer'] === 'route';
	}
	
	/**
	 * RULE: the user a report at plugins_loaded was judged for rides that
	 * report alone; a report found at a REST handler carries no word on the
	 * user, and the Sender's flush names whom WordPress runs the request as
	 * by then. Falsify: keep the plugins_loaded report's user after it — a
	 * route's refusal of a request WordPress signed in later carries the
	 * word for no one, which takes the user off it.
	 */
	public function aRouteReportLeavesTheUserToTheFlush(): bool
	{
		$GLOBALS['wp']['options']['home'] = 'https://route-' . uniqid() . '.invalid';
		$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://codesafe.invalid', 'api_key' => self::KEY,
			'shield_detect' => true, 'shield_enforce' => true];
		$sender = new class(new Config()) extends Sender
		{
			/** @var list<array{0: int, 1: array}> each report's rule and per-event context */
			public array $sent = [];
			
			public function reportRefusal(
				string $kind,
				string $message = '',
				array $extra = [],
				array $context = [],
				?int $priority = null,
			): void
			{
				// what the hold says of a request is Tests\ShieldHold's
				if($kind === Hold::KIND)
				{
					return;
				}
				$this->sent[] = [(int)($extra['rule'] ?? 0), $context];
			}
		};
		$adapter = new Adapter(new Config(), $sender);
		$this->files[] = $adapter->file();
		$adapter->kernel()->store()->write(Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => [
			$this->vpatch(81, 'observe', [['target' => 'path', 'test' => 'suffix', 'value' => '/fx/v1/save'], self::evil()]),
			$this->vpatch(82, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()]),
		]], time(), platforms: [new Wordpress])->toRecord(Kernel::sealKey(self::KEY)));
		$adapter->judgeRequest([$this->server('POST', '/x/fx/v1/save'), [], ['x' => 'evil'], [], []], self::anonymous(), self::IP, 'wp-json');
		$refused = $adapter->judgeRoute(null, ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', ['x' => 'evil']));
		
		return self::refused($refused) && $sender->sent === [[81, ['userId' => null]], [82, []]];
	}
	
	/**
	 * RULE: honest REST traffic runs: the block editor's save, a PUT sent as
	 * a POST and dispatched as a PUT, meets no vpatch on the route's POST; an
	 * honest batch runs every item; a HEAD run as the GET handler with an
	 * honest query runs; a handler a vpatch does not name runs whatever it
	 * carries. Falsify: read the method sent at the handler — the editor's
	 * save is refused by the route's POST vpatch.
	 */
	public function honestRestTrafficRuns(): bool
	{
		$reports = [];
		$group = static fn(array $methods): array => ['any' => [['target' => 'method', 'test' => 'in', 'value' => $methods],
			['target' => 'query:_method', 'test' => 'in', 'value' => $methods], ['target' => 'header:X-HTTP-Method-Override', 'test' => 'in', 'value' => $methods]]];
		$store = $this->store([
			$this->vpatch(91, 'block', [['target' => 'rest', 'test' => 'regex', 'value' => '^/wp/v2/posts/[0-9]+$'], $group(['POST']),
				['target' => 'json:title', 'test' => 'contains', 'value' => 'Honest']]),
			$this->vpatch(92, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/get'], $group(['GET', 'HEAD']),
				['target' => 'query:q', 'test' => 'contains', 'value' => '<script']]),
		]);
		$adapter = $this->adapter($reports, $store);
		$adapter->judgeRequest([$this->server('POST', '/wp-json/wp/v2/posts/7', ['HTTP_X_HTTP_METHOD_OVERRIDE' => 'PUT', 'CONTENT_TYPE' => 'application/json']), [], [], [], []],
			self::anonymous(), self::IP, 'wp-json');
		$json = ['Content-Type' => 'application/json', 'X-HTTP-Method-Override' => 'PUT'];
		$batch = json_encode(['requests' => [['method' => 'PUT', 'path' => '/wp/v2/posts/7', 'body' => ['title' => 'Honest title']]]]);
		
		return $adapter->judgeRoute(null, ['methods' => ['PUT' => true, 'POST' => true, 'PATCH' => true]],
				$this->route('PUT', '/wp/v2/posts/7', [], $json, '{"title":"Honest title"}')) === null
			&& $adapter->judgeRoute(null, ['methods' => ['POST' => true]], $this->route('POST', '/batch/v1', [], ['Content-Type' => 'application/json'], (string)$batch)) === null
			&& $adapter->judgeRoute(null, ['methods' => ['PUT' => true]], $this->route('PUT', '/wp/v2/posts/7', ['title' => 'Honest title'])) === null
			&& $adapter->judgeRoute(null, ['methods' => ['GET' => true]], $this->route('HEAD', '/fx/v1/get', [], [], '', ['q' => 'shoes'])) === null
			&& $adapter->judgeRoute(null, ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/other', ['q' => '<script>'])) === null
			&& $reports === [];
	}
	
	/**
	 * RULE: code a plugin runs on init runs before WordPress settles an
	 * XML-RPC call's or an unchecked token's caller, as no one: a rule for
	 * anonymous callers that names no handler refuses such a request at
	 * plugins_loaded, before that code, counted and reported as no one signed
	 * in, and nothing waits on a later hook. Falsify: hand the kernel no
	 * standing caller — the request is held, and the init hook runs.
	 */
	public function codeOnInitIsRefusedBeforeItRuns(): bool
	{
		$reports = [];
		$store = $this->store([$this->vpatch(71, 'block', [['target' => 'request:fx_hook', 'test' => 'equals', 'value' => 'evil']], 'anonymous')]);
		$xmlrpc = [$this->server('POST', '/xmlrpc.php?fx_hook=evil'), ['fx_hook' => 'evil'], [], [], [], ['fx_hook' => 'evil']];
		$token = [$this->server('POST', '/?rest_route=/', ['HTTP_AUTHORIZATION' => 'Bearer junk']), ['rest_route' => '/'], ['fx_hook' => 'evil'], [], [],
			['rest_route' => '/', 'fx_hook' => 'evil']];
		$call = $this->adapter($reports, $store)->judgeRequest($xmlrpc, Adapter::caller($xmlrpc[0], [], [], false, false, true), self::IP, 'wp-json', true,
			Adapter::standing(false));
		$rest = $this->adapter($reports, $store)->judgeRequest($token, Adapter::caller($token[0], $token[1], $token[2], false, true), self::IP, 'wp-json', false,
			Adapter::standing(false));
		$hooks = $GLOBALS['wp']['hooked'];
		$refused = $reports;
		$reports = [];
		$held = $this->adapter($reports, $store)->judgeRequest($xmlrpc, Adapter::caller($xmlrpc[0], [], [], false, false, true), self::IP, 'wp-json', true);
		
		return $call?->isBlock() === true && $call->rule['id'] === 71 && $rest?->isBlock() === true && $rest->rule['id'] === 71 && $hooks === []
			&& array_map(static fn(array $report): array => [$report[0], $report[2]['rule'], $report[2]['authed']], $refused) === [[Verdict::KIND_BLOCK, 71, false], [Verdict::KIND_BLOCK, 71, false]]
			&& $held === null && $reports === [];
	}
	
	/**
	 * RULE: plugins_loaded hands the kernel the standing caller of a REST
	 * request too: a token WordPress has not checked is no one to code on
	 * init, refused there by a rule for anonymous callers that names no
	 * handler. Falsify: read a standing caller for XML-RPC alone — the token
	 * request is held, and the init hook runs.
	 */
	public function aTokensInitCodeIsRefusedAtPluginsLoaded(): bool
	{
		$rules = [$this->vpatch(81, 'block', [['target' => 'request:fx_hook', 'test' => 'equals', 'value' => 'evil']], 'anonymous')];
		$answer = $this->callerStage(['mode' => 'door', 'rest' => true, 'rules' => $rules, 'uri' => '/wp-json/?fx_hook=evil', 'authorization' => 'Bearer junk'], '');
		
		return ($answer['died'] ?? null) === 403 && ($answer['hooks'] ?? null) === [] && ($answer['reports'] ?? null) === [[Verdict::KIND_BLOCK, 81, false]];
	}
	
	/**
	 * RULE: a rule on a REST handler is judged as the caller WordPress runs
	 * the handler as: a token WordPress has not checked yet holds it for the
	 * last rest_authentication_errors callback, whoever the request stands as
	 * — refused once the token signs no one in, spared once it signs in a
	 * user holding the capability. Falsify: judge every rule as the standing
	 * caller — a token integration's honest save is refused before its
	 * plugin signs it in.
	 */
	public function aHandlerRuleStillWaitsForWordPress(): bool
	{
		$reports = [];
		$store = $this->store([$this->vpatch(72, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()], 'lacks:edit_posts')]);
		$token = [$this->server('POST', '/wp-json/fx/v1/save', ['HTTP_AUTHORIZATION' => 'Bearer t']), [], ['x' => 'evil'], [], []];
		$unknown = Adapter::caller($token[0], [], $token[2], false, true);
		$refusing = $this->adapter($reports, $store);
		$held = $refusing->judgeRequest($token, $unknown, self::IP, 'wp-json', false, Adapter::standing(false));
		$waits = $GLOBALS['wp']['hooked'][0][0] ?? '';
		$refusing->judgeAgain(null, self::anonymous());
		$refused = $this->reported($reports);
		$reports = [];
		$sparing = $this->adapter($reports, $store);
		$sparing->judgeRequest($token, $unknown, self::IP, 'wp-json', false, Adapter::standing(false));
		$sparing->judgeAgain(null, ['authed' => true, 'user' => 'user:8', 'can' => static fn(string $capability): bool => $capability === 'edit_posts', 'nonce' => null,
			'known' => true]);
		
		return $held === null && $waits === 'rest_authentication_errors' && $refused === [[Verdict::KIND_BLOCK, 72]] && $reports === [];
	}
	
	/**
	 * RULE: a rule judged as the standing caller has one answer for the
	 * request: judged again once WordPress has signed the token's user in, it
	 * says what it said first, and the request reports it once, as no one
	 * signed in, and counts it once. Falsify: build the facts of the second
	 * judgement without the standing caller — the rule is judged as the user
	 * the token signed in, and its observe is never reported.
	 */
	public function aRuleIsJudgedAsOneCallerOnce(): bool
	{
		$reports = [];
		$store = $this->store([
			$this->vpatch(73, 'observe', [['target' => 'request:fx_hook', 'test' => 'equals', 'value' => 'evil']], 'anonymous'),
			$this->vpatch(74, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/']], 'lacks:manage_options'),
		]);
		$token = [$this->server('GET', '/wp-json/?fx_hook=evil', ['HTTP_AUTHORIZATION' => 'Bearer t']), ['fx_hook' => 'evil'], [], [], [], ['fx_hook' => 'evil']];
		$adapter = $this->adapter($reports, $store);
		$this->taken($store);
		$held = $adapter->judgeRequest($token, Adapter::caller($token[0], $token[1], [], false, true), self::IP, 'wp-json', false, Adapter::standing(false));
		// the token signs an administrator in as the REST server authenticates it
		$GLOBALS['wp']['serving_rest'] = true;
		$GLOBALS['wp']['logged_in'] = true;
		$GLOBALS['wp']['user_id'] = 7;
		$GLOBALS['wp']['current_caps'] = ['manage_options'];
		$adapter->judgeAgain(null);
		$adapter->judgeAgain(null);
		$adapter->settleHeld();
		$counted = $this->taken($store);
		
		return $held === null && array_map(static fn(array $report): array => [$report[0], $report[2]['rule'], $report[2]['authed']], $reports) === [[Verdict::KIND_OBSERVE, 73, false]]
			&& ($counted[73] ?? null) === $this->counts(observe: 1, entry: 1, match: 1) && ($counted[0] ?? null) === $this->heartbeat();
	}
	
	/**
	 * RULE: a listed threat address is refused at once where WordPress
	 * cannot tell the caller and the request stands as no one — an XML-RPC
	 * call, whatever its method — and spared where it stands signed in.
	 * Falsify: keep the section waiting for an unknown caller — a password
	 * guess over XML-RPC from the address is served.
	 */
	public function aListedAddressIsRefusedOnXmlRpc(): bool
	{
		$reports = [];
		$store = new Store($this->dir . DIRECTORY_SEPARATOR . 'shield-' . uniqid() . '.json', 'shield-route-' . uniqid());
		$store->write(Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => [],
			'threats' => ['mode' => 'block', 'pass' => ['/wp-login.php'], 'addresses' => [self::IP]]], time(), platforms: [new Wordpress])->toRecord(Kernel::sealKey(self::KEY)));
		$xmlrpc = [$this->server('POST', '/xmlrpc.php'), [], [], [], []];
		$unknown = Adapter::caller($xmlrpc[0], [], [], false, false, true);
		$refused = $this->adapter($reports, $store)->judgeRequest($xmlrpc, $unknown, self::IP, 'wp-json', true, Adapter::standing(false));
		$token = [$this->server('GET', '/wp-json/wp/v2/posts', ['HTTP_AUTHORIZATION' => 'Bearer t']), [], [], [], []];
		$GLOBALS['wp']['logged_in'] = true;
		$GLOBALS['wp']['user_id'] = 8;
		// a token another plugin signs in as WordPress determines the user: signed in at plugins_loaded
		$spared = $this->adapter($reports, $store)->judgeRequest($token, Adapter::caller($token[0], [], [], true, true), self::IP, 'wp-json', false,
			Adapter::standing(true));
		$GLOBALS['wp']['logged_in'] = false;
		$held = $this->adapter($reports, $store)->judgeRequest($xmlrpc, $unknown, self::IP, 'wp-json', true);
		
		return $refused?->isBlock() === true && $refused->rule['id'] === 0 && $spared?->isPass() === true && $held === null && $reports === [];
	}
	
	/**
	 * RULE: an application password is its user at the REST handler and no
	 * one before it: a rule on the handler for callers lacking a capability
	 * spares the editor holding it, at plugins_loaded and at the route,
	 * while a rule for anonymous callers that names no handler refuses the
	 * same request at plugins_loaded, as init runs it as no one. Falsify:
	 * judge every rule as the told caller — the init exploit passes with any
	 * account's password; or as the standing one — the editor's save is
	 * refused.
	 */
	public function anApplicationPasswordIsItsUserAtTheHandlerAndNobodyBefore(): bool
	{
		$reports = [];
		$GLOBALS['wp']['users'] = ['editor' => [8, 'editor@example.com', ['edit_posts']]];
		$GLOBALS['wp']['app_passwords'] = [8 => [['uuid' => 'u8', 'password' => hash('sha256', 'abcd1234')]]];
		$store = $this->store([
			$this->vpatch(75, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save']], 'lacks:edit_posts'),
			$this->vpatch(76, 'block', [['target' => 'request:fx_hook', 'test' => 'equals', 'value' => 'evil']], 'anonymous'),
		]);
		$basic = ['PHP_AUTH_USER' => 'editor', 'PHP_AUTH_PW' => 'abcd1234'];
		$save = [$this->server('POST', '/wp-json/fx/v1/save', $basic), [], ['x' => 'Honest'], [], []];
		$editor = Adapter::caller($save[0], [], $save[2], false, true);
		$honest = $this->adapter($reports, $store);
		$served = $honest->judgeRequest($save, $editor, self::IP, 'wp-json', false, Adapter::standing(false));
		// the REST server has signed the password's user in by the dispatch
		$GLOBALS['wp']['logged_in'] = true;
		$GLOBALS['wp']['user_id'] = 8;
		$GLOBALS['wp']['current_caps'] = ['edit_posts'];
		$routed = $honest->judgeRoute(null, ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', ['x' => 'Honest']));
		$GLOBALS['wp']['logged_in'] = false;
		$init = [$this->server('POST', '/wp-json/fx/v1/save?fx_hook=evil', $basic), ['fx_hook' => 'evil'], ['x' => 'Honest'], [], [], ['fx_hook' => 'evil']];
		$refused = $this->adapter($reports, $store)->judgeRequest($init, $editor, self::IP, 'wp-json', false, Adapter::standing(false));
		
		return $editor['authed'] === true && $served?->isPass() === true && $routed === null && $refused?->isBlock() === true && $refused->rule['id'] === 76
			&& $this->reported($reports) === [[Verdict::KIND_BLOCK, 76]];
	}
	
	/**
	 * RULE: a standing caller is handed only to a kernel that reads one: to
	 * any other none is handed over, so a rule that asks who calls waits for
	 * WordPress to settle the caller, and the settings line says so; beside
	 * the kernel and module that read it the line says nothing. Falsify: hand
	 * an older kernel the argument — fromServer() throws, and the request
	 * goes unjudged.
	 */
	public function aStandingCallerIsHandedOnlyToAKernelThatReadsIt(): bool
	{
		$older = new class
		{
			public static function fromServer(
				array $server,
				?array $request = null,
			): void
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
		
		return Adapter::standsReady() && Adapter::standsReady($older::class, $module::class) === false
			&& Adapter::standsReady(Facts::class, $older::class) === false && Adapter::standLine(true) === ''
			&& str_contains(Adapter::standLine(false), 'older copy of the Shield kernel or its WordPress module');
	}
	
	/**
	 * RULE: a refusal of an XML-RPC call before xmlrpc.php has built its
	 * server is a 403: WordPress's handler prints nothing there and sets no
	 * status, so the adapter sets it; a listed address is refused so at
	 * plugins_loaded, whatever the method. Falsify: leave the status to
	 * wp_die() — the call is answered an empty 200.
	 */
	public function anXmlRpcRefusalBeforeTheServerIsA403(): bool
	{
		$answer = $this->callerStage(['mode' => 'door', 'rules' => [], 'threats' => ['mode' => 'block', 'pass' => ['/wp-login.php'], 'addresses' => [self::IP]]],
			'<?xml version="1.0"?><methodCall><methodName>demo.sayHello</methodName><params></params></methodCall>');
		
		return ($answer['died'] ?? null) === 403 && ($answer['status'] ?? null) === [403] && ($answer['reports'] ?? null) === [];
	}
	
	/**
	 * RULE: an XML-RPC method that signs its caller in but fires no
	 * xmlrpc_call (wp.setOptions) is judged once its login has signed the
	 * user in, as that user: an editor is refused by a rule for callers
	 * lacking manage_options, an administrator served, whom a user set to no
	 * one before the login does not stand for. Falsify: wait for xmlrpc_call
	 * alone — the editor's call is never judged before it runs; or settle on
	 * any set_current_user — the administrator is refused as no one.
	 */
	public function aMethodWithoutXmlrpcCallIsJudgedAfterItsLogin(): bool
	{
		$rules = [$this->vpatch(77, 'block', [['target' => 'xmlrpc', 'test' => 'equals', 'value' => 'wp.setOptions']], 'lacks:manage_options')];
		$call = '<?xml version="1.0"?><methodCall><methodName>wp.setOptions</methodName><params><param><value><string>1</string></value></param>'
			. '<param><value><string>who</string></value></param><param><value><string>pass</string></value></param></params></methodCall>';
		$editor = $this->callerStage(['mode' => 'door', 'rules' => $rules, 'user' => ['edit_posts']], $call);
		$admin = $this->callerStage(['mode' => 'door', 'rules' => $rules, 'zero' => true, 'user' => ['manage_options']], $call);
		
		return ($editor['died'] ?? null) === 403 && ($editor['reports'] ?? null) === [[Verdict::KIND_BLOCK, 77, true]] && in_array('set_current_user', $editor['hooks'] ?? [], true)
			&& is_array($admin) && array_key_exists('died', $admin) && $admin['died'] === null && ($admin['reports'] ?? null) === [];
	}
	
	/**
	 * RULE: while a rule waits on who calls, a plugin's own XML-RPC method —
	 * a function's name or an object's method — is called through a guard
	 * that judges the held call as the caller stands then, no one: a rule for
	 * anonymous callers on it refuses before the method runs; core's
	 * `this:` methods and what IXR_Server would not call are left as they
	 * are; and with no rule waiting no guard is placed. Falsify: guard
	 * nothing — a plugin's method that signs no one in and fires no
	 * xmlrpc_call runs unjudged.
	 */
	public function aPluginsXmlRpcMethodIsJudgedBeforeItRuns(): bool
	{
		$rules = [$this->vpatch(78, 'block', [['target' => 'xmlrpc', 'test' => 'equals', 'value' => 'cw.nologin'], ['target' => 'xmlrpc:0', 'test' => 'equals', 'value' => 'evil']],
			'anonymous')];
		$call = static fn(string $value): string => '<?xml version="1.0"?><methodCall><methodName>cw.nologin</methodName><params><param><value><string>' . $value
			. '</string></value></param></params></methodCall>';
		$evil = $this->callerStage(['mode' => 'guard', 'rules' => $rules, 'arguments' => 'evil'], $call('evil'));
		$plain = $this->callerStage(['mode' => 'guard', 'rules' => $rules, 'arguments' => 'plain'], $call('plain'));
		
		return ($evil['died'] ?? null) === 403 && ($evil['ran'] ?? null) === [] && in_array('xmlrpc_methods', $evil['hooks'] ?? [], true)
			&& is_array($plain) && array_key_exists('died', $plain) && $plain['died'] === null && ($plain['ran'] ?? null) === ['cw.nologin'] && in_array('xmlrpc_methods', $plain['hooks'] ?? [], true) === false
			&& ($plain['kept'] ?? null) === ['this:wp_getOptions', 'no_such_function', 'Tests\Files\Nothing::method'] && ($plain['guarded'] ?? null) === [true, true];
	}
	
	/**
	 * RULE: beside a released kernel that reads no standing caller — another
	 * plugin's copy, loaded first — an XML-RPC call is judged as that kernel
	 * judges it: a rule for anonymous callers waits on the method's hooks,
	 * and a rule for anyone still refuses at plugins_loaded. Falsify: hand
	 * that kernel the standing caller — fromServer() throws, and judge()
	 * serves the call unjudged.
	 */
	public function aStandingCallerWaitsBesideAnOlderKernel(): bool
	{
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-caller-older-' . uniqid();
		mkdir($dir, 0700, true);
		try
		{
			$kernel = $this->released('v1.0.3', 'src/Shield/Kernel.php', $dir);
			$rules = [$this->vpatch(79, 'block', [['target' => 'request:fx_hook', 'test' => 'equals', 'value' => 'evil']], 'anonymous'),
				$this->vpatch(80, 'block', [['target' => 'request:fx_hook', 'test' => 'equals', 'value' => 'worse']])];
			$hello = '<?xml version="1.0"?><methodCall><methodName>demo.sayHello</methodName><params></params></methodCall>';
			$held = $this->callerStage(['mode' => 'door', 'rules' => $rules, 'kernel' => $kernel, 'uri' => '/xmlrpc.php?fx_hook=evil'], $hello);
			$refused = $this->callerStage(['mode' => 'door', 'rules' => $rules, 'kernel' => $kernel, 'uri' => '/xmlrpc.php?fx_hook=worse'], $hello);
		}
		finally
		{
			self::clear($dir);
		}
		
		// held at plugins_loaded: the hooks it waits on were placed before xmlrpc_call settled it
		return in_array('xmlrpc_call', $held['hooks'] ?? [], true) && ($refused['died'] ?? null) === 403 && ($refused['hooks'] ?? null) === [];
	}
	
	/**
	 * RULE: beside a released kernel that reads no standing caller, a listed
	 * address on XML-RPC is held, as that kernel holds a caller it cannot
	 * tell, and judged again when the call settles: refused once it settles
	 * as no one. Falsify: judge again only a verdict a rule decided — the
	 * held address stands as the observe it was, and the call is served.
	 */
	public function aHeldListedAddressIsJudgedAgainBesideAnOlderKernel(): bool
	{
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-caller-threat-' . uniqid();
		mkdir($dir, 0700, true);
		try
		{
			$kernel = $this->released('v1.0.3', 'src/Shield/Kernel.php', $dir);
			$hello = '<?xml version="1.0"?><methodCall><methodName>demo.sayHello</methodName><params></params></methodCall>';
			$answer = $this->callerStage(['mode' => 'door', 'rules' => [], 'kernel' => $kernel,
				'threats' => ['mode' => 'block', 'pass' => ['/wp-login.php'], 'addresses' => [self::IP]]], $hello);
		}
		finally
		{
			self::clear($dir);
		}
		
		return ($answer['died'] ?? null) === 403 && in_array('xmlrpc_call', $answer['hooks'] ?? [], true);
	}
	
	/**
	 * RULE: a request an earlier layer judged is tallied, once WordPress has
	 * settled its caller, as the caller each rule's code runs as: a rule for
	 * anonymous callers that names no handler counts its match for an
	 * XML-RPC call whose method then signs an editor in, as init ran as no
	 * one, and another such rule the call passes with a value for what it
	 * tests counts it spared. Falsify: hold the tally without the standing
	 * caller — the rules are judged as the editor, the match never counted
	 * and the call never spared.
	 */
	public function aTallyHeldForItsCallerKeepsTheStandingOne(): bool
	{
		$reports = [];
		$store = $this->store([$this->vpatch(82, 'observe', [['target' => 'request:fx_hook', 'test' => 'equals', 'value' => 'evil']], 'anonymous'),
			$this->vpatch(83, 'observe', [['target' => 'request:fx_hook', 'test' => 'equals', 'value' => 'evil'], ['target' => 'request:fx_data', 'test' => 'contains', 'value' => '<script']],
				'anonymous')]);
		$xmlrpc = [$this->server('POST', '/xmlrpc.php?fx_hook=evil&fx_data=plain'), ['fx_hook' => 'evil', 'fx_data' => 'plain'], [], [], [],
			['fx_hook' => 'evil', 'fx_data' => 'plain']];
		$adapter = $this->adapter($reports, $store);
		$this->taken($store);
		$adapter->tallyRequest($xmlrpc, Adapter::caller($xmlrpc[0], [], [], false, false, true), self::IP, 'wp-json', true, Adapter::standing(false));
		// the method's login signs an editor in
		$GLOBALS['wp']['logged_in'] = true;
		$GLOBALS['wp']['user_id'] = 7;
		$GLOBALS['wp']['current_caps'] = ['edit_posts'];
		$adapter->judgeSignedIn();
		$counted = $this->taken($store);
		
		// rule 82 tests nothing beyond its entry point and matched: it spares nothing
		return ($counted[82] ?? null) === $this->counts(entry: 1, match: 1) && ($counted[83] ?? null) === $this->counts(entry: 1, spared: 1) && $reports === [];
	}
	
	/**
	 * RULE: a rule that only observes a plugin's own XML-RPC method still
	 * places the guard around it: the held call is judged as no one when the
	 * method is called, before a login inside it. Falsify: guard only for a
	 * verdict left unanswered — the observing rule's call is settled after
	 * the method, as whoever it signed in.
	 */
	public function anObservingRuleOnAPluginsMethodIsGuardedToo(): bool
	{
		$rules = [$this->vpatch(85, 'observe', [['target' => 'xmlrpc', 'test' => 'equals', 'value' => 'cw.nologin']], 'anonymous')];
		$call = '<?xml version="1.0"?><methodCall><methodName>cw.nologin</methodName><params></params></methodCall>';
		$answer = $this->callerStage(['mode' => 'door', 'rules' => $rules], $call);
		
		return in_array('xmlrpc_methods', $answer['hooks'] ?? [], true);
	}
	
	/**
	 * RULE: a block stopped here, which the plugin keeps beside the record
	 * (Adapter::STEPPED), is forgotten once a pull brings its rule served to
	 * observe, or under a new decision of the machine, as the record's own
	 * step back goes then; one the pull did not bring stays, should codesafe
	 * serve it again under that decision, and a pull codesafe did not answer
	 * changes nothing. Falsify: keep every entry — the option still names
	 * the rule codesafe set to observe; or drop one the pull did not bring
	 * — served again under that decision, its block returns unsaid.
	 */
	public function aBlockStoppedHereIsForgottenOnceCodesafeServesItOtherwise(): bool
	{
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-route-steps-kept-' . uniqid();
		$store = $dir . DIRECTORY_SEPARATOR . 'store';
		mkdir($store, 0700, true);
		$key = 'stage-key';
		$at = 1789990000;
		$rule = static fn(int $id, string $mode, int $at): array => ['id' => $id, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '',
			'mode' => $mode, 'expires_at' => null, 'who' => 'anyone', 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_' . $id]],
			'trial' => ['at' => $at, 'can' => 'edit_posts']];
		$payload = static fn(array $rules): array => ['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'stage', 'rules' => $rules];
		try
		{
			Prepend::writeConsent($store, ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => $dir, 'content' => '', 'plugins' => '',
				'uploads' => [], 'uploads_guard' => true, 'entries' => false, 'proxy_header' => '', 'proxies' => [], 'rest_prefix' => 'wp-json',
				'seal' => Kernel::sealKey($key), 'login_cookie' => '']);
			// 61 still blocks under its decision, 62 is served to observe, 63 not at all; then 61 under a new decision; then no answer
			$answer = $this->stage('steps-kept', $this->cgiBinary(), ['store' => $store, 'key' => $key, 'stepped' => [61 => $at, 62 => $at, 63 => $at],
				'pulls' => [[200, $payload([$rule(61, 'block', $at), $rule(62, 'observe', $at)])], [200, $payload([$rule(61, 'block', $at + 60)])],
				[503, $payload([])]]], $dir . DIRECTORY_SEPARATOR . 'stage');
		}
		finally
		{
			self::clear($dir);
		}
		
		return ($answer['kept'] ?? null) === [[61 => $at, 63 => $at], [63 => $at], [63 => $at]] && ($answer['asked'] ?? null) === 3;
	}
	
	/**
	 * RULE: a record an older plugin's kernel wrote — 1.0.3's, pulled
	 * without `trial` a minute ago — is pulled again at the end of the first
	 * request this version serves, inside its interval, though that request
	 * first vouched for an administrator's session, which saves the older
	 * record with every field this kernel writes: the sign-in its rule
	 * refused passes right after, and a refusal from the vouched session
	 * keeps its offer. The same without the vouch. The record that pull
	 * wrote waits its interval. With codesafe not answering, the first
	 * request asks once, the next waits the minute a failed pull waits, the
	 * old record judging meanwhile, and the first request after that minute
	 * asks again. Falsify: tell an older record by its fields — the vouch
	 * hides it and the sign-in stays refused for up to five minutes; leave
	 * the record to its interval; note the version after a pull that failed
	 * — codesafe is not asked again until the interval; or force every
	 * request's pull — the door is asked on every page.
	 */
	public function aRecordAnOlderPluginWroteIsPulledAtTheFirstRequest(): bool
	{
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-route-older-record-' . uniqid();
		mkdir($dir . DIRECTORY_SEPARATOR . 'site', 0700, true);
		$root = str_replace('\\', '/', (string)realpath($dir . DIRECTORY_SEPARATOR . 'site'));
		file_put_contents($root . '/wp-login.php', "<?php\n");
		file_put_contents($root . '/index.php', "<?php\n");
		$key = 'stage-key';
		$trial = ['at' => 1789990000, 'can' => 'edit_posts'];
		// the sign-in form's password with a quote in it, which rule 61 refuses where no sign-in list spares the form's own fields, and a
		// machine's block of a page an editor's work sends (62)
		$rules = static fn(bool $trial): array => [['id' => 61, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'block',
			'expires_at' => null, 'who' => 'anyone', 'conditions' => [['target' => 'path', 'test' => 'suffix', 'value' => '/wp-login.php'],
			['target' => 'body:pwd', 'test' => 'has_quote']]] + ($trial ? ['trial' => ['at' => 1789990000, 'can' => 'edit_posts']] : []),
			['id' => 62, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'block', 'expires_at' => null, 'who' => 'anyone',
			'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_trial']]] + ($trial ? ['trial' => ['at' => 1789990000, 'can' => 'edit_posts']] : [])];
		// what the door answers a kernel that names `trial`, and what it answered 1.0.3's
		$payload = static fn(bool $trial): array => ['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'stage', 'rules' => $rules($trial)]
			+ ($trial ? ['sign_in' => ['pass' => ['/wp-login.php'], 'fields' => ['log', 'pwd']]] : []);
		$signIn = ['REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded', 'REQUEST_URI' => '/wp-login.php',
			'HTTP_USER_AGENT' => 'Mozilla/5.0', 'REMOTE_ADDR' => '203.0.113.9', 'SCRIPT_FILENAME' => $root . '/wp-login.php'];
		$judged = static function(string $store) use ($signIn): array
		{
			$verdict = Prepend::judge($store, $signIn, ['log' => 'admin', 'pwd' => "pa'ss"])['verdict'] ?? null;
			
			return [(int)($verdict?->rule['id'] ?? 0), $verdict?->isBlock(), $verdict?->reason];
		};
		// the editor's page, sent from the site's own page by the browser session the administrator's request vouched for
		$work = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/?action=fx_trial', 'HTTP_HOST' => 'site.example', 'HTTP_USER_AGENT' => 'Mozilla/5.0',
			'REMOTE_ADDR' => '203.0.113.9', 'SCRIPT_FILENAME' => $root . '/index.php', 'HTTP_SEC_FETCH_SITE' => 'same-origin', 'HTTP_SEC_FETCH_MODE' => 'navigate',
			'HTTP_SEC_FETCH_DEST' => 'document'];
		$cookies = ['wordpress_logged_in_' . md5('x') => 'editor|1999999999|token|hmac'];
		// beside it the proof that this browser opened wp-admin, which an offer asks
		$cookies[Prepend::browserCookie(Kernel::sealKey($key))] = Prepend::browserProof((string)Prepend::whoOf($cookies, $work, Kernel::sealKey($key)),
			Kernel::sealKey($key));
		$results = [];
		try
		{
			// the release's kernel and module in one folder of their own
			$released = $dir . DIRECTORY_SEPARATOR . 'v1.0.3';
			mkdir($released);
			foreach(['Kernel', 'Wordpress'] as $name)
			{
				rename($this->released('v1.0.3', 'src/Shield/' . $name . '.php', $dir), $released . DIRECTORY_SEPARATOR . $name . '.php');
			}
			foreach([200, 503] as $door)
			{
				foreach(['vouch', 'plain'] as $order)
				{
					$store = $dir . DIRECTORY_SEPARATOR . 'store-' . $door . '-' . $order;
					mkdir($store, 0700, true);
					Prepend::writeConsent($store, ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => $root, 'content' => '',
						'plugins' => '', 'uploads' => [], 'uploads_guard' => true, 'entries' => false, 'proxy_header' => '', 'proxies' => [], 'rest_prefix' => 'wp-json',
						'seal' => Kernel::sealKey($key), 'login_cookie' => '']);
					$file = Prepend::rules($store);
					$written = $this->stage('released-record', PHP_BINARY, ['released' => $released, 'payload' => $payload(false), 'file' => $file, 'key' => $key,
						'fetched' => 60], $dir . DIRECTORY_SEPARATOR . 'written-' . $door . '-' . $order);
					$before = $judged($store);
					$served = $this->stage('older-record', $this->cgiBinary(), ['store' => $store, 'key' => $key, 'door' => $door, 'payload' => $payload(true),
						'order' => $order, 'who' => (string)Prepend::whoOf($cookies, $work, Kernel::sealKey($key))], $dir . DIRECTORY_SEPARATOR . 'served-' . $door . '-' . $order);
					$after = $judged($store);
					$refusal = Prepend::judge($store, $work, [], $cookies)['verdict'] ?? null;
					$record = json_decode((string)file_get_contents($file), true);
					$results[$door][$order] = [is_array($written) && in_array('offers', $written, true) === false, $before, $served, $after,
						$record['rules'][0]['trial'] ?? null, $refusal?->isBlock(), array_column(is_array($record['offers'] ?? null) ? $record['offers'] : [], 'rule')];
				}
			}
		}
		finally
		{
			self::clear($dir);
		}
		$refused = [61, true, ''];
		$pulled = static fn(?bool $whole): array => [true, $refused, ['asked' => [1, 1, 1], 'whole' => $whole], [61, false, Verdict::REASON_SIGN_IN], $trial, true, [62]];
		$unanswered = static fn(?bool $whole): array => [true, $refused, ['asked' => [1, 1, 2], 'whole' => $whole], $refused, null, true, []];
		
		return $results === [200 => ['vouch' => $pulled(true), 'plain' => $pulled(null)], 503 => ['vouch' => $unanswered(true), 'plain' => $unanswered(null)]];
	}
	
	/**
	 * RULE: a pull is forced only through a kernel that names this
	 * version's kinds: a request that began on 1.0.3's files, its kernel
	 * loaded before an update put this version's adapter in place, with the
	 * record that kernel pulled a moment ago, forces nothing through it and
	 * notes nothing — codesafe would answer 1.0.3's kinds, no `trial`, with
	 * a 304 — so the next request, on this version's kernel, forces the
	 * pull with `trial` and notes it. Where the write of that note is
	 * refused, the requests after it wait the kernel's retry: one pull for
	 * three requests. Falsify: force it through whatever kernel is loaded —
	 * the 304 is noted, and the record without trials stays until the
	 * interval; or note nothing beside the refused write — every request
	 * pulls.
	 */
	public function aPullIsNotedOnlyForTheKernelThatNamesThisVersionsKinds(): bool
	{
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-route-pull-owed-' . uniqid();
		mkdir($dir . DIRECTORY_SEPARATOR . 'v1.0.3', 0700, true);
		$key = 'stage-key';
		$payload = ['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'stage', 'rules' => [['id' => 62, 'kind' => 'vpatch', 'origin' => 'finding',
			'finding' => '', 'cve' => '', 'mode' => 'block', 'expires_at' => null, 'who' => 'anyone', 'conditions' => [['target' => 'query:action', 'test' => 'equals',
			'value' => 'fx_trial']], 'trial' => ['at' => 1789990000, 'can' => 'edit_posts']]]];
		$binary = $this->cgiBinary();
		$results = [];
		try
		{
			foreach(['Kernel', 'Wordpress'] as $name)
			{
				rename($this->released('v1.0.3', 'src/Shield/' . $name . '.php', $dir), $dir . DIRECTORY_SEPARATOR . 'v1.0.3' . DIRECTORY_SEPARATOR . $name . '.php');
			}
			foreach(['swap', 'kept'] as $case)
			{
				$store = $dir . DIRECTORY_SEPARATOR . 'store-' . $case;
				mkdir($store, 0700, true);
				Prepend::writeConsent($store, ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => '', 'content' => '', 'plugins' => '',
					'uploads' => [], 'uploads_guard' => true, 'entries' => false, 'proxy_header' => '', 'proxies' => [], 'rest_prefix' => 'wp-json',
					'seal' => Kernel::sealKey($key), 'login_cookie' => '']);
				$given = ['store' => $store, 'key' => $key, 'payload' => $payload, 'pulled' => '', 'kept_back' => [], 'requests' => 1];
				if($case === 'swap')
				{
					$older = $this->stage('pull-owed', $binary, ['released' => $dir . DIRECTORY_SEPARATOR . 'v1.0.3', 'seeded' => true] + $given,
						$dir . DIRECTORY_SEPARATOR . 'older');
					$next = $this->stage('pull-owed', $binary, ['released' => '', 'pulled' => $older['pulled'] ?? null] + $given, $dir . DIRECTORY_SEPARATOR . 'next');
					$results[$case] = [$older, $next];
					continue;
				}
				$results[$case] = $this->stage('pull-owed', $binary, ['released' => '', 'kept_back' => [Adapter::PULLED], 'requests' => 3] + $given,
					$dir . DIRECTORY_SEPARATOR . 'kept');
			}
		}
		finally
		{
			self::clear($dir);
		}
		$named = static fn(mixed $kinds): array => array_map(static fn(string $line): bool => in_array('trial', explode(',', $line), true), (array)$kinds);
		[$older, $next] = $results['swap'];
		
		return ($older['asked'] ?? null) === [0] && ($older['kinds'] ?? null) === [] && ($older['pulled'] ?? null) === ''
			&& ($next['asked'] ?? null) === [1] && $named($next['kinds'] ?? null) === [true] && ($next['pulled'] ?? null) === Plugin::VERSION
			&& ($results['kept']['asked'] ?? null) === [1, 1, 1] && ($results['kept']['pulled'] ?? null) === ''
			&& Adapter::pullsOwnKinds() && Adapter::pullsOwnKinds(stdClass::class) === false;
	}
	
	/**
	 * RULE: a rollback and forward again owes the pull once more: this
	 * version pulled and noted it, the release before wrote the record
	 * again in its own layout, which keeps no revision, and this version
	 * came back with the note naming it still and no APCu copy. The first
	 * request forces the pull, a vouch it writes onto the older record
	 * before its end notwithstanding, as does one that only ends; the
	 * next one, its own record saved again by another vouch, forces none.
	 * Falsify: trust the note alone — the record without trials stays
	 * until the interval; or weigh the record at the request's end only —
	 * the vouch gave it a revision and hid it; or at plugins_loaded only —
	 * a request that judged nothing misses it; or force a pull for any
	 * revision — every request pulls.
	 */
	public function aRollbackAndForwardAgainOwesThePullOnce(): bool
	{
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-route-rollback-' . uniqid();
		$released = $dir . DIRECTORY_SEPARATOR . 'v1.0.3';
		mkdir($released, 0700, true);
		$key = 'stage-key';
		$payload = ['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'stage', 'rules' => [['id' => 62, 'kind' => 'vpatch', 'origin' => 'finding',
			'finding' => '', 'cve' => '', 'mode' => 'block', 'expires_at' => null, 'who' => 'anyone', 'conditions' => [['target' => 'query:action', 'test' => 'equals',
			'value' => 'fx_trial']], 'trial' => ['at' => 1789990000, 'can' => 'edit_posts']]]];
		$binary = $this->cgiBinary();
		$results = [];
		try
		{
			foreach(['Kernel', 'Wordpress'] as $name)
			{
				rename($this->released('v1.0.3', 'src/Shield/' . $name . '.php', $dir), $released . DIRECTORY_SEPARATOR . $name . '.php');
			}
			foreach(['vouched' => 'stage-session', 'ended' => ''] as $case => $who)
			{
				$store = $dir . DIRECTORY_SEPARATOR . 'store-' . $case;
				mkdir($store, 0700, true);
				Prepend::writeConsent($store, ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => '', 'content' => '', 'plugins' => '',
					'uploads' => [], 'uploads_guard' => true, 'entries' => false, 'proxy_header' => '', 'proxies' => [], 'rest_prefix' => 'wp-json',
					'seal' => Kernel::sealKey($key), 'login_cookie' => '']);
				$given = ['store' => $store, 'key' => $key, 'payload' => $payload, 'released' => '', 'kept_back' => [], 'requests' => 1];
				// this version's first pull, noted
				$pulled = $this->stage('pull-owed', $binary, ['pulled' => ''] + $given, $dir . DIRECTORY_SEPARATOR . 'pulled-' . $case);
				// rolled back: the release before pulls the record again and writes it in its own layout
				$rolled = $this->stage('released-record', PHP_BINARY, ['released' => $released, 'payload' => $payload, 'file' => Prepend::rules($store),
					'key' => $key, 'fetched' => 0], $dir . DIRECTORY_SEPARATOR . 'rolled-' . $case);
				// forward again: two pages
				$forward = $this->stage('pull-owed', $binary, ['pulled' => $pulled['pulled'] ?? null, 'requests' => 2, 'who' => $who] + $given,
					$dir . DIRECTORY_SEPARATOR . 'forward-' . $case);
				$results[$case] = [$pulled, $rolled, $forward];
			}
		}
		finally
		{
			self::clear($dir);
		}
		$named = static fn(mixed $kinds): array => array_map(static fn(string $line): bool => in_array('trial', explode(',', $line), true), (array)$kinds);
		$once = static fn(array $run, int $revision): bool => ($run[0]['asked'] ?? null) === [1] && ($run[0]['pulled'] ?? null) === Plugin::VERSION
			&& ($run[0]['revision'] ?? 0) > 0 && is_array($run[1]) && in_array('rules', $run[1], true) && in_array('revision', $run[1], true) === false
			&& ($run[2]['asked'] ?? null) === [1, 1] && $named($run[2]['kinds'] ?? null) === [true] && ($run[2]['pulled'] ?? null) === Plugin::VERSION
			&& ($run[2]['revision'] ?? 0) > $revision;
		
		return count($results) === 2 && $once($results['vouched'], 2) && $once($results['ended'], 0);
	}
	
	/**
	 * RULE: a record without a revision, read while the option or APCu
	 * notes this version's pull, forgets the note in both and forces this
	 * request's pull: the pull stays owed however the request ends, and is
	 * made where the note's write is refused too. Where nothing notes the
	 * pull it is owed already, and nothing is written; a record this
	 * version wrote, one revision on, and a refused key's stand-in forget
	 * nothing. Falsify: clear the option alone — APCu still says pulled;
	 * or force nothing — a site whose option is not written waits the
	 * interval; or read the option alone — a note APCu kept is missed;
	 * or forget beside any record — every request pulls.
	 */
	public function aRecordWithoutARevisionForgetsThePullNotedInBothPlaces(): bool
	{
		if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
		{
			throw new SkipException('APCu is not enabled for this SAPI (apc.enable_cli).');
		}
		$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://codesafe.invalid', 'api_key' => self::KEY,
			'shield_detect' => true, 'shield_enforce' => true];
		$older = Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => [$this->vpatch(81, 'block', [self::evil()])]],
			time(), platforms: [new Wordpress]);
		$version = Plugin::VERSION;
		// the record, the option's writes refused, what the option and APCu note
		$cases = ['older' => [$older, [], $version, $version], 'kept' => [$older, [Adapter::PULLED], $version, $version], 'memo' => [$older, [], '', $version],
			'unnoted' => [$older, [], '', null], 'own' => [$older->after(0), [], $version, $version], 'refused' => [Ruleset::refused(time(), $older->platforms), [], $version, $version]];
		$results = [];
		$store = null;
		foreach($cases as $case => [$ruleset, $keptBack, $option, $kept])
		{
			$GLOBALS['wp']['options']['home'] = 'https://rollback-' . uniqid() . '.invalid';
			$GLOBALS['wp']['options'][Adapter::PULLED] = $option;
			$GLOBALS['wp']['kept_back'] = $keptBack;
			$adapter = new Adapter(new Config(), new Sender(new Config()));
			$this->files[] = $adapter->file();
			$store = $adapter->kernel()->store();
			$memo = $adapter->prefix() . ':' . Adapter::PULLED;
			try
			{
				$store->write($ruleset->toRecord(Kernel::sealKey(self::KEY)));
				if($kept !== null)
				{
					apcu_store($memo, $kept);
				}
				(new ReflectionMethod($adapter, 'forgetRolledBack'))->invoke($adapter);
				$results[$case] = [get_site_option(Adapter::PULLED, ''), apcu_fetch($memo), $store->pullForced()];
			}
			finally
			{
				apcu_delete($memo);
				$store->forcePull(false);
			}
		}
		$GLOBALS['wp']['kept_back'] = [];
		$noted = [$version, $version, false];
		
		return $older->revision === 0 && $store?->hasApcu() === true && $results === ['older' => ['', false, true], 'kept' => [$version, false, true],
			'memo' => ['', false, true], 'unnoted' => ['', false, false], 'own' => $noted, 'refused' => $noted];
	}
	
	/**
	 * RULE: the rollback check reads no record the early stage already read
	 * in this request: where judge() judged by the same file, its record
	 * answers (here one without a revision, beside a file this version
	 * wrote: the pull noted is forgotten); a record judged from another file
	 * answers nothing, and the file is read (this version's: nothing is
	 * forgotten). Falsify: read the file regardless — the first case keeps
	 * the note; take the early record for any file — the second forgets it.
	 */
	public function theRollbackCheckTakesTheRecordTheEarlyStageRead(): bool
	{
		$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://codesafe.invalid', 'api_key' => self::KEY,
			'shield_detect' => true, 'shield_enforce' => true];
		$older = Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => [$this->vpatch(81, 'block', [self::evil()])]],
			time(), platforms: [new Wordpress]);
		$judged = new ReflectionProperty(Prepend::class, 'judged');
		$results = [];
		try
		{
			foreach(['same' => '', 'other' => '.other'] as $case => $suffix)
			{
				$GLOBALS['wp']['options']['home'] = 'https://judged-' . uniqid() . '.invalid';
				$GLOBALS['wp']['options'][Adapter::PULLED] = Plugin::VERSION;
				$adapter = new Adapter(new Config(), new Sender(new Config()));
				$this->files[] = $adapter->file();
				$store = $adapter->kernel()->store();
				$store->write($older->after(0)->toRecord(Kernel::sealKey(self::KEY)));
				$judged->setValue(null, [$store->file . $suffix, $older]);
				(new ReflectionMethod($adapter, 'forgetRolledBack'))->invoke($adapter);
				$results[$case] = get_site_option(Adapter::PULLED, '');
				if(method_exists($store, 'forcePull'))
				{
					$store->forcePull(false);
				}
			}
		}
		finally
		{
			$judged->setValue(null, null);
		}
		
		return $older->revision === 0 && $results === ['same' => '', 'other' => Plugin::VERSION];
	}
	
	/**
	 * RULE: where the store keeps its copy in APCu, a forced pull codesafe
	 * answered is noted there beside the option: with the option's write
	 * refused, the next request forces no pull, and an APCu that forgot it
	 * costs one more. Falsify: note it in the option alone — every request
	 * on such a site forces a pull.
	 */
	public function anAnsweredForcedPullIsKeptInApcuBesideARefusedOption(): bool
	{
		if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
		{
			throw new SkipException('APCu is not enabled for this SAPI (apc.enable_cli).');
		}
		$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://console.invalid', 'api_key' => 'stage-key', 'shield_detect' => true,
			'shield_enforce' => true];
		$GLOBALS['wp']['kept_back'] = [Adapter::PULLED];
		$request = static fn(): Adapter => new Adapter(new Config(), new Sender(new Config()));
		$owed = static fn(Adapter $adapter): bool => (new ReflectionMethod($adapter, 'pullOwed'))->invoke($adapter);
		$adapter = $request();
		$key = $adapter->prefix() . ':' . Adapter::PULLED;
		try
		{
			apcu_delete($key);
			$before = $owed($adapter);
			(new ReflectionMethod($adapter, 'notePulled'))->invoke($adapter, Kernel::PULL_UNCHANGED);
			$after = $owed($request());
			$noted = get_site_option(Adapter::PULLED, '');
			apcu_delete($key);
			$forgotten = $owed($request());
		}
		finally
		{
			apcu_delete($key);
		}
		
		return $adapter->kernel()->store()->hasApcu() && $before === true && $after === false && $noted === '' && $forgotten === true;
	}
	
	/**
	 * RULE: a request that began on the plugin's old files and finds a class
	 * of it gone — an update deleted the old folder before moving the new
	 * one in — still finishes: what the plugin registered before the class
	 * went missing stays, the Shield's hooks among them, the rest (the scan,
	 * the settings page) waits for the next request, and PHP's log says why.
	 * Any other error of the plugin's start is still thrown. Falsify: let
	 * the start throw whatever it meets — the request ends in a fatal error,
	 * a 500; or keep going past any error — a typo's undefined function is
	 * swallowed.
	 */
	public function aClassAnUpdateTookAwayEndsNoRequest(): bool
	{
		$answer = $this->stage('missing-class', PHP_BINARY, ['missing' => 'Database']);
		$hooked = is_array($answer['hooked'] ?? null) ? $answer['hooked'] : [];
		
		return ($answer['finished'] ?? false) === true && $answer['booted'] === true
			&& in_array('admin_post_' . Adapter::ACTION_STEP_BACK, $hooked, true) && in_array('admin_menu', $hooked, true) === false
			&& in_array('admin_post_ovos_codesafe_scan', $hooked, true) === false
			&& str_contains((string)$answer['log'], 'ovos codesafe: Class "Ovos\Codesafe\Database" not found: its file went away under this request')
			&& Plugin::lostClass(new Error('Class "Ovos\Codesafe\Database" not found'))
			&& Plugin::lostClass(new Error('Call to undefined function Ovos\Codesafe\wp_missing()')) === false
			&& Plugin::lostClass(new Error('Class "Other\Database" not found')) === false;
	}
	
	/**
	 * RULE: a class of the plugin that goes after the plugin started — an
	 * update removed its folder under a request — ends only the callback
	 * that loads it, the rest of the request goes on: a filter hands on the
	 * value it was given, the hello's shutdown function returns, and PHP's
	 * log holds one line for the request; every callback the plugin handed
	 * WordPress at its start is guarded so, but the update's download
	 * filter and the notice of a class missed again, which loads none; a
	 * class missed the first time is told by no notice. Falsify: guard the
	 * start alone — the hello's shutdown function
	 * ends the request in a fatal error; let a guarded filter return nothing
	 * — the update check loses the answer it was handed; log every callback
	 * that meets it — one line per hook; or guard the download filter.
	 */
	public function aClassAnUpdateTookAwayLaterEndsOnlyItsCallback(): bool
	{
		$answer = $this->stage('lost-later', $this->cgiBinary());
		$log = (string)($answer['log'] ?? '');
		
		return ($answer['finished'] ?? false) === true && $answer['booted'] === true && $answer['filtered'] === 'kept'
			&& substr_count($log, 'ovos codesafe: Class "Ovos\Codesafe\Clock" not found: its file went away under this request') === 1
			&& str_contains($log, 'Fatal') === false && $answer['unguarded'] === ['admin_notices', 'network_admin_notices', 'upgrader_pre_download']
			&& $answer['notice'] === '';
	}
	
	/**
	 * RULE: a pull that fails because the kernel cannot load its pull side
	 * (Kernel::pairFault() not '') keeps PULL_SIDE as a missed class, which
	 * the admin pages name once it is missed minutes apart; a failed pull
	 * with the pull side there, and a kernel without pairFault(), keep
	 * nothing. The notice names src/Shield/Kernel-pull.php and what its
	 * absence costs; a kernel that pairs again, or one without paired(),
	 * forgets the record. Kernels stubbed with the two methods, in processes
	 * of their own. Falsify: keep it at any failed pull — a console down
	 * reads as a missing file; ask class_exists() of the pull side — the
	 * record is forgotten at once and never told.
	 */
	public function aPullSideTheKernelCannotLoadIsToldToInstallThePluginAgain(): bool
	{
		$cases = [];
		foreach(['missing' => 'Kernel-pull.php is missing', 'paired' => '', 'older' => null] as $case => $fault)
		{
			$cases[$case] = $this->stage('pull-side', $this->cgiBinary(), ['fault' => $fault]);
		}
		$t = 1_800_000_000;
		$again = ['class' => Plugin::PULL_SIDE, 'at' => $t, 'again' => $t + Plugin::LOST_AGAIN];
		$told = [];
		foreach(['unpaired', 'paired', 'bare'] as $kernel)
		{
			$told[$kernel] = $this->stage('lost-notice', given: ['kernel' => $kernel, 'requests' => [['record' => $again]]])['answers'][0] ?? null;
		}
		$notice = '<div class="notice notice-error"><p>ovos codesafe is missing src/Shield/Kernel-pull.php, or holds one of another version, on requests '
			. 'minutes apart: the Shield pulls no rules, and rules kept from an earlier version judge in a reduced way. Install the plugin again.</p></div>';
		
		return $cases['missing'] === ['pulled' => 1, 'kept' => Plugin::PULL_SIDE, 'pairs' => true]
			&& $cases['paired'] === ['pulled' => 1, 'kept' => null, 'pairs' => true]
			&& $cases['older'] === ['pulled' => 1, 'kept' => null, 'pairs' => false]
			&& $told === ['unpaired' => [$notice, $again], 'paired' => ['', null], 'bare' => ['', null]];
	}
	
	/**
	 * RULE: an admin page asks the database nothing for a missed class where
	 * none was kept: the record is written among the autoloaded options and
	 * looked for there, and only a record kept is read. Falsify: read it by
	 * get_option() on every page — a missing option is a query on each.
	 */
	public function anAdminPageWithoutAMissedClassReadsNothingForIt(): bool
	{
		$none = $this->stage('lost-notice', given: ['reads' => true, 'requests' => [[], []]]);
		$kept = $this->stage('lost-notice', given: ['reads' => true, 'requests' => [['record' => ['class' => 'Ovos\Codesafe\Gone', 'at' => 1, 'again' => 2]]]]);
		
		return ($none['reads'] ?? null) === 0 && ($kept['reads'] ?? 0) > 0;
	}
	
	/**
	 * RULE: a class of the plugin missed on requests LOST_AGAIN or more
	 * apart is no update in progress: the admin pages tell a user who may
	 * switch plugins off its name and to install the plugin again, for as
	 * long as it is missing; each request still logs one line, however many
	 * of its callbacks meet it. Missed once, or again within the minutes an
	 * update takes, nothing is told; a miss a day old that never repeated
	 * starts over, as does one kept ahead of the clock or of another class;
	 * a class found again is forgotten; a user who may not switch plugins
	 * off reads nothing; a stored name that is no class of the plugin is
	 * never shown; uninstall removes the record. The whole plugin, booted as
	 * an admin page after Clock was first missed ten minutes before, says
	 * it on that page. Falsify: tell the first miss — every update shows it
	 * for a moment; never tell — a folder missing a file stays unsaid; or
	 * keep the record once the class is back — the notice outlives the
	 * reinstall.
	 */
	public function aClassMissedMinutesApartIsToldToInstallThePluginAgain(): bool
	{
		$t = 1_800_000_000;
		$gone = 'Ovos\Codesafe\Gone';
		$first = ['class' => $gone, 'at' => $t];
		$again = $first + ['again' => $t + Plugin::LOST_AGAIN];
		$answer = $this->stage('lost-notice', given: ['requests' => [
			['class' => $gone, 'now' => $t],
			['class' => $gone, 'now' => $t + Plugin::LOST_AGAIN - 1],
			['class' => $gone, 'now' => $t + Plugin::LOST_AGAIN],
			['class' => $gone, 'now' => $t + 3 * Plugin::LOST_FORGET],
			['caps' => ['edit_posts']],
			['record' => $first, 'class' => $gone, 'now' => $t + Plugin::LOST_FORGET],
			['record' => ['class' => $gone, 'at' => $t + 1000], 'class' => $gone, 'now' => $t],
			['record' => $again, 'class' => 'Ovos\Codesafe\Other', 'now' => $t + 500],
			// the file is back: the class loads
			['record' => ['class' => 'Ovos\Codesafe\Clock', 'at' => $t, 'again' => $t + 400]],
			['record' => ['class' => 'Ovos\Codesafe\<b>Gone</b>', 'at' => $t, 'again' => $t + 400]],
		]]);
		$notice = '<div class="notice notice-error"><p>ovos codesafe is missing the file of Ovos\Codesafe\Gone, on requests minutes apart: no update is '
			. 'replacing it. Install the plugin again; until then what needs that file does not run.</p></div>';
		$booted = $this->stage('lost-later', $this->cgiBinary(), ['missed' => 600]);
		
		return $answer === ['answers' => [
				['', $first],
				['', $first],
				[$notice, $again],
				[$notice, $again],
				['', $again],
				['', ['class' => $gone, 'at' => $t + Plugin::LOST_FORGET]],
				['', $first],
				['', ['class' => 'Ovos\Codesafe\Other', 'at' => $t + 500]],
				['', null],
				['', ['class' => 'Ovos\Codesafe\<b>Gone</b>', 'at' => $t, 'again' => $t + 400]],
			], 'lines' => 7]
			&& in_array(Plugin::OPTION_LOST, Lifecycle::OPTIONS, true)
			&& str_contains((string)($booted['notice'] ?? ''), 'ovos codesafe is missing the file of Ovos\Codesafe\Clock, on requests minutes apart')
			&& substr_count((string)($booted['log'] ?? ''), 'its file went away under this request') === 1;
	}
	
	/**
	 * RULE: the update working directories' guard reads what it needs from
	 * other classes when the plugin starts: once an update replaced the
	 * plugin's folder, a later package of the run still finds upgrade/ and
	 * upgrade-temp-backup/ closed, the filter's value handed back. Falsify:
	 * read Scan or Prepend when the package unzips — the class is gone, and
	 * the directories stay open for the rest of the run.
	 */
	public function theUpgradeGuardClosesTheDirectoriesAfterItsClassesWent(): bool
	{
		$answer = $this->stage('upgrade-lost');
		
		return $answer === ['handed' => null, 'closed' => [true, true], 'gone' => [false, false]];
	}
	
	/**
	 * RULE: an update that copies the plugin's files one by one — in
	 * alphabetical order, as an FTP client does, or the reverse — leaves no
	 * moment at which a request ends in a fatal error: at every point of
	 * either order, 1.0.3's files beside this tree's, Guard.php missing
	 * until its turn, the plugin boots as a connected site's admin page and
	 * its shutdown runs. No file builds a Guard but through its class's
	 * behindGuard(), which hands the callback on bare while Guard's file is
	 * missing. Falsify: build a Guard directly in a registering file —
	 * 1.0.3's Plugin, booting this tree's Connect before Guard.php arrived,
	 * ends the request in "Class Guard not found", and the scan names it.
	 */
	public function anUpdateCopyingFileByFileEndsNoRequest(): bool
	{
		$older = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-route-mixed-' . uniqid();
		$failed = [];
		try
		{
			$released = $this->releasedTree('v1.0.3', ['src', 'ovos-codesafe.php'], $older);
			$tree = ['ovos-codesafe.php'];
			$built = [];
			foreach(self::sources(dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src') as $path)
			{
				$tree[] = 'src/' . $path;
				$code = (string)file_get_contents(dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . $path);
				// a Guard built anywhere but in the one line of behindGuard()
				$direct = preg_match_all('~new\s+\\\\?(?:Ovos\\\\Codesafe\\\\)?Guard\s*\(~', $code)
					- substr_count($code, 'return class_exists(Guard::class) ? new Guard($callback) : $callback;');
				if($direct !== 0 && $path !== 'Guard.php')
				{
					$built[] = $path;
				}
			}
			$files = array_values(array_unique([...$released, ...$tree]));
			sort($files);
			foreach(['forward' => $files, 'reverse' => array_reverse($files)] as $order => $copied)
			{
				for($done = 0; $done <= count($copied); $done++)
				{
					$answer = $this->stage('mixed-boot', PHP_BINARY, ['older' => $older, 'files' => $files, 'newer' => array_slice($copied, 0, $done)]);
					$log = (string)($answer['log'] ?? '');
					if(($answer['finished'] ?? false) !== true || ($answer['booted'] ?? false) !== true || str_contains($log, 'Fatal'))
					{
						$failed[] = $order . ' after ' . ($copied[$done - 1] ?? 'none') . ': ' . $log;
					}
				}
			}
		}
		finally
		{
			self::clear($older);
		}
		
		return $failed === [] && $built === [] && in_array('src/Guard.php', $released, true) === false && in_array('src/Guard.php', $tree, true)
			&& in_array('src/Connect.php', $released, true);
	}
	
	/**
	 * RULE: a Guard hands its callback the arguments WordPress gives it and
	 * hands back what it returns; an error naming a class of the plugin that
	 * PHP cannot find ends the callback with one line in PHP's log for the
	 * request, a filter handing on its first argument, an action nothing;
	 * any other error, and an exception whatever it says, is thrown as it
	 * came. Falsify: catch every error — a typo's undefined function goes
	 * unseen; or hand back nothing — a filter empties the value it was
	 * handed.
	 */
	public function aGuardEndsOnlyACallbackThatMissesAClassOfThePlugin(): bool
	{
		$log = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-guard-' . uniqid() . '.log';
		$before = ini_set('error_log', $log);
		$told = new ReflectionProperty(Plugin::class, 'lost');
		$told->setValue(null, false);
		$lost = static fn(): never => throw new Error('Class "Ovos\Codesafe\Clock" not found');
		try
		{
			$passed = (new Guard(static fn(string $value, int $count): string => $value . $count))('kept', 2);
			$filtered = (new Guard($lost))('value', 'other');
			$acted = (new Guard($lost))();
			$thrown = [];
			foreach([new Error('Call to undefined function Ovos\Codesafe\wp_missing()'), new Error('Class "Other\Clock" not found'),
				new RuntimeException('Class "Ovos\Codesafe\Clock" not found')] as $error)
			{
				try
				{
					(new Guard(static fn(): never => throw $error))();
					$thrown[] = false;
				}
				catch(Throwable $caught)
				{
					$thrown[] = $caught === $error;
				}
			}
			$logged = is_file($log) ? (string)file_get_contents($log) : '';
		}
		finally
		{
			ini_set('error_log', $before === false ? '' : $before);
			$told->setValue(null, false);
			if(is_file($log))
			{
				unlink($log);
			}
		}
		
		return $passed === 'kept2' && $filtered === 'value' && $acted === null && $thrown === [true, true, true]
			&& substr_count($logged, 'ovos codesafe: Class "Ovos\Codesafe\Clock" not found: its file went away under this request') === 1;
	}
	
	/**
	 * RULE: every add_action(), add_filter(), add_options_page() and
	 * register_shutdown_function() in the plugin's code hands WordPress or
	 * PHP its callback in a Guard, through its class's behindGuard(), those
	 * it makes only later in a request too (a REST request held, the early
	 * stage's fields synced at init, a deactivation's end) — but the
	 * update's download filter, which must fail rather than let WordPress
	 * fetch the package unverified, the missing-class notice, which must
	 * show where the Guard's own file is the one gone, the early stage's own
	 * (Prepend), which runs before the plugin and keeps each step in a try
	 * of its own, and the one shutdown function of its files part
	 * (PrependFiles::replacedAtEnd()), whose work stands in a try of its own:
	 * that callback is left out, not its file. A callback over several lines
	 * is named by its first. Falsify: hand one callback bare, in
	 * PrependFiles too — a class an update took away ends that request in a
	 * fatal error.
	 */
	public function everyCallbackThePluginHandsWordPressIsGuarded(): bool
	{
		$src = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR;
		$bare = [];
		$calls = 0;
		foreach([...glob($src . '*.php'), ...glob($src . 'Shield' . DIRECTORY_SEPARATOR . '*.php')] as $file)
		{
			if(in_array(basename($file), ['Prepend.php', 'Kernel.php'], true))
			{
				continue;
			}
			$tokens = token_get_all((string)file_get_contents($file));
			foreach($tokens as $at => $token)
			{
				// a call by name: never the name in a `use function` line or a method of that name
				if(is_array($token) === false || $token[0] !== T_STRING
					|| in_array($token[1], ['add_action', 'add_filter', 'add_options_page', 'register_shutdown_function'], true) === false
					|| ($tokens[$at + 1] ?? null) !== '(' || self::before($tokens, $at) === T_FUNCTION)
				{
					continue;
				}
				// the call's text up to its closing bracket
				$depth = 0;
				$text = '';
				for($next = $at + 1; $next < count($tokens); $next++)
				{
					$piece = is_array($tokens[$next]) ? $tokens[$next][1] : $tokens[$next];
					$text .= $piece;
					$depth += match($piece)
					{
						'(' => 1,
						')' => -1,
						default => 0,
					};
					if($depth === 0)
					{
						break;
					}
				}
				$calls++;
				if(str_contains($text, 'self::behindGuard(') === false)
				{
					$bare[] = basename($file) . ' ' . explode("\n", $text, 2)[0];
				}
			}
		}
		
		return $calls > 60 && $bare === ["Plugin.php ('admin_notices', [self::class, 'lostNotice'])",
			"Plugin.php ('network_admin_notices', [self::class, 'lostNotice'])",
			"Updater.php ('upgrader_pre_download', [\$this, 'download'], 10, 4)",
			"PrependFiles.php (static function() use (\$key): void"];
	}
	
	/** the kind of the token before $at that is no white space or comment: T_FUNCTION before a name declared; 0 for a character */
	protected static function before(
		array $tokens,
		int $at,
	): int
	{
		for($back = $at - 1; $back >= 0; $back--)
		{
			if(is_array($tokens[$back]) && in_array($tokens[$back][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true))
			{
				continue;
			}
			
			return is_array($tokens[$back]) ? $tokens[$back][0] : 0;
		}
		
		return 0;
	}
	
	/** a value a test's vpatch reads as the exploit */
	protected static function evil(): array
	{
		return ['target' => 'body:x', 'test' => 'contains', 'value' => 'evil'];
	}
	
	/** the caller WordPress runs a request as when no one is signed in */
	protected static function anonymous(): array
	{
		return ['authed' => false, 'user' => '', 'can' => static fn(string $capability): bool => false, 'nonce' => null, 'known' => true];
	}
	
	/** whether a hook's answer is the Shield's REST refusal: 403, its own code */
	protected static function refused(
		mixed $response,
	): bool
	{
		return $response instanceof WP_Error && $response->code === Adapter::ROUTE_ERROR && ($response->data['status'] ?? null) === 403;
	}
	
	/** a stage's answer with its keys in one order, so a strict comparison weighs its values alone */
	protected static function sorted(
		array $answer,
	): array
	{
		ksort($answer);
		
		return $answer;
	}
	
	/** the request's server parameters as plugins_loaded reads them */
	protected function server(
		string $method,
		string $uri,
		array $extra = [],
	): array
	{
		return $extra + ['REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri, 'HTTP_USER_AGENT' => 'fx-route/1.0', 'REMOTE_ADDR' => self::IP];
	}
	
	/** a REST request as WordPress hands rest_request_before_callbacks one: the method dispatched and the route its server matched */
	protected function route(
		string $method,
		string $route,
		array $form = [],
		array $headers = [],
		string $body = '',
		array $query = [],
	): WP_REST_Request
	{
		return new WP_REST_Request($method, $route, $query, $form, $headers, $body);
	}
	
	/** a vpatch as the door serves one */
	protected function vpatch(
		int $id,
		string $mode,
		array $conditions,
		string $who = 'anyone',
	): array
	{
		return ['id' => $id, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => $mode, 'expires_at' => null,
			'who' => $who, 'conditions' => $conditions];
	}
	
	/** a store holding these rules sealed under the key, counting in APCu under a prefix of its own */
	protected function store(
		array $rules,
	): Store
	{
		$store = new Store($this->dir . DIRECTORY_SEPARATOR . 'shield-' . uniqid() . '.json', 'shield-route-' . uniqid());
		$store->write(Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => $rules], time(),
			platforms: [new Wordpress])->toRecord(Kernel::sealKey(self::KEY)));
		
		return $store;
	}
	
	/**
	 * An adapter judging with the store's rules, its kernel's reports
	 * recorded into $reports; every switch on unless $config says otherwise,
	 * and the Sender $sender where given
	 */
	protected function adapter(
		array &$reports,
		Store $store,
		?Config $config = null,
		?Sender $sender = null,
	): Adapter
	{
		$kernel = new Kernel('', '', $store,
			static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''],
			static function(string $kind, string $message, array $extra) use (&$reports): void
			{
				// what the hold says of a request is Tests\ShieldHold's
				if($kind === Hold::KIND)
				{
					return;
				}
				$reports[] = [$kind, $message, $extra];
			}, sealKey: Kernel::sealKey(self::KEY), platforms: [new Wordpress]);
		
		return new Adapter($config ?? $this->config(), $sender ?? new Sender(new Config), $kernel);
	}
	
	/**
	 * The plugin's switch, its URL and key, and the site owner's three, as
	 * given; each a public property a test may turn while a request runs
	 */
	protected function config(
		bool $enabled = true,
		string $url = 'https://codesafe.invalid',
		string $key = self::KEY,
		bool $detect = true,
		bool $enforce = true,
		bool $kill = false,
	): Config
	{
		return new class($enabled, $url, $key, $detect, $enforce, $kill) extends Config
		{
			public function __construct(
				public bool $switchedOn,
				public string $at,
				public string $key,
				public bool $detects,
				public bool $enforces,
				public bool $killed,
			)
			{
			}
			
			public function enabled(): bool
			{
				return $this->switchedOn;
			}
			
			public function url(): string
			{
				return $this->at;
			}
			
			public function apiKey(): string
			{
				return $this->key;
			}
			
			public function shieldDetect(): bool
			{
				return $this->detects;
			}
			
			public function shieldEnforce(): bool
			{
				return $this->enforces;
			}
			
			public function shieldKill(): bool
			{
				return $this->killed;
			}
		};
	}
	
	/** a Sender that keeps what it is handed, as [kind, extra], in `said` */
	protected function recorder(): Sender
	{
		return new class extends Sender
		{
			/** @var list<array{0: string, 1: array}> */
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
				// what the hold says of a request is Tests\ShieldHold's
				if($kind === Hold::KIND)
				{
					return;
				}
				$this->said[] = [$kind, $extra];
			}
		};
	}
	
	/**
	 * What WordPress's respond_to_request() makes of a hook's answer: a
	 * WP_Error as error_to_response() turns it into a response, its status
	 * from its data; the route it matched set on it
	 */
	protected function answered(
		mixed $result,
		string $route,
	): WP_REST_Response
	{
		$response = $result instanceof WP_Error
			? new WP_REST_Response(['code' => $result->code, 'message' => $result->message, 'data' => $result->data], (int)($result->data['status'] ?? 500))
			: ($result instanceof WP_REST_Response ? $result : new WP_REST_Response($result));
		$response->set_matched_route($route);
		
		return $response;
	}
	
	/**
	 * tests/files/adapter-stage.file.php in a process of its own ($binary:
	 * PHP_BINARY, or php-cgi where judge() must run) in mode $mode, with the
	 * fields $given adds, its output decoded. Its scratch directory is its
	 * own and removed after it, or $dir, which the caller keeps and removes
	 */
	protected function stage(
		string $mode,
		string $binary = PHP_BINARY,
		array $given = [],
		?string $dir = null,
	): mixed
	{
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'adapter-stage.file.php';
		$kept = $dir !== null;
		$dir ??= sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-route-stage-' . uniqid();
		if(is_dir($dir) === false)
		{
			mkdir($dir, 0700, true);
		}
		$cgi = str_contains(basename($binary), 'cgi');
		$environment = ['OVOS_ADAPTER_STAGE' => (string)json_encode(['mode' => $mode, 'dir' => $dir] + $given)]
			+ ($cgi ? ['GATEWAY_INTERFACE' => 'CGI/1.1', 'SCRIPT_FILENAME' => $file, 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/x.php'] : []);
		// Windows' own libraries need it in any process
		if(getenv('SYSTEMROOT') !== false)
		{
			$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
		}
		$command = $cgi ? [$binary, '-n', '-d', 'cgi.force_redirect=0'] : [$binary, '-d', 'opcache.enable_cli=0', $file];
		$output = '';
		// stdin from the null device: php-cgi takes an inherited pipe for a FastCGI server and answers nothing
		$process = proc_open($command, [0 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $dir, $environment);
		if(is_resource($process))
		{
			$output = (string)stream_get_contents($pipes[1]) . (string)stream_get_contents($pipes[2]);
			fclose($pipes[1]);
			fclose($pipes[2]);
			proc_close($process);
		}
		if($kept === false)
		{
			self::clear($dir);
		}
		
		return json_decode($cgi ? (explode("\r\n\r\n", $output, 2)[1] ?? '') : $output, true);
	}
	
	/**
	 * tests/files/caller-stage.file.php under php-cgi, as WordPress's
	 * xmlrpc.php runs: $body the call on stdin, $given its mode, rules and
	 * threat section; its output decoded. The test is skipped without php-cgi
	 */
	protected function callerStage(
		array $given,
		string $body,
	): mixed
	{
		$binary = $this->cgiBinary();
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'caller-stage.file.php';
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-caller-stage-' . uniqid();
		mkdir($dir, 0700, true);
		$environment = ['OVOS_CALLER_STAGE' => (string)json_encode(['dir' => $dir] + $given), 'GATEWAY_INTERFACE' => 'CGI/1.1', 'SCRIPT_FILENAME' => $file,
			'REQUEST_METHOD' => 'POST', 'REQUEST_URI' => $given['uri'] ?? '/xmlrpc.php', 'QUERY_STRING' => (string)parse_url($given['uri'] ?? '', PHP_URL_QUERY),
			'CONTENT_TYPE' => 'text/xml', 'CONTENT_LENGTH' => (string)strlen($body),
			'REMOTE_ADDR' => self::IP, 'HTTP_USER_AGENT' => 'fx-xmlrpc/1.0'] + (isset($given['authorization']) ? ['HTTP_AUTHORIZATION' => $given['authorization']] : []);
		// Windows' own libraries need it in any process
		if(getenv('SYSTEMROOT') !== false)
		{
			$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
		}
		$output = '';
		$process = proc_open([$binary, '-n', '-d', 'cgi.force_redirect=0'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $dir, $environment);
		if(is_resource($process))
		{
			fwrite($pipes[0], $body);
			fclose($pipes[0]);
			$output = (string)stream_get_contents($pipes[1]) . (string)stream_get_contents($pipes[2]);
			fclose($pipes[1]);
			fclose($pipes[2]);
			proc_close($process);
		}
		self::clear($dir);
		
		return json_decode(explode("\r\n\r\n", $output, 2)[1] ?? '', true);
	}
	
	/** a scratch directory removed with everything in it */
	protected static function clear(
		string $dir,
	): void
	{
		// a test that skipped before making it (no release tags in the checkout) leaves nothing to clear
		if(is_dir($dir) === false)
		{
			return;
		}
		
		foreach(array_diff((array)scandir($dir), ['.', '..']) as $name)
		{
			$path = $dir . DIRECTORY_SEPARATOR . $name;
			if(is_dir($path))
			{
				self::clear($path);
			}
			else
			{
				unlink($path);
			}
		}
		rmdir($dir);
	}
	
	/**
	 * A file of one of the plugin's released versions, as its git tag holds
	 * it, written under $dir; the test is skipped where git or the tag is not
	 * there (a shallow checkout)
	 */
	/**
	 * The files below $paths at $tag, read from git into $dir at their own
	 * paths; their paths, with forward slashes. The test is skipped without
	 * git or the tag
	 *
	 * @param list<string> $paths
	 * @return list<string>
	 */
	protected function releasedTree(
		string $tag,
		array $paths,
		string $dir,
	): array
	{
		$listed = '';
		try
		{
			$process = proc_open(['git', '-C', dirname(__DIR__), 'ls-tree', '-r', '--name-only', $tag, '--', ...$paths], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
				$pipes);
		}
		catch(Throwable)
		{
			throw new SkipException('No git to list ' . $tag . ' with.');
		}
		if(is_resource($process))
		{
			$listed = (string)stream_get_contents($pipes[1]);
			stream_get_contents($pipes[2]);
			fclose($pipes[1]);
			fclose($pipes[2]);
			proc_close($process);
		}
		$files = array_values(array_filter(explode("\n", str_replace("\r", '', $listed)), static fn(string $line): bool => $line !== ''));
		if($files === [])
		{
			throw new SkipException('No ' . $tag . ' in this checkout.');
		}
		foreach($files as $file)
		{
			$to = $dir . DIRECTORY_SEPARATOR . $file;
			if(is_dir(dirname($to)) === false)
			{
				mkdir(dirname($to), 0700, true);
			}
			rename($this->released($tag, $file, $dir), $to);
		}
		
		return $files;
	}
	
	/**
	 * The PHP files below $dir, as paths relative to it with forward slashes
	 *
	 * @return list<string>
	 */
	protected static function sources(
		string $dir,
		string $prefix = '',
	): array
	{
		$found = [];
		foreach(array_diff(scandir($dir) ?: [], ['.', '..']) as $name)
		{
			if(is_dir($dir . DIRECTORY_SEPARATOR . $name))
			{
				$found = [...$found, ...self::sources($dir . DIRECTORY_SEPARATOR . $name, $prefix . $name . '/')];
			}
			elseif(str_ends_with($name, '.php'))
			{
				$found[] = $prefix . $name;
			}
		}
		
		return $found;
	}
	
	protected function released(
		string $tag,
		string $file,
		string $dir,
	): string
	{
		$path = $dir . DIRECTORY_SEPARATOR . str_replace('.', '-', $tag) . '-' . basename($file);
		try
		{
			$process = proc_open(['git', '-C', dirname(__DIR__), 'show', $tag . ':' . $file], [1 => ['file', $path, 'w'], 2 => ['pipe', 'w']], $pipes);
		}
		catch(Throwable)
		{
			// no git on this box: PHP throws where it cannot start the command
			throw new SkipException('No git to read ' . $tag . ':' . $file . ' with.');
		}
		$status = 1;
		if(is_resource($process))
		{
			stream_get_contents($pipes[2]);
			fclose($pipes[2]);
			$status = proc_close($process);
		}
		if($status !== 0 || is_file($path) === false || filesize($path) === 0)
		{
			throw new SkipException('No ' . $tag . ':' . $file . ' in this checkout.');
		}
		
		return $path;
	}
	
	/** php-cgi beside this PHP, the SAPI a site's plugins_loaded runs in; the test is skipped without one */
	protected function cgiBinary(): string
	{
		$dir = dirname(PHP_BINARY);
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
	 * What the store counted since the last call, by rule — the minute the
	 * tally ran in, and the one either side should the clock turn
	 *
	 * @return array<int, array{observe: int, block: int, entry: int, match: int, authed: int, spared: int}>
	 */
	protected function taken(
		Store $store,
	): array
	{
		$minute = intdiv(time(), 60);
		$hits = [];
		foreach([$minute - 1, $minute, $minute + 1] as $at)
		{
			foreach($store->takeHits($at) as $id => $counts)
			{
				foreach($counts as $outcome => $count)
				{
					$hits[$id][$outcome] = ($hits[$id][$outcome] ?? 0) + $count;
				}
			}
		}
		ksort($hits);
		
		return $hits;
	}
	
	/**
	 * each report as its kind and its rule
	 *
	 * @return list<array{0: string, 1: int}>
	 */
	protected function reported(
		array $reports,
	): array
	{
		return array_map(static fn(array $report): array => [$report[0], (int)$report[2]['rule']], $reports);
	}
	
	/** one rule's counts as the store hands them back, every outcome present */
	protected function counts(
		int $observe = 0,
		int $block = 0,
		int $entry = 0,
		int $match = 0,
		int $authed = 0,
		int $spared = 0,
		int $unread = 0,
	): array
	{
		return [
			'observe' => $observe,
			'block' => $block,
			'entry' => $entry,
			'match' => $match,
			'authed' => $authed,
			'spared' => $spared,
			'unread' => $unread,
		];
	}
	
	/** rule 0's counts for one request the counting ran on: its entry, and its spared, which the store copies off the entry to say the kernel counts spared requests (Store::takeHits()) */
	protected function heartbeat(): array
	{
		return $this->counts(entry: 1, spared: 1);
	}
}

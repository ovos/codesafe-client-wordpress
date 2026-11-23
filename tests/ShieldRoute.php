<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Codesafe\Shield\Wordpress;
use Ovos\Test;
use Ovos\Test\Internal;
use RuntimeException;
use WP_Error;
use WP_REST_Request;

use function array_map;
use function count;
use function in_array;
use function intdiv;
use function is_dir;
use function is_file;
use function json_encode;
use function ksort;
use function mkdir;
use function rmdir;
use function scandir;
use function str_contains;
use function sys_get_temp_dir;
use function time;
use function uniqid;
use function unlink;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;
use const PHP_INT_MAX;
use const PHP_INT_MIN;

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
		
		return $early === [[[Verdict::KIND_OBSERVE, 51]], [0 => $this->counts(entry: 1), 51 => $this->counts(observe: 1, entry: 1, match: 1)]]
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
	 * it — Kernel::routed() and the module's OPTION_ROUTE — another plugin's
	 * older copy loaded first leaving the URL reading alone, which the
	 * settings line then says; and only for a request plugins_loaded judged.
	 * Falsify: drop the gate — beside a module that ignores the option the
	 * hook judges the dispatch's URI as a route, and beside an older kernel
	 * it throws on every REST request.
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
		$reports = [];
		$adapter = $this->adapter($reports, $this->store([$this->vpatch(72, 'block', [['target' => 'rest', 'test' => 'equals', 'value' => '/fx/v1/save'], self::evil()])]));
		
		return Adapter::routeReady() && Adapter::routeReady(Kernel::class, Wordpress::class)
			&& Adapter::routeReady($olderKernel::class, Wordpress::class) === false
			&& Adapter::routeReady(Kernel::class, $olderModule::class) === false
			&& Adapter::routeLine(true) === '' && str_contains(Adapter::routeLine(false), 'URL alone')
			// plugins_loaded judged nothing: no request to read the dispatch against
			&& $adapter->judgeRoute('kept', ['methods' => ['POST' => true]], $this->route('POST', '/fx/v1/save', ['x' => 'evil'])) === 'kept';
	}
	
	/**
	 * RULE: the adapter hooks rest_request_before_callbacks twice, its
	 * judgement first of all callbacks and its refusal's keeper last, each
	 * handed the response, the handler and the request. Falsify: hook the
	 * judgement at the default priority — a plugin's callback before it sees
	 * the request first, and one that answers a response skips the Shield.
	 */
	public function theHandlerHooksAreRegistered(): bool
	{
		$reports = [];
		$adapter = $this->adapter($reports, $this->store([]));
		$adapter->register();
		$hooked = $GLOBALS['wp']['hooked'];
		
		return in_array(['rest_request_before_callbacks', [$adapter, 'judgeRoute'], PHP_INT_MIN, 3], $hooked, true)
			&& in_array(['rest_request_before_callbacks', [$adapter, 'holdRoute'], PHP_INT_MAX, 3], $hooked, true);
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
	
	/** an adapter judging with the store's rules, blocking on, its kernel's reports recorded into $reports */
	protected function adapter(
		array &$reports,
		Store $store,
	): Adapter
	{
		$kernel = new Kernel('', '', $store,
			static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''],
			static function(string $kind, string $message, array $extra) use (&$reports): void
			{
				$reports[] = [$kind, $message, $extra];
			}, sealKey: Kernel::sealKey(self::KEY), platforms: [new Wordpress]);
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
				return 'https://codesafe.invalid';
			}
			
			public function apiKey(): string
			{
				return ShieldRoute::KEY;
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
		
		return new Adapter($config, new Sender(new Config), $kernel);
	}
	
	/**
	 * What the store counted since the last call, by rule — the minute the
	 * tally ran in, and the one either side should the clock turn
	 *
	 * @return array<int, array{observe: int, block: int, entry: int, match: int, authed: int}>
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
	): array
	{
		return ['observe' => $observe, 'block' => $block, 'entry' => $entry, 'match' => $match, 'authed' => $authed];
	}
}

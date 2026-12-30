<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Rollup;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Sensors;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Test;
use Ovos\Test\Internal;
use RuntimeException;

use function add_action;
use function array_flip;
use function array_intersect_key;
use function array_key_exists;
use function count;
use function gethostname;
use function gmdate;
use function http_response_code;
use function str_contains;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress-extra.file.php';

/**
 * Sender::reportRefusal and the site's word on how much one matters (codesafe
 * docs/plans/sender-security-priority.md): codesafe stores a security event at
 * its kind's default unless the sender names a MORE severe priority, so the
 * plugin sends the one it is given, clamped to 0-7, and INFO without one —
 * below every kind's default, so codesafe applies the default.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class SenderRefusal extends Test
{
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
	}
	
	/** a sender with security events on whose queue the test can read */
	protected function sender(): object
	{
		$config = new class extends Config
		{
			public function securityEvents(): bool
			{
				return true;
			}
			
			public function shieldDetect(): bool
			{
				return true;
			}
		};
		
		return new class($config) extends Sender
		{
			public function queued(): array
			{
				return $this->queue;
			}
			
			/** one payload as the flush sends it, over a base the test names */
			public function decorated(
				array $payload,
				array $base,
			): array
			{
				return $this->decorate($payload, ['type' => 'http', 'entry' => 'web', 'context' => $base]);
			}
		};
	}
	
	/**
	 * A connected sender on buildContext()'s web branch that keeps every
	 * context it builds and every batch it sends. Given a route name, its
	 * rollup names every request so and keeps the statuses it was asked at;
	 * without one, the plugin's own Rollup names the request
	 */
	protected function webSender(
		?string $routeName = null,
	): object
	{
		$GLOBALS['wp']['options'][Config::OPTION] = [
			'enabled' => true,
			'url' => 'https://console.example.test',
			'api_key' => 'key0000000000000000000000000000000000000',
			'security_events' => true,
		] + Config::DEFAULTS;
		
		return new class(new Config, $routeName) extends Sender
		{
			/** @var list<array{type: string, entry: string, context: array}> */
			public array $built = [];
			
			/** @var list<string> */
			public array $sent = [];
			
			/** naming the route throws, as it may before WordPress resolved the query */
			public bool $broken = false;
			
			/** the stand-in rollup, once asked */
			public ?Rollup $rollup = null;
			
			/** whether the visitor has the page, as fastcgi_finish_request() answers; a waiting visitor pays for one post a request */
			public bool $released = false;
			
			public function __construct(
				Config $config,
				protected ?string $routeName,
			)
			{
				parent::__construct($config);
			}
			
			/** a context as the shutdown flush (ended) or a mid-request caller builds it */
			public function context(
				bool $ended = false,
			): array
			{
				return $this->buildContext($ended);
			}
			
			/** the route part of an ended context at a status the test names */
			public function named(
				int|false $status,
			): array
			{
				return $this->routeContext(true, $status);
			}
			
			public function report(
				string $message,
			): void
			{
				$this->reportRefusal('csrf_reject', $message);
			}
			
			protected function isCli(): bool
			{
				return false;
			}
			
			protected function release(): bool
			{
				return $this->released;
			}
			
			protected function buildContext(
				bool $ended = false,
			): array
			{
				$built = parent::buildContext($ended);
				$this->built[] = $built;
				
				return $built;
			}
			
			protected function routes(): Rollup
			{
				if($this->broken)
				{
					throw new RuntimeException('no query yet');
				}
				
				if($this->routeName === null)
				{
					return parent::routes();
				}
				
				return $this->rollup ??= new class(new Config, $this->routeName) extends Rollup
				{
					/** @var list<int|false> */
					public array $asked = [];
					
					public function __construct(
						Config $config,
						protected string $routeName,
					)
					{
						parent::__construct($config);
					}
					
					public function route(
						int|false $status,
					): string
					{
						$this->asked[] = $status;
						
						return $this->routeName;
					}
				};
			}
			
			protected function send(
				string $json,
			): void
			{
				$this->sent[] = $json;
			}
		};
	}
	
	/**
	 * A report another request queued — its context carries `at` — wears
	 * that request's facts and nothing of the request sending it: no status,
	 * session, account, trace or referrer of the sender; the site's host and
	 * directory stay. A report the request makes itself still takes the base
	 */
	public function aReportFromAnotherRequestTakesNothingOfTheSendingOne(): bool
	{
		$sender = $this->sender();
		$sender->reportRefusal('csrf_reject', 'queued elsewhere', [], ['uri' => '/wp-content/x.php', 'ip' => '203.0.113.9', 'at' => 1789390120]);
		$sender->reportRefusal('auth_success', 'signed in', [], ['userId' => '7']);
		[$queued, $own] = $sender->queued();
		$base = [
			'dir' => '/srv/site',
			'traceId' => 'abc123',
			'host' => 'site.test',
			'uri' => '/de/',
			'method' => 'GET',
			'referer' => 'https://site.test/',
			'ip' => '198.51.100.7',
			'ua' => 'Mozilla/5.0',
			'status' => 301,
			'route' => '/front-page',
			'sessionId' => 's1',
			'userId' => '1',
			'request' => ['get' => ['lang' => 'de']],
		];
		$foreign = $sender->decorated($queued, $base)['context'];
		$mine = $sender->decorated($own, $base)['context'];
		
		return $foreign['uri'] === '/wp-content/x.php'
			&& $foreign['ip'] === '203.0.113.9'
			&& $foreign['host'] === 'site.test'
			&& $foreign['dir'] === '/srv/site'
			&& array_intersect_key($foreign, array_flip(['method', 'referer', 'ua', 'status', 'route', 'sessionId', 'userId', 'traceId', 'request'])) === []
			&& $queued['timestamp'] === gmdate('c', 1789390120)
			&& $mine['userId'] === '7'
			&& $mine['status'] === 301
			&& $mine['route'] === '/front-page'
			&& $mine['sessionId'] === 's1'
			&& $mine['uri'] === '/de/';
	}
	
	/**
	 * A queued report that names its own user — the one the must-use stage
	 * proved the refused request's login cookie signs in — keeps that user
	 * and still takes nothing else of the sending request; a report whose
	 * caller names no one (a null userId) loses the sending request's user.
	 * Falsify: fill every request-bound key over the queued context — the
	 * proven user is lost; or keep the base's user under a null — a refusal
	 * judged as no one names whoever is signed in when the queue is sent.
	 */
	public function aQueuedReportKeepsItsOwnUserAndNothingElse(): bool
	{
		$sender = $this->sender();
		$sender->reportRefusal('shield_block', 'shield rule 43 blocked GET /?action=fx_sweep', ['rule' => 43, 'authed' => true],
			['uri' => '/?action=fx_sweep', 'ip' => '203.0.113.9', 'at' => 1789390120, 'userId' => '8']);
		$sender->reportRefusal('shield_block', 'shield rule 21 blocked POST /wp-json/fx/v1/save', ['rule' => 21, 'authed' => false],
			['userId' => null]);
		[$queued, $noOne] = $sender->queued();
		$base = [
			'dir' => '/srv/site',
			'traceId' => 'abc123',
			'host' => 'site.test',
			'uri' => '/de/',
			'method' => 'GET',
			'referer' => 'https://site.test/',
			'ip' => '198.51.100.7',
			'ua' => 'Mozilla/5.0',
			'status' => 301,
			'route' => '/front-page',
			'sessionId' => 's1',
			'userId' => '1',
			'request' => ['get' => ['lang' => 'de']],
		];
		$foreign = $sender->decorated($queued, $base)['context'];
		$judged = $sender->decorated($noOne, $base)['context'];
		unset($foreign['extra']);
		
		return $foreign === ['dir' => '/srv/site', 'host' => 'site.test', 'uri' => '/?action=fx_sweep', 'ip' => '203.0.113.9', 'userId' => '8']
			&& array_key_exists('userId', $judged) === false && $judged['uri'] === '/de/' && $judged['sessionId'] === 's1';
	}
	
	/**
	 * A queued report that names its own route, the entry the layer before
	 * WordPress saw the request run, keeps it; one that names none takes
	 * none: never the route of the request that sends it. Falsify: fill
	 * every request-bound key over the queued context — the named route is
	 * lost; or take `route` off the request-bound keys — a refused probe
	 * reaches codesafe on the sending page's route.
	 */
	public function aQueuedReportKeepsItsOwnRouteAndNeverTheSendingRequests(): bool
	{
		$sender = $this->sender();
		$queued = ['uri' => '/xmlrpc.php', 'ip' => '203.0.113.9', 'at' => 1789390120, 'status' => 403];
		$routed = Adapter::drained($queued + ['route' => '/xmlrpc']);
		$sender->reportRefusal('shield_block', 'shield rule 7 refused POST /xmlrpc.php', ['rule' => 7], $routed);
		$routeless = Adapter::drained($queued);
		$sender->reportRefusal('shield_block', 'shield rule 7 refused GET /x.php', ['rule' => 7], $routeless);
		[$named, $unnamed] = $sender->queued();
		$base = ['host' => 'site.test', 'uri' => '/de/', 'ip' => '198.51.100.7', 'status' => 200];
		$base['route'] = '/front-page';
		$own = $sender->decorated($named, $base)['context'];
		$none = $sender->decorated($unnamed, $base)['context'];
		
		return ($own['route'] ?? null) === '/xmlrpc'
			&& $own['status'] === 403
			&& array_key_exists('route', $none) === false
			&& $none['status'] === 403;
	}
	
	/**
	 * The Shield's matched fragment is the request's own text: by text it
	 * loses a password a pattern matched around and keeps the rest; the key
	 * walk alone sees only the key `matched`. Falsify: scrub the extra bag by
	 * key alone — `pwd=hunter2` travels to codesafe.
	 */
	public function aShieldFragmentLosesItsSecretsByText(): bool
	{
		$sender = $this->sender();
		$sender->reportRefusal('shield_observe', 'shield rule 4 observed POST /wp-login.php',
			['rule' => 4, 'matched' => 'log=admin&pwd=hunter2&rememberme=forever']);
		$extra = $sender->decorated($sender->queued()[0], ['host' => 'site.test'])['context']['extra'];
		
		return str_contains($extra['matched'], 'hunter2') === false
			&& str_contains($extra['matched'], 'rememberme=forever')
			&& $extra['rule'] === 4;
	}
	
	/**
	 * RULE: a report names the machine it came from under the name the
	 * machine's rollups come under, so codesafe can tell on which of a
	 * site's servers an error is; a name the report's own extra carries
	 * stays. Falsify: send no name, or let the machine's name win.
	 */
	public function aReportNamesItsServerAsItsRollupsDo(): bool
	{
		$sender = $this->sender();
		$sender->reportRefusal('auth_failure', 'login failed for m***');
		$sender->reportRefusal('auth_failure', 'login failed for n***', ['server' => 'web-7']);
		$queued = $sender->queued();
		$machine = $sender->decorated($queued[0], ['host' => 'site.test'])['context']['extra'];
		$named = $sender->decorated($queued[1], ['host' => 'site.test'])['context']['extra'];
		$server = Rollup::hostName((string)gethostname());
		
		return $server !== ''
			&& ($machine['server'] ?? null) === $server
			&& ($named['server'] ?? null) === 'web-7';
	}
	
	/**
	 * An action no visitor caused — codesafe's own word applied on whatever
	 * request read it — names no request at all: of the sending request's base
	 * only the site's host and directory stay
	 */
	public function anActionNoRequestCausedNamesNoRequest(): bool
	{
		$sender = $this->sender();
		$sender->reportRefusal('privileged_action', 'auto-update enabled for hello', ['action' => 'auto_update_enabled'],
			Sender::withoutRequest());
		$base = [
			'dir' => '/srv/site',
			'traceId' => 'abc123',
			'host' => 'site.test',
			'uri' => '/index.php?controller=../../etc/passwd',
			'method' => 'GET',
			'referer' => 'https://site.test/',
			'ip' => '198.51.100.7',
			'ua' => 'Mozilla/5.0',
			'status' => 200,
			'route' => '/front-page',
			'sessionId' => 's1',
			'userId' => '1',
			'request' => ['get' => ['controller' => '../../etc/passwd']],
		];
		$context = $sender->decorated($sender->queued()[0], $base)['context'];
		unset($context['extra']);
		
		return $context === ['dir' => '/srv/site', 'host' => 'site.test'];
	}
	
	public function aRefusalCarriesThePriorityTheSiteNamesAndInfoWithoutOne(): bool
	{
		$sender = $this->sender();
		$sender->reportRefusal('auth_failure', 'administrator login failed', [], [], 3);
		$sender->reportRefusal('auth_failure', 'out of range', [], [], 12);
		$sender->reportRefusal('csrf_reject');
		[$raised, $clamped, $plain] = $sender->queued();
		
		return $raised['priority'] === 3
			&& $raised['kind'] === 'security'
			&& $raised['events'][0]['className'] === 'auth_failure'
			&& $clamped['priority'] === 7
			&& $plain['priority'] === 6
			&& $plain['message'] === 'csrf_reject';
	}
	
	/**
	 * The context the shutdown flush builds names the request's route, asked
	 * of the rollup at the response's status; one built mid-request names
	 * none and asks nothing. Falsify: drop the route from buildContext() —
	 * the ended context has none; name it whatever `ended` says — the
	 * mid-request one has one.
	 */
	public function theEndedContextCarriesTheRouteAndAMidRequestOneNone(): bool
	{
		$sender = $this->webSender('/singular/page');
		$ended = $sender->context(true);
		$midRequest = $sender->context();
		
		return $ended['type'] === 'http'
			&& ($ended['context']['route'] ?? null) === '/singular/page'
			&& $sender->rollup?->asked === [http_response_code()]
			&& $midRequest['type'] === 'http'
			&& array_key_exists('route', $midRequest['context']) === false;
	}
	
	/**
	 * The shutdown flush builds the one context that names the route, and its
	 * batch carries it; a naming that throws leaves the batch without a
	 * route, never unsent. The visitor has the page, so both flushes post.
	 * Falsify: let flush() build its context without `ended` — the batch
	 * names no route; drop the try around the naming — the throw ends the
	 * flush and nothing is sent.
	 */
	public function onlyTheFlushAtTheEndOfARequestCarriesTheRoute(): bool
	{
		$sender = $this->webSender('/singular/page');
		$sender->released = true;
		$sender->report('bad nonce');
		$sender->flush();
		$sender->broken = true;
		$sender->report('bad nonce again');
		$sender->flush();
		[$named, $unnamed] = $sender->sent + ['', ''];
		
		return count($sender->sent) === 2
			&& str_contains($named, '"route":"\/singular\/page"')
			&& str_contains($unnamed, 'bad nonce again')
			&& str_contains($unnamed, '"route"') === false;
	}
	
	/**
	 * tell() runs mid-request, from the settings save that pointed the site
	 * away: the context it builds names no route, while the same sender's
	 * ended context does. Falsify: let tell() build an ended context — it
	 * names the save's route; drop the route from buildContext() — the ended
	 * context has none either.
	 */
	public function tellBuildsItsContextWithoutTheRoute(): bool
	{
		$sender = $this->webSender('/admin');
		$status = $sender->tell('https://old.example.test', 'oldkey', Sensors::KIND_SETTINGS, 'pointed away');
		$told = $sender->built;
		$posted = $GLOBALS['wp']['posted'];
		
		return $status === 202
			&& count($told) === 1
			&& array_key_exists('route', $told[0]['context']) === false
			&& count($posted) === 1
			&& $posted[0][0] === 'https://old.example.test/api/v1/ingest'
			&& ($sender->context(true)['context']['route'] ?? null) === '/admin';
	}
	
	/**
	 * sendTest() runs mid-request, from the settings page: the test report
	 * names no route, neither in the context it builds nor on the wire, while
	 * the same sender's ended context does. Falsify: let sendTest() build an
	 * ended context — the report names the page's route; drop the route from
	 * buildContext() — the ended context has none either.
	 */
	public function theTestReportBuildsItsContextWithoutTheRoute(): bool
	{
		$sender = $this->webSender('/admin');
		$status = $sender->sendTest();
		$built = $sender->built;
		$posted = $GLOBALS['wp']['posted'];
		
		return $status === 202
			&& count($built) === 1
			&& array_key_exists('route', $built[0]['context']) === false
			&& count($posted) === 1
			&& str_contains((string)($posted[0][1]['body'] ?? ''), '"route"') === false
			&& ($sender->context(true)['context']['route'] ?? null) === '/admin';
	}
	
	/**
	 * A query WordPress found nothing for (is_404()) but answered 2xx sends no
	 * route: plugin code may have answered on template_redirect, and codesafe
	 * reads __unmatched as its error page answering. Its 404, and admin-ajax's
	 * 400 for an action nobody handles, keep __unmatched; a handled action's
	 * 200 keeps its name. Falsify: drop the 2xx test — the 200 sends
	 * __unmatched; drop the name test — the handled action loses its name;
	 * widen the range — the 404 and the 400 lose theirs.
	 */
	public function aNotFoundQueryAnswered2xxSendsNoRoute(): bool
	{
		$sender = $this->webSender();
		$GLOBALS['wp']['did']['wp'] = 1;
		$GLOBALS['wp']['is_404'] = true;
		$notFound = [
			$sender->named(200),
			$sender->named(299),
			$sender->named(404),
			$sender->named(199),
			$sender->named(300),
			$sender->named(false),
		];
		$saved = $_REQUEST;
		$GLOBALS['wp']['doing_ajax'] = true;
		$GLOBALS['pagenow'] = 'admin-ajax.php';
		$_REQUEST = ['action' => 'zz'];
		$unhandled = $sender->named(400);
		add_action('wp_ajax_nopriv_zz', 'strlen');
		$handled = $sender->named(200);
		$_REQUEST = $saved;
		unset($GLOBALS['pagenow']);
		
		$miss = ['route' => '__unmatched'];
		
		return $notFound === [[], [], $miss, $miss, $miss, $miss]
			&& $unhandled === ['route' => '__unmatched']
			&& $handled === ['route' => '/admin/ajax/zz'];
	}
	
	/**
	 * RULE: the route a report carries is the rollup's name for the request,
	 * never its URI: a search for an address is `/search`. Falsify: append the
	 * URI to the name, or send the URI in its place — the address rides
	 * context.route.
	 */
	public function theRouteAReportCarriesIsTheNameNeverTheUri(): bool
	{
		$sender = $this->webSender();
		$saved = $_SERVER['REQUEST_URI'] ?? null;
		$_SERVER['REQUEST_URI'] = '/?s=user%40example.com';
		$GLOBALS['wp']['did']['wp'] = 1;
		$GLOBALS['wp']['query'] = ['search' => true, 'vars' => ['s' => 'user@example.com']];
		
		try
		{
			$named = $sender->named(200);
		}
		finally
		{
			if($saved === null)
			{
				unset($_SERVER['REQUEST_URI']);
			}
			else
			{
				$_SERVER['REQUEST_URI'] = $saved;
			}
		}
		
		return $named === ['route' => '/search'];
	}
}

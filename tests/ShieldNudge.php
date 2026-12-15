<?php
declare(strict_types=1);

namespace Tests;

use CurlHandle;
use Ovos\Codesafe\Config;
use Ovos\Codesafe\Inventory;
use Ovos\Codesafe\Plugin;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Test;
use Ovos\Test\Internal;
use RuntimeException;

use function add_action;
use function array_fill;
use function count;
use function curl_setopt;
use function defined;
use function has_action;
use function in_array;
use function is_array;
use function remove_action;
use function str_repeat;
use function strlen;
use function time;
use function wp_remote_get;
use function wp_shim_listen;

use const CURLOPT_PROXY;
use const DIRECTORY_SEPARATOR;
use const PHP_INT_MAX;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';

/**
 * Fast pickup (ovos/codesafe docs/plans/shield-auto-deploy.md P7.d): codesafe's
 * ingest answers say the project's Shield ruleset version, the Sender and the
 * Rollup hand a 2xx answer to the adapter, and the adapter's kernel pulls on
 * its next tick when the version differs from the one it stored.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class ShieldNudge extends Test
{
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
	}
	
	/**
	 * RULE: shieldVersion() reads the `shield` an ingest answer carries and
	 * nothing else — '' for an answer without one, a version that is not a
	 * string, a body that is not JSON
	 */
	public function shieldVersionIsReadOffAnAnswerAndNothingElse(): bool
	{
		$version = str_repeat('a', 64);
		
		return Sender::shieldVersion('{"success":true,"accepted":1,"shield":"' . $version . '"}') === $version
			&& Sender::shieldVersion('{"success":true,"accepted":1}') === ''
			&& Sender::shieldVersion('{"shield":7}') === ''
			&& Sender::shieldVersion('<html>') === ''
			&& Sender::shieldVersion('') === '';
	}
	
	/**
	 * RULE: a batch's answer reaches the onAnswer() hook on a 2xx only, and a
	 * hook that throws never fails the batch. Falsify: hand it every answer —
	 * a 503's error page is parsed for a version on every retry.
	 */
	public function aBatchAnswerReachesTheHookOnlyOnA2xx(): bool
	{
		$sender = new class(new Config) extends Sender
		{
			public function hear(
				int $status,
				string $body,
			): void
			{
				$this->heard($status, $body);
			}
		};
		$heard = [];
		$sender->hear(202, 'before any hook');
		$sender->onAnswer(static function(string $body) use (&$heard): void
		{
			$heard[] = $body;
		});
		$sender->hear(202, 'taken');
		$sender->hear(503, 'later');
		$sender->hear(401, 'refused');
		$sender->onAnswer(static function(): void
		{
			throw new RuntimeException('a listener that breaks');
		});
		$sender->hear(202, 'still silent');
		
		return $heard === ['taken'];
	}
	
	/**
	 * RULE: the adapter's nudge() forces the kernel's next pull when the
	 * version differs from the stored one, and does nothing while detection
	 * is off. Falsify: nudge a switched-off shield — a site whose owner set
	 * the kill constant pulls on every answer.
	 */
	public function aNudgeForcesThePullOnlyWhileTheShieldIsOn(): bool
	{
		$one = str_repeat('a', 64);
		$two = str_repeat('b', 64);
		$on = new Adapter($this->config(true), new Sender(new Config));
		$store = $on->kernel()->store();
		$store->write(Ruleset::fromPayload(['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'p', 'rules' => []],
			time(), '', $one, Prepend::platforms())->toRecord(Kernel::sealKey('nudge-key')));
		$off = new Adapter($this->config(false), new Sender(new Config));
		
		try
		{
			return $on->nudge($one) === false && $store->pullForced() === false
				&& $on->nudge($two) && $store->pullForced()
				&& $off->nudge($two) === false;
		}
		finally
		{
			$store->forcePull(false);
		}
	}
	
	/**
	 * RULE: softwareVersion() reads the `software` an ingest answer carries
	 * and nothing else
	 */
	public function softwareVersionIsReadOffAnAnswerAndNothingElse(): bool
	{
		return Sender::softwareVersion('{"success":true,"accepted":1,"shield":"s","software":"v1"}') === 'v1'
			&& Sender::softwareVersion('{"success":true,"shield":"s"}') === ''
			&& Sender::softwareVersion('{"software":7}') === ''
			&& Sender::softwareVersion('<html>') === ''
			&& Sender::softwareVersion('') === '';
	}
	
	/**
	 * RULE: the hook every answer reaches (Plugin::answerHook) hands the
	 * software version to the inventory on a 2xx only, and there is no hook
	 * when neither the Shield nor the inventory listens. Falsify: build the
	 * hook from the Shield alone — an operator's pick waits for the daily send.
	 */
	public function anAnswerNudgesTheInventoryOnA2xxOnly(): bool
	{
		$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://console.invalid', 'api_key' => str_repeat('a', 64)];
		$sender = new class(new Config) extends Sender
		{
			public function hear(
				int $status,
				string $body,
			): void
			{
				$this->heard($status, $body);
			}
		};
		$hook = Plugin::answerHook(null, new Inventory(new Config));
		if($hook === null)
		{
			return false;
		}
		$sender->onAnswer($hook);
		
		$sender->hear(503, '{"software":"v8"}');
		$refused = isset($GLOBALS['wp']['options']['ovos_codesafe_inventory_dirty']) === false;
		$sender->hear(202, '{"accepted":1,"software":"v9"}');
		
		return Plugin::answerHook(null, null) === null
			&& $refused
			&& ($GLOBALS['wp']['options']['ovos_codesafe_inventory_dirty'] ?? null) === 'v9';
	}
	
	/**
	 * RULE: the Shield's pull hands X-Codesafe-Software on, from the 200 and
	 * the 304 alike, whatever its case, and from nothing else — while the
	 * kernel still gets every header. Falsify: read it on a 200 only — a site
	 * whose ruleset never changes never hears a pick.
	 */
	public function theShieldPullHandsTheSoftwareVersionOn(): bool
	{
		$adapter = new Adapter($this->config(true), new Sender(new Config));
		$heard = [];
		$adapter->onSoftware(static function(string $version) use (&$heard): void
		{
			$heard[] = $version;
		});
		
		$GLOBALS['wp']['get_status'] = 304;
		$GLOBALS['wp']['get_headers'] = ['X-Codesafe-Software' => 'v1', 'X-Shield-Version' => 'r'];
		$notModified = $adapter->transport('https://console.invalid/api/v1/shield', [], 1000);
		$GLOBALS['wp']['get_status'] = 200;
		$GLOBALS['wp']['get_headers'] = ['x-codesafe-software' => ['v2']];
		$adapter->transport('https://console.invalid/api/v1/shield', [], 1000);
		$GLOBALS['wp']['get_status'] = 503;
		$GLOBALS['wp']['get_headers'] = ['X-Codesafe-Software' => 'v3'];
		$adapter->transport('https://console.invalid/api/v1/shield', [], 1000);
		$GLOBALS['wp']['get_status'] = 200;
		$GLOBALS['wp']['get_headers'] = [];
		$adapter->transport('https://console.invalid/api/v1/shield', [], 1000);
		
		return $heard === ['v1', 'v2']
			&& $notModified['status'] === 304
			&& ($notModified['headers']['x-codesafe-software'] ?? null) === 'v1'
			&& ($notModified['headers']['x-shield-version'] ?? null) === 'r';
	}
	
	/**
	 * RULE: the Shield's pull says where WordPress connected, and only where
	 * that is codesafe's own address: what curl says of the handle WordPress
	 * made for this very request. Nothing is said where another transport
	 * made it, curl names no address or asked another door last, or
	 * WordPress sends the request through its proxy; and the action is taken
	 * off again after each pull. A held request's question goes to that
	 * address, so the kernel resolves no name for it. Falsify: say the
	 * address behind a proxy — every question goes to the proxy's address
	 * under codesafe's name; leave the action hooked — it runs for every
	 * request any plugin makes through curl.
	 */
	public function theShieldPullSaysWhereWordPressConnected(): bool
	{
		$adapter = new Adapter($this->config(true), new Sender(new Config));
		$port = wp_shim_listen('127.0.0.1');
		$url = 'http://console.invalid:' . $port . '/api/v1/shield';
		$GLOBALS['wp']['get_status'] = 200;
		$before = count($GLOBALS['wp']['hooked']);
		$pull = static fn(): array => $adapter->transport($url, [], 1000);
		$said = static fn(array $answer): ?string => $answer['address'] ?? null;
		$with = static function(array $how) use ($pull, $said): ?string
		{
			$GLOBALS['wp']['curl_info'] = $how;
			
			return $said($pull());
		};
		// another transport of WordPress's: no handle, nothing said
		$streams = $pull();
		$GLOBALS['wp']['curl_info'] = ['to' => '127.0.0.1'];
		$curl = $pull();
		$hooks = [count($GLOBALS['wp']['unhooked']), count($GLOBALS['wp']['hooked']) - $before, has_action(Adapter::CURL_SENDS)];
		$guarded = in_array(Adapter::CURL_SENDS, $GLOBALS['wp']['unguarded'], true) === false;
		$marked = $GLOBALS['wp']['got'][1][1][Adapter::PULL_MARK] ?? '';
		// curl sent nothing
		$nowhere = $with(['to' => '']);
		// curl asked another door than the pull's last: another host, another port
		$elsewhere = [
			$with(['to' => '127.0.0.1', 'ask' => 'http://other.invalid:' . $port . '/api/v1/shield']),
			$with(['to' => '127.0.0.2', 'ask' => 'http://console.invalid:' . wp_shim_listen('127.0.0.2') . '/api/v1/shield']),
		];
		$sameDoor = $with(['to' => '127.0.0.1', 'ask' => 'HTTP://Console.Invalid:' . $port . '/elsewhere']);
		// the pull's URL names TLS, curl asked the same host and port without it
		$GLOBALS['wp']['curl_info'] = ['to' => '127.0.0.1', 'ask' => $url];
		$otherScheme = $said($adapter->transport('https://console.invalid:' . $port . '/api/v1/shield', [], 1000));
		$GLOBALS['wp']['curl_info'] = ['to' => '127.0.0.1'];
		$GLOBALS['wp']['proxy'] = true;
		$proxied = $pull();
		$GLOBALS['wp']['proxy_bypass'] = ['console.invalid'];
		$direct = $pull();
		// what one pull heard is not the next one's
		$GLOBALS['wp']['curl_info'] = null;
		$after = $pull();
		// a PHP that cannot ask curl whether a proxy stood between says no address at all
		$own = self::curlTells() ? '127.0.0.1' : null;
		$whole = ['status' => 200, 'headers' => [], 'body' => 'null'] + ($own === null ? [] : ['address' => $own]);
		
		return $curl === $whole
			&& $hooks === [2, 0, false]
			&& $guarded
			&& strlen($marked) === 16
			&& [$said($streams), $nowhere, $said($proxied), $said($after)] === [null, null, null, null]
			&& $elsewhere === [null, null]
			&& $otherScheme === null
			&& $sameDoor === $own
			&& $said($direct) === $own;
	}
	
	/**
	 * RULE: the address the pull says is its own request's, whatever other
	 * code calls WordPress's HTTP API while the pull runs: a request another
	 * plugin makes from pre_http_request, http_api_debug or the
	 * http_response filter has a handle of its own, which is never read. A
	 * request made with the pull's own arguments to another URL is not the
	 * pull's either; two requests with the pull's arguments and URL cannot
	 * be told apart, and nothing is said. Falsify: take the address of
	 * whichever request finished last — the collector another plugin posts
	 * every HTTP call to gets the held requests' questions, with the
	 * project's key.
	 */
	public function theAddressIsThePullsOwnWhateverElseCallsWordPress(): bool
	{
		$adapter = new Adapter($this->config(true), new Sender(new Config));
		$url = 'http://console.invalid:' . wp_shim_listen('127.0.0.1') . '/api/v1/shield';
		$other = 'http://collector.invalid:' . wp_shim_listen('127.0.0.2') . '/collect';
		$GLOBALS['wp']['get_status'] = 200;
		$GLOBALS['wp']['curl_by_url'] = [$url => ['to' => '127.0.0.1'], $other => ['to' => '127.0.0.2']];
		$said = static function(array $hooks) use ($adapter, $url): ?string
		{
			$GLOBALS['wp']['http_hooks'] = $hooks;
			$answer = $adapter->transport($url, [], 1000);
			$GLOBALS['wp']['http_hooks'] = [];
			
			return $answer['address'] ?? null;
		};
		// what a plugin that posts every HTTP call to a collector of its own does
		$collect = static function(mixed $first, mixed ...$rest) use ($other): void
		{
			if(in_array($other, $rest, true) === false)
			{
				wp_remote_get($other, ['timeout' => 2]);
			}
		};
		// the same with the arguments of the request it was called for
		$copy = static fn(string $to): callable => static function(mixed $first, mixed ...$rest) use ($to): void
		{
			$args = is_array($rest[0] ?? null) ? $rest[0] : $rest[2];
			$GLOBALS['wp']['http_hooks'] = [];
			wp_remote_get($to, $args);
		};
		$asked = count($GLOBALS['wp']['got']);
		$cases = [
			$said([]),
			$said(['http_api_debug' => [$collect]]),
			$said(['http_response' => [$collect]]),
			$said(['pre_http_request' => [$collect]]),
			$said(['pre_http_request' => [$copy($other)]]),
			$said(['http_response' => [$copy($other)]]),
		];
		$collected = count($GLOBALS['wp']['got']) - $asked;
		// another request to the pull's own URL, without the pull's arguments
		$sameUrl = $said(['http_api_debug' => [static function() use ($url): void
		{
			$GLOBALS['wp']['http_hooks'] = [];
			wp_remote_get($url, ['timeout' => 2]);
		}]]);
		$twice = [$said(['pre_http_request' => [$copy($url)]]), $said(['http_api_debug' => [$copy($url)]])];
		
		$own = self::curlTells() ? '127.0.0.1' : null;
		
		return $cases === array_fill(0, 6, $own)
			&& $collected === 11
			&& $sameUrl === $own
			&& $twice === [null, null];
	}
	
	/**
	 * RULE: an address is said only where curl itself says the pull's
	 * request used no proxy, which PHP can ask from 8.5 with curl 8.7
	 * (CURLINFO_USED_PROXY). There a proxy another plugin names through
	 * curl's own options, however briefly its callback stands on the hook
	 * that is handed the handle, is no address of codesafe's, and a callback
	 * that names none changes nothing. A PHP that cannot ask says no address
	 * at all, alone or not: no look at who is hooked can tell that nobody
	 * named a proxy. Falsify: say the address where curl was not asked, or
	 * whatever curl answered — the proxy's address is kept as codesafe's.
	 */
	public function aProxyNamedThroughCurlsOptionsIsNotCodesafesAddress(): bool
	{
		$adapter = new Adapter($this->config(true), new Sender(new Config));
		$url = 'http://console.invalid:' . wp_shim_listen('127.0.0.1') . '/api/v1/shield';
		$GLOBALS['wp']['get_status'] = 200;
		$GLOBALS['wp']['curl_info'] = ['to' => '127.0.0.1'];
		$said = static fn(): ?string => $adapter->transport($url, [], 1000)['address'] ?? null;
		$own = self::curlTells() ? '127.0.0.1' : null;
		$alone = $said();
		$proxy = 'http://127.0.0.3:' . wp_shim_listen('127.0.0.3');
		$through = static function(mixed $handle) use ($proxy): void
		{
			if($handle instanceof CurlHandle)
			{
				curl_setopt($handle, CURLOPT_PROXY, $proxy);
			}
		};
		$other = static function(): void
		{
		};
		$handed = [];
		$proxied = [];
		// at the usual priority and behind the pull's own callback
		foreach([10, PHP_INT_MAX] as $priority)
		{
			add_action(Adapter::CURL_SENDS, $other, $priority, 3);
			$handed[] = $said();
			remove_action(Adapter::CURL_SENDS, $other, $priority);
			add_action(Adapter::CURL_SENDS, $through, $priority, 3);
			$proxied[] = $said();
			remove_action(Adapter::CURL_SENDS, $through, $priority);
			// hooked while the pull runs and gone before curl sends: seen by no look at the hooks
			$brief = static function(mixed $handle) use ($priority, $through, &$brief): void
			{
				$through($handle);
				remove_action(Adapter::CURL_SENDS, $brief, $priority);
			};
			$GLOBALS['wp']['http_hooks'] = ['pre_http_request' => [static function() use ($priority, &$brief): void
			{
				add_action(Adapter::CURL_SENDS, $brief, $priority, 3);
			}]];
			$proxied[] = $said();
			$GLOBALS['wp']['http_hooks'] = [];
		}
		$again = $said();
		
		return $alone === $own
			&& $handed === [$own, $own]
			&& $proxied === [null, null, null, null]
			&& $again === $own;
	}
	
	/** whether this PHP can ask curl if a request went through a proxy */
	protected static function curlTells(): bool
	{
		return defined('CURLINFO_USED_PROXY');
	}
	
	/**
	 * RULE: a version from an answer or from the pull's header is taken only
	 * in the shape codesafe sends — letters, digits, dot, dash, underscore, at
	 * most 64 — anything else reads as none, so no answer and no proxy in front
	 * of codesafe parks a large or strange value in the site's options.
	 * Falsify: drop the shape — a 65-character or a markup-carrying version is
	 * stored.
	 */
	public function aVersionOffItsShapeReadsAsNone(): bool
	{
		$long = str_repeat('a', 65);
		$adapter = new Adapter($this->config(true), new Sender(new Config));
		$heard = [];
		$adapter->onSoftware(static function(string $version) use (&$heard): void
		{
			$heard[] = $version;
		});
		$GLOBALS['wp']['get_status'] = 200;
		$GLOBALS['wp']['get_headers'] = ['X-Codesafe-Software' => $long];
		$adapter->transport('https://console.invalid/api/v1/shield', [], 1000);
		$GLOBALS['wp']['get_headers'] = ['X-Codesafe-Software' => 'v1<script>'];
		$adapter->transport('https://console.invalid/api/v1/shield', [], 1000);
		
		return Sender::token(str_repeat('a', 64)) === str_repeat('a', 64)
			&& Sender::token('0f3a.b_c-1') === '0f3a.b_c-1'
			&& Sender::token($long) === ''
			&& Sender::token('v 1') === ''
			&& Sender::token('') === ''
			&& Sender::softwareVersion('{"software":"' . $long . '"}') === ''
			&& Sender::softwareVersion('{"software":"v1\\"><b>"}') === ''
			&& Sender::shieldVersion('{"shield":"' . $long . '"}') === ''
			&& Sender::shieldVersion('{"shield":"a;b"}') === ''
			&& $heard === [];
	}
	
	protected function config(
		bool $detect,
	): Config
	{
		return new class($detect) extends Config
		{
			public function __construct(
				protected bool $detectOn,
			)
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
				return 'nudge-key';
			}
			
			public function shieldDetect(): bool
			{
				return $this->detectOn;
			}
			
			public function shieldKill(): bool
			{
				return false;
			}
		};
	}
}

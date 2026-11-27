<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\CoreUpdate;
use Ovos\Codesafe\Hello;
use Ovos\Codesafe\Inventory;
use Ovos\Codesafe\Lifecycle as BaseLifecycle;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Test;
use Ovos\Test\Internal;

use function addcslashes;
use function array_merge;
use function count;
use function escapeshellarg;
use function exec;
use function file_get_contents;
use function file_put_contents;
use function get_option;
use function glob;
use function implode;
use function in_array;
use function is_dir;
use function is_file;
use function mkdir;
use function preg_match_all;
use function rmdir;
use function scandir;
use function str_contains;
use function str_replace;
use function sys_get_temp_dir;
use function time;
use function uniqid;
use function unlink;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;
use const PHP_BINARY;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress-extra.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php';

/**
 * M16 of the 2026-10-03 security audit: a deactivated plugin's prepend layer
 * kept blocking and recording, and an uninstall left the store (visitor
 * addresses and user agents in its queues) and half the options behind.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class Lifecycle extends Test
{
	protected const string RULES = 'shield-cdcdcdcdcdcdcdcdcdcdcdcd.json';
	
	/** the API key the ruleset is sealed under; the consent carries its seal key (Kernel::sealKey()) */
	protected const string KEY = 'lifecycle-key';
	
	protected string $dir;
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		$this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-lifecycle-' . uniqid();
		mkdir($this->dir, 0700, true);
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => [['id' => 7, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'ua', 'op' => 'contains',
				'value' => 'zz-bot', 'ci' => true, 'mode' => 'proven', 'expires_at' => null]],
		], time(), platforms: Prepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		Prepend::writeConsent($this->dir, ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => 'p:', 'root' => '/srv/wp',
			'entries' => true, 'rules' => self::RULES, 'seal' => Kernel::sealKey(self::KEY)]);
		unset($GLOBALS['wpdb']);
	}
	
	#[Internal]
	public function finalize(): void
	{
		unset($GLOBALS['wpdb']);
		if(is_dir($this->dir) === false)
		{
			return;
		}
		foreach(scandir($this->dir) ?: [] as $name)
		{
			if($name !== '.' && $name !== '..')
			{
				unlink($this->dir . DIRECTORY_SEPARATOR . $name);
			}
		}
		rmdir($this->dir);
	}
	
	/**
	 * Deactivated, the layer judges and records nothing from the next request
	 * on — the ruleset's name and the prefix kept for a reactivation
	 */
	public function aDisabledConsentStopsTheLayer(): bool
	{
		$server = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'HTTP_USER_AGENT' => 'zz-bot', 'REMOTE_ADDR' => '203.0.113.9'];
		$before = Prepend::judge($this->dir, $server);
		$written = BaseLifecycle::disable($this->dir);
		$consent = Prepend::consent($this->dir);
		
		return $before !== null
			&& $written === true
			&& Prepend::judge($this->dir, $server) === null
			&& $consent['detect'] === false
			&& $consent['entries'] === false
			&& $consent['rules'] === self::RULES
			&& $consent['prefix'] === 'p:';
	}
	
	/** nothing in PHP's configuration names the stub: every file goes, and the directory */
	public function uninstallRemovesTheStoreWhole(): bool
	{
		$this->fill();
		$gone = BaseLifecycle::removeStore($this->dir, '');
		
		return $gone === true && is_dir($this->dir) === false;
	}
	
	/**
	 * PHP still prepends the stub: removing it would fail every request, so it
	 * stays — rewritten to do nothing and to say what to do — and every other
	 * file goes; the same when the configuration cannot be known (WP-CLI)
	 */
	public function aStubPhpStillPrependsStaysInert(): bool
	{
		$this->fill();
		$stub = $this->dir . DIRECTORY_SEPARATOR . Prepend::STUB;
		$gone = BaseLifecycle::removeStore($this->dir, $stub);
		$left = $this->names();
		$output = [];
		exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($stub) . ' 2>&1', $output, $status);
		$kept = $gone === false
			&& file_get_contents($stub) === BaseLifecycle::INERT_STUB
			&& $status === 0 && $output === [];
		$this->fill();
		$cli = BaseLifecycle::removeStore($this->dir, null, true);
		
		return $kept
			&& $left === [Prepend::STUB]
			&& $cli === false
			&& is_file($stub)
			&& is_file($this->dir . DIRECTORY_SEPARATOR . Prepend::QUEUE) === false;
	}
	
	/**
	 * RULE: while PHP's configuration names either of the plugin's stubs, or
	 * cannot be known (WP-CLI), the uninstall keeps both, inert — another
	 * directory's php.ini or .user.ini may name the other — while a file by a
	 * stub's name the plugin never wrote still goes; with neither named both
	 * go and the directory with them. Falsify: keep only the stub this
	 * request's configuration names — a site whose wp-admin still prepends
	 * prepend.php fails every request there; know the new name alone — the
	 * old stub goes while named; keep the stubs when none is named — the
	 * directory never goes; keep any file by a stub's name — a host's own
	 * file stays behind.
	 */
	public function uninstallKeepsEveryStubWhileOneIsNamed(): bool
	{
		$old = $this->dir . DIRECTORY_SEPARATOR . Prepend::STUB_OLD;
		$new = $this->dir . DIRECTORY_SEPARATOR . Prepend::STUB;
		$seen = [];
		foreach([[$old, false], [$new, false], [null, true]] as [$ini, $cli])
		{
			$this->fill();
			Prepend::ensureStub($this->dir, $old);
			$gone = BaseLifecycle::removeStore($this->dir, $ini, $cli);
			$seen[] = [$gone, $this->names(), file_get_contents($old) === BaseLifecycle::INERT_STUB
				&& file_get_contents($new) === BaseLifecycle::INERT_STUB];
		}
		$this->fill();
		file_put_contents($old, "<?php\n// a host's own file\n");
		$foreign = BaseLifecycle::removeStore($this->dir, $new);
		$foreignLeft = $this->names();
		$this->fill();
		Prepend::ensureStub($this->dir, $old);
		$none = BaseLifecycle::removeStore($this->dir, '');
		$both = [Prepend::STUB, Prepend::STUB_OLD];
		
		return $seen === [[false, $both, true], [false, $both, true], [false, $both, true]]
			&& $foreign === false && $foreignLeft === [Prepend::STUB]
			&& $none === true && is_dir($this->dir) === false;
	}
	
	/** every option and named transient through WordPress, the suffixed transients by prefix */
	public function uninstallForgetsEveryOptionAndTransient(): bool
	{
		foreach(BaseLifecycle::OPTIONS as $option)
		{
			$GLOBALS['wp']['options'][$option] = 'x';
		}
		$GLOBALS['wp']['options']['blogname'] = 'kept';
		foreach(BaseLifecycle::TRANSIENTS as $transient)
		{
			$GLOBALS['wp']['transients'][$transient] = 1;
		}
		$GLOBALS['wpdb'] = new class
		{
			public string $options = 'wp_options';
			
			public array $queries = [];
			
			public function esc_like(string $text): string
			{
				return addcslashes($text, '_%\\');
			}
			
			public function prepare(string $query, string ...$arguments): string
			{
				return str_replace('%s', "'" . $arguments[0] . "'", $query);
			}
			
			public function query(string $query): int
			{
				$this->queries[] = $query;
				
				return 1;
			}
		};
		BaseLifecycle::forget();
		$queries = implode("\n", $GLOBALS['wpdb']->queries);
		
		return $GLOBALS['wp']['options'] === ['blogname' => 'kept']
			&& $GLOBALS['wp']['transients'] === []
			&& str_contains($queries, "'\\_transient\\_ovos\\_codesafe\\_sums\\_%'")
			&& str_contains($queries, "'\\_transient\\_timeout\\_ovos\\_codesafe\\_authfail\\_%'")
			&& str_contains($queries, "'\\_transient\\_ovos\\_codesafe\\_connect\\_%'")
			&& count($GLOBALS['wpdb']->queries) === 2 * count(BaseLifecycle::TRANSIENT_PREFIXES);
	}
	
	/**
	 * RULE: codesafe's kept switch-on of core's minor releases is a site
	 * option: a single site forgets it with its own options, a network's
	 * uninstall removes it once, after every site's. Falsify: list it with
	 * the per-site options only — a network keeps the override after the
	 * plugin is gone.
	 */
	public function theNetworksOwnOptionGoesOnce(): bool
	{
		// core's kept switch-on and the automatic updates codesafe switched on: the network's, removed once
		return BaseLifecycle::SITE_OPTIONS === [CoreUpdate::OPTION, Inventory::OURS]
			&& in_array(CoreUpdate::OPTION, BaseLifecycle::OPTIONS, true)
			&& in_array(Inventory::OURS, BaseLifecycle::OPTIONS, true);
	}
	
	/**
	 * Every `ovos_codesafe_…` name the plugin's code spells is an option or a
	 * transient the uninstall removes, or a name that stores nothing (a hook,
	 * a filter, a nonce action, an error code, a global): a new option that
	 * is not added to Lifecycle fails here, not on a customer's site
	 */
	public function everyStoredNameInTheCodeIsOnTheUninstallList(): bool
	{
		$storesNothing = ['ovos_codesafe_sslverify', 'ovos_codesafe_sslverify_wporg', 'ovos_codesafe_test',
			'ovos_codesafe_unsigned', 'ovos_codesafe_version', 'ovos_codesafe_shield_prepend', 'ovos_codesafe_',
			// CONNECT's two admin-post actions
			'ovos_codesafe_connect_start', 'ovos_codesafe_connect',
			// the REST error a refused handler answers with
			'ovos_codesafe_shield',
			// the update errors that keep the plugin's folder: a package without the main file, a refused move
			'ovos_codesafe_package', 'ovos_codesafe_folder'];
		$known = array_merge(BaseLifecycle::OPTIONS, BaseLifecycle::TRANSIENTS, $storesNothing);
		$src = __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src';
		$files = array_merge(glob($src . DIRECTORY_SEPARATOR . '*.php') ?: [], glob($src . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . '*.php') ?: []);
		foreach($files as $file)
		{
			preg_match_all("~'(ovos_codesafe_[a-z0-9_]*)'~", (string)file_get_contents($file), $matches);
			foreach($matches[1] as $name)
			{
				$prefixed = false;
				foreach(BaseLifecycle::TRANSIENT_PREFIXES as $prefix)
				{
					$prefixed = $prefixed || $name === $prefix;
				}
				if(in_array($name, $known, true) === false && $prefixed === false)
				{
					return false;
				}
			}
		}
		
		return true;
	}
	
	/**
	 * RULE: a deactivation says goodbye once — a `sensor_goodbye` security
	 * event, the plugin's last word — BEFORE the consent is rewritten, so the
	 * sender still speaks for a live site; and it forgets the hello's record,
	 * so a reactivation says hello at once instead of a day later. Falsify:
	 * say it after disable() — a layer already off is what the word describes.
	 */
	public function aDeactivationSaysGoodbyeBeforeTheConsentGoesOff(): bool
	{
		$GLOBALS['wp']['options'][Hello::OPTION] = ['sig' => 'x', 'at' => time() - 100, 'next' => 0];
		$sender = $this->recorder();
		BaseLifecycle::deactivate(false, $sender, $this->dir);
		$consent = Prepend::consent($this->dir);
		$told = get_option(Hello::OPTION, []);
		
		return count($sender->said) === 1
			&& $sender->said[0]['kind'] === 'sensor_goodbye'
			&& $sender->said[0]['extra']['action'] === 'deactivated'
			// the consent still said detect when the goodbye went out
			&& $sender->said[0]['detect'] === true
			&& $consent['detect'] === false && $consent['entries'] === false
			// the hello's record stays, with the next hello a day away: this request says nothing after the goodbye
			&& ($told['sig'] ?? '') === 'x' && (int)($told['next'] ?? 0) > time() + Hello::DAY - 60;
	}
	
	/**
	 * RULE: the goodbye is the request's last word — the shutdown's hello
	 * stays quiet in the same request, since a hello after the goodbye would
	 * end the sensor case the goodbye opened; the activation hook forgets the
	 * record, so a reactivation says hello at once. Falsify: forget the
	 * record in goodbye() — maybeSend() posts a hello a moment later.
	 */
	public function theGoodbyeKeepsTheSameRequestsHelloQuietAndTheActivationSpeaks(): bool
	{
		$GLOBALS['wp']['options'][Hello::OPTION] = ['sig' => 'stale', 'at' => time() - 3 * Hello::DAY, 'next' => 0];
		$config = new Config;
		$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://c.example.test', 'api_key' => 'k'];
		$hello = new class extends Sender
		{
			/** @var list<array> */
			public array $said = [];
			
			public function __construct()
			{
				parent::__construct(new Config);
			}
			
			public function isConnected(): bool
			{
				return true;
			}
			
			public function hello(
				array $features,
			): int
			{
				$this->said[] = $features;
				
				return 202;
			}
		};
		BaseLifecycle::goodbye($this->recorder());
		$quiet = (new Hello($config, $hello, false, 'inactive', cli: false))->maybeSend();
		BaseLifecycle::activate();
		$spoke = (new Hello($config, $hello, false, 'inactive', cli: false))->maybeSend();
		
		return $quiet === false && $spoke === true && count($hello->said) === 1;
	}
	
	/**
	 * RULE: one site of a network deactivating its own copy says goodbye too
	 * — its sender stops — while the shared consent, the main site's, stays;
	 * and with no sender at all a deactivation never throws
	 */
	public function aNetworkSiteSaysGoodbyeAndLeavesTheSharedConsent(): bool
	{
		$GLOBALS['wp']['multisite'] = true;
		$GLOBALS['wp']['main_site'] = false;
		$sender = $this->recorder();
		BaseLifecycle::deactivate(false, $sender, $this->dir);
		$kept = Prepend::consent($this->dir);
		
		$GLOBALS['wp']['multisite'] = false;
		$GLOBALS['wp']['main_site'] = true;
		BaseLifecycle::deactivate(false, null, $this->dir);
		$off = Prepend::consent($this->dir);
		
		return count($sender->said) === 1
			&& $kept['detect'] === true
			&& $off['detect'] === false;
	}
	
	/**
	 * RULE: a deactivation writes every box off with its mark, the time of
	 * that write, keeping the ruleset's name and the prefix. Falsify: write
	 * the off consent without the mark — a request that loaded the plugin
	 * before WordPress saved its active plugins switches the early layers
	 * on again.
	 */
	public function aDeactivationMarksTheOffConsentWithItsTime(): bool
	{
		$before = time();
		BaseLifecycle::deactivate(false, $this->recorder(), $this->dir);
		$after = time();
		$consent = Prepend::consent($this->dir);
		$mark = $consent[Prepend::OFF_AT] ?? 0;
		
		return $mark >= $before && $mark <= $after
			&& $consent['detect'] === false && $consent['enforce'] === false && $consent['entries'] === false
			&& $consent['rules'] === self::RULES && $consent['prefix'] === 'p:';
	}
	
	/**
	 * RULE: the activation hook takes the deactivation's mark out of the
	 * consent and keeps every other field, so the plugin's next request
	 * writes the consent as its settings say; a consent without a mark is
	 * not rewritten. Falsify: leave the mark — a reactivation through the
	 * hook keeps the early layers off for ten seconds more.
	 */
	public function theActivationTakesTheMarkOutAndKeepsEveryOtherField(): bool
	{
		BaseLifecycle::deactivate(false, $this->recorder(), $this->dir);
		$marked = Prepend::consent($this->dir);
		BaseLifecycle::activate(false, $this->dir);
		$cleared = Prepend::consent($this->dir);
		$path = $this->dir . DIRECTORY_SEPARATOR . Prepend::CONSENT;
		$written = (string)file_get_contents($path);
		BaseLifecycle::activate(false, $this->dir);
		$expected = $marked;
		unset($expected[Prepend::OFF_AT]);
		
		return isset($marked[Prepend::OFF_AT]) && $cleared === $expected && (string)file_get_contents($path) === $written;
	}
	
	/**
	 * RULE: the off consent keeps a deactivation's mark the consent carries,
	 * and a new time writes a new one. Falsify: write the off consent
	 * without the mark it read — the write is refused over the mark, and the
	 * boxes another writer switched meanwhile stay as they are.
	 */
	public function disableKeepsTheMarkTheConsentCarries(): bool
	{
		$first = BaseLifecycle::disable($this->dir, 1700000000);
		$mark = Prepend::consent($this->dir)[Prepend::OFF_AT] ?? 0;
		// a writer that kept the mark switched the watch on meanwhile
		Prepend::writeConsent($this->dir, ['entries' => true] + (array)Prepend::consent($this->dir));
		$kept = BaseLifecycle::disable($this->dir);
		$consent = Prepend::consent($this->dir);
		
		return $first && $mark === 1700000000 && $kept && ($consent[Prepend::OFF_AT] ?? 0) === 1700000000
			&& $consent['entries'] === false && $consent['detect'] === false;
	}
	
	/**
	 * RULE: one site of a network deactivating its own copy leaves the
	 * shared consent exactly as it was: no box, no mark. Falsify: write the
	 * mark there too — a subsite's deactivation holds the main site's early
	 * layers off.
	 */
	public function aNetworkSiteDeactivatingItsOwnCopyLeavesTheConsentAsItWas(): bool
	{
		$GLOBALS['wp']['multisite'] = true;
		$GLOBALS['wp']['main_site'] = false;
		$path = $this->dir . DIRECTORY_SEPARATOR . Prepend::CONSENT;
		$before = (string)file_get_contents($path);
		BaseLifecycle::deactivate(false, $this->recorder(), $this->dir);
		
		return (string)file_get_contents($path) === $before;
	}
	
	/**
	 * RULE: a deactivation withdraws the plugin's cached update offer, on a
	 * network's site as on a single site: deactivated, the plugin verifies no
	 * update and keeps no folder. Falsify: leave Updater::withdraw() out of
	 * deactivate() — the offer stays for "update now" on the Plugins screen.
	 */
	public function aDeactivationWithdrawsThePluginsUpdateOffer(): bool
	{
		$cached = static fn(): object => (object)[
			'response' => ['ovos-codesafe/ovos-codesafe.php' => (object)['slug' => 'ovos-codesafe', 'new_version' => '9.9.9']],
			'no_update' => ['hello.php' => (object)['slug' => 'hello']],
		];
		$GLOBALS['wp']['site_transients']['update_plugins'] = $cached();
		BaseLifecycle::deactivate(false, $this->recorder(), $this->dir);
		$single = $GLOBALS['wp']['site_transients']['update_plugins'];
		
		$GLOBALS['wp']['multisite'] = true;
		$GLOBALS['wp']['main_site'] = false;
		$GLOBALS['wp']['site_transients']['update_plugins'] = $cached();
		BaseLifecycle::deactivate(false, $this->recorder(), $this->dir);
		$network = $GLOBALS['wp']['site_transients']['update_plugins'];
		
		return $single->response === [] && isset($single->no_update['hello.php'])
			&& $network->response === [] && isset($network->no_update['hello.php'])
			&& ($GLOBALS['wp']['site_transients_written'] ?? []) === ['update_plugins', 'update_plugins'];
	}
	
	/** a Sender that records what it was told, with the consent's detect as it stood at that moment */
	protected function recorder(): Sender
	{
		return new class($this->dir) extends Sender
		{
			/** @var list<array> */
			public array $said = [];
			
			public function __construct(
				protected string $dir,
			)
			{
				parent::__construct(new Config);
			}
			
			public function reportRefusal(
				string $kind,
				string $message = '',
				array $extra = [],
				array $context = [],
				?int $priority = null,
			): void
			{
				$this->said[] = ['kind' => $kind, 'extra' => $extra, 'detect' => Prepend::consent($this->dir)['detect'] ?? null];
			}
		};
	}
	
	/** the store as a running site leaves it: stub, deny files, consent, ruleset, queue, the watch's lists */
	protected function fill(): void
	{
		if(is_dir($this->dir) === false)
		{
			mkdir($this->dir, 0700, true);
		}
		Prepend::writeConsent($this->dir, ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'rules' => self::RULES]);
		Prepend::ensureStub($this->dir);
		Prepend::queue($this->dir, ['shield_block', 'm', ['rule' => 7]], ['ip' => '203.0.113.9', 'ua' => 'zz-bot']);
		Prepend::writeKnown($this->dir, '6.8', '1.0.3', []);
		file_put_contents($this->dir . DIRECTORY_SEPARATOR . self::RULES, '{}');
		file_put_contents($this->dir . DIRECTORY_SEPARATOR . '.htaccess', "Require all denied\n");
		file_put_contents($this->dir . DIRECTORY_SEPARATOR . 'index.php', "<?php\n");
	}
	
	/** the names in the store directory, dot files included */
	protected function names(): array
	{
		$names = [];
		foreach(scandir($this->dir) ?: [] as $name)
		{
			if($name !== '.' && $name !== '..')
			{
				$names[] = $name;
			}
		}
		
		return $names;
	}
}

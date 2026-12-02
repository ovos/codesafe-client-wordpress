<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\CoreUpdate;
use Ovos\Codesafe\Hello;
use Ovos\Codesafe\Inventory;
use Ovos\Codesafe\Lifecycle as BaseLifecycle;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Test;
use Ovos\Test\Internal;

use function addcslashes;
use function array_filter;
use function array_keys;
use function array_merge;
use function array_values;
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
use function json_decode;
use function json_encode;
use function mkdir;
use function preg_match_all;
use function rmdir;
use function scandir;
use function serialize;
use function sort;
use function sprintf;
use function str_contains;
use function str_replace;
use function strlen;
use function substr;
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
	 * RULE: codesafe's kept switch-on of core's minor releases, and the
	 * Shield's sessions and step backs, are site options: a single site forgets them with
	 * its own options, a network's uninstall removes them once, after every
	 * site's. Falsify: list one with the per-site options only — a network
	 * keeps it after the plugin is gone.
	 */
	public function theNetworksOwnOptionGoesOnce(): bool
	{
		// core's kept switch-on and the automatic updates codesafe switched on: the network's, removed once
		return BaseLifecycle::SITE_OPTIONS === [CoreUpdate::OPTION, Inventory::OURS, Adapter::SESSIONS, Adapter::STEPPED, Adapter::PULLED]
			&& in_array(CoreUpdate::OPTION, BaseLifecycle::OPTIONS, true)
			&& in_array(Inventory::OURS, BaseLifecycle::OPTIONS, true) && in_array(Adapter::SESSIONS, BaseLifecycle::OPTIONS, true)
			&& in_array(Adapter::STEPPED, BaseLifecycle::OPTIONS, true) && in_array(Adapter::PULLED, BaseLifecycle::OPTIONS, true);
	}
	
	/**
	 * RULE: the Shield's option and transient prefixes the uninstall removes
	 * are written out, never read off the Adapter — an opcode cache may keep
	 * an Adapter from before an update while this file is new — and are the
	 * Adapter's own: its sessions, its step backs, the version it last
	 * pulled with, the answer to an offer's button, the vouch not taken. Falsify: leave one out or misspell it —
	 * the uninstall leaves it behind.
	 */
	public function theShieldsNamesAreTheAdaptersOwn(): bool
	{
		return in_array(Adapter::SESSIONS, BaseLifecycle::OPTIONS, true) && in_array(Adapter::SESSIONS, BaseLifecycle::SITE_OPTIONS, true)
			&& in_array(Adapter::STEPPED, BaseLifecycle::OPTIONS, true) && in_array(Adapter::STEPPED, BaseLifecycle::SITE_OPTIONS, true)
			&& in_array(Adapter::PULLED, BaseLifecycle::OPTIONS, true) && in_array(Adapter::PULLED, BaseLifecycle::SITE_OPTIONS, true)
			&& in_array(Adapter::OUTCOME, BaseLifecycle::TRANSIENT_PREFIXES, true) && in_array(Adapter::VOUCH_FAILED, BaseLifecycle::TRANSIENT_PREFIXES, true);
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
			// the two admin-post actions that answer a Shield offer
			'ovos_codesafe_shield_step_back', 'ovos_codesafe_shield_dismiss',
			// the nonce fields the settings page's forms and a Shield offer's buttons post under
			'ovos_codesafe_nonce', 'ovos_codesafe_shield_nonce',
			// the REST error a refused handler answers with
			'ovos_codesafe_shield',
			// the field the scan's Continue posts
			'ovos_codesafe_scan_continue',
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
	 * RULE: a deactivation writes the consent with every box off, the
	 * ruleset's name and the prefix kept, and no field but the ones every
	 * consent has, so v1.0.3 and this version read and write it alike;
	 * and it hooks the end of its own request once, at shutdown, early.
	 * Falsify: write a field of the deactivation's own — v1.0.3 and this
	 * version rewrite the file for each other; leave the hook out — what a
	 * request switched on between the hook and WordPress's save stays on.
	 */
	public function aDeactivationWritesEveryBoxOffAndHooksTheEndOfItsRequest(): bool
	{
		BaseLifecycle::deactivate(false, $this->recorder(), $this->dir);
		$consent = Prepend::consent($this->dir);
		$fields = array_keys((array)json_decode(substr((string)file_get_contents($this->dir . DIRECTORY_SEPARATOR . Prepend::CONSENT), strlen(Prepend::GUARD)), true));
		sort($fields);
		$hooked = array_values(array_filter($GLOBALS['wp']['hooked'], static fn(array $hook): bool => $hook[0] === 'shutdown'));
		
		return $consent['detect'] === false && $consent['enforce'] === false && $consent['kill'] === false && $consent['entries'] === false
			&& $consent['rules'] === self::RULES && $consent['prefix'] === 'p:'
			&& $fields === ['content', 'detect', 'enforce', 'entries', 'kill', 'login_cookie', 'plugins', 'prefix', 'proxies', 'proxy_header', 'rest_prefix', 'root',
				'rules', 'seal', 'uploads', 'uploads_guard', 'written_at']
			&& count($hooked) === 1 && $hooked[0][2] === 1 && $hooked[0][3] === 0;
	}
	
	/**
	 * RULE: the end of the deactivating request writes the consent off again
	 * where the database does not list the plugin, has no list, or cannot
	 * be asked, whatever a request switched on after the hook; where it
	 * still lists the plugin (the deactivation did not happen) the consent
	 * stays as it is, byte for byte. It asks the database, never the
	 * request's own options, and writes where the hook wrote. Falsify: leave
	 * the end of the request out — what a request switched on between the
	 * hook and the save stays on; write the consent off whatever the
	 * database says — a deactivation that did not happen leaves the layers
	 * off; ask the request's own options — they were loaded before the save.
	 */
	public function theEndOfTheDeactivatingRequestSwitchesOffAgainUnlessThePluginIsStillListed(): bool
	{
		$database = new class
		{
			public string $options = 'wp_options';
			
			public string $sitemeta = 'wp_sitemeta';
			
			public int $siteid = 1;
			
			public string $last_error = '';
			
			/** @var array<string, string> what get_var() answers, by the values prepare() was handed */
			public array $rows = [];
			
			/** whether every query fails, as on a database that went away */
			public bool $fails = false;
			
			public function prepare(
				string $query,
				mixed ...$values,
			): string
			{
				return (string)($values[0] ?? '');
			}
			
			public function get_var(
				string $query,
			): ?string
			{
				$this->last_error = $this->fails ? 'MySQL server has gone away' : '';
				
				return $this->fails ? null : $this->rows[$query] ?? null;
			}
		};
		$path = $this->dir . DIRECTORY_SEPARATOR . Prepend::CONSENT;
		$on = ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => 'p:', 'root' => '/srv/wp', 'entries' => true, 'rules' => self::RULES];
		// this request's own options still list the plugin: the database's word alone may count
		$GLOBALS['wp']['options']['active_plugins'] = ['ovos-codesafe/ovos-codesafe.php'];
		BaseLifecycle::deactivate(false, $this->recorder(), $this->dir);
		$atEnd = array_values(array_filter($GLOBALS['wp']['hooked'], static fn(array $hook): bool => $hook[0] === 'shutdown'))[0][1];
		// a request switched the layers on again after the hook; then the end of the deactivating request
		$end = function(?object $wpdb, array $rows = [], bool $fails = false) use ($database, $path, $on, $atEnd): array
		{
			Prepend::writeConsent($this->dir, $on);
			$before = (string)file_get_contents($path);
			[$database->rows, $database->fails] = [$rows, $fails];
			$GLOBALS['wpdb'] = $wpdb;
			$atEnd();
			$consent = (array)Prepend::consent($this->dir);
			
			return [$consent['detect'] ?? null, $consent['entries'] ?? null, (string)file_get_contents($path) === $before];
		};
		$seen = [
			'saved' => $end($database, ['active_plugins' => serialize(['akismet/akismet.php'])]),
			'listed' => $end($database, ['active_plugins' => serialize(['akismet/akismet.php', 'ovos-codesafe/ovos-codesafe.php'])]),
			'no-row' => $end($database),
			'failed' => $end($database, ['active_plugins' => serialize(['ovos-codesafe/ovos-codesafe.php'])], true),
			'no-database' => $end(null),
		];
		
		return $seen === ['saved' => [false, false, false], 'listed' => [true, true, true], 'no-row' => [false, false, false],
			'failed' => [false, false, false], 'no-database' => [false, false, false]];
	}
	
	/**
	 * RULE: the end of the deactivating request removes every slot of the
	 * report queue that holds no record, whatever its age, and every one an
	 * earlier build left past the fixed set, so a version rolled back to
	 * finds none of them; a slot that holds a record stays and the queue
	 * file is marked, so the next version's drain hands it on. Falsify:
	 * leave the tidy out — the empty slots stay; take every slot — the
	 * record is lost.
	 */
	public function theEndOfTheDeactivatingRequestRemovesTheEmptySlots(): bool
	{
		$slot = fn(int $number): string => $this->dir . DIRECTORY_SEPARATOR . sprintf('%s%02d.php', Prepend::QUEUE_PART, $number);
		file_put_contents($slot(0), Prepend::GUARD);
		file_put_contents($slot(1), Prepend::GUARD . "\n" . json_encode([['kind' => 'shield_block', 'message' => 'kept', 'extra' => [], 'context' => [],
			'at' => time() - 1]]));
		file_put_contents($slot(20), Prepend::GUARD);
		BaseLifecycle::deactivate(false, $this->recorder(), $this->dir);
		$atEnd = array_values(array_filter($GLOBALS['wp']['hooked'], static fn(array $hook): bool => $hook[0] === 'shutdown'))[0][1];
		// no database to ask: the deactivation counts as done
		$GLOBALS['wpdb'] = null;
		$atEnd();
		$handed = [];
		Prepend::drain($this->dir, static function(string $kind, string $message) use (&$handed): void
		{
			$handed[] = $message;
		});
		
		return is_file($slot(0)) === false && is_file($slot(20)) === false && $handed === ['kept'];
	}
	
	/**
	 * RULE: where the consent file is gone by the end of the deactivating
	 * request, the end writes none: with no consent the early layers judge
	 * nothing, and the hook wrote one wherever the store can be written, so
	 * something removed it since (an uninstall in the same process). It takes
	 * the consent's lock only where the lock file is there, and makes none.
	 * Falsify: write the consent off whatever is there — a removed consent
	 * comes back; take the lock for the must-use file all the same — a
	 * removed lock file comes back.
	 */
	public function theEndOfTheDeactivatingRequestBringsBackNoFileThatWasRemoved(): bool
	{
		BaseLifecycle::deactivate(false, $this->recorder(), $this->dir);
		$atEnd = array_values(array_filter($GLOBALS['wp']['hooked'], static fn(array $hook): bool => $hook[0] === 'shutdown'))[0][1];
		$consent = $this->dir . DIRECTORY_SEPARATOR . Prepend::CONSENT;
		$lock = $this->dir . DIRECTORY_SEPARATOR . Prepend::CONSENT_LOCK;
		$hooked = [is_file($consent), is_file($lock)];
		// the consent removed after the hook, its lock file still there; no database to ask, which the end reads as not listing
		unlink($consent);
		$atEnd();
		$consentGone = [is_file($consent), is_file($lock)];
		// both removed, as an uninstall removes them
		unlink($lock);
		$atEnd();
		
		return $hooked === [true, true] && $consentGone === [false, true] && is_file($consent) === false && is_file($lock) === false;
	}
	
	/**
	 * RULE: a network-wide deactivation switches the shared consent off from
	 * whichever site it runs on, one that is not the main site included (as
	 * WP-CLI runs it for another site's address), and hooks the end of its
	 * request. Falsify: ask only whether this site drives the store — a
	 * network-wide deactivation run from another site leaves the early
	 * layers on for every site.
	 */
	public function aNetworkWideDeactivationFromAnotherSiteSwitchesTheConsentOff(): bool
	{
		$GLOBALS['wp']['multisite'] = true;
		$GLOBALS['wp']['main_site'] = false;
		BaseLifecycle::deactivate(true, $this->recorder(), $this->dir);
		
		return Prepend::consent($this->dir)['detect'] === false
			&& count(array_filter($GLOBALS['wp']['hooked'], static fn(array $hook): bool => $hook[0] === 'shutdown')) === 1;
	}
	
	/**
	 * RULE: the activation hook leaves the consent as it is, byte for byte,
	 * on a running site as after a deactivation: the plugin's first request
	 * switches the layers on as its settings say. Falsify: write the
	 * consent from the activation hook — its request runs before WordPress
	 * lists the plugin, and on a network for any one site.
	 */
	public function theActivationLeavesTheConsentAsItIs(): bool
	{
		$path = $this->dir . DIRECTORY_SEPARATOR . Prepend::CONSENT;
		$running = (string)file_get_contents($path);
		BaseLifecycle::activate();
		$kept = (string)file_get_contents($path) === $running;
		BaseLifecycle::deactivate(false, $this->recorder(), $this->dir);
		$off = (string)file_get_contents($path);
		BaseLifecycle::activate();
		
		return $kept && (string)file_get_contents($path) === $off && Prepend::consent($this->dir)['detect'] === false;
	}
	
	/**
	 * RULE: one site of a network deactivating its own copy leaves the
	 * shared consent exactly as it was and hooks nothing at the end of its
	 * request. Falsify: switch the consent off there too — a subsite's
	 * deactivation switches the main site's early layers off.
	 */
	public function aNetworkSiteDeactivatingItsOwnCopyLeavesTheConsentAsItWas(): bool
	{
		$GLOBALS['wp']['multisite'] = true;
		$GLOBALS['wp']['main_site'] = false;
		$path = $this->dir . DIRECTORY_SEPARATOR . Prepend::CONSENT;
		$before = (string)file_get_contents($path);
		BaseLifecycle::deactivate(false, $this->recorder(), $this->dir);
		
		return (string)file_get_contents($path) === $before
			&& array_filter($GLOBALS['wp']['hooked'], static fn(array $hook): bool => $hook[0] === 'shutdown') === [];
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

<?php
declare(strict_types=1);

namespace Ovos\Codesafe;

use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Prepend;
use Throwable;

use function add_action;
use function array_filter;
use function array_map;
use function array_unique;
use function array_values;
use function call_user_func;
use function class_exists;
use function constant;
use function defined;
use function delete_option;
use function delete_site_option;
use function delete_transient;
use function dirname;
use function file_get_contents;
use function file_put_contents;
use function function_exists;
use function get_option;
use function get_sites;
use function implode;
use function in_array;
use function ini_get;
use function is_array;
use function is_dir;
use function is_file;
use function is_link;
use function is_multisite;
use function is_object;
use function is_string;
use function method_exists;
use function plugin_basename;
use function preg_match;
use function preg_quote;
use function realpath;
use function restore_current_blog;
use function rmdir;
use function rtrim;
use function scandir;
use function str_contains;
use function str_replace;
use function strtolower;
use function switch_to_blog;
use function time;
use function trim;
use function unlink;
use function update_option;

use const DIRECTORY_SEPARATOR;
use const PHP_SAPI;

/**
 * What happens when the plugin stops (security audit 2026-10-03 M16).
 *
 * Deactivation: the prepend layer reads the consent the plugin last wrote and
 * runs whether or not the plugin does — before 1.0.3 a deactivated plugin
 * kept blocking and recording for as long as PHP prepended the stub. The
 * consent is rewritten with every box off, so the layer judges and records
 * nothing from the next request; the stub stays, because PHP fails every
 * request whose prepend file is gone.
 *
 * Uninstall: every option and transient the plugin ever writes, on every site
 * of a network, and the store with the visitors' addresses and user agents in
 * its queues. The stub alone may survive, rewritten to do nothing, where a
 * PHP configuration names it (stubNamed()) — the operator removes the
 * auto_prepend_file line, then the directory.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
final class Lifecycle
{
	/**
	 * Every option the plugin writes — Config::OPTION and the state the
	 * features keep. Enumerated from the code: Config, Inventory, Plugin,
	 * ScanRunner, Entries, Compiled, Code, Hello, Rollup, CoreUpdate and the Shield's
	 * sessions and step backs (site options — on a single site the same
	 * row; on a network SITE_OPTIONS removes them once)
	 */
	public const OPTIONS = [
		Config::OPTION,
		'ovos_codesafe_inventory',
		'ovos_codesafe_inventory_dirty',
		'ovos_codesafe_lost_class',
		Plugin::OPTION_ANNOUNCED,
		ScanRunner::OPTION,
		ScanRunner::LOCK,
		ScanRunner::JUDGING,
		Entries::OPTION,
		Entries::LOCK,
		// Compiled::OPTION, Compiled::SEEN and Compiled::LOCK by their values, as the Adapter's below
		'ovos_codesafe_compiled',
		'ovos_codesafe_compiled_seen',
		'ovos_codesafe_compiled_lock',
		// Code::OPTION and Code::LOCK by their values
		'ovos_codesafe_code',
		'ovos_codesafe_code_lock',
		Hello::OPTION,
		Rollup::OPTION_REFUSED,
		CoreUpdate::OPTION,
		Inventory::OURS,
		// Adapter::SESSIONS, Adapter::STEPPED, Adapter::PULLED, Adapter::STUB_SEEN, Adapter::EXPOSED and
		// Adapter::STORE_NOTED by their values: an opcode cache may keep an Adapter from before them
		'ovos_codesafe_shield_sessions',
		'ovos_codesafe_shield_stepped',
		'ovos_codesafe_shield_pulled',
		'ovos_codesafe_shield_stub',
		'ovos_codesafe_shield_exposed',
		'ovos_codesafe_shield_store',
	];
	
	/** the network's own options a multisite uninstall removes once, after every site's */
	public const SITE_OPTIONS = [
		CoreUpdate::OPTION,
		Inventory::OURS,
		'ovos_codesafe_shield_sessions',
		'ovos_codesafe_shield_stepped',
		'ovos_codesafe_shield_pulled',
		'ovos_codesafe_shield_exposed',
		'ovos_codesafe_shield_store',
	];
	
	/**
	 * The options of OPTIONS that 1.0.3 knows nothing of, the noted stub
	 * aside: the deactivation removes them (forgetNewer()), so the uninstall
	 * of a version rolled back to leaves none behind
	 */
	public const NEWER_OPTIONS = [
		'ovos_codesafe_lost_class',
		'ovos_codesafe_shield_sessions',
		'ovos_codesafe_shield_stepped',
		'ovos_codesafe_shield_pulled',
		'ovos_codesafe_shield_exposed',
		'ovos_codesafe_shield_store',
	];
	
	/** the transients of TRANSIENT_PREFIXES that 1.0.3 knows nothing of, removed with NEWER_OPTIONS */
	public const NEWER_TRANSIENT_PREFIXES = [
		'ovos_codesafe_shield_outcome_',
		'ovos_codesafe_shield_vouch_failed_',
	];
	
	/** the option a request notes the stub its PHP prepends in (Adapter::STUB_SEEN), by its value as OPTIONS names it */
	protected const STUB_SEEN = 'ovos_codesafe_shield_stub';
	
	/** the SAPIs that read no web server's configuration: an uninstall there cannot know whether PHP prepends the stub (stubNamed()) */
	public const BLIND_SAPIS = ['cli', 'phpdbg', 'embed'];
	
	/**
	 * The transients with a fixed name: the Updater's release cache and the
	 * two report budgets. The ones with a suffix — Checksums' `_sums_<version>`,
	 * Security's `_authfail_<scope>_<md5>`, Connect's, the Shield's answer to
	 * an offer's button, by user id, and its vouch not taken, by session key —
	 * go by PREFIX (TRANSIENT_PREFIXES)
	 */
	public const TRANSIENTS = [
		'ovos_codesafe_latest_release',
		'ovos_codesafe_security_rate',
		'ovos_codesafe_404_rate',
	];
	
	public const TRANSIENT_PREFIXES = [
		'ovos_codesafe_sums_',
		'ovos_codesafe_authfail_',
		Connect::TRANSIENT_PREFIX,
		// Adapter::OUTCOME and Adapter::VOUCH_FAILED by their values, as SESSIONS above
		'ovos_codesafe_shield_outcome_',
		'ovos_codesafe_shield_vouch_failed_',
	];
	
	/**
	 * What the stub becomes on uninstall while PHP still names it: valid PHP
	 * that does nothing, and says what to do
	 */
	public const INERT_STUB = "<?php\n"
		. "// ovos codesafe was uninstalled. PHP's auto_prepend_file still names this file:\n"
		. "// remove that line from your PHP configuration (php.ini, .user.ini or .htaccess),\n"
		. "// then delete this directory. Until then this file does nothing.\n";
	
	/**
	 * The files by name the plugin writes into a store directory, in every
	 * version: the consent, the queue, the slots' claim, the watch's two
	 * lists, their locks, the two stubs, 1.0.2's names and the ruleset's
	 * first. Written out, not read off Prepend: a Prepend.php an opcode
	 * cache keeps from before an update names fewer
	 */
	public const STORE_NAMES = ['shield-consent.php', 'shield-consent.lock', 'shield-reports.php', 'shield-reports.lock', 'shield-reports-claimed.php',
		'shield-reports-given-up.php', 'entries.php', 'entries-seen.php', 'entries-seen.lock', 'codesafe-shield.php', 'prepend.php', 'shield-consent.json', 'shield-reports.json', 'entries.json',
		'entries-seen.json', 'shield.json'];
	
	/**
	 * The files by pattern the plugin writes there: the slots, a ruleset
	 * with the kernel's lock, failed pull, second copy and temp beside it, a
	 * data file's temp and a stub's
	 */
	public const STORE_PATTERNS = [
		'~^shield-reports-[0-9]{2}\.php$~',
		'~^shield(?:-[0-9a-f]{24})?\.json(?:\.lock|\.failed|\.second|\.[0-9a-f]{24}\.tmp)?$~',
		'~^(?:shield-consent|shield-reports|shield-reports-claimed|entries|entries-seen)\.php\.[0-9a-f]{16}\.tmp\.php$~',
		'~^(?:codesafe-shield|prepend|ovos-codesafe-shield)\.[0-9a-f]{16}\.tmp$~',
	];
	
	/** the deny files a store directory is made with (Adapter::made()), each removed only while it holds this text */
	public const STORE_DENY = [
		'.htaccess' => "# ovos codesafe: the shield's rule cache is read by PHP alone\nRequire all denied\n",
		'index.php' => "<?php\n// silence is golden\n",
	];
	
	/**
	 * register_deactivation_hook: the plugin's cached update offer withdrawn,
	 * since a deactivated plugin verifies no update (Updater::withdraw()); the
	 * goodbye, while the sender still speaks for a live site; then every box
	 * of the consent off, and the must-use file removed whatever that write
	 * did — unless this is one site of a network deactivating its own copy,
	 * whose word never drove the shared store (Config::ownsSharedStore).
	 * Where no store directory can be written, the consent is switched off
	 * where the early layers read it all the same: emptied or removed where
	 * it cannot be written whole (Prepend::writeConsent())
	 *
	 * @param ?Sender $sender the plugin's, unless a test hands its own
	 * @param string $dir the store directory, unless a test hands its own
	 */
	public static function deactivate(
		mixed $networkWide = false,
		?Sender $sender = null,
		string $dir = '',
	): void
	{
		try
		{
			// the main file beside src/, named as active_plugins names it
			Updater::withdraw(plugin_basename(dirname(__DIR__) . DIRECTORY_SEPARATOR . 'ovos-codesafe.php'));
			$sender ??= Plugin::instance()?->sender;
			self::goodbye($sender);
			if($networkWide !== true && (new Config())->ownsSharedStore() === false)
			{
				return;
			}
			$dir = $dir !== '' ? $dir : Adapter::storeDir();
			$dir = $dir !== '' ? $dir : Adapter::storePaths()['store'];
			if($dir === '')
			{
				self::removeMuPlugin();
				self::forgetNewer();
				
				return;
			}
			// WordPress saves its active plugins after this hook, and a request that runs the plugin until then may switch the
			// layers on again: the end of this request switches them off once more, early at shutdown, before other plugins'
			// shutdown work can delay or stop it
			$atEnd = static function() use ($dir, $sender): void
			{
				self::deactivated($dir, $sender);
			};
			// guarded where the Guard loads, hooked even where it does not (behindGuard()): the deactivation must never lose its end
			add_action('shutdown', self::behindGuard($atEnd), 1, 0);
			try
			{
				self::disable($dir);
			}
			finally
			{
				self::removeMuPlugin();
			}
		}
		catch(Throwable)
		{
			// a deactivation never fails on our account
		}
	}
	
	/**
	 * The end of the deactivating request (deactivate()): WordPress has saved
	 * its active plugins by then. Where the database does not list the
	 * plugin, or cannot be asked, the consent in $dir is written off again
	 * and the must-use file removed, each under the consent's lock, so a
	 * request that ran the plugin after the hook and switched them on goes
	 * first and is undone. Where it still lists it, the deactivation did not
	 * happen and nothing changes. Where the consent file is gone, nothing is
	 * written unless a request that held the lock wrote one meanwhile:
	 * without it the early layers judge nothing, and an uninstall in the
	 * same process (`wp plugin uninstall --deactivate`) removed the store.
	 * Where the lock file is gone too, no request holds the lock: nothing is
	 * waited for, and the must-use file goes without the lock, since taking
	 * it would make the lock file again. Then the report queue: what its
	 * slots hold handed to $sender (Adapter::drainAll()), which posts it at
	 * this request's end, and every slot removed, so a version rolled back
	 * to, which reads none of them, finds none. Never throws
	 */
	public static function deactivated(
		string $dir,
		?Sender $sender = null,
	): void
	{
		try
		{
			try
			{
				// an Adapter from before an update, kept by an opcode cache, cannot ask: off, as below
				$active = method_exists(Adapter::class, 'activeInDatabase') && Adapter::activeInDatabase();
			}
			catch(Throwable)
			{
				// off, as the hook wrote it: a plugin still active switches the layers on again at its next request
				$active = false;
			}
			if($active)
			{
				return;
			}
			// the deactivation happened: what a version rolled back to cannot know of goes now
			self::forgetNewer();
			$there = static fn(string $name): bool => is_file($dir . DIRECTORY_SEPARATOR . $name);
			// the consent's lock, which a must-use stage loaded before an update to this version knows nothing of
			$locked = static fn(): bool => self::prependHas('CONSENT_LOCK') && self::prependHas('consentLocked') && self::prependHas('CONSENT_OFF_WAIT_MS')
				&& $there(Prepend::CONSENT_LOCK);
			try
			{
				// the hook wrote the consent wherever the store can be written; if it is gone now, something removed it since (an
				// uninstall). A request that checked the database before WordPress saved may hold the lock while it writes one: the
				// file is looked for again once that request lets go
				if($there(Prepend::CONSENT)
					|| ($locked() && Prepend::consentLocked($dir, static fn(): bool => $there(Prepend::CONSENT), Prepend::CONSENT_OFF_WAIT_MS)))
				{
					self::disable($dir);
				}
			}
			finally
			{
				// a request that checked the database before WordPress saved and holds the lock writes the file first; without the
				// lock file no request holds the lock
				if($locked())
				{
					Prepend::consentLocked($dir, self::removeMuPlugin(...), Prepend::CONSENT_OFF_WAIT_MS);
				}
				else
				{
					self::removeMuPlugin();
				}
			}
			// the layers queue nothing now: every slot without a record goes, and the queue file is marked for the others, whose
			// writer may have died before its mark; their records go to the Sender, then their slots. WordPress's shutdown hook runs
			// before the Sender's flush, which posts them; an Adapter from before an update, kept by an opcode cache, has no such drain
			if(self::prependHas('tidyQueue'))
			{
				Prepend::tidyQueue($dir, true);
				if($sender !== null && method_exists(Adapter::class, 'drainAll') && Adapter::drainAll($dir, $sender) > 0)
				{
					Prepend::tidyQueue($dir, true);
				}
			}
		}
		catch(Throwable)
		{
			// a deactivation never fails on our account
		}
	}
	
	/**
	 * The plugin's last word: a `sensor_goodbye` security event on the
	 * ordinary queue, posted by this request's shutdown flush with the
	 * admin's account on it. The hello's record is kept with its next word
	 * a day away: a hello after the goodbye, in this same request's
	 * shutdown, would end the case the goodbye opens
	 */
	public static function goodbye(
		?Sender $sender,
	): void
	{
		$sender?->reportRefusal(Sensors::KIND_GOODBYE, 'plugin deactivated', ['action' => 'deactivated']);
		$told = get_option(Hello::OPTION, []);
		$told = is_array($told) ? $told : [];
		update_option(Hello::OPTION, [
			'sig' => (string)($told['sig'] ?? ''),
			'at' => (int)($told['at'] ?? 0),
			'next' => time() + Hello::DAY,
		], false);
	}
	
	/**
	 * register_activation_hook: the hello's record forgotten, so a
	 * reactivated plugin says hello at once — the word that ends the goodbye's
	 * case — instead of a day later
	 */
	public static function activate(): void
	{
		delete_option(Hello::OPTION);
	}
	
	/**
	 * The consent with everything off: the layer reads it, judges nothing and
	 * records nothing. The ruleset's name is kept, so a reactivation finds its
	 * rules again. It waits for the consent's lock as long as a deactivation's
	 * write may (Prepend::CONSENT_OFF_WAIT_MS): the off switch must not be
	 * written over by a writer that read the file before it
	 */
	public static function disable(
		string $dir,
	): bool
	{
		$current = Prepend::consent($dir);
		
		// a must-use stage loaded before an update to this version writes without waiting
		return Prepend::writeConsent($dir, [
			'detect' => false,
			'enforce' => false,
			'kill' => false,
			'prefix' => (string)($current['prefix'] ?? ''),
			'root' => (string)($current['root'] ?? ''),
			'entries' => false,
		], null, self::prependHas('CONSENT_OFF_WAIT_MS') ? Prepend::CONSENT_OFF_WAIT_MS : null);
	}
	
	/**
	 * Whether the Prepend class loaded has $member, a constant or a method:
	 * one loaded before an update to this version may lack it, and so may
	 * the Adapter, whose own Adapter::prependHas() is therefore not asked
	 */
	protected static function prependHas(
		string $member,
	): bool
	{
		return defined(Prepend::class . '::' . $member) || method_exists(Prepend::class, $member);
	}
	
	/** the Shield's mu-plugin stage goes with the plugin (Prepend::ensureMuPlugin) */
	protected static function removeMuPlugin(): void
	{
		if(defined('WPMU_PLUGIN_DIR'))
		{
			Prepend::removeMuPlugin((string)constant('WPMU_PLUGIN_DIR'));
		}
	}
	
	/**
	 * uninstall.php: the options and transients of every site, then the store.
	 * The stub stays, inert, wherever a configuration may name it
	 * (stubNamed()): the prepend lines each site's requests noted are read
	 * before the options go; WP-CLI is told so (told())
	 */
	public static function uninstall(): void
	{
		$noted = [];
		if(function_exists('is_multisite') && is_multisite())
		{
			foreach(get_sites(['fields' => 'ids', 'number' => 0]) as $site)
			{
				switch_to_blog((int)$site);
				$noted[] = get_option(self::STUB_SEEN, '');
				self::forget();
				restore_current_blog();
			}
			foreach(self::SITE_OPTIONS as $option)
			{
				delete_site_option($option);
			}
		}
		else
		{
			$noted[] = get_option(self::STUB_SEEN, '');
			self::forget();
		}
		
		self::removeMuPlugin();
		$stubDir = Adapter::stubDir();
		$dataDir = Adapter::storeDir();
		if($dataDir !== '' && $dataDir !== $stubDir)
		{
			self::removeStore($dataDir, null);
		}
		if($stubDir !== '')
		{
			$keep = self::stubNamed($stubDir, array_values(array_filter($noted, 'is_string')));
			if(self::removeStore($stubDir, null, $keep) === false && $keep)
			{
				self::told(rtrim($stubDir, '/\\'));
			}
		}
	}
	
	/**
	 * Whether a PHP configuration may name a stub in $dir, so the uninstall
	 * keeps it, inert (removeStore()): removing a file PHP prepends fails
	 * every request, so the stub goes only where nothing says one may. Kept
	 * on a SAPI that reads no web server's configuration ($sapi, PHP's own
	 * by default; BLIND_SAPIS: WP-CLI); where a request of the site ever
	 * noted PHP prepending a stub of this plugin's ($noted, Adapter::STUB_SEEN,
	 * whatever path it spells), as a front end's own pool or vhost may set it
	 * where wp-admin's requests do not; where this request's
	 * auto_prepend_file names one ($ini, PHP's own by default), spelled as
	 * $dir is or resolving to the same file (a release folder reached
	 * through a link); or where an auto_prepend_file line names a stub of
	 * this plugin's folder (Adapter::DIR) in a .user.ini (by PHP's
	 * user_ini.filename), .htaccess or php.ini of the site's own folder or
	 * the one above it ($roots, ABSPATH's by default), a commented line not
	 * counted. Where none does, the stub goes with the store, and no file is
	 * left that tells of a line no configuration holds
	 *
	 * @param list<string> $noted
	 * @param ?list<string> $roots
	 */
	public static function stubNamed(
		string $dir,
		array $noted = [],
		?string $ini = null,
		?array $roots = null,
		?string $sapi = null,
	): bool
	{
		// the command line reads its own configuration, never the web server's that prepends the stub
		if(in_array($sapi ?? PHP_SAPI, self::BLIND_SAPIS, true))
		{
			return true;
		}
		// a request of the site saw PHP prepend a stub: another pool or vhost may still name this one
		foreach($noted as $named)
		{
			if(trim($named) !== '')
			{
				return true;
			}
		}
		$ini ??= function_exists('ini_get') ? (string)ini_get('auto_prepend_file') : '';
		foreach(Prepend::STUB_NAMES as $name)
		{
			if(self::samePath($ini, $dir . DIRECTORY_SEPARATOR . $name))
			{
				return true;
			}
		}
		$roots ??= defined('ABSPATH') ? [(string)constant('ABSPATH'), dirname((string)constant('ABSPATH'))] : [];
		$userIni = function_exists('ini_get') ? trim((string)ini_get('user_ini.filename')) : '';
		$stubs = implode('|', array_map(static fn(string $name): string => preg_quote($name, '~'), Prepend::STUB_NAMES));
		// a line that sets auto_prepend_file (php.ini, .user.ini, an .htaccess php_value) to a stub in the plugin's folder
		$line = '~^[ \t]*(?:php_(?:admin_)?value[ \t]+)?auto_prepend_file\b[^\r\n]*' . preg_quote(Adapter::DIR, '~') . '[\\\\/](?:' . $stubs . ')~im';
		foreach($roots as $root)
		{
			foreach(array_unique([$userIni === '' ? '.user.ini' : $userIni, '.htaccess', 'php.ini']) as $file)
			{
				// a configuration file is small: one past a megabyte is read no further
				$text = @file_get_contents(rtrim($root, '/\\') . DIRECTORY_SEPARATOR . $file, false, null, 0, 1048576);
				if(is_string($text) && preg_match($line, $text) === 1)
				{
					return true;
				}
			}
		}
		
		return false;
	}
	
	/**
	 * Whether $named, a path a configuration gives, is the file at $path:
	 * spelled alike (slashes, case and a trailing slash aside), or resolving
	 * to the same file, as a path through a linked release folder does
	 */
	protected static function samePath(
		string $named,
		string $path,
	): bool
	{
		if(trim($named) === '')
		{
			return false;
		}
		$same = static fn(string $spelled): string => strtolower(rtrim(str_replace('\\', '/', trim($spelled)), '/'));
		if($same($named) === $same($path))
		{
			return true;
		}
		$real = @realpath(trim($named));
		$there = @realpath($path);
		
		return is_string($real) && is_string($there) && $same($real) === $same($there);
	}
	
	/**
	 * The uninstall's word where it kept $dir's stub: on WP-CLI, a warning
	 * that says which file stays and what removes it. Nothing on the
	 * dashboard, whose AJAX answer a line of text would break
	 */
	protected static function told(
		string $dir,
	): void
	{
		if(class_exists('WP_CLI', false) === false || method_exists('WP_CLI', 'warning') === false)
		{
			return;
		}
		$kept = array_values(array_filter(Prepend::STUB_NAMES, static fn(string $name): bool => is_file($dir . DIRECTORY_SEPARATOR . $name)));
		$message = 'ovos codesafe kept ' . implode(' and ', array_map(static fn(string $name): string => $dir . DIRECTORY_SEPARATOR . $name, $kept))
			. ', which now does nothing: a PHP configuration this command cannot read may still prepend it, and PHP fails every request whose'
			. ' prepend file is gone. Remove the auto_prepend_file line from your PHP configuration, then delete ' . $dir . '.';
		call_user_func(['WP_CLI', 'warning'], $message);
	}
	
	/**
	 * This site's options and transients: the named ones through WordPress
	 * (an object cache forgets them too), the suffixed transients straight
	 * from the options table (forgetPrefixed())
	 */
	public static function forget(): void
	{
		foreach(self::OPTIONS as $option)
		{
			delete_option($option);
		}
		foreach(self::TRANSIENTS as $transient)
		{
			delete_transient($transient);
		}
		self::forgetPrefixed(self::TRANSIENT_PREFIXES);
	}
	
	/**
	 * At the deactivation: what this version keeps that 1.0.3 knows nothing
	 * of (NEWER_OPTIONS, the network's copy on a network too, and
	 * NEWER_TRANSIENT_PREFIXES), so a rollback's own uninstall leaves none of
	 * it. The noted stub (STUB_SEEN) stays: the uninstall that follows reads
	 * it to keep the stub a web server prepends. Activated again, the plugin
	 * pulls once and vouches for each session at its next admin page. Never
	 * throws
	 */
	public static function forgetNewer(): void
	{
		try
		{
			$network = function_exists('is_multisite') && is_multisite();
			foreach(self::NEWER_OPTIONS as $option)
			{
				delete_option($option);
				if($network)
				{
					delete_site_option($option);
				}
			}
			self::forgetPrefixed(self::NEWER_TRANSIENT_PREFIXES);
		}
		catch(Throwable)
		{
			// a deactivation never fails on our account
		}
	}
	
	/**
	 * The transients whose names start with one of $prefixes, straight from
	 * the options table — an object cache lets those expire by themselves,
	 * the longest within thirty days
	 *
	 * @param list<string> $prefixes
	 */
	protected static function forgetPrefixed(
		array $prefixes,
	): void
	{
		global $wpdb;
		if(isset($wpdb) === false || is_object($wpdb) === false)
		{
			return;
		}
		foreach($prefixes as $prefix)
		{
			foreach(['_transient_', '_transient_timeout_'] as $kind)
			{
				$wpdb->query($wpdb->prepare(
					"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s",
					$wpdb->esc_like($kind . $prefix) . '%',
				));
			}
		}
	}
	
	/**
	 * The store's files gone, and the directory with them — unless $ini (PHP's
	 * auto_prepend_file) names one of its stubs (Prepend::STUB_NAMES), or
	 * $keepStub says PHP's configuration cannot be known: then every stub of
	 * this plugin's stays as INERT_STUB, the one not named too, since another
	 * directory's configuration may name it and removing a file PHP prepends
	 * fails every request. Only files directly in $dir that the plugin
	 * writes (ownsName()) are touched, never a subdirectory, what a link
	 * points at, or another file CODESAFE_STORE_DIR's directory holds: the
	 * directory goes only where nothing else is left in it. Returns whether
	 * the directory itself is gone
	 */
	public static function removeStore(
		string $dir,
		?string $ini,
		bool $keepStub = false,
	): bool
	{
		$dir = rtrim($dir, '/\\');
		if(is_dir($dir) === false || is_link($dir))
		{
			return false;
		}
		$same = static fn(string $path): string => strtolower(rtrim(str_replace('\\', '/', trim($path)), '/'));
		$names = static fn(string $name): bool => $ini !== null && trim($ini) !== '' && $same($ini) === $same($dir . DIRECTORY_SEPARATOR . $name);
		// one stub named, or the configuration unknown: another directory's php.ini or .user.ini may name the other, so both stay
		$prepended = $keepStub || in_array(true, array_map($names, Prepend::STUB_NAMES), true);
		$keeps = static function(string $name, string $path) use ($prepended, $names): bool
		{
			if($prepended === false || in_array($name, Prepend::STUB_NAMES, true) === false)
			{
				return false;
			}
			// unreadable reads as no file of this plugin's
			$text = (string)@file_get_contents($path);
			
			// the one named, or this plugin's: its marker, or the inert text an earlier uninstall left
			return $names($name) || str_contains($text, Prepend::STUB_MARKER) || $text === self::INERT_STUB;
		};
		$kept = false;
		
		foreach(scandir($dir) ?: [] as $name)
		{
			$path = $dir . DIRECTORY_SEPARATOR . $name;
			if($name === '.' || $name === '..' || is_link($path) || is_file($path) === false || self::ownsName($name, $path) === false)
			{
				continue;
			}
			if($keeps($name, $path))
			{
				// by rename, never in place: a cut stub would fail every request PHP prepends it to; beside a Prepend from before an
				// update, kept by an opcode cache, which has no such rename, it is written in place
				$replaced = static fn(): bool => self::prependHas('replaceFile') ? Prepend::replaceFile($path, self::INERT_STUB)
					: @file_put_contents($path, self::INERT_STUB) !== false;
				$kept = ((string)@file_get_contents($path) === self::INERT_STUB || $replaced()) || $kept;
				
				continue;
			}
			@unlink($path);
		}
		
		return $kept === false && @rmdir($dir);
	}
	
	/**
	 * Whether $name, a file in a store directory, is one the plugin writes
	 * (STORE_NAMES, STORE_PATTERNS), or the deny .htaccess or index.php
	 * holding the plugin's own text (STORE_DENY)
	 */
	public static function ownsName(
		string $name,
		string $path,
	): bool
	{
		if(in_array($name, self::STORE_NAMES, true))
		{
			return true;
		}
		foreach(self::STORE_PATTERNS as $pattern)
		{
			if(preg_match($pattern, $name) === 1)
			{
				return true;
			}
		}
		
		// the two files a folder of another's may hold already: only where each is the text the plugin writes
		return isset(self::STORE_DENY[$name]) && (string)@file_get_contents($path) === self::STORE_DENY[$name];
	}
	
	/**
	 * $callback behind a Guard, or as it is where Guard's file is not there:
	 * an update that copies the files one by one can bring this file before
	 * it, beside a Plugin of the version before, and the request then runs
	 * as that version did, without the Guard
	 */
	protected static function behindGuard(
		callable $callback,
	): callable
	{
		return class_exists(Guard::class) ? new Guard($callback) : $callback;
	}
}

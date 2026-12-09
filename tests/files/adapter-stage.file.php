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
 *   claim() answering the one stashed report — the adapter registered, and
 *   claiming twice;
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
 *   BODY_MAX — judging a block, the settings line, the hits and a nudge;
 * - `real-older`: a released kernel (`kernel`, a file the test took from
 *   git) loaded first, and its own module where `module` names one, else
 *   the plugin's as the adapter loads it: a block judged, the settings
 *   line, the consent's seal and every warning raised;
 * - `real-older-sync` (php-cgi): the same kernel and the plugin's module,
 *   then syncPrepend() on a site under `site`: whether the must-use file
 *   was written;
 * - `real-older-cured`: the next request on that site — the must-use file
 *   (`mu`) first, then the released kernel only where no kernel is loaded,
 *   as php-library's loader does — judging as `real-older`;
 * - `no-platform`: a kernel without Platform, as php-library's up to
 *   v8.5.46: whether the adapter and Prepend.php include the module;
 * - `mu-switches` (php-cgi): syncPrepend() with the plugin's own kernel
 *   as the Shield is on, killed, on, detection off, not connected: whether
 *   the must-use file is there after each;
 * - `mu-line` (php-cgi): the settings line with the must-use file the plugin
 *   wrote, then with another plugin's file by its name: whether it says
 *   wp-activate.php is judged by nothing.
 * - `released-prepend` (php-cgi): a released Prepend.php loaded first with
 *   its own kernel and module, as a request that began before an update:
 *   the plugin's start, the settings line, a request a rule refuses, and
 *   a deactivation at its shutdown;
 * - `released-adapter`: a released Adapter.php with its Prepend, kernel and
 *   module (`released`, one folder), as an opcode cache keeps them after an
 *   update, beside this version's Settings and Lifecycle: the settings
 *   page's Shield rows, then a deactivation and the end of its request,
 *   each over the Shield on and its must-use file, then the uninstall's
 *   names and its removal of the store where PHP's configuration cannot be
 *   known: whether the stub is the inert one;
 * - `drain-throws` (php-cgi): a report queued before WordPress, the Sender
 *   throwing at the first report it is handed, and a request the prepend
 *   layer marked with two observes: what reached the Sender;
 * - `drain-quiet`: a page's end without APCu — the Sender's flush with
 *   nothing to send, the drain over an empty queue — then a drain over
 *   one refusal: whether the spool's class was loaded after each;
 * - `pull-side` (php-cgi, since tick() pulls on no command line): the
 *   plugin's Kernel.php with a pull side whose fault is `fault` (paired()
 *   and pairFault() stubbed to say it, the kernel's own renamed out of
 *   reach; none at all where `fault` is null), and a page whose pull
 *   fails: the missed class kept;
 * - `tidy-where` (php-cgi, since tick() runs the CLI's WP-Cron drain alone
 *   there): an empty slot of this build and one of an earlier build past
 *   the 16, and tick() as a front page, an AJAX call, a WP-Cron run and a
 *   wp-admin page, each saying whether each slot stayed;
 * - `note-stub` (php-cgi, run with an auto_prepend_file or none): two
 *   requests' judge(): the stub each noted (Adapter::STUB_SEEN) and how
 *   often the option was written by then;
 * - `exposure` (php-cgi, or the command line): the store under a site's
 *   content folder, and tick() as a front page, a wp-admin page, then four
 *   WP-Cron runs: the second at once, the third with the last check noted
 *   an hour ahead, the fourth due with the web server refusing: what each
 *   asked of the site's address, what it noted, and the admin notice for
 *   an administrator and for a user without the capability;
 * - `cli-cron`: a refusal's report queued before WordPress in a store that
 *   cannot lock (a file at the lock's name that is no lock), a page's drain,
 *   and tick() on the command line as a command and as a WP-Cron run: what
 *   reached the Sender, its flushes, and the slots left after each;
 * - `front-realpath` (php-cgi): a steady front page after an earlier one —
 *   the sync, the judge, the drain of a waiting report and the end of the
 *   request — beside a stub temp a dead writer left: whether a path
 *   resolved before stays in PHP's realpath cache after each step, what
 *   the drain handed on, and whether the end of the earlier page, which
 *   pulled, and this one's, which did not, left their temp;
 * - `sync-steps` (php-cgi, run with a function disabled): syncPrepend() with
 *   the Shield on: which of the must-use file, the consent and the stub are
 *   there after it;
 * - `unwritable`: a content directory where a file holds the store
 *   directory's name, and the must-use file an earlier sync wrote for that
 *   store: the store directory and the settings line;
 * - `network-consent` (php-cgi): syncPrepend() on a single site, a
 *   network's main site, then a single site again: the must-use directory
 *   the consent names each time, whether writing the same consent again
 *   rewrites it, and whether the settings line calls the consent behind.
 * - `switch-on` (php-cgi): one request's syncPrepend() after a deactivation,
 *   the Shield on, for each set of lists of active plugins the request
 *   loaded into the object cache (a persistent cache's own copy too) and
 *   the database holds, answered through a `$wpdb` that counts its reads:
 *   whether the consent is on, whether the must-use file is there, how many
 *   times the database was asked;
 * - `switch-on-unwritable` (php-cgi): the same where the stub's directory
 *   cannot be made and CODESAFE_STORE_DIR holds the store;
 * - `sync-cost` (php-cgi): one request's syncPrepend() over a store behind
 *   the probe that counts reads, with nothing to change, a settings change,
 *   a switch-off, and a switch-on after a deactivation, the database
 *   listing the plugin or not: the reads of the consent, the database's
 *   answers, whether the consent's lock was taken, whether the file changed;
 *   then the three one-field writers of init with nothing to change, and
 *   with no consent at all;
 * - `mu-cost` (php-cgi): one request's syncPrepend() with the consent on
 *   and no must-use file, the must-use directory reached through the probe:
 *   one the web server cannot write, then one it can, the database listing
 *   the plugin or not: the database's answers, whether the consent's lock
 *   was taken, whether the must-use file is there, whether a temp was left;
 * - `deactivate`: Lifecycle::deactivate() over the Shield on and its
 *   must-use file, then the end of its request after a request switched
 *   both on again, the database listing the plugin or not, then while
 *   another process holds the consent's lock and writes the must-use file,
 *   then with the consent removed while that process writes it on too,
 *   then both over a store whose consent throws at every read, the second
 *   time while that process holds the lock and writes the must-use file;
 * - `deactivate-readonly`: Lifecycle::deactivate() and the end of its
 *   request where the web server cannot write the store directory, its files
 *   still the web server's: the consent the early layers read;
 * - `deactivate-uninstall`: what `wp plugin uninstall --deactivate` runs in
 *   one process, in its order: the deactivation's hook, WordPress's save,
 *   the uninstall, a must-use file a request wrote meanwhile, then the end
 *   of the request: the files left in the store (null: the directory gone),
 *   whether the stub is the inert one, whether the must-use file is there;
 *   then the uninstall again over the Shield on where a request noted PHP
 *   prepending the stub, and where the site's .user.ini names it;
 * - `deactivate-nostore`: Lifecycle::deactivate() where no store directory
 *   can be named (no content directory, no CODESAFE_STORE_DIR) and an
 *   earlier sync's must-use file is there: whether it goes, and whether the
 *   end of the request was hooked.
 * - `released-record`: a released kernel and its WordPress module alone
 *   (`released`, one folder of files the test took from git) write the
 *   record of the door's answer (`payload`) to `file` as that version kept
 *   it, pulled `fetched` seconds ago under the project key `key`: the
 *   record's fields;
 * - `older-record` (php-cgi, since tick() does nothing on the CLI): the
 *   ends of three requests, each with an adapter of its own over the store
 *   CODESAFE_STORE_DIR names (`store`), codesafe answering a pull `door`
 *   with `payload`, the third once a failed pull's minute has passed; with
 *   `order` `vouch` the first request vouches for browser session `who`
 *   before its end, as a page an administrator opens does, with `plain`
 *   the session is vouched for after the three: how often the door was
 *   asked after each, and whether the vouch saved the record with every
 *   field this kernel writes;
 * - `pull-owed` (php-cgi): the ends of `requests` requests, each with an
 *   adapter of its own over the store `store`, the version the last one
 *   noted (`pulled`) and the options whose write is refused (`kept_back`)
 *   given, codesafe answering with `payload`; with `released` a released
 *   version's kernel and module (a folder of files the test took from git)
 *   loaded first, as by a request that began before an update swapped the
 *   files, after a pull of a moment ago where `seeded`: how often the door
 *   was asked after each, the kinds each pull named, and the version noted
 *   at the end;
 * - `steps-kept` (php-cgi): the blocks stopped here (Adapter::STEPPED,
 *   seeded `stepped`) after the end of each request, its pull forced and
 *   answered by `pulls` in turn ([status, payload]): the option each time,
 *   and how often the door was asked;
 * - `lost-later` (php-cgi): a copy of the plugin boots whole as an admin
 *   request, then its Clock.php goes, as an update removes the folder;
 *   the updater's filter is run and the request ends: what the filter
 *   handed back, the hooks handed a callback without a Guard, what the
 *   admin notices said to a user who may switch plugins off, and PHP's
 *   log once every shutdown function ran. `missed` (seconds) keeps Clock
 *   as first missed that long before;
 * - `mixed-boot` (CLI): the plugin's folder halfway through an update that
 *   copies its files one by one: of `files`, those `newer` names from this
 *   tree, the rest as `older` (a folder of a release before) holds them, a
 *   file that release lacks missing until its turn; the plugin boots as an
 *   admin page and its shutdown runs: whether it finished, whether it
 *   booted, and PHP's log;
 * - `lost-notice` (CLI): requests played one after another, each meeting
 *   a class of the plugin gone twice (Plugin::lost()) at its `now` and
 *   then running the missing class's admin notice for a user with `caps`,
 *   the record seeded before it where a request names one: per request,
 *   what the notice printed and the record after it; then how many lines
 *   PHP's log got;
 * - `upgrade-lost` (CLI): the update working directories' guard built and
 *   hooked from a copy of the plugin's classes, then the files of Scan and
 *   Prepend go, as an update replaces the folder, and a later package
 *   unzips: what the filter handed back, whether upgrade/ and
 *   upgrade-temp-backup/ got their .htaccess, and whether the two files
 *   were gone.
 *
 * Prints what reached the Sender, or the kernel's reporter, as JSON.
 *
 * Under tests/files/, so the runner never takes it for a test.
 */

namespace Tests\Files;

use ArrayObject;
use Error;
use Ovos\Codesafe\Config;
use Ovos\Codesafe\Lifecycle;
use Ovos\Codesafe\Plugin;
use Ovos\Codesafe\ScanRunner;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Settings;
use Ovos\Codesafe\Spool;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Facts;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Platform;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Codesafe\Shield\Wordpress;
use Ovos\Codesafe\UpgradeDir;
use ReflectionClass;
use ReflectionMethod;
use ReflectionParameter;
use ReflectionProperty;
use RuntimeException;
use Throwable;
use WP_REST_Request;

use function apcu_enabled;
use function array_diff;
use function array_diff_key;
use function array_filter;
use function array_key_exists;
use function array_keys;
use function array_map;
use function array_unique;
use function array_values;
use function class_exists;
use function copy;
use function count;
use function define;
use function defined;
use function dirname;
use function explode;
use function file_exists;
use function file_get_contents;
use function file_put_contents;
use function filesize;
use function function_exists;
use function get_included_files;
use function get_option;
use function getenv;
use function getmypid;
use function glob;
use function has_action;
use function implode;
use function in_array;
use function ini_set;
use function intdiv;
use function interface_exists;
use function is_array;
use function is_dir;
use function is_file;
use function json_decode;
use function json_encode;
use function md5;
use function method_exists;
use function mkdir;
use function ob_get_clean;
use function ob_start;
use function preg_replace;
use function preg_replace_callback;
use function proc_close;
use function proc_open;
use function property_exists;
use function putenv;
use function realpath;
use function realpath_cache_get;
use function register_shutdown_function;
use function restore_error_handler;
use function rmdir;
use function rtrim;
use function scandir;
use function serialize;
use function set_error_handler;
use function spl_autoload_register;
use function str_contains;
use function str_ends_with;
use function str_repeat;
use function str_replace;
use function str_starts_with;
use function stream_wrapper_register;
use function substr;
use function substr_count;
use function time;
use function touch;
use function unlink;
use function usleep;
use function var_export;

use const DIRECTORY_SEPARATOR;
use const PHP_BINARY;
use const PHP_OS_FAMILY;
use const PHP_SAPI;
use const WPMU_PLUGIN_DIR;

$given = json_decode((string)getenv('OVOS_ADAPTER_STAGE'), true);
// the site a stage that syncs the early layers writes under, unless the test keeps one of its own
$given['site'] ??= $given['dir'] . DIRECTORY_SEPARATOR . 'site';
$src = dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR;

if($given['mode'] === 'missing-class')
{
	// the plugin as a request that began on the old files finds it once an update deleted the old folder: its main file and the
	// classes it loaded first still in memory, the file of `missing` gone
	$copy = $given['dir'] . DIRECTORY_SEPARATOR . 'plugin';
	$copied = static function(string $from, string $to) use (&$copied): void
	{
		mkdir($to, 0700, true);
		foreach(array_diff(scandir($from), ['.', '..']) as $name)
		{
			is_dir($from . DIRECTORY_SEPARATOR . $name) ? $copied($from . DIRECTORY_SEPARATOR . $name, $to . DIRECTORY_SEPARATOR . $name)
				: copy($from . DIRECTORY_SEPARATOR . $name, $to . DIRECTORY_SEPARATOR . $name);
		}
	};
	$copied(rtrim($src, '/\\'), $copy . DIRECTORY_SEPARATOR . 'src');
	copy(dirname($src) . DIRECTORY_SEPARATOR . 'ovos-codesafe.php', $copy . DIRECTORY_SEPARATOR . 'ovos-codesafe.php');
	unlink($copy . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . $given['missing'] . '.php');
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress-extra.file.php';
	define('ABSPATH', $given['dir'] . DIRECTORY_SEPARATOR);
	// a wp-admin request, so the settings page registers after the scan
	$GLOBALS['wp']['admin'] = true;
	// PHP's log in a file of its own: on the CLI it would be the output
	ini_set('error_log', $given['dir'] . DIRECTORY_SEPARATOR . 'php.log');
	$answer = [];
	// whatever the request did, its end says how far the plugin came
	register_shutdown_function(static function() use (&$answer, $given): void
	{
		$log = $given['dir'] . DIRECTORY_SEPARATOR . 'php.log';
		echo json_encode($answer + ['log' => is_file($log) ? (string)file_get_contents($log) : '']);
	});
	require $copy . DIRECTORY_SEPARATOR . 'ovos-codesafe.php';
	$answer = ['finished' => true, 'booted' => Plugin::instance() !== null,
		'hooked' => array_values(array_unique(array_map(static fn(array $hooked): string => (string)$hooked[0], $GLOBALS['wp']['hooked'] ?? [])))];
	
	return;
}

if($given['mode'] === 'lost-later')
{
	// the plugin as a request finds it whose folder an update removed after the plugin started (php-cgi: the hello is never sent
	// from the command line): the copy boots whole, then the file of Clock goes, which a filter and a shutdown function load later
	$copy = $given['dir'] . DIRECTORY_SEPARATOR . 'plugin';
	$copied = static function(string $from, string $to) use (&$copied): void
	{
		mkdir($to, 0700, true);
		foreach(array_diff(scandir($from), ['.', '..']) as $name)
		{
			is_dir($from . DIRECTORY_SEPARATOR . $name) ? $copied($from . DIRECTORY_SEPARATOR . $name, $to . DIRECTORY_SEPARATOR . $name)
				: copy($from . DIRECTORY_SEPARATOR . $name, $to . DIRECTORY_SEPARATOR . $name);
		}
	};
	$copied(rtrim($src, '/\\'), $copy . DIRECTORY_SEPARATOR . 'src');
	copy(dirname($src) . DIRECTORY_SEPARATOR . 'ovos-codesafe.php', $copy . DIRECTORY_SEPARATOR . 'ovos-codesafe.php');
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress-extra.file.php';
	define('ABSPATH', $given['dir'] . DIRECTORY_SEPARATOR);
	$GLOBALS['wp']['admin'] = true;
	// the inventory left out: it reads wp-admin's plugin functions, which this request has not
	$GLOBALS['wp']['options']['ovos_codesafe'] = ['enabled' => true, 'url' => 'https://console.invalid', 'api_key' => 'stage-key', 'inventory' => false];
	// a hello told before, its next one due ahead (Clock), and a release the updater asked for a moment ago (Clock)
	$GLOBALS['wp']['options']['ovos_codesafe_hello'] = ['sig' => '', 'at' => 0, 'next' => time() + 100];
	$GLOBALS['wp']['transients']['ovos_codesafe_latest_release'] = ['at' => time(), 'version' => '9.9.9'];
	if(isset($given['missed']))
	{
		$GLOBALS['wp']['options']['ovos_codesafe_lost_class'] = ['class' => 'Ovos\\Codesafe\\Clock', 'at' => time() - $given['missed']];
	}
	ini_set('error_log', $given['dir'] . DIRECTORY_SEPARATOR . 'php.log');
	$answer = [];
	// registered during the shutdown, so it runs after every shutdown function the plugin registers
	register_shutdown_function(static function() use (&$answer, $given): void
	{
		register_shutdown_function(static function() use (&$answer, $given): void
		{
			$log = $given['dir'] . DIRECTORY_SEPARATOR . 'php.log';
			echo json_encode($answer + ['finished' => true, 'log' => is_file($log) ? (string)file_get_contents($log) : '']);
		});
	});
	require $copy . DIRECTORY_SEPARATOR . 'ovos-codesafe.php';
	unlink($copy . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Clock.php');
	$filtered = null;
	foreach($GLOBALS['wp']['handed'] as [$hook, $callback])
	{
		if($hook === 'update_plugins_github.com')
		{
			$filtered = $callback('kept', ['Version' => '1.0.0'], 'ovos-codesafe/ovos-codesafe.php');
		}
	}
	// the missing class's notice on the next admin page of the request, for a user who may switch plugins off
	require __DIR__ . DIRECTORY_SEPARATOR . 'escape.file.php';
	$GLOBALS['wp']['current_caps'] = ['activate_plugins'];
	$notice = '';
	foreach($GLOBALS['wp']['handed'] as [$hook, $callback])
	{
		if($hook === 'admin_notices' && $callback === [Plugin::class, 'lostNotice'])
		{
			ob_start();
			$callback();
			$notice .= (string)ob_get_clean();
		}
	}
	$answer = ['booted' => Plugin::instance() !== null, 'filtered' => $filtered, 'unguarded' => array_values(array_unique($GLOBALS['wp']['unguarded'])),
		'notice' => $notice];
	
	return;
}

if($given['mode'] === 'mixed-boot')
{
	$copy = $given['dir'] . DIRECTORY_SEPARATOR . 'plugin';
	foreach($given['files'] as $file)
	{
		$from = (in_array($file, $given['newer'], true) ? dirname($src) : $given['older']) . DIRECTORY_SEPARATOR . $file;
		$to = $copy . DIRECTORY_SEPARATOR . $file;
		// a file the release before lacks is not there until its turn
		if(is_file($from))
		{
			is_dir(dirname($to)) || mkdir(dirname($to), 0700, true);
			copy($from, $to);
		}
	}
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress-extra.file.php';
	define('ABSPATH', $given['dir'] . DIRECTORY_SEPARATOR);
	$GLOBALS['wp']['admin'] = true;
	// connected, so everything a connected site hooks registers; the inventory left out: it reads wp-admin's plugin functions
	$GLOBALS['wp']['options']['ovos_codesafe'] = ['enabled' => true, 'url' => 'https://console.invalid', 'api_key' => 'stage-key', 'inventory' => false];
	ini_set('error_log', $given['dir'] . DIRECTORY_SEPARATOR . 'php.log');
	$answer = [];
	// registered during the shutdown, so it runs after every shutdown function the plugin registers
	register_shutdown_function(static function() use (&$answer, $given): void
	{
		register_shutdown_function(static function() use (&$answer, $given): void
		{
			$log = $given['dir'] . DIRECTORY_SEPARATOR . 'php.log';
			echo json_encode($answer + ['finished' => false, 'booted' => false, 'log' => is_file($log) ? (string)file_get_contents($log) : '']);
		});
	});
	require $copy . DIRECTORY_SEPARATOR . 'ovos-codesafe.php';
	$answer = ['finished' => true, 'booted' => Plugin::instance() !== null];
	
	return;
}

if($given['mode'] === 'lost-notice')
{
	// the kernel as round 6's answers about its pull side (`paired`: true or false), or one without paired() (`bare`)
	if(isset($given['kernel']))
	{
		eval('namespace Ovos\\Codesafe\\Shield; final class Kernel { ' . ($given['kernel'] === 'bare' ? ''
			: 'public static function paired(): bool { return ' . var_export($given['kernel'] === 'paired', true) . '; }') . ' }');
	}
	spl_autoload_register(static function(string $class) use ($src): void
	{
		$file = $src . str_replace('\\', DIRECTORY_SEPARATOR, substr($class, 14)) . '.php';
		if(str_starts_with($class, 'Ovos\\Codesafe\\') && is_file($file))
		{
			require $file;
		}
	});
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
	require __DIR__ . DIRECTORY_SEPARATOR . 'escape.file.php';
	$log = $given['dir'] . DIRECTORY_SEPARATOR . 'php.log';
	ini_set('error_log', $log);
	$logged = new ReflectionProperty(Plugin::class, 'lost');
	$answers = [];
	foreach($given['requests'] as $request)
	{
		if(array_key_exists('record', $request))
		{
			$GLOBALS['wp']['options'][Plugin::OPTION_LOST] = $request['record'];
		}
		$GLOBALS['wp']['current_caps'] = $request['caps'] ?? ['activate_plugins'];
		// a new request: nothing logged yet; two of its callbacks meet the class
		$logged->setValue(null, false);
		if(isset($request['class']))
		{
			Plugin::lost(new Error('Class "' . $request['class'] . '" not found'), $request['now']);
			Plugin::lost(new Error('Class "' . $request['class'] . '" not found'), $request['now']);
		}
		ob_start();
		Plugin::lostNotice();
		$answers[] = [(string)ob_get_clean(), $GLOBALS['wp']['options'][Plugin::OPTION_LOST] ?? null];
	}
	// asked for: how often the notices read the option
	$reads = isset($given['reads']) ? ['reads' => $GLOBALS['wp']['option_reads'][Plugin::OPTION_LOST] ?? 0] : [];
	echo json_encode(['answers' => $answers, 'lines' => substr_count(is_file($log) ? (string)file_get_contents($log) : '', 'its file went away under this request')] + $reads);
	
	return;
}

if($given['mode'] === 'upgrade-lost')
{
	// the classes from a copy, loaded only as they are asked for: none of them is in memory before the guard is built
	$copy = $given['dir'] . DIRECTORY_SEPARATOR . 'src';
	$copied = static function(string $from, string $to) use (&$copied): void
	{
		mkdir($to, 0700, true);
		foreach(array_diff(scandir($from), ['.', '..']) as $name)
		{
			is_dir($from . DIRECTORY_SEPARATOR . $name) ? $copied($from . DIRECTORY_SEPARATOR . $name, $to . DIRECTORY_SEPARATOR . $name)
				: copy($from . DIRECTORY_SEPARATOR . $name, $to . DIRECTORY_SEPARATOR . $name);
		}
	};
	$copied(rtrim($src, '/\\'), $copy);
	spl_autoload_register(static function(string $class) use ($copy): void
	{
		$file = $copy . DIRECTORY_SEPARATOR . str_replace('\\', DIRECTORY_SEPARATOR, substr($class, 14)) . '.php';
		if(str_starts_with($class, 'Ovos\\Codesafe\\') && is_file($file))
		{
			require $file;
		}
	});
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
	$content = str_replace('\\', '/', $given['dir']) . '/wp-content';
	mkdir($content . '/upgrade/akismet-a1b2c3', 0700, true);
	(new UpgradeDir('Apache/2.4.62'))->register();
	// the update replaced the folder: the files of the classes the guard reads are gone
	$lost = [$copy . DIRECTORY_SEPARATOR . 'Scan.php', $copy . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php'];
	foreach($lost as $file)
	{
		unlink($file);
	}
	// WP_Filesystem_Direct's surface the guard uses
	$GLOBALS['wp_filesystem'] = new class($content)
	{
		public function __construct(
			protected string $content,
		)
		{
		}
		
		public function wp_content_dir(): string
		{
			return $this->content . '/';
		}
		
		public function is_dir(
			string $path,
		): bool
		{
			return is_dir($path);
		}
		
		public function mkdir(
			string $path,
			mixed $chmod = false,
		): bool
		{
			return @mkdir($path, 0700);
		}
		
		public function exists(
			string $path,
		): bool
		{
			return file_exists($path);
		}
		
		public function get_contents(
			string $path,
		): string|false
		{
			return @file_get_contents($path);
		}
		
		public function put_contents(
			string $path,
			string $contents,
			mixed $mode = false,
		): bool
		{
			return @file_put_contents($path, $contents) !== false;
		}
	};
	$handed = 'none';
	foreach($GLOBALS['wp']['handed'] as [$hook, $callback])
	{
		if($hook === 'pre_unzip_file')
		{
			$handed = $callback(null, $content . '/upgrade/akismet-a1b2c3.zip', $content . '/upgrade/akismet-a1b2c3');
		}
	}
	echo json_encode(['handed' => $handed, 'closed' => [is_file($content . '/upgrade/.htaccess'), is_file($content . '/upgrade-temp-backup/.htaccess')],
		'gone' => [is_file($lost[0]), is_file($lost[1])]]);
	
	return;
}

if($given['mode'] === 'released-record')
{
	// the module after the kernel, which declares Platform
	require $given['released'] . DIRECTORY_SEPARATOR . 'Kernel.php';
	require $given['released'] . DIRECTORY_SEPARATOR . 'Wordpress.php';
	$record = Ruleset::fromPayload($given['payload'], time() - $given['fetched'], '', str_repeat('a', 64), [new Wordpress()])
		->toRecord(Kernel::sealKey($given['key']));
	echo json_encode((new Store($given['file'], ''))->write($record) ? array_keys($record) : null);
	
	return;
}

if($given['mode'] === 'older-record')
{
	spl_autoload_register(static function(string $class) use ($src): void
	{
		$file = $src . str_replace('\\', '/', substr($class, 14)) . '.php';
		if(str_starts_with($class, 'Ovos\\Codesafe\\') && is_file($file))
		{
			require $file;
		}
	});
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
	// the kernel file holds Ruleset and Store beside Kernel: the layer's own require brings it
	require $src . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php';
	define('CODESAFE_STORE_DIR', $given['store']);
	$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://console.invalid', 'api_key' => $given['key'], 'shield_detect' => true,
		'shield_enforce' => true];
	$GLOBALS['wp']['get_status'] = $given['door'];
	$GLOBALS['wp']['get_headers'] = [];
	$GLOBALS['wp']['api'] = $given['payload'];
	$asked = [];
	$whole = null;
	foreach([1, 2, 3] as $request)
	{
		$adapter = new Adapter(new Config(), new Sender(new Config()));
		// a pull that failed is a minute old by the third request
		if($request === 3 && is_file($adapter->file() . '.failed'))
		{
			file_put_contents($adapter->file() . '.failed', (string)(time() - Kernel::RETRY - 1));
		}
		// the session vouched for before the end of the first request: the write saves the older record in this kernel's layout
		if($request === 1 && $given['order'] === 'vouch')
		{
			$adapter->kernel()->vouch($given['who']);
			$whole = array_diff_key(Ruleset::refused(0, [])->toRecord(''), (array)json_decode((string)file_get_contents($adapter->file()), true)) === [];
		}
		$adapter->tick();
		$asked[] = count($GLOBALS['wp']['got']);
	}
	if($given['order'] === 'plain')
	{
		(new Adapter(new Config(), new Sender(new Config())))->kernel()->vouch($given['who']);
	}
	echo json_encode(['asked' => $asked, 'whole' => $whole]);
	
	return;
}

if($given['mode'] === 'pull-owed')
{
	if($given['released'] !== '')
	{
		require $given['released'] . DIRECTORY_SEPARATOR . 'Kernel.php';
		require $given['released'] . DIRECTORY_SEPARATOR . 'Wordpress.php';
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
	require $src . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php';
	define('CODESAFE_STORE_DIR', $given['store']);
	$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://console.invalid', 'api_key' => $given['key'], 'shield_detect' => true,
		'shield_enforce' => true];
	$GLOBALS['wp']['options'][Adapter::PULLED] = $given['pulled'];
	$GLOBALS['wp']['kept_back'] = $given['kept_back'];
	$GLOBALS['wp']['get_status'] = 200;
	$GLOBALS['wp']['get_headers'] = [];
	$GLOBALS['wp']['api'] = $given['payload'];
	// a site that ran on: its record pulled a moment ago, by whichever kernel is loaded, nothing owed while it was
	if($given['seeded'] ?? false)
	{
		$GLOBALS['wp']['options'][Adapter::PULLED] = Plugin::VERSION;
		(new Adapter(new Config(), new Sender(new Config())))->tick();
		$GLOBALS['wp']['options'][Adapter::PULLED] = $given['pulled'];
		$GLOBALS['wp']['got'] = [];
	}
	$asked = [];
	for($request = 0; $request < $given['requests']; $request++)
	{
		$adapter = new Adapter(new Config(), new Sender(new Config()));
		// a page a session the adapter vouches for opens: plugins_loaded's judge, then the vouch it writes onto the record
		if(($given['who'] ?? '') !== '')
		{
			$adapter->judge();
			$adapter->kernel()->vouch($given['who'] . '-' . $request);
		}
		$adapter->tick();
		$asked[] = count($GLOBALS['wp']['got']);
	}
	$record = json_decode((string)@file_get_contents(Prepend::rules($given['store'])), true);
	echo json_encode(['asked' => $asked, 'kinds' => array_map(static fn(array $got): string => (string)($got[1]['headers'][Kernel::HEADER_KINDS] ?? ''),
		$GLOBALS['wp']['got']), 'pulled' => $GLOBALS['wp']['options'][Adapter::PULLED] ?? null,
		'revision' => is_array($record) ? ($record['revision'] ?? null) : null]);
	
	return;
}

if($given['mode'] === 'steps-kept')
{
	// the blocks stopped here (Adapter::STEPPED) after each pull the end of a request makes (php-cgi: tick() pulls nothing from the
	// command line), the door answering `pulls` in turn: [status, payload]; the plugin's version noted, each pull forced past its interval
	spl_autoload_register(static function(string $class) use ($src): void
	{
		$file = $src . str_replace('\\', '/', substr($class, 14)) . '.php';
		if(str_starts_with($class, 'Ovos\\Codesafe\\') && is_file($file))
		{
			require $file;
		}
	});
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
	require $src . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php';
	define('CODESAFE_STORE_DIR', $given['store']);
	$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://console.invalid', 'api_key' => $given['key'], 'shield_detect' => true,
		'shield_enforce' => true];
	$GLOBALS['wp']['options'][Adapter::STEPPED] = $given['stepped'];
	$GLOBALS['wp']['options'][Adapter::PULLED] = Plugin::VERSION;
	$GLOBALS['wp']['get_headers'] = [];
	$kept = [];
	foreach($given['pulls'] as [$status, $payload])
	{
		$GLOBALS['wp']['get_status'] = $status;
		$GLOBALS['wp']['api'] = $payload;
		$adapter = new Adapter(new Config(), new Sender(new Config()));
		$adapter->kernel()->store()->forcePull();
		$adapter->tick();
		$kept[] = get_option(Adapter::STEPPED, []);
	}
	echo json_encode(['kept' => $kept, 'asked' => count($GLOBALS['wp']['got'])]);
	
	return;
}

if($given['mode'] === 'released-prepend')
{
	// a request that loaded a released must-use stage (`prepend`: the release's Prepend.php, Kernel.php and Wordpress.php in one
	// folder) before an update replaced the plugin: that Prepend requires its own kernel and module, the rest is this version's
	require $given['prepend'] . DIRECTORY_SEPARATOR . 'Prepend.php';
	spl_autoload_register(static function(string $class) use ($src): void
	{
		$file = $src . str_replace('\\', '/', substr($class, 14)) . '.php';
		if(str_starts_with($class, 'Ovos\\Codesafe\\') && is_file($file))
		{
			require $file;
		}
	});
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
	define('WP_CONTENT_DIR', $given['site'] . DIRECTORY_SEPARATOR . 'wp-content');
	define('WPMU_PLUGIN_DIR', WP_CONTENT_DIR . DIRECTORY_SEPARATOR . 'mu-plugins');
	mkdir(WPMU_PLUGIN_DIR, 0700, true);
	// the refusal's page ends the request, as WordPress's does
	require __DIR__ . DIRECTORY_SEPARATOR . 'wp-die.file.php';
	$answer = [];
	// the answer once the request ended: a deactivation's own shutdown first, the off switch it writes
	register_shutdown_function(static function() use (&$answer): void
	{
		Lifecycle::deactivated(Adapter::storeDir());
		// what the plugin's own shutdown handlers raise after this one is not the stage's
		ini_set('display_errors', '0');
		echo json_encode($answer + ['refused' => $GLOBALS['stage_refused'] ?? '', 'off' => Prepend::consent(Adapter::storeDir())['detect'] ?? null,
			'mu' => is_file(WPMU_PLUGIN_DIR . DIRECTORY_SEPARATOR . Prepend::MU_PLUGIN)]);
	});
	$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://console.invalid', 'api_key' => 'stage-key', 'shield_detect' => true,
		'shield_enforce' => true];
	Plugin::boot(dirname($src) . DIRECTORY_SEPARATOR . 'ovos-codesafe.php');
	$adapter = null;
	foreach($GLOBALS['wp']['hooked'] as [$hook, $callback])
	{
		if($hook === 'plugins_loaded' && is_array($callback) && $callback[0] instanceof Adapter)
		{
			$adapter = $callback[0];
		}
	}
	// the rule the request breaks, where the adapter's kernel reads it, sealed as the released kernel seals it
	(new Store($adapter->file()))->write(Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'stage', 'rules' => [['id' => 41,
		'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'block', 'expires_at' => null, 'who' => 'anyone',
		'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_evil']]]]], time(), version: str_repeat('a', 64),
		platforms: Prepend::platforms())->toRecord(Kernel::sealKey('stage-key')));
	$answer = ['told' => defined('CODESAFE_SHIELD_ADAPTER'), 'synced' => [is_file(WPMU_PLUGIN_DIR . DIRECTORY_SEPARATOR . Prepend::MU_PLUGIN),
		Prepend::consent(Adapter::storeDir())['detect'] ?? null], 'status' => $adapter->status()];
	$_SERVER = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/?action=fx_evil', 'HTTP_USER_AGENT' => 'fx/2.1', 'REMOTE_ADDR' => '203.0.113.9'] + $_SERVER;
	$_GET = ['action' => 'fx_evil'];
	$adapter->judge();
	
	return;
}

if($given['mode'] === 'note-stub-off')
{
	// the plugin as WordPress boots it with the Shield off (no adapter built): the stub this request's PHP prepends, noted all the same
	spl_autoload_register(static function(string $class) use ($src): void
	{
		$file = $src . str_replace('\\', '/', substr($class, 14)) . '.php';
		if(str_starts_with($class, 'Ovos\\Codesafe\\') && is_file($file))
		{
			require $file;
		}
	});
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
	// the site the test hands, outside the stage's folder, which the runner empties one level deep
	define('WP_CONTENT_DIR', $given['site'] . DIRECTORY_SEPARATOR . 'wp-content');
	define('WPMU_PLUGIN_DIR', WP_CONTENT_DIR . DIRECTORY_SEPARATOR . 'mu-plugins');
	mkdir(WPMU_PLUGIN_DIR, 0700, true);
	$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://console.invalid', 'api_key' => 'stage-key', 'shield_detect' => false,
		'shield_enforce' => false];
	Plugin::boot(dirname($src) . DIRECTORY_SEPARATOR . 'ovos-codesafe.php');
	$built = false;
	foreach($GLOBALS['wp']['hooked'] as [$hook, $callback])
	{
		$built = $built || ($hook === 'plugins_loaded' && is_array($callback) && $callback[0] instanceof Adapter);
	}
	echo json_encode(['noted' => $GLOBALS['wp']['options'][Adapter::STUB_SEEN] ?? null, 'adapter' => $built]);
	// what the plugin's own shutdown handlers raise after this is not the stage's
	ini_set('display_errors', '0');
	
	return;
}

if($given['mode'] === 'released-adapter')
{
	// the release's Shield files, each requiring its kernel and module beside it; the rest is this version's
	require $given['released'] . DIRECTORY_SEPARATOR . 'Prepend.php';
	require $given['released'] . DIRECTORY_SEPARATOR . 'Adapter.php';
	spl_autoload_register(static function(string $class) use ($src): void
	{
		$file = $src . str_replace('\\', '/', substr($class, 14)) . '.php';
		if(str_starts_with($class, 'Ovos\\Codesafe\\') && is_file($file))
		{
			require $file;
		}
	});
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
	require __DIR__ . DIRECTORY_SEPARATOR . 'escape.file.php';
	define('WP_CONTENT_DIR', $given['site'] . DIRECTORY_SEPARATOR . 'wp-content');
	define('WPMU_PLUGIN_DIR', WP_CONTENT_DIR . DIRECTORY_SEPARATOR . 'mu-plugins');
	$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://console.invalid', 'api_key' => 'stage-key', 'shield_detect' => true,
		'shield_enforce' => true];
	$answer = ['released' => (new ReflectionClass(Adapter::class))->getFileName() === realpath($given['released'] . DIRECTORY_SEPARATOR . 'Adapter.php')];
	// the settings page's Shield rows, each as the page prints it
	$settings = new Settings(new Config(), (new ReflectionClass(Sender::class))->newInstanceWithoutConstructor(), dirname($src) . DIRECTORY_SEPARATOR
		. 'ovos-codesafe.php', (new ReflectionClass(ScanRunner::class))->newInstanceWithoutConstructor());
	foreach(['renderShieldOffers', 'shieldStatusRow', 'storeStatusRow', 'prependStatusRow'] as $row)
	{
		ob_start();
		(new ReflectionMethod($settings, $row))->invoke($settings);
		$answer[$row] = (string)ob_get_clean();
	}
	// the Shield on, as the released plugin's sync left it
	$dir = Adapter::storeDir();
	$on = static function() use ($dir): void
	{
		Prepend::writeConsent($dir, ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => '', 'entries' => false]);
		Prepend::ensureMuPlugin($dir, WPMU_PLUGIN_DIR);
	};
	$state = static fn(): array => [Prepend::consent($dir)['detect'] ?? null, is_file(WPMU_PLUGIN_DIR . DIRECTORY_SEPARATOR . Prepend::MU_PLUGIN)];
	$on();
	$answer['on'] = $state();
	Lifecycle::deactivate(true, null, $dir);
	$answer['deactivate'] = $state();
	// a request switched both on again before WordPress saved; then the end of the deactivating request
	$on();
	Lifecycle::deactivated($dir);
	$answer['deactivated'] = $state();
	// the uninstall: the names it removes, read as it reads them, and the stub kept, inert, as on the command line
	$answer['names'] = in_array('ovos_codesafe_shield_sessions', Lifecycle::OPTIONS, true)
		&& in_array('ovos_codesafe_shield_vouch_failed_', Lifecycle::TRANSIENT_PREFIXES, true);
	Prepend::ensureStub($dir);
	Lifecycle::removeStore($dir, null, true);
	$answer['inert'] = file_get_contents($dir . DIRECTORY_SEPARATOR . Prepend::STUB) === Lifecycle::INERT_STUB;
	echo json_encode($answer);
	
	return;
}

if($given['mode'] === 'older-kernel')
{
	// an older kernel: every class, no rejudge()
	$older = $given['dir'] . DIRECTORY_SEPARATOR . 'older-kernel-' . getmypid() . '.php';
	file_put_contents($older, (string)preg_replace('~\t/\*\*\n(?:\t \*[^\n]*\n)*\t \*/\n\tpublic function rejudge\(.*?\n\t\}\n~s', '',
		(string)file_get_contents($src . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel.php'), 1));
	// its pull side beside it, by the name the copy loads it by (Kernel::pullFile()); the stage's folder goes with the test
	copy($src . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel-pull.php', substr($older, 0, -4) . '-pull.php');
	require $older;
	unlink($older);
}
if($given['mode'] === 'pull-side')
{
	// the kernel's two answers about its pull side, as a kernel split in two gives them
	$paired = $given['dir'] . DIRECTORY_SEPARATOR . 'paired-kernel-' . getmypid() . '.php';
	$methods = "\tpublic static function paired(): bool\n\t{\n\t\treturn \\Ovos\\Codesafe\\Shield\\Kernel::pairFault() === '';\n\t}\n\t\n"
		. "\tpublic static function pairFault(): string\n\t{\n\t\treturn (string)getenv('OVOS_STAGE_FAULT');\n\t}\n\t\n";
	// the kernel's own answers and its calls of them under other names: the stubs answer the plugin, and the kernel pulls as the
	// pull side beside it lets it
	$source = (string)preg_replace('~\b(paired|pairFault)\(~', '$1Gone(', (string)file_get_contents($src . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel.php'));
	file_put_contents($paired, $given['fault'] === null ? $source : str_replace("\nfinal class Kernel\n{\n", "\nfinal class Kernel\n{\n" . $methods, $source));
	// its pull side beside it, by the name the copy loads it by (Kernel::pullFile()); the stage's folder goes with the test
	copy($src . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel-pull.php', substr($paired, 0, -4) . '-pull.php');
	putenv('OVOS_STAGE_FAULT=' . (string)$given['fault']);
	require $paired;
	unlink($paired);
}
if($given['mode'] === 'older-prepend')
{
	require __DIR__ . DIRECTORY_SEPARATOR . 'older-prepend.file.php';
}
// a released kernel loaded first, as another plugin's copy, and its own module where the test took one too
$released = in_array($given['mode'], ['real-older', 'real-older-sync', 'real-older-cured'], true);
if(in_array($given['mode'], ['real-older-sync', 'mu-switches', 'mu-line', 'sync-steps', 'unwritable', 'network-consent', 'switch-on', 'switch-on-unwritable', 'sync-cost',
	'deactivate', 'deactivate-uninstall', 'front-realpath'], true))
{
	$content = $given['site'] . DIRECTORY_SEPARATOR . 'wp-content';
	define('WP_CONTENT_DIR', $content);
	define('WPMU_PLUGIN_DIR', $content . DIRECTORY_SEPARATOR . 'mu-plugins');
}
if(in_array($given['mode'], ['sync-cost', 'mu-cost', 'deactivate', 'deactivate-readonly'], true))
{
	require_once __DIR__ . DIRECTORY_SEPARATOR . 'store-probe.file.php';
	stream_wrapper_register(StoreProbe::SCHEME, StoreProbe::class);
}
if($given['mode'] === 'mu-cost')
{
	// the store where the plugin keeps it, the must-use directory behind the probe, which can make it read as one the web server
	// cannot write
	define('WP_CONTENT_DIR', $given['site'] . DIRECTORY_SEPARATOR . 'wp-content');
	define('WPMU_PLUGIN_DIR', StoreProbe::SCHEME . '://' . $given['site'] . DIRECTORY_SEPARATOR . 'wp-content' . DIRECTORY_SEPARATOR . 'mu-plugins');
}
if($given['mode'] === 'deactivate-uninstall')
{
	// the site's own folder, where its .user.ini is read
	define('ABSPATH', $given['site'] . DIRECTORY_SEPARATOR);
}
if($given['mode'] === 'deactivate-nostore')
{
	// a must-use directory, and no content directory to name a store by
	define('WPMU_PLUGIN_DIR', $given['site'] . DIRECTORY_SEPARATOR . 'mu-plugins');
}
if($given['mode'] === 'sync-cost')
{
	// the store reached through the probe, which counts every read of a file
	mkdir($given['site'] . DIRECTORY_SEPARATOR . 'data', 0700, true);
	define('CODESAFE_STORE_DIR', StoreProbe::SCHEME . '://' . $given['site'] . DIRECTORY_SEPARATOR . 'data');
}
if($given['mode'] === 'deactivate-readonly')
{
	// the content directory reached through the probe, which can make it read as one the web server cannot write
	define('WP_CONTENT_DIR', StoreProbe::SCHEME . '://' . $given['site'] . DIRECTORY_SEPARATOR . 'wp-content');
	define('WPMU_PLUGIN_DIR', $given['site'] . DIRECTORY_SEPARATOR . 'wp-content' . DIRECTORY_SEPARATOR . 'mu-plugins');
}
if($given['mode'] === 'switch-on-unwritable')
{
	// a file where the stub's directory would be, and the data in a directory of its own
	mkdir($given['site'] . DIRECTORY_SEPARATOR . 'wp-content', 0700, true);
	file_put_contents($given['site'] . DIRECTORY_SEPARATOR . 'wp-content' . DIRECTORY_SEPARATOR . 'ovos-codesafe', 'a file');
	mkdir($given['site'] . DIRECTORY_SEPARATOR . 'data', 0700, true);
	define('CODESAFE_STORE_DIR', $given['site'] . DIRECTORY_SEPARATOR . 'data');
}
if($given['mode'] === 'real-older-cured')
{
	// WordPress loads the must-use plugins before the others: the file the plugin wrote first, then the older copy as
	// php-library's loader takes it, only where no kernel is loaded yet
	require $given['mu'];
}
if($released && class_exists(Kernel::class, false) === false)
{
	require $given['kernel'];
	if(($given['module'] ?? '') !== '')
	{
		require $given['module'];
	}
}
// the members a kernel or a module of an older shape lacks, renamed out of reach; the rest of the file works as it is
$gone = static fn(string ...$members): string => '~\b(' . implode('|', $members) . ')\b~';
$tooOld = in_array($given['mode'], ['too-old', 'too-old-judge'], true);
$renamed = match($given['mode'])
{
	'older-verdict' => [
		'Kernel' => [$gone('also', 'rated', 'rejudge', 'routed', 'bait', 'decoyPath') => '$1Gone'],
		'Wordpress' => [$gone('OPTION_ROUTE', 'OPTION_METHODS') => '$1Gone'],
	],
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
	// no module of the plugin's can implement a Platform that is not there
	'no-platform' => ['Kernel' => [$gone('Platform') => '$1Gone']],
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
	if($name === 'Kernel')
	{
		// its pull side beside it, by the name the copy loads it by (Kernel::pullFile()), the same members gone; the stage's folder goes
		// with the test
		file_put_contents(substr($copy, 0, -4) . '-pull.php', (string)preg_replace(array_keys($members), array_values($members),
			(string)file_get_contents($src . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel-pull.php')));
	}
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
	
	/** the site owner's detection switch and the kill constant, which a stage may turn */
	public bool $detects = true;
	
	public bool $kills = false;
	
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
		return $this->detects;
	}
	
	public function shieldEnforce(): bool
	{
		return true;
	}
	
	public function shieldKill(): bool
	{
		return $this->kills;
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
	
	/** how often the end of the request flushed */
	public int $flushed = 0;
	
	/** throws at the next report it is handed, once, as a Sender of another version mid-update may */
	public bool $throws = false;
	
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
		if($this->throws)
		{
			$this->throws = false;
			
			throw new RuntimeException('the Sender threw');
		}
		$this->said[] = [$kind, $extra];
	}
	
	public function clientIp(): string
	{
		$this->asked++;
		
		return '203.0.113.9';
	}
	
	public function flush(): void
	{
		$this->flushed++;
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
	'older-verdict', 'older-fits', 'too-old', 'too-old-judge', 'real-older', 'real-older-sync', 'real-older-cured' => [$vpatch(31, 'block', 'path', '/wp-json/fx/v1/save'), $vpatch(32, 'observe', 'path', '/wp-json/fx/v1/obs'),
		$vpatch(33, 'block', 'path', '/wp-json/fx/v1/held', 'anonymous')],
	'older-module' => [$vpatch(34, 'block', 'rest', '/fx/v1/save')],
	'marked-route' => [$vpatch(22, 'observe', 'rest', '/fx/v1/save')],
	// rule 21 refuses an anonymous caller on the REST route
	default => [['id' => 21, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'block', 'expires_at' => null, 'who' => 'anonymous',
		'conditions' => [['target' => 'path', 'test' => 'prefix', 'value' => '/wp-json/fx/v1/']]]],
};
// beside a released kernel the module is the one the adapter's own require leaves loaded, the plugin's or the kernel's own
if($released)
{
	class_exists(Adapter::class);
}
// the modes that judge REST handlers judge with WordPress's module, as Adapter::kernel() builds the kernel
$platforms = isset($rules[0]['conditions'][1]) && ($released === false || class_exists(Wordpress::class, false)) ? [new Wordpress()] : [];
// a shape before sealKey() keeps it under its renamed name: the store is sealed all the same; a released one before it seals nothing
$seal = method_exists(Kernel::class, 'sealKey') ? Kernel::sealKey('stage-key') : (method_exists(Kernel::class, 'sealKeyGone') ? Kernel::sealKeyGone('stage-key') : null);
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
	}, ...['platforms' => $platforms] + ($seal === null ? [] : ['sealKey' => $seal]));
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
	// the decoy, which that kernel has none of: the robots answer and the status go back as they came, and no
	// header is handed
	$hooks[] = $adapter->robotsLine('kept');
	$hooks[] = $adapter->baitStatus('kept', 404);
	$shape['bait'] = method_exists(Kernel::class, 'bait') || $adapter->bait() !== null;
	echo json_encode(['shape' => $shape, 'block' => $block?->outcome, 'blocked' => $blocked, 'observed' => $observed, 'held' => $held, 'settled' => $settled,
		'sent' => $sent, 'said' => $sender->said, 'after' => $reports, 'hooks' => $hooks]);
}
elseif($given['mode'] === 'decoy-folder')
{
	// a site served under /blog: the decoy's path in the robots answer and in the header of a write by no one
	require __DIR__ . DIRECTORY_SEPARATOR . 'decoy.file.php';
	$GLOBALS['wp']['home_url'] = 'https://site.example/blog';
	$adapter->judgeRequest([$server('/blog/xmlrpc.php'), [], [], [], []], $anonymous, '203.0.113.9', 'wp-json');
	$robots = $adapter->robotsLine("User-agent: *\n");
	echo json_encode(['robots' => $robots, 'header' => $adapter->bait(), 'word' => Kernel::decoyWord('stage-key')]);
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
		$hits+= $adapter->hits(intdiv(time(), 60) + $off)['sb:31'] ?? 0;
	}
	echo json_encode(['shape' => ['request' => in_array('request', array_map(static fn(ReflectionParameter $parameter): string => $parameter->getName(),
		(new ReflectionMethod(Facts::class, 'fromServer'))->getParameters()), true), 'normalPath' => method_exists(Facts::class, 'normalPath'),
		'BODY_MAX' => defined(Kernel::class . '::BODY_MAX'), 'sealKey' => method_exists(Kernel::class, 'sealKey'), 'isRefused' => method_exists(Ruleset::class, 'isRefused'),
		'routed' => method_exists(Kernel::class, 'routed')], 'fits' => Adapter::tooOld(), 'route' => str_ends_with($status, Adapter::routeLine(false)),
		'block' => $block?->outcome, 'reports' => $reports, 'hits' => $hits, 'nudged' => $adapter->nudge(str_repeat('b', 64))]);
}
elseif($given['mode'] === 'real-older' || $given['mode'] === 'real-older-cured')
{
	// whatever a request raises, which a site with WP_DEBUG logs on every request
	$warnings = [];
	set_error_handler(static function(int $level, string $message) use (&$warnings): bool
	{
		$warnings[] = $message;
		
		return true;
	});
	$block = $adapter->judgeRequest([$server('/wp-json/fx/v1/save'), [], ['x' => 'evil'], [], []], $anonymous, '203.0.113.9', 'wp-json');
	$status = $adapter->status();
	try
	{
		$sealed = Adapter::consentOf($config)['seal'] !== '';
	}
	catch(Throwable $thrown)
	{
		$sealed = 'thrown: ' . $thrown->getMessage();
	}
	restore_error_handler();
	// the plugin's own file, or the released copy the test took
	$whose = static fn(string $class): string => class_exists($class, false)
		? (str_starts_with((string)realpath((string)(new ReflectionClass($class))->getFileName()), (string)realpath($src)) ? 'plugin' : 'older') : 'none';
	echo json_encode(['kernel' => $whose(Kernel::class), 'module' => $whose(Wordpress::class), 'lacks' => Adapter::tooOld(), 'block' => $block?->outcome,
		'reports' => $reports, 'status' => $status, 'sealed' => $sealed, 'warnings' => $warnings]);
}
elseif($given['mode'] === 'real-older-sync')
{
	Adapter::syncPrepend($config);
	$mu = $given['site'] . '/wp-content/mu-plugins/' . Prepend::MU_PLUGIN;
	echo json_encode(['lacks' => Adapter::tooOld(), 'mu' => is_file($mu) ? $mu : '']);
}
elseif($given['mode'] === 'mu-switches')
{
	// the must-use file after each request's sync: the Shield on, killed, on again, detection off, then a site not connected
	$mu = $given['site'] . '/wp-content/mu-plugins/' . Prepend::MU_PLUGIN;
	$kept = [];
	foreach([[true, false, 'stage-key'], [true, true, 'stage-key'], [true, false, 'stage-key'], [false, false, 'stage-key'], [true, false, '']] as [$detects, $kills, $key])
	{
		[$config->detects, $config->kills, $config->key] = [$detects, $kills, $key];
		Adapter::syncPrepend($config);
		$kept[] = is_file($mu);
	}
	echo json_encode($kept);
}
elseif($given['mode'] === 'mu-line')
{
	// the Shield on: the request's sync writes the must-use file WordPress names, and the line is read off the defaults
	[$config->detects, $config->kills, $config->key] = [true, false, 'stage-key'];
	Adapter::syncPrepend($config);
	$written = $adapter->status();
	// another plugin's file by that name: the sync leaves it, and the must-use stage never runs
	file_put_contents($given['site'] . '/wp-content/mu-plugins/' . Prepend::MU_PLUGIN, "<?php\n// another plugin's file by this name\n");
	Adapter::syncPrepend($config);
	echo json_encode(['written' => str_contains($written, 'wp-activate.php'), 'foreign' => str_contains($adapter->status(), 'wp-activate.php')]);
}
elseif($given['mode'] === 'drain-throws')
{
	define('CODESAFE_STORE_DIR', $given['dir']);
	Prepend::queue($given['dir'], [Verdict::KIND_BLOCK, 'shield rule 7 refused GET /x.php', ['rule' => 7]], ['ip' => '203.0.113.9']);
	define(Prepend::MARK, true);
	$GLOBALS[Prepend::STASH] = ['verdict' => new Verdict(Verdict::OBSERVE), 'reports' => [
		[Verdict::KIND_OBSERVE, 'shield rule 8 observed GET /x.php', ['rule' => 8]],
		[Verdict::KIND_OBSERVE, 'shield rule 9 observed GET /x.php', ['rule' => 9]],
	], 'claimed' => false];
	$sender->throws = true;
	$adapter->judge();
	echo json_encode(['said' => $sender->said, 'claimed' => $GLOBALS[Prepend::STASH]['claimed']]);
}
elseif($given['mode'] === 'pull-side')
{
	$adapter->tick();
	$kept = $GLOBALS['wp']['options'][Plugin::OPTION_LOST] ?? null;
	echo json_encode(['pulled' => $pulled, 'kept' => is_array($kept) ? ($kept['class'] ?? null) : null, 'pairs' => method_exists(Kernel::class, 'pairFault')]);
}
elseif($given['mode'] === 'drain-quiet')
{
	define('CODESAFE_STORE_DIR', $given['dir']);
	// a store whose last drain is long past
	touch($given['dir'] . DIRECTORY_SEPARATOR . Prepend::QUEUE_LOCK, time() - 60);
	// the plugin's own Sender, nothing queued: it asks whether a spool keeps a batch
	(new Sender($config))->flush();
	$flushed = class_exists(Spool::class, false);
	$adapter->drain();
	$quiet = class_exists(Spool::class, false);
	Prepend::queueRefused($given['dir'], [[Verdict::KIND_BLOCK, 'shield rule 7 refused GET /a.php', ['rule' => 7]]],
		['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/a.php', 'REMOTE_ADDR' => '203.0.113.9'], 403, '203.0.113.9');
	touch($given['dir'] . DIRECTORY_SEPARATOR . Prepend::QUEUE_LOCK, time() - 60);
	$adapter->drain();
	echo json_encode(['apcu' => function_exists('apcu_enabled') && apcu_enabled(), 'flushed' => $flushed, 'quiet' => $quiet, 'waiting' => class_exists(Spool::class, false),
		'handed' => count($sender->said)]);
}
elseif($given['mode'] === 'drain-every')
{
	define('CODESAFE_STORE_DIR', $given['dir']);
	// a store whose last drain is long past
	touch($given['dir'] . DIRECTORY_SEPARATOR . Prepend::QUEUE_LOCK, time() - 60);
	$handed = [];
	// the clock's second before the first page and after the second: one second if they are the same
	$seconds = [time()];
	// two pages a moment apart, each after a refusal
	foreach(['/a.php', '/b.php'] as $uri)
	{
		Prepend::queueRefused($given['dir'], [[Verdict::KIND_BLOCK, 'shield rule 7 refused GET ' . $uri, ['rule' => 7]]],
			['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => $uri, 'REMOTE_ADDR' => '203.0.113.9'], 403, '203.0.113.9');
		$adapter->drain();
		$handed[] = count($sender->said);
	}
	$seconds[] = time();
	echo json_encode(['handed' => $handed, 'seconds' => $seconds]);
}
elseif($given['mode'] === 'tidy-where')
{
	define('CODESAFE_STORE_DIR', $given['dir']);
	$slots = [$given['dir'] . DIRECTORY_SEPARATOR . Prepend::QUEUE_PART . '03.php', $given['dir'] . DIRECTORY_SEPARATOR . Prepend::QUEUE_PART . '42.php'];
	$kept = [];
	// two empty slots, made again before each request: a front page, an AJAX call, a WP-Cron run, a wp-admin page
	foreach([[false, false, false], [true, false, true], [false, true, false], [true, false, false]] as [$admin, $cron, $ajax])
	{
		foreach($slots as $slot)
		{
			file_put_contents($slot, Prepend::GUARD);
		}
		[$GLOBALS['wp']['admin'], $GLOBALS['wp']['doing_cron'], $GLOBALS['wp']['doing_ajax']] = [$admin, $cron, $ajax];
		$adapter->tick();
		$kept[] = array_map(is_file(...), $slots);
	}
	echo json_encode(['kept' => $kept]);
}
elseif($given['mode'] === 'note-stub')
{
	define('CODESAFE_STORE_DIR', $given['dir']);
	$noted = [];
	// two requests, then a third where another pool's spelling of the stub was noted first
	foreach([1, 2, 3] as $request)
	{
		if($request === 3)
		{
			$GLOBALS['wp']['options'][Adapter::STUB_SEEN] = '/srv/other-pool/' . Adapter::DIR . '/' . Prepend::STUB;
			unset($GLOBALS['wp']['writes'][Adapter::STUB_SEEN]);
		}
		Adapter::noteStub();
		$noted[] = [$GLOBALS['wp']['options'][Adapter::STUB_SEEN] ?? null, $GLOBALS['wp']['writes'][Adapter::STUB_SEEN] ?? 0];
	}
	echo json_encode(['noted' => $noted]);
}
elseif($given['mode'] === 'exposure')
{
	require __DIR__ . DIRECTORY_SEPARATOR . 'escape.file.php';
	define('ABSPATH', $given['dir'] . DIRECTORY_SEPARATOR);
	define('WP_CONTENT_DIR', $given['dir'] . DIRECTORY_SEPARATOR . 'wp-content');
	// the site's addresses, as WordPress answers them
	[$GLOBALS['wp']['content_url'], $GLOBALS['wp']['site_url']] = ['https://site.example/wp-content', 'https://site.example'];
	$folder = Adapter::storeDir();
	Prepend::writeConsent($folder, ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => '', 'content' => '', 'plugins' => '',
		'uploads' => [], 'uploads_guard' => true, 'entries' => false, 'proxy_header' => '', 'proxies' => [], 'rest_prefix' => 'wp-json',
		'seal' => (string)$seal, 'login_cookie' => '', 'rules' => 'shield-cdcdcdcdcdcdcdcdcdcdcdcd.json']);
	// every address answers JSON: the ruleset's file handed out as it is, the consent's without its PHP exit, so PHP ran it
	$GLOBALS['wp']['get_headers'] = [];
	$GLOBALS['wp']['api'] = ['rules' => []];
	$answers = [];
	// [wp-admin, WP-Cron, the last check noted this many seconds from now (null: as left), the web server's status]
	foreach([[false, false, null, 200], [true, false, null, 200], [false, true, null, 200], [false, true, null, 200], [false, true, 3600, 200],
		[false, true, -86401, 403]] as [$admin, $cron, $at, $status])
	{
		[$GLOBALS['wp']['admin'], $GLOBALS['wp']['doing_cron'], $GLOBALS['wp']['get_status'], $GLOBALS['wp']['got']] = [$admin, $cron, $status, []];
		if($at !== null)
		{
			$GLOBALS['wp']['options'][Adapter::EXPOSED] = ['at' => time() + $at, 'exposed' => ['left']];
		}
		$adapter->tick();
		$asked = array_values(array_filter($GLOBALS['wp']['got'], static fn(array $got): bool => str_starts_with($got[0], 'https://site.example/')));
		$notices = [];
		// the notices' own reads of the option, apart from the check's
		$read = $GLOBALS['wp']['reads'][Adapter::EXPOSED] ?? 0;
		foreach([['manage_options'], []] as $caps)
		{
			$GLOBALS['wp']['current_caps'] = $caps;
			ob_start();
			Adapter::exposureNotice();
			$notices[] = (string)ob_get_clean();
		}
		$answers[] = ['asked' => array_map(static fn(array $got): array => [$got[0], $got[1]['redirection'] ?? null], $asked),
			'noted' => $GLOBALS['wp']['options'][Adapter::EXPOSED]['exposed'] ?? null, 'notices' => $notices,
			'read' => ($GLOBALS['wp']['reads'][Adapter::EXPOSED] ?? 0) - $read];
	}
	// the test removes the files of the stage's own folder alone
	foreach(array_diff(scandir($folder) ?: [], ['.', '..']) as $name)
	{
		unlink($folder . DIRECTORY_SEPARATOR . $name);
	}
	rmdir($folder);
	rmdir(WP_CONTENT_DIR);
	echo json_encode($answers);
}
elseif($given['mode'] === 'cli-cron')
{
	define('CODESAFE_STORE_DIR', $given['dir']);
	Prepend::queue($given['dir'], [Verdict::KIND_BLOCK, 'shield rule 7 refused GET /x.php', ['rule' => 7]], ['ip' => '203.0.113.9']);
	// another program's file at the lock's name, written before the drain's interval
	$lock = $given['dir'] . DIRECTORY_SEPARATOR . Prepend::QUEUE_LOCK;
	file_put_contents($lock, str_repeat('another program\'s notes ', 10));
	touch($lock, time() - 3600);
	$adapter->drain();
	$runs = [['said' => count($sender->said)]];
	// a command that is no WP-Cron run, then a WP-Cron run
	foreach([false, true] as $cron)
	{
		$GLOBALS['wp']['doing_cron'] = $cron;
		$adapter->tick();
		$runs[] = ['said' => count($sender->said), 'flushed' => $sender->flushed, 'slots' => count(glob($given['dir'] . DIRECTORY_SEPARATOR . Prepend::QUEUE_PART . '*') ?: [])];
	}
	echo json_encode($runs);
}
elseif($given['mode'] === 'front-realpath')
{
	define('CODESAFE_STORE_DIR', $given['dir']);
	[$config->detects, $config->kills, $config->key] = [true, false, 'stage-key'];
	// a stub temp a writer that died left, past its age
	$temp = static function(): string
	{
		$path = Adapter::stubDir() . DIRECTORY_SEPARATOR . 'codesafe-shield.0123456789abcdef.tmp';
		file_put_contents($path, '<?php');
		touch($path, time() - 3600);
		
		return $path;
	};
	// the earlier page: its files written, the rules pulled at its end
	Adapter::syncPrepend($config);
	$earlier = $temp();
	$adapter->judge();
	$adapter->tick();
	$pruned = is_file($earlier) === false;
	// a refusal's report waiting since a drain long past
	Prepend::queueRefused($given['dir'], [[Verdict::KIND_BLOCK, 'shield rule 7 refused GET /a.php', ['rule' => 7]]],
		['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/a.php', 'REMOTE_ADDR' => '203.0.113.9'], 403, '203.0.113.9');
	touch($given['dir'] . DIRECTORY_SEPARATOR . Prepend::QUEUE_LOCK, time() - 60);
	$left = $temp();
	$said = count($sender->said);
	$warm = (string)realpath(__FILE__);
	$cached = static fn(): bool => array_key_exists($warm, realpath_cache_get());
	$kept = [$cached()];
	// this page: the sync, the judge, the drain, the end of the request
	Adapter::syncPrepend($config);
	$kept[] = $cached();
	$adapter->judge();
	$kept[] = $cached();
	$adapter->drain();
	$kept[] = $cached();
	$adapter->tick();
	$kept[] = $cached();
	echo json_encode(['kept' => $kept, 'handed' => count($sender->said) - $said, 'pruned' => $pruned, 'left' => is_file($left)]);
}
elseif($given['mode'] === 'sync-steps')
{
	[$config->detects, $config->kills, $config->key] = [true, false, 'stage-key'];
	Adapter::syncPrepend($config);
	$data = Adapter::storeDir();
	echo json_encode(['mu' => is_file($given['site'] . '/wp-content/mu-plugins/' . Prepend::MU_PLUGIN), 'consent' => is_file($data . DIRECTORY_SEPARATOR . Prepend::CONSENT),
		'stub' => is_file($data . DIRECTORY_SEPARATOR . Prepend::STUB)]);
}
elseif($given['mode'] === 'unwritable')
{
	// a file where the store directory would be: no directory can be made there
	mkdir($given['site'] . '/wp-content', 0700, true);
	file_put_contents($given['site'] . '/wp-content/' . Adapter::DIR, 'a file');
	// the must-use file an earlier sync wrote for that store, still in place
	mkdir($given['site'] . '/wp-content/mu-plugins', 0700, true);
	file_put_contents($given['site'] . '/wp-content/mu-plugins/' . Prepend::MU_PLUGIN, Prepend::muPluginText(Prepend::source(), var_export(Adapter::storePaths()['store'], true)));
	echo json_encode(['dir' => Adapter::storeDir(), 'status' => $adapter->status()]);
}
elseif($given['mode'] === 'network-consent')
{
	[$config->detects, $config->kills, $config->key] = [true, false, 'stage-key'];
	// the must-use directory the consent names as written, and whether the request's consent written again rewrites it
	$named = static fn(): mixed => ((array)Prepend::read(Adapter::storeDir() . DIRECTORY_SEPARATOR . Prepend::CONSENT))['network_mu'] ?? null;
	$again = static fn(): bool => Prepend::writeConsent(Adapter::storeDir(), Adapter::consentOf($config));
	Adapter::syncPrepend($config);
	$single = [$named(), $again()];
	$GLOBALS['wp']['multisite'] = true;
	Adapter::syncPrepend($config);
	$network = [$named() === WPMU_PLUGIN_DIR, $again(), str_contains($adapter->status(), 'no longer shows')];
	$GLOBALS['wp']['multisite'] = false;
	Adapter::syncPrepend($config);
	echo json_encode(['single' => $single, 'network' => $network, 'back' => [$named(), $again()]]);
}
elseif(in_array($given['mode'], ['switch-on', 'switch-on-unwritable', 'sync-cost', 'mu-cost', 'deactivate', 'deactivate-readonly', 'deactivate-uninstall',
	'deactivate-nostore'], true))
{
	require_once __DIR__ . DIRECTORY_SEPARATOR . 'object-cache.file.php';
	// a class whose revival leaves a trace: an object in a stored list of plugins is never built
	final class Woken
	{
		public function __wakeup(): void
		{
			$GLOBALS['woken'] = true;
		}
	}
	
	// the database as WordPress keeps the active plugins: each list serialized, found by the values the query was prepared with
	$database = new class
	{
		public string $options = 'wp_options';
		
		public string $sitemeta = 'wp_sitemeta';
		
		public int $siteid = 1;
		
		public string $last_error = '';
		
		/** @var array<string, string> what get_var() answers, by the values prepare() was handed, one comma apart */
		public array $rows = [];
		
		/** whether every query fails, as on a database that went away */
		public bool $fails = false;
		
		public int $asked = 0;
		
		public function prepare(
			string $query,
			mixed ...$values,
		): string
		{
			return $query . "\n" . implode(',', $values);
		}
		
		public function get_var(
			string $query,
		): ?string
		{
			$this->asked++;
			$this->last_error = $this->fails ? 'MySQL server has gone away' : '';
			
			return $this->fails ? null : $this->rows[explode("\n", $query, 2)[1] ?? ''] ?? null;
		}
		
		/** the uninstall's removal of the suffixed transients, which changes nothing here */
		public function esc_like(
			string $text,
		): string
		{
			return $text;
		}
		
		public function query(
			string $query,
		): int
		{
			return 0;
		}
	};
	[$config->detects, $config->kills, $config->key] = [true, false, 'stage-key'];
	$own = 'ovos-codesafe/ovos-codesafe.php';
	$mu = WPMU_PLUGIN_DIR . DIRECTORY_SEPARATOR . Prepend::MU_PLUGIN;
	// the lists of active plugins a request loaded into WordPress's object cache, with the autoloaded options
	$loaded = static fn(array $plugins): array => ['options' => ['alloptions' => ['active_plugins' => serialize($plugins)]]];
	// the hooks the deactivation left for the end of its request
	$atEnd = static fn(): array => array_values(array_filter($GLOBALS['wp']['hooked'], static fn(array $hook): bool => $hook[0] === 'shutdown'));
	// each request starts over: its waits for the consent's lock, and the lists it loaded as read once
	$fresh = static function(): void
	{
		(new ReflectionProperty(Prepend::class, 'consentWaitedMs'))->setValue(null, 0.0);
		(new ReflectionProperty(Adapter::class, 'loaded'))->setValue(null, null);
	};
	if($given['mode'] === 'deactivate-readonly')
	{
		mkdir($given['site'] . DIRECTORY_SEPARATOR . 'wp-content' . DIRECTORY_SEPARATOR . Adapter::DIR, 0700, true);
	}
	// the content directory there before the first request, as on a site that ran: the consent names it
	Adapter::stubDir();
	$dir = Adapter::storeDir();
	// one request after a deactivation, the consent off and no must-use file, unless $off is false: what the request loaded
	// ($cache), a persistent cache's own copy where there is one (false: WordPress says there is none, null: it says nothing, as
	// without a drop-in), the database's lists, or no database where $reached is false.
	// Whether the consent is on after the request's sync, whether the must-use file is there, how often the database was asked
	$request = static function(array $cache, array $rows = [], array|false|null $persistent = null, bool $reached = true, bool $fails = false, bool $off = true)
		use ($config, $dir, $mu, $database, $fresh): array
	{
		Prepend::writeConsent($dir, Adapter::consentOf($config));
		Prepend::ensureMuPlugin($dir, WPMU_PLUGIN_DIR);
		if($off)
		{
			Lifecycle::disable($dir);
			Prepend::removeMuPlugin(WPMU_PLUGIN_DIR);
		}
		$fresh();
		$GLOBALS['wp']['cache'] = $cache;
		$GLOBALS['wp']['ext_cache'] = is_array($persistent) ? true : ($persistent === false ? false : null);
		$GLOBALS['wp']['persistent'] = is_array($persistent) ? $persistent : [];
		[$database->rows, $database->fails] = [$rows, $fails];
		$GLOBALS['wpdb'] = $reached ? $database : null;
		$asked = $database->asked;
		Adapter::syncPrepend($config);
		
		return [(Prepend::consent($dir)['detect'] ?? null) === true, is_file($mu), $database->asked - $asked];
	};
	if($given['mode'] === 'switch-on')
	{
		$listed = [$own];
		$seen = [
			'listed' => $request($loaded($listed), ['active_plugins' => serialize(['akismet/akismet.php', $own])]),
			'saved' => $request($loaded($listed), ['active_plugins' => serialize(['akismet/akismet.php'])]),
			// WordPress loaded the plugin another way: a filter on active_plugins, a loader among the must-use plugins
			'filter' => $request($loaded(['akismet/akismet.php']), ['active_plugins' => serialize(['akismet/akismet.php'])]),
			'unreadable' => $request([], ['active_plugins' => serialize([])]),
			// the list not autoloaded: the request cached it alone
			'not-autoloaded' => $request(['options' => ['alloptions' => [], 'active_plugins' => serialize($listed)]], ['active_plugins' => serialize([])]),
			'failed' => $request($loaded($listed), [], null, true, true),
			'no-database' => $request($loaded($listed), [], null, false),
			'not-a-list' => $request($loaded($listed), ['active_plugins' => 'not serialized']),
			'objects' => $request($loaded($listed), ['active_plugins' => serialize([new Woken(), new ArrayObject([$own])])]),
			// a folder of another name, as a clone or a source download installs it
			'renamed' => $request($loaded($listed), ['active_plugins' => serialize(['codesafe-copy/ovos-codesafe.php'])]),
			'lookalike' => $request($loaded($listed), ['active_plugins' => serialize(['other/not-ovos-codesafe.php', $own . '.off', 'ovos-codesafe/'])]),
			'persistent-current' => $request($loaded($listed), [], $loaded($listed)),
			'persistent-saved' => $request($loaded($listed), [], $loaded([])),
			'persistent-unreadable' => $request($loaded($listed), [], []),
			'no-persistent-cache' => $request($loaded($listed), [], false),
			// the list not autoloaded, which the persistent cache keeps apart from the autoloaded options: its own copy was saved
			// without the plugin
			'persistent-not-autoloaded' => $request(['options' => ['alloptions' => [], 'active_plugins' => serialize($listed)]], [],
				['options' => ['alloptions' => [], 'active_plugins' => serialize([])]]),
			// the layers on already, as through an update: no write switches them on
			'already-on' => $request($loaded($listed), [], null, true, false, false),
		];
		$GLOBALS['wp']['multisite'] = true;
		$network = static fn(int $site): array => $loaded([]) + ['site-options' => [$site . ':active_sitewide_plugins' => [$own => time()]]];
		$seen['network'] = $request($network(1), ['active_sitewide_plugins,1' => serialize([])]);
		$seen['network-listed'] = $request($network(1), ['active_sitewide_plugins,1' => serialize([$own => time()])]);
		// the site's own list names it, the network's is not in the cache
		$seen['network-site-list'] = $request($loaded($listed), ['active_sitewide_plugins,1' => serialize([])]);
		$database->siteid = 2;
		$seen['other-network'] = $request($network(2), ['active_sitewide_plugins,1' => serialize([$own => time()])]);
		$GLOBALS['wp']['multisite'] = false;
		$database->siteid = 1;
		// a single site never reads the network's list, in the cache or in the database
		$seen['single-site'] = $request($loaded($listed) + $network(1), ['active_sitewide_plugins,1' => serialize([$own => time()])]);
		$seen['single-site-cache'] = $request($network(1), []);
		$seen['woken'] = $GLOBALS['woken'] ?? false;
		echo json_encode($seen);
	}
	elseif($given['mode'] === 'switch-on-unwritable')
	{
		echo json_encode([
			'listed' => $request($loaded([$own]), ['active_plugins' => serialize([$own])]),
			'saved' => $request($loaded([$own]), ['active_plugins' => serialize([])]),
			'filter' => $request($loaded([]), ['active_plugins' => serialize([])]),
		]);
	}
	elseif($given['mode'] === 'sync-cost')
	{
		// the reads of the consent's file one request's sync makes, the database's answers, whether it took the consent's lock, and
		// whether it rewrote the file
		$real = StoreProbe::real($dir) . DIRECTORY_SEPARATOR . Prepend::CONSENT;
		$lock = StoreProbe::real($dir) . DIRECTORY_SEPARATOR . Prepend::CONSENT_LOCK;
		$seen = [];
		foreach(['none', 'settings', 'off', 'on', 'saved'] as $case)
		{
			Prepend::writeConsent($dir, Adapter::consentOf($config));
			Prepend::ensureMuPlugin($dir, WPMU_PLUGIN_DIR);
			match($case)
			{
				// a change between two consents that are on: blocking off there, on in the settings
				'settings' => Prepend::writeConsent($dir, ['enforce' => false] + Adapter::consentOf($config)),
				// the owner switched detection off
				'off' => $config->detects = false,
				'on', 'saved' => [Lifecycle::disable($dir), Prepend::removeMuPlugin(WPMU_PLUGIN_DIR)],
				default => null,
			};
			$fresh();
			$GLOBALS['wp']['cache'] = $loaded([$own]);
			$database->rows = ['active_plugins' => serialize($case === 'saved' ? [] : [$own])];
			$GLOBALS['wpdb'] = $database;
			if(is_file($lock))
			{
				unlink($lock);
			}
			$before = (string)file_get_contents($real);
			$asked = $database->asked;
			StoreProbe::$reads = [];
			Adapter::syncPrepend($config);
			$seen[$case] = [StoreProbe::$reads[$real] ?? 0, $database->asked - $asked, is_file($lock), (string)file_get_contents($real) !== $before];
			$config->detects = true;
		}
		// the three writers at init, each with the value it wrote already, then with no consent to carry it: the reads of the
		// consent, whether the lock was taken, whether the file changed or was made, what each answered
		$cookie = 'wordpress_logged_in_' . md5('stage');
		$uploads = [$given['site'] . DIRECTORY_SEPARATOR . 'wp-content' . DIRECTORY_SEPARATOR . 'uploads'];
		$writers = static fn(): array => [Prepend::writeRestPrefix($dir, 'api'), Prepend::writeLoginCookie($dir, $cookie), Prepend::writeUploads($dir, $uploads)];
		Prepend::writeConsent($dir, Adapter::consentOf($config));
		$writers();
		foreach(['writers' => true, 'writers-no-consent' => false] as $case => $consent)
		{
			if($consent === false)
			{
				unlink($real);
			}
			if(is_file($lock))
			{
				unlink($lock);
			}
			$before = is_file($real) ? (string)file_get_contents($real) : null;
			StoreProbe::$reads = [];
			$wrote = $writers();
			$seen[$case] = [StoreProbe::$reads[$real] ?? 0, is_file($lock), (is_file($real) ? (string)file_get_contents($real) : null) !== $before, $wrote];
		}
		echo json_encode($seen);
	}
	elseif($given['mode'] === 'mu-cost')
	{
		// one request's sync over the consent on, no must-use file: the database's answers, whether the consent's lock was taken,
		// whether the must-use file is there after, whether a temp was left beside it
		$muReal = StoreProbe::real(WPMU_PLUGIN_DIR);
		$lock = $dir . DIRECTORY_SEPARATOR . Prepend::CONSENT_LOCK;
		mkdir($muReal, 0700, true);
		$seen = [];
		// the must-use directory one the web server cannot write, then one it can, the database listing the plugin or not
		foreach(['unwritable' => [true, [$own]], 'writable' => [false, [$own]], 'saved' => [false, []]] as $case => [$readOnly, $listed])
		{
			Prepend::writeConsent($dir, Adapter::consentOf($config));
			Prepend::removeMuPlugin(WPMU_PLUGIN_DIR);
			$fresh();
			$GLOBALS['wp']['cache'] = $loaded([$own]);
			$database->rows = ['active_plugins' => serialize($listed)];
			$GLOBALS['wpdb'] = $database;
			if(is_file($lock))
			{
				unlink($lock);
			}
			$asked = $database->asked;
			StoreProbe::$readOnly = $readOnly;
			Adapter::syncPrepend($config);
			StoreProbe::$readOnly = false;
			$seen[$case] = [$database->asked - $asked, is_file($lock), is_file($muReal . DIRECTORY_SEPARATOR . Prepend::MU_PLUGIN),
				glob($muReal . DIRECTORY_SEPARATOR . '*.tmp') !== []];
		}
		echo json_encode($seen);
	}
	elseif($given['mode'] === 'deactivate-uninstall')
	{
		// the Shield on, as a site runs it: the consent and its lock, the stub, the must-use file
		$GLOBALS['wpdb'] = $database;
		Prepend::writeConsent($dir, Adapter::consentOf($config));
		Prepend::ensureStub($dir);
		Prepend::ensureMuPlugin($dir, WPMU_PLUGIN_DIR);
		// WP-CLI's own class, as `wp plugin uninstall` loads it: what the uninstall tells the command line
		if(PHP_SAPI === 'cli' && class_exists('WP_CLI', false) === false)
		{
			eval('class WP_CLI { public static array $said = []; public static function warning(string $message): void { self::$said[] = $message; } }');
		}
		// the hook, WordPress's save, uninstall.php's call, a request that checked the database before the save writing the
		// must-use file again, then the end of the deactivating request
		Lifecycle::deactivate(true);
		$database->rows = ['active_plugins' => serialize([])];
		Lifecycle::uninstall();
		Prepend::ensureMuPlugin($dir, WPMU_PLUGIN_DIR);
		$atEnd()[0][1]();
		$left = static fn(): ?array => is_dir($dir) ? array_values(array_diff((array)scandir($dir), ['.', '..'])) : null;
		$inert = static fn(): bool => is_file($dir . DIRECTORY_SEPARATOR . Prepend::STUB)
			&& (string)file_get_contents($dir . DIRECTORY_SEPARATOR . Prepend::STUB) === Lifecycle::INERT_STUB;
		// the warning names the stub kept and the line to remove
		$told = class_exists('WP_CLI', false) ? array_map(static fn(string $said): bool => str_contains($said, $dir . DIRECTORY_SEPARATOR . Prepend::STUB)
			&& str_contains($said, 'auto_prepend_file'), \WP_CLI::$said) : [];
		$answer = ['store' => $left(), 'inert' => $inert(), 'mu' => is_file($mu), 'told' => $told];
		// the Shield on again, then the uninstall where a request noted its PHP prepending the stub, and where the .user.ini names it
		foreach(['noted', 'user-ini'] as $named)
		{
			if(is_dir($dir) === false)
			{
				mkdir($dir, 0700, true);
			}
			Prepend::writeConsent($dir, Adapter::consentOf($config));
			Prepend::ensureStub($dir);
			if($named === 'noted')
			{
				$GLOBALS['wp']['options'][Adapter::STUB_SEEN] = $dir . DIRECTORY_SEPARATOR . Prepend::STUB;
			}
			else
			{
				file_put_contents(ABSPATH . '.user.ini', "; the Shield's early layer\nauto_prepend_file = \"" . $dir . DIRECTORY_SEPARATOR . Prepend::STUB . "\"\n");
			}
			Lifecycle::uninstall();
			$answer[$named] = ['store' => $left(), 'inert' => $inert(), 'noted' => isset($GLOBALS['wp']['options'][Adapter::STUB_SEEN])];
		}
		echo json_encode($answer);
	}
	elseif($given['mode'] === 'deactivate-nostore')
	{
		// the must-use file an earlier sync wrote, for a store this site can no longer name
		Prepend::ensureMuPlugin($given['dir'], WPMU_PLUGIN_DIR);
		$before = is_file($mu);
		Lifecycle::deactivate(true);
		echo json_encode(['store' => [Adapter::storeDir(), Adapter::storePaths()['store']], 'mu' => [$before, is_file($mu)], 'hooked' => count($atEnd())]);
	}
	elseif($given['mode'] === 'deactivate')
	{
		$GLOBALS['wpdb'] = $database;
		$real = $dir . DIRECTORY_SEPARATOR . Prepend::CONSENT;
		Prepend::writeConsent($dir, Adapter::consentOf($config));
		Prepend::ensureMuPlugin($dir, WPMU_PLUGIN_DIR);
		// whether the must-use file was still there each time the deactivation read the consent: the consent goes off first
		$order = [];
		$record = static function() use (&$record, &$order, $mu, $real): void
		{
			$order[] = is_file($mu);
			StoreProbe::$onRead[$real] = $record;
		};
		StoreProbe::$onRead[$real] = $record;
		// the hook as WordPress calls it, the store where the plugin keeps it
		Lifecycle::deactivate(true, null, StoreProbe::SCHEME . '://' . $dir);
		StoreProbe::$onRead = [];
		$seen = ['hook' => [Prepend::consent($dir)['detect'] ?? null, is_file($mu), $order !== [] && in_array(false, $order, true) === false, count($atEnd())]];
		// a request switched both on again between the hook and the save; then the end of the deactivating request
		$end = static function(array $rows) use ($config, $dir, $mu, $database, $atEnd): array
		{
			Prepend::writeConsent($dir, Adapter::consentOf($config));
			Prepend::ensureMuPlugin($dir, WPMU_PLUGIN_DIR);
			$database->rows = $rows;
			$atEnd()[0][1]();
			
			return [Prepend::consent($dir)['detect'] ?? null, is_file($mu)];
		};
		$seen['saved'] = $end(['active_plugins' => serialize([])]);
		$seen['listed'] = $end(['active_plugins' => serialize([$own])]);
		// the consent off as the hook left it, and a request that checked the database before WordPress saved holding the lock while
		// it writes the must-use file: the end of the deactivating request removes that file only after it
		Lifecycle::disable($dir);
		Prepend::removeMuPlugin(WPMU_PLUGIN_DIR);
		// the end of the deactivating request while another process holds the lock, then writes what $writes names
		$held = static function(string $name, array $writes) use ($given, $dir, $database, $atEnd): void
		{
			$out = $given['dir'] . DIRECTORY_SEPARATOR . $name . '.out';
			$holder = proc_open([PHP_BINARY, '-d', 'opcache.enable_cli=0', __DIR__ . DIRECTORY_SEPARATOR . 'consent-race.file.php'], [0 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'],
				1 => ['file', $out, 'w'], 2 => ['file', $out . '.err', 'w']], $pipes, $dir, ['OVOS_CONSENT_RACE' => (string)json_encode(['dir' => $dir, 'mu' => WPMU_PLUGIN_DIR,
				'role' => 'holder', 'hold_ms' => 400] + $writes)] + (getenv('SYSTEMROOT') === false ? [] : ['SYSTEMROOT' => (string)getenv('SYSTEMROOT')]));
			touch($dir . DIRECTORY_SEPARATOR . 'barrier');
			for($waited = 0; is_file($dir . DIRECTORY_SEPARATOR . 'ready') === false && $waited < 30000; $waited++)
			{
				usleep(1000);
			}
			$database->rows = ['active_plugins' => serialize([])];
			$atEnd()[0][1]();
			proc_close($holder);
			unlink($dir . DIRECTORY_SEPARATOR . 'ready');
		};
		$held('holder', ['write_mu' => true]);
		$seen['held'] = [Prepend::consent($dir)['detect'] ?? null, is_file($mu)];
		// the consent removed after the hook, its lock file still there, and the request that holds the lock writing the consent on
		// as well: the end of the deactivating request looks for the consent again once that request lets go
		Prepend::removeMuPlugin(WPMU_PLUGIN_DIR);
		unlink($real);
		$held('holder-consent', ['write_mu' => true, 'consent' => true]);
		$seen['held-no-consent'] = [Prepend::consent($dir)['detect'] ?? null, is_file($mu)];
		// a store whose consent throws at every read: the off consent cannot be written, the must-use file still goes, nothing throws
		Prepend::writeConsent($dir, Adapter::consentOf($config));
		Prepend::ensureMuPlugin($dir, WPMU_PLUGIN_DIR);
		StoreProbe::$throws = Prepend::CONSENT;
		$threw = false;
		try
		{
			$GLOBALS['wp']['hooked'] = [];
			Lifecycle::deactivate(true, null, StoreProbe::SCHEME . '://' . $dir);
			$afterHook = is_file($mu);
			Prepend::ensureMuPlugin($dir, WPMU_PLUGIN_DIR);
			$atEnd()[0][1]();
		}
		catch(Throwable)
		{
			$threw = true;
		}
		StoreProbe::$throws = '';
		$seen['throwing'] = [$afterHook ?? null, is_file($mu), $threw];
		// the same store while a request that checked the database before WordPress saved holds the lock and writes the must-use
		// file: the end's removal waits for it, though the consent cannot be read
		Prepend::removeMuPlugin(WPMU_PLUGIN_DIR);
		StoreProbe::$throws = Prepend::CONSENT;
		$held('holder-throwing', ['write_mu' => true]);
		StoreProbe::$throws = '';
		$seen['throwing-held'] = is_file($mu);
		echo json_encode($seen);
	}
	else
	{
		// the store the plugin keeps, its files the web server's, the directory one it cannot write
		Prepend::writeConsent($dir, Adapter::consentOf($config));
		Prepend::ensureMuPlugin($dir, WPMU_PLUGIN_DIR);
		StoreProbe::$readOnly = true;
		(new ReflectionProperty(Adapter::class, 'made'))->setValue(null, []);
		$writable = Adapter::storeDir();
		Lifecycle::deactivate(true);
		$there = Adapter::storePaths()['store'];
		$database->rows = ['active_plugins' => serialize([])];
		$GLOBALS['wpdb'] = $database;
		$atEnd()[0][1]();
		$real = StoreProbe::real($there) . DIRECTORY_SEPARATOR . Prepend::CONSENT;
		StoreProbe::$readOnly = false;
		$left = Prepend::consent($there);
		echo json_encode(['store' => $writable, 'switches' => $left === null ? null : [$left['detect'], $left['enforce'], $left['entries']],
			'size' => is_file($real) ? filesize($real) : null, 'mu' => is_file($mu)]);
	}
}
elseif($given['mode'] === 'no-platform')
{
	// Prepend.php loads beside the adapter at the plugin's start, and requires the module on its own
	class_exists(Prepend::class);
	$module = realpath($src . 'Shield' . DIRECTORY_SEPARATOR . 'Wordpress.php');
	echo json_encode(['platform' => interface_exists(Platform::class, false), 'included' => in_array($module, array_map(realpath(...), get_included_files()), true),
		'module' => class_exists(Wordpress::class, false)]);
}
else
{
	// the plugin's start registers the adapter: told nothing an older stage cannot hold
	$adapter->register();
	$GLOBALS[Prepend::STASH] = ['report' => [Verdict::KIND_OBSERVE, 'shield rule 8 observed GET /x.php', ['rule' => 8]], 'claimed' => false];
	$first = $adapter->sendClaimed();
	$again = $adapter->sendClaimed();
	echo json_encode(['claimAll' => method_exists(Prepend::class, 'claimAll'), 'registered' => has_action('plugins_loaded'), 'sent' => [$first, $again],
		'said' => $sender->said]);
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

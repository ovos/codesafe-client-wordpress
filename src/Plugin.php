<?php
declare(strict_types=1);

namespace Ovos\Codesafe;

use Closure;
use Error;
use Throwable;

use function __;
use function add_action;
use function array_key_exists;
use function class_exists;
use function current_user_can;
use function delete_option;
use function error_log;
use function esc_html;
use function function_exists;
use function get_option;
use function interface_exists;
use function is_admin;
use function is_array;
use function is_callable;
use function is_int;
use function is_string;
use function method_exists;
use function preg_match;
use function sprintf;
use function time;
use function trait_exists;
use function update_option;
use function wp_load_alloptions;

/**
 * Plugin wiring — registers the error handlers at plugin load, before
 * the theme and most other plugins run, so their errors are captured.
 */
final class Plugin
{
	public const VERSION = '1.0.5';
	
	protected static ?self $instance = null;
	
	/** whether this request logged a class of the plugin gone already (lost()) */
	protected static bool $lost = false;
	
	/**
	 * The class of the plugin a request last found gone (lost()): its name,
	 * when it was first missed, and when it was missed again past LOST_AGAIN,
	 * which lostNotice() tells; removed on uninstall
	 */
	public const OPTION_LOST = 'ovos_codesafe_lost_class';
	
	/** Seconds after which the same class missed again is no update in progress: an update replaces the folder within a minute */
	public const LOST_AGAIN = 300;
	
	/** Seconds after which a class missed once, never again, starts over: that update is long over */
	public const LOST_FORGET = 86_400;
	
	public readonly Config $config;
	
	public readonly Sender $sender;
	
	protected function __construct(
		public readonly string $file,
	)
	{
		$this->config = new Config();
		$this->sender = new Sender($this->config);
	}
	
	public static function boot(
		string $file,
	): void
	{
		if(self::$instance !== null)
		{
			return;
		}
		// a class of the plugin missed again minutes apart: told to an administrator, before anything that may miss one. Not
		// through a Guard, whose own file may be the one gone: lostNotice() loads no class of the plugin
		if(is_admin())
		{
			add_action('admin_notices', [self::class, 'lostNotice']);
			add_action('network_admin_notices', [self::class, 'lostNotice']);
		}
		
		try
		{
			// a site that ran ovos-console gets its settings copied before anything reads them
			Legacy::migrate();
			
			self::$instance = new self($file);
			self::$instance->register();
		}
		catch(Error $error)
		{
			if(self::lostClass($error) === false)
			{
				throw $error;
			}
			// what registered before the class went missing stays; the rest waits for the next request, which loads the new files whole
			self::lost($error);
		}
	}
	
	/**
	 * Whether $error is PHP not finding a class of this plugin: a request
	 * that began on the old files while an update removed them (the old
	 * folder deleted before the new one is moved in) loads a class it had
	 * not needed yet, and finds no file
	 */
	public static function lostClass(
		Error $error,
	): bool
	{
		return preg_match('~^(?:Class|Interface|Trait|Enum) "Ovos\\\\Codesafe\\\\[^"]+" not found$~', $error->getMessage()) === 1;
	}
	
	/**
	 * One line in PHP's log for the request that met a class of this plugin
	 * gone (lostClass()), at its start or in a callback (Guard), however
	 * many of them met it; the class kept as missed (missing()). Never
	 * throws. $now for the tests
	 */
	public static function lost(
		Error $error,
		?int $now = null,
	): void
	{
		if(self::$lost)
		{
			return;
		}
		self::$lost = true;
		error_log('ovos codesafe: ' . $error->getMessage() . ': its file went away under this request (an update), the rest waits for the next one');
		if(preg_match('~^(?:Class|Interface|Trait|Enum) "(Ovos\\\\Codesafe\\\\[^"]+)" not found$~', $error->getMessage(), $match) !== 1)
		{
			return;
		}
		self::missing($match[1], $now);
	}
	
	/**
	 * Class $class of the plugin kept as missed (OPTION_LOST) with when it
	 * was first missed, and with when it was missed again LOST_AGAIN or
	 * more later: two writes at most for one class, none on the requests
	 * between. Logs nothing: lost() has its line, the kernel its own for a
	 * pull side it cannot load (PULL_SIDE). Never throws. $now for the tests
	 */
	public static function missing(
		string $class,
		?int $now = null,
	): void
	{
		$now ??= time();
		try
		{
			$kept = get_option(self::OPTION_LOST);
			$at = is_array($kept) && ($kept['class'] ?? null) === $class && is_int($kept['at'] ?? null) ? $kept['at'] : null;
			// another class, a time ahead of the clock (written past the plugin), or a miss of a day ago never repeated: a new one
			// autoloaded: every admin page asks for it (lostNotice()), and a missing one would be a query on each
			if($at === null || $at > $now || (isset($kept['again']) === false && $now - $at >= self::LOST_FORGET))
			{
				update_option(self::OPTION_LOST, ['class' => $class, 'at' => $now], true);
			}
			elseif(isset($kept['again']) === false && $now - $at >= self::LOST_AGAIN)
			{
				update_option(self::OPTION_LOST, ['class' => $class, 'at' => $at, 'again' => $now], true);
			}
		}
		catch(Throwable)
		{
			// the log line stands for it
		}
	}
	
	/**
	 * admin_notices, network_admin_notices: a class of the plugin missed
	 * again LOST_AGAIN or more after it was first missed (lost()) is no
	 * update in progress but a folder missing files: told by name to a user
	 * who may switch plugins off, with what fixes it. A class found again —
	 * the update finished, the plugin was installed again — is forgotten
	 * here. Loads no class of the plugin but the one it asks for. Read among
	 * the autoloaded options: where none was kept, the page asks the
	 * database nothing
	 */
	public static function lostNotice(): void
	{
		// lost() writes it autoloaded; a get_option() of a missing option is a query on every admin page
		if(function_exists('wp_load_alloptions') && array_key_exists(self::OPTION_LOST, wp_load_alloptions()) === false)
		{
			return;
		}
		$kept = get_option(self::OPTION_LOST);
		$class = is_array($kept) ? ($kept['class'] ?? null) : null;
		if(is_string($class) === false || preg_match('~^Ovos\\\\Codesafe(?:\\\\\w+)+$~', $class) !== 1)
		{
			return;
		}
		// asked through the plugin's own autoloader, which finds the file again once it is back; the kernel's pull side is no class
		// of its own: the kernel says whether its file is there and of its build, and a kernel without one has nothing to miss
		$found = $class === self::PULL_SIDE
			? class_exists(Shield\Kernel::class) && (method_exists(Shield\Kernel::class, 'paired') === false || Shield\Kernel::paired())
			: class_exists($class) || interface_exists($class) || trait_exists($class);
		if($found)
		{
			delete_option(self::OPTION_LOST);
			
			return;
		}
		if(isset($kept['again']) === false || current_user_can('activate_plugins') === false)
		{
			return;
		}
		$message = $class === self::PULL_SIDE
			? __('ovos codesafe is missing src/Shield/Kernel-pull.php, or holds one of another version, on requests minutes apart: the Shield pulls no rules, and rules kept from an earlier version judge in a reduced way. Install the plugin again.', 'ovos-codesafe')
			/* translators: %s: a PHP class of the plugin, such as Ovos\Codesafe\Scan */
			: sprintf(__('ovos codesafe is missing the file of %s, on requests minutes apart: no update is replacing it. Install the plugin again; until then what needs that file does not run.', 'ovos-codesafe'), $class);
		
		echo '<div class="notice notice-error"><p>' . esc_html($message) . '</p></div>';
	}
	
	/**
	 * The release label announced to the console last (SENDER.md §7) — a
	 * deploy that changes the configured label is told once, on the next
	 * admin request; removed on uninstall
	 */
	public const OPTION_ANNOUNCED = 'ovos_codesafe_announced_release';
	
	/**
	 * The name the kernel's pull side (src/Shield/Kernel-pull.php) is kept
	 * under as a missed class (missing()): Shield\Adapter keeps it where a
	 * pull failed because the kernel cannot load that file
	 */
	public const PULL_SIDE = 'Ovos\\Codesafe\\Shield\\Pull';
	
	public static function instance(): ?self
	{
		return self::$instance;
	}
	
	/**
	 * What hears codesafe's answers — the Sender's batches and the Rollup's
	 * fragments: the ruleset version for the Shield (a changed one is pulled
	 * on the next tick), the software version for the inventory (a changed
	 * one, an operator's auto-update pick, sends it again); null when
	 * neither listens
	 */
	public static function answerHook(
		?Shield\Adapter $shield,
		?Inventory $inventory,
	): ?Closure
	{
		if($shield === null && $inventory === null)
		{
			return null;
		}
		
		return static function(string $answer) use ($shield, $inventory): void
		{
			$shield?->nudge(Sender::shieldVersion($answer));
			$inventory?->nudge(Sender::softwareVersion($answer));
		};
	}
	
	protected function register(): void
	{
		$this->sender->register();
		// the sensor's own words: a change of this plugin's settings, told whatever
		// the other boxes say — hooked on every request, since WP-CLI saves too
		(new Sensors($this->config, $this->sender))->register();
		
		// the Shield (docs: ovos/console wave8-shield-build.md): this site's
		// exploit rules pulled from the console and matched at plugins_loaded,
		// observe or block by the owner's two checkboxes; the kill constant
		// keeps it from registering at all. Built before the rollups: its
		// per-rule hits ride their fragment
		$shield = $this->config->shieldDetect() && $this->config->shieldKill() === false
			? new Shield\Adapter($this->config, $this->sender)
			: null;
		$shield?->register();
		// core's automatic minor releases: the override codesafe's switch-on
		// keeps where WP_AUTO_UPDATE_CORE is false, hooked where WordPress asks
		$core = new CoreUpdate($this->config);
		$core->register();
		// wp-content/upgrade/ and upgrade-temp-backup/ closed to the web while an
		// update runs (not on nginx, IIS, Caddy); hooked on every site, connected or not
		(new UpgradeDir())->register();
		// software inventory for the console's CVE matching (here AND
		// cve_enabled on the console project) — built here so codesafe's
		// answers can nudge it, registered below in the shutdown order
		$inventory = $this->config->inventory() ? new Inventory($this->config, $this->sender, $core) : null;
		// codesafe's answers carry the ruleset and the software versions
		$nudge = self::answerHook($shield, $inventory);
		if($nudge !== null)
		{
			$this->sender->onAnswer($nudge);
		}
		// the Shield's own pull carries the software version too, as a header
		if($shield !== null && $inventory !== null)
		{
			$shield->onSoftware([$inventory, 'nudge']);
		}
		// the optional prepend layer (ovos/console docs/plans/shield-prepend.md) reads
		// the consent the plugin last wrote — kept current here, whether or not the
		// adapter runs, so an unticked box or the kill constant reaches it too
		Shield\Adapter::syncPrepend($this->config);
		// the stub this request's PHP prepends, noted with the Shield off too: the uninstall keeps it where a front end's pool names it.
		// An Adapter.php older than this file, met while an update copies the files, keeps that method to itself
		if(is_callable([Shield\Adapter::class, 'noteStub']))
		{
			Shield\Adapter::noteStub();
		}
		
		// per-minute traffic rollups (APCu-gated) — registered after the
		// Sender so its shutdown handler runs once error flushing is done
		if($this->config->rollups())
		{
			(new Rollup($this->config, $shield === null ? null : [$shield, 'hits'], $nudge))->register();
		}
		
		// the inventory's shutdown handler registers after the Sender's, the
		// Shield's and the Rollup's, so a nudge any of them heard is sent in
		// the same shutdown — inventory being the least urgent send
		$inventory?->register();
		
		// which of this plugin's switches are on, told to codesafe once a day
		// and whenever one changes (codesafe docs/plans/project-features-live.md)
		(new Hello($this->config, $this->sender))->register();
		
		// the integrity scan: a Scan now button on the settings page always,
		// a shutdown-time background pass while its own switch is on — read-
		// only and chunked; its shutdown handler registers after the others
		$scan = new ScanRunner($this->config, new Scan($this->config));
		$scan->register();
		
		// the executed-file watch (docs: ovos/codesafe prepend-entry-watch.md):
		// what the prepend layer recorded, judged and reported after the
		// response — the last shutdown handler, it posts by itself
		$entries = new Entries($this->config, $this->sender);
		$entries->register();
		
		// the compiled-script sweep: what PHP's OPcache holds under the site that belongs to nothing, read once an
		// hour after the response; an update that copies the files one by one may bring this file before the class's
		if(class_exists(Compiled::class))
		{
			(new Compiled($this->config, $entries))->register();
		}
		
		// a file the scan or the watch flagged, sent when codesafe's answer to their report asks for it: heard by
		// their post, sent in a shutdown handler after theirs. An update that copies the files one by one may
		// bring this file before the class's
		if(class_exists(Flagged::class))
		{
			(new Flagged($this->config))->register();
		}
		
		// a plugin's or theme's code, listed and sent when codesafe's answer to the inventory asks for it: heard
		// by the inventory, worked on in a shutdown handler after the scan's and the watch's. An update that
		// copies the files one by one may bring this file before the others
		if($inventory !== null && class_exists(Code::class) && method_exists($inventory, 'onCode'))
		{
			$code = new Code($this->config, $inventory);
			$inventory->onCode([$code, 'hear']);
			$code->register();
		}
		
		(new JsClient($this->config, $this->file))->register();
		
		// self-update from the plugin's GitHub releases, through core's
		// own Update URI flow — no update server, no updater plugin
		(new Updater($this->file))->register();
		
		// report pages, REST routes and admin-ajax actions this site does not
		// have as access events, so scanner and broken-link traffic reaches
		// codesafe apart from real errors (nothing is hooked with the switch off)
		(new NotFound($this->config, $this->sender))->register();
		
		// report refused actions (failed logins, rejected nonces, forbidden
		// REST calls, sensitive admin changes) as security events
		if($this->config->securityEvents())
		{
			(new Security($this->sender))->register();
		}
		
		if(is_admin())
		{
			Legacy::register();
			
			(new Settings($this->config, $this->sender, $this->file, $scan, $entries))->register();
			
			// the deploy step a WordPress site rarely has: a changed release
			// label is announced to the console once, on the next admin request
			add_action('admin_init', self::behindGuard([$this, 'announceRelease']));
		}
	}
	
	/**
	 * admin_init: the configured release label, announced to the console the
	 * first time it is seen (SENDER.md §7) — the option remembers what was
	 * announced, so every later admin request costs one option read and no
	 * HTTP call; a refused or unreachable console is retried on the next one
	 */
	public function announceRelease(): void
	{
		$release = $this->config->release();
		if($release === '' || (string)get_option(self::OPTION_ANNOUNCED, '') === $release)
		{
			return;
		}
		if($this->sender->announceRelease($release) === 202)
		{
			update_option(self::OPTION_ANNOUNCED, $release, false);
		}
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

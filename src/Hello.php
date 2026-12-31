<?php
declare(strict_types=1);

namespace Ovos\Codesafe;

use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Prepend;

use function class_exists;
use function constant;
use function defined;
use function fastcgi_finish_request;
use function function_exists;
use function get_option;
use function in_array;
use function is_array;
use function json_encode;
use function md5;
use function method_exists;
use function register_shutdown_function;
use function time;
use function update_option;

use const PHP_SAPI;

/**
 * The hello (codesafe docs/plans/project-features-live.md): which of this
 * plugin's own switches are on, told to codesafe once a day and whenever one
 * of them changes.
 *
 * Every feature is a lock with two keys — the project's switch in codesafe
 * and the box on this site's settings page — and codesafe only ever saw its
 * own: a project with CVE on in codesafe and the inventory box unticked here
 * wore a CVE chip on SETUP › PROJECTS for a feature the site never ran. With
 * the hello, codesafe dims that chip and says why.
 *
 * The option keeps the signature last told (the plugin's version and the
 * switches) and when, so a request costs one option read until a day is up
 * or a box changed. A refused or unreachable codesafe is asked again an hour
 * later, one without the endpoint (404, older than the hello) a day later.
 */
final class Hello
{
	public const OPTION = 'ovos_codesafe_hello';
	
	public const DAY = 86400;
	
	public const RETRY = 3600;
	
	/**
	 * @param ?bool $apcu whether APCu is there to count the rollups in;
	 * null asks this SAPI (Rollup::hasApcu)
	 * @param ?string $prepend the prepend layer's state (Prepend::status());
	 * null asks this site (prependState())
	 * @param ?bool $cli whether this is a command-line run (WP-CLI, cron);
	 * null asks the SAPI (fromCli())
	 * @param ?string $store the state of the Shield's store
	 * (Adapter::storeState()); null asks this site (storeState())
	 */
	public function __construct(
		protected Config $config,
		protected Sender $sender,
		protected ?bool $apcu = null,
		protected ?string $prepend = null,
		protected ?bool $cli = null,
		protected ?string $store = null,
	)
	{
	}
	
	/**
	 * Whether this run is the command line's: php-cli reads no .user.ini, so
	 * its prepend layer reads off and a WP-CLI hello would say the site lost
	 * the layer it still has
	 */
	public function fromCli(): bool
	{
		return $this->cli ?? (PHP_SAPI === 'cli' || (defined('WP_CLI') && constant('WP_CLI') === true));
	}
	
	/** after the Sender's handler, so the response is out before the post */
	public function register(): void
	{
		register_shutdown_function(self::behindGuard([$this, 'maybeSend']));
	}
	
	/**
	 * The switches in codesafe's words. The Shield's two count only where the
	 * adapter really runs: detect without the kill constant, enforce on top of
	 * detect — enforce alone is inert (Config::shieldEnforce); the rollups
	 * only where APCu lets them count. `shield_prepend` says whether PHP's
	 * auto_prepend_file runs the Shield before WordPress, whatever its boxes
	 * say: codesafe reads it beside shield_detect. Where the Shield runs,
	 * `shield_store` says whether the store the layers before WordPress read
	 * can be written and read; where it cannot, they judge by older rules or
	 * none, and `shield_prepend` reads false too
	 *
	 * @return array<string, bool>
	 */
	public function features(): array
	{
		$detect = $this->config->shieldDetect() && $this->config->shieldKill() === false;
		$store = $detect ? $this->storeState() : '';
		// an Adapter.php older than this file, met while an update copies the files, tells no state and lists none
		$stuck = $store !== ''
			&& method_exists(Adapter::class, 'storeState')
			&& in_array($store, Adapter::STORE_STUCK, true);
		$layer = in_array($this->prepend ?? self::prependState(), ['active', 'legacy'], true);
		
		return [
			// the plugin's own switch: off, and the site reports nothing — said rather than left to silence
			'errors' => $this->config->enabled(),
			'not_found' => $this->config->report404(),
			'rollups' => $this->config->rollups() && ($this->apcu ?? Rollup::hasApcu()),
			'security' => $this->config->securityEvents(),
			'inventory' => $this->config->inventory(),
			'auto_update' => $this->config->autoUpdateVulnerable(),
			// whether codesafe may ask this site for a plugin's or theme's code; a Config older than this file
			// knows no such switch
			'code' => method_exists($this->config, 'code') && $this->config->code(),
			'files' => $this->config->scan(),
			// whether codesafe may ask this site for a file one of its reports flagged; a Config older than this file
			// knows no such switch
			'flagged' => method_exists($this->config, 'flagged') && $this->config->flagged(),
			'entry_watch' => $this->config->entryWatch(),
			'shield_detect' => $detect,
			'shield_enforce' => $detect && $this->config->shieldEnforce(),
			// the Shield off by the server's constant — codesafe says so instead of a silent site
			'shield_kill' => $this->config->shieldKill(),
			// an older stub PHP still names (this plugin's prepend.php, ovos-console's) runs the layer: live as well;
			// a store it cannot read anew leaves it judging by older rules or none
			'shield_prepend' => $layer && $stuck === false,
			'js' => $this->config->jsEnabled(),
		] + ($detect ? ['shield_store' => $store === ''] : []);
	}
	
	/**
	 * The Shield's store as every page finds it (Adapter::storeState()),
	 * its state word; '' where an Adapter.php older than this file, met
	 * while an update copies the files, cannot tell
	 */
	protected function storeState(): string
	{
		if($this->store !== null)
		{
			return $this->store;
		}
		
		return method_exists(Adapter::class, 'storeState') ? Adapter::storeState()['state'] : '';
	}
	
	/**
	 * The prepend layer's state as the settings page reads it (Prepend::status()),
	 * off the store's paths as named, creating no directory; `unavailable` where
	 * the content directory is unknown
	 */
	public static function prependState(): string
	{
		$paths = Adapter::storePaths();
		if($paths['stub'] === '')
		{
			return 'unavailable';
		}
		
		return Prepend::status($paths['stub'], null, Adapter::legacyStub() ?: null)['state'];
	}
	
	/**
	 * Shutdown: tell codesafe when the switches changed or a day has passed —
	 * whether a hello went out and was taken
	 */
	public function maybeSend(
		?int $now = null,
	): bool
	{
		// never from the command line, whose PHP is not the site's; a console and a
		// key are enough otherwise: a switched-off plugin still says which switches are on
		if($this->fromCli() || $this->sender->isConnected() === false)
		{
			return false;
		}
		
		$now ??= time();
		$features = $this->features();
		// the environment rides the hello (Sender::hello()): a changed one is told at once
		$signature = md5(Plugin::VERSION . '|' . $this->config->environment() . '|' . json_encode($features));
		$told = get_option(self::OPTION, []);
		$told = is_array($told) ? $told : [];
		$next = (int)($told['next'] ?? 0);
		$at = (int)($told['at'] ?? 0);
		
		// a `next` past the day this code waits at most, or an `at` ahead of the clock, was planted: the hello is due
		if(($next > $now && Clock::ahead($next, $now, self::DAY) === false)
			|| (($told['sig'] ?? '') === $signature && $now - $at < self::DAY && Clock::ahead($at, $now) === false))
		{
			return false;
		}
		
		// the response is already sent — the post stays invisible to the visitor
		// the plugin's one release; an older Sender.php, met while an update copies the files, has none
		method_exists(Sender::class, 'releaseVisitor') ? Sender::releaseVisitor() : (function_exists('fastcgi_finish_request') && @fastcgi_finish_request());
		
		$code = $this->sender->hello($features);
		if($code >= 200 && $code < 300)
		{
			update_option(self::OPTION, ['sig' => $signature, 'at' => $now, 'next' => 0], false);
			
			return true;
		}
		
		update_option(self::OPTION, [
			'sig' => (string)($told['sig'] ?? ''),
			'at' => (int)($told['at'] ?? 0),
			'next' => $now + ($code === 404 ? self::DAY : self::RETRY),
		], false);
		
		return false;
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

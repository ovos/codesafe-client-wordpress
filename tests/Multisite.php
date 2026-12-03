<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Connect;
use Ovos\Codesafe\Inventory;
use Ovos\Codesafe\Scan;
use Ovos\Codesafe\ScanRunner;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Settings;
use Ovos\Test;
use Ovos\Test\Internal;
use ReflectionMethod;
use Tests\Files\TestCoreUpdate;

use function array_key_exists;
use function array_keys;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'TestCoreUpdate.file.php';

/**
 * M14 of the 2026-10-03 security audit: on a multisite network the Shield's
 * store, consent and stub are ONE under WP_CONTENT_DIR while the settings
 * are per site — a subsite admin pointing at their own codesafe could serve
 * `uri prefix /` PROVEN and 403 the whole network. The network's Shield is
 * now the main site's, set by a super admin; a subsite's boxes do nothing
 * and its form cannot change them.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class Multisite extends Test
{
	protected const array BOXES = ['enabled' => true, 'url' => 'https://codesafe.invalid', 'api_key' => 'k',
		'shield_detect' => true, 'shield_enforce' => true, 'entry_watch' => true];
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		$GLOBALS['wp']['options']['ovos_codesafe'] = self::BOXES;
	}
	
	public function aSingleSiteKeepsItsBoxes(): bool
	{
		$config = new Config();
		
		return $config->shieldDetect() && $config->shieldEnforce() && $config->entryWatch()
			&& $config->ownsSharedStore() && $config->mayChangeNetworkKeys();
	}
	
	/** a subsite's ticked boxes drive nothing: no adapter, no pull, no consent, no watch */
	public function aSubsitesBoxesDriveNothing(): bool
	{
		$this->network(main: false);
		$config = new Config();
		
		return $config->shieldDetect() === false
			&& $config->shieldEnforce() === false
			&& $config->entryWatch() === false
			&& $config->ownsSharedStore() === false;
	}
	
	public function theMainSitesBoxesAreTheNetworks(): bool
	{
		$this->network(main: true);
		$config = new Config();
		
		return $config->shieldDetect() && $config->shieldEnforce() && $config->entryWatch();
	}
	
	/** only a super admin on the main site may change the network's keys */
	public function onlyASuperAdminOnTheMainSiteMayChangeThem(): bool
	{
		$this->network(main: true);
		$admin = (new Config())->mayChangeNetworkKeys();
		$GLOBALS['wp']['super_admins'] = [7];
		$super = (new Config())->mayChangeNetworkKeys();
		$this->network(main: false);
		$superOnSubsite = (new Config())->mayChangeNetworkKeys();
		
		return $admin === false && $super === true && $superOnSubsite === false;
	}
	
	/**
	 * A subsite admin's form ticks the boxes and names a proxy: the stored
	 * values stay, every other field saves as before
	 */
	public function aSubsitesFormCannotChangeTheNetworksKeys(): bool
	{
		$this->network(main: false);
		$GLOBALS['wp']['options']['ovos_codesafe'] = ['entry_watch' => false, 'trusted_proxy_header' => '', 'trusted_proxies' => ''];
		$clean = $this->settings()->sanitize(['shield_detect' => '1', 'entry_watch' => '1',
			'trusted_proxy_header' => 'X-Forwarded-For', 'trusted_proxies' => '0.0.0.0/0', 'report_404' => '1', 'scan_interval' => '7']);
		$GLOBALS['wp']['super_admins'] = [7];
		$this->network(main: true);
		$super = $this->settings()->sanitize(['entry_watch' => '1', 'trusted_proxies' => 'cloudflare', 'scan_interval' => '7']);
		
		// the Shield is no form field at all since 2026-10-13 (codesafe decides; the constants are the site's off)
		return array_key_exists('shield_detect', $clean) === false
			&& $clean['entry_watch'] === false
			&& $clean['trusted_proxy_header'] === ''
			&& $clean['trusted_proxies'] === ''
			&& $clean['report_404'] === true
			&& $super['entry_watch'] === true
			&& $super['trusted_proxies'] === 'cloudflare';
	}
	
	/**
	 * RULE: on a network the main site's codesafe address and key carry
	 * every site's Shield, so an administrator there who is no super admin
	 * cannot change them: the form keeps both and CONNECT is not offered. A
	 * super admin may, and a subsite's administrator still connects that
	 * site. On a network a changed address takes the key typed with it,
	 * never the stored one; a single site keeps its stored key as before.
	 * Falsify: lock the network's switches alone — the main site's
	 * administrator aims the rule pull and every site's reports at another
	 * host; keep the stored key for a changed address on a network — the key
	 * is carried to that host.
	 */
	public function onlyASuperAdminChangesTheMainSitesConnection(): bool
	{
		$stored = ['url' => 'https://codesafe.example', 'api_key' => 'stored-key', 'scan_interval' => 7];
		$saved = function(bool $main, array $supers, bool $multisite, array $input) use ($stored): array
		{
			$GLOBALS['wp']['options']['ovos_codesafe'] = $stored;
			$GLOBALS['wp']['current_caps'] = ['manage_options'];
			$this->network(main: $main);
			[$GLOBALS['wp']['multisite'], $GLOBALS['wp']['super_admins']] = [$multisite, $supers];
			$clean = $this->settings()->sanitize($input + ['scan_interval' => '7']);
			
			return [$clean['url'], $clean['api_key']];
		};
		$offered = function(bool $main, array $supers): bool
		{
			$this->network(main: $main);
			$GLOBALS['wp']['super_admins'] = $supers;
			$config = new Config();
			
			return (new Connect($config, new Sender($config), $this->settings()))->available();
		};
		$moved = ['url' => 'https://other.example', 'api_key' => ''];
		$typed = ['url' => 'https://other.example', 'api_key' => 'typed'];
		
		return $saved(true, [], true, $moved) === ['https://codesafe.example', 'stored-key']
			&& $saved(true, [], true, $typed) === ['https://codesafe.example', 'stored-key']
			&& $saved(true, [7], true, $moved) === ['https://other.example', '']
			&& $saved(true, [7], true, $typed) === ['https://other.example', 'typed']
			&& $saved(true, [7], true, ['url' => 'https://codesafe.example', 'api_key' => '']) === ['https://codesafe.example', 'stored-key']
			&& $saved(false, [], true, $moved) === ['https://other.example', '']
			&& $saved(false, [], false, $moved) === ['https://other.example', 'stored-key']
			&& $offered(true, []) === false && $offered(true, [7]) === true && $offered(false, []) === true;
	}
	
	/**
	 * RULE: on a network a site's administrator cannot point codesafe's
	 * address at a private or reserved host, or a port core refuses: the
	 * form keeps the stored address and says why, Connect ends at
	 * `url_private` before anything is kept or posted, and the test report
	 * and Connect's exchange are posted with core's reject_unsafe_urls.
	 * Whoever manages the network may, and so may a single site's
	 * administrator, whose console may sit on the same private network.
	 * Falsify: let every administrator name any host — a site's
	 * administrator makes the server post to the hosts beside it.
	 */
	public function aSitesAdministratorNamesNoPrivateHost(): bool
	{
		$private = 'http://10.0.0.5:8080/codesafe';
		$stored = ['url' => 'https://codesafe.example', 'api_key' => 'k', 'scan_interval' => 7];
		$saved = function(string $url, array $caps, bool $multisite) use ($stored): array
		{
			$GLOBALS['wp']['options']['ovos_codesafe'] = $stored;
			$GLOBALS['wp']['current_caps'] = $caps;
			$GLOBALS['wp']['settings_errors'] = [];
			$this->network(main: false);
			$GLOBALS['wp']['multisite'] = $multisite;
			$url = $this->settings()->sanitize(['url' => $url, 'scan_interval' => '7'])['url'];
			
			return [$url, array_keys($GLOBALS['wp']['settings_errors'])];
		};
		$tested = function(array $caps, bool $multisite): ?bool
		{
			$GLOBALS['wp']['options']['ovos_codesafe'] = ['url' => 'http://10.0.0.5:8080', 'api_key' => 'k', 'scan_interval' => 7];
			$GLOBALS['wp']['current_caps'] = $caps;
			$GLOBALS['wp']['posted'] = [];
			$this->network(main: false);
			$GLOBALS['wp']['multisite'] = $multisite;
			(new Sender(new Config()))->sendTest();
			
			return $GLOBALS['wp']['posted'][0][1]['reject_unsafe_urls'] ?? null;
		};
		$started = function(string $url, array $caps, bool $multisite): ?string
		{
			$GLOBALS['wp']['current_caps'] = $caps;
			$this->network(main: false);
			$GLOBALS['wp']['multisite'] = $multisite;
			
			return (new ReflectionMethod(Connect::class, 'refusedStart'))->invoke(null, $url);
		};
		$exchanged = function(array $caps, bool $multisite): ?bool
		{
			$GLOBALS['wp']['current_caps'] = $caps;
			$GLOBALS['wp']['posted'] = [];
			$this->network(main: false);
			$GLOBALS['wp']['multisite'] = $multisite;
			$config = new Config();
			(new Connect($config, new Sender($config), $this->settings()))->exchange('http://10.0.0.5:8080', 'code', 'verifier');
			
			return $GLOBALS['wp']['posted'][0][1]['reject_unsafe_urls'] ?? null;
		};
		$siteAdmin = ['manage_options'];
		$networkAdmin = ['manage_options', 'manage_network_options'];
		
		return $saved($private, $siteAdmin, true) === ['https://codesafe.example', ['url_private']]
			&& $saved('http://127.0.0.1', $siteAdmin, true) === ['https://codesafe.example', ['url_private']]
			&& $saved('https://codesafe.example:9443', $siteAdmin, true) === ['https://codesafe.example', ['url_private']]
			&& $saved('https://console.example', $siteAdmin, true) === ['https://console.example', []]
			&& $saved($private, $networkAdmin, true) === [$private, []]
			&& $saved($private, $siteAdmin, false) === [$private, []]
			&& $tested($siteAdmin, true) === true
			&& $tested($networkAdmin, true) === false
			&& $tested($siteAdmin, false) === false
			&& $started($private, $siteAdmin, true) === 'url_private'
			&& $started('', $siteAdmin, true) === 'url'
			&& $started('https://console.example', $siteAdmin, true) === null
			&& $started($private, $networkAdmin, true) === null
			&& $started($private, $siteAdmin, false) === null
			&& $exchanged($siteAdmin, true) === true
			&& $exchanged($networkAdmin, true) === false
			&& $exchanged($siteAdmin, false) === false;
	}
	
	/**
	 * RULE: the software inventory, codesafe's auto-update word, core's
	 * switch-on and the integrity scan act on the whole network — its plugin
	 * and theme lists, the network's auto-update options, the one docroot —
	 * so they are the main site's alone: a subsite's ticked boxes send no
	 * inventory, switch no update and walk no file, its form cannot change
	 * them, and only a super admin on the main site may press Scan now.
	 * Falsify: read a subsite's own boxes — a subsite admin connects their
	 * own codesafe and steers the network's auto-updates and reads its files.
	 */
	public function aSubsitesBoxesDriveNoNetworkWideFeature(): bool
	{
		$network = ['inventory' => true, 'auto_update_vulnerable' => true, 'scan' => true, 'scan_interval' => 7];
		$GLOBALS['wp']['options']['ovos_codesafe'] = self::BOXES + $network;
		$GLOBALS['wp']['current_caps'] = ['manage_options'];
		$this->network(main: false);
		$sub = new Config();
		// read while the request is the subsite's: ownership is the network's answer at the moment it is asked
		$subFeatures = [$sub->inventory(), $sub->autoUpdateVulnerable(), $sub->scan(), (new Inventory($sub))->isEnabled()];
		$subForm = $this->settings()->sanitize(['auto_update_vulnerable' => '0', 'scan' => '0', 'scan_interval' => '1']);
		$core = new TestCoreUpdate($sub);
		$core->constantValue = false;
		$subSwitched = $core->switchOn(null, '6.8', 'requested');
		$subScan = (new ScanRunner($sub, new Scan($sub)))->mayRunManually();
		$this->network(main: true);
		$main = new Config();
		$adminScan = (new ScanRunner($main, new Scan($main)))->mayRunManually();
		$GLOBALS['wp']['super_admins'] = [7];
		$superScan = (new ScanRunner($main, new Scan($main)))->mayRunManually();
		
		return $subFeatures === [false, false, false, false]
			&& $subSwitched === null && isset($GLOBALS['wp']['site_options']['auto_update_core_minor']) === false
			&& $subForm['auto_update_vulnerable'] === true && $subForm['scan'] === true && $subForm['scan_interval'] === 7
			&& $subScan === false && $adminScan === false && $superScan === true
			&& $main->inventory() && $main->autoUpdateVulnerable() && $main->scan();
	}
	
	/** the proxy is the server's: a subsite reads the main site's */
	public function aSubsiteReadsTheMainSitesTrustedProxy(): bool
	{
		$this->network(main: false);
		$GLOBALS['wp']['options']['ovos_codesafe']['trusted_proxy_header'] = 'X-Spoofed';
		$GLOBALS['wp']['main_options']['ovos_codesafe'] = ['trusted_proxy_header' => 'CF-Connecting-IP', 'trusted_proxies' => '10.0.0.0/8'];
		$config = new Config();
		
		return $config->trustedProxyHeader() === 'CF-Connecting-IP'
			&& $config->trustedProxies() === ['10.0.0.0/8'];
	}
	
	/**
	 * RULE: on a network codesafe's auto-update switch-on lands in the
	 * network's site option, the one WordPress's updater reads — never in the
	 * subsite's own options table. Falsify: write update_option() — the
	 * network never auto-updates the plugin.
	 */
	public function aSwitchOnLandsInTheNetworksOption(): bool
	{
		$this->network(main: true);
		$GLOBALS['wp']['site_options']['auto_update_plugins'] = ['akismet/akismet.php'];
		$inventory = new class(new Config) extends Inventory
		{
			public function applyAnswer(
				string $body,
			): void
			{
				$this->apply($body);
			}
			
			protected function plugins(): array
			{
				return ['contact-form-7/wp-contact-form-7.php' => ['Name' => 'Contact Form 7', 'Version' => '5.7']];
			}
			
			protected function themes(): array
			{
				return [];
			}
		};
		$inventory->applyAnswer('{"auto_update_items":[{"type":"plugin","slug":"contact-form-7","reason":"requested"}]}');
		
		return $GLOBALS['wp']['site_options']['auto_update_plugins'] === ['akismet/akismet.php', 'contact-form-7/wp-contact-form-7.php']
			&& array_key_exists('auto_update_plugins', $GLOBALS['wp']['options']) === false;
	}
	
	/**
	 * RULE: on a network core's switch-on — WordPress's minor option and the
	 * flag kept over WP_AUTO_UPDATE_CORE false — lands in the network's site
	 * options, where WordPress's updater runs and reads them. Falsify: keep
	 * the flag with update_option() — the main site's cron never sees it.
	 */
	public function aCoreSwitchOnLandsInTheNetworksOptions(): bool
	{
		$this->network(main: true);
		$GLOBALS['wp']['site_options']['auto_update_core_minor'] = 'disabled';
		$core = new TestCoreUpdate(new Config);
		$core->constantValue = false;
		$written = $core->switchOn(null, '6.8', 'requested');
		
		return $written === true
			&& $GLOBALS['wp']['site_options']['auto_update_core_minor'] === 'enabled'
			&& isset($GLOBALS['wp']['site_options']['ovos_codesafe_core_auto_update'])
			&& array_key_exists('ovos_codesafe_core_auto_update', $GLOBALS['wp']['options']) === false
			&& array_key_exists('auto_update_core_minor', $GLOBALS['wp']['options']) === false;
	}
	
	protected function network(
		bool $main,
	): void
	{
		$GLOBALS['wp']['multisite'] = true;
		$GLOBALS['wp']['main_site'] = $main;
		$GLOBALS['wp']['user_id'] = 7;
	}
	
	protected function settings(): Settings
	{
		$config = new Config();
		
		return new Settings($config, new Sender($config), '/srv/wp/wp-content/plugins/ovos-codesafe/ovos-codesafe.php',
			new ScanRunner($config, new Scan($config)));
	}
}

<?php
declare(strict_types=1);

namespace Ovos\Codesafe;

use function array_push;
use function array_slice;
use function array_unique;
use function array_values;
use function constant;
use function defined;
use function filter_var;
use function function_exists;
use function get_blog_option;
use function get_main_site_id;
use function get_option;
use function inet_pton;
use function is_main_site;
use function is_multisite;
use function is_super_admin;
use function max;
use function mb_substr;
use function min;
use function ord;
use function preg_match;
use function preg_split;
use function rtrim;
use function strlen;
use function strpos;
use function strtolower;
use function strtoupper;
use function substr;
use function trim;
use function wp_get_environment_type;

use const FILTER_NULL_ON_FAILURE;
use const FILTER_VALIDATE_BOOLEAN;
use const PREG_SPLIT_NO_EMPTY;

/**
 * Plugin configuration: the ovos_codesafe option, with every key
 * overridable by a CODESAFE_<KEY> constant in wp-config.php —
 * deploy-time configuration for sites we manage; a defined constant
 * locks the field in the settings UI.
 */
class Config
{
	public const OPTION = 'ovos_codesafe';
	
	public const DEFAULTS = [
		'enabled' => false,
		'url' => '',
		'api_key' => '',
		'log_level' => 4,
		// on by default, every one with a switch on the codesafe project that
		// decides whether codesafe takes it; the box or the constant is the
		// site's own off
		'report_404' => true,
		'rollups' => true,
		'security_events' => true,
		// on without asking (codesafe docs/plans/shield-auto-deploy.md D3, D8): the Shield's rules follow the inventory's findings
		'inventory' => true,
		'auto_update_vulnerable' => true,
		'shield_detect' => true,
		'shield_enforce' => true,
		'shield_kill' => false,
		'scan' => true,
		'scan_interval' => 7,
		'entry_watch' => true,
		'release' => '',
		'environment' => '',
		'tags' => '',
		'js_enabled' => true,
		'js_key' => '',
		'js_trace' => true,
		'request_body' => Body::MODE_STRUCTURE,
		'snapshot' => true,
		'snapshot_styles' => true,
		'js_admin' => false,
		'trusted_proxy_header' => '',
		'trusted_proxies' => '',
	];
	
	/**
	 * The keys whose effect reaches past this site on a multisite network: the
	 * Shield's two boxes and the executed-file watch drive ONE store under
	 * WP_CONTENT_DIR, and the prepend layer that reads it runs before
	 * WordPress knows which site a request is for. So on a network only the
	 * main site's word counts, and only a super admin may give it (security
	 * audit 2026-10-03 M14); the trusted proxy rides the same consent file
	 */
	public const NETWORK_KEYS = ['shield_detect', 'shield_enforce', 'entry_watch', 'trusted_proxy_header', 'trusted_proxies',
		'inventory', 'auto_update_vulnerable', 'scan', 'scan_interval'];
	
	/**
	 * The connection: on a network's main site it carries the whole
	 * network's Shield — the rule pull, and every site's reports queued
	 * before WordPress — so there only a super admin may change it
	 * (mayChangeConnection())
	 */
	public const CONNECTION_KEYS = ['url', 'api_key'];
	
	/**
	 * The CIDR ranges `cloudflare` stands for in trusted_proxies — Cloudflare's
	 * published edge list (cloudflare.com/ips), bundled: the plugin never
	 * fetches it
	 */
	public const CLOUDFLARE = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
		'141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22',
		'198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
		'2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
		'2a06:98c0::/29', '2c0f:f248::/32'];
	
	/** a token shaped like an address or a CIDR range */
	protected const RANGE = '~^[0-9A-Fa-f:.]+(?:/\d{1,3})?$~';
	
	/**
	 * The shortest IPv4 prefix a trusted range may have: a /8 is the widest
	 * block one network holds (10.0.0.0/8, the widest private range, or a
	 * legacy allocation), and anything wider spans networks that are not
	 * the site's proxy
	 */
	public const PROXY_FLOOR_V4 = 8;
	
	/**
	 * The shortest IPv6 prefix a trusted range may have: wider than any one
	 * provider's allocation (Cloudflare's widest is a /29, the largest
	 * carriers' near /19), narrower than the /12 a registry hands out
	 */
	public const PROXY_FLOOR_V6 = 16;
	
	/**
	 * The IPv6 blocks whose last 32 bits are an IPv4 address: IPv4-mapped,
	 * which REMOTE_ADDR reads on a dual-stack socket, and NAT64's well-known
	 * prefix. Each spans every IPv4 address, so a range over one is held to
	 * the IPv4 floor
	 */
	protected const EMBEDDED_V4 = ['::ffff:0:0', '64:ff9b::'];
	
	/**
	 * The IPv6 blocks no internet visitor's address comes from, by prefix
	 * length: unique local, which internal Docker and Kubernetes networks
	 * use, and link-local. A range inside one passes whatever its length.
	 * IPv4 needs no such list: its private and loopback blocks are /8 or
	 * narrower, so every range inside one clears the floor anyway
	 */
	protected const NON_ROUTABLE_V6 = ['fc00::' => 7, 'fe80::' => 10];
	
	protected ?array $settings = null;
	
	public function get(
		string $key,
	): mixed
	{
		if($this->isConstant($key))
		{
			return constant($this->constantName($key));
		}
		
		$this->settings ??= (array)get_option(self::OPTION, []);
		
		return $this->settings[$key] ?? self::DEFAULTS[$key] ?? null;
	}
	
	public function isConstant(
		string $key,
	): bool
	{
		return defined($this->constantName($key));
	}
	
	/**
	 * CODESAFE_<KEY>, or the plugin's first name for it, OVOS_CONSOLE_<KEY>,
	 * when only that one is defined — a wp-config written for ovos-console
	 * keeps working
	 */
	public function constantName(
		string $key,
	): string
	{
		$name = 'CODESAFE_' . strtoupper($key);
		$legacy = Legacy::CONSTANT_PREFIX . strtoupper($key);
		
		return defined($name) === false && defined($legacy) ? $legacy : $name;
	}
	
	/**
	 * Drops the option cache — used after the settings page saved
	 */
	public function refresh(): void
	{
		$this->settings = null;
	}
	
	public function enabled(): bool
	{
		return (bool)$this->get('enabled');
	}
	
	public function url(): string
	{
		return rtrim(trim((string)$this->get('url')), '/');
	}
	
	public function apiKey(): string
	{
		return trim((string)$this->get('api_key'));
	}
	
	public function logLevel(): int
	{
		return max(0, min(7, (int)$this->get('log_level')));
	}
	
	/**
	 * How much of a request BODY leaves this site — one of Body::MODES.
	 *
	 * Validated through Body::mode() rather than trusted: an option row edited
	 * by hand, or written by a future version, must not turn into "no mode"
	 * and take the body decision with it. Anything unrecognised reads as the
	 * default — a stored or constant `full` (gone 2026-10-10) included.
	 */
	public function requestBody(): string
	{
		return Body::mode((string)$this->get('request_body'));
	}
	
	public function report404(): bool
	{
		return (bool)$this->get('report_404');
	}
	
	public function rollups(): bool
	{
		return (bool)$this->get('rollups');
	}
	
	public function inventory(): bool
	{
		// the network's plugin and theme lists: on a network the main site's to send
		return (bool)$this->get('inventory') && $this->ownsSharedStore();
	}
	
	/**
	 * A plugin's or theme's code files sent when codesafe asks for them
	 * (Code): on wherever the inventory is sent, unless CODESAFE_CODE is
	 * false. A constant only, kept out of DEFAULTS so no form or setting
	 * stores it
	 */
	public function code(): bool
	{
		return $this->inventory() && $this->codeLeaves();
	}
	
	/**
	 * A file the integrity scan or the executed-file watch flagged, sent
	 * when codesafe asks for it so that a model there can read it
	 * (Flagged): on unless CODESAFE_CODE is false, the one constant that
	 * keeps a site's files on the site. A constant only, as code()
	 */
	public function flagged(): bool
	{
		return $this->codeLeaves();
	}
	
	/** CODESAFE_CODE as a switch: on where it is not defined */
	protected function codeLeaves(): bool
	{
		if($this->isConstant('code') === false)
		{
			return true;
		}
		
		$value = constant($this->constantName('code'));
		
		// read as a boolean, so 'false' or 'off' turns it off; a value that is no boolean keeps it on
		return filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) !== false;
	}
	
	/**
	 * Switch on WordPress's automatic update for the plugins the console
	 * names as vulnerable AND probed (Inventory::apply) — on by default here,
	 * codesafe names nothing until the project's Auto-update switch is on
	 */
	public function autoUpdateVulnerable(): bool
	{
		// it writes the network's auto-update options: on a network the main site's
		return (bool)$this->get('auto_update_vulnerable') && $this->ownsSharedStore();
	}
	
	public function securityEvents(): bool
	{
		return (bool)$this->get('security_events');
	}
	
	/**
	 * Pull this site's exploit rules from codesafe and match every request
	 * (Shield\Adapter) — on by default; CODESAFE_SHIELD_DETECT false is the
	 * site's own off switch
	 */
	public function shieldDetect(): bool
	{
		return (bool)$this->get('shield_detect') && $this->ownsSharedStore();
	}
	
	/**
	 * Answer 403 to a request a rule set to BLOCK matches — on by default, codesafe's
	 * project switch decides; inert without detection; read per request
	 */
	public function shieldEnforce(): bool
	{
		return (bool)$this->get('shield_enforce') && $this->ownsSharedStore();
	}
	
	/**
	 * Whether this site drives the store the Shield and the executed-file
	 * watch keep under WP_CONTENT_DIR (NETWORK_KEYS): a single site always; on
	 * a multisite network the main site alone — a subsite's boxes would
	 * otherwise pull its own console's rules into the file every site of the
	 * network is judged by. The network's Shield is the main site's
	 */
	public function ownsSharedStore(): bool
	{
		return function_exists('is_multisite') === false
			|| is_multisite() === false
			|| (function_exists('is_main_site') && is_main_site());
	}
	
	/**
	 * Whether this request's user may change the NETWORK_KEYS: anyone who may
	 * open the settings page on a single site; on a network a super admin, on
	 * the main site
	 */
	public function mayChangeNetworkKeys(): bool
	{
		if(function_exists('is_multisite') === false || is_multisite() === false)
		{
			return true;
		}
		
		return $this->ownsSharedStore() && is_super_admin();
	}
	
	/**
	 * Whether this request's user may change the CONNECTION_KEYS: anyone who
	 * may open the settings page, but on a network's main site a super
	 * admin alone; another site of a network connects its own errors
	 */
	public function mayChangeConnection(): bool
	{
		if(function_exists('is_multisite') === false || is_multisite() === false || $this->ownsSharedStore() === false)
		{
			return true;
		}
		
		return is_super_admin();
	}
	
	/**
	 * The header a trusted proxy names the visitor's address in
	 * (CF-Connecting-IP, X-Forwarded-For, X-Real-IP …), '' for none — then
	 * REMOTE_ADDR is the visitor, which is the default and the only safe
	 * answer without a proxy (security audit 2026-10-03 M5). A server's
	 * property, so on a network the main site's
	 */
	public function trustedProxyHeader(): string
	{
		$header = trim((string)$this->networkValue('trusted_proxy_header'));
		
		return preg_match('~^[A-Za-z0-9-]{1,64}$~', $header) === 1 ? $header : '';
	}
	
	/**
	 * The ranges whose REMOTE_ADDR is a proxy the header above may be taken
	 * from: CIDRs or bare addresses, split on commas and whitespace, and the
	 * word `cloudflare` for Cloudflare's published edge list (CLOUDFLARE).
	 * Empty means the header is never read — a header any client can send is
	 * worth only the proxy that set it. A range wider than any one network
	 * (tooWide()) is left out whatever set it — the form, a constant, or an
	 * option written past the form: from it every visitor names their own
	 * address; refusedProxies() lists them for the settings page
	 *
	 * @return list<string>
	 */
	public function trustedProxies(): array
	{
		$ranges = [];
		
		foreach(self::proxyTokens((string)$this->networkValue('trusted_proxies')) as $token)
		{
			if(strtolower($token) === 'cloudflare')
			{
				array_push($ranges, ...self::CLOUDFLARE);
				
				continue;
			}
			
			if(preg_match(self::RANGE, $token) === 1 && self::tooWide($token) === false)
			{
				$ranges[] = $token;
			}
		}
		
		return array_values(array_unique(array_slice($ranges, 0, 256)));
	}
	
	/**
	 * The configured ranges trustedProxies() leaves out as too wide, as
	 * they were written
	 *
	 * @return list<string>
	 */
	public function refusedProxies(): array
	{
		return self::tooWideOf((string)$this->networkValue('trusted_proxies'));
	}
	
	/**
	 * The tokens of a trusted_proxies value, split on commas, semicolons and
	 * whitespace
	 *
	 * @return list<string>
	 */
	public static function proxyTokens(
		string $value,
	): array
	{
		$tokens = preg_split('~[,;\s]+~', trim($value), -1, PREG_SPLIT_NO_EMPTY);
		
		return $tokens === false ? [] : $tokens;
	}
	
	/**
	 * The ranges of a trusted_proxies value that are too wide, as written
	 *
	 * @return list<string>
	 */
	public static function tooWideOf(
		string $value,
	): array
	{
		$refused = [];
		
		foreach(self::proxyTokens($value) as $token)
		{
			// only a parsed address with a numeric prefix is too wide, so `cloudflare` and junk never are
			if(self::tooWide($token))
			{
				$refused[] = $token;
			}
		}
		
		return $refused;
	}
	
	/**
	 * Whether a range trusts more addresses than any one network holds: an
	 * IPv4 prefix shorter than PROXY_FLOOR_V4, an IPv6 one shorter than
	 * PROXY_FLOOR_V6 unless it lies inside a block no visitor comes from
	 * (NON_ROUTABLE_V6), and a range over a block that carries IPv4 inside
	 * IPv6 (EMBEDDED_V4) is measured as the IPv4 range it holds. A token that
	 * is no range is not too wide: it matches nothing anyway
	 */
	public static function tooWide(
		string $range,
	): bool
	{
		$slash = strpos($range, '/');
		$packed = @inet_pton($slash === false ? $range : substr($range, 0, $slash));
		$length = substr($range, $slash === false ? strlen($range) : $slash + 1);
		
		if($packed === false || ($slash !== false && preg_match('~^\d{1,3}$~', $length) !== 1))
		{
			return false;
		}
		
		$bits = $slash === false ? strlen($packed) * 8 : (int)$length;
		
		if(strlen($packed) === 4)
		{
			return $bits < self::PROXY_FLOOR_V4;
		}
		
		foreach(self::NON_ROUTABLE_V6 as $block => $blockBits)
		{
			// a range inside the block holds no internet visitor: its length cannot widen it past the site's own network
			if($bits >= $blockBits && self::samePrefix($packed, (string)inet_pton($block), $blockBits))
			{
				return false;
			}
		}
		
		foreach(self::EMBEDDED_V4 as $block)
		{
			// the range overlaps the block when their common prefix bits agree
			if(self::samePrefix($packed, (string)inet_pton($block), min($bits, 96)))
			{
				return $bits < 96 + self::PROXY_FLOOR_V4;
			}
		}
		
		return $bits < self::PROXY_FLOOR_V6;
	}
	
	/**
	 * Whether two packed addresses agree in their first $bits bits
	 */
	protected static function samePrefix(
		string $a,
		string $b,
		int $bits,
	): bool
	{
		for($i = 0; $bits > 0; $i++, $bits -= 8)
		{
			$mask = $bits >= 8 ? 0xFF : (0xFF << (8 - $bits)) & 0xFF;
			
			if((ord($a[$i]) & $mask) !== (ord($b[$i]) & $mask))
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * A NETWORK_KEYS value: the constant, else on a network's subsite the main
	 * site's stored value, else this site's
	 */
	protected function networkValue(
		string $key,
	): mixed
	{
		if($this->isConstant($key) || $this->ownsSharedStore() || function_exists('get_blog_option') === false)
		{
			return $this->get($key);
		}
		
		$main = (array)get_blog_option((int)get_main_site_id(), self::OPTION, []);
		
		return $main[$key] ?? self::DEFAULTS[$key] ?? null;
	}
	
	/**
	 * The kill switch — the CODESAFE_SHIELD_KILL constant, no checkbox: the
	 * shield is off entirely and calls no one, for a host that must never
	 */
	public function shieldKill(): bool
	{
		return (bool)$this->get('shield_kill');
	}
	
	/**
	 * The before-WordPress layer's uploads guard (Shield\Prepend::guard()):
	 * on unless CODESAFE_UPLOADS_GUARD is false. A constant only, kept out of
	 * DEFAULTS so no form or setting stores it: the one switch narrower than
	 * the blocking box, which stops every rule
	 */
	public function uploadsGuard(): bool
	{
		// read as a boolean, so 'false' or 'off' turns it off; a value that is no boolean keeps it on
		return $this->isConstant('uploads_guard') === false
			|| filter_var(constant($this->constantName('uploads_guard')), FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) !== false;
	}
	
	/**
	 * The background integrity scan (ScanRunner) — the Scan now button on the
	 * settings page does not depend on it
	 */
	public function scan(): bool
	{
		// one docroot for the whole network: on a network the main site's to walk
		return (bool)$this->get('scan') && $this->ownsSharedStore();
	}
	
	/**
	 * Days between background passes, daily to monthly
	 */
	public function scanInterval(): int
	{
		return max(1, min(30, (int)$this->get('scan_interval')));
	}
	
	/**
	 * The executed-file watch on the prepend layer (Entries): the PHP file
	 * PHP is about to run, recorded before WordPress and judged on the next
	 * request — on by default, since pointing PHP at the stub is the
	 * operator's own deliberate act and the watch only reads;
	 * CODESAFE_ENTRY_WATCH locks it either way
	 */
	public function entryWatch(): bool
	{
		return (bool)$this->get('entry_watch') && $this->ownsSharedStore();
	}
	
	public function release(): string
	{
		return mb_substr(trim((string)$this->get('release')), 0, 64);
	}
	
	/**
	 * Deployment stage sent with every report. An explicit setting (or the
	 * CODESAFE_ENVIRONMENT constant) wins; unset, WP's own
	 * wp_get_environment_type() goes out — production included (the console
	 * stores and filters it, but only badges anything else).
	 */
	public function environment(): string
	{
		$environment = mb_substr(trim((string)$this->get('environment')), 0, 64);
		
		return $environment !== '' ? $environment : (string)wp_get_environment_type();
	}
	
	/**
	 * The tags stamped on every report (ovos/console docs/plans/event-tags.md):
	 * the Tags setting (or the CODESAFE_TAGS constant), one comma list —
	 * split on commas, semicolons and whitespace, trimmed, at most ten (the
	 * console's own cap per event). The console lowercases and validates each.
	 *
	 * @return string[]
	 */
	public function tags(): array
	{
		$tokens = preg_split('~[,;\s]+~', trim((string)$this->get('tags')), -1, PREG_SPLIT_NO_EMPTY);
		
		return array_slice($tokens === false ? [] : $tokens, 0, 10);
	}
	
	public function jsEnabled(): bool
	{
		return (bool)$this->get('js_enabled');
	}
	
	public function jsKey(): string
	{
		return trim((string)$this->get('js_key'));
	}
	
	public function jsTrace(): bool
	{
		return (bool)$this->get('js_trace');
	}
	
	public function snapshot(): bool
	{
		return (bool)$this->get('snapshot');
	}
	
	public function snapshotStyles(): bool
	{
		return (bool)$this->get('snapshot_styles');
	}
	
	public function jsAdmin(): bool
	{
		return (bool)$this->get('js_admin');
	}
}

<?php
declare(strict_types=1);

namespace Ovos\Codesafe;

use Ovos\Codesafe\Shield\Prepend;

use function __;
use function add_action;
use function add_filter;
use function add_options_page;
use function add_query_arg;
use function add_settings_error;
use function admin_url;
use function array_diff;
use function array_keys;
use function array_unshift;
use function array_values;
use function check_admin_referer;
use function checked;
use function class_exists;
use function current_user_can;
use function date_i18n;
use function defined;
use function esc_attr;
use function esc_html;
use function esc_html__;
use function esc_url;
use function esc_url_raw;
use function function_exists;
use function get_option;
use function implode;
use function in_array;
use function is_array;
use function is_multisite;
use function max;
use function mb_substr;
use function method_exists;
use function min;
use function number_format_i18n;
use function plugin_basename;
use function preg_match;
use function register_setting;
use function sanitize_key;
use function sanitize_text_field;
use function selected;
use function sprintf;
use function str_replace;
use function str_starts_with;
use function strtoupper;
use function submit_button;
use function trim;
use function wp_create_nonce;
use function wp_date;
use function wp_die;
use function wp_http_validate_url;
use function wp_print_inline_script_tag;
use function wp_referer_field;
use function wp_safe_redirect;
use function wp_unslash;

/**
 * Settings → ovos codesafe.
 *
 * Values locked by an CODESAFE_* constant in wp-config.php render
 * disabled and keep their stored value on save; the API key is
 * write-only (blank keeps the stored key).
 */
class Settings
{
	public const PAGE = 'ovos-codesafe';
	
	/**
	 * the name of the nonce field of the plugin's own forms (nonceField()):
	 * never core's `_wpnonce`, whose id core's own scripts look up on the page
	 */
	public const NONCE = 'ovos_codesafe_nonce';
	
	/** the headers a proxy or CDN names the visitor's address in, looked for on the settings page's own request (untrustedProxyRow()) */
	public const FORWARD_HEADERS = ['CF-Connecting-IP', 'X-Forwarded-For', 'X-Real-IP', 'True-Client-IP', 'Forwarded'];
	
	protected const LEVELS = [
		0 => 'emergency',
		1 => 'alert',
		2 => 'critical',
		3 => 'error',
		4 => 'warning',
		5 => 'notice',
		6 => 'info',
		7 => 'debug',
	];
	
	/** CONNECT: the keys from codesafe without copying them */
	protected ?Connect $connect = null;
	
	public function __construct(
		protected Config $config,
		protected Sender $sender,
		protected string $file,
		protected ScanRunner $runner,
		protected ?Entries $entries = null,
	)
	{
	}
	
	public function register(): void
	{
		$this->connect = new Connect($this->config, $this->sender, $this);
		$this->connect->register();
		
		add_action('admin_menu', self::behindGuard([$this, 'addPage']));
		add_action('admin_init', self::behindGuard([$this, 'registerSetting']));
		add_action('admin_post_ovos_codesafe_test', self::behindGuard([$this, 'handleTest']));
		add_filter('plugin_action_links_' . plugin_basename($this->file),
			self::behindGuard([$this, 'actionLinks']));
		add_filter('plugin_row_meta', self::behindGuard([$this, 'rowMeta']), 10, 2);
	}
	
	/**
	 * The plugins screen, while PHP prepends the stub: deactivating switches
	 * the layer off and uninstalling leaves the stub doing nothing, but the
	 * line in PHP's configuration is the operator's to remove (security audit
	 * 2026-10-03 M16) — said where the Delete link is about to appear
	 */
	public function rowMeta(
		array $meta,
		string $file,
	): array
	{
		if($file !== plugin_basename($this->file))
		{
			return $meta;
		}
		$state = Shield\Adapter::prependStatus()['state'];
		if($state === 'active' || $state === 'legacy')
		{
			$meta[] = '<strong>' . esc_html__('PHP prepends this plugin\'s stub (auto_prepend_file): before deleting the plugin, remove that line from your PHP configuration.', 'ovos-codesafe') . '</strong>';
		}
		
		return $meta;
	}
	
	public function actionLinks(
		array $links,
	): array
	{
		$url = admin_url('options-general.php?page=' . self::PAGE);
		
		array_unshift($links,
			'<a href="' . esc_url($url) . '">'
			. esc_html__('Settings', 'ovos-codesafe') . '</a>');
			
		return $links;
	}
	
	public function addPage(): void
	{
		add_options_page(
			__('ovos codesafe', 'ovos-codesafe'),
			__('ovos codesafe', 'ovos-codesafe'),
			'manage_options',
			self::PAGE,
			self::behindGuard([$this, 'renderPage']));
	}
	
	public function registerSetting(): void
	{
		register_setting('ovos_codesafe', Config::OPTION, [
			'type' => 'array',
			// never guarded (Guard): a filter it ended would store the input as it came, unsanitized
			'sanitize_callback' => [$this, 'sanitize'],
			'default' => Config::DEFAULTS,
		]);
	}
	
	/**
	 * @param mixed $input
	 */
	public function sanitize(
		$input,
	): array
	{
		$input = is_array($input) ? $input : [];
		$stored = (array)get_option(Config::OPTION, []);
		// a field the input leaves out reads as its default, never as a notice
		$interval = (int)($input['scan_interval'] ?? Config::DEFAULTS['scan_interval']);
		
		$clean = [
			'enabled' => $this->truthy($input['enabled'] ?? ''),
			// http(s) only: the transports hand this URL to curl, which speaks gopher:// and dict:// as well
			'url' => esc_url_raw(trim((string)($input['url'] ?? '')), ['https', 'http']),
			'api_key' => trim((string)($input['api_key'] ?? '')),
			'log_level' => max(0, min(7, (int)($input['log_level'] ?? Config::DEFAULTS['log_level']))),
			'report_404' => $this->truthy($input['report_404'] ?? ''),
			'rollups' => $this->truthy($input['rollups'] ?? ''),
			'security_events' => $this->truthy($input['security_events'] ?? ''),
			'auto_update_vulnerable' => $this->truthy($input['auto_update_vulnerable'] ?? ''),
			'request_body' => Body::mode((string)($input['request_body'] ?? '')),
			'scan' => $this->truthy($input['scan'] ?? ''),
			'scan_interval' => in_array($interval, [1, 7], true) ? $interval : Config::DEFAULTS['scan_interval'],
			'entry_watch' => $this->truthy($input['entry_watch'] ?? ''),
			'release' => mb_substr(sanitize_text_field((string)($input['release'] ?? '')), 0, 64),
			'environment' => mb_substr(sanitize_text_field((string)($input['environment'] ?? '')), 0, 64),
			// a comma list of tags; Config::tags() splits it, the console validates each
			'tags' => mb_substr(sanitize_text_field((string)($input['tags'] ?? '')), 0, 400),
			'js_enabled' => $this->truthy($input['js_enabled'] ?? ''),
			'js_key' => sanitize_text_field((string)($input['js_key'] ?? '')),
			'js_trace' => $this->truthy($input['js_trace'] ?? ''),
			'snapshot' => $this->truthy($input['snapshot'] ?? ''),
			'snapshot_styles' => $this->truthy($input['snapshot_styles'] ?? ''),
			'js_admin' => $this->truthy($input['js_admin'] ?? ''),
			'trusted_proxy_header' => preg_match('~^[A-Za-z0-9-]{0,64}$~', trim((string)($input['trusted_proxy_header'] ?? ''))) === 1
				? trim((string)($input['trusted_proxy_header'] ?? ''))
				: '',
			'trusted_proxies' => mb_substr(sanitize_text_field((string)($input['trusted_proxies'] ?? '')), 0, 2000),
		];
		
		// constants win — never let the form overwrite a locked value; on a
		// multisite network the Shield's keys are the main site's super admin's
		// alone (Config::NETWORK_KEYS, security audit 2026-10-03 M14)
		foreach(array_keys($clean) as $key)
		{
			if($this->config->isConstant($key) || $this->networkLocked($key))
			{
				$clean[$key] = $stored[$key] ?? Config::DEFAULTS[$key];
			}
		}
		
		// a changed address a site's administrator on a network may not point at a host beside the server: the old one kept
		if($clean['url'] !== '' && $clean['url'] !== (string)($stored['url'] ?? '') && self::reachesPrivateHosts() === false
			&& wp_http_validate_url($clean['url']) === false)
		{
			$clean['url'] = (string)($stored['url'] ?? '');
			$this->notice('url_private', __('The codesafe address was not changed: on this network only a network administrator may name a private or reserved host, or a port other than 80, 443 or 8080.', 'ovos-codesafe'));
		}
		
		// write-only: a blank key keeps the stored one; on a network only for the stored address, as it stands now: carried to
		// another, a site's administrator could read it there
		if($clean['api_key'] === '' && ($clean['url'] === (string)($stored['url'] ?? '') || is_multisite() === false))
		{
			$clean['api_key'] = (string)($stored['api_key'] ?? '');
		}
		
		// a range Config refuses on every read is not saved either, and the admin is told why
		$refused = $this->config->isConstant('trusted_proxies') || $this->networkLocked('trusted_proxies')
			? []
			: Config::tooWideOf($clean['trusted_proxies']);
		if($refused !== [])
		{
			$clean['trusted_proxies'] = implode(', ', array_values(array_diff(Config::proxyTokens($clean['trusted_proxies']), $refused)));
			$this->notice('trusted_proxies', $this->proxyRefusal($refused));
		}
		
		// another URL or key may be another project: a refusal heard from the
		// old one must not keep this site quiet, nor the page say it
		if($clean['url'] !== (string)($stored['url'] ?? '') || $clean['api_key'] !== (string)($stored['api_key'] ?? ''))
		{
			(new Rollup($this->config))->forgetRefusal();
		}
		
		return $clean;
	}
	
	/**
	 * What the page and the save's notice say about trusted proxy ranges
	 * refused for their width, '' when none is
	 *
	 * @param list<string> $refused
	 */
	public function proxyRefusal(
		array $refused,
	): string
	{
		if($refused === [])
		{
			return '';
		}
		
		return sprintf(
			/* translators: 1: the refused ranges, 2: the shortest IPv4 prefix, 3: the shortest IPv6 prefix */
			__('Refused as trusted proxies: %1$s. A range this wide trusts the header from addresses that are not your proxy, so any visitor could name their own address for reports, rate rules and offender scores. An IPv4 range needs a prefix of /%2$d or longer, an IPv6 one /%3$d or longer; name your proxies\' own ranges.', 'ovos-codesafe'),
			implode(', ', $refused), Config::PROXY_FLOOR_V4, Config::PROXY_FLOOR_V6);
	}
	
	/**
	 * A notice for the next settings page, the one options.php redirects to
	 */
	protected function notice(
		string $code,
		string $message,
	): void
	{
		if(function_exists('add_settings_error'))
		{
			add_settings_error(Config::OPTION, $code, $message, 'error');
		}
	}
	
	/**
	 * Checkbox value → bool, tolerating an already-sanitized boolean: on the
	 * first-ever save core routes update_option() into add_option(), which
	 * sanitizes the sanitized array a second time (trac #21989) — a strict
	 * '1' comparison would wipe every checked box back to false.
	 */
	/**
	 * Whether a NETWORK_KEYS field is out of this user's reach: on a multisite
	 * network, anywhere but the main site or for anyone but a super admin
	 */
	protected function networkLocked(
		string $key,
	): bool
	{
		return (in_array($key, Config::NETWORK_KEYS, true) && $this->config->mayChangeNetworkKeys() === false)
			|| (in_array($key, Config::CONNECTION_KEYS, true) && $this->config->mayChangeConnection() === false);
	}
	
	protected function truthy(
		mixed $value,
	): bool
	{
		return $value === true || $value === '1';
	}
	
	public function renderPage(): void
	{
		if(current_user_can('manage_options') === false)
		{
			return;
		}
		
		$this->renderConnectNotice();
		$this->renderTestNotice();
		$this->renderScanNotice();
		
		echo '<div class="wrap"><h1>' . esc_html__('ovos codesafe', 'ovos-codesafe') . '</h1>';
		
		$this->renderShieldOffers();
		$this->renderConnectForm();
		
		echo '<form method="post" action="' . esc_url(admin_url('options.php')) . '">';
		
		// what settings_fields() prints, but without the id `_wpnonce`: options.php asks the nonce under that name
		echo '<input type="hidden" name="option_page" value="ovos_codesafe">'
			. '<input type="hidden" name="action" value="update">'
			. '<input type="hidden" name="_wpnonce" value="' . esc_attr(wp_create_nonce('ovos_codesafe-options')) . '">'
			. wp_referer_field(false);
		
		echo '<h2>' . esc_html__('codesafe connection', 'ovos-codesafe') . '</h2>';
		echo '<p>' . esc_html__('Filled in by Connect above — or paste a codesafe project\'s keys here. PHP errors use the secret API key; browser errors use the public JS key — allowlist this site\'s origin in the project settings.', 'ovos-codesafe') . '</p>';
		echo '<table class="form-table" role="presentation">';
		
		$this->checkboxField('enabled',
			__('Enabled', 'ovos-codesafe'),
			__('Master switch for PHP and browser error reporting.', 'ovos-codesafe'));
		$this->inputField('url',
			__('codesafe URL', 'ovos-codesafe'), 'url', 'https://codesafe.example');
		$this->inputField('api_key',
			__('API key', 'ovos-codesafe'), 'password', '',
			__('The project\'s secret api_key. Stored value is kept when left blank.', 'ovos-codesafe'));
		$this->levelField();
		$this->checkboxField('report_404',
			__('Report 404s', 'ovos-codesafe'),
			__('Report front-end not-found (404) requests as access events. Surfaces scanner and broken-link traffic in codesafe, grouped apart from real errors and never creating issues. Rate-limited, and static-asset 404s are ignored.', 'ovos-codesafe'));
		$this->apcuStatusRow();
		$this->checkboxField('rollups',
			__('Traffic rollups', 'ovos-codesafe'),
			__('Send anonymous per-minute traffic counters (request totals split by status, method, resolved page type and logged-in state — never URLs or visitor data), so codesafe can read error and probe counts as rates. Requires the APCu PHP extension and the project\'s rollups switch in codesafe; without APCu nothing is collected or sent.', 'ovos-codesafe'));
		$this->rollupsRefusedRow();
		$this->checkboxField('security_events',
			__('Security events', 'ovos-codesafe'),
			__('Report refused actions as security events, apart from errors: failed logins (any door — form, XML-RPC, application passwords, with the username masked), a login succeeding after recent failures (the credential-stuffing success; clean logins are never reported), rejected nonce checks, forbidden REST calls, and sensitive admin changes (user creation and role grants, plugin installs and activations, signup/site-URL/admin-e-mail option changes, file-editor saves, admin application passwords). Informational by default in codesafe — they feed its attack detection without raising alerts. Each kind has its own per-minute budget, so a flood of failed logins never silences a privilege grant or a Shield block; what goes over a budget is counted and sent as one summary event, and sensitive admin changes are never held back.', 'ovos-codesafe'));
		$this->checkboxField('auto_update_vulnerable',
			__('Auto-update on codesafe\'s word', 'ovos-codesafe'),
			__('codesafe may switch WordPress\' own automatic updates on and off: on automatically for a plugin, or WordPress itself, that is vulnerable AND being probed on this site (needs the project\'s AUTO-UPDATE switch in codesafe), on or off for anything an operator picks on the project\'s SOFTWARE list in codesafe — a plugin, a theme, or WordPress\' own minor releases. For WordPress itself that is minor releases only, even where WP_AUTO_UPDATE_CORE is false in wp-config.php — never a major release, and never past DISALLOW_FILE_MODS, AUTOMATIC_UPDATER_DISABLED or a version-controlled site — and off only withdraws codesafe\'s own override, never WordPress\' own setting; untick this box to stop both. The one virtual patch WordPress supports natively; every switch-on and switch-off is reported as a security event naming why. Nothing is downgraded, deactivated or deleted, and nothing is installed by this plugin — WordPress updates from wordpress.org or the plugin\'s own update server on its own schedule, twice a day.', 'ovos-codesafe'));
		$this->coreOverrideRow();
		// the inventory and the Shield run without asking: codesafe's project switches decide
		// (codesafe docs/plans/shield-auto-deploy.md D3, D8); the CODESAFE_* constants stay the site's own off
		$this->inventoryStatusRow();
		$this->codeStatusRow();
		$this->flaggedStatusRow();
		$this->shieldStatusRow();
		$this->prependStatusRow();
		$this->storeStatusRow();
		$this->entryWatchFields();
		$this->scanFields();
		$this->inputField('release',
			__('Release label', 'ovos-codesafe'), 'text', '',
			__('Optional deploy label (git sha, version), max 64 characters.', 'ovos-codesafe'));
		$this->inputField('environment',
			__('Environment', 'ovos-codesafe'), 'text', '',
			__('Deployment stage sent with every report. Left blank, WordPress\' own environment type (WP_ENVIRONMENT_TYPE) is sent — codesafe shows non-production values as a badge beside the project name.', 'ovos-codesafe'));
		$this->inputField('tags',
			__('Tags', 'ovos-codesafe'), 'text', '',
			__('Optional tags on every report (PHP and browser), comma-separated — a tenant, a region, a team: shop, eu, tenant:acme. Lowercase letters, digits and _ . : - only, up to 10; codesafe shows them in its TAGS column, one filter per tag. The CODESAFE_TAGS constant overrides this field.', 'ovos-codesafe'));
		$this->inputField('trusted_proxy_header',
			__('Trusted proxy header', 'ovos-codesafe'), 'text', 'CF-Connecting-IP',
			__('Only behind a proxy or CDN (Cloudflare, a load balancer): the header it names the visitor\'s address in — CF-Connecting-IP, X-Forwarded-For, X-Real-IP. Read ONLY when the request comes from one of the ranges below; otherwise, and when this is blank, the connecting address (REMOTE_ADDR) is the visitor, as before. Behind a proxy without this, every report, rate rule and offender score names the proxy instead of the visitor. CODESAFE_TRUSTED_PROXY_HEADER overrides this field.', 'ovos-codesafe'));
		$this->inputField('trusted_proxies',
			__('Trusted proxy ranges', 'ovos-codesafe'), 'text', 'cloudflare',
			__('The addresses of your proxies, comma-separated — CIDR ranges or single addresses (10.0.0.0/8, 2001:db8::/32), or the word cloudflare for Cloudflare\'s published ranges (bundled, never fetched). A header from anywhere else is ignored: any client can send one. CODESAFE_TRUSTED_PROXIES overrides this field.', 'ovos-codesafe'));
		$this->proxiesRefusedRow();
		$this->untrustedProxyRow();
		
		echo '</table>';
		
		echo '<h2>' . esc_html__('Browser errors', 'ovos-codesafe') . '</h2>';
		echo '<table class="form-table" role="presentation">';
		
		$this->checkboxField('js_enabled',
			__('Report JavaScript errors', 'ovos-codesafe'),
			__('Loads the bundled codesafe-client.js on the front end.', 'ovos-codesafe'));
		$this->inputField('js_key',
			__('JS key', 'ovos-codesafe'), 'text', '',
			__('The project\'s public js_key (distinct from the secret API key).', 'ovos-codesafe'));
		$this->checkboxField('js_trace',
			__('Trace correlation', 'ovos-codesafe'),
			__('Send a W3C traceparent header on the page\'s same-origin fetch/XHR calls, so browser and PHP errors of the same request share a trace id in codesafe. Disable if a firewall or security plugin rejects the extra request header.', 'ovos-codesafe'));
		$this->requestBodyField();
		$this->checkboxField('snapshot',
			__('DOM snapshot', 'ovos-codesafe'),
			__('Upload a masked DOM snapshot with the first error per page load (replay-lite), so codesafe shows the page the error happened on. Input values and scripts are stripped in the browser before upload; the page\'s text goes as it is — mark an area with data-codesafe-mask to blank it.', 'ovos-codesafe'));
		$this->checkboxField('snapshot_styles',
			__('Inline styles into snapshots', 'ovos-codesafe'),
			__('Embeds the page\'s CSS so snapshots render styled in codesafe.', 'ovos-codesafe'));
		$this->checkboxField('js_admin',
			__('Also load in wp-admin and on the login page', 'ovos-codesafe'),
			'');
			
		echo '</table>';
		
		self::button(__('Save changes', 'ovos-codesafe'), 'primary', true);
		
		echo '</form>';
		
		echo '<hr><h2>' . esc_html__('Test', 'ovos-codesafe') . '</h2>';
		
		if($this->sender->isEnabled())
		{
			echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
			
			echo self::nonceField('ovos_codesafe_test');
			
			echo '<input type="hidden" name="action" value="ovos_codesafe_test">';
			
			self::button(__('Send test error', 'ovos-codesafe'), 'secondary');
			
			echo '</form>';
		}
		else
		{
			echo '<p>' . esc_html__('Save an enabled configuration (codesafe URL + API key) first, then send a test error.', 'ovos-codesafe') . '</p>';
		}
		
		$this->renderScanSection();
		
		echo '</div>';
	}
	
	public function handleTest(): void
	{
		if(current_user_can('manage_options') === false)
		{
			wp_die(esc_html__('Insufficient permissions.', 'ovos-codesafe'));
		}
		
		check_admin_referer('ovos_codesafe_test', self::NONCE);
		
		$status = $this->sender->isEnabled() ? $this->sender->sendTest() : -1;
		
		wp_safe_redirect(add_query_arg(
			'ovos-codesafe-test',
			(string)$status,
			admin_url('options-general.php?page=' . self::PAGE)));
			
		exit;
	}
	
	/**
	 * A form's nonce for $action under NONCE, without an id: wp_nonce_field()
	 * prints the id `_wpnonce`, by which core's scripts find their own field
	 * (user-profile.js's Log Out Everywhere), and the first on the page wins
	 */
	public static function nonceField(
		string $action,
	): string
	{
		return '<input type="hidden" name="' . self::NONCE . '" value="' . esc_attr(wp_create_nonce($action)) . '">';
	}
	
	/**
	 * A form's submit button without a name or an id: core's `submit` id is
	 * core's own, the page holds several forms, and a field named `submit`
	 * hides the form's submit() a script calls (the scan's Continue)
	 */
	protected static function button(
		string $text,
		string $type,
		bool $wrap = false,
	): void
	{
		submit_button($text, $type, '', $wrap);
	}
	
	/**
	 * Above the settings: the codesafe URL and CONNECT — an operator picks
	 * this site's project in codesafe and the keys arrive by themselves. Not
	 * shown while wp-config.php holds the connection
	 */
	protected function renderConnectForm(): void
	{
		if($this->connect === null || $this->connect->available() === false)
		{
			return;
		}
		
		$connected = $this->config->url() !== '' && $this->config->apiKey() !== '';
		
		echo '<h2>' . esc_html__('Connect to codesafe', 'ovos-codesafe') . '</h2>';
		echo '<p>' . esc_html($connected
			? __('Connected. Connect again to move this site to another codesafe project — the URL and both keys below are replaced.', 'ovos-codesafe')
			: __('Type your codesafe address and press Connect: codesafe asks you to sign in and pick this site\'s project, and the URL and both keys arrive by themselves.', 'ovos-codesafe')) . '</p>';
		
		echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
		
		echo self::nonceField(Connect::ACTION_START);
		
		echo '<input type="hidden" name="action" value="' . esc_attr(Connect::ACTION_START) . '">'
			. '<label class="screen-reader-text" for="ovos-codesafe-connect-url">' . esc_html__('codesafe URL', 'ovos-codesafe') . '</label>'
			. '<input type="url" class="regular-text" id="ovos-codesafe-connect-url" name="url" required'
			. ' value="' . esc_attr($this->config->url()) . '" placeholder="https://codesafe.example" autocomplete="url"> ';
		
		self::button(__('Connect', 'ovos-codesafe'), $connected ? 'secondary' : 'primary');
		
		echo '</form>';
	}
	
	/**
	 * How CONNECT went, read back from its own redirect; the test error's
	 * result follows in renderTestNotice()
	 */
	protected function renderConnectNotice(): void
	{
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- reads an outcome word set by our own redirect; matched against a closed list, display only
		if(isset($_GET['ovos-codesafe-connect']) === false)
		{
			return;
		}
		
		$outcome = sanitize_key((string)$_GET['ovos-codesafe-connect']);
		$project = sanitize_text_field(wp_unslash((string)($_GET['ovos-codesafe-project'] ?? '')));
		// the master switch's constant kept reporting off despite the connect
		$off = isset($_GET['ovos-codesafe-off']);
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		
		[$class, $message] = match(true)
		{
			$outcome === 'done' && $off => ['notice-warning', sprintf(
				/* translators: 1: the codesafe project's name, 2: the constant's name */
				__('Connected to the codesafe project %1$s: the URL and both keys are saved, but reporting stays off — %2$s is false in wp-config.php.', 'ovos-codesafe'),
				$project, $this->config->constantName('enabled'))],
			$outcome === 'done' => ['notice-success', sprintf(
				/* translators: %s: the codesafe project's name */
				__('Connected to the codesafe project %s: the URL and both keys are saved, and reporting is enabled.', 'ovos-codesafe'),
				$project)],
			$outcome === 'cancelled' => ['notice-warning', __('The connection was cancelled in codesafe; nothing changed here.', 'ovos-codesafe')],
			$outcome === 'state' => ['notice-error', __('That answer from codesafe does not belong to a connect started here in the last ten minutes. Press Connect again.', 'ovos-codesafe')],
			$outcome === 'failed' => ['notice-error', __('codesafe did not hand over the keys — its code expired or was already used, or this server could not reach codesafe. Press Connect again.', 'ovos-codesafe')],
			$outcome === 'url' => ['notice-error', __('Type the codesafe address, starting with https://.', 'ovos-codesafe')],
			$outcome === 'url_private' => ['notice-error', __('Nothing was connected: on this network only a network administrator may name a private or reserved host, or a port other than 80, 443 or 8080.', 'ovos-codesafe')],
			default => ['', ''],
		};
		
		if($message === '')
		{
			return;
		}
		
		echo '<div class="notice ' . esc_attr($class) . ' is-dismissible"><p>'
			. esc_html($message) . '</p></div>';
	}
	
	protected function renderTestNotice(): void
	{
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- reads a status flag set by our own redirect; integer-cast, display only
		if(isset($_GET['ovos-codesafe-test']) === false)
		{
			return;
		}
		
		$status = (int)$_GET['ovos-codesafe-test'];
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		
		[$class, $message] = match(true)
		{
			$status === 202 => ['notice-success',
				__('Test error accepted by codesafe — it appears in the grid within a second.', 'ovos-codesafe')],
			$status === -1 => ['notice-warning',
				__('Not configured — enable reporting and set the codesafe URL and API key first.', 'ovos-codesafe')],
			$status === 0 => ['notice-error',
				__('codesafe unreachable — check the URL.', 'ovos-codesafe')],
			$status === 401, $status === 403 => ['notice-error',
				sprintf(
					/* translators: %d: HTTP status code */
					__('codesafe rejected the key (HTTP %d) — check the project API key.', 'ovos-codesafe'),
					$status)],
			default => ['notice-error',
				sprintf(
					/* translators: %d: HTTP status code */
					__('Unexpected response (HTTP %d).', 'ovos-codesafe'),
					$status)],
		};
		
		echo '<div class="notice ' . esc_attr($class) . ' is-dismissible"><p>'
			. esc_html($message) . '</p></div>';
	}
	
	protected function inputField(
		string $key,
		string $label,
		string $type = 'text',
		string $placeholder = '',
		string $description = '',
	): void
	{
		$locked = $this->config->isConstant($key) || $this->networkLocked($key);
		$value = $type === 'password' ? '' : (string)$this->config->get($key);
		
		if($type === 'password' && $this->config->get($key) !== '')
		{
			$placeholder = __('(unchanged)', 'ovos-codesafe');
		}
		
		echo '<tr><th scope="row"><label for="ovos-codesafe-' . esc_attr($key) . '">'
			. esc_html($label) . '</label></th><td>';
			
		echo '<input type="' . esc_attr($type) . '" class="regular-text"'
			. ' id="ovos-codesafe-' . esc_attr($key) . '"'
			. ' name="' . esc_attr(Config::OPTION . '[' . $key . ']') . '"'
			. ' value="' . esc_attr($value) . '"'
			. ($placeholder !== '' ? ' placeholder="' . esc_attr($placeholder) . '"' : '')
			. ($locked ? ' disabled' : '')
			. ' autocomplete="off">';
			
		$this->fieldNotes($key, $locked, $description);
		
		echo '</td></tr>';
	}
	
	protected function checkboxField(
		string $key,
		string $label,
		string $description,
	): void
	{
		$locked = $this->config->isConstant($key) || $this->networkLocked($key);
		
		echo '<tr><th scope="row">' . esc_html($label) . '</th><td><label>';
		
		if($locked === false)
		{
			// unchecked boxes are absent from the POST — submit an explicit 0
			echo '<input type="hidden"'
				. ' name="' . esc_attr(Config::OPTION . '[' . $key . ']') . '" value="0">';
		}
		
		echo '<input type="checkbox" value="1"'
			. ' name="' . esc_attr(Config::OPTION . '[' . $key . ']') . '"'
			. checked((bool)$this->config->get($key), true, false)
			. ($locked ? ' disabled' : '')
			. '> ' . esc_html($description) . '</label>';
			
		$this->fieldNotes($key, $locked, '');
		
		echo '</td></tr>';
	}
	
	/**
	 * Whether this server's PHP has APCu, in one line above the switch that is
	 * inert without it. A reader who ticks Traffic rollups on a host without
	 * shared memory otherwise sees nothing arrive and nothing complain — the
	 * feature is a deliberate no-op there — so the page says it first
	 */
	protected function apcuStatusRow(): void
	{
		$line = Rollup::hasApcu()
			? __('available — traffic counters and the Shield\'s hit counters can run on this server.', 'ovos-codesafe')
			: __('NOT available on this server\'s PHP — Traffic rollups below collects nothing until your host enables the apcu extension for the web server (the CLI\'s php -m does not count). Everything else on this page works without it; the Shield keeps its rules in a file instead and only its hit counters are missing.', 'ovos-codesafe');
		echo '<tr><th scope="row">' . esc_html__('APCu', 'ovos-codesafe') . '</th><td>'
			. '<p class="description" style="margin: 0;">' . esc_html($line) . '</p>'
			. '</td></tr>';
	}
	
	/**
	 * Under Traffic rollups, while codesafe refuses them (Rollup::heard): the
	 * box is on here, the project's switch is off there, and the site stays
	 * quiet between its hourly asks
	 */
	protected function rollupsRefusedRow(): void
	{
		$since = (int)get_option(Rollup::OPTION_REFUSED, 0);
		if($since === 0 || $this->config->rollups() === false)
		{
			return;
		}
		echo '<tr><th scope="row"></th><td>'
			. '<p class="description" style="margin: 0;"><strong>' . esc_html(sprintf(
				/* translators: %s: date and time of the first refusal */
				__('codesafe has refused this site\'s traffic rollups since %s: the project has its Traffic rollups switch off. Switch it on in codesafe, on the project; until then this site sends nothing and asks again every hour.', 'ovos-codesafe'),
				wp_date('Y-m-d H:i', $since))) . '</strong></p>'
			. '</td></tr>';
	}
	
	/**
	 * Under the trusted proxy ranges, while the stored option or the constant
	 * names a range too wide to be used: the form never saves one, so it came
	 * from wp-config.php or was written past the form
	 */
	protected function proxiesRefusedRow(): void
	{
		$refusal = $this->proxyRefusal($this->config->refusedProxies());
		if($refusal === '')
		{
			return;
		}
		echo '<tr><th scope="row"></th><td>'
			. '<p class="description" style="margin: 0;"><strong>' . esc_html($refusal) . '</strong></p>'
			. '</td></tr>';
	}
	
	/**
	 * Under the trusted proxy ranges, where this page's own request carries
	 * a forwarding header from an address that is no trusted proxy
	 * (untrustedForward()): behind a proxy or CDN every visitor then wears
	 * its address. It changes nothing; the admin names the header and ranges
	 */
	protected function untrustedProxyRow(): void
	{
		$forward = $this->untrustedForward($_SERVER);
		if($forward === null)
		{
			return;
		}
		echo '<tr><th scope="row"></th><td>'
			. '<p class="description" style="margin: 0;"><strong>' . esc_html(sprintf(
				/* translators: 1: a header name such as X-Forwarded-For, 2: an IP address */
				__('This page arrived with a %1$s header from %2$s, which is no trusted proxy: if a proxy or CDN stands in front of this site, every report, rate rule and offender score names it instead of the visitor. Name its header and ranges above.', 'ovos-codesafe'),
				$forward['header'], sanitize_text_field(wp_unslash($forward['address'])))) . '</strong></p>'
			. '</td></tr>';
	}
	
	/**
	 * The first forwarding header (FORWARD_HEADERS) $server carries, and
	 * the address it came from, where that is no trusted proxy; null where
	 * it is one, where no such header came, and beside a Prepend.php older
	 * than this file, met while an update copies the files
	 *
	 * @param array<string, mixed> $server
	 * @return ?array{header: string, address: string}
	 */
	protected function untrustedForward(
		array $server,
	): ?array
	{
		$address = (string)($server['REMOTE_ADDR'] ?? '');
		foreach(self::FORWARD_HEADERS as $name)
		{
			if(trim((string)($server['HTTP_' . strtoupper(str_replace('-', '_', $name))] ?? '')) === '')
			{
				continue;
			}
			if(method_exists(Prepend::class, 'trustedProxy') === false || Prepend::trustedProxy($address, $this->config->trustedProxies()))
			{
				return null;
			}
			
			return ['header' => $name, 'address' => $address];
		}
		
		return null;
	}
	
	/**
	 * Under Auto-update on codesafe's word, while codesafe's switch-on of
	 * WordPress' minor releases is kept over WP_AUTO_UPDATE_CORE false
	 * (CoreUpdate): when, why, and how to end it
	 */
	protected function coreOverrideRow(): void
	{
		$flag = (new CoreUpdate($this->config))->flag();
		if($flag === null)
		{
			return;
		}
		echo '<tr><th scope="row"></th><td>'
			. '<p class="description" style="margin: 0;"><strong>' . esc_html(CoreUpdate::statusLine($flag,
				wp_date('Y-m-d H:i', (int)($flag['at'] ?? 0)), $this->config->autoUpdateVulnerable())) . '</strong></p>'
			. '</td></tr>';
	}
	
	/**
	 * The software inventory in one line (Inventory::status): when codesafe
	 * last answered it, or why it is not sent and when it is tried again.
	 * No row beside an Inventory loaded before an update, which has no line
	 */
	protected function inventoryStatusRow(): void
	{
		// an opcode cache may keep an older Inventory while this file is new
		if(method_exists(Inventory::class, 'status') === false)
		{
			return;
		}
		echo '<tr><th scope="row">' . esc_html__('Software inventory', 'ovos-codesafe') . '</th><td>'
			. '<p class="description" style="margin: 0;">' . esc_html((new Inventory($this->config, $this->sender))->status()) . '</p>'
			. '</td></tr>';
	}
	
	/**
	 * The code codesafe may ask for, in one line (Code::status()): what may
	 * leave the site, what is asked for now, and the constant that keeps it
	 * here. No row beside files of before an update, which know no such class
	 */
	protected function codeStatusRow(): void
	{
		if(class_exists(Code::class) === false || method_exists(Inventory::class, 'installed') === false)
		{
			return;
		}
		$code = new Code($this->config, new Inventory($this->config, $this->sender));
		echo '<tr><th scope="row">' . esc_html__('Code on codesafe\'s request', 'ovos-codesafe') . '</th><td>'
			. '<p class="description" style="margin: 0;">' . esc_html($code->status()) . '</p>'
			. '</td></tr>';
	}
	
	/**
	 * The flagged file codesafe may ask for, in one line (Flagged::status()):
	 * what may leave the site and the constant that keeps it here. No row
	 * beside files of before an update, which know no such class
	 */
	protected function flaggedStatusRow(): void
	{
		if(class_exists(Flagged::class) === false)
		{
			return;
		}
		echo '<tr><th scope="row">' . esc_html__('A flagged file on codesafe\'s request', 'ovos-codesafe') . '</th><td>'
			. '<p class="description" style="margin: 0;">' . esc_html((new Flagged($this->config))->status()) . '</p>'
			. '</td></tr>';
	}
	
	/**
	 * What the Shield holds on this site, in one line (Shield\Adapter::status):
	 * the rules live and the ones that may block, when they were pulled,
	 * whether blocking is on — or why the shield is off — so the owner sees
	 * what the site is blocking with
	 */
	protected function shieldStatusRow(): void
	{
		echo '<tr><th scope="row">' . esc_html__('Shield status', 'ovos-codesafe') . '</th><td>'
			. '<p class="description" style="margin: 0;">' . esc_html((new Shield\Adapter($this->config, $this->sender))->status()) . '</p>'
			. '</td></tr>';
	}
	
	/**
	 * The Shield's refusals this user is shown (Shield\Adapter::offersShown()):
	 * every open one with its buttons for a user who may answer them, else
	 * those of this user's own browser to read; first on the page and outside
	 * the settings form, each row's buttons being forms of their own. The
	 * admin notice leaves them to this section on this page. The superglobals
	 * as the browser sent them: WordPress slashed them by now. Nothing beside
	 * an adapter loaded before an update, which keeps no offers
	 */
	protected function renderShieldOffers(): void
	{
		// an opcode cache may keep an older adapter while this file is new
		if(method_exists(Shield\Adapter::class, 'offersShown') === false || method_exists(Shield\Adapter::class, 'offerRows') === false)
		{
			return;
		}
		$shown = (new Shield\Adapter($this->config, $this->sender))->offersShown(wp_unslash($_SERVER), wp_unslash($_COOKIE));
		$rows = Shield\Adapter::offerRows($shown['offers'], $shown['answer']);
		if($rows === '')
		{
			return;
		}
		echo '<h2>' . esc_html($shown['answer'] ? __('Shield: refused requests of signed-in users', 'ovos-codesafe') : __('Shield: refused requests from your browser', 'ovos-codesafe')) . '</h2>';
		if($shown['answer'])
		{
			echo '<p class="description">' . esc_html__('A refusal can be stopped here only by the user it was refused for, from any of their browsers, where they could switch this plugin off. Any other user\'s is stopped in codesafe, or by an administrator who sends the same request from their own browser.', 'ovos-codesafe') . '</p>';
		}
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built escaped by Shield\Adapter::offerRows()
		echo '<div class="notice notice-warning inline">' . $rows . '</div>';
	}
	
	/**
	 * Where the store keeps the visitors' addresses, the queued reports and
	 * the ruleset — and, on a server that ignores its .htaccess (nginx, IIS),
	 * what protects them there (security audit 2026-10-03 M13). Shown while
	 * anything writes to the store
	 */
	protected function storeStatusRow(): void
	{
		$shield = $this->config->shieldDetect() && $this->config->shieldKill() === false;
		if($shield === false && $this->config->entryWatch() === false)
		{
			return;
		}
		$dir = Shield\Adapter::storeDir();
		if($dir === '')
		{
			return;
		}
		$outside = $dir !== Shield\Adapter::stubDir();
		$line = match(true)
		{
			$outside => sprintf(
				/* translators: %s: the store directory */
				__('%s (CODESAFE_STORE_DIR) — keep it outside the document root.', 'ovos-codesafe'), $dir),
			Shield\Adapter::readsHtaccess() => sprintf(
				/* translators: %s: the store directory */
				__('%s — this server reads the directory\'s deny .htaccess.', 'ovos-codesafe'), $dir),
			default => sprintf(
				/* translators: %s: the store directory */
				__('%s — WARNING: this server does not read .htaccess (nginx, IIS), so the directory is not denied to the web. Each .php file in it begins with a PHP exit and the ruleset\'s name is drawn at random, but the ruleset is served to anyone who learns its name, and where PHP does not run in the directory every file is. The safest place is outside the document root: define CODESAFE_STORE_DIR in wp-config.php as an absolute path the web server cannot reach, or deny the directory in the server\'s own configuration.', 'ovos-codesafe'), $dir),
		};
		echo '<tr><th scope="row">' . esc_html__('Store', 'ovos-codesafe') . '</th><td>'
			. '<p class="description" style="margin: 0;">' . esc_html($line) . '</p>'
			. '</td></tr>';
	}
	
	/**
	 * The optional layer before WordPress (ovos/console docs/plans/shield-prepend.md):
	 * whether PHP's auto_prepend_file points at the plugin's stub, and the two
	 * lines an operator pastes to make it so — only while detection is on,
	 * since the layer judges by the same consent
	 */
	protected function prependStatusRow(): void
	{
		$shield = $this->config->shieldDetect() && $this->config->shieldKill() === false;
		if($shield === false && $this->config->entryWatch() === false)
		{
			return;
		}
		$status = Shield\Adapter::prependStatus();
		$line = match($status['state'])
		{
			'active' => __('FULL — the Shield judges anonymous requests before WordPress runs, so files WordPress never loads are judged too: direct hits on plugin files, an update\'s staged copy. A request carrying a login cookie is refused there too by a rule that holds whoever asks; a rule that asks who calls judges it at plugins_loaded.', 'ovos-codesafe'),
			'other' => sprintf(
				/* translators: %s: the file PHP's auto_prepend_file names */
				__('BASIC — PHP already prepends %s (a host\'s or another plugin\'s file); this plugin never chains onto it. Leave it, or point the directive at the stub below instead for FULL.', 'ovos-codesafe'), $status['ini']),
			'legacy' => sprintf(
				/* translators: %s: the older stub PHP's auto_prepend_file names */
				__('FULL through the older stub %s, which the plugin keeps running. Paste one of the lines below in place of it when convenient: the new stub\'s name says what it is, where a bare prepend.php reads as malware persistence to people and scanners. The plugin keeps the old file current and never deletes it by itself: remove it once no directory\'s PHP configuration names it any more.', 'ovos-codesafe'), $status['ini']),
			'unavailable' => __('not available — the store directory under wp-content could not be written.', 'ovos-codesafe'),
			default => __('BASIC — the Shield judges the requests WordPress runs, at plugins_loaded; files WordPress never loads, such as direct hits on plugin files, pass unjudged. For FULL, which judges every anonymous request before WordPress exists and refuses one for the cost of a file read, paste ONE of the lines below into your PHP configuration, then reload this page.', 'ovos-codesafe'),
		};
		// a stub that runs on a store it cannot read anew judges by older rules or none; an Adapter.php older than this
		// file, met while an update copies the files, cannot tell
		$stuck = method_exists(Shield\Adapter::class, 'storeState')
			&& in_array($status['state'], ['active', 'legacy'], true)
			&& in_array(Shield\Adapter::storeState()['state'], Shield\Adapter::STORE_STUCK, true);
		if($stuck)
		{
			$line.= ' ' . __('But its store cannot be written or read, so it judges by old rules or none: see the Shield status above.', 'ovos-codesafe');
		}
		if($this->config->entryWatch())
		{
			$line .= ' ' . __('The executed-file watch below rides the same layer.', 'ovos-codesafe');
		}
		// asked only of an adapter that keeps offers: an opcode cache may keep an older one while this file is new
		$network = method_exists(Shield\Adapter::class, 'networkOfferLine')
			? Shield\Adapter::networkOfferLine(function_exists('is_multisite') && is_multisite(), $status['state']) : '';
		$line .= $network === '' ? '' : ' ' . $network;
		echo '<tr><th scope="row">' . esc_html__('Shield coverage', 'ovos-codesafe') . '</th><td>'
			. '<p class="description" style="margin: 0;">' . esc_html($line) . '</p>';
		if($status['state'] !== 'unavailable' && $status['state'] !== 'active')
		{
			echo '<p class="description" style="margin: 6px 0 0;">' . esc_html__('.user.ini or php.ini (PHP-FPM, CGI):', 'ovos-codesafe')
				. ' <code>' . esc_html($status['lines']['ini']) . '</code></p>'
				. '<p class="description" style="margin: 4px 0 0;">' . esc_html__('.htaccess (Apache with mod_php):', 'ovos-codesafe')
				. ' <code>' . esc_html($status['lines']['htaccess']) . '</code></p>'
				. '<p class="description" style="margin: 4px 0 0;">' . esc_html__('The stub is written and kept current by the plugin. Never delete it while PHP\'s configuration names it: PHP then fails every request. Remove the line first, then the stub. Everything else fails open: a stub that cannot judge serves the request.', 'ovos-codesafe') . '</p>';
		}
		echo '</td></tr>';
	}
	
	/**
	 * The executed-file watch (Entries, ovos/codesafe docs/plans/prepend-
	 * entry-watch.md): its switch, and a status line that says whether it
	 * has anything to ride on — the layer above, the core list — and what
	 * it last found
	 */
	protected function entryWatchFields(): void
	{
		$this->checkboxField('entry_watch',
			__('Executed-file watch', 'ovos-codesafe'),
			__('With the prepend layer above active, record every PHP file this site runs that WordPress did not ship as an entry point — the dropped webshell, the moment it is used — and judge it on the site\'s next request against what wordpress.org shipped: a file nobody shipped becomes an integrity finding in codesafe (the INTEGRITY ledger, an INBOX case, the mail and chat digest, removal advice) plus one security event carrying the address that ran it. wp-admin\'s own entries come from the core checksum list, never from a pattern; a plugin\'s own endpoint hit directly is judged shipped once and never recorded again. Read-only: nothing is blocked, deleted or changed. The request that is the site (index.php) costs one string comparison; only a stranger writes.', 'ovos-codesafe'));
		if($this->entries === null || $this->config->entryWatch() === false)
		{
			return;
		}
		$status = $this->entries->status();
		$prepend = Shield\Adapter::prependStatus()['state'];
		$line = match(true)
		{
			$status['enabled'] === false => __('inactive — the plugin is not connected to codesafe.', 'ovos-codesafe'),
			$prepend !== 'active' && $prepend !== 'legacy' => __('waiting for the layer — PHP does not prepend the stub yet, so nothing is recorded; paste one of the lines above.', 'ovos-codesafe'),
			$status['exported'] === false => __('waiting for the wordpress.org core checksum list — the known wp-admin entries are written from it; until then nothing is recorded. Tried again a few minutes after every request.', 'ovos-codesafe'),
			default => sprintf(
				/* translators: 1: wp-admin entries known, 2: learnt paths, 3: paths waiting for the judge */
				__('ACTIVE — %1$d wp-admin entries and %2$d learnt paths known, %3$d waiting for the next judge.', 'ovos-codesafe'),
				$status['core'], $status['learnt'], $status['queued']),
		};
		$last = $status['last'];
		if($status['exported'] && is_array($last))
		{
			$line .= ' ' . sprintf(
				/* translators: 1: the file, 2: its tier, 3: the detector word, 4: when it last ran, 5: whether the console took the report */
				__('Last finding: %1$s (%2$s, %3$s), last run %4$s%5$s.', 'ovos-codesafe'),
				(string)($last['path'] ?? ''), (string)($last['tier'] ?? ''), (string)($last['detector'] ?? ''),
				wp_date('Y-m-d H:i', (int)($last['at'] ?? 0)),
				(int)($last['sent'] ?? 0) === 202 ? __(' — reported', 'ovos-codesafe') : __(' — codesafe did not take the report', 'ovos-codesafe'));
		}
		if($status['exported'] && is_array($status['refused']))
		{
			$line .= ' ' . sprintf(
				/* translators: 1: the HTTP status, 2: when */
				__('codesafe refused a report with %1$d at %2$s — is the project\'s file switch on?', 'ovos-codesafe'),
				(int)($status['refused']['status'] ?? 0), wp_date('Y-m-d H:i', (int)($status['refused']['at'] ?? 0)));
		}
		echo '<tr><th scope="row">' . esc_html__('Executed files', 'ovos-codesafe') . '</th><td>'
			. '<p class="description" style="margin: 0;">' . esc_html($line) . '</p></td></tr>';
	}
	
	protected function levelField(): void
	{
		$locked = $this->config->isConstant('log_level');
		$current = $this->config->logLevel();
		
		echo '<tr><th scope="row"><label for="ovos-codesafe-log-level">'
			. esc_html__('Log level', 'ovos-codesafe') . '</label></th><td>';
			
		echo '<select id="ovos-codesafe-log-level"'
			. ' name="' . esc_attr(Config::OPTION . '[log_level]') . '"'
			. ($locked ? ' disabled' : '') . '>';
			
		foreach(self::LEVELS as $level => $name)
		{
			echo '<option value="' . esc_attr((string)$level) . '"'
				. selected($current, $level, false) . '>'
				. esc_html($level . ' — ' . $name) . '</option>';
		}
		
		echo '</select>';
		
		$this->fieldNotes('log_level', $locked,
			__('Errors with priority up to and including this level are sent.', 'ovos-codesafe'));
			
		echo '</td></tr>';
	}
	
	protected function fieldNotes(
		string $key,
		bool $locked,
		string $description,
	): void
	{
		if($description !== '')
		{
			echo '<p class="description">' . esc_html($description) . '</p>';
		}
		
		if($locked && $this->config->isConstant($key) === false && in_array($key, Config::CONNECTION_KEYS, true))
		{
			echo '<p class="description">' . esc_html__('On a multisite network the main site\'s connection carries every site\'s Shield: its rules and the reports queued before WordPress. A super admin sets it.', 'ovos-codesafe') . '</p>';
		}
		elseif($locked && $this->config->isConstant($key) === false)
		{
			echo '<p class="description">' . esc_html__('On a multisite network the Shield, the executed-file watch and the trusted proxy are one for every site — they share one store, and the layer before WordPress cannot tell the sites apart. A super admin sets them on the main site.', 'ovos-codesafe') . '</p>';
		}
		elseif($locked)
		{
			$constant = $this->config->constantName($key);
			
			echo '<p class="description"><code>'
				. esc_html($constant)
				. '</code> ' . esc_html__('is defined in wp-config.php — the value is locked.', 'ovos-codesafe');
			
			if(str_starts_with($constant, Legacy::CONSTANT_PREFIX))
			{
				echo ' ' . esc_html(sprintf(
					/* translators: %s: the constant's new name */
					__('That is its old name; it keeps working, and %s is the new one.', 'ovos-codesafe'),
					'CODESAFE_' . strtoupper($key),
				));
			}
			
			echo '</p>';
		}
	}
	
	/**
	 * The integrity-scan controls in the settings table: the background
	 * switch and its cadence. The Scan now button lives in its own section
	 * below the form and needs neither.
	 */
	protected function scanFields(): void
	{
		$this->checkboxField('scan',
			__('Integrity scan', 'ovos-codesafe'),
			__('Walk this site\'s files in the background for what nobody shipped — PHP under uploads, images that open with a PHP tag, files in the document root WordPress did not ship, .htaccess directives that make images execute, drop-ins without an installed plugin behind them — plus the site\'s hardening posture, and send the findings to codesafe. Read-only: nothing is ever deleted or changed. Half a second per request after the response went out, one full pass per interval. The Scan now button below works without this switch.', 'ovos-codesafe'));
		
		$locked = $this->config->isConstant('scan_interval');
		$current = $this->config->scanInterval();
		
		echo '<tr><th scope="row"><label for="ovos-codesafe-scan-interval">'
			. esc_html__('Scan interval', 'ovos-codesafe') . '</label></th><td>';
		
		echo '<select id="ovos-codesafe-scan-interval"'
			. ' name="' . esc_attr(Config::OPTION . '[scan_interval]') . '"'
			. ($locked ? ' disabled' : '') . '>';
		
		foreach([1 => __('daily', 'ovos-codesafe'), 7 => __('weekly', 'ovos-codesafe')] as $days => $label)
		{
			echo '<option value="' . esc_attr((string)$days) . '"'
				. selected($current, $days, false) . '>' . esc_html($label) . '</option>';
		}
		
		echo '</select>';
		
		$this->fieldNotes('scan_interval', $locked,
			__('How often the background pass runs.', 'ovos-codesafe'));
		
		echo '</td></tr>';
	}
	
	/**
	 * How much of a request body leaves the site.
	 *
	 * A setting because there was none: the body was read on every non-GET
	 * report, 16 KB of it, at every log level, with no way to turn it off.
	 */
	protected function requestBodyField(): void
	{
		$locked = $this->config->isConstant('request_body');
		$current = $this->config->requestBody();
		
		echo '<tr><th scope="row"><label for="ovos-codesafe-request-body">'
			. esc_html__('Request body', 'ovos-codesafe') . '</label></th><td>';
		
		echo '<select id="ovos-codesafe-request-body"'
			. ' name="' . esc_attr(Config::OPTION . '[request_body]') . '"'
			. ($locked ? ' disabled' : '') . '>';
		
		$labels = [
			Body::MODE_OFF => __('off — never send one', 'ovos-codesafe'),
			Body::MODE_STRUCTURE => __('structure — parsed, secrets removed (recommended)', 'ovos-codesafe'),
		];
		
		foreach($labels as $mode => $label)
		{
			echo '<option value="' . esc_attr($mode) . '"'
				. selected($current, $mode, false) . '>' . esc_html($label) . '</option>';
		}
		
		echo '</select>';
		
		$this->fieldNotes('request_body', $locked,
			__('codesafe stores the body so it can REPLAY the request that failed — a REST or admin-ajax call carrying JSON has an empty $_POST, so without it a replay is a bare method and URL. `structure` parses the body, drops the fields named like credentials and re-encodes it; `off` keeps every body on this site, and a failed POST cannot be replayed. A login endpoint (wp-login.php, xmlrpc.php) never sends one, whichever you pick.', 'ovos-codesafe'));
		
		echo '</td></tr>';
	}
	
	/**
	 * The outcome of a manual scan round, read back from our own redirect,
	 * as the pass stands when the page renders: `running` for a pass that
	 * ended meanwhile is `done`, nothing where no pass ever ended; `busy` for
	 * a manual pass in progress is `running`, as this page continues it by
	 * itself (renderScanProgress())
	 */
	protected function renderScanNotice(): void
	{
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- reads an outcome word set by our own redirect; matched against a closed list, display only
		if(isset($_GET['ovos-codesafe-scan']) === false)
		{
			return;
		}
		
		$outcome = sanitize_key((string)$_GET['ovos-codesafe-scan']);
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		$state = $this->runner->state();
		$outcome = match(true)
		{
			$outcome === 'running' && $state === null => $this->runner->last() === null ? '' : 'done',
			$outcome === 'busy' && ($state['mode'] ?? '') === 'manual' => 'running',
			default => $outcome,
		};
		
		[$class, $message] = match($outcome)
		{
			'done' => ['notice-success', __('Scan finished — the findings are below.', 'ovos-codesafe')],
			'running' => ['notice-info', __('Scan in progress — this page continues it until the pass is complete.', 'ovos-codesafe')],
			'busy' => ['notice-warning', __('Another request is scanning right now — try again in a minute.', 'ovos-codesafe')],
			'failed' => ['notice-error', __('The scan round failed — the position is kept; Continue resumes it.', 'ovos-codesafe')],
			default => ['', ''],
		};
		
		if($message === '')
		{
			return;
		}
		
		echo '<div class="notice ' . esc_attr($class) . ' is-dismissible"><p>'
			. esc_html($message) . '</p></div>';
	}
	
	/**
	 * Below the form: the Scan now button (or the pass in progress), then
	 * the last completed pass — its findings and the site's posture
	 */
	protected function renderScanSection(): void
	{
		echo '<hr><h2>' . esc_html__('Integrity scan', 'ovos-codesafe') . '</h2>';
		echo '<p>' . esc_html__('A read-only walk of this site\'s files for what nobody shipped: PHP under uploads, images that open with a PHP tag, files in the document root WordPress did not ship, hidden PHP, .htaccess and .user.ini directives that make other files execute or send visitors elsewhere, drop-ins and plugin data directories without their plugin — and the hardening posture the advice depends on. Results stay on this page and are sent to codesafe when it is connected. Nothing is ever deleted or changed; a finding is a place to look, not a verdict.', 'ovos-codesafe') . '</p>';
		
		$state = $this->runner->state();
		
		if($this->runner->mayRunManually() === false)
		{
			echo '<p>' . esc_html__('On a network the scan walks the files every site shares, so a super admin starts it on the main site.', 'ovos-codesafe') . '</p>';
		}
		elseif($state !== null)
		{
			$this->renderScanProgress($state);
		}
		else
		{
			echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
			
			echo self::nonceField(ScanRunner::ACTION);
			
			echo '<input type="hidden" name="action" value="' . esc_attr(ScanRunner::ACTION) . '">';
			
			self::button(__('Scan now', 'ovos-codesafe'), 'secondary');
			
			echo '</form>';
		}
		
		$last = $this->runner->last();
		
		if($last !== null)
		{
			$this->renderScanResult($last);
		}
	}
	
	/**
	 * A pass in progress: where it stands, and the Continue form — which a
	 * manual pass submits by itself, round after round, until it is done
	 */
	protected function renderScanProgress(
		array $state,
	): void
	{
		$progress = Scan::progress($state);
		
		echo '<p><strong>' . esc_html__('Scan in progress', 'ovos-codesafe') . '</strong> — '
			. esc_html(sprintf(
				/* translators: 1: the area being walked, 2: files counted so far, 3: findings so far */
				__('walking %1$s, %2$s files so far, %3$d findings', 'ovos-codesafe'),
				$progress['area'],
				number_format_i18n($progress['files']),
				$progress['findings'])) . '</p>';
		
		echo '<form method="post" id="ovos-codesafe-scan-continue" action="'
			. esc_url(admin_url('admin-post.php')) . '">';
		
		echo self::nonceField(ScanRunner::ACTION);
		
		echo '<input type="hidden" name="action" value="' . esc_attr(ScanRunner::ACTION) . '">';
		
		// it only carries this pass on: one that ended before the page sent itself is shown, never started again. A ScanRunner
		// older than this file, met while an update copies the files, names no such field
		if(defined(ScanRunner::class . '::FIELD_CONTINUE'))
		{
			echo '<input type="hidden" name="' . esc_attr(ScanRunner::FIELD_CONTINUE) . '" value="1">';
		}
		
		self::button(__('Continue', 'ovos-codesafe'), 'secondary');
		
		echo '</form>';
		
		if(($state['mode'] ?? '') === 'manual')
		{
			wp_print_inline_script_tag('window.setTimeout(function () { document.getElementById("ovos-codesafe-scan-continue").submit(); }, 400);');
		}
	}
	
	/**
	 * The last completed pass: one summary line, the findings table (every
	 * path escaped — it is attacker-authored), the area roots, the posture
	 */
	protected function renderScanResult(
		array $last,
	): void
	{
		$report = (array)$last['report'];
		$scan = (array)($report['scan'] ?? []);
		$counts = (array)($scan['counts'] ?? []);
		$truncated = (array)($scan['truncated'] ?? []);
		$findings = (array)($report['findings'] ?? []);
		$sent = (int)($last['sent'] ?? -1);
		$format = (string)get_option('date_format') . ' ' . (string)get_option('time_format');
		
		$delivery = match(true)
		{
			$sent === 202 => __('accepted by codesafe', 'ovos-codesafe'),
			$sent === -1 => __('kept here only — codesafe is not configured', 'ovos-codesafe'),
			$sent === 0 => __('codesafe unreachable', 'ovos-codesafe'),
			default => sprintf(
				/* translators: %d: HTTP status code */
				__('codesafe answered HTTP %d', 'ovos-codesafe'),
				$sent),
		};
		
		echo '<p>' . esc_html(sprintf(
			/* translators: 1: date and time, 2: manual or background, 3: file count, 4: seconds, 5: delivery outcome */
			__('Last scan: %1$s (%2$s) — %3$s files in %4$s s, %5$s.', 'ovos-codesafe'),
			date_i18n($format, (int)$last['finished']),
			($scan['mode'] ?? '') === 'manual' ? __('manual', 'ovos-codesafe') : __('background', 'ovos-codesafe'),
			number_format_i18n((int)($scan['files'] ?? 0)),
			number_format_i18n(((int)($scan['duration'] ?? 0)) / 1000, 1),
			$delivery)) . '</p>';
		
		if(($scan['complete'] ?? true) === false)
		{
			echo '<p>' . esc_html__('The pass did not complete — the findings below are from the part that was walked.', 'ovos-codesafe') . '</p>';
		}
		
		if($findings === [])
		{
			echo '<p><strong>' . esc_html__('No findings.', 'ovos-codesafe') . '</strong></p>';
		}
		else
		{
			echo '<p><strong>' . esc_html(sprintf(
				/* translators: 1: urgent count, 2: high count, 3: informational count */
				__('%1$d urgent, %2$d high, %3$d informational.', 'ovos-codesafe'),
				(int)($counts[Scan::TIER_URGENT] ?? 0),
				(int)($counts[Scan::TIER_HIGH] ?? 0),
				(int)($counts[Scan::TIER_INFO] ?? 0))) . '</strong>';
			
			$left = (int)($truncated[Scan::TIER_URGENT] ?? 0) + (int)($truncated[Scan::TIER_HIGH] ?? 0)
				+ (int)($truncated[Scan::TIER_INFO] ?? 0);
			
			if($left > 0)
			{
				echo ' ' . esc_html(sprintf(
					/* translators: %d: findings past the cap */
					__('%d more were counted but not listed.', 'ovos-codesafe'),
					$left));
			}
			
			echo '</p>';
			
			echo '<table class="widefat striped"><thead><tr>'
				. '<th>' . esc_html__('Tier', 'ovos-codesafe') . '</th>'
				. '<th>' . esc_html__('File', 'ovos-codesafe') . '</th>'
				. '<th>' . esc_html__('What', 'ovos-codesafe') . '</th>'
				. '<th>' . esc_html__('Detail', 'ovos-codesafe') . '</th>'
				. '<th>' . esc_html__('Modified', 'ovos-codesafe') . '</th>'
				. '</tr></thead><tbody>';
			
			foreach($findings as $finding)
			{
				$finding = (array)$finding;
				$mtime = (int)($finding['mtime'] ?? 0);
				
				echo '<tr>'
					. '<td>' . esc_html($this->tierWord((string)($finding['tier'] ?? ''))) . '</td>'
					. '<td><code>' . esc_html((string)($finding['area'] ?? '') . ':' . (string)($finding['path'] ?? '')
						. (isset($finding['line']) ? ':' . (int)$finding['line'] : '')) . '</code></td>'
					. '<td>' . esc_html($this->detectorLabel((string)($finding['detector'] ?? ''))) . '</td>'
					. '<td>' . esc_html((string)($finding['detail'] ?? '')) . '</td>'
					. '<td>' . esc_html($mtime > 0 ? date_i18n($format, $mtime) : '') . '</td>'
					. '</tr>';
			}
			
			echo '</tbody></table>';
			
			$roots = [];
			
			foreach((array)($report['areas'] ?? []) as $area => $stats)
			{
				$roots[] = (string)$area . ' = ' . (string)(((array)$stats)['root'] ?? '');
			}
			
			echo '<p class="description">' . esc_html(implode(' · ', $roots)) . '</p>';
		}
		
		echo '<h3>' . esc_html__('Posture', 'ovos-codesafe') . '</h3><ul>';
		
		foreach($this->postureLines((array)($report['posture'] ?? [])) as $line)
		{
			echo '<li>' . esc_html($line) . '</li>';
		}
		
		echo '</ul>';
	}
	
	protected function tierWord(
		string $tier,
	): string
	{
		return match($tier)
		{
			Scan::TIER_URGENT => __('urgent', 'ovos-codesafe'),
			Scan::TIER_HIGH => __('high', 'ovos-codesafe'),
			default => __('info', 'ovos-codesafe'),
		};
	}
	
	protected function detectorLabel(
		string $detector,
	): string
	{
		return match($detector)
		{
			'uploads_php' => __('PHP file under uploads', 'ovos-codesafe'),
			'polyglot' => __('PHP code in a media file', 'ovos-codesafe'),
			'root_php' => __('PHP file in the document root that WordPress did not ship', 'ovos-codesafe'),
			'root_php_owned' => __('PHP file in the document root (owned by a plugin)', 'ovos-codesafe'),
			'hidden_php' => __('PHP file in a hidden path', 'ovos-codesafe'),
			'content_php' => __('PHP file in wp-content outside any plugin or theme', 'ovos-codesafe'),
			'mu_plugin' => __('must-use plugin (loads on every request)', 'ovos-codesafe'),
			'dropin' => __('drop-in', 'ovos-codesafe'),
			'dropin_orphan' => __('drop-in without an installed owner or a vendor header', 'ovos-codesafe'),
			'writer_dir' => __('plugin data directory (not scanned)', 'ovos-codesafe'),
			'writer_dir_orphan' => __('plugin data directory whose plugin is not installed', 'ovos-codesafe'),
			'directive_prepend' => __('auto_prepend/append directive to a file nobody owns', 'ovos-codesafe'),
			'directive_owned' => __('auto_prepend/append directive (owned by a plugin)', 'ovos-codesafe'),
			'handler_php_extension' => __('PHP handler mapped to another extension', 'ovos-codesafe'),
			'set_handler_php' => __('SetHandler to PHP', 'ovos-codesafe'),
			'engine_on_uploads' => __('PHP engine switched on under uploads', 'ovos-codesafe'),
			'cgi_uploads' => __('CGI execution under uploads', 'ovos-codesafe'),
			'redirect_external' => __('redirect to another host', 'ovos-codesafe'),
			'ini_prepend' => __('auto_prepend/append file live in php.ini', 'ovos-codesafe'),
			'ini_prepend_owned' => __('auto_prepend/append file live in php.ini (owned by a plugin)', 'ovos-codesafe'),
			'core_modified' => __('core file differs from what wordpress.org shipped', 'ovos-codesafe'),
			'core_foreign' => __('file under core that wordpress.org never shipped', 'ovos-codesafe'),
			'plugin_modified' => __('plugin file differs from what wordpress.org shipped', 'ovos-codesafe'),
			'plugin_foreign' => __('file in a wp.org plugin that its release never shipped', 'ovos-codesafe'),
			'admin_account' => __('administrator account (registered, sessions)', 'ovos-codesafe'),
			'admin_app_password' => __('application password on an administrator', 'ovos-codesafe'),
			'active_plugin_missing' => __('active plugin whose file is not on disk', 'ovos-codesafe'),
			'cron_orphan' => __('scheduled hook no plugin listens to', 'ovos-codesafe'),
			'cron_suspicious' => __('scheduled hook no plugin listens to, named like a payload', 'ovos-codesafe'),
			'uninstall_orphan' => __('uninstall callable for a plugin that is not installed', 'ovos-codesafe'),
			'option_code' => __('option value carrying code markers', 'ovos-codesafe'),
			'content_script' => __('script from a foreign host in published content', 'ovos-codesafe'),
			'content_iframe' => __('iframe from a foreign host in published content', 'ovos-codesafe'),
			'content_obfuscated' => __('obfuscation idiom in published content', 'ovos-codesafe'),
			'option_drift' => __('stored site URL disagrees with its constant', 'ovos-codesafe'),
			'registration_role' => __('registration open into a role above subscriber', 'ovos-codesafe'),
			'dir_changed' => __('directory changed after its newest file (something removed)', 'ovos-codesafe'),
			'owner_anomaly' => __('file owned by another uid than its siblings', 'ovos-codesafe'),
			'symlink_outside' => __('symlink leaving the site', 'ovos-codesafe'),
			'debug_log_public' => __('debug.log written to a web-reachable path', 'ovos-codesafe'),
			Secrets::DETECTOR_SERVED => __('file that holds secrets, handed out by the site', 'ovos-codesafe'),
			Secrets::DETECTOR_KEPT => __('file that holds secrets inside the web root', 'ovos-codesafe'),
			'request_exec' => __('request input run as code, as a command or as a function', 'ovos-codesafe'),
			'include_foreign' => __('include of a remote, upload, temp or media file', 'ovos-codesafe'),
			'eval_chain' => __('decoded payload run as code', 'ovos-codesafe'),
			'asset_php' => __('PHP that runs among a package\'s images, fonts or styles', 'ovos-codesafe'),
			'mimic_core' => __('file named like a core entry file where no WordPress stands', 'ovos-codesafe'),
			'cache_php' => __('PHP that runs code in wp-content/cache', 'ovos-codesafe'),
			'cron_listener_foreign' => __('scheduled hook whose listener lives outside every installed component', 'ovos-codesafe'),
			'cron_listener_builtin' => __('scheduled hook whose listener is one of PHP\'s own functions', 'ovos-codesafe'),
			'cron_listener_unresolved' => __('scheduled hook whose listener names nothing PHP can find', 'ovos-codesafe'),
			'oversize_php' => __('PHP file too large to be judged whole', 'ovos-codesafe'),
			'oversize_call' => __('call to a runner too long to be judged whole', 'ovos-codesafe'),
			'scan_crash' => __('file the scan died judging', 'ovos-codesafe'),
			default => $detector,
		};
	}
	
	/**
	 * The posture block as plain lines — what the removal advice leans on
	 *
	 * @return string[]
	 */
	protected function postureLines(
		array $posture,
	): array
	{
		if($posture === [])
		{
			return [__('not recorded', 'ovos-codesafe')];
		}
		
		$yes = __('yes', 'ovos-codesafe');
		$no = __('no', 'ovos-codesafe');
		$unknown = __('unknown', 'ovos-codesafe');
		$word = static fn(mixed $value): string => $value === null ? $unknown : ($value ? $yes : $no);
		$ini = (array)($posture['ini'] ?? []);
		$vcs = (array)($posture['vcs_exposed'] ?? []);
		
		return [
			__('Web server', 'ovos-codesafe') . ': ' . (string)($posture['server'] ?? $unknown),
			__('File editor disabled (DISALLOW_FILE_EDIT)', 'ovos-codesafe') . ': ' . $word($posture['file_edit_disabled'] ?? null),
			__('File modifications disabled (DISALLOW_FILE_MODS)', 'ovos-codesafe') . ': ' . $word($posture['file_mods_disabled'] ?? null),
			__('Debug output displayed', 'ovos-codesafe') . ': ' . $word($posture['debug_display'] ?? null),
			__('PHP execution denied under uploads by .htaccess', 'ovos-codesafe') . ': ' . $word($posture['uploads_php_denied'] ?? null),
			__('Uploads directory writable by everyone', 'ovos-codesafe') . ': ' . $word($posture['uploads_world_writable'] ?? null),
			__('wp-config.php readable by everyone', 'ovos-codesafe') . ': ' . $word($posture['config_world_readable'] ?? null),
			__('XML-RPC enabled', 'ovos-codesafe') . ': ' . $word($posture['xmlrpc'] ?? null),
			__('Registration open', 'ovos-codesafe') . ': ' . $word($posture['users_can_register'] ?? null)
				. (($posture['users_can_register'] ?? false) ? ' (' . (string)($posture['default_role'] ?? '') . ')' : ''),
			__('Version control in the document root', 'ovos-codesafe') . ': ' . ($vcs === [] ? $no : implode(', ', $vcs)),
			__('readme.html present', 'ovos-codesafe') . ': ' . $word($posture['readme_html'] ?? null),
			'auto_prepend_file: ' . ((string)($ini['auto_prepend_file'] ?? '') !== '' ? (string)$ini['auto_prepend_file'] : $no),
			'disable_functions: ' . ((string)($ini['disable_functions'] ?? '') !== '' ? (string)$ini['disable_functions'] : $no),
			'open_basedir: ' . ((string)($ini['open_basedir'] ?? '') !== '' ? $yes : $no),
			'OPcache: ' . $word($ini['opcache'] ?? null),
			__('Login protection plugin', 'ovos-codesafe') . ': ' . ((string)($posture['login_protection'] ?? '') !== '' ? (string)$posture['login_protection'] : __('none detected', 'ovos-codesafe')),
			__('Two-factor plugin', 'ovos-codesafe') . ': ' . ((string)($posture['two_factor'] ?? '') !== '' ? (string)$posture['two_factor'] : __('none detected', 'ovos-codesafe')),
			__('Upload scanner plugin', 'ovos-codesafe') . ': ' . ((string)($posture['upload_scanner'] ?? '') !== '' ? (string)$posture['upload_scanner'] : __('none detected', 'ovos-codesafe')),
			__('debug.log under the site', 'ovos-codesafe') . ': ' . $word($posture['debug_log'] ?? null),
		];
	}
	
	/**
	 * Whether this user may point codesafe's address at a private or
	 * reserved host, or a port core's check refuses (wp_http_validate_url()):
	 * on a single site its administrator, whose console may sit on the same
	 * private network; on a network whoever manages the network alone, so a
	 * site's administrator cannot make the server probe the hosts beside it
	 */
	protected static function reachesPrivateHosts(): bool
	{
		return is_multisite() === false || current_user_can('manage_network_options');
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

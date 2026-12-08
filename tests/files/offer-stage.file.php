<?php
declare(strict_types=1);

/**
 * The Shield's offers in a process of their own, as WordPress's admin runs
 * them: a refusal that keeps one, the admin notice that shows it, the
 * settings page's section, and admin-post.php's two buttons — under
 * php-cgi, or the CLI where the test says so. It defines LOGGED_IN_COOKIE,
 * and the escaping, nonce and referer functions, which the harness's one
 * process must never see. OVOS_OFFER_STAGE names a JSON file (an
 * environment variable holds too few bytes for many steps) of the scratch
 * directory, the rules, the browser sessions vouched for (`vouched`: the
 * login cookie's value, how many seconds ago), the offers to seed (`seed`:
 * rule, the login cookie's value, its age in seconds, and where given its
 * method, path, query, body, matched and from; each session vouched for as
 * its offer is kept), the site's accounts (`users`, as the shim keeps them),
 * whose browser session each login cookie is (`owners`: the cookie's value
 * => the user's id, a session WordPress holds for that user and the one the
 * plugin noted at the vouch), sessions noted besides (`noted`), the admin's
 * URL (`admin`) and the steps, each one `op` with its request:
 *
 * - `prepend`: the layer before WordPress, or the must-use stage
 *   (`wordpress`), judges the request: the rule and whether it refused;
 * - `judge`: the adapter judges it at plugins_loaded: the same, a refusal
 *   as wp_die() ends the request;
 * - `load`: the adapter's whole plugins_loaded (Adapter::judge()), which
 *   vouches for the session: null, or how the request ended;
 * - `vouched`: how many sessions the record vouches for, and whether the
 *   request's is one;
 * - `shown`: what offersShown() gives the request's user: whether they may
 *   answer, then each offer's rule, `own` and `site`;
 * - `answering`: whether the caller as the kernel checks a step back holds
 *   `capability` (Adapter::answering());
 * - `notice`: what admin_notices prints; `settings`: the settings page's
 *   offers section;
 * - `confirm`: confirmOffer() for the button `step` names, its form posted
 *   with the nonce `nonce` names ([action, rule, at, key] made by WordPress
 *   for that action, in the browser session `nonce_as` names where given,
 *   or the literal value): its outcome, or how it ended;
 * - `handle`: the button's admin-post handler: where it redirects;
 * - `decide`: codesafe serves rule `rule` under decision `at` now, the
 *   offers kept;
 * - `state`: the rules stepped back in the record, and its offers' rules;
 *   `kept`: the step backs the plugin keeps beside the record;
 * - `who`: the adapter's token for the request's browser session;
 * - `prove`: what Adapter::proveBrowser() sets for the request's session;
 *   `cookies_set`: the names of the cookies this process set so far;
 * - `signout`: the request's session signs out (clear_auth_cookie);
 * - `hold`: the record's lock held, as by another process; `release`: let
 *   go;
 * - `end`: the session of login cookie `cookie` ends without the plugin
 *   told (its token gone from WordPress);
 * - `destroy`: WordPress's store of sessions changes, then fires the hook
 *   core fires after it, for user `user` (0: every user) and meta key
 *   `key` (`session_tokens` unless given): the sessions of login cookies
 *   `cookies` gone first;
 * - `gone`, `role`: user `user` deleted, or given capabilities `caps`;
 * - `sessions`: the users of the sessions the plugin noted, by key's order;
 *   `noted`: those that hold `at` seconds after the stage began; `reads`:
 *   how often the option was read so far;
 * - `remember`: the session of login cookie `cookie` noted as user `user`'s
 *   `at` seconds after the stage began: whether the option was written;
 * - `coverage`: the settings page's Shield coverage row.
 *
 * A step with `fresh` starts a request of its own first: a new store and
 * kernel, so nothing an earlier step kept in memory holds. `kernel_without`
 * names kernel methods an older copy lacks, renamed out of reach;
 * `released` the files of a released version's classes loaded first, as an
 * opcode cache or an update that copies file by file leaves them beside
 * this version's.
 *
 * The database lists the plugin as active unless the shim's `listed` is
 * false.
 *
 * Each step's `wp` is merged into the shim's state; `auth_cookie` is what
 * WordPress's sign-in left in $wp_rest_auth_cookie (null: unset);
 * `token_user` a user another plugin signs in by a token; `rest_nonce` a
 * wp_rest nonce WordPress made for the request's user and session, sent in
 * X-WP-Nonce as a page of the site sends it; `define` the
 * constants the request has (XMLRPC_REQUEST); `slashed` the superglobals as
 * WordPress slashes them after plugins_loaded (wp_magic_quotes()); `store`
 * what the last pull's write noted of the store's ruleset file
 * (Adapter::STORE_NOTED's state). Under
 * tests/files/, so the runner never takes it for a test.
 */

namespace
{
	use Tests\Files\StageEnded;
	
	// as WordPress's: an entity already in the text is left as it is, so a browser reads it (_wp_specialchars())
	function esc_html(
		mixed $text,
	): string
	{
		return htmlspecialchars((string)$text, ENT_QUOTES, 'UTF-8', false);
	}
	
	function esc_attr(
		mixed $text,
	): string
	{
		return htmlspecialchars((string)$text, ENT_QUOTES, 'UTF-8', false);
	}
	
	// the roles' names WordPress shows, and their translation, which the stage leaves as it is
	function wp_roles(): object
	{
		return (object)['role_names' => ['administrator' => 'Administrator', 'editor' => 'Editor', 'contributor' => 'Contributor', 'subscriber' => 'Subscriber']];
	}
	
	function translate_user_role(
		string $name,
		string $domain = 'default',
	): string
	{
		return $name;
	}
	
	function esc_url(
		mixed $url,
	): string
	{
		return htmlspecialchars((string)$url, ENT_QUOTES, 'UTF-8');
	}
	
	function esc_html__(
		string $text,
		string $domain = 'default',
	): string
	{
		return esc_html(__($text, $domain));
	}
	
	// WordPress's compat.php, as php-cgi -n has no mbstring: by UTF-8 character
	if(function_exists('mb_strlen') === false)
	{
		function mb_strlen(
			string $string,
			?string $encoding = null,
		): int
		{
			return (int)preg_match_all('/./us', $string);
		}
		
		function mb_substr(
			string $string,
			int $start,
			?int $length = null,
			?string $encoding = null,
		): string
		{
			preg_match_all('/./us', $string, $characters);
			
			return implode('', array_slice($characters[0], $start, $length));
		}
	}
	
	function admin_url(
		string $path = '',
	): string
	{
		return ($GLOBALS['stage']['admin'] ?? 'https://site.example/wp-admin/') . $path;
	}
	
	// the session token of the login cookie, as wp_get_session_token() reads it: its third part
	function stage_session_token(): string
	{
		$cookie = $_COOKIE[(string)constant('LOGGED_IN_COOKIE')] ?? '';
		
		return is_string($cookie) ? (explode('|', $cookie)[2] ?? '') : '';
	}
	
	// WordPress's nonce: the action, the current user and the session token of the login cookie (wp_create_nonce())
	function wp_create_nonce(
		string|int $action = -1,
	): string
	{
		return substr(md5('stage|' . $action . '|' . get_current_user_id() . '|' . stage_session_token()), 0, 10);
	}
	
	function wp_nonce_field(
		string|int $action = -1,
		string $name = '_wpnonce',
		bool $referer = true,
		bool $display = true,
	): string
	{
		$field = '<input type="hidden" id="' . esc_attr($name) . '" name="' . esc_attr($name) . '" value="' . esc_attr(wp_create_nonce($action)) . '" />'
			. ($referer ? '<input type="hidden" name="_wp_http_referer" value="' . esc_attr($_SERVER['REQUEST_URI'] ?? '') . '" />' : '');
		if($display)
		{
			echo $field;
		}
		
		return $field;
	}
	
	// as WordPress prints them: settings_fields() with wp_nonce_field()'s id, a submit button whose id is its name unless given one
	function settings_fields(
		string $group,
	): void
	{
		echo "<input type='hidden' name='option_page' value='" . esc_attr($group) . "' />" . '<input type="hidden" name="action" value="update" />';
		wp_nonce_field($group . '-options');
	}
	
	function wp_referer_field(
		bool $display = true,
	): string
	{
		$field = '<input type="hidden" name="_wp_http_referer" value="' . esc_attr($_SERVER['REQUEST_URI'] ?? '') . '" />';
		if($display)
		{
			echo $field;
		}
		
		return $field;
	}
	
	function get_submit_button(
		string $text = '',
		string $type = 'primary large',
		string $name = 'submit',
		bool $wrap = true,
		mixed $other = '',
	): string
	{
		$classes = ['button'];
		foreach(explode(' ', $type) as $word)
		{
			if($word !== 'secondary' && $word !== 'button-secondary')
			{
				$classes[] = in_array($word, ['primary', 'small', 'large'], true) ? 'button-' . $word : $word;
			}
		}
		$id = is_array($other) && isset($other['id']) ? (string)$other['id'] : $name;
		$button = '<input type="submit"' . ($name !== '' ? ' name="' . esc_attr($name) . '"' : '') . ($id !== '' ? ' id="' . esc_attr($id) . '"' : '')
			. ' class="' . esc_attr(implode(' ', array_unique(array_filter($classes)))) . '" value="' . esc_attr($text !== '' ? $text : 'Save Changes') . '" />';
		
		return $wrap ? '<p class="submit">' . $button . '</p>' : $button;
	}
	
	function checked(
		mixed $value,
		mixed $current = true,
		bool $display = true,
	): string
	{
		$said = (string)$value === (string)$current ? " checked='checked'" : '';
		if($display)
		{
			echo $said;
		}
		
		return $said;
	}
	
	function selected(
		mixed $value,
		mixed $current = true,
		bool $display = true,
	): string
	{
		$said = (string)$value === (string)$current ? " selected='selected'" : '';
		if($display)
		{
			echo $said;
		}
		
		return $said;
	}
	
	// both of WordPress's spellings: a key and its value, or an array of them, then the URL
	function add_query_arg(
		mixed ...$given,
	): string
	{
		[$pairs, $url] = is_array($given[0]) ? [$given[0], (string)($given[1] ?? '')] : [[$given[0] => $given[1]], (string)($given[2] ?? '')];
		
		return $url . (str_contains($url, '?') ? '&' : '?') . http_build_query($pairs);
	}
	
	function home_url(
		string $path = '',
	): string
	{
		return 'https://site.example' . $path;
	}
	
	function wp_specialchars_decode(
		string $text,
		int $quotes = ENT_NOQUOTES,
	): string
	{
		return htmlspecialchars_decode($text, $quotes);
	}
	
	function wp_redirect(
		string $location,
		int $status = 302,
	): bool
	{
		throw new StageEnded('redirect', $location);
	}
	
	// in the site's time zone, as WordPress's: the stage's is UTC
	function date_i18n(
		string $format,
		int|bool $timestamp = false,
		bool $gmt = false,
	): string
	{
		return date($format, $timestamp === false ? time() : (int)$timestamp);
	}
	
	// WordPress's: lower case, then only a-z, 0-9, _ and -
	function sanitize_key(
		string $key,
	): string
	{
		return (string)preg_replace('~[^a-z0-9_\-]~', '', strtolower($key));
	}
	
	function number_format_i18n(
		float|int $number,
		int $decimals = 0,
	): string
	{
		return number_format($number, $decimals);
	}
	
	function wp_print_inline_script_tag(
		string $data,
		array $attributes = [],
	): void
	{
		echo '<script>' . $data . '</script>';
	}
	
	function submit_button(
		?string $text = null,
		string $type = 'primary',
		string $name = 'submit',
		bool $wrap = true,
		mixed $other = null,
	): void
	{
		echo get_submit_button((string)$text, $type, $name, $wrap, $other);
	}
	
	// WordPress ends a request whose nonce does not hold for this user and this session (wp_nonce_ays()), as wp_die() does
	function check_admin_referer(
		string|int $action = -1,
		string $query_arg = '_wpnonce',
	): int
	{
		$GLOBALS['stage']['checked'][] = $action;
		$given = $_REQUEST[$query_arg] ?? null;
		if(is_string($given) === false || $given === '' || hash_equals(wp_create_nonce($action), $given) === false)
		{
			throw new StageEnded('nonce');
		}
		
		return 1;
	}
	
	function wp_die(
		mixed $message = '',
		mixed $title = '',
		mixed $args = [],
	): void
	{
		$GLOBALS['stage']['died'][] = (string)$message;
		throw new StageEnded('died', (string)(is_array($args) ? ($args['response'] ?? '') : ''));
	}
	
	// as WordPress's: the form's _wp_http_referer, else the Referer header, unless it is this very URI, kept where
	// wp_validate_redirect() takes it — a path, or an http(s) URL whose host (never its port) is the site's
	function wp_get_referer(): string|false
	{
		$raw = $_REQUEST['_wp_http_referer'] ?? $_SERVER['HTTP_REFERER'] ?? '';
		$uri = (string)($_SERVER['REQUEST_URI'] ?? '');
		if(is_string($raw) === false || $raw === '' || $raw === $uri || $raw === 'https://site.example' . $uri)
		{
			return false;
		}
		$parts = parse_url($raw);
		if(is_array($parts) === false)
		{
			return false;
		}
		if(isset($parts['host']) === false)
		{
			return isset($parts['scheme']) ? false : $raw;
		}
		$site = (string)parse_url(admin_url(), PHP_URL_HOST);
		
		return in_array(strtolower($parts['scheme'] ?? ''), ['http', 'https'], true) && strtolower($parts['host']) === strtolower($site) ? $raw : false;
	}
	
	function wp_safe_redirect(
		string $location,
		int $status = 302,
	): bool
	{
		throw new StageEnded('redirect', $location);
	}
	
	// the network's site WordPress routes a path on a host to: of the test's sites (`network_sites`: domain, path, id) on that
	// domain, the one with the longest path the path starts with
	function get_site_by_path(
		string $domain,
		string $path,
	): object|false
	{
		$found = false;
		$longest = -1;
		foreach($GLOBALS['wp']['network_sites'] ?? [] as [$host, $prefix, $id])
		{
			if($host === $domain && str_starts_with($path, $prefix) && strlen($prefix) > $longest)
			{
				$found = (object)['blog_id' => (string)$id, 'domain' => $host, 'path' => $prefix];
				$longest = strlen($prefix);
			}
		}
		
		return $found;
	}
}

namespace Tests\Files
{
	use Ovos\Codesafe\Config;
	use Ovos\Codesafe\Connect;
	use Ovos\Codesafe\Scan;
	use Ovos\Codesafe\ScanRunner;
	use Ovos\Codesafe\Sender;
	use Ovos\Codesafe\Settings;
	use Ovos\Codesafe\Shield\Adapter;
	use Ovos\Codesafe\Shield\Kernel;
	use Ovos\Codesafe\Shield\Prepend;
	use Ovos\Codesafe\Shield\Ruleset;
	use Ovos\Codesafe\Shield\Store;
	use Ovos\Codesafe\Shield\Wordpress;
	use Closure;
	use ReflectionClass;
	use ReflectionMethod;
	use RuntimeException;
	
	use function addslashes;
	use function array_column;
	use function array_fill_keys;
	use function array_filter;
	use function array_key_exists;
	use function array_map;
	use function array_replace;
	use function array_values;
	use function copy;
	use function count;
	use function define;
	use function defined;
	use function dirname;
	use function explode;
	use function file_get_contents;
	use function file_put_contents;
	use function flock;
	use function fopen;
	use function get_site_option;
	use function getenv;
	use function hash;
	use function hash_equals;
	use function implode;
	use function in_array;
	use function is_array;
	use function is_file;
	use function is_string;
	use function is_user_logged_in;
	use function json_decode;
	use function json_encode;
	use function ob_get_clean;
	use function ob_start;
	use function preg_replace;
	use function register_shutdown_function;
	use function serialize;
	use function spl_autoload_register;
	use function str_contains;
	use function str_replace;
	use function str_starts_with;
	use function substr;
	use function time;
	use function usort;
	use function wp_create_nonce;
	use function wp_load_alloptions;
	
	use const DIRECTORY_SEPARATOR;
	use const LOCK_EX;
	use const LOCK_NB;
	use const LOCK_UN;
	use const LOGGED_IN_COOKIE;
	
	/** how a step ended the request: WordPress's nonce check, wp_die(), a redirect */
	class StageEnded extends RuntimeException
	{
		public function __construct(
			public readonly string $how,
			public readonly string $where = '',
		)
		{
			parent::__construct($how);
		}
	}
	
	/** the nonce WordPress makes for an offer's button: its action, the rule, the decision and the session's key */
	function wp_nonce_for(
		string $action,
		int $rule,
		int $at,
		string $key,
	): string
	{
		return wp_create_nonce(Adapter::offerNonce($action, $rule, $at, $key));
	}
	
	/** a value as wp_magic_quotes() leaves it: every string slashed */
	function slashed(
		mixed $value,
	): mixed
	{
		return is_array($value) ? array_map(slashed(...), $value) : (is_string($value) ? addslashes($value) : $value);
	}
	
	$given = json_decode((string)file_get_contents((string)getenv('OVOS_OFFER_STAGE')), true);
	$src = dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR;
	foreach($given['released'] ?? [] as $file)
	{
		require $file;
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
	$kernelFile = $src . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel.php';
	if(($given['kernel_without'] ?? []) !== [])
	{
		// an older copy: the methods named renamed, wherever the file names them
		$older = $given['dir'] . DIRECTORY_SEPARATOR . 'older-kernel.php';
		file_put_contents($older, (string)preg_replace('~\b(' . implode('|', $given['kernel_without']) . ')\(~', '$1Gone(', (string)file_get_contents($kernelFile)));
		// its pull side beside it, by the name the copy loads it by (Kernel::pullFile())
		copy(substr($kernelFile, 0, -4) . '-pull.php', substr($older, 0, -4) . '-pull.php');
		$kernelFile = $older;
	}
	require $kernelFile;
	require_once $src . 'Shield' . DIRECTORY_SEPARATOR . 'Wordpress.php';
	// a nonce holds only for the user and the browser session it was made for, as WordPress checks it
	$GLOBALS['wp']['verify_nonce'] = static fn(mixed $nonce, string|int $action): int|false => is_string($nonce) && $nonce !== ''
		&& hash_equals(wp_create_nonce($action), $nonce) ? 1 : false;
	
	$GLOBALS['stage'] = ['checked' => [], 'reports' => [], 'died' => []] + (isset($given['admin']) ? ['admin' => $given['admin']] : []);
	// the database's lists of active plugins as activeInDatabase() reads them: this plugin in the site's, unless the shim says otherwise
	$GLOBALS['wpdb'] = new class
	{
		public string $options = 'wp_options';
		
		public string $sitemeta = 'wp_sitemeta';
		
		public int $siteid = 1;
		
		public string $last_error = '';
		
		public function prepare(
			string $query,
			mixed ...$arguments,
		): string
		{
			return $query . ' ' . implode(' ', $arguments);
		}
		
		public function get_var(
			string $query,
		): string
		{
			$listed = ($GLOBALS['wp']['listed'] ?? true) ? ['ovos-codesafe/ovos-codesafe.php'] : [];
			
			return str_contains($query, 'active_sitewide_plugins') ? serialize(array_fill_keys($listed, 1)) : serialize($listed);
		}
	};
	// the site's accounts, and each owner's browser session as WordPress keeps it: by the sha256 of the login cookie's token
	$GLOBALS['wp']['users'] = $given['users'] ?? [];
	$tokenOf = static fn(string $cookie): string => explode('|', $cookie)[2] ?? '';
	foreach($given['owners'] ?? [] as $cookie => $user)
	{
		$GLOBALS['wp']['user_meta'][$user]['session_tokens'][hash('sha256', $tokenOf((string)$cookie))] = time() + 86400;
	}
	$dir = $given['dir'];
	define('CODESAFE_STORE_DIR', $dir);
	// the name WordPress gives the login cookie on this site
	define('LOGGED_IN_COOKIE', 'wordpress_logged_in_5ea7');
	$config = new class extends Config
	{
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
			return 'stage-key';
		}
		
		// the plugin's own word: on a network the main site's alone
		public function shieldDetect(): bool
		{
			return $this->ownsSharedStore();
		}
		
		public function shieldEnforce(): bool
		{
			return true;
		}
		
		public function shieldKill(): bool
		{
			return false;
		}
	};
	$sender = new class extends Sender
	{
		public function __construct()
		{
		}
		
		public function clientIp(): string
		{
			return '203.0.113.9';
		}
	};
	$seal = Kernel::sealKey('stage-key');
	$platforms = [new Wordpress()];
	// the consent the early layers judge by, naming the store's file for every adapter, the settings page's too
	Prepend::writeConsent($dir, ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => $dir, 'content' => $dir . DIRECTORY_SEPARATOR . 'wp-content',
		'plugins' => '', 'uploads' => [], 'uploads_guard' => true, 'entries' => false, 'rules' => 'shield-abababababababababababab.json', 'proxy_header' => '',
		'proxies' => [], 'rest_prefix' => 'wp-json', 'seal' => $seal, 'login_cookie' => LOGGED_IN_COOKIE]);
	$store = new Store(Prepend::rules($dir), '');
	$payload = static fn(array $rules): array => ['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'stage', 'rules' => $rules];
	$ruleset = Ruleset::fromPayload($payload($given['rules']), time(), platforms: $platforms);
	// the request every step starts from: a browser on the site's own host
	$host = $given['host'] ?? 'site.example';
	$base = ['HTTP_HOST' => $host, 'REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => 'Mozilla/5.0', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/',
		'SCRIPT_FILENAME' => $dir . DIRECTORY_SEPARATOR . 'index.php'];
	// the record's key of a browser session: the sha256 of the token every stage makes of its login cookie
	$keyOf = static fn(string $cookie): string => hash('sha256', (string)Prepend::whoOf([LOGGED_IN_COOKIE => $cookie], $base, $seal, [LOGGED_IN_COOKIE]));
	// the vouches and the offers the record keeps, each written at its own second, oldest first: a write at a second drops what is later
	$events = [];
	foreach($given['vouched'] ?? [] as $vouch)
	{
		$events[] = [time() - $vouch['age'], $vouch, null];
	}
	foreach($given['seed'] ?? [] as $offer)
	{
		$events[] = [time() - $offer['age'], ['cookie' => $offer['cookie']], $offer];
	}
	usort($events, static fn(array $one, array $other): int => $one[0] <=> $other[0]);
	// whose session each vouch was, as the adapter notes it at the vouch: a single site's option, the network's on a network
	$sessions = [];
	foreach($events as [$second, $vouch, $offer])
	{
		if(isset($given['owners'][$vouch['cookie']]))
		{
			$sessions[$keyOf($vouch['cookie'])] = ['user' => $given['owners'][$vouch['cookie']], 'verifier' => hash('sha256', $tokenOf($vouch['cookie'])),
				'until' => $second + Ruleset::VOUCH_LIFE];
		}
		$ruleset = $ruleset->withVouch($keyOf($vouch['cookie']), $second);
		if($offer !== null)
		{
			$rule = $ruleset->ruleOf($offer['rule']);
			$ruleset = $ruleset->withOffer(['rule' => $offer['rule'], 'at' => (int)Ruleset::trialOf($rule)['at'], 'who' => $keyOf($offer['cookie']),
				'method' => $offer['method'] ?? 'GET', 'path' => $offer['path'] ?? '/', 'query' => $offer['query'] ?? false, 'body' => $offer['body'] ?? false,
				'matched' => $offer['matched'] ?? [], 'from' => $offer['from'] ?? null, 'ts' => $second], $second);
		}
	}
	// sessions noted besides: [login cookie or key, user, seconds left]; the second the stage began, which `noted` and `remember` count from
	$start = time();
	foreach($given['noted'] ?? [] as [$noted, $user, $left])
	{
		$sessions[str_contains($noted, '|') ? $keyOf($noted) : $noted] = ['user' => $user, 'verifier' => hash('sha256', $tokenOf($noted)), 'until' => $start + $left];
	}
	$store->write($ruleset->toRecord($seal));
	$GLOBALS['wp']['options'][Adapter::SESSIONS] = $sessions;
	$GLOBALS['wp']['site_options'][Adapter::SESSIONS] = $sessions;
	$build = static fn(Store $store): Kernel => new Kernel('https://console.invalid', 'stage-key', $store, static fn(): array => ['status' => 0, 'headers' => [],
		'body' => ''], static function(string $kind, string $message, array $extra): void
		{
			$GLOBALS['stage']['reports'][] = [$kind, $extra['rule'] ?? 0];
		}, platforms: $platforms, sealKey: $seal);
	$adapter = new Adapter($config, $sender, $build($store));
	// the adapter's own, called as its hooks call them
	$inside = static fn(Closure $call): mixed => Closure::bind($call, null, Adapter::class)();
	// each step's request from the process's own: no header of an earlier step stays
	$process = $_SERVER;
	$results = [];
	foreach($given['steps'] as $step)
	{
		if($step['fresh'] ?? false)
		{
			$store = new Store(Prepend::rules($dir), '');
			$adapter = new Adapter($config, $sender, $build($store));
		}
		$GLOBALS['wp'] = array_replace($GLOBALS['wp'], $step['wp'] ?? []);
		if(isset($step['store']))
		{
			$kept = Adapter::storeDir();
			$noted = ['state' => $step['store'], 'dir' => $kept, 'file' => Prepend::rules($kept)];
			$GLOBALS['wp']['options'][Adapter::STORE_NOTED] = $noted;
		}
		// the shim answers a transient it does not hold with the last one set: none here, each is read by its name
		$GLOBALS['wp']['transient'] = null;
		if(array_key_exists('auth_cookie', $step))
		{
			if($step['auth_cookie'] === null)
			{
				unset($GLOBALS['wp_rest_auth_cookie']);
			}
			else
			{
				$GLOBALS['wp_rest_auth_cookie'] = $step['auth_cookie'];
			}
		}
		if(isset($step['token_user']))
		{
			$user = (int)$step['token_user'];
			$GLOBALS['wp']['filters']['determine_current_user'] = [static fn(mixed $current): int => $user];
		}
		foreach($step['define'] ?? [] as $constant)
		{
			defined($constant) || define($constant, true);
		}
		$_SERVER = array_replace($process, $base, $step['server'] ?? []);
		$_GET = $step['get'] ?? [];
		$_POST = $step['post'] ?? [];
		$_COOKIE = $step['cookies'] ?? [];
		if(array_key_exists('nonce', $step))
		{
			if(is_array($step['nonce']))
			{
				// made in the browser session `nonce_as` names, where given
				$_COOKIE = isset($step['nonce_as']) ? [LOGGED_IN_COOKIE => $step['nonce_as']] : $_COOKIE;
				$_POST[$step['nonce_field'] ?? Adapter::NONCE] = wp_nonce_for(...$step['nonce']);
				$_COOKIE = $step['cookies'] ?? [];
			}
			else
			{
				$_POST[$step['nonce_field'] ?? Adapter::NONCE] = $step['nonce'];
			}
		}
		// a browser that opened wp-admin holds its proof beside the login cookie (Adapter::proveBrowser()); `bare` sends the
		// login cookie alone, as a browser it was copied into
		if(($step['bare'] ?? false) === false && is_string($_COOKIE[LOGGED_IN_COOKIE] ?? null))
		{
			$_COOKIE[Prepend::browserCookie($seal)] ??= Prepend::browserProof((string)Prepend::whoOf($_COOKIE, $_SERVER, $seal, [LOGGED_IN_COOKIE]), $seal);
		}
		// a settings form's nonce, made for its action under the field the step names
		if(isset($step['form_nonce']))
		{
			$_POST[$step['form_nonce'][0]] = wp_create_nonce($step['form_nonce'][1]);
		}
		// made for the user and the session of the request's own login cookie
		if($step['rest_nonce'] ?? false)
		{
			$_SERVER['HTTP_X_WP_NONCE'] = wp_create_nonce('wp_rest');
		}
		$_REQUEST = $_GET + $_POST;
		if($step['slashed'] ?? false)
		{
			[$_SERVER, $_GET, $_POST, $_COOKIE, $_REQUEST] = slashed([$_SERVER, $_GET, $_POST, $_COOKIE, $_REQUEST]);
		}
		$GLOBALS['pagenow'] = $step['pagenow'] ?? null;
		try
		{
			$results[] = match($step['op'])
			{
				'prepend' => (static function() use ($dir, $step): array
				{
					$judged = Prepend::judge($dir, $_SERVER, $_POST, $_COOKIE, null, null, $ran, $_GET, [], $step['wordpress'] ?? null);
					$verdict = $judged['verdict'] ?? null;
					
					return [(int)($verdict?->rule['id'] ?? 0), $verdict?->isBlock()];
				})(),
				'judge' => (static function() use ($adapter): array
				{
					$verdict = $adapter->judgeRequest([$_SERVER, $_GET, $_POST, $_COOKIE, [], $_REQUEST],
						Adapter::caller($_SERVER, $_GET, $_POST, is_user_logged_in(), false), '203.0.113.9', 'wp-json');
					
					return [(int)($verdict?->rule['id'] ?? 0), $verdict?->isBlock()];
				})(),
				// a page from plugins_loaded to its end: judged, then PHP's shutdown, where a vouch the page found due is written
				'load' => (static function() use ($adapter): null
				{
					$adapter->judge();
					$adapter->settleVouch();
					
					return null;
				})(),
				// the page judged and still being served: its shutdown has not run
				'judged' => $adapter->judge(),
				'settle' => $adapter->settleVouch(),
				'vouched' => (static function() use ($store, $adapter): array
				{
					$vouched = array_column($store->read()['vouched'] ?? [], 'who');
					$who = $adapter->who($_SERVER, $_COOKIE);
					
					return [count($vouched), $who !== null && in_array(hash('sha256', $who), $vouched, true)];
				})(),
				'shown' => (static function() use ($adapter): array
				{
					$shown = $adapter->offersShown($_SERVER, $_COOKIE);
					
					return [$shown['answer'], array_map(static fn(array $offer): array => [$offer['rule'], $offer['own'], $offer['site']], $shown['offers'])];
				})(),
				'answering' => (Adapter::answering(Adapter::caller($_SERVER, $_GET, $_POST, is_user_logged_in(), false))['can'])($step['capability']),
				'notice' => (static function() use ($adapter): string
				{
					ob_start();
					$adapter->offersNotice();
					
					return (string)ob_get_clean();
				})(),
				'settings' => (static function() use ($config, $sender): string
				{
					$settings = new Settings($config, $sender, __FILE__, (new ReflectionClass(ScanRunner::class))->newInstanceWithoutConstructor());
					ob_start();
					(new ReflectionMethod($settings, 'renderShieldOffers'))->invoke($settings);
					
					return (string)ob_get_clean();
				})(),
				// the whole settings page, its scan section either a pass in progress or none
				'page' => (static function() use ($step): string
				{
					// connected, so the test form shows too
					$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://console.invalid', 'api_key' => 'stage-key'];
					$GLOBALS['wp']['options'][ScanRunner::OPTION] = $step['scan'] ?? null;
					$config = new Config();
					$settings = new Settings($config, new Sender($config), __FILE__, new ScanRunner($config, new Scan($config)));
					$settings->register();
					ob_start();
					$settings->renderPage();
					
					return (string)ob_get_clean();
				})(),
				// a settings form posted to its handler: the test error, CONNECT, Scan now (the scan's lock held, so it walks nothing; with
				// `scan`, the lock free and the scan's option as given)
				'post' => (static function() use ($step): void
				{
					$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://console.invalid', 'api_key' => 'stage-key'];
					$GLOBALS['wp']['options'][ScanRunner::LOCK] = time();
					if(array_key_exists('scan', $step))
					{
						unset($GLOBALS['wp']['options'][ScanRunner::LOCK]);
						$GLOBALS['wp']['options'][ScanRunner::OPTION] = $step['scan'];
					}
					$config = new Config();
					$runner = new ScanRunner($config, new Scan($config));
					$settings = new Settings($config, new Sender($config), __FILE__, $runner);
					match($step['form'])
					{
						'test' => $settings->handleTest(),
						'connect' => (new Connect($config, new Sender($config), $settings))->handleStart(),
						'scan' => $runner->handleManual(),
					};
				})(),
				// the scan's option as the steps before left it
				'scanned' => $GLOBALS['wp']['options'][ScanRunner::OPTION] ?? null,
				// the settings page's Shield coverage row
				'coverage' => (static function() use ($config, $sender, $dir): string
				{
					// the stub's directory under the stage's own wp-content, where nothing before WordPress runs
					defined('WP_CONTENT_DIR') || define('WP_CONTENT_DIR', $dir . DIRECTORY_SEPARATOR . 'wp-content');
					$settings = new Settings($config, $sender, __FILE__, (new ReflectionClass(ScanRunner::class))->newInstanceWithoutConstructor());
					ob_start();
					(new ReflectionMethod($settings, 'prependStatusRow'))->invoke($settings);
					
					return (string)ob_get_clean();
				})(),
				'confirm' => $adapter->confirmOffer($step['step'], $_SERVER, $_POST, $_COOKIE),
				'handle' => $step['step'] ? $adapter->handleStepBack() : $adapter->handleDismiss(),
				'decide' => (static function() use ($store, $seal, $payload, $platforms, $step, $given): bool
				{
					$record = $store->read();
					$rules = [];
					foreach($given['rules'] as $rule)
					{
						if($rule['id'] === $step['rule'])
						{
							$rule['trial']['at'] = $step['at'];
						}
						$rules[] = $rule;
					}
					$fresh = Ruleset::fromPayload($payload($rules), time(), platforms: $platforms)->toRecord($seal);
					// the offers and the vouches as the record kept them: only the ones that still hold show
					$fresh['offers'] = $record['offers'];
					$fresh['vouched'] = $record['vouched'] ?? [];
					$fresh['seal'] = Ruleset::seal($fresh, $seal);
					
					return $store->write($fresh);
				})(),
				'state' => (static function() use ($store): array
				{
					$record = $store->read();
					
					return ['stepped' => array_column($record['stepped'] ?? [], 'rule'), 'offers' => array_column($record['offers'] ?? [], 'rule')];
				})(),
				'kept' => get_site_option(Adapter::STEPPED, []),
				'autoloaded' => wp_load_alloptions()[Adapter::STEPPED] ?? null,
				'who' => $adapter->who($_SERVER, $_COOKIE),
				'prove' => $adapter->proveBrowser((string)$adapter->who($_SERVER, $_COOKIE), $_COOKIE),
				'cookies_set' => array_values(array_filter(array_map(static fn(string $header): string => preg_match('~^Set-Cookie: ([^=]+)=~i', $header, $match) === 1
					? $match[1] : '', headers_list()))),
				'signout' => $adapter->signedOut(),
				// the record's lock taken as another process takes it, held to the stage's end
				'hold' => (static function() use ($dir): bool
				{
					$GLOBALS['stage']['lock'] = fopen(Prepend::rules($dir) . '.lock', 'c');
					
					return flock($GLOBALS['stage']['lock'], LOCK_EX | LOCK_NB);
				})(),
				'release' => flock($GLOBALS['stage']['lock'], LOCK_UN),
				// the session the cookie names ended as WordPress ends one: its token gone from the user's meta
				// the store of this request not taking session `cookie`'s vouch, as one that cannot write it (Store::vouchFailed())
				'unvouchable' => $store->vouchFailed($keyOf($step['cookie']), time()),
				'end' => (static function() use ($given, $tokenOf, $step): void
				{
					unset($GLOBALS['wp']['user_meta'][$given['owners'][$step['cookie']]]['session_tokens'][hash('sha256', $tokenOf($step['cookie']))]);
				})(),
				// the sessions' tokens gone from their users' meta, then updated_user_meta or deleted_user_meta as core fires them
				'destroy' => (static function() use ($adapter, $given, $tokenOf, $step): void
				{
					foreach($step['cookies'] ?? [] as $cookie)
					{
						unset($GLOBALS['wp']['user_meta'][$given['owners'][$cookie]]['session_tokens'][hash('sha256', $tokenOf($cookie))]);
					}
					$adapter->sessionsChanged(1, $step['user'], $step['key'] ?? 'session_tokens');
				})(),
				// the account deleted, then the hook WordPress fires after
				'gone' => (static function() use ($adapter, $step): void
				{
					$GLOBALS['wp']['users'] = array_filter($GLOBALS['wp']['users'], static fn(array $account): bool => $account[0] !== $step['user']);
					$adapter->userGone($step['user']);
				})(),
				// the account given the capabilities `caps`, then the hook WordPress fires after
				'role' => (static function() use ($adapter, $step): void
				{
					foreach($GLOBALS['wp']['users'] as $login => $account)
					{
						$GLOBALS['wp']['users'][$login][2] = $account[0] === $step['user'] ? $step['caps'] : $account[2];
					}
					$adapter->roleChanged($step['user']);
				})(),
				'sessions' => array_values(array_column((array)get_site_option(Adapter::SESSIONS, []), 'user')),
				'reads' => $GLOBALS['wp']['reads'][Adapter::SESSIONS] ?? 0,
				'noted' => array_values(array_column($inside(static fn(): array => Adapter::sessions($start + $step['at'])), 'user')),
				'remember' => (static function() use ($inside, $keyOf, $tokenOf, $start, $step): bool
				{
					$writes = $GLOBALS['wp']['writes'][Adapter::SESSIONS] ?? 0;
					$inside(static fn(): mixed => Adapter::rememberSession($keyOf($step['cookie']), $step['user'], $tokenOf($step['cookie']), $start + $step['at']));
					
					return ($GLOBALS['wp']['writes'][Adapter::SESSIONS] ?? 0) > $writes;
				})(),
			};
		}
		catch(StageEnded $ended)
		{
			$results[] = [$ended->how, $ended->where];
		}
	}
	echo json_encode(['results' => $results, 'checked' => $GLOBALS['stage']['checked'], 'reports' => $GLOBALS['stage']['reports'],
		'died' => $GLOBALS['stage']['died'], 'writes' => $GLOBALS['wp']['writes'] ?? [], 'reads' => $GLOBALS['wp']['reads'] ?? []]);
	// what the end of the request left, once the shutdown functions registered before this one ran (the adapter's settleVouch())
	register_shutdown_function(static function() use ($store, $dir): void
	{
		file_put_contents($dir . DIRECTORY_SEPARATOR . 'after.json', (string)json_encode(['vouched' => count($store->read()['vouched'] ?? [])]));
	});
}

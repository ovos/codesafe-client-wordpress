<?php
declare(strict_types=1);

/**
 * The Shield's offers in a process of their own, as WordPress's admin runs
 * them: a refusal that keeps one, the admin notice that shows it, the
 * settings page's section, and admin-post.php's two buttons — under
 * php-cgi, or the CLI where the test says so. It defines LOGGED_IN_COOKIE,
 * and the escaping and nonce functions, which the harness's one process
 * must never see. OVOS_OFFER_STAGE carries a JSON of the scratch directory,
 * the rules, the offers to seed (`seed`: rule, the login cookie's value,
 * its age in seconds, path) and the steps, each one `op` with its request:
 *
 * - `prepend`: the layer before WordPress, or the must-use stage
 *   (`wordpress`), judges the request: the rule and whether it refused;
 * - `judge`: the adapter judges it at plugins_loaded: the same, a refusal
 *   as wp_die() ends the request;
 * - `offers`: the rules offersHere() lists for the request's user;
 * - `notice`: what admin_notices prints; `settings`: the settings page's
 *   offers section;
 * - `confirm`: confirmOffer() for the button `step` names, its form posted
 *   with the nonce `nonce` names ([action, rule, at] made by WordPress for
 *   that action, or the literal value): its outcome, or how it ended;
 * - `handle`: the button's admin-post handler: where it redirects;
 * - `decide`: codesafe serves rule `rule` under decision `at` now, the
 *   offers kept;
 * - `state`: the rules stepped back in the record, and its offers' rules;
 * - `who`: the adapter's token for the request's browser session.
 *
 * Each step's `wp` is merged into the shim's state; `auth_cookie` is what
 * WordPress's sign-in left in $wp_rest_auth_cookie (null: unset);
 * `token_user` a user another plugin signs in by a token; `define` the
 * constants the request has (XMLRPC_REQUEST). Under tests/files/, so the
 * runner never takes it for a test.
 */

namespace
{
	use Tests\Files\StageEnded;
	
	function esc_html(
		mixed $text,
	): string
	{
		return htmlspecialchars((string)$text, ENT_QUOTES, 'UTF-8');
	}
	
	function esc_attr(
		mixed $text,
	): string
	{
		return htmlspecialchars((string)$text, ENT_QUOTES, 'UTF-8');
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
	
	function admin_url(
		string $path = '',
	): string
	{
		return 'https://site.example/wp-admin/' . $path;
	}
	
	// WordPress's nonce for the current user and the action; wp_verify_nonce() takes it for that action from now on
	function wp_create_nonce(
		string|int $action = -1,
	): string
	{
		$nonce = substr(md5('stage|' . $action . '|' . get_current_user_id()), 0, 10);
		$GLOBALS['wp']['nonces'][$action] = $nonce;
		
		return $nonce;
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
	
	// WordPress ends a request whose nonce does not hold (wp_nonce_ays()), as wp_die() does
	function check_admin_referer(
		string|int $action = -1,
		string $query_arg = '_wpnonce',
	): int
	{
		$GLOBALS['stage']['checked'][] = $action;
		$result = isset($_REQUEST[$query_arg]) ? wp_verify_nonce($_REQUEST[$query_arg], $action) : false;
		if($result === false)
		{
			throw new StageEnded('nonce');
		}
		
		return $result;
	}
	
	function wp_die(
		mixed $message = '',
		mixed $title = '',
		mixed $args = [],
	): void
	{
		throw new StageEnded('died', (string)(is_array($args) ? ($args['response'] ?? '') : ''));
	}
	
	function wp_get_referer(): string|false
	{
		return $_SERVER['HTTP_REFERER'] ?? false;
	}
	
	function add_query_arg(
		string $key,
		mixed $value,
		string $url,
	): string
	{
		return $url . (str_contains($url, '?') ? '&' : '?') . rawurlencode($key) . '=' . rawurlencode((string)$value);
	}
	
	function wp_safe_redirect(
		string $location,
		int $status = 302,
	): bool
	{
		throw new StageEnded('redirect', $location);
	}
	
	// the network's site a path is under, by the longest of the test's path prefixes (`site_paths`)
	function get_site_by_path(
		string $domain,
		string $path,
	): object|false
	{
		$found = false;
		$longest = -1;
		foreach($GLOBALS['wp']['site_paths'] ?? [] as $prefix => $id)
		{
			if(str_starts_with($path, (string)$prefix) && strlen((string)$prefix) > $longest)
			{
				$found = (object)['blog_id' => (string)$id, 'domain' => $domain];
				$longest = strlen((string)$prefix);
			}
		}
		
		return $found;
	}
}

namespace Tests\Files
{
	use Ovos\Codesafe\Config;
	use Ovos\Codesafe\ScanRunner;
	use Ovos\Codesafe\Sender;
	use Ovos\Codesafe\Settings;
	use Ovos\Codesafe\Shield\Adapter;
	use Ovos\Codesafe\Shield\Kernel;
	use Ovos\Codesafe\Shield\Prepend;
	use Ovos\Codesafe\Shield\Ruleset;
	use Ovos\Codesafe\Shield\Store;
	use Ovos\Codesafe\Shield\Wordpress;
	use ReflectionClass;
	use ReflectionMethod;
	use RuntimeException;
	
	use function array_column;
	use function array_key_exists;
	use function array_replace;
	use function define;
	use function defined;
	use function dirname;
	use function getenv;
	use function hash;
	use function is_array;
	use function is_file;
	use function is_user_logged_in;
	use function json_decode;
	use function json_encode;
	use function ob_get_clean;
	use function ob_start;
	use function spl_autoload_register;
	use function str_replace;
	use function str_starts_with;
	use function substr;
	use function time;
	use function wp_create_nonce;
	
	use const DIRECTORY_SEPARATOR;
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
	
	/** the nonce WordPress makes for an offer's button: its action, the rule and the decision */
	function wp_nonce_for(
		string $action,
		int $rule,
		int $at,
	): string
	{
		return wp_create_nonce(Adapter::offerNonce($action, $rule, $at));
	}
	
	$given = json_decode((string)getenv('OVOS_OFFER_STAGE'), true);
	$src = dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR;
	spl_autoload_register(static function(string $class) use ($src): void
	{
		$file = $src . str_replace('\\', '/', substr($class, 14)) . '.php';
		if(str_starts_with($class, 'Ovos\\Codesafe\\') && is_file($file))
		{
			require $file;
		}
	});
	require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
	require $src . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel.php';
	require_once $src . 'Shield' . DIRECTORY_SEPARATOR . 'Wordpress.php';
	
	$GLOBALS['stage'] = ['checked' => [], 'reports' => []];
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
		
		public function shieldDetect(): bool
		{
			return true;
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
	// offers as the kernel keeps them, each written at its own second, oldest first
	foreach($given['seed'] ?? [] as $offer)
	{
		$who = (string)Prepend::whoOf([LOGGED_IN_COOKIE => $offer['cookie']], $base, $seal, [LOGGED_IN_COOKIE]);
		$rule = $ruleset->ruleOf($offer['rule']);
		$at = time() - $offer['age'];
		$ruleset = $ruleset->withOffer(['rule' => $offer['rule'], 'at' => (int)Ruleset::trialOf($rule)['at'], 'who' => hash('sha256', $who), 'method' => 'GET',
			'path' => $offer['path'] ?? '/', 'ts' => $at], $at);
	}
	$store->write($ruleset->toRecord($seal));
	$kernel = new Kernel('https://console.invalid', 'stage-key', $store, static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''],
		static function(string $kind, string $message, array $extra): void
		{
			$GLOBALS['stage']['reports'][] = [$kind, $extra['rule'] ?? 0];
		}, platforms: $platforms, sealKey: $seal);
	$adapter = new Adapter($config, $sender, $kernel);
	// each step's request from the process's own: no header of an earlier step stays
	$process = $_SERVER;
	$results = [];
	foreach($given['steps'] as $step)
	{
		$GLOBALS['wp'] = array_replace($GLOBALS['wp'], $step['wp'] ?? []);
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
			$_POST['_wpnonce'] = is_array($step['nonce']) ? wp_nonce_for(...$step['nonce']) : $step['nonce'];
		}
		$_REQUEST = $_GET + $_POST;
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
				'offers' => array_column($adapter->offersHere($_SERVER, $_COOKIE), 'rule'),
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
					// the offers as the record kept them: only the ones that still hold show
					$fresh['offers'] = $record['offers'];
					$fresh['seal'] = Ruleset::seal($fresh, $seal);
					
					return $store->write($fresh);
				})(),
				'state' => (static function() use ($store): array
				{
					$record = $store->read();
					
					return ['stepped' => array_column($record['stepped'] ?? [], 'rule'), 'offers' => array_column($record['offers'] ?? [], 'rule')];
				})(),
				'who' => $adapter->who($_SERVER, $_COOKIE),
			};
		}
		catch(StageEnded $ended)
		{
			$results[] = [$ended->how, $ended->where];
		}
	}
	echo json_encode(['results' => $results, 'checked' => $GLOBALS['stage']['checked'], 'reports' => $GLOBALS['stage']['reports']]);
}

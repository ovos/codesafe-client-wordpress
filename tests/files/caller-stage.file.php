<?php
declare(strict_types=1);

/**
 * An XML-RPC call to the Shield adapter in a process of its own, under
 * php-cgi, its body on stdin as WordPress reads it: xmlrpc.php defines
 * XMLRPC_REQUEST, which the harness's one process must never see, and
 * judge() does nothing on the CLI. OVOS_CALLER_STAGE carries a JSON of the
 * scratch directory, the mode, the rules and the threat section:
 *
 * - `door`: judge() at plugins_loaded, then, unless it refused, set_current_user
 *   for no one where `zero` says so, the user a method's login signs in
 *   (`user`: its capabilities) through set_current_user, and xmlrpc_call;
 * - `guard`: judge(), then the methods guardMethods() hands the server: a
 *   plugin's own (a function's name, an object's method), core's (`this:`
 *   strings) and what IXR_Server would not call; then cw.nologin, the
 *   method the call names, as IXR_Server calls it.
 *
 * `kernel`, where given, is a released kernel's file (the test took it from
 * git), loaded first as another plugin's copy would be; `rest` runs the
 * request as a REST one, with no XMLRPC_REQUEST.
 *
 * wp_die() prints what the stage saw and ends the process, as it ends a
 * request; status_header() is recorded. Under tests/files/, so the runner
 * never takes it for a test.
 */

namespace
{
	// WordPress's own wp_die() ends the request; the XML-RPC handler sets no status where the server is not built yet
	function wp_die(
		mixed $message = '',
		mixed $title = '',
		mixed $args = [],
	): void
	{
		$GLOBALS['stage']['died'] = $args['response'] ?? null;
		$GLOBALS['stage']['hooks'] = array_map(static fn(array $hook): string => $hook[0], $GLOBALS['wp']['hooked']);
		echo json_encode($GLOBALS['stage']);
		exit;
	}
	
	function status_header(
		int $code,
	): void
	{
		$GLOBALS['stage']['status'][] = $code;
	}
	
	function esc_html__(
		string $text,
		string $domain = 'default',
	): string
	{
		return $text;
	}
	
	// a plugin's own XML-RPC method, as cw.nologin is one: it says that it ran
	function stage_plugin_method(
		mixed $arguments,
	): string
	{
		$GLOBALS['stage']['ran'][] = 'cw.nologin';
		
		return 'ran';
	}
}

namespace Tests\Files
{
	use Ovos\Codesafe\Config;
	use Ovos\Codesafe\Sender;
	use Ovos\Codesafe\Shield\Adapter;
	use Ovos\Codesafe\Shield\Kernel;
	use Ovos\Codesafe\Shield\Ruleset;
	use Ovos\Codesafe\Shield\Store;
	use Ovos\Codesafe\Shield\Wordpress;
	
	use function array_map;
	use function call_user_func;
	use function class_exists;
	use function define;
	use function dirname;
	use function getenv;
	use function getmypid;
	use function is_callable;
	use function is_file;
	use function json_decode;
	use function json_encode;
	use function spl_autoload_register;
	use function str_replace;
	use function str_starts_with;
	use function substr;
	use function time;
	
	use const DIRECTORY_SEPARATOR;
	
	$given = json_decode((string)getenv('OVOS_CALLER_STAGE'), true);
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
	// a released kernel first, where given: the plugin's own then stays unloaded, as the adapter's guarded require leaves it
	if(isset($given['kernel']))
	{
		require $given['kernel'];
	}
	if(class_exists(Kernel::class, false) === false)
	{
		require $src . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel.php';
	}
	require_once $src . 'Shield' . DIRECTORY_SEPARATOR . 'Wordpress.php';
	
	// what the stage saw: the statuses set, the refusal's status, the reports, the hooks, what ran
	$GLOBALS['stage'] = ['status' => [], 'died' => null, 'reports' => [], 'hooks' => [], 'ran' => []];
	
	// xmlrpc.php's own constant, unless the stage runs a REST request (`rest`)
	if(($given['rest'] ?? false) !== true)
	{
		define('XMLRPC_REQUEST', true);
	}
	define('CODESAFE_STORE_DIR', $given['dir']);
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
	$platforms = [new Wordpress()];
	$store = new Store($given['dir'] . DIRECTORY_SEPARATOR . 'shield-caller-' . getmypid() . '.json', '');
	$store->write(Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'stage', 'rules' => $given['rules']]
		+ (isset($given['threats']) ? ['threats' => $given['threats']] : []), time(), platforms: $platforms)->toRecord(Kernel::sealKey('stage-key')));
	$kernel = new Kernel('https://console.invalid', 'stage-key', $store, static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''],
		static function(string $kind, string $message, array $extra): void
		{
			$GLOBALS['stage']['reports'][] = [$kind, $extra['rule'] ?? 0, $extra['authed'] ?? null];
		}, platforms: $platforms, sealKey: Kernel::sealKey('stage-key'));
	$adapter = new Adapter($config, $sender, $kernel);
	$adapter->judge();
	if($given['mode'] === 'door')
	{
		// a user set to no one first (`zero`): set_current_user fires for user 0 too
		if(($given['zero'] ?? false) === true)
		{
			$adapter->judgeSignedIn();
		}
		// a method's login signs its user in: wp_set_current_user() fires set_current_user, then the method fires xmlrpc_call
		if(isset($given['user']))
		{
			$GLOBALS['wp']['logged_in'] = true;
			$GLOBALS['wp']['user_id'] = 7;
			$GLOBALS['wp']['current_caps'] = $given['user'];
			$adapter->judgeSignedIn();
		}
		$adapter->judgeAgain('wp.setOptions');
	}
	elseif($given['mode'] === 'guard')
	{
		$object = new class
		{
			public function method(
				mixed $arguments,
			): string
			{
				$GLOBALS['stage']['ran'][] = 'object';
				
				return 'ran';
			}
		};
		$methods = $adapter->guardMethods(['wp.getOptions' => 'this:wp_getOptions', 'cw.nologin' => 'stage_plugin_method', 'cw.object' => [$object, 'method'],
			'cw.missing' => 'no_such_function', 'cw.static' => 'Tests\Files\Nothing::method']);
		$GLOBALS['stage']['kept'] = [$methods['wp.getOptions'], $methods['cw.missing'], $methods['cw.static']];
		$GLOBALS['stage']['guarded'] = [is_callable($methods['cw.nologin']) && $methods['cw.nologin'] !== 'stage_plugin_method',
			is_callable($methods['cw.object']) && $methods['cw.object'] !== [$object, 'method']];
		// the method the call names, as IXR_Server::call() runs it: with the call's one argument
		$GLOBALS['stage']['answers'] = [call_user_func($methods['cw.nologin'], $given['arguments'] ?? [])];
	}
	$adapter->settleHeld();
	$GLOBALS['stage']['hooks'] = array_map(static fn(array $hook): string => $hook[0], $GLOBALS['wp']['hooked']);
	echo json_encode($GLOBALS['stage']);
}

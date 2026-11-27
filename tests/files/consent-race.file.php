<?php
declare(strict_types=1);

/**
 * One process of a race over the consent's lock, run by tests/Lifecycle.php,
 * tests/ShieldStore.php and tests/files/adapter-stage.file.php.
 * OVOS_CONSENT_RACE carries a JSON of the store directory, the must-use
 * directory, the role and its settings:
 *
 * - `holder`: takes the consent's lock, makes the `ready` file, holds the
 *   lock `hold_ms`, then, before it lets go, writes the consent with its
 *   boxes on where `consent` is true and the must-use file where `write_mu`
 *   is: a request that checked the database before WordPress saved and is
 *   in the middle of its write;
 * - `request`: until the `stop` file appears, one request after another
 *   that loaded the plugin as active before a deactivation was saved: each
 *   syncs the must-use file and the consent as Adapter::syncPrepend() does,
 *   then names a login cookie as the writer at init does; the database it
 *   asks is the `db` file (`{"active": true}` while the plugin is listed);
 * - `deactivation`: waits `delay_ms`, runs the deactivation hook
 *   (Lifecycle::deactivate()), waits `save_ms` while WordPress still lists
 *   the plugin, writes `db` as WordPress saves its active plugins, then
 *   runs the end of that request the hook registered at shutdown; says
 *   whether the consent was on again just before the save.
 *
 * Every process waits for the barrier file before it starts. Prints what it
 * did as JSON. Under tests/files/, so the runner never takes it for a test.
 */

namespace Tests\Files;

use Ovos\Codesafe\Lifecycle;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Prepend;
use ReflectionProperty;

use function define;
use function dirname;
use function fclose;
use function file_get_contents;
use function file_put_contents;
use function flock;
use function fopen;
use function getenv;
use function implode;
use function is_file;
use function json_decode;
use function json_encode;
use function microtime;
use function mt_rand;
use function serialize;
use function spl_autoload_register;
use function str_replace;
use function str_repeat;
use function str_starts_with;
use function substr;
use function time;
use function touch;
use function usleep;
use function var_export;

use const DIRECTORY_SEPARATOR;
use const LOCK_EX;
use const LOCK_UN;

$given = json_decode((string)getenv('OVOS_CONSENT_RACE'), true);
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
require __DIR__ . DIRECTORY_SEPARATOR . 'object-cache.file.php';
define('WPMU_PLUGIN_DIR', (string)$given['mu']);
$dir = (string)$given['dir'];
$own = 'ovos-codesafe/ovos-codesafe.php';
// the database as WordPress keeps the active plugins: the `db` file says whether the plugin is listed
$GLOBALS['wpdb'] = new class($dir, $own)
{
	public string $options = 'wp_options';
	
	public string $sitemeta = 'wp_sitemeta';
	
	public int $siteid = 1;
	
	public string $last_error = '';
	
	public function __construct(
		protected string $dir,
		protected string $own,
	)
	{
	}
	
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
		$db = json_decode((string)@file_get_contents($this->dir . DIRECTORY_SEPARATOR . 'db'), true);
		
		return serialize(($db['active'] ?? true) === true ? [$this->own] : []);
	}
};
$on = ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => 'ovos:codesafe:shield:race:', 'root' => '', 'seal' => str_repeat('a', 64)];
for($waited = 0; is_file($dir . DIRECTORY_SEPARATOR . 'barrier') === false && $waited < 60000; $waited++)
{
	usleep(1000);
}
$seen = [];
switch($given['role'])
{
	case 'holder':
		$lock = fopen($dir . DIRECTORY_SEPARATOR . Prepend::CONSENT_LOCK, 'c');
		flock($lock, LOCK_EX);
		touch($dir . DIRECTORY_SEPARATOR . 'ready');
		usleep((int)$given['hold_ms'] * 1000);
		if(($given['consent'] ?? false) === true)
		{
			Prepend::write($dir . DIRECTORY_SEPARATOR . Prepend::CONSENT, ['detect' => true, 'enforce' => true] + (Prepend::consent($dir) ?? $on) + ['written_at' => time()]);
		}
		if(($given['write_mu'] ?? false) === true)
		{
			file_put_contents($given['mu'] . DIRECTORY_SEPARATOR . Prepend::MU_PLUGIN, Prepend::muPluginText(Prepend::source(), var_export($dir, true)));
		}
		$seen['released'] = microtime(true);
		flock($lock, LOCK_UN);
		fclose($lock);
		
		break;
	case 'request':
		$rounds = 0;
		$writes = 0;
		while(is_file($dir . DIRECTORY_SEPARATOR . 'stop') === false)
		{
			// each round a request of its own: its waits and its loaded lists start over
			(new ReflectionProperty(Prepend::class, 'consentWaitedMs'))->setValue(null, 0.0);
			(new ReflectionProperty(Adapter::class, 'loaded'))->setValue(null, null);
			$GLOBALS['wp']['cache'] = ['options' => ['alloptions' => ['active_plugins' => serialize([$own])]]];
			$stale = Adapter::stale(...);
			Prepend::ensureMuPlugin($dir, (string)$given['mu'], $stale);
			$synced = Prepend::writeConsent($dir, $on, $stale);
			$named = Prepend::writeLoginCookie($dir, 'wordpress_logged_in_race' . mt_rand(0, 2));
			$writes+= (int)($synced || $named);
			$rounds++;
			usleep(mt_rand(0, 2000));
		}
		$seen = ['rounds' => $rounds, 'writes' => $writes];
		
		break;
	case 'deactivation':
		usleep((int)$given['delay_ms'] * 1000);
		$started = microtime(true);
		Lifecycle::deactivate(true, null, $dir);
		usleep((int)$given['save_ms'] * 1000);
		// whether a request switched the layers on again between the hook and the save
		$seen['on_before_save'] = (Prepend::consent($dir)['detect'] ?? false) === true;
		file_put_contents($dir . DIRECTORY_SEPARATOR . 'db', (string)json_encode(['active' => false]));
		$saved = microtime(true);
		foreach($GLOBALS['wp']['hooked'] as [$hook, $callback])
		{
			if($hook === 'shutdown')
			{
				$callback();
			}
		}
		$seen+= ['hook_ms' => (int)(($saved - $started) * 1000), 'end_ms' => (int)((microtime(true) - $saved) * 1000)];
		
		break;
}
echo json_encode($seen);

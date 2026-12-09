<?php
declare(strict_types=1);

/**
 * One request the Shield's adapter holds, in a process of its own: a
 * refusal ends the request as WordPress's page ends it, which the
 * harness's one process must not see. OVOS_HOLD_STAGE carries a JSON of
 * the scratch directory (`dir`), the ruleset's limits section (`limits`),
 * what codesafe answers the question with (`verdict`, with the HTTP status
 * `status`, 200 where not given) and where the request is settled
 * (`entry`):
 *
 * - `judge`: judgeRequest() for a caller WordPress knows;
 * - `tally`: tallyRequest(), as beside a layer that judged before;
 * - `shutdown`: judgeRequest() for a caller WordPress never settles, then
 *   settleHeld() as the shutdown runs it.
 *
 * Printed once the process ends: the status a refusal ended the request
 * with ('' for none), how often codesafe was asked, the states the kernel reported, whether the site's code ran after
 * the adapter, and whether a witness watches the request; under a web SAPI
 * also the rule the refusal's header names (null for no header).
 *
 * Under tests/files/, so the runner never takes it for a test.
 */

namespace Tests\Files;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Hold;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Witness;
use Ovos\Codesafe\Shield\Wordpress;

use function class_exists;
use function dirname;
use function getenv;
use function getmypid;
use function headers_list;
use function ini_set;
use function is_array;
use function is_file;
use function json_decode;
use function json_encode;
use function register_shutdown_function;
use function spl_autoload_register;
use function str_replace;
use function str_starts_with;
use function stripos;
use function substr;
use function time;
use function trim;
use function uniqid;

use const DIRECTORY_SEPARATOR;
use const PHP_SAPI;

$given = json_decode((string)getenv('OVOS_HOLD_STAGE'), true);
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
require __DIR__ . DIRECTORY_SEPARATOR . 'wp-die.file.php';
// the kernel is one file: its Store, Ruleset and Hold have none of their own to autoload
class_exists(Kernel::class);

const STAGE_KEY = 'stage-key';

$answer = ['asked' => 0, 'states' => [], 'kinds' => [], 'ran' => false, 'watched' => false];
// the answer once the request ended, by a refusal or by itself
register_shutdown_function(static function() use (&$answer): void
{
	// asked once the request ended: a refused request must not be watched either
	foreach($GLOBALS['wp']['hooked'] as [, $callback])
	{
		$answer['watched'] = $answer['watched'] || (is_array($callback) && $callback[0] instanceof Witness);
	}
	// what the plugin's own shutdown handlers raise after this one is not the stage's
	ini_set('display_errors', '0');
	$answer+= ['refused' => $GLOBALS['stage_refused'] ?? ''];
	// the command line keeps no headers: only a web SAPI can say which rule the refusal named
	if(PHP_SAPI !== 'cli')
	{
		$answer['rule'] = null;
		foreach(headers_list() as $line)
		{
			if(stripos($line, 'X-Shield-Rule:') === 0)
			{
				$answer['rule'] = trim(substr($line, 14));
			}
		}
	}
	echo json_encode($answer);
});

$file = $given['dir'] . DIRECTORY_SEPARATOR . 'shield-hold-' . getmypid() . '.json';
$store = new Store($file, 'shield-hold-' . uniqid());
$payload = ['contract' => 1, 'dialect' => 're2-2026', 'project' => 'stage', 'rules' => []];
$payload+= ($given['limits'] ?? []) === [] ? [] : ['limits' => $given['limits']];
$ruleset = Ruleset::fromPayload($payload, time(), platforms: [new Wordpress]);
$store->write($ruleset->toRecord(Kernel::sealKey(STAGE_KEY)));
$kernel = new Kernel(
	'https://codesafe.invalid',
	STAGE_KEY,
	$store,
	static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''],
	static function(string $kind, string $message, array $extra) use (&$answer): void
	{
		$answer['kinds'][] = $kind;
		if($kind === Hold::KIND)
		{
			$answer['states'][] = $extra['state'] ?? '';
		}
	},
	platforms: [new Wordpress],
	ask: static function(string $url, array $headers, string $body) use (&$answer, $given): array
	{
		$answer['asked']++;
		$verdict = (string)($given['verdict'] ?? Hold::REFUSE);
		$sig = Hold::sign(Hold::key(STAGE_KEY), $body, $verdict);
		
		$said = ['verdict' => $verdict, 'sig' => $sig];
		
		return ['status' => (int)($given['status'] ?? 200), 'body' => (string)json_encode($said)];
	},
);
$config = new class extends Config
{
	public function enabled(): bool
	{
		return true;
	}
	
	public function url(): string
	{
		return 'https://codesafe.invalid';
	}
	
	public function apiKey(): string
	{
		return STAGE_KEY;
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
$adapter = new Adapter($config, new Sender(new Config), $kernel);
$server = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/x', 'HTTP_USER_AGENT' => 'fx-hold/1.0',
	'REMOTE_ADDR' => '203.0.113.9',
	'HTTP_HOST' => 'site.test'];
$request = [$server, ['id' => "1' or '1'='1"], [], [], []];
$can = static fn(string $capability): bool => false;
$caller = ['authed' => false, 'user' => '', 'can' => $can, 'nonce' => null, 'known' => true];
if($given['entry'] === 'judge')
{
	$adapter->judgeRequest($request, $caller, '203.0.113.9', 'wp-json');
}
elseif($given['entry'] === 'tally')
{
	$adapter->tallyRequest($request, $caller, '203.0.113.9', 'wp-json');
}
else
{
	$adapter->judgeRequest($request, ['known' => false] + $caller, '203.0.113.9', 'wp-json');
	$adapter->settleHeld();
}
// here the site's own code would run
$answer['ran'] = true;

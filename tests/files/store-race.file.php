<?php
declare(strict_types=1);

/**
 * One process of a race over the store's files, run several at once by
 * tests/Prepend.php. OVOS_STORE_RACE carries a JSON of the store directory,
 * the role and how many rounds:
 *
 * - `writer`: rewrites the consent every round, its prefix flipping between
 *   two values as two host names did, the ruleset's name never given;
 * - `reader`: reads the consent and the ruleset's path every round, as the
 *   early layers and the adapter read them;
 * - `queuer`: queues one report a round, each named by the process and round;
 * - `drainer`: drains the queue every round, in batches of `limit` where given.
 *
 * Every process starts its rounds at `start` (microtime), so they overlap.
 * Prints what it saw as JSON. Under tests/files/, so the runner never takes
 * it for a test.
 */

namespace Tests\Files;

use Ovos\Codesafe\Shield\Prepend;
use ReflectionProperty;

use function array_keys;
use function dirname;
use function getenv;
use function getmypid;
use function json_decode;
use function json_encode;
use function microtime;
use function property_exists;
use function str_repeat;
use function usleep;

use const DIRECTORY_SEPARATOR;

require dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php';

$given = json_decode((string)getenv('OVOS_STORE_RACE'), true);
$dir = (string)$given['dir'];
$rounds = (int)$given['rounds'];
$seen = ['unreadable' => 0, 'rules' => [], 'paths' => [], 'handed' => []];
// the processes were started one after another: the rounds begin together
while(microtime(true) < (float)($given['start'] ?? 0))
{
	usleep(1000);
}
$consent = ['detect' => true, 'enforce' => true, 'kill' => false, 'root' => '', 'seal' => str_repeat('a', 64)];
for($round = 0; $round < $rounds; $round++)
{
	switch($given['role'])
	{
		case 'writer':
			// two host names' prefixes in turn: every round is a rewrite
			Prepend::writeConsent($dir, ['prefix' => 'ovos:codesafe:shield:' . ($round % 2) . ':'] + $consent);
			
			break;
		case 'reader':
			$read = Prepend::consent($dir);
			if($read === null)
			{
				$seen['unreadable']++;
			}
			else
			{
				$seen['rules'][$read['rules']] = true;
			}
			$seen['paths'][Prepend::rules($dir)] = true;
			
			break;
		case 'queuer':
			// each round is a request of its own: its one wait for the lock is its own too
			if(property_exists(Prepend::class, 'queueWaited'))
			{
				(new ReflectionProperty(Prepend::class, 'queueWaited'))->setValue(null, false);
			}
			Prepend::queue($dir, ['shield_block', 'report ' . getmypid() . ':' . $round, ['rule' => 7]], ['ip' => '203.0.113.9']);
			
			break;
		case 'drainer':
			Prepend::drain($dir, static function(string $kind, string $message) use (&$seen): void
			{
				$seen['handed'][] = $message;
			}, (int)($given['limit'] ?? 0));
			usleep(500);
			
			break;
	}
}
$seen['rules'] = array_keys($seen['rules']);
$seen['paths'] = array_keys($seen['paths']);
echo json_encode($seen);

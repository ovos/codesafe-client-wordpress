<?php
declare(strict_types=1);

/**
 * One process of a race over the store's files, run several at once by
 * tests/Prepend.php and tests/ShieldStore.php. OVOS_STORE_RACE carries a
 * JSON of the store directory, the role, how many rounds, the barrier file
 * and, where given, the Prepend.php to load (an older version's):
 *
 * - `writer`: rewrites the consent every round, its prefix flipping between
 *   two values as two host names did, the ruleset's name never given;
 *   `prefix` set, that one prefix every round, as one version writes it;
 *   the rounds that rewrote the file are kept;
 * - `reader`: reads the consent and the ruleset's path every round, as the
 *   early layers and the adapter read them, the last consent read kept;
 * - `host`: one site's request under one host name every round: the consent
 *   synced, then that host's login cookie name (`cookie`) written;
 * - `queuer`: queues one report a round, each named by the process and round;
 * - `drainer`: drains the queue every round, in batches of `limit` where given;
 * - `dier`: drains once and dies without a word, `at` `hand-on` at the first
 *   report it is handed, `post` once the drain returned, before any post.
 *
 * A writer and a host write a network's consent where `network_mu` names
 * its must-use directory, and a deactivation's mark where `off_at` gives
 * its time. Every process waits for the barrier file to
 * appear before its first round, so the rounds start together however
 * slowly the processes were started. Prints what it saw as JSON. Under
 * tests/files/, so the runner never takes it for a test.
 */

namespace Tests\Files;

use Ovos\Codesafe\Shield\Prepend;
use ReflectionProperty;

use function array_keys;
use function dirname;
use function getenv;
use function getmypid;
use function is_file;
use function json_decode;
use function json_encode;
use function property_exists;
use function str_repeat;
use function usleep;

use const DIRECTORY_SEPARATOR;

$given = json_decode((string)getenv('OVOS_STORE_RACE'), true);
require ($given['prepend'] ?? '') !== '' ? (string)$given['prepend']
	: dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php';
$dir = (string)$given['dir'];
$rounds = (int)$given['rounds'];
$seen = ['unreadable' => 0, 'rules' => [], 'paths' => [], 'handed' => [], 'rewrites' => []];
// the start barrier: the parent creates the file once every process runs; a minute at most if it never does
for($waited = 0; is_file((string)$given['barrier']) === false && $waited < 60000; $waited++)
{
	usleep(1000);
}
$consent = ['detect' => true, 'enforce' => true, 'kill' => false, 'root' => '', 'seal' => str_repeat('a', 64)]
	+ (isset($given['network_mu']) ? ['network_mu' => (string)$given['network_mu']] : [])
	+ (isset($given['off_at']) ? ['off_at' => (int)$given['off_at']] : []);
for($round = 0; $round < $rounds; $round++)
{
	switch($given['role'])
	{
		case 'writer':
			// two host names' prefixes in turn: every round is a rewrite
			if(Prepend::writeConsent($dir, ['prefix' => (string)($given['prefix'] ?? 'ovos:codesafe:shield:' . ($round % 2) . ':')] + $consent))
			{
				$seen['rewrites'][] = $round;
			}
			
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
				$seen['read'] = $read;
			}
			$seen['paths'][Prepend::rules($dir)] = true;
			
			break;
		case 'host':
			// the sync of every request, then init's word on this host's login cookie
			$synced = Prepend::writeConsent($dir, ['prefix' => 'ovos:codesafe:shield:site:'] + $consent);
			$named = Prepend::writeLoginCookie($dir, (string)$given['cookie']);
			if($synced || $named)
			{
				$seen['rewrites'][] = $round;
			}
			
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
		case 'dier':
			Prepend::drain($dir, static function(string $kind, string $message) use ($given): void
			{
				// killed between the claim's rename and its removal: no finally block runs after exit
				if($given['at'] === 'hand-on')
				{
					exit(9);
				}
			});
			// the drain returned and the claim is gone: killed before the Sender posts what it was handed
			exit(9);
	}
}
$seen['rules'] = array_keys($seen['rules']);
$seen['paths'] = array_keys($seen['paths']);
echo json_encode($seen);

<?php
declare(strict_types=1);

/**
 * One call into the store, run by tests/ShieldStore.php through php-cgi with
 * a function disabled. OVOS_STORE_CALL carries a JSON of the store directory,
 * the call and whether a host error handler throws on every warning:
 *
 * - `write-consent`: the consent written; prints whether, and the ruleset name it holds;
 * - `queue-drain`: one report queued, then the queue drained; prints what was handed on;
 * - `consent`: prints whether the consent reads.
 *
 * Prints `threw` where the call throws. Under tests/files/, so the runner
 * never takes it for a test.
 */

namespace Tests\Files;

use ErrorException;
use Ovos\Codesafe\Shield\Prepend;
use Throwable;

use function dirname;
use function getenv;
use function json_decode;
use function json_encode;
use function set_error_handler;
use function str_repeat;

use const DIRECTORY_SEPARATOR;

require dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php';

$given = json_decode((string)getenv('OVOS_STORE_CALL'), true);
$dir = (string)$given['dir'];
if(($given['throwing'] ?? false) === true)
{
	set_error_handler(static function(int $severity, string $message): bool
	{
		throw new ErrorException($message, 0, $severity);
	});
}
$consent = ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => '', 'seal' => str_repeat('a', 64)];
try
{
	switch($given['call'])
	{
		case 'write-consent':
			$written = Prepend::writeConsent($dir, $consent);
			echo json_encode(['written' => $written, 'rules' => Prepend::consent($dir)['rules'] ?? null]);
			
			break;
		case 'queue-drain':
			Prepend::queue($dir, ['shield_block', 'report one', ['rule' => 7]], ['ip' => '203.0.113.9']);
			$handed = [];
			Prepend::drain($dir, static function(string $kind, string $message) use (&$handed): void
			{
				$handed[] = $message;
			});
			echo json_encode(['handed' => $handed, 'left' => Prepend::drain($dir, static fn() => null)]);
			
			break;
		case 'consent':
			echo json_encode(['reads' => Prepend::consent($dir) !== null]);
			
			break;
	}
}
catch(Throwable)
{
	echo json_encode(['threw' => true]);
}

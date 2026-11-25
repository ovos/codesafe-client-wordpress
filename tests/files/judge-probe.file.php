<?php
declare(strict_types=1);

/**
 * What the early layer's judge reaches for this request, run through php-cgi
 * by tests/ShieldStore.php with a function disabled: `block`, `none`, or
 * `threw`. OVOS_STORE_DIR names the store. Under tests/files/, so the runner
 * never takes it for a test.
 */

namespace Tests\Files;

use Ovos\Codesafe\Shield\Prepend;
use Throwable;

use function dirname;
use function getenv;

use const DIRECTORY_SEPARATOR;

require dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php';

try
{
	$judged = Prepend::judge((string)getenv('OVOS_STORE_DIR'), $_SERVER);
	echo 'judge:' . ($judged !== null && $judged['verdict']->isBlock() ? 'block' : 'none');
}
catch(Throwable)
{
	echo 'judge:threw';
}

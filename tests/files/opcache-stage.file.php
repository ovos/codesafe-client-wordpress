<?php
declare(strict_types=1);

/**
 * A stub replaced while the opcode cache holds it, run by tests/ShieldStore.php
 * in a PHP of its own with the cache on for the command line and timestamps
 * never checked: the stub's answer before and after Prepend::replaceFile(),
 * and whether the cache was on, as JSON. OVOS_STORE_DIR names the directory.
 * Under tests/files/, so the runner never takes it for a test.
 */

namespace Tests\Files;

use Ovos\Codesafe\Shield\Prepend;

use function dirname;
use function file_put_contents;
use function function_exists;
use function getenv;
use function json_encode;
use function opcache_get_status;

use const DIRECTORY_SEPARATOR;

require dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php';

$stub = (string)getenv('OVOS_STORE_DIR') . DIRECTORY_SEPARATOR . Prepend::STUB;
file_put_contents($stub, "<?php\nreturn 'old';\n");
// compiled and kept by the cache
$before = include $stub;
Prepend::replaceFile($stub, "<?php\nreturn 'new';\n");
$after = include $stub;
$status = function_exists('opcache_get_status') ? opcache_get_status(false) : false;
echo json_encode(['before' => $before, 'after' => $after, 'cached' => ($status['opcache_enabled'] ?? false) === true]);

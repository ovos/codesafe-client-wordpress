<?php
declare(strict_types=1);

/**
 * One request whose PHP prepends a stub (auto_prepend_file, set by the
 * parent), run by tests/ShieldStore.php. argv[1] names a JSON order: the
 * mode, the file to write (`path`) and its new text (`text`). `held` and
 * `other` replace that file by Prepend::replaceFile(); `stuck` does the
 * same and keeps every rename over the file failing to the end; `inert`
 * removes the store the file lies in, as the uninstall does
 * (Lifecycle::removeStore()). A rename fails by the directory's rights,
 * given back once the rename was tried (every try in `stuck`), or on
 * Windows by an open file: PHP's own hold on the file it prepends, and in
 * `other` and `stuck` a handle of this script's. Prints the answer, how
 * long the first rename took in ms (the whole removal in `inert`), how
 * often one was asked for and the file's text right after, as JSON.
 *
 * Under tests/files/, so the runner never takes it for a test.
 */

namespace Tests\Files;

use Closure;
use Ovos\Codesafe\Lifecycle;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\PrependFiles;

use function chmod;
use function class_exists;
use function dirname;
use function fclose;
use function file_get_contents;
use function fopen;
use function hrtime;
use function ini_get;
use function is_file;
use function json_decode;
use function json_encode;
use function spl_autoload_register;
use function str_replace;
use function str_starts_with;
use function substr;

use const PHP_OS_FAMILY;

spl_autoload_register(static function(string $class): void
{
	$file = dirname(__DIR__, 2) . '/src/' . str_replace('\\', '/', substr($class, 14)) . '.php';
	if(str_starts_with($class, 'Ovos\\Codesafe\\') && is_file($file))
	{
		require $file;
	}
});

$order = json_decode((string)file_get_contents($argv[1]), true);
$mode = (string)$order['mode'];
$path = (string)$order['path'];
$dir = dirname($path);
$windows = PHP_OS_FAMILY === 'Windows';
$calls = 0;
$ms = null;
// Windows renames nothing over an open file: this script's own handle, kept to the end in `stuck`
$open = $windows && ($mode === 'other' || $mode === 'stuck') ? fopen($path, 'rb') : false;
$GLOBALS['ovosHeldOpen'] = $mode === 'stuck' ? $open : false;
$gate = static function(Closure $move) use ($mode, $dir, $windows, &$calls, &$ms): bool
{
	$calls++;
	// elsewhere the directory's rights fail the rename: the first one, or every one in `stuck`
	$closed = $windows === false && ($calls === 1 || $mode === 'stuck');
	if($closed)
	{
		chmod($dir, 0555);
	}
	$started = hrtime(true);
	try
	{
		return $move();
	}
	finally
	{
		$ms??= (hrtime(true) - $started) / 1e6;
		if($closed)
		{
			chmod($dir, 0755);
		}
	}
};
if($mode === 'inert')
{
	// the classes compiled first, so the time is the removal's own
	class_exists(Lifecycle::class);
	class_exists(PrependFiles::class);
	$started = hrtime(true);
	$answer = Lifecycle::removeStore($dir, (string)ini_get('auto_prepend_file'));
	$ms = (hrtime(true) - $started) / 1e6;
}
else
{
	$answer = Prepend::replaceFile($path, (string)$order['text'], $gate);
}
if($mode === 'other' && $open !== false)
{
	fclose($open);
}
echo json_encode(['answer' => $answer, 'ms' => $ms, 'calls' => $calls, 'now' => (string)@file_get_contents($path)]);

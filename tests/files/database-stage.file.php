<?php
declare(strict_types=1);

/**
 * The database detectors in a process of their own, where WP_PLUGIN_DIR can
 * be defined without reaching every other test. OVOS_DATABASE_STAGE carries
 * a JSON of the plugins directory and the options; the uninstall registry's
 * findings are printed as JSON.
 *
 * Under tests/files/, so the runner never takes it for a test.
 */

use Ovos\Codesafe\Database;

spl_autoload_register(static function(string $class): void
{
	$file = dirname(__DIR__, 2) . '/src/' . str_replace('\\', '/', substr($class, 14)) . '.php';
	if(str_starts_with($class, 'Ovos\\Codesafe\\') && is_file($file))
	{
		require $file;
	}
});

require __DIR__ . '/wordpress.file.php';

$given = json_decode((string)getenv('OVOS_DATABASE_STAGE'), true);
$GLOBALS['wp']['options'] = $given['options'];
define('WP_PLUGIN_DIR', $given['plugins']);

$database = new class extends Database
{
	public function uninstallFindings(): array
	{
		$stats = [];
		
		return $this->uninstallers($stats);
	}
};

echo json_encode($database->uninstallFindings());

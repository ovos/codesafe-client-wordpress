<?php
declare(strict_types=1);

namespace Tests\Files;

use Ovos\Codesafe\Updater;

use function basename;
use function dirname;
use function file_exists;
use function is_file;
use function rename;
use function scandir;
use function strtolower;

/**
 * The plugin's Updater installed under a plugin path, and in a plugins
 * directory, the test picks
 */
final class FolderUpdater extends Updater
{
	/** this plugin's main file relative to the plugins directory, as active_plugins names it */
	public static string $installed = 'ovos-codesafe/ovos-codesafe.php';
	
	/** the plugins directory; '' answers as a site that names none */
	public static string $plugins = '';
	
	protected function pluginFile(): string
	{
		return self::$installed;
	}
	
	protected function pluginsDir(): string
	{
		return self::$plugins;
	}
}

/**
 * $wp_filesystem as WP_Filesystem_Direct answers is_file() and move(), on the
 * real disk as a case-insensitive filesystem has it (Windows', macOS's), on
 * every system: every move is recorded, and one can be made to fail
 */
final class FolderFilesystem
{
	/** whether move() fails, as a refused rename does */
	public bool $refuse = false;
	
	/** every move asked for: [source, destination, overwrite] */
	public array $moves = [];
	
	public function is_file(
		string $file,
	): bool
	{
		return is_file($file);
	}
	
	public function move(
		string $source,
		string $destination,
		bool $overwrite = false,
	): bool
	{
		$this->moves[] = [$source, $destination, $overwrite];
		
		// WP_Filesystem_Direct refuses an existing destination unless told to overwrite
		if($this->refuse || ($overwrite === false && $this->exists($destination)))
		{
			return false;
		}
		
		return rename($source, $destination);
	}
	
	/** whether a path exists as a case-insensitive filesystem answers: a name differing only by case is there */
	protected function exists(
		string $path,
	): bool
	{
		if(file_exists($path))
		{
			return true;
		}
		
		foreach(scandir(dirname($path)) ?: [] as $entry)
		{
			if(strtolower($entry) === strtolower(basename($path)))
			{
				return true;
			}
		}
		
		return false;
	}
}

<?php
declare(strict_types=1);

namespace Tests\Files;

use Ovos\Codesafe\Updater;

use function file_exists;
use function is_file;
use function rename;

/**
 * The plugin's Updater installed under a plugin path the test picks
 */
final class FolderUpdater extends Updater
{
	/** this plugin's main file relative to the plugins directory, as active_plugins names it */
	public static string $installed = 'ovos-codesafe/ovos-codesafe.php';
	
	protected function pluginFile(): string
	{
		return self::$installed;
	}
}

/**
 * $wp_filesystem as WP_Filesystem_Direct answers is_file() and move(), on the
 * real disk: every move is recorded, and one can be made to fail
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
		if($this->refuse || ($overwrite === false && file_exists($destination)))
		{
			return false;
		}
		
		return rename($source, $destination);
	}
}

<?php
declare(strict_types=1);

// WordPress's home_url() for the stage `decoy-folder` of adapter-stage.file.php: the address the stage put under
// $GLOBALS['wp']['home_url']. Loaded by that stage alone: the tests' own process has no home_url(), as a plugin
// that cannot say its host has none
function home_url(
	string $path = '',
): string
{
	return $GLOBALS['wp']['home_url'] . $path;
}

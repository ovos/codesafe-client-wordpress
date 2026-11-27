<?php
declare(strict_types=1);

/**
 * WordPress's object cache, just enough for Adapter::stale(): wp_cache_get()
 * answers what a test keeps under $GLOBALS['wp']['cache'][group][key], the
 * request's own copy, and false for a key that is not there. Where
 * $GLOBALS['wp']['ext_cache'] is true the cache is a persistent one: $force
 * asks its own copy, $GLOBALS['wp']['persistent'][group][key], and keeps
 * that copy in the request's place, as the common persistent caches do.
 * wp_using_ext_object_cache() answers null where a test sets nothing, as
 * WordPress does without an object-cache drop-in. Declared only where no
 * other shim declares them.
 *
 * Under tests/files/, so the runner never takes it for a test.
 */

if(function_exists('wp_cache_get') === false)
{
	function wp_cache_get(
		int|string $key,
		string $group = '',
		bool $force = false,
	): mixed
	{
		if($force && wp_using_ext_object_cache())
		{
			$kept = $GLOBALS['wp']['persistent'][$group][$key] ?? null;
			if($kept === null)
			{
				unset($GLOBALS['wp']['cache'][$group][$key]);
			}
			else
			{
				$GLOBALS['wp']['cache'][$group][$key] = $kept;
			}
		}
		
		return $GLOBALS['wp']['cache'][$group][$key] ?? false;
	}
}

if(function_exists('wp_using_ext_object_cache') === false)
{
	function wp_using_ext_object_cache(): ?bool
	{
		return $GLOBALS['wp']['ext_cache'] ?? null;
	}
}

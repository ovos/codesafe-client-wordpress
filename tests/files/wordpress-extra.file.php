<?php
declare(strict_types=1);

/**
 * WordPress functions tests/files/wordpress.file.php does not hold, each
 * defined only where no file loaded before defined it: set_site_transient(),
 * which records every write, and the main query's conditional tags
 * Rollup::routeFor() reads, answered from $GLOBALS['wp']['query'] as a test
 * sets it. wp_shim_reset() drops that key, and a flag it does not hold answers
 * as WordPress does for a query that is none of these; and, where PHP runs
 * without mbstring, the mb_substr() and mb_strlen() WordPress itself defines.
 *
 * Load it after wordpress.file.php. Under tests/files/, so the runner never
 * takes it for a test.
 */

// WordPress's own mb_substr() and mb_strlen() (wp-includes/compat.php) where PHP runs without mbstring, as php-cgi -n does:
// by UTF-8 character, the one encoding the plugin asks for
if(function_exists('mb_substr') === false)
{
	function mb_substr(
		string $string,
		int $start,
		?int $length = null,
		?string $encoding = null,
	): string
	{
		preg_match_all('~.~su', $string, $characters);
		
		return implode('', array_slice($characters[0], $start, $length));
	}
}

if(function_exists('mb_strlen') === false)
{
	function mb_strlen(
		string $string,
		?string $encoding = null,
	): int
	{
		return (int)preg_match_all('~.~su', $string);
	}
}

/** one of the main query's flags as the test set it */
function wp_extra_query_flag(
	string $flag,
): bool
{
	return ($GLOBALS['wp']['query'][$flag] ?? false) === true;
}

if(function_exists('set_site_transient') === false)
{
	/** a site transient written, its name recorded under site_transients_written */
	function set_site_transient(
		string $name,
		mixed $value,
		int $expiration = 0,
	): bool
	{
		$GLOBALS['wp']['site_transients'][$name] = $value;
		$GLOBALS['wp']['site_transients_written'][] = $name;
		
		return true;
	}
}

if(function_exists('is_feed') === false)
{
	function is_feed(
		mixed $feeds = '',
	): bool
	{
		return wp_extra_query_flag('feed');
	}
}

if(function_exists('is_search') === false)
{
	function is_search(): bool
	{
		return wp_extra_query_flag('search');
	}
}

if(function_exists('is_front_page') === false)
{
	function is_front_page(): bool
	{
		return wp_extra_query_flag('front_page');
	}
}

if(function_exists('is_home') === false)
{
	function is_home(): bool
	{
		return wp_extra_query_flag('home');
	}
}

if(function_exists('is_singular') === false)
{
	function is_singular(
		mixed $postTypes = '',
	): bool
	{
		return wp_extra_query_flag('singular');
	}
}

if(function_exists('is_category') === false)
{
	function is_category(
		mixed $category = '',
	): bool
	{
		return wp_extra_query_flag('category');
	}
}

if(function_exists('is_tag') === false)
{
	function is_tag(
		mixed $tag = '',
	): bool
	{
		return wp_extra_query_flag('tag');
	}
}

if(function_exists('is_author') === false)
{
	function is_author(
		mixed $author = '',
	): bool
	{
		return wp_extra_query_flag('author');
	}
}

if(function_exists('is_date') === false)
{
	function is_date(): bool
	{
		return wp_extra_query_flag('date');
	}
}

if(function_exists('is_post_type_archive') === false)
{
	function is_post_type_archive(
		mixed $postTypes = '',
	): bool
	{
		return wp_extra_query_flag('post_type_archive');
	}
}

if(function_exists('is_tax') === false)
{
	function is_tax(
		mixed $taxonomy = '',
		mixed $term = '',
	): bool
	{
		return wp_extra_query_flag('tax');
	}
}

if(function_exists('is_archive') === false)
{
	function is_archive(): bool
	{
		return wp_extra_query_flag('archive');
	}
}

if(function_exists('get_post_type') === false)
{
	/** the queried post's type: `post_type`, false where the test names none */
	function get_post_type(
		mixed $post = null,
	): string|false
	{
		return $GLOBALS['wp']['query']['post_type'] ?? false;
	}
}

if(function_exists('get_query_var') === false)
{
	/** a query var from `vars` */
	function get_query_var(
		string $name,
		mixed $default = '',
	): mixed
	{
		return $GLOBALS['wp']['query']['vars'][$name] ?? $default;
	}
}

if(function_exists('get_queried_object') === false)
{
	function get_queried_object(): ?object
	{
		return $GLOBALS['wp']['query']['queried'] ?? null;
	}
}

if(function_exists('post_type_exists') === false)
{
	/** whether a post type is registered: `post_types`, else core's own three */
	function post_type_exists(
		string $postType,
	): bool
	{
		return in_array($postType, $GLOBALS['wp']['query']['post_types'] ?? ['post', 'page', 'attachment'], true);
	}
}

if(function_exists('register_activation_hook') === false)
{
	/** the plugin main file's activation and deactivation hooks, recorded under `lifecycle` */
	function register_activation_hook(
		string $file,
		mixed $callback,
	): void
	{
		$GLOBALS['wp']['lifecycle'][] = ['activate', $callback];
	}
	
	function register_deactivation_hook(
		string $file,
		mixed $callback,
	): void
	{
		$GLOBALS['wp']['lifecycle'][] = ['deactivate', $callback];
	}
}

<?php
declare(strict_types=1);

/**
 * WordPress's two nonce checks and what they call, for the test of
 * Security::reportNonceFailure(): the checks as core writes them, the end of
 * a request a WP_Shim_Stopped. Apart from wordpress.file.php: a stage of
 * another test defines some of these names for itself.
 */

function admin_url(): string
{
	return rtrim($GLOBALS['wp']['site_url'], '/') . '/wp-admin/';
}

// the page a request says it came from: the form's own field first, as core reads it
function wp_get_referer(): string|false
{
	$referer = $_REQUEST['_wp_http_referer'] ?? $_SERVER['HTTP_REFERER'] ?? '';
	
	return is_string($referer) && $referer !== '' ? $referer : false;
}

// the end of a request where WordPress would die()
class WP_Shim_Stopped extends RuntimeException
{
}

// every callback handed to add_action() for the hook, as it was handed (behind its Guard)
function do_action(
	string $name,
	mixed ...$arguments,
): void
{
	foreach($GLOBALS['wp']['handed'] as [$hook, $callback])
	{
		if($hook === $name && is_callable($callback))
		{
			$callback(...$arguments);
		}
	}
}

// core's, its die() a WP_Shim_Stopped
function check_admin_referer(
	int|string $action = -1,
	string $query_arg = '_wpnonce',
): int|false
{
	$adminurl = strtolower(admin_url());
	$referer = strtolower((string)wp_get_referer());
	$result = isset($_REQUEST[$query_arg]) ? wp_verify_nonce($_REQUEST[$query_arg], $action) : false;
	do_action('check_admin_referer', $action, $result);
	if($result === false && (-1 === $action && str_starts_with($referer, $adminurl)) === false)
	{
		throw new WP_Shim_Stopped('The link you followed has expired.', 403);
	}
	
	return $result;
}

// core's, its die() a WP_Shim_Stopped
function check_ajax_referer(
	int|string $action = -1,
	false|string $query_arg = false,
	bool $stop = true,
): int|false
{
	$nonce = '';
	if($query_arg !== false && isset($_REQUEST[$query_arg]))
	{
		$nonce = $_REQUEST[$query_arg];
	}
	elseif(isset($_REQUEST['_ajax_nonce']))
	{
		$nonce = $_REQUEST['_ajax_nonce'];
	}
	elseif(isset($_REQUEST['_wpnonce']))
	{
		$nonce = $_REQUEST['_wpnonce'];
	}
	$result = wp_verify_nonce($nonce, $action);
	do_action('check_ajax_referer', $action, $result);
	if($stop && $result === false)
	{
		throw new WP_Shim_Stopped('-1', wp_doing_ajax() ? 403 : 200);
	}
	
	return $result;
}

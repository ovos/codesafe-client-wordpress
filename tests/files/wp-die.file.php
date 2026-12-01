<?php
declare(strict_types=1);

/**
 * WordPress's wp_die() for a stage process whose refusal must end the
 * request as the page WordPress prints ends it: the status it was asked
 * for kept in $GLOBALS['stage_refused'], then exit. Never in the harness's
 * own process, which a refusal must not end.
 *
 * Under tests/files/, so the runner never takes it for a test.
 */

function wp_die(
	mixed $message = '',
	mixed $title = '',
	mixed $args = [],
): void
{
	$GLOBALS['stage_refused'] = (string)(is_array($args) ? ($args['response'] ?? '') : '');
	
	exit;
}

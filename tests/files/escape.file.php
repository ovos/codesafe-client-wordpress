<?php
declare(strict_types=1);

/**
 * WordPress's escaping for a stage process that prints an admin page's
 * markup: an entity already in the text is left as it is, as
 * _wp_specialchars() leaves it. Never in the harness's own process, whose
 * other tests may declare their own.
 *
 * Under tests/files/, so the runner never takes it for a test.
 */

function esc_html(
	mixed $text,
): string
{
	return htmlspecialchars((string)$text, ENT_QUOTES, 'UTF-8', false);
}

function esc_html__(
	string $text,
	string $domain = 'default',
): string
{
	return esc_html(__($text, $domain));
}

<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Security;
use Ovos\Codesafe\Sender;
use Ovos\Test;
use Ovos\Test\Internal;
use WP_Shim_Stopped;

use function array_fill;
use function array_map;
use function check_admin_referer;
use function check_ajax_referer;
use function do_action;

use const DIRECTORY_SEPARATOR;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'nonce-checks.file.php';

/**
 * Security::reportNonceFailure(): a failed nonce check is a rejection where
 * WordPress stops the request on it. Where the code that checked goes on,
 * the row says so, and there is none for a signed-in person's own page.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class SecurityNonce extends Test
{
	/** the rows' message where WordPress stopped the request, and where it did not */
	protected const STOPPED = 'nonce check failed for action ';
	
	protected object $sender;
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		$GLOBALS['wp']['site_url'] = 'https://site.test';
		$GLOBALS['wp']['nonces'] = ['save' => 'good'];
		$_SERVER = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-admin/admin-ajax.php', 'HTTP_HOST' => 'site.test'];
		$_REQUEST = [];
		$_POST = [];
		$config = new class extends Config
		{
			public function securityEvents(): bool
			{
				return true;
			}
		};
		$this->sender = new class($config) extends Sender
		{
			public function queued(): array
			{
				return $this->queue;
			}
		};
		(new Security($this->sender))->register();
	}
	
	/** a request as a browser sends it: who is signed in and what the browser says of where it came from */
	protected function from(
		bool $signedIn,
		?string $site,
	): void
	{
		$GLOBALS['wp']['logged_in'] = $signedIn;
		unset($_SERVER['HTTP_SEC_FETCH_SITE']);
		if($site !== null)
		{
			$_SERVER['HTTP_SEC_FETCH_SITE'] = $site;
		}
	}
	
	/** whether WordPress stopped the request in $check */
	protected function stopped(
		callable $check,
	): bool
	{
		try
		{
			$check();
		}
		catch(WP_Shim_Stopped)
		{
			return true;
		}
		
		return false;
	}
	
	/** the kind and the message of every row written, in order */
	protected function rows(): array
	{
		return array_map(
			static fn(array $payload): string => $payload['events'][0]['className'] . ': ' . $payload['events'][0]['message'],
			$this->sender->queued(),
		);
	}
	
	/**
	 * RULE: a failed check on which WordPress stops the request is a row,
	 * each one, whoever sent it — a signed-in person's own page too.
	 * Falsify: report no signed-in person's own request — a nonce that
	 * WordPress refused with "the link has expired" leaves no row.
	 */
	public function aCheckThatStopsTheRequestIsARowEachTime(): bool
	{
		$this->from(true, Security::SAME_ORIGIN);
		// a named check stops from an admin page too
		$_SERVER['HTTP_REFERER'] = 'https://site.test/wp-admin/edit.php';
		$stopped = [
			$this->stopped(static fn() => check_ajax_referer('save')),
			$this->stopped(static fn() => check_ajax_referer('save', '_nonce', true)),
			$this->stopped(static fn() => check_admin_referer('delete-post_5')),
			$this->stopped(static fn() => check_admin_referer('delete-post_5')),
		];
		$this->from(false, 'cross-site');
		$stopped[] = $this->stopped(static fn() => check_ajax_referer('save'));
		
		return $stopped === [true, true, true, true, true]
			&& $this->rows() === [
				'csrf_reject: ' . self::STOPPED . 'save',
				'csrf_reject: ' . self::STOPPED . 'save',
				'csrf_reject: ' . self::STOPPED . 'delete-post_5',
				'csrf_reject: ' . self::STOPPED . 'delete-post_5',
				'csrf_reject: ' . self::STOPPED . 'save',
			];
	}
	
	/**
	 * RULE: the heartbeat of an open admin tab, on which some code checks a
	 * nonce the request does not carry and goes on, is no row: a signed-in
	 * person's own page sent it and WordPress answers it. Falsify: report
	 * every failed check — an open tab is a rejection every minute.
	 */
	public function aHeartbeatWhoseCheckGoesOnIsNoRow(): bool
	{
		$this->from(true, Security::SAME_ORIGIN);
		$GLOBALS['wp']['doing_ajax'] = true;
		$_POST = ['action' => 'heartbeat', 'interval' => '60', '_nonce' => 'good', 'has_focus' => 'false', 'screen_id' => 'dashboard'];
		$_REQUEST = $_POST;
		$answered = [];
		for($beat = 0; $beat < 3; $beat++)
		{
			$stopped = $this->stopped(static fn() => check_ajax_referer('inlineeditnonce', '_inline_edit', false));
			$answered[] = $stopped === false;
		}
		
		return $answered === [true, true, true] && $this->rows() === [];
	}
	
	/**
	 * RULE: where the code that checked goes on, a failed check is still a
	 * row unless a signed-in person's own page sent it, and the row says
	 * the request was not stopped: a request from another site, from a
	 * sibling host, from no page, one whose browser says nothing, and one
	 * of nobody signed in. Falsify: drop every signed-in caller's — a forged
	 * request against a signed-in person, which the caller then refuses, is
	 * unseen; drop whatever says nothing of its origin — so is one sent by
	 * a script.
	 */
	public function aCheckThatGoesOnIsARowUnlessTheSitesOwnPageSentIt(): bool
	{
		$senders = [[true, 'cross-site'], [true, 'same-site'], [true, 'none'], [true, null], [true, 'Same-Origin'], [true, ''],
			[false, Security::SAME_ORIGIN], [false, 'cross-site'], [false, null]];
		foreach($senders as [$signedIn, $site])
		{
			$this->from($signedIn, $site);
			check_ajax_referer('save', false, false);
		}
		$written = $this->rows();
		$this->from(true, Security::SAME_ORIGIN);
		check_ajax_referer('save', false, false);
		
		return $written === array_fill(0, 9, 'csrf_reject: ' . self::STOPPED . 'save' . Security::NOT_STOPPED)
			&& $this->rows() === $written;
	}
	
	/**
	 * RULE: whether WordPress stops is read off the check itself. The
	 * unnamed admin check from an admin page goes on, from anywhere else it
	 * stops; an action fired by other code, or by a method that only bears
	 * the check's name, is not said to stop. Falsify: take every admin check
	 * to stop — the unnamed one from an admin page is a rejection that was
	 * none; take any call of that name — a plugin's own method decides what
	 * WordPress did.
	 */
	public function whetherWordPressStopsIsReadOffTheCheckItself(): bool
	{
		$this->from(true, 'cross-site');
		$_SERVER['HTTP_REFERER'] = 'https://SITE.test/wp-admin/edit.php';
		$inside = $this->stopped(static fn() => check_admin_referer());
		$_SERVER['HTTP_REFERER'] = 'https://site.test/elsewhere';
		$outside = $this->stopped(static fn() => check_admin_referer());
		unset($_SERVER['HTTP_REFERER']);
		$none = $this->stopped(static fn() => check_admin_referer());
		do_action(Security::AJAX_CHECK, 'by-hand', false);
		$namesake = new class
		{
			public function check_ajax_referer(
				string $action,
				bool $query = false,
				bool $stop = true,
			): void
			{
				do_action(Security::AJAX_CHECK, $action, false);
			}
		};
		$namesake->check_ajax_referer('namesake');
		
		return [$inside, $outside, $none] === [false, true, true]
			&& $this->rows() === [
				'csrf_reject: ' . self::STOPPED . '-1' . Security::NOT_STOPPED,
				'csrf_reject: ' . self::STOPPED . '-1',
				'csrf_reject: ' . self::STOPPED . '-1',
				'csrf_reject: ' . self::STOPPED . 'by-hand' . Security::NOT_STOPPED,
				'csrf_reject: ' . self::STOPPED . 'namesake' . Security::NOT_STOPPED,
			];
	}
	
	/**
	 * RULE: a check that passed is no row, with or without a stop.
	 * Falsify: report every check — every saved form is a rejection.
	 */
	public function aCheckThatPassedIsNoRow(): bool
	{
		$this->from(false, 'cross-site');
		$_REQUEST = ['_wpnonce' => 'good', '_ajax_nonce' => 'good'];
		
		return check_ajax_referer('save') === 1
			&& check_ajax_referer('save', false, false) === 1
			&& check_admin_referer('save') === 1
			&& $this->rows() === [];
	}
}

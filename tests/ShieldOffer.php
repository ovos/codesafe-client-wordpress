<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;
use Ovos\Test\Internal;

use function array_diff;
use function basename;
use function count;
use function dirname;
use function explode;
use function fclose;
use function getenv;
use function is_array;
use function is_dir;
use function is_file;
use function is_resource;
use function is_string;
use function json_decode;
use function json_encode;
use function mkdir;
use function preg_match;
use function proc_close;
use function proc_open;
use function rmdir;
use function scandir;
use function str_contains;
use function str_replace;
use function stream_get_contents;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;
use const PHP_BINARY;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
// the kernel file holds Facts, Store and Ruleset beside Kernel: the adapter's require brings it
require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Adapter.php';

/**
 * A block steps back on a site only when the signed-in user whose own
 * browser sent the refused request confirms it: the refusal keeps an offer
 * for that browser session, the admin shows it to that user alone, and a
 * button posted to admin-post.php answers it. Run in a process of its own
 * (tests/files/offer-stage.file.php), under php-cgi as WordPress's admin
 * runs, against rule 81 — a machine's block that a user who may edit posts
 * may stop on the site — rule 83, another such block, and rule 82, a
 * person's block, which nobody on the site stops.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class ShieldOffer extends Test
{
	/** the decision rule 81 is served under */
	protected const int AT = 1789990000;
	
	/** the login cookie's name the stage defines */
	protected const string COOKIE = 'wordpress_logged_in_5ea7';
	
	/** the editor's login cookie, and another browser session of the same editor */
	protected const string EDITOR = 'editor|1999999999|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|hmac';
	
	protected const string OTHER = 'editor|1999999999|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb|hmac';
	
	protected const array RULES = [
		['id' => 81, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '<b>F-1</b>', 'cve' => 'CVE-2026-0001', 'mode' => 'proven', 'expires_at' => null,
			'who' => 'anyone', 'trial' => ['at' => self::AT, 'can' => 'edit_posts'],
			'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_offer']]],
		['id' => 82, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null, 'who' => 'anyone',
			'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_person']]],
		['id' => 83, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null, 'who' => 'anyone',
			'trial' => ['at' => self::AT, 'can' => 'edit_posts'], 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_other']]],
	];
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
	}
	
	/**
	 * RULE: a same-origin request from a signed-in editor's browser that a
	 * machine's block refuses keeps an offer, and the admin notice shows it
	 * to that editor in that browser session alone: one row with the method
	 * and path, the rule, its CVE and its finding escaped, the plain
	 * sentence, and the two buttons, each a form with a nonce for its action
	 * and that offer. Nobody else sees it: not another browser session of
	 * the same editor, not a user without the capability the rule names, not
	 * a user a token or an application password signs in, not a session the
	 * login cookie does not prove, not a request without the cookie. On the
	 * plugin's own settings page the rows are in the page's section, not the
	 * notice. Falsify: show offers without the capability check, without
	 * the proven session, or of every browser session — a row appears where
	 * it must not; or print the rows on the settings page too.
	 */
	public function aRefusalOfAnEditorsOwnRequestIsOfferedToThemAlone(): bool
	{
		$editor = $this->session();
		$results = $this->stage([
			$this->refusal($editor),
			['op' => 'offers'] + $editor,
			['op' => 'notice', 'pagenow' => 'index.php'] + $editor,
			['op' => 'offers'] + $this->session(cookie: self::OTHER),
			['op' => 'offers'] + $this->session(['read']),
			['op' => 'offers'] + $this->token(),
			['op' => 'offers'] + $this->session(proven: false),
			['op' => 'offers', 'cookies' => []] + $editor,
			['op' => 'notice', 'pagenow' => 'options-general.php', 'get' => ['page' => 'ovos-codesafe']] + $editor,
			['op' => 'settings'] + $editor,
		]);
		$notice = $results[2] ?? '';
		$row = str_contains($notice, '<code>GET /</code>') && str_contains($notice, 'rule 81 · CVE-2026-0001 · &lt;b&gt;F-1&lt;/b&gt;')
			&& str_contains($notice, 'codesafe&#039;s Shield refused this request from your browser. If this was your own work on this site, you can stop the Shield blocking it here. If you did not do this, dismiss it: someone may have made your browser send it.')
			&& str_contains($notice, '>Stop blocking this here</button>') && str_contains($notice, '>Dismiss</button>')
			&& str_contains($notice, 'action="https://site.example/wp-admin/admin-post.php"') && str_contains($notice, '<b>') === false
			&& str_contains($notice, 'name="_wp_http_referer"') === false;
		// each button's nonce is the one WordPress makes for its action and this offer
		$nonces = preg_match('~value="' . Adapter::ACTION_STEP_BACK . '">.*?name="_wpnonce" value="([0-9a-f]+)".*?value="' . Adapter::ACTION_DISMISS
			. '">.*?name="_wpnonce" value="([0-9a-f]+)"~s', $notice, $found) === 1 && $found[1] !== $found[2];
		
		return ($results[0] ?? null) === ['died', '403'] && ($results[1] ?? null) === [81] && $row && $nonces
			&& ($results[3] ?? null) === [] && ($results[4] ?? null) === [] && ($results[5] ?? null) === [] && ($results[6] ?? null) === []
			&& ($results[7] ?? null) === [] && ($results[8] ?? null) === '' && str_contains((string)($results[9] ?? ''), '>Stop blocking this here</button>');
	}
	
	/**
	 * RULE: a refusal keeps an offer only of a machine's block, only for a
	 * request the browser sent from the site's own page, and only for a
	 * browser that carries a login cookie: a person's block, a cross-site
	 * request and one without the cookie keep none, and are refused all the
	 * same. Falsify: hand the kernel a token for a request without the
	 * login cookie — a refusal of anyone's request becomes an offer.
	 */
	public function aRefusalKeepsAnOfferOnlyForTheSitesOwnPageInABrowserSession(): bool
	{
		$editor = $this->session();
		$person = $this->stage([['op' => 'judge', 'server' => ['REQUEST_URI' => '/?action=fx_person', 'HTTP_SEC_FETCH_SITE' => 'same-origin'],
			'get' => ['action' => 'fx_person']] + $editor, ['op' => 'state']]);
		$cross = $this->stage([$this->refusal($editor, 'cross-site'), ['op' => 'state']]);
		$none = $this->stage([$this->refusal(['cookies' => []] + $editor), ['op' => 'state']]);
		$who = $this->stage([['op' => 'who'] + $editor, ['op' => 'who', 'cookies' => ['wordpress_logged_in_other' => self::EDITOR]] + $editor]);
		$empty = ['stepped' => [], 'offers' => []];
		
		return $person === [['died', '403'], $empty] && $cross === [['died', '403'], $empty] && $none === [['died', '403'], $empty]
			&& count($who) === 2 && is_string($who[0]) && preg_match('~^[0-9a-f]{64}$~D', $who[0]) === 1 && $who[1] === null;
	}
	
	/**
	 * RULE: the buttons answer an offer only through the form they are:
	 * posted to admin-post.php, with the nonce WordPress made for that
	 * button, that rule and that decision, from the site's own page
	 * (Sec-Fetch-Site same-origin), by the user whose browser session the
	 * offer was kept for, proven by the login cookie and holding the
	 * capability the rule names. A GET, a missing or wrong nonce, another
	 * offer's nonce, the other button's nonce, a cross-site post or one
	 * without the header, a user without the capability, a session the
	 * cookie does not prove, a token's user, another browser session,
	 * admin-ajax, a REST request, cron and a rule that is no number change
	 * nothing; the editor's own post then stops the block, and a replay of
	 * it finds nothing. Falsify: drop any one check — its request stops the
	 * block, or the kernel answers it instead of the adapter.
	 */
	public function theButtonsAnswerOnlyTheirOwnFormPostedFromTheSitesOwnPage(): bool
	{
		$editor = $this->session();
		$results = $this->stage([
			$this->press(true, $editor, server: ['REQUEST_METHOD' => 'GET']),
			$this->press(true, $editor, nonce: null),
			$this->press(true, $editor, nonce: 'deadbeef00'),
			$this->press(true, $editor, nonce: [Adapter::ACTION_STEP_BACK, 83, self::AT]),
			$this->press(true, $editor, nonce: [Adapter::ACTION_DISMISS, 81, self::AT]),
			$this->press(true, $editor, server: ['HTTP_SEC_FETCH_SITE' => 'cross-site']),
			$this->press(true, $editor, server: ['HTTP_SEC_FETCH_SITE' => null]),
			$this->press(true, $this->session(['read'])),
			$this->press(true, $this->session(proven: false)),
			$this->press(true, $this->token()),
			$this->press(true, $this->session(cookie: self::OTHER)),
			$this->press(true, $this->session(extra: ['wp' => ['doing_ajax' => true]]), page: 'admin-ajax.php'),
			$this->press(true, $this->session(extra: ['wp' => ['serving_rest' => true]])),
			$this->press(true, $this->session(extra: ['wp' => ['doing_cron' => true]])),
			$this->press(true, $editor, post: ['action' => Adapter::ACTION_STEP_BACK, 'rule' => 'x81', 'at' => (string)self::AT]),
			['op' => 'state'],
			$this->press(true, $editor),
			['op' => 'state'],
			$this->press(true, $editor),
		], $this->seeds());
		$nonce = ['nonce', ''];
		
		return $results === ['refused', $nonce, $nonce, $nonce, $nonce, 'refused', 'refused', 'refused', 'refused', 'refused', 'gone', 'refused', 'refused',
			'refused', 'refused', ['stepped' => [], 'offers' => [83, 81]], 'stepped', ['stepped' => [81], 'offers' => [83]], 'gone'];
	}
	
	/**
	 * RULE: a dismissed offer is gone: its step back button finds nothing
	 * after, the record keeps no step back and the rule still refuses the
	 * request. Falsify: answer `dismissed` without dropping the offer — the
	 * replayed step back stops the block.
	 */
	public function aDismissedOfferCannotBeConfirmedAfter(): bool
	{
		$editor = $this->session();
		$results = $this->stage([
			$this->press(false, $editor),
			['op' => 'state'],
			$this->press(true, $editor),
			$this->press(false, $editor),
			$this->refusal($editor),
			['op' => 'state'],
		], [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60]]);
		
		return $results === ['dismissed', ['stepped' => [], 'offers' => []], 'gone', 'gone', ['died', '403'], ['stepped' => [], 'offers' => [81]]];
	}
	
	/**
	 * RULE: an offer holds for an hour and under the decision it was kept
	 * under: one past the hour is not shown and its buttons find nothing;
	 * once codesafe serves the rule under another decision the offer is
	 * not shown, and neither the old decision's form nor one naming the new
	 * decision stops the block. Falsify: let an offer hold past its hour, or
	 * under another decision — the stale form stops the block.
	 */
	public function anOfferPastItsHourOrUnderAnotherDecisionIsGone(): bool
	{
		$editor = $this->session();
		$late = $this->stage([['op' => 'offers'] + $editor, $this->press(true, $editor), ['op' => 'state']],
			[['rule' => 81, 'cookie' => self::EDITOR, 'age' => 3700]]);
		$decided = $this->stage([
			['op' => 'offers'] + $editor,
			['op' => 'decide', 'rule' => 81, 'at' => self::AT + 5],
			['op' => 'offers'] + $editor,
			$this->press(true, $editor),
			$this->press(true, $editor, post: ['action' => Adapter::ACTION_STEP_BACK, 'rule' => '81', 'at' => (string)(self::AT + 5)],
				nonce: [Adapter::ACTION_STEP_BACK, 81, self::AT + 5]),
			['op' => 'state'],
		], [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60]]);
		
		// the record keeps an offer past its hour until its next write, where it does not hold
		return $late === [[], 'gone', ['stepped' => [], 'offers' => [81]]]
			&& $decided === [[81], true, [], 'gone', 'gone', ['stepped' => [], 'offers' => [81]]];
	}
	
	/**
	 * RULE: an XML-RPC call and the command line never answer an offer,
	 * whatever they carry: the same form that stops the block from
	 * admin-post.php is refused there. Falsify: answer an offer wherever its
	 * fields arrive — the XML-RPC call or the CLI stops the block.
	 */
	public function xmlRpcAndTheCommandLineNeverAnswerAnOffer(): bool
	{
		$editor = $this->session();
		$seeds = [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60]];
		$admin = $this->stage([$this->press(true, $editor)], $seeds);
		$xmlrpc = $this->stage([['define' => ['XMLRPC_REQUEST']] + $this->press(true, $editor), ['op' => 'state']], $seeds);
		$cli = $this->stage([$this->press(true, $editor), ['op' => 'state']], $seeds, true);
		$kept = ['stepped' => [], 'offers' => [81]];
		
		return $admin === ['stepped'] && $xmlrpc === ['refused', $kept] && $cli === ['refused', $kept];
	}
	
	/**
	 * RULE: on a network an offer is the site's that refused the request —
	 * the site WordPress routes the refused path to — and so is the
	 * capability asked: another site's admin neither shows nor answers it,
	 * a user without the capability on that site cannot stop it, and where
	 * WordPress finds no site for the path nobody sees it. Falsify: take
	 * every offer as this site's — the main site's admin stops a block
	 * another site refused.
	 */
	public function onANetworkTheOfferIsTheSiteThatRefusedIt(): bool
	{
		$network = ['multisite' => true, 'site_paths' => ['/' => 1, '/shop/' => 2]];
		$main = ['wp' => $network + ['blog_id' => 1]];
		$shop = ['wp' => $network + ['blog_id' => 2]];
		$results = $this->stage([
			['op' => 'offers'] + $this->session(extra: $main),
			$this->press(true, $this->session(extra: $main)),
			['op' => 'offers'] + $this->session(extra: $shop),
			$this->press(true, $this->session(['read'], extra: $shop)),
			['op' => 'offers'] + $this->session(extra: ['wp' => ['multisite' => true, 'site_paths' => [], 'blog_id' => 2]]),
			$this->press(true, $this->session(extra: $shop)),
		], [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60, 'path' => '/shop/']]);
		
		return $results === [[], 'refused', [81], 'refused', [], 'stepped'];
	}
	
	/**
	 * RULE: a refusal someone else makes the editor's browser send creates
	 * at most a notice, never a step back: a page elsewhere that sends it
	 * keeps no offer at all; one sent from the site's own page keeps an
	 * offer, and a forged post of its button — from elsewhere, or without
	 * the nonce the attacker cannot read — changes nothing, the rule still
	 * refusing the request. Falsify: drop the nonce or the Sec-Fetch-Site
	 * check — the forged post stops the block.
	 */
	public function aRefusalAnAttackerInducesLeavesANoticeNeverAStepBack(): bool
	{
		$editor = $this->session();
		$elsewhere = $this->stage([$this->refusal($editor, 'cross-site'), ['op' => 'state']]);
		$onSite = $this->stage([
			$this->refusal($editor),
			$this->press(true, $editor, nonce: null, server: ['HTTP_SEC_FETCH_SITE' => 'cross-site']),
			$this->press(true, $editor, nonce: null),
			$this->press(true, $editor, server: ['HTTP_SEC_FETCH_SITE' => 'cross-site']),
			['op' => 'state'],
			$this->refusal($editor),
		]);
		
		return $elsewhere === [['died', '403'], ['stepped' => [], 'offers' => []]]
			&& $onSite === [['died', '403'], ['nonce', ''], ['nonce', ''], 'refused', ['stepped' => [], 'offers' => [81]], ['died', '403']];
	}
	
	/**
	 * RULE: the browser session is told apart by a keyed hash of the login
	 * cookie's value, the same at every stage: an offer the layer before
	 * WordPress, the must-use stage or the adapter keeps for a refusal is
	 * the one the adapter shows the editor whose cookie it was. The token is
	 * never the cookie, holds nothing of it, changes with the seal key, the
	 * host and the value, reads the host as a browser keeps a cookie for it,
	 * reads the cookie by the consent's names or else by its prefix, and is
	 * none without the cookie, for an empty value, or without a key.
	 * Falsify: hash the cookie's name or leave the value out — every session
	 * of the site shares one token; or key it on the raw cookie at one stage
	 * — that stage's offer is shown to nobody.
	 */
	public function theOfferIsKeptForTheSameBrowserSessionAtEveryStage(): bool
	{
		$editor = $this->session();
		$stages = [];
		foreach(['prepend' => null, 'must-use' => true] as $stage => $wordpress)
		{
			$stages[$stage] = $this->stage([['op' => 'prepend', 'wordpress' => $wordpress, 'server' => ['REQUEST_URI' => '/?action=fx_offer',
				'HTTP_SEC_FETCH_SITE' => 'same-origin'], 'get' => ['action' => 'fx_offer']] + $editor, ['op' => 'offers'] + $editor,
				['op' => 'offers'] + $this->session(cookie: self::OTHER)]);
		}
		$stages['adapter'] = $this->stage([$this->refusal($editor), ['op' => 'offers'] + $editor, ['op' => 'offers'] + $this->session(cookie: self::OTHER)]);
		$host = ['HTTP_HOST' => 'site.example'];
		$who = Prepend::whoOf([self::COOKIE => self::EDITOR], $host, 'seal', [self::COOKIE]);
		$token = is_string($who) && preg_match('~^[0-9a-f]{64}$~D', $who) === 1 && str_contains($who, 'editor') === false;
		$apart = $who !== Prepend::whoOf([self::COOKIE => self::EDITOR], $host, 'other seal', [self::COOKIE])
			&& $who !== Prepend::whoOf([self::COOKIE => self::EDITOR], ['HTTP_HOST' => 'shop.example'], 'seal', [self::COOKIE])
			&& $who !== Prepend::whoOf([self::COOKIE => self::OTHER], $host, 'seal', [self::COOKIE]);
		$alike = $who === Prepend::whoOf([self::COOKIE => self::EDITOR], ['HTTP_HOST' => 'Site.Example.:443'], 'seal', [self::COOKIE])
			&& $who === Prepend::whoOf(['other' => 'x', self::COOKIE => self::EDITOR], $host, 'seal');
		$none = Prepend::whoOf([], $host, 'seal', [self::COOKIE]) === null && Prepend::whoOf([self::COOKIE => ''], $host, 'seal', [self::COOKIE]) === null
			&& Prepend::whoOf([self::COOKIE => self::EDITOR], $host, '', [self::COOKIE]) === null
			&& Prepend::whoOf(['wordpress_logged_in_other' => self::EDITOR], $host, 'seal', [self::COOKIE]) === null;
		$refused = [['died', '403'], [81], []];
		
		return $stages === ['prepend' => [[81, true], [81], []], 'must-use' => [[81, true], [81], []], 'adapter' => $refused] && $token && $apart && $alike && $none;
	}
	
	/**
	 * RULE: a button's post goes back to the page it was on with its outcome
	 * in the query, and the admin says it in plain words: stopped for
	 * everyone here until codesafe sets the rule again, dismissed, the offer
	 * gone, or nothing changed. With no page to go back to, the
	 * dashboard; an outcome it does not know says nothing. Falsify: drop the
	 * outcome from the redirect — the user is not told what happened.
	 */
	public function theButtonsGoBackToThePageWithTheirOutcomeInPlainWords(): bool
	{
		$editor = $this->session();
		$back = 'https://site.example/wp-admin/edit.php?post_type=page';
		$results = $this->stage([
			['op' => 'handle'] + $this->press(true, $editor, server: ['HTTP_REFERER' => $back]),
			['op' => 'handle'] + $this->press(false, $editor, server: ['REQUEST_METHOD' => 'GET']),
			['op' => 'notice', 'get' => [Adapter::OFFER_RESULT => 'stepped']] + $editor,
			['op' => 'notice', 'get' => [Adapter::OFFER_RESULT => 'gone']] + $editor,
			['op' => 'notice', 'get' => [Adapter::OFFER_RESULT => 'refused']] + $editor,
			['op' => 'notice', 'get' => [Adapter::OFFER_RESULT => 'dismissed']] + $editor,
			['op' => 'notice', 'get' => [Adapter::OFFER_RESULT => '<b>x</b>']] + $editor,
		], [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60]]);
		$said = static fn(int $at, string $words): bool => str_contains((string)($results[$at] ?? ''), $words);
		
		return ($results[0] ?? null) === ['redirect', $back . '&' . Adapter::OFFER_RESULT . '=stepped']
			&& ($results[1] ?? null) === ['redirect', 'https://site.example/wp-admin/?' . Adapter::OFFER_RESULT . '=refused']
			&& $said(2, 'The Shield no longer blocks that request on this site, for anyone. codesafe is told, and the block returns when codesafe sets the rule again.')
			&& $said(3, 'That refusal is no longer offered') && $said(4, 'Nothing was changed') && $said(5, 'Dismissed. The Shield keeps blocking that request.')
			&& ($results[6] ?? null) === '';
	}
	
	// ---- helpers --------------------------------------------------------------
	
	/**
	 * A user WordPress signed in by the login cookie, holding $caps, in the
	 * browser session $cookie names; `proven` false for a session the cookie
	 * does not prove ($wp_rest_auth_cookie left unset, the cookie naming
	 * nobody); $extra merged into its state
	 */
	protected function session(
		array $caps = ['edit_posts'],
		string $cookie = self::EDITOR,
		bool $proven = true,
		array $extra = [],
	): array
	{
		return ['wp' => ($extra['wp'] ?? []) + ['logged_in' => true, 'user_id' => 7, 'cookie_user' => $proven ? 7 : false, 'current_caps' => $caps,
			'filters' => [], 'doing_ajax' => false, 'serving_rest' => false, 'doing_cron' => false],
			'auth_cookie' => $proven ? true : null, 'cookies' => [self::COOKIE => $cookie]];
	}
	
	/** the editor signed in by another plugin's token, the browser's login cookie sent all the same */
	protected function token(): array
	{
		return ['wp' => ['logged_in' => false, 'user_id' => 0, 'current_caps' => ['edit_posts'], 'filters' => []], 'auth_cookie' => null,
			'cookies' => [self::COOKIE => self::EDITOR], 'token_user' => 7];
	}
	
	/** the request rule 81 refuses, from the site's own page unless $site says otherwise */
	protected function refusal(
		array $session,
		string $site = 'same-origin',
	): array
	{
		return ['op' => 'judge', 'server' => ['REQUEST_URI' => '/?action=fx_offer', 'HTTP_SEC_FETCH_SITE' => $site], 'get' => ['action' => 'fx_offer']] + $session;
	}
	
	/**
	 * A button of rule 81's offer posted to admin-post.php from the site's
	 * own page: $nonce true for the one WordPress made for it, null for
	 * none, [action, rule, at] for another's, a string as it is
	 */
	protected function press(
		bool $stepBack,
		array $session,
		mixed $nonce = true,
		array $server = [],
		?array $post = null,
		string $page = 'admin-post.php',
	): array
	{
		$action = $stepBack ? Adapter::ACTION_STEP_BACK : Adapter::ACTION_DISMISS;
		$press = ['op' => 'confirm', 'step' => $stepBack, 'server' => $server + ['REQUEST_METHOD' => 'POST', 'HTTP_SEC_FETCH_SITE' => 'same-origin',
			'REQUEST_URI' => '/wp-admin/admin-post.php'], 'post' => $post ?? ['action' => $action, 'rule' => '81', 'at' => (string)self::AT], 'pagenow' => $page] + $session;
		if($nonce !== null)
		{
			$press['nonce'] = $nonce === true ? [$action, 81, self::AT] : $nonce;
		}
		
		return $press;
	}
	
	/** the editor's offers of rules 81 and 83, kept a minute and two minutes ago */
	protected function seeds(): array
	{
		return [['rule' => 83, 'cookie' => self::EDITOR, 'age' => 120], ['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60]];
	}
	
	/**
	 * tests/files/offer-stage.file.php once, under php-cgi (the CLI where
	 * $cli says so), with the rules, the offers to seed and the steps: what
	 * each step gave. The test is skipped without php-cgi
	 */
	protected function stage(
		array $steps,
		array $seed = [],
		bool $cli = false,
	): array
	{
		$binary = $cli ? PHP_BINARY : $this->cgiBinary();
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'offer-stage.file.php';
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-offer-stage-' . uniqid();
		mkdir($dir, 0700, true);
		$environment = ['OVOS_OFFER_STAGE' => (string)json_encode(['dir' => $dir, 'rules' => self::RULES, 'seed' => $seed, 'steps' => $steps]),
			'GATEWAY_INTERFACE' => 'CGI/1.1', 'SCRIPT_FILENAME' => $file, 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'];
		// Windows' own libraries need it in any process
		if(getenv('SYSTEMROOT') !== false)
		{
			$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
		}
		$output = '';
		$command = $cli ? [$binary, '-n', $file] : [$binary, '-n', '-d', 'cgi.force_redirect=0'];
		$process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $dir, $environment);
		if(is_resource($process))
		{
			fclose($pipes[0]);
			$output = (string)stream_get_contents($pipes[1]) . (string)stream_get_contents($pipes[2]);
			fclose($pipes[1]);
			fclose($pipes[2]);
			proc_close($process);
		}
		self::clear($dir);
		// php-cgi writes its headers first
		$body = $cli ? $output : (explode("\r\n\r\n", $output, 2)[1] ?? '');
		$decoded = json_decode($body, true);
		
		return is_array($decoded) ? $decoded['results'] : ['output' => $output];
	}
	
	protected function cgiBinary(): string
	{
		$dir = dirname(PHP_BINARY);
		// Windows ships php-cgi.exe beside php.exe; Debian's packages name it php-cgi8.x beside php8.x
		foreach([$dir . DIRECTORY_SEPARATOR . 'php-cgi.exe', $dir . DIRECTORY_SEPARATOR . str_replace('php', 'php-cgi', basename(PHP_BINARY)),
			$dir . DIRECTORY_SEPARATOR . 'php-cgi'] as $candidate)
		{
			if(is_file($candidate))
			{
				return $candidate;
			}
		}
		
		throw new SkipException('No php-cgi beside ' . PHP_BINARY . '.');
	}
	
	/** a scratch directory removed with everything in it */
	protected static function clear(
		string $dir,
	): void
	{
		foreach(array_diff((array)scandir($dir), ['.', '..']) as $name)
		{
			$path = $dir . DIRECTORY_SEPARATOR . $name;
			if(is_dir($path))
			{
				self::clear($path);
			}
			else
			{
				unlink($path);
			}
		}
		rmdir($dir);
	}
}

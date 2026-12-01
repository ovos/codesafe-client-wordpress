<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;
use Ovos\Test\Internal;

use function array_diff;
use function array_fill;
use function array_keys;
use function array_map;
use function array_slice;
use function array_unique;
use function basename;
use function count;
use function dechex;
use function dirname;
use function explode;
use function fclose;
use function file_put_contents;
use function getenv;
use function hash;
use function intdiv;
use function is_array;
use function is_dir;
use function is_file;
use function is_resource;
use function is_string;
use function json_decode;
use function json_encode;
use function mkdir;
use function preg_match;
use function preg_match_all;
use function preg_quote;
use function preg_replace;
use function proc_close;
use function proc_open;
use function rmdir;
use function scandir;
use function str_contains;
use function str_pad;
use function str_repeat;
use function str_replace;
use function stream_get_contents;
use function substr;
use function substr_count;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;
use const PHP_BINARY;
use const STR_PAD_LEFT;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
// the kernel file holds Facts, Store and Ruleset beside Kernel: the adapter's require brings it
require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Adapter.php';

/**
 * A block steps back on a site only when an administrator who could switch
 * the plugin off anyway confirms it, and only for a refusal of such an
 * administrator's own browser session: a refusal of a request a signed-in
 * user's browser sent from the site's own page keeps an offer, once the
 * plugin saw that browser session proven; the admin shows every offer to
 * such an administrator, with whose browser it came from, any other user's
 * read-only but for Dismiss, and a refusal of their own browser to any other
 * signed-in user, without buttons; a button posted to admin-post.php answers
 * it. Run in a process of its own
 * (tests/files/offer-stage.file.php), under php-cgi as WordPress's admin
 * runs, against rule 81 — a machine's block that names edit_posts — rule
 * 83 and 85, other such blocks, rule 84, a machine's block that names
 * manage_options, and rule 82, a person's block, which nobody on the site
 * stops.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class ShieldOffer extends Test
{
	/** the decision rule 81 is served under */
	protected const int AT = 1789990000;
	
	/** the login cookie's name the stage defines */
	protected const string COOKIE = 'wordpress_logged_in_5ea7';
	
	/** the editor's login cookie — its name holds a quote, which WordPress slashes in the admin — and another of the editor's sessions */
	protected const string EDITOR = "o'brien|1999999999|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|hmac";
	
	protected const string OTHER = "o'brien|1999999999|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb|hmac";
	
	/** the administrator's login cookie, and another of the administrator's sessions */
	protected const string ADMIN = 'admin|1999999999|ccccccccccccccccccccccccccccccccccccccccccc|hmac';
	
	protected const string ADMIN_OTHER = 'admin|1999999999|ddddddddddddddddddddddddddddddddddddddddddd|hmac';
	
	/** what a single site's administrator holds */
	protected const array ADMIN_CAPS = ['edit_posts', 'activate_plugins'];
	
	/** the site's accounts as the shim keeps them: login => [id, email, capabilities, display name, roles] */
	protected const array USERS = [
		'admin' => [1, 'admin@site.example', self::ADMIN_CAPS, 'Ada Admin', ['administrator']],
		"o'brien" => [7, 'pat@site.example', ['edit_posts'], "Pat O'Brien", ['editor']],
		'reader' => [9, 'rea@site.example', ['read'], 'Rea Reader', ['subscriber']],
	];
	
	/** whose browser session each login cookie is: the user's id */
	protected const array OWNERS = [self::EDITOR => 7, self::OTHER => 7, self::ADMIN => 1, self::ADMIN_OTHER => 1];
	
	/** a network: its main site, and a site under /shop/ */
	protected const array NETWORK = ['multisite' => true, 'main_site' => true, 'blog_id' => 1,
		'network_sites' => [['site.example', '/', 1], ['site.example', '/shop/', 2]]];
	
	protected const array RULES = [
		['id' => 81, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '<b>F-1</b>', 'cve' => 'CVE-2026-0001', 'mode' => 'proven', 'expires_at' => null,
			'who' => 'anyone', 'trial' => ['at' => self::AT, 'can' => 'edit_posts'],
			'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_offer']]],
		['id' => 82, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null, 'who' => 'anyone',
			'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_person']]],
		['id' => 83, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null, 'who' => 'anyone',
			'trial' => ['at' => self::AT, 'can' => 'edit_posts'], 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_other']]],
		['id' => 84, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null, 'who' => 'anyone',
			'trial' => ['at' => self::AT, 'can' => 'manage_options'], 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_admin']]],
		['id' => 85, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null, 'who' => 'anyone',
			'trial' => ['at' => self::AT, 'can' => 'edit_posts'], 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_fourth']]],
	];
	
	/** a login cookie whose session the site never noted: no user is known for it */
	protected const string STRANGER = 'gone|1999999999|eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee|hmac';
	
	/** the last stage's whole answer: its results, the nonces checked, the reports, wp_die()'s messages, how often each option was written */
	protected array $whole = [];
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
	}
	
	/**
	 * RULE: an administrator — a user who may switch plugins off — sees every
	 * offer that holds, oldest first, each saying whose browser sent it
	 * (their own, or the user's login, name and role), what the browser sent
	 * labelled as such and quoted, never as the plugin's own words. A row
	 * whose user could switch the plugin off too has the sentence that
	 * stopping lets the request through for everyone, visitors who are not
	 * signed in included, and two forms: Dismiss the primary button, then
	 * "Stop blocking this here", each with the offer's own session key and a
	 * nonce for its action and that offer. The editor's row says the block
	 * can be stopped in codesafe or by an administrator who sends the same
	 * request, with Dismiss alone. A signed-in user below that sees the
	 * refusals of their own browser alone, without a form, told the same. A
	 * user with no offer of their own, a token's user and a session the
	 * login cookie does not prove see nothing. On the plugin's settings page
	 * the rows are in the page's section, not in the notice, which says who
	 * can stop a block here. Falsify: let anyone answer — the editor gets the
	 * buttons; offer a step back for the editor's refusal — a script in the
	 * editor's browser puts a Stop button before the administrator; list the
	 * user's own offers to an administrator — the editor's refusal is hidden
	 * from them; or mark every row as their own browser's.
	 */
	public function anAdministratorSeesEveryOfferAndWhoseBrowserSentIt(): bool
	{
		$admin = $this->admin();
		$editor = $this->session();
		$results = $this->stage([
			['op' => 'shown'] + $admin,
			['op' => 'notice', 'pagenow' => 'index.php'] + $admin,
			['op' => 'shown'] + $editor,
			['op' => 'notice', 'pagenow' => 'index.php'] + $editor,
			['op' => 'shown'] + $this->session(['read'], cookie: self::OTHER, user: 9),
			['op' => 'shown'] + $this->token(1, self::ADMIN_CAPS, self::ADMIN),
			['op' => 'shown'] + $this->admin(proven: false),
			['op' => 'notice', 'pagenow' => 'options-general.php', 'get' => ['page' => 'ovos-codesafe']] + $admin,
			['op' => 'settings'] + $admin,
			['op' => 'settings'] + $editor,
		], [['rule' => 83, 'cookie' => self::ADMIN, 'age' => 120, 'path' => '/a/'], ['rule' => 85, 'cookie' => self::ADMIN_OTHER, 'age' => 90, 'path' => '/c/'],
			['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60, 'path' => '/b/']]);
		$notice = (string)($results[1] ?? '');
		$elsewhere = 'Not offered to stop: o&#039;brien may not switch plugins off on this site. The block can be stopped in codesafe, or here by an administrator who sends the same request from their own browser.';
		$rows = str_contains($notice, '<p>Request, as the browser sent it: “<bdi>GET /a/</bdi>”</p>') && str_contains($notice, '“<bdi>GET /b/</bdi>”')
			&& preg_match('~<p>From your browser · [^<]*rule 83</p>.*?GET /a/.*?<p>Refused for <bdi>admin</bdi> \(<bdi>Ada Admin</bdi>, Administrator\) · .*?GET /c/'
				. '.*?<p>Refused for <bdi>o&#039;brien</bdi> \(<bdi>Pat O&#039;Brien</bdi>, Editor\) · .*?GET /b/~s', $notice) === 1
			&& substr_count($notice, 'From your browser') === 1 && str_contains($notice, '<code>') === false
			&& str_contains($notice, 'rule 81 · CVE-2026-0001 · &lt;b&gt;F-1&lt;/b&gt;') && str_contains($notice, '<b>') === false
			&& substr_count($notice, 'codesafe&#039;s Shield refused this request. Stop blocking it only if it was work someone here meant to do: the request then goes through on this site for everyone, visitors who are not signed in included, and the rule only reports it.') === 2
			&& preg_match_all('~class="button button-primary">Dismiss</button></form><form [^>]*>.*?class="button button-secondary">Stop blocking this here</button>~s', $notice) === 2
			&& preg_match('~<p>' . preg_quote($elsewhere, '~') . '</p><div><form [^>]*>(?:(?!</form>).)*class="button button-secondary">Dismiss</button></form></div></div>~s', $notice) === 1
			&& substr_count($notice, 'there is no undo here') === 1 && str_contains($notice, 'name="_wp_http_referer"') === false
			&& str_contains($notice, 'action="https://site.example/wp-admin/admin-post.php"');
		// each row's forms name its own session's key, and each form's nonce is its own
		$keys = preg_match_all('~name="key" value="([0-9a-f]{64})"~', $notice, $found) === 5
			&& $found[1] === [self::key(self::ADMIN), self::key(self::ADMIN), self::key(self::ADMIN_OTHER), self::key(self::ADMIN_OTHER), self::key(self::EDITOR)];
		$nonces = preg_match_all('~name="_wpnonce" value="([0-9a-f]{10})"~', $notice, $made) === 5 && count(array_unique($made[1])) === 5;
		$own = (string)($results[3] ?? '');
		$read = str_contains($own, '<p>Request, as the browser sent it: “<bdi>GET /b/</bdi>”</p>') && str_contains($own, 'GET /a/') === false
			&& str_contains($own, 'codesafe&#039;s Shield refused this request from your browser. If it was your own work, the block can be stopped in codesafe, or by an administrator of this site who sends the same request from their own browser.')
			&& str_contains($own, '<form') === false && str_contains($own, '<button') === false && str_contains($own, 'Refused for') === false
			&& str_contains($own, 'From your browser') === false;
		$settings = (string)($results[8] ?? '');
		$editorsSection = (string)($results[9] ?? '');
		$who = 'A refusal can be stopped here only where the user it was refused for could switch this plugin off. Any other user&#039;s is stopped in codesafe, or by an administrator who sends the same request from their own browser.';
		
		return ($results[0] ?? null) === [true, [[83, true, ''], [85, false, ''], [81, false, '']]] && $rows && $keys && $nonces
			&& ($results[2] ?? null) === [false, [[81, true, '']]] && $read
			&& ($results[4] ?? null) === [false, []] && ($results[5] ?? null) === [false, []] && ($results[6] ?? null) === [false, []]
			&& ($results[7] ?? null) === ''
			&& str_contains($settings, '<h2>Shield: refused requests of signed-in users</h2><p class="description">' . $who . '</p>')
			&& substr_count($settings, '>Stop blocking this here</button>') === 2 && str_contains($settings, $elsewhere)
			&& str_contains($editorsSection, '<h2>Shield: refused requests from your browser</h2>') && str_contains($editorsSection, '<form') === false
			&& str_contains($editorsSection, $who) === false;
	}
	
	/**
	 * RULE: only an administrator answers an offer, whatever capability the
	 * rule names: the editor, holding edit_posts as rule 81 names it, can
	 * neither stop nor dismiss the administrator's refusal; an administrator
	 * without that capability cannot stop it; the kernel counts the rule's
	 * capability only for a caller who also may switch plugins off
	 * (Adapter::answering()). The administrator holding both stops it by the
	 * session key of their other browser. Falsify: ask the rule's capability
	 * alone — the editor, or a script in the editor's browser, stops the
	 * block.
	 */
	public function onlyAnAdministratorAnswersWhateverTheRuleNames(): bool
	{
		$results = $this->stage([
			$this->press(true, $this->session()),
			$this->press(false, $this->session()),
			['op' => 'state'],
			$this->press(true, $this->admin(['activate_plugins'])),
			['op' => 'answering', 'capability' => 'edit_posts'] + $this->session(),
			['op' => 'answering', 'capability' => 'edit_posts'] + $this->admin(),
			['op' => 'answering', 'capability' => 'manage_options'] + $this->admin(),
			$this->press(true, $this->admin()),
			['op' => 'state'],
		], [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60]]);
		
		return $results === ['refused', 'refused', ['stepped' => [], 'offers' => [81]], 'refused', false, true, false, 'stepped', ['stepped' => [81], 'offers' => []]];
	}
	
	/**
	 * RULE: the buttons answer an offer only through the form they are:
	 * posted to admin-post.php, with the nonce WordPress made for that
	 * button, that rule, that decision and that session's key, in this
	 * user's own browser session, by an administrator the login cookie
	 * signed in. Cheap extras besides, which a script on the site's own page
	 * sends as well: Sec-Fetch-Site same-origin and Sec-Fetch-Mode navigate,
	 * and for a step back Sec-Fetch-User ?1, without which nothing changes
	 * and the user is told to press the button themselves; a dismiss does
	 * not ask it. A GET, a key that is no sha256, admin-ajax,
	 * a REST request, cron and a rule that is no number are no button's form
	 * at all: ignored before the nonce is asked. A missing, wrong or other
	 * button's, offer's or session key's nonce, a nonce of the administrator's
	 * other browser session, a cross-site post or one without the header, a
	 * fetch, a session the cookie does not prove and a token's user change
	 * nothing; a key no offer has finds nothing; the administrator's post
	 * then stops the block, and a replay finds nothing.
	 * Falsify: drop any one check — its request stops the block, or the
	 * kernel answers it instead of the adapter; drop Sec-Fetch-User — a
	 * script's form.submit() without a click stops the block.
	 */
	public function theButtonsAnswerOnlyTheirOwnFormPostedFromTheSitesOwnPage(): bool
	{
		$admin = $this->admin();
		$stranger = self::key(self::OTHER);
		$results = $this->stage([
			$this->press(true, $admin, server: ['REQUEST_METHOD' => 'GET']),
			$this->press(true, $admin, nonce: null),
			$this->press(true, $admin, nonce: 'deadbeef00'),
			$this->press(true, $admin, nonce: [Adapter::ACTION_STEP_BACK, 83, self::AT, self::key(self::ADMIN_OTHER)]),
			$this->press(true, $admin, nonce: [Adapter::ACTION_DISMISS, 81, self::AT, self::key(self::ADMIN_OTHER)]),
			$this->press(true, $admin, nonce: [Adapter::ACTION_STEP_BACK, 81, self::AT, self::key(self::ADMIN)]),
			['nonce_as' => self::ADMIN_OTHER] + $this->press(true, $admin),
			$this->press(true, $admin, server: ['HTTP_SEC_FETCH_SITE' => 'cross-site']),
			$this->press(true, $admin, server: ['HTTP_SEC_FETCH_SITE' => null]),
			$this->press(true, $admin, server: ['HTTP_SEC_FETCH_MODE' => 'cors']),
			$this->press(true, $admin, server: ['HTTP_SEC_FETCH_MODE' => null]),
			$this->press(true, $admin, post: ['action' => Adapter::ACTION_STEP_BACK, 'rule' => '81', 'at' => (string)self::AT, 'key' => 'X' . substr(self::key(self::ADMIN_OTHER), 1)]),
			$this->press(true, $admin, $stranger),
			$this->press(true, $this->admin(proven: false)),
			$this->press(true, $this->token(1, self::ADMIN_CAPS, self::ADMIN)),
			$this->press(true, $this->admin(extra: ['doing_ajax' => true]), page: 'admin-ajax.php'),
			$this->press(true, $this->admin(extra: ['serving_rest' => true])),
			$this->press(true, $this->admin(extra: ['doing_cron' => true])),
			$this->press(true, $admin, post: ['action' => Adapter::ACTION_STEP_BACK, 'rule' => 'x81', 'at' => (string)self::AT, 'key' => self::key(self::ADMIN_OTHER)]),
			$this->press(true, $admin, server: ['HTTP_SEC_FETCH_USER' => null]),
			$this->press(true, $admin, server: ['HTTP_SEC_FETCH_USER' => '?0']),
			['op' => 'state'],
			$this->press(false, $admin, server: ['HTTP_SEC_FETCH_USER' => null], rule: 83),
			$this->press(true, $admin),
			['op' => 'state'],
			$this->press(true, $admin),
		], $this->seeds());
		$nonce = ['nonce', ''];
		
		return $results === ['ignored', $nonce, $nonce, $nonce, $nonce, $nonce, $nonce, 'refused', 'refused', 'refused', 'refused', 'ignored', 'gone', 'refused',
			'refused', 'ignored', 'ignored', 'ignored', 'ignored', 'unpressed', 'unpressed', ['stepped' => [], 'offers' => [83, 81]], 'dismissed', 'stepped',
			['stepped' => [81], 'offers' => []], 'gone'];
	}
	
	/**
	 * RULE: a dismissed offer is gone: its step back button finds nothing
	 * after, the record keeps no step back and the rule still refuses the
	 * request, which keeps a new offer. An administrator dismisses the
	 * editor's refusal too, which has no step back. Falsify: answer
	 * `dismissed` without dropping the offer — the replayed step back stops
	 * the block.
	 */
	public function aDismissedOfferCannotBeConfirmedAfter(): bool
	{
		$admin = $this->admin();
		$editor = self::key(self::EDITOR);
		$results = $this->stage([
			$this->press(false, $admin, $editor),
			['op' => 'state'],
			$this->press(true, $admin, $editor),
			$this->press(false, $admin, $editor),
			$this->refusal($this->session()),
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
		$admin = $this->admin();
		$late = $this->stage([['op' => 'shown'] + $admin, $this->press(true, $admin), ['op' => 'state']],
			[['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 3700]]);
		$decided = $this->stage([
			['op' => 'shown'] + $admin,
			['op' => 'decide', 'rule' => 81, 'at' => self::AT + 5],
			['op' => 'shown'] + $admin,
			$this->press(true, $admin),
			$this->press(true, $admin, post: ['action' => Adapter::ACTION_STEP_BACK, 'rule' => '81', 'at' => (string)(self::AT + 5), 'key' => self::key(self::ADMIN_OTHER)],
				nonce: [Adapter::ACTION_STEP_BACK, 81, self::AT + 5, self::key(self::ADMIN_OTHER)]),
			['op' => 'state'],
		], [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60]]);
		
		// the record keeps an offer past its hour until its next write, where it does not hold
		return $late === [[true, []], 'gone', ['stepped' => [], 'offers' => [81]]]
			&& $decided === [[true, [[81, false, '']]], true, [true, []], 'gone', 'gone', ['stepped' => [], 'offers' => [81]]];
	}
	
	/**
	 * RULE: an XML-RPC call and the command line never answer an offer,
	 * whatever they carry: the same form that stops the block from
	 * admin-post.php is ignored there. Falsify: answer an offer wherever its
	 * fields arrive — the XML-RPC call or the CLI stops the block.
	 */
	public function xmlRpcAndTheCommandLineNeverAnswerAnOffer(): bool
	{
		$admin = $this->admin();
		$seeds = [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60]];
		$answered = $this->stage([$this->press(true, $admin)], $seeds);
		$xmlrpc = $this->stage([['define' => ['XMLRPC_REQUEST']] + $this->press(true, $admin), ['op' => 'state']], $seeds);
		$cli = $this->stage([$this->press(true, $admin), ['op' => 'state']], $seeds, true);
		$kept = ['stepped' => [], 'offers' => [81]];
		
		return $answered === ['stepped'] && $xmlrpc === ['ignored', $kept] && $cli === ['ignored', $kept];
	}
	
	/**
	 * RULE: on a network one record judges every site, and the adapter runs
	 * on the main site alone: a network administrator there sees every
	 * offer, each naming the site its path is under, the sentence and the
	 * button saying "every site of this network", and stops it there; a
	 * site's administrator who may not manage the network's plugins sees no
	 * button and cannot stop it; on another site the Shield shows and
	 * answers nothing. The outcome says it holds on every site. A site's
	 * administrator's own refusal has no step back: the row says a network
	 * administrator can stop it, as the editor reads of their own. Both
	 * capabilities are asked on the site the path is under: a network
	 * administrator who may only manage the network's plugins on the shop
	 * gets no button for a refusal there. With BASIC coverage the settings
	 * page says a refusal on another site is never offered. Falsify: ask
	 * activate_plugins on a network — a site's administrator stops a block
	 * for every site, or puts a button before the network administrator; or
	 * ask the capability on the main site — the shop's refusal gets the
	 * button.
	 */
	public function onANetworkANetworkAdministratorAnswersForEverySite(): bool
	{
		// the administrator a network administrator, on every site but where blog_caps says otherwise
		$users = ['admin' => [1, 'admin@site.example', [...self::ADMIN_CAPS, 'manage_network_plugins'], 'Ada Admin', ['administrator']]] + self::USERS;
		$network = $this->admin(['edit_posts', 'activate_plugins', 'manage_network_plugins'], extra: self::NETWORK);
		$siteAdmin = $this->admin(extra: self::NETWORK);
		$subsite = $this->admin(['edit_posts', 'activate_plugins', 'manage_network_plugins'], extra: ['main_site' => false, 'blog_id' => 2] + self::NETWORK);
		$results = $this->stage([
			['op' => 'shown'] + $network,
			['op' => 'notice'] + $network,
			['op' => 'shown'] + $siteAdmin,
			$this->press(true, $siteAdmin),
			['op' => 'notice'] + $subsite,
			$this->press(true, $subsite),
			['op' => 'handle'] + $this->press(true, $network, server: ['HTTP_REFERER' => 'https://site.example/wp-admin/network/']),
			['op' => 'notice'] + $network,
			['op' => 'state'],
		], [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60, 'path' => '/shop/wp-admin/post.php']], users: $users);
		$notice = (string)($results[1] ?? '');
		$editor = $this->stage([['op' => 'notice'] + $this->session(extra: self::NETWORK)], [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60]]);
		// a site's administrator: activate_plugins, not the network's plugins
		$siteAdmins = $this->stage([['op' => 'notice'] + $network], [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60]]);
		// on the shop the network administrator may manage the network's plugins alone
		$shop = $this->stage([['op' => 'notice'] + $this->admin(['edit_posts', 'activate_plugins', 'manage_network_plugins'], extra: ['blog_caps' => [2 => ['admin' => ['manage_network_plugins']]]]
			+ self::NETWORK)], [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60, 'path' => '/shop/wp-admin/post.php'],
			['rule' => 83, 'cookie' => self::ADMIN_OTHER, 'age' => 30, 'path' => '/wp-admin/post.php']], users: $users);
		$shopRows = explode('<div class="ovos-codesafe-shield-offer">', (string)($shop[0] ?? ''));
		$rows = $this->stage([['op' => 'coverage'] + $network, ['op' => 'coverage'] + $this->admin()]);
		$basic = 'On this network, a request refused on a site other than the main one is never offered to stop: with BASIC coverage only the main site keeps such offers.';
		$coverage = str_contains((string)($rows[0] ?? ''), 'BASIC — ') && str_contains((string)($rows[0] ?? ''), $basic)
			&& str_contains((string)($rows[1] ?? ''), 'BASIC — ') && str_contains((string)($rows[1] ?? ''), $basic) === false
			&& Adapter::networkOfferLine(true, 'missing') !== '' && Adapter::networkOfferLine(true, 'other') !== ''
			&& Adapter::networkOfferLine(true, 'active') === '' && Adapter::networkOfferLine(true, 'legacy') === ''
			&& Adapter::networkOfferLine(true, 'unavailable') === '' && Adapter::networkOfferLine(false, 'missing') === '';
		
		return ($results[0] ?? null) === [true, [[81, false, 'site.example/shop/']]]
			&& str_contains($notice, '“<bdi>GET /shop/wp-admin/post.php</bdi>”') && str_contains($notice, ' · on site.example/shop/</p>')
			&& str_contains((string)($editor[0] ?? ''), 'codesafe&#039;s Shield refused this request from your browser. If it was your own work, the block can be stopped in codesafe, or by a network administrator who sends the same request from their own browser.')
			&& str_contains((string)($siteAdmins[0] ?? ''), '<p>Not offered to stop: admin may not switch plugins off on this network. The block can be stopped in codesafe, or here by a network administrator who sends the same request from their own browser.</p>')
			&& substr_count((string)($siteAdmins[0] ?? ''), '<form') === 1 && str_contains((string)($siteAdmins[0] ?? ''), 'Stop blocking') === false
			&& count($shopRows) === 3 && str_contains($shopRows[1], '<p>Not offered to stop: admin does not hold edit_posts, which this rule asks of whoever sent the request.</p>')
			&& substr_count($shopRows[1], '<form') === 1 && substr_count($shopRows[2], '<form') === 2 && $coverage
			&& str_contains($notice, 'the request then goes through on every site of this network for everyone, visitors who are not signed in included')
			&& str_contains($notice, '>Stop blocking this on every site</button>')
			&& ($results[2] ?? null) === [false, []] && ($results[3] ?? null) === 'refused' && ($results[4] ?? null) === '' && ($results[5] ?? null) === 'refused'
			&& ($results[6] ?? null) === ['redirect', 'https://site.example/wp-admin/network/']
			&& str_contains((string)($results[7] ?? ''), 'The Shield no longer blocks that request on any site of this network, for anyone, visitors who are not signed in included.')
			&& ($results[8] ?? null) === ['stepped' => [81], 'offers' => []];
	}
	
	/**
	 * RULE: on a network the must-use stage of a site other than the main
	 * one keeps no offer — no adapter runs there to show it — and refuses
	 * the request all the same; the main site's keeps one. Before WordPress
	 * the site cannot be told: that offer is kept, and the network
	 * administrator reads the site it came from. Falsify: hand the kernel
	 * the session on every site — a site no adapter runs on fills the
	 * record.
	 */
	public function onANetworkOnlyTheMainSitesMustUseStageKeepsAnOffer(): bool
	{
		$request = static fn(?bool $wordpress, array $wp): array => ['op' => 'prepend', 'wordpress' => $wordpress, 'server' => ['REQUEST_URI' => '/shop/?action=fx_offer',
			'HTTP_SEC_FETCH_SITE' => 'same-origin', 'HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_DEST' => 'document'], 'get' => ['action' => 'fx_offer'], 'wp' => $wp + self::NETWORK,
			'cookies' => [self::COOKIE => self::EDITOR]];
		$vouched = [['cookie' => self::EDITOR, 'age' => 600]];
		$subsite = $this->stage([$request(true, ['main_site' => false, 'blog_id' => 2]), ['op' => 'state']], vouched: $vouched);
		$main = $this->stage([$request(true, []), ['op' => 'state']], vouched: $vouched);
		$before = $this->stage([$request(null, []), ['op' => 'shown'] + $this->admin(['edit_posts', 'activate_plugins', 'manage_network_plugins'], extra: self::NETWORK)],
			vouched: $vouched);
		
		return $subsite === [[81, true], ['stepped' => [], 'offers' => []]] && $main === [[81, true], ['stepped' => [], 'offers' => [81]]]
			&& $before === [[81, true], [true, [[81, false, 'site.example/shop/']]]];
	}
	
	/**
	 * RULE: the adapter vouches at plugins_loaded for a browser session
	 * WordPress proved by the login cookie whose user may edit posts on the
	 * site, once — and a refusal keeps an offer only for a session vouched
	 * for: before, the editor's refusal keeps none; after, it keeps one. No
	 * vouch for a subscriber, a token's user, a session the cookie does not
	 * prove, an Ajax call, cron, a REST request — with its wp_rest nonce
	 * too, which WordPress runs as the editor — or an XML-RPC call. Falsify:
	 * drop the vouch from plugins_loaded — no refusal ever keeps an offer;
	 * vouch on REST or Ajax — every heartbeat writes the record.
	 */
	public function aSessionIsVouchedForOnlyWhereWordPressProvedItAndItsUserWrites(): bool
	{
		$page = ['server' => ['REQUEST_URI' => '/wp-admin/edit.php']];
		$editor = $this->session();
		$results = $this->stage([
			['op' => 'load'] + $page + $this->session(['read'], cookie: self::OTHER, user: 9),
			['op' => 'vouched'] + $this->session(['read'], cookie: self::OTHER, user: 9),
			['op' => 'load'] + $page + $this->token(),
			['op' => 'load'] + $page + $this->session(proven: false),
			['op' => 'load'] + $page + $this->session(extra: ['doing_ajax' => true]),
			['op' => 'load'] + $page + $this->session(extra: ['doing_cron' => true]),
			['op' => 'load', 'server' => ['REQUEST_URI' => '/wp-json/wp/v2/posts']] + $editor,
			['op' => 'load', 'rest_nonce' => true, 'server' => ['REQUEST_URI' => '/wp-json/wp/v2/posts']] + $editor,
			['op' => 'vouched'] + $editor,
			$this->refusal($editor),
			['op' => 'state'],
			['op' => 'load'] + $page + $editor,
			['op' => 'load'] + $page + $editor,
			['op' => 'vouched'] + $editor,
			$this->refusal($editor),
			['op' => 'state'],
		]);
		$xmlrpc = $this->stage([['op' => 'load', 'define' => ['XMLRPC_REQUEST']] + $page + $editor, ['op' => 'vouched'] + $editor]);
		
		return $results === [null, [0, false], null, null, null, null, null, null, [0, false], ['died', '403'], ['stepped' => [], 'offers' => []], null, null, [1, true],
			['died', '403'], ['stepped' => [], 'offers' => [81]]]
			&& $xmlrpc === [null, [0, false]];
	}
	
	/**
	 * RULE: a refusal keeps an offer only of a machine's block, only for a
	 * request the browser says it sent from the site's own page
	 * (Sec-Fetch-Site same-origin: not none, same-site, cross-site or
	 * absent) as a person can mean it (Sec-Fetch-Mode navigate, cors or
	 * same-origin: not no-cors, websocket or absent) into a page or a
	 * script's call (Sec-Fetch-Dest document or empty: not an image, a frame
	 * or absent), and only for a browser that carries a login cookie: the
	 * rest keep none, and are refused all the same. The adapter's token is
	 * the cookie's, by its name alone. Falsify: hand the kernel a token for a
	 * request without the login cookie — a refusal of anyone's request
	 * becomes an offer; or keep one for any destination — an image on a page
	 * of the site makes one.
	 */
	public function aRefusalKeepsAnOfferOnlyForARequestSentFromTheSitesOwnPageOnPurpose(): bool
	{
		$editor = $this->session();
		$vouched = [['cookie' => self::EDITOR, 'age' => 600]];
		$empty = ['stepped' => [], 'offers' => []];
		$kept = ['stepped' => [], 'offers' => [81]];
		$refused = ['died', '403'];
		$none = $this->stage([
			$this->refusal($editor, 'none'),
			$this->refusal($editor, 'same-site'),
			$this->refusal($editor, 'cross-site'),
			$this->refusal($editor, null),
			$this->refusal($editor, mode: 'no-cors'),
			$this->refusal($editor, mode: 'websocket'),
			$this->refusal($editor, mode: null),
			$this->refusal($editor, dest: 'image'),
			$this->refusal($editor, dest: 'iframe'),
			$this->refusal($editor, dest: null),
			$this->refusal(['cookies' => []] + $editor),
			$this->refusal($editor, action: 'fx_person'),
			['op' => 'state'],
			$this->refusal($editor),
			['op' => 'state'],
		], vouched: $vouched);
		$modes = [];
		foreach(['cors', 'same-origin'] as $mode)
		{
			$modes[] = $this->stage([$this->refusal($editor, mode: $mode), ['op' => 'state']], vouched: $vouched);
		}
		// a script's call from the page
		$modes[] = $this->stage([$this->refusal($editor, mode: 'cors', dest: 'empty'), ['op' => 'state']], vouched: $vouched);
		$who = $this->stage([['op' => 'who'] + $editor, ['op' => 'who', 'cookies' => ['wordpress_logged_in_other' => self::EDITOR]] + $editor]);
		
		return $none === [$refused, $refused, $refused, $refused, $refused, $refused, $refused, $refused, $refused, $refused, $refused, $refused, $empty,
			$refused, $kept]
			&& $modes === [[$refused, $kept], [$refused, $kept], [$refused, $kept]]
			&& count($who) === 2 && is_string($who[0]) && preg_match('~^[0-9a-f]{64}$~D', $who[0]) === 1 && $who[1] === null;
	}
	
	/**
	 * RULE: a row says what was refused, in names alone, every value escaped:
	 * whose refusal it is; when; the rule, its CVE and its finding; then, as
	 * the browser sent it, the method and the path, cut after 120 characters
	 * with an ellipsis (a path of exactly 120 whole); whether it carried a
	 * query and a form body; the names of the fields the rule read; the page
	 * of the site it was sent from. A real refusal hands them on from the
	 * request: the query, the field and the Referer's path on the site's own
	 * host. Falsify: drop a part, cut the path elsewhere, or print a value as
	 * it came — a tag codesafe or the request carries reaches the admin
	 * page.
	 */
	public function aRowSaysWhatWasRefusedAndFromWhereEveryValueEscaped(): bool
	{
		$admin = $this->admin();
		$long = '/' . str_repeat('p', 149);
		$exact = '/' . str_repeat('q', 119);
		$seeded = $this->stage([['op' => 'notice'] + $admin], [
			['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60, 'method' => 'POST', 'path' => $long, 'query' => true, 'body' => true,
				'matched' => ['query:action', 'body:<x>'], 'from' => '/wp-admin/<b>edit</b>.php'],
			['rule' => 83, 'cookie' => self::EDITOR, 'age' => 30, 'path' => $exact],
		]);
		$notice = (string)($seeded[0] ?? '');
		$real = $this->stage([
			$this->refusal($this->session(), server: ['HTTP_REFERER' => 'https://site.example/wp-admin/edit.php?post=1']),
			['op' => 'notice'] + $admin,
		], vouched: [['cookie' => self::EDITOR, 'age' => 600]]);
		
		return str_contains($notice, '<p>Request, as the browser sent it: “<bdi>POST /' . str_repeat('p', 119) . '…</bdi>” · with a query · with a form body · the rule read query:action, body:&lt;x&gt;</p>'
			. '<p>Sent from, as the browser sent it: “<bdi>/wp-admin/&lt;b&gt;edit&lt;/b&gt;.php</bdi>”</p>')
			&& str_contains($notice, '<p>Request, as the browser sent it: “<bdi>GET ' . $exact . '</bdi>”</p>')
			&& preg_match('~<p>Refused for <bdi>o&#039;brien</bdi> \(<bdi>Pat O&#039;Brien</bdi>, Editor\) · \d{4}-\d{2}-\d{2} \d{2}:\d{2} · rule 81 · CVE-2026-0001 · &lt;b&gt;F-1&lt;/b&gt;</p>~', $notice) === 1
			&& str_contains($notice, '<b>') === false && str_contains($notice, '<x>') === false
			&& str_contains((string)($real[1] ?? ''), '<p>Request, as the browser sent it: “<bdi>GET /</bdi>” · with a query · the rule read query:action</p>'
				. '<p>Sent from, as the browser sent it: “<bdi>/wp-admin/edit.php</bdi>”</p>');
	}
	
	/**
	 * RULE: what the browser sent is shown as it was written: an entity in a
	 * path or a Referer — a tag's, a right-to-left mark's — reads as its
	 * characters, never as what it stands for, and the path and the page it
	 * was sent from are cut after 120 characters, in the administrator's
	 * notice, the editor's and on the settings page alike. Falsify: escape
	 * with esc_html(), which leaves an entity as it is — the browser draws
	 * the mark; or cut the request's text elsewhere.
	 */
	public function aRowShowsAnEntityAsWrittenAndCutsALongText(): bool
	{
		$entities = '&lt;b&gt;&rlm;&#x202e;';
		$admin = $this->admin();
		$editor = $this->session();
		$results = $this->stage([
			['op' => 'notice'] + $admin,
			['op' => 'notice'] + $editor,
			['op' => 'settings'] + $admin,
			['op' => 'settings'] + $editor,
		], [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60, 'path' => '/x' . $entities . 'y/' . str_repeat('p', 150),
			'from' => '/wp-admin/' . $entities . '.php' . str_repeat('f', 150)]]);
		$written = 'x&amp;lt;b&amp;gt;&amp;rlm;&amp;#x202e;y/';
		$shown = [];
		foreach($results as $view)
		{
			$view = (string)$view;
			// 120 characters: the path's 26 before the p's, the Referer's 36 before the f's
			$shown[] = str_contains($view, '“<bdi>GET /' . $written . str_repeat('p', 94) . '…</bdi>”')
				&& str_contains($view, '“<bdi>/wp-admin/&amp;lt;b&amp;gt;&amp;rlm;&amp;#x202e;.php' . str_repeat('f', 84) . '…</bdi>”')
				&& str_contains($view, '&rlm;') === false && str_contains($view, '&#x202e;') === false;
		}
		
		return $shown === [true, true, true, true];
	}
	
	/**
	 * RULE: a button's post goes back to the page it was on and keeps its
	 * outcome for the user who pressed it, for the next admin page alone,
	 * which says it once in plain words: stopped for everyone here, visitors
	 * who are not signed in included, until codesafe sets the rule again;
	 * dismissed; the offer gone; nothing changed; or nothing changed until a
	 * person presses the button. Never from the query: a
	 * link naming an outcome says nothing, nor does a stored word the
	 * plugin does not know, nor another user's outcome; a request that is no
	 * button's form keeps no outcome, so it never hides the one before. With
	 * no page to go back to, the dashboard. Falsify: read the outcome from
	 * the query — a link tells an administrator a block stopped that did
	 * not; or keep every outcome — a link opened after the press hides that
	 * the block stopped.
	 */
	public function theOutcomeIsToldOnceToTheUserWhoPressedNeverFromTheQuery(): bool
	{
		$admin = $this->admin();
		$back = 'https://site.example/wp-admin/edit.php?post_type=page';
		$results = $this->stage([
			['op' => 'handle'] + $this->press(true, $admin, server: ['HTTP_REFERER' => $back, 'HTTP_SEC_FETCH_USER' => null]),
			['op' => 'notice'] + $admin,
			['op' => 'handle'] + $this->press(true, $admin, server: ['HTTP_REFERER' => $back]),
			['op' => 'handle'] + $this->press(false, $admin, server: ['REQUEST_METHOD' => 'GET']),
			['op' => 'notice'] + $this->session(),
			['op' => 'notice'] + $admin,
			['op' => 'notice'] + $admin,
			['op' => 'notice', 'get' => ['ovos-codesafe-shield' => 'stepped']] + $admin,
			['op' => 'handle'] + $this->press(false, $admin),
			['op' => 'notice'] + $admin,
			['op' => 'notice', 'wp' => ['transients' => [Adapter::OUTCOME . '1' => '<b>x</b>']]] + $admin,
			['op' => 'handle'] + $this->press(false, $this->session()),
			['op' => 'notice'] + $this->session(),
		], [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60]]);
		$said = static fn(int $at, string $words): bool => str_contains((string)($results[$at] ?? ''), $words);
		
		return ($results[0] ?? null) === ['redirect', $back]
			&& $said(1, 'Nothing was changed: your browser did not say a person pressed the button. To stop that block, press its button yourself. The Shield keeps blocking it.')
			&& str_contains((string)($results[1] ?? ''), '>Stop blocking this here</button>')
			&& ($results[2] ?? null) === ['redirect', $back] && ($results[3] ?? null) === ['redirect', 'https://site.example/wp-admin/'] && ($results[4] ?? null) === ''
			&& $said(5, 'The Shield no longer blocks that request on this site, for anyone, visitors who are not signed in included. codesafe is told, and the block returns when codesafe sets the rule again.')
			&& ($results[6] ?? null) === '' && ($results[7] ?? null) === ''
			&& $said(9, 'That refusal is no longer offered') && ($results[10] ?? null) === ''
			&& $said(12, 'Nothing was changed: only an administrator who may switch plugins off here can answer a refusal');
	}
	
	/**
	 * RULE: a button's post goes back only to a page of this site: a path,
	 * or a URL on the admin's own host and port, the scheme's own port where
	 * none is named; anything else — another port, another scheme's port,
	 * another host, a protocol-relative or backslashed path, no referer —
	 * goes to the admin. WordPress's own referer check compares the host
	 * alone, so the post from another port on the same host goes to the
	 * admin too. Falsify: take wp_get_referer() as it answers — the press
	 * sends the administrator to another server on the site's host.
	 */
	public function theButtonGoesBackOnlyToAPageOfThisSiteOnItsOwnPort(): bool
	{
		$admin = 'https://site.example/wp-admin/';
		$local = 'http://localhost:8080/wp-admin/';
		$pure = Adapter::backTo('https://site.example/wp-admin/edit.php', $admin) === 'https://site.example/wp-admin/edit.php'
			&& Adapter::backTo('https://SITE.example:443/wp-admin/', $admin) === 'https://SITE.example:443/wp-admin/'
			&& Adapter::backTo('/wp-admin/edit.php?x=1', $admin) === '/wp-admin/edit.php?x=1'
			&& Adapter::backTo('https://site.example:8443/wp-admin/', $admin) === $admin
			&& Adapter::backTo('http://site.example/wp-admin/', $admin) === $admin
			&& Adapter::backTo('https://evil.example/wp-admin/', $admin) === $admin
			&& Adapter::backTo('//evil.example/x', $admin) === $admin
			&& Adapter::backTo('/\\evil.example', $admin) === $admin
			&& Adapter::backTo('javascript:alert(1)', $admin) === $admin
			&& Adapter::backTo(false, $admin) === $admin && Adapter::backTo('', $admin) === $admin
			&& Adapter::backTo('http://localhost:8080/wp-admin/x', $local) === 'http://localhost:8080/wp-admin/x'
			&& Adapter::backTo('http://localhost/wp-admin/x', $local) === $local
			&& Adapter::backTo('http://localhost:80/wp-admin/x', 'http://localhost/wp-admin/') === 'http://localhost:80/wp-admin/x';
		$results = $this->stage([['op' => 'handle'] + $this->press(true, $this->admin(), server: ['HTTP_REFERER' => 'https://site.example:8443/wp-admin/'])],
			[['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60]]);
		
		return $pure && $results === [['redirect', 'https://site.example/wp-admin/']];
	}
	
	/**
	 * RULE: the admin reads the browser session from the login cookie as the
	 * browser sent it: WordPress slashes the cookies after plugins_loaded,
	 * and a name with a quote gives another token slashed than the early
	 * stages gave it. The notice and the settings page show the editor their
	 * own refusal and the administrator's press of their other session's
	 * goes through the handler alike; the token the slashed cookie gives is
	 * another. Falsify: hand the
	 * notice or the settings page $_COOKIE as WordPress slashed it — the
	 * editor's refusal is shown to nobody.
	 */
	public function theAdminReadsTheSessionFromTheCookieAsTheBrowserSentIt(): bool
	{
		$editor = ['slashed' => true] + $this->session();
		$results = $this->stage([
			['op' => 'notice'] + $editor,
			['op' => 'shown'] + $editor,
			['op' => 'who'] + $editor,
			['op' => 'who'] + $this->session(),
			['op' => 'settings'] + $editor,
			['op' => 'handle', 'slashed' => true] + $this->press(true, $this->admin(), server: ['HTTP_REFERER' => '/wp-admin/'], rule: 83),
			['op' => 'state'],
		], [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60], ['rule' => 83, 'cookie' => self::ADMIN_OTHER, 'age' => 30]]);
		
		return str_contains((string)($results[0] ?? ''), 'codesafe&#039;s Shield refused this request from your browser.') && ($results[1] ?? null) === [false, []]
			&& is_string($results[2] ?? null) && is_string($results[3] ?? null) && $results[2] !== $results[3]
			&& str_contains((string)($results[4] ?? ''), 'codesafe&#039;s Shield refused this request from your browser.')
			&& ($results[5] ?? null) === ['redirect', '/wp-admin/'] && ($results[6] ?? null) === ['stepped' => [83], 'offers' => [81]];
	}
	
	/**
	 * RULE: a refusal at plugins_loaded asks for none of the plugin's
	 * translations — WordPress loads them from init on and warns of an
	 * earlier call — and says its word in English; from init on it is
	 * translated. Falsify: translate at plugins_loaded — WordPress logs that
	 * the plugin's words were loaded too early.
	 */
	public function aRefusalBeforeInitAsksForNoTranslation(): bool
	{
		$editor = $this->session(extra: ['translations' => ['Forbidden' => 'Verboten']]);
		$results = $this->stage([$this->refusal($editor), $this->refusal(['wp' => ['did' => ['init' => 1]] + $editor['wp']] + $editor)]);
		
		return $results === [['died', '403'], ['died', '403']] && ($this->whole['died'] ?? null) === ['Forbidden', 'Verboten'];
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
		$vouched = [['cookie' => self::EDITOR, 'age' => 600]];
		$stages = [];
		foreach(['prepend' => null, 'must-use' => true] as $stage => $wordpress)
		{
			$stages[$stage] = $this->stage([['op' => 'prepend', 'wordpress' => $wordpress, 'server' => ['REQUEST_URI' => '/?action=fx_offer',
				'HTTP_SEC_FETCH_SITE' => 'same-origin', 'HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_DEST' => 'document'], 'get' => ['action' => 'fx_offer']] + $editor, ['op' => 'shown'] + $editor,
				['op' => 'shown'] + $this->session(cookie: self::OTHER)], vouched: $vouched);
		}
		$stages['adapter'] = $this->stage([$this->refusal($editor), ['op' => 'shown'] + $editor, ['op' => 'shown'] + $this->session(cookie: self::OTHER)],
			vouched: $vouched);
		$host = ['HTTP_HOST' => 'site.example'];
		$who = Prepend::whoOf([self::COOKIE => self::EDITOR], $host, 'seal', [self::COOKIE]);
		$token = is_string($who) && preg_match('~^[0-9a-f]{64}$~D', $who) === 1 && str_contains($who, 'brien') === false;
		$apart = $who !== Prepend::whoOf([self::COOKIE => self::EDITOR], $host, 'other seal', [self::COOKIE])
			&& $who !== Prepend::whoOf([self::COOKIE => self::EDITOR], ['HTTP_HOST' => 'shop.example'], 'seal', [self::COOKIE])
			&& $who !== Prepend::whoOf([self::COOKIE => self::OTHER], $host, 'seal', [self::COOKIE]);
		$alike = $who === Prepend::whoOf([self::COOKIE => self::EDITOR], ['HTTP_HOST' => 'Site.Example.:443'], 'seal', [self::COOKIE])
			&& $who === Prepend::whoOf(['other' => 'x', self::COOKIE => self::EDITOR], $host, 'seal');
		$none = Prepend::whoOf([], $host, 'seal', [self::COOKIE]) === null && Prepend::whoOf([self::COOKIE => ''], $host, 'seal', [self::COOKIE]) === null
			&& Prepend::whoOf([self::COOKIE => self::EDITOR], $host, '', [self::COOKIE]) === null
			&& Prepend::whoOf(['wordpress_logged_in_other' => self::EDITOR], $host, 'seal', [self::COOKIE]) === null;
		$shown = [[false, [[81, true, '']]], [false, []]];
		
		return $stages === ['prepend' => [[81, true], ...$shown], 'must-use' => [[81, true], ...$shown], 'adapter' => [['died', '403'], ...$shown]]
			&& $token && $apart && $alike && $none;
	}
	
	/**
	 * RULE: a refusal someone else makes the editor's browser send creates
	 * at most a notice, never a step back: a page elsewhere that sends it
	 * keeps no offer at all; one sent from the site's own page keeps an
	 * offer, which the editor's own browser cannot answer, a forged post of
	 * the administrator's button — from elsewhere, or without the nonce the
	 * attacker cannot read — changes nothing, and neither does the
	 * administrator's own post of a step back the row never offered, the
	 * rule still refusing the request. Falsify: drop the nonce or the
	 * Sec-Fetch-Site check — the forged post stops the block; or let the
	 * editor's refusal be stepped back — the administrator's press opens it.
	 */
	public function aRefusalAnAttackerInducesLeavesANoticeNeverAStepBack(): bool
	{
		$editor = $this->session();
		$admin = $this->admin();
		$vouched = [['cookie' => self::EDITOR, 'age' => 600]];
		$elsewhere = $this->stage([$this->refusal($editor, 'cross-site'), ['op' => 'state']], vouched: $vouched);
		$key = self::key(self::EDITOR);
		$onSite = $this->stage([
			$this->refusal($editor),
			$this->press(true, $editor, $key),
			$this->press(true, $admin, $key, nonce: null, server: ['HTTP_SEC_FETCH_SITE' => 'cross-site']),
			$this->press(true, $admin, $key, nonce: null),
			$this->press(true, $admin, $key, server: ['HTTP_SEC_FETCH_SITE' => 'cross-site']),
			$this->press(true, $admin, $key),
			['op' => 'state'],
			$this->refusal($editor),
		], vouched: $vouched);
		
		return $elsewhere === [['died', '403'], ['stepped' => [], 'offers' => []]]
			&& $onSite === [['died', '403'], 'refused', ['nonce', ''], ['nonce', ''], 'refused', 'refused', ['stepped' => [], 'offers' => [81]], ['died', '403']];
	}
	
	/**
	 * RULE: a row names whose refusal it is, and shows its buttons only while
	 * that user could have meant it and could have switched the plugin off
	 * themselves: the user is still there, the session WordPress signed them
	 * in with still holds, they may switch plugins off on the site and they
	 * hold the capability the rule names. Otherwise the row says why and has
	 * Dismiss alone, and a press of its step back changes nothing: a
	 * refusal of a rule that names manage_options sent by the administrator's
	 * other browser, the administrator holding edit_posts and
	 * activate_plugins alone; one of a session that ended; one of a session
	 * WordPress no longer knows; the editor's, who may not switch plugins
	 * off. The administrator's step back of their other browser's refusal of
	 * rule 85 goes through. Falsify: drop any one of the four checks, from
	 * the row or from the press — its row shows the button, or its press
	 * stops the block.
	 */
	public function aRowShowsItsButtonsOnlyWhileItsUserCouldHaveMeantIt(): bool
	{
		$admin = $this->admin([...self::ADMIN_CAPS, 'manage_options']);
		$results = $this->stage([
			['op' => 'end', 'cookie' => self::OTHER],
			['op' => 'notice'] + $admin,
			['op' => 'settings'] + $admin,
			$this->press(true, $admin, rule: 84),
			$this->press(true, $admin, self::key(self::OTHER), rule: 83),
			$this->press(true, $admin, self::key(self::STRANGER)),
			$this->press(true, $admin, self::key(self::EDITOR)),
			['op' => 'notice'] + $this->session(),
			$this->press(true, $admin, rule: 85),
			['op' => 'state'],
		], [['rule' => 84, 'cookie' => self::ADMIN_OTHER, 'age' => 300], ['rule' => 83, 'cookie' => self::OTHER, 'age' => 240],
			['rule' => 81, 'cookie' => self::STRANGER, 'age' => 180], ['rule' => 81, 'cookie' => self::EDITOR, 'age' => 150],
			['rule' => 85, 'cookie' => self::ADMIN_OTHER, 'age' => 120]]);
		$rows = static fn(mixed $view): array => array_slice(explode('<div class="ovos-codesafe-shield-offer">', (string)$view), 1);
		$administrator = '<p>Refused for <bdi>admin</bdi> (<bdi>Ada Admin</bdi>, Administrator) · ';
		$editor = '<p>Refused for <bdi>o&#039;brien</bdi> (<bdi>Pat O&#039;Brien</bdi>, Editor) · ';
		// why, then Dismiss alone
		$held = static fn(string $row, string $why): bool => str_contains($row, '<p>' . $why . '</p><div><form') && substr_count($row, '<form') === 1
			&& str_contains($row, '>Dismiss</button>') && str_contains($row, 'Stop blocking') === false;
		// by user, each in the order of their oldest: the administrator's two rows, the editor's two, the one no one is known for
		$expected = static fn(array $rows): bool => str_contains($rows[0] ?? '', $administrator) && str_contains($rows[0], ' · rule 84</p>')
			&& $held($rows[0], 'Not offered to stop: admin does not hold manage_options, which this rule asks of whoever sent the request.')
			&& str_contains($rows[1] ?? '', $administrator) && str_contains($rows[1], ' · rule 85</p>') && substr_count($rows[1], '<form') === 2
			&& str_contains($rows[2] ?? '', $editor) && str_contains($rows[2], ' · rule 83</p>')
			&& $held($rows[2], 'Not offered to stop: the session that sent it has ended, signed out or its login expired.');
		$notice = $rows($results[1] ?? '');
		$settings = $rows($results[2] ?? '');
		$own = $rows($results[7] ?? '');
		
		return $expected($notice) && count($notice) === 3 && str_contains($notice[2], '<p>and 2 more: see ')
			&& $expected($settings) && count($settings) === 5 && str_contains($settings[3], $editor) && str_contains($settings[3], ' · rule 81 · ')
			&& $held($settings[3], 'Not offered to stop: o&#039;brien may not switch plugins off on this site. The block can be stopped in codesafe, or here by an administrator who sends the same request from their own browser.')
			&& str_contains($settings[4], '<p>Refused for a signed-in session WordPress no longer knows · ')
			&& $held($settings[4], 'Not offered to stop: WordPress no longer knows the signed-in session that sent it.')
			&& array_slice($results, 3, 4) === ['refused', 'refused', 'refused', 'refused']
			// the editor's own row: codesafe, or an administrator who sends it again, can stop it
			&& count($own) === 1 && str_contains($own[0], 'If it was your own work, the block can be stopped in codesafe')
			&& ($results[8] ?? null) === 'stepped' && ($results[9] ?? null) === ['stepped' => [85], 'offers' => [84, 83, 81, 81]];
	}
	
	/**
	 * RULE: a session that signs out, every session of a user deleted, and
	 * every session of a user whose new role may no longer edit posts are no
	 * longer vouched for: the record drops them with every offer they kept,
	 * and the plugin forgets whose they were. A role that still may edit
	 * posts keeps them. A user who lost edit_posts by a route no hook tells
	 * of loses every session's vouch at the next page they open. Falsify:
	 * leave the vouch at sign-out, deletion or a lost role, or for a
	 * capability taken by another route — the session's refusals stay
	 * offered until the vouch lapses.
	 */
	public function aSessionSignedOutDeletedOrDemotedIsVouchedForNoLonger(): bool
	{
		$seeds = [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 120], ['rule' => 83, 'cookie' => self::OTHER, 'age' => 60],
			['rule' => 83, 'cookie' => self::ADMIN, 'age' => 30]];
		$signedOut = $this->stage([
			['op' => 'sessions'],
			['op' => 'signout'] + $this->session(),
			['op' => 'sessions'],
			['op' => 'state'],
			['op' => 'vouched'] + $this->session(),
			['op' => 'vouched'] + $this->session(cookie: self::OTHER),
		], $seeds);
		$gone = $this->stage([['op' => 'gone', 'user' => 7], ['op' => 'sessions'], ['op' => 'state'], ['op' => 'vouched'] + $this->session()], $seeds);
		$demoted = $this->stage([
			['op' => 'role', 'user' => 7, 'caps' => ['edit_posts', 'upload_files']],
			['op' => 'sessions'],
			['op' => 'role', 'user' => 7, 'caps' => ['read']],
			['op' => 'sessions'],
			['op' => 'state'],
		], $seeds);
		// the editor's edit_posts taken without a role's hook: their next page
		$taken = ["o'brien" => [7, 'pat@site.example', ['read'], "Pat O'Brien", ['editor']]] + self::USERS;
		$elsewhere = $this->stage([
			['op' => 'load', 'server' => ['REQUEST_URI' => '/wp-admin/profile.php']] + $this->session(['read'], extra: ['users' => $taken]),
			['op' => 'sessions'],
			['op' => 'state'],
			['op' => 'vouched'] + $this->session(cookie: self::OTHER),
		], $seeds);
		
		return $signedOut === [[7, 7, 1], null, [7, 1], ['stepped' => [], 'offers' => [83, 83]], [2, false], [2, true]]
			&& $gone === [null, [1], ['stepped' => [], 'offers' => [83]], [1, false]]
			&& $demoted === [null, [7, 7, 1], null, [1], ['stepped' => [], 'offers' => [83]]]
			&& $elsewhere === [null, [1], ['stepped' => [], 'offers' => [83]], [1, false]];
	}
	
	/**
	 * RULE: the plugin notes whose session it vouches for when it vouches,
	 * written once a VOUCH_AGAIN: a user who may edit posts, signed in by the
	 * login cookie; a subscriber's session is not noted. Falsify: note no
	 * one — every row names a session WordPress no longer knows; or write it
	 * on every page.
	 */
	public function theVouchNotesWhoseSessionItIs(): bool
	{
		$page = ['server' => ['REQUEST_URI' => '/wp-admin/edit.php']];
		$results = $this->stage([
			['op' => 'load'] + $page + $this->session(['read'], cookie: self::OTHER, user: 9),
			['op' => 'sessions'],
			['op' => 'load'] + $page + $this->session(),
			['op' => 'load', 'fresh' => true] + $page + $this->session(),
			['op' => 'sessions'],
			$this->refusal($this->session()),
			['op' => 'notice'] + $this->admin(),
		], owners: [self::OTHER => 9, self::EDITOR => 7]);
		$notice = (string)($results[6] ?? '');
		$writes = $this->whole['writes'][Adapter::SESSIONS] ?? null;
		// on a network the network's own option
		$network = $this->stage([['op' => 'load'] + $page + $this->session(extra: self::NETWORK), ['op' => 'sessions']], owners: [self::EDITOR => 7]);
		
		// two pages, one write: the session is noted once a VOUCH_AGAIN
		return array_slice($results, 0, 6) === [null, [], null, null, [7], ['died', '403']] && $writes === 1
			&& str_contains($notice, '<p>Refused for <bdi>o&#039;brien</bdi> (<bdi>Pat O&#039;Brien</bdi>, Editor) · ')
			&& str_contains($notice, 'Not offered to stop: o&#039;brien may not switch plugins off on this site.')
			&& $network === [null, [7]];
	}
	
	/**
	 * RULE: the sessions noted keep as the record's vouches do: for twelve
	 * hours, the 50 that lapse last, the one that lapses first leaving first;
	 * one past its time names no one. Falsify: keep one more, drop the
	 * newest, or read a lapsed one — a row names a user for a session whose
	 * vouch is gone.
	 */
	public function theSessionsNotedLapseAsTheVouchesDo(): bool
	{
		$noted = [];
		for($i = 0; $i < 50; $i++)
		{
			$noted[] = [str_pad(dechex($i), 64, '0', STR_PAD_LEFT), 9, 12 * 3600 - 600 - $i];
		}
		$full = $this->stage([['op' => 'load', 'server' => ['REQUEST_URI' => '/wp-admin/edit.php']] + $this->session(), ['op' => 'sessions']], owners: [],
			noted: $noted);
		$lapsed = $this->stage([['op' => 'notice'] + $this->admin()], [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60]], noted: [[self::EDITOR, 7, -1]]);
		$users = $full[1] ?? [];
		
		return is_array($users) && count($users) === 50 && $users[0] === 7 && count(array_keys($users, 9, true)) === 49
			&& str_contains((string)($lapsed[0] ?? ''), '<p>Refused for a signed-in session WordPress no longer knows · ');
	}
	
	/**
	 * RULE: the record keeps 50 vouched sessions and 20 offers at most, and
	 * a vouch for twelve hours: the 51st session vouched for pushes out the
	 * one vouched for longest ago, a 21st offer one of the session holding
	 * the most, and a refusal of a session vouched for more than twelve hours
	 * ago keeps no offer. Falsify: raise a cap or the vouch's life — the
	 * record grows past it, or a session seen once keeps offers for longer.
	 */
	public function theRecordKeepsItsVouchesAndOffersWithinTheirCaps(): bool
	{
		// a login cookie of its own for session $i
		$cookie = static fn(int $i): string => 'u' . $i . '|1999999999|' . str_pad((string)$i, 43, 'x', STR_PAD_LEFT) . '|hmac';
		$vouched = [];
		for($i = 0; $i <= 50; $i++)
		{
			$vouched[] = ['cookie' => $cookie($i), 'age' => 3000 - $i];
		}
		$sessions = $this->stage([['op' => 'vouched'] + $this->session(cookie: $cookie(0)), ['op' => 'vouched'] + $this->session(cookie: $cookie(50))],
			vouched: $vouched);
		$seeds = [];
		for($i = 0; $i < 21; $i++)
		{
			$seeds[] = ['rule' => [81, 83, 84][$i % 3], 'cookie' => $cookie(intdiv($i, 3)), 'age' => 3000 - 20 * $i];
		}
		$offers = $this->stage([['op' => 'state']], $seeds);
		$life = [];
		foreach([12 * 3600 + 60, 12 * 3600 - 60] as $age)
		{
			$life[] = $this->stage([$this->refusal($this->session()), ['op' => 'state']], vouched: [['cookie' => self::EDITOR, 'age' => $age]]);
		}
		$refused = ['died', '403'];
		
		return $sessions === [[50, false], [50, true]] && count($offers[0]['offers'] ?? []) === 20
			&& $life === [[$refused, ['stepped' => [], 'offers' => []]], [$refused, ['stepped' => [], 'offers' => [81]]]];
	}
	
	/**
	 * RULE: one browser session keeps three offers at most, its oldest
	 * leaving for a fourth, and none within ten seconds of its last: a
	 * script that trips rule after rule fills three rows, never the record.
	 * Falsify: keep a fourth, or one five seconds after the last — one
	 * session's script pushes everyone else's rows out.
	 */
	public function oneSessionKeepsThreeOffersOneEveryTenSeconds(): bool
	{
		$capped = $this->stage([['op' => 'state']], [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 400], ['rule' => 83, 'cookie' => self::EDITOR, 'age' => 300],
			['rule' => 84, 'cookie' => self::EDITOR, 'age' => 200], ['rule' => 85, 'cookie' => self::EDITOR, 'age' => 100]]);
		$gap = $this->stage([['op' => 'state']], [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 100], ['rule' => 83, 'cookie' => self::EDITOR, 'age' => 95],
			['rule' => 84, 'cookie' => self::OTHER, 'age' => 95]]);
		
		return $capped === [['stepped' => [], 'offers' => [83, 84, 85]]] && $gap === [['stepped' => [], 'offers' => [81, 84]]];
	}
	
	/**
	 * RULE: a vouch waits for the record's lock another process holds, and
	 * past the wait writes nothing: the session is not vouched for, and a
	 * refusal keeps no offer. Falsify: take the lock as held whatever
	 * flock() says — two writers replace each other's records.
	 */
	public function aVouchWhileAnotherProcessHoldsTheRecordWritesNothing(): bool
	{
		$page = ['server' => ['REQUEST_URI' => '/wp-admin/edit.php']];
		$results = $this->stage([['op' => 'hold'], ['op' => 'load'] + $page + $this->session(), ['op' => 'vouched'] + $this->session(), $this->refusal($this->session()),
			['op' => 'state']]);
		
		return $results === [true, null, [0, false], ['died', '403'], ['stepped' => [], 'offers' => []]];
	}
	
	/**
	 * RULE: where no one here could switch the Shield off, no row has a
	 * button and each says why: the plugin is not switched on in the plugins
	 * list (a must-use plugin or the configuration loads it), or a
	 * CODESAFE_SHIELD_* constant holds the Shield on; a press of the step
	 * back changes nothing, and the editor is not told an administrator can
	 * stop it. Falsify: offer the buttons whatever loads the plugin — an
	 * administrator stops a block they could not switch off.
	 */
	public function noRowHasAButtonWhereTheShieldIsPinnedOn(): bool
	{
		$admin = $this->admin();
		$seeds = [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60], ['rule' => 83, 'cookie' => self::EDITOR, 'age' => 30]];
		$listed = ['listed' => false];
		$unlisted = $this->stage([
			['op' => 'notice'] + $this->admin(extra: $listed),
			$this->press(true, $this->admin(extra: $listed)),
			['op' => 'notice'] + $this->session(extra: $listed),
			['op' => 'state'],
		], $seeds);
		$constant = $this->stage([
			['op' => 'notice', 'define' => ['CODESAFE_SHIELD_ENFORCE']] + $admin,
			$this->press(true, $admin),
			['op' => 'state'],
		], $seeds);
		$kept = ['stepped' => [], 'offers' => [81, 83]];
		// each row says why, with Dismiss alone
		$why = static fn(mixed $view, string $words): bool => substr_count((string)$view, '<p>' . $words . '</p><div><form') === 2
			&& substr_count((string)$view, '<form') === 2 && str_contains((string)$view, 'Stop blocking') === false;
		
		return $why($unlisted[0] ?? '', 'Not offered to stop: this plugin is not switched on in the plugins list, a must-use plugin or this site&#039;s configuration loads it, so it cannot be switched off here. Change it there.')
			&& ($unlisted[1] ?? null) === 'refused' && str_contains((string)($unlisted[2] ?? ''), 'can be stopped') === false
			&& str_contains((string)($unlisted[2] ?? ''), 'refused this request from your browser') && ($unlisted[3] ?? null) === $kept
			&& $why($constant[0] ?? '', 'Not offered to stop: this site&#039;s configuration pins the Shield on. Change it there.')
			&& ($constant[1] ?? null) === 'refused' && ($constant[2] ?? null) === $kept;
	}
	
	/**
	 * RULE: a flood reads as what it is: the administrator's notice groups
	 * the rows by the user each was refused for, a user with more than three
	 * gets one line that counts them, the rows folded under it, and the
	 * notice shows three entries, then how many rows more the settings page
	 * lists, which lists them all. Falsify: show every row in the notice —
	 * one user's script pushes everyone else's out of sight; or fold no
	 * user's rows.
	 */
	public function aFloodOfRefusalsReadsAsOneLineAndTheNoticeShowsThreeEntries(): bool
	{
		$admin = $this->admin();
		$results = $this->stage([['op' => 'notice'] + $admin, ['op' => 'settings'] + $admin], [
			['rule' => 81, 'cookie' => self::EDITOR, 'age' => 600], ['rule' => 83, 'cookie' => self::EDITOR, 'age' => 500],
			['rule' => 84, 'cookie' => self::EDITOR, 'age' => 400], ['rule' => 81, 'cookie' => self::OTHER, 'age' => 300],
			['rule' => 83, 'cookie' => self::ADMIN, 'age' => 200], ['rule' => 83, 'cookie' => self::ADMIN_OTHER, 'age' => 150],
			['rule' => 81, 'cookie' => self::ADMIN, 'age' => 100],
		]);
		$folded = '<details class="ovos-codesafe-shield-offers"><summary>4 refusals for <bdi>o&#039;brien</bdi> (<bdi>Pat O&#039;Brien</bdi>, Editor) in the last hour</summary>';
		$notice = (string)($results[0] ?? '');
		$settings = (string)($results[1] ?? '');
		$inside = static fn(string $view): int => substr_count((string)preg_replace('~^.*?<details[^>]*>(.*?)</details>.*$~s', '$1', $view), '<div class="ovos-codesafe-shield-offer">');
		
		return substr_count($notice, $folded) === 1 && $inside($notice) === 4 && substr_count($notice, '<div class="ovos-codesafe-shield-offer">') === 6
			&& str_contains($notice, '</details><div class="ovos-codesafe-shield-offer"><p>From your browser · ')
			&& str_contains($notice, '<p>and 1 more: see <a href="https://site.example/wp-admin/options-general.php?page=ovos-codesafe">Settings → ovos codesafe</a></p>')
			&& substr_count($settings, $folded) === 1 && $inside($settings) === 4 && substr_count($settings, '<div class="ovos-codesafe-shield-offer">') === 7
			&& str_contains($settings, 'more: see') === false;
	}
	
	/**
	 * RULE: a row names its user login first, then the display name — which
	 * a user chooses for themselves — as written, an entity shown as its
	 * characters, cut after 120 characters as the path is, then the role, in
	 * the notice and on the settings page alike. Falsify: print the name with
	 * esc_html(), which leaves an entity as it is — a right-to-left mark in a
	 * nickname turns the line around; leave it whole — a long name reads as
	 * "Site Administrator" and pushes the login out of sight; or cut it by
	 * bytes — a name in another script ends in half a character.
	 */
	public function aRowNamesItsUserByLoginThenTheirNameAsWrittenAndCut(): bool
	{
		$users = ["o'brien" => [7, 'pat@site.example', ['edit_posts'], 'Site Administrator&rlm;&#x202e;' . str_repeat('ñ', 150), ['editor']]] + self::USERS;
		$results = $this->stage([['op' => 'notice'] + $this->admin(), ['op' => 'settings'] + $this->admin()], [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60]],
			users: $users);
		// 120 characters: the name's 31 before the ñ's
		$named = '<p>Refused for <bdi>o&#039;brien</bdi> (<bdi>Site Administrator&amp;rlm;&amp;#x202e;' . str_repeat('ñ', 89) . '…</bdi>, Editor) · ';
		$shown = [];
		foreach($results as $view)
		{
			$shown[] = str_contains((string)$view, $named) && str_contains((string)$view, '&rlm;') === false && str_contains((string)$view, '&#x202e;') === false;
		}
		
		return $shown === [true, true];
	}
	
	/**
	 * RULE: one user's browser sessions are vouched for three at a time: a
	 * fourth's vouch withdraws the oldest of the others — the one whose
	 * vouch lapses first — with its offers. A contributor who signs in twenty
	 * times and sends a refused request from each keeps three offers, and an
	 * editor's refusal still keeps its own. Beside a kernel that cannot take
	 * a vouch back, the fourth is vouched for all the same, and the plugin
	 * forgets the oldest. Falsify: vouch for every session — the
	 * contributor's twenty offers fill the record and the editor's refusal
	 * keeps none; keep four; withdraw the newest — the session about to lapse
	 * stays and a fresh one goes; or ask a kernel without unvouch() to take
	 * one back — the fourth sign-in is never vouched for.
	 */
	public function oneAccountsManySignInsNeverCrowdOutAnotherUsersOffer(): bool
	{
		$page = ['server' => ['REQUEST_URI' => '/wp-admin/edit.php']];
		$users = self::USERS + ['mallory' => [11, 'mal@site.example', ['edit_posts'], 'Mal Lory', ['contributor']]];
		$owners = [self::EDITOR => 7];
		$cookies = [];
		$contributor = [];
		$loads = [];
		$refusals = [];
		for($i = 0; $i < 20; $i++)
		{
			$cookie = 'mallory|1999999999|' . str_pad((string)$i, 43, 'm', STR_PAD_LEFT) . '|hmac';
			$cookies[] = $cookie;
			$owners[$cookie] = 11;
			$contributor[$i] = $this->session(cookie: $cookie, user: 11);
			// each sign-in a request of its own
			$loads[] = ['op' => 'load', 'fresh' => true] + $page + $contributor[$i];
			$refusals[] = $this->refusal($contributor[$i]);
		}
		$results = $this->stage([...$loads, ['op' => 'sessions'], ['op' => 'vouched'] + $contributor[16], ['op' => 'vouched'] + $contributor[17], ...$refusals,
			$this->refusal($this->session()), ['op' => 'state'], ['op' => 'vouched'] + $this->session()], vouched: [['cookie' => self::EDITOR, 'age' => 600]],
			users: $users, owners: $owners);
		$older = $this->stage([...array_slice($loads, 0, 4), ['op' => 'sessions'], ['op' => 'vouched'] + $contributor[3]], users: $users, owners: $owners,
			without: ['unvouch']);
		// three sessions noted out of their order, the second the soonest to lapse: the fourth sign-in withdraws that one
		$lapsing = $this->stage([$loads[3], ['op' => 'vouched'] + $contributor[1], ['op' => 'vouched'] + $contributor[0], ['op' => 'vouched'] + $contributor[2],
			['op' => 'vouched'] + $contributor[3]], vouched: array_map(static fn(string $cookie): array => ['cookie' => $cookie, 'age' => 600], array_slice($cookies, 0, 3)),
			users: $users, owners: $owners, noted: [[$cookies[0], 11, 300], [$cookies[1], 11, 100], [$cookies[2], 11, 200]]);
		
		return array_slice($results, 20, 3) === [[11, 11, 11, 7], [4, false], [4, true]]
			&& array_slice($results, 23, 21) === array_fill(0, 21, ['died', '403'])
			&& array_slice($results, 44) === [['stepped' => [], 'offers' => [81, 81, 81, 81]], [4, true]]
			&& $older === [null, null, null, null, [11, 11, 11], [4, true]]
			&& $lapsing === [null, [3, false], [3, true], [3, true], [3, true]];
	}
	
	/**
	 * RULE: a vouch the store did not take is not asked again for an hour,
	 * from the next request on too, where no APCu keeps the kernel's word:
	 * while another process holds the record's lock the editor's page
	 * vouches nothing; with the lock free, a new request still asks nothing;
	 * once the transient lapses, the next page vouches. Falsify: keep the
	 * failure for the request alone — every page of every editor waits for
	 * the lock again and logs it.
	 */
	public function aVouchTheStoreDidNotTakeIsNotAskedAgainWithinTheHour(): bool
	{
		$page = ['server' => ['REQUEST_URI' => '/wp-admin/edit.php']];
		$editor = $this->session();
		$results = $this->stage([
			['op' => 'hold'],
			['op' => 'load'] + $page + $editor,
			['op' => 'release'],
			['op' => 'load', 'fresh' => true] + $page + $editor,
			['op' => 'vouched'] + $editor,
			['op' => 'load', 'fresh' => true] + $page + $this->session(extra: ['transients' => []]),
			['op' => 'vouched'] + $editor,
		]);
		
		return $results === [true, null, true, null, [0, false], null, [1, true]];
	}
	
	/**
	 * RULE: the sessions option is read only where it is needed: an offer
	 * shown or pressed, a session about to be vouched for anew, a user
	 * without edit_posts whose session the record still vouches for — never
	 * for an admin page without an offer, a page of a session vouched for
	 * within the hour, or a subscriber's page. Falsify: read it before an
	 * offer is known, or note the session on every page.
	 */
	public function theSessionsOptionIsReadOnlyWhereItIsNeeded(): bool
	{
		$page = ['server' => ['REQUEST_URI' => '/wp-admin/edit.php']];
		$results = $this->stage([
			['op' => 'notice'] + $this->admin(),
			['op' => 'reads'],
			['op' => 'load'] + $page + $this->session(['read'], cookie: self::OTHER, user: 9),
			['op' => 'reads'],
			['op' => 'load', 'fresh' => true] + $page + $this->session(),
			['op' => 'reads'],
			['op' => 'load', 'fresh' => true] + $page + $this->session(),
			['op' => 'reads'],
			$this->refusal($this->session()),
			['op' => 'notice'] + $this->admin(),
			['op' => 'reads'],
		], owners: [self::OTHER => 9, self::EDITOR => 7]);
		
		return [$results[1] ?? null, $results[3] ?? null, $results[5] ?? null, $results[7] ?? null, $results[10] ?? null] === [0, 0, 1, 1, 2]
			&& ($this->whole['writes'][Adapter::SESSIONS] ?? null) === 1;
	}
	
	/**
	 * RULE: a session noted holds to the second before its time, and is
	 * noted again only once its vouch is a VOUCH_AGAIN old: with exactly
	 * VOUCH_LIFE - VOUCH_AGAIN left it is written anew, with a second more
	 * it is not; at its own second it names no one. Falsify: read it at its
	 * own second — a row names a user whose vouch is gone; or skip the
	 * renewal at the hour — the plugin forgets whose a session is an hour
	 * before the record does.
	 */
	public function aSessionNotedHoldsToTheSecond(): bool
	{
		$left = Ruleset::VOUCH_LIFE - Ruleset::VOUCH_AGAIN;
		$results = $this->stage([
			['op' => 'noted', 'at' => $left - 1],
			['op' => 'noted', 'at' => $left],
			['op' => 'remember', 'cookie' => self::EDITOR, 'user' => 7, 'at' => -1],
			['op' => 'remember', 'cookie' => self::EDITOR, 'user' => 7, 'at' => 0],
		], owners: [], noted: [[self::EDITOR, 7, $left]]);
		
		return $results === [[7], [], false, true];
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
		int $user = 7,
	): array
	{
		return ['wp' => $extra + ['logged_in' => true, 'user_id' => $user, 'cookie_user' => $proven ? $user : false, 'current_caps' => $caps, 'filters' => [],
			'doing_ajax' => false, 'serving_rest' => false, 'doing_cron' => false, 'multisite' => false, 'main_site' => true, 'blog_id' => 1],
			'auth_cookie' => $proven ? true : null, 'cookies' => [self::COOKIE => $cookie]];
	}
	
	/** the administrator, user 1, signed in by the login cookie in their browser session */
	protected function admin(
		array $caps = self::ADMIN_CAPS,
		bool $proven = true,
		array $extra = [],
	): array
	{
		return $this->session($caps, self::ADMIN, $proven, $extra, 1);
	}
	
	/** a user another plugin signs in by a token, the browser's login cookie sent all the same */
	protected function token(
		int $user = 7,
		array $caps = ['edit_posts'],
		string $cookie = self::EDITOR,
	): array
	{
		return ['wp' => ['logged_in' => false, 'user_id' => 0, 'current_caps' => $caps, 'filters' => [], 'doing_ajax' => false, 'serving_rest' => false,
			'doing_cron' => false], 'auth_cookie' => null, 'cookies' => [self::COOKIE => $cookie], 'token_user' => $user];
	}
	
	/**
	 * The request rule 81 refuses — $action names another rule's — a page in
	 * the tab navigated to from the site's own page unless $site, $mode and
	 * $dest say otherwise (null: no such header)
	 */
	protected function refusal(
		array $session,
		?string $site = 'same-origin',
		?string $mode = 'navigate',
		array $server = [],
		?string $dest = 'document',
		string $action = 'fx_offer',
	): array
	{
		return ['op' => 'judge', 'server' => $server + ['REQUEST_URI' => '/?action=' . $action, 'HTTP_SEC_FETCH_SITE' => $site, 'HTTP_SEC_FETCH_MODE' => $mode,
			'HTTP_SEC_FETCH_DEST' => $dest], 'get' => ['action' => $action]] + $session;
	}
	
	/**
	 * A button of rule $rule's offer kept for the browser session $key names
	 * (the administrator's other one unless given), pressed by a person and
	 * posted to admin-post.php as a navigation from the site's own page:
	 * $nonce true for the one WordPress made for it, null for none, [action,
	 * rule, at, key] for another's, a string as it is
	 */
	protected function press(
		bool $stepBack,
		array $session,
		?string $key = null,
		mixed $nonce = true,
		array $server = [],
		?array $post = null,
		string $page = 'admin-post.php',
		int $rule = 81,
	): array
	{
		$key ??= self::key(self::ADMIN_OTHER);
		$action = $stepBack ? Adapter::ACTION_STEP_BACK : Adapter::ACTION_DISMISS;
		$press = ['op' => 'confirm', 'step' => $stepBack, 'server' => $server + ['REQUEST_METHOD' => 'POST', 'HTTP_SEC_FETCH_SITE' => 'same-origin',
			'HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_USER' => '?1', 'REQUEST_URI' => '/wp-admin/admin-post.php'],
			'post' => $post ?? ['action' => $action, 'rule' => (string)$rule, 'at' => (string)self::AT, 'key' => $key], 'pagenow' => $page] + $session;
		if($nonce !== null)
		{
			$press['nonce'] = $nonce === true ? [$action, $rule, self::AT, $key] : $nonce;
		}
		
		return $press;
	}
	
	/** the record's key of the browser session $cookie names on the stage's host: the sha256 of the token every stage makes */
	protected static function key(
		string $cookie,
	): string
	{
		return hash('sha256', (string)Prepend::whoOf([self::COOKIE => $cookie], ['HTTP_HOST' => 'site.example'], Kernel::sealKey('stage-key'), [self::COOKIE]));
	}
	
	/** the offers of rules 83 and 81 of the administrator's other browser session, kept two minutes and a minute ago */
	protected function seeds(): array
	{
		return [['rule' => 83, 'cookie' => self::ADMIN_OTHER, 'age' => 120], ['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60]];
	}
	
	/**
	 * tests/files/offer-stage.file.php once, under php-cgi (the CLI where
	 * $cli says so), with the rules, the offers to seed, the sessions
	 * vouched for, the site's accounts, whose session each login cookie is,
	 * the sessions noted besides ([login cookie or key, user, seconds left]),
	 * the kernel methods an older copy lacks ($without) and the steps: what
	 * each step gave. The test is skipped without php-cgi
	 */
	protected function stage(
		array $steps,
		array $seed = [],
		bool $cli = false,
		array $vouched = [],
		array $users = self::USERS,
		array $owners = self::OWNERS,
		array $noted = [],
		array $without = [],
	): array
	{
		$binary = $cli ? PHP_BINARY : $this->cgiBinary();
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'offer-stage.file.php';
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-offer-stage-' . uniqid();
		mkdir($dir, 0700, true);
		$given = $dir . DIRECTORY_SEPARATOR . 'stage.json';
		file_put_contents($given, (string)json_encode(['dir' => $dir, 'rules' => self::RULES, 'seed' => $seed, 'vouched' => $vouched, 'users' => $users,
			'owners' => $owners, 'noted' => $noted, 'kernel_without' => $without, 'steps' => $steps]));
		$environment = ['OVOS_OFFER_STAGE' => $given, 'GATEWAY_INTERFACE' => 'CGI/1.1', 'SCRIPT_FILENAME' => $file, 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/'];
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
		$this->whole = is_array($decoded) ? $decoded : [];
		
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

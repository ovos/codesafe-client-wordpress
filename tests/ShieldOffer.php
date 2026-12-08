<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\ScanRunner;
use Ovos\Codesafe\Settings;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;
use Ovos\Test\Internal;
use ReflectionMethod;
use Throwable;

use function array_diff;
use function array_fill;
use function array_fill_keys;
use function array_filter;
use function array_intersect;
use function array_keys;
use function array_map;
use function array_replace;
use function array_slice;
use function array_unique;
use function basename;
use function count;
use function dechex;
use function dirname;
use function explode;
use function fclose;
use function file_get_contents;
use function file_put_contents;
use function filesize;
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
use function range;
use function rmdir;
use function scandir;
use function str_contains;
use function str_ends_with;
use function str_pad;
use function str_repeat;
use function str_replace;
use function str_starts_with;
use function stream_get_contents;
use function substr;
use function substr_count;
use function sys_get_temp_dir;
use function time;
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
	
	/** the query of the page a press goes back to: the mark that an outcome waits there */
	protected const array ANSWERED = [Adapter::ANSWERED => '1'];
	
	/** the last stage's whole answer: its results, the nonces checked, the reports, wp_die()'s messages, how often each option was written */
	protected array $whole = [];
	
	/** what the stage's process left at its very end (offer-stage.file.php's last shutdown function), null where it wrote nothing */
	protected ?array $after = null;
	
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
			&& preg_match('~<p>From your browser · [^<]*rule 83</p>.*?GET /a/.*?<p>From your account, in another browser · .*?GET /c/'
				. '.*?<p>Refused for <bdi>o&#039;brien</bdi> \(<bdi>Pat O&#039;Brien</bdi>, Editor\) · .*?GET /b/~s', $notice) === 1
			&& substr_count($notice, 'From your browser') === 1 && str_contains($notice, '<code>') === false
			&& str_contains($notice, 'rule 81 · CVE-2026-0001 · &lt;b&gt;F-1&lt;/b&gt;') && str_contains($notice, '<b>') === false
			&& substr_count($notice, 'codesafe&#039;s Shield refused this request. Stop blocking it only if it was work someone here meant to do: the request then goes through on this site for everyone, visitors who are not signed in included, and the rule only reports it for 30 days, or until codesafe sets it again.') === 2
			&& preg_match_all('~class="button button-primary">Dismiss</button></form><form [^>]*>.*?class="button button-secondary">Stop blocking this here</button>~s', $notice) === 2
			&& preg_match('~<p>' . preg_quote($elsewhere, '~') . '</p><div><form [^>]*>(?:(?!</form>).)*class="button button-secondary">Dismiss</button></form></div></div>~s', $notice) === 1
			&& substr_count($notice, 'there is no undo here') === 1 && str_contains($notice, 'name="_wp_http_referer"') === false
			&& str_contains($notice, 'action="https://site.example/wp-admin/admin-post.php"');
		// each row's forms name its own session's key, and each form's nonce is its own
		$keys = preg_match_all('~name="key" value="([0-9a-f]{64})"~', $notice, $found) === 5
			&& $found[1] === [self::key(self::ADMIN), self::key(self::ADMIN), self::key(self::ADMIN_OTHER), self::key(self::ADMIN_OTHER), self::key(self::EDITOR)];
		$nonces = preg_match_all('~<input type="hidden" name="ovos_codesafe_shield_nonce" value="([0-9a-f]{10})">~', $notice, $made) === 5 && count(array_unique($made[1])) === 5;
		$own = (string)($results[3] ?? '');
		$read = str_contains($own, '<p>Request, as the browser sent it: “<bdi>GET /b/</bdi>”</p>') && str_contains($own, 'GET /a/') === false
			&& str_contains($own, 'codesafe&#039;s Shield refused this request from your browser. If it was your own work, the block can be stopped in codesafe, or by an administrator of this site who sends the same request from their own browser.')
			&& str_contains($own, '<form') === false && str_contains($own, '<button') === false && str_contains($own, 'Refused for') === false
			&& str_contains($own, 'From your browser') === false;
		$settings = (string)($results[8] ?? '');
		$editorsSection = (string)($results[9] ?? '');
		$who = 'A refusal can be stopped here only by the user it was refused for, from any of their browsers, where they could switch this plugin off. Any other user&#039;s is stopped in codesafe, or by an administrator who sends the same request from their own browser.';
		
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
	 * without that capability cannot stop it, and is told the rule asks it
	 * (`unable`, not the sentence for who may answer); the kernel counts the
	 * rule's capability only for a caller who also may switch plugins off
	 * (Adapter::answering()). The administrator holding both stops it by the
	 * session key of their other browser, and the plugin keeps that step
	 * back beside the record (Adapter::STEPPED); a press that stopped
	 * nothing keeps none. Falsify: ask the rule's capability alone — the
	 * editor, or a script in the editor's browser, stops the block; or keep
	 * no step back — a record replaced loses it unsaid.
	 */
	public function onlyAnAdministratorAnswersWhateverTheRuleNames(): bool
	{
		$results = $this->stage([
			$this->press(true, $this->session()),
			$this->press(false, $this->session()),
			['op' => 'state'],
			$this->press(true, $this->admin(['activate_plugins'])),
			['op' => 'kept'],
			['op' => 'answering', 'capability' => 'edit_posts'] + $this->session(),
			['op' => 'answering', 'capability' => 'edit_posts'] + $this->admin(),
			['op' => 'answering', 'capability' => 'manage_options'] + $this->admin(),
			$this->press(true, $this->admin()),
			['op' => 'state'],
			['op' => 'kept'],
		], [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60]]);
		// what each refusal tells the user on the next admin page
		$told = $this->stage([
			['op' => 'handle'] + $this->press(true, $this->admin(['activate_plugins'])),
			['op' => 'notice', 'get' => self::ANSWERED] + $this->admin(['activate_plugins']),
			['op' => 'handle'] + $this->press(true, $this->session()),
			['op' => 'notice', 'get' => self::ANSWERED] + $this->session(),
		], [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60]]);
		$sentence = static fn(mixed $view): string => (string)preg_replace('~^.*?<div class="notice notice-error is-dismissible"><p>(.*?)</p></div>.*$~s', '$1', (string)$view);
		
		return $results === ['refused', 'refused', ['stepped' => [], 'offers' => [81]], 'unable', [], false, true, false, 'stepped', ['stepped' => [81], 'offers' => []],
			[81 => self::AT]]
			&& $sentence($told[1] ?? '') === 'Nothing was changed: stopping this block asks for edit_posts, which you do not hold. The Shield keeps blocking it.'
			&& $sentence($told[3] ?? '') === 'Nothing was changed: only an administrator who may switch plugins off here can answer a refusal, signed in, with its button on a page of this site. The Shield keeps blocking it.';
	}
	
	/**
	 * RULE: an admin page reads the record for offers only where the
	 * ruleset it was judged by holds one (Ruleset::offersHeld()): with none,
	 * the offers are not asked of the record again in that request — an
	 * offer a refusal keeps meanwhile waits for the next page, which shows
	 * it. Falsify: ask the record on every admin page — the page reads it a
	 * second time, and the offer kept meanwhile is shown at once.
	 */
	public function anAdminPageWithoutAnOfferReadsTheRecordOnce(): bool
	{
		$screen = ['define' => ['WP_BLOG_ADMIN'], 'bare' => true, 'server' => ['REQUEST_URI' => '/wp-admin/']];
		$refused = ['op' => 'prepend', 'wordpress' => true, 'server' => ['REQUEST_URI' => '/?action=fx_offer', 'HTTP_SEC_FETCH_SITE' => 'same-origin',
			'HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_DEST' => 'document'], 'get' => ['action' => 'fx_offer']];
		$shown = ['op' => 'shown', 'server' => ['REQUEST_URI' => '/wp-admin/']];
		$results = $this->stage([
			['op' => 'load'] + $screen + $this->admin(),
			$shown + $this->admin(),
			$refused + $this->admin(),
			$shown + $this->admin(),
			['op' => 'load', 'fresh' => true] + $screen + $this->admin(),
			$shown + $this->admin(),
		]);
		
		return $results === [null, [true, []], [81, true], [true, []], null, [true, [[81, true, '']]]];
	}
	
	/**
	 * RULE: on a single site the step back kept beside the record (STEPPED)
	 * is written among the autoloaded options and read from them: an admin
	 * page asks for it without a query of its own, before a step back and
	 * after one. Falsify: write it with autoload off — it is not among them
	 * and the step back reads as none; or read it by get_site_option() —
	 * every admin page reads the option.
	 */
	public function theStepBackKeptIsReadWithTheAutoloadedOptions(): bool
	{
		$results = $this->stage([
			['op' => 'notice'] + $this->admin(),
			$this->press(true, $this->admin()),
			['op' => 'autoloaded'],
			['op' => 'notice'] + $this->admin(),
		], [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60]]);
		
		return ($results[1] ?? null) === 'stepped' && ($results[2] ?? null) === [81 => self::AT] && isset($this->whole['reads'][Adapter::STEPPED]) === false;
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
	 * nothing, and the administrator is told to press it themselves
	 * (`foreign`), not who may answer; a key no offer has finds nothing; the
	 * administrator's post then stops the block, and a replay finds nothing.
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
			// a user who may not answer is told so, whatever headers came
			$this->press(true, $this->session(), server: ['HTTP_SEC_FETCH_SITE' => 'cross-site']),
		], $this->seeds());
		$nonce = ['nonce', ''];
		
		return $results === ['ignored', $nonce, $nonce, $nonce, $nonce, $nonce, $nonce, 'foreign', 'foreign', 'foreign', 'foreign', 'ignored', 'gone', 'foreign',
			'foreign', 'ignored', 'ignored', 'ignored', 'ignored', 'unpressed', 'unpressed', ['stepped' => [], 'offers' => [83, 81]], 'dismissed', 'stepped',
			['stepped' => [81], 'offers' => []], 'gone', 'refused'];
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
	 * answers nothing, and says it answers on the main site alone (`off`).
	 * The outcome says it holds on every site. A site's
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
			['op' => 'notice', 'get' => self::ANSWERED] + $network,
			['op' => 'state'],
			['op' => 'handle'] + $this->press(true, $subsite),
			['op' => 'notice', 'get' => self::ANSWERED] + $network,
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
			&& ($results[2] ?? null) === [false, []] && ($results[3] ?? null) === 'refused' && ($results[4] ?? null) === '' && ($results[5] ?? null) === 'off'
			&& ($results[6] ?? null) === ['redirect', 'https://site.example/wp-admin/network/?ovos-codesafe-answered=1']
			&& str_contains((string)($results[7] ?? ''), 'The Shield no longer blocks that request on any site of this network, for anyone, visitors who are not signed in included.')
			&& ($results[8] ?? null) === ['stepped' => [81], 'offers' => []]
			&& str_contains((string)($results[10] ?? ''), '<p>Nothing was changed: on this network the Shield answers a refusal on the main site alone, while it runs there and no other plugin loaded a copy of it too old for this one.</p>');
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
	 * RULE: a button's post goes back to the page it was on, marked
	 * (Adapter::ANSWERED), and keeps its outcome for the user who pressed it,
	 * for the marked page alone, which says it once in plain words: stopped
	 * for everyone here, visitors who are not signed in included, for 30
	 * days or until codesafe sets the rule again; dismissed; the offer gone;
	 * nothing changed; or nothing changed until a person presses the button,
	 * or until the press comes from a page of this site in the signed-in
	 * session — both naming codesafe as the other way. An admin page without
	 * the mark asks for no outcome, and the one that waits stays for the
	 * marked page. Never from the query: a link naming an outcome says
	 * nothing, nor does a stored word the plugin does not know, nor another
	 * user's outcome; a request that is no button's form keeps no outcome
	 * and carries no mark, so it never hides the one before. With no page to
	 * go back to, the dashboard. Falsify: read the outcome from the query — a
	 * link tells an administrator a block stopped that did not; or keep every
	 * outcome — a link opened after the press hides that the block stopped;
	 * read it on every admin page — each one asks the database for it, and
	 * the page the press went back to says nothing.
	 */
	public function theOutcomeIsToldOnceToTheUserWhoPressedNeverFromTheQuery(): bool
	{
		$admin = $this->admin();
		$back = 'https://site.example/wp-admin/edit.php?post_type=page';
		$marked = $back . '&ovos-codesafe-answered=1';
		$results = $this->stage([
			['op' => 'handle'] + $this->press(true, $admin, server: ['HTTP_REFERER' => $back, 'HTTP_SEC_FETCH_USER' => null]),
			['op' => 'notice'] + $admin,
			['op' => 'notice', 'get' => self::ANSWERED] + $admin,
			['op' => 'handle'] + $this->press(true, $admin, server: ['HTTP_REFERER' => $back]),
			['op' => 'handle'] + $this->press(false, $admin, server: ['REQUEST_METHOD' => 'GET']),
			['op' => 'notice', 'get' => self::ANSWERED] + $this->session(),
			['op' => 'notice', 'get' => self::ANSWERED] + $admin,
			['op' => 'notice', 'get' => self::ANSWERED] + $admin,
			['op' => 'notice', 'get' => ['ovos-codesafe-shield' => 'stepped'] + self::ANSWERED] + $admin,
			['op' => 'handle'] + $this->press(false, $admin),
			['op' => 'notice', 'get' => self::ANSWERED] + $admin,
			['op' => 'notice', 'get' => self::ANSWERED, 'wp' => ['transients' => [Adapter::OUTCOME . '1' => '<b>x</b>']]] + $admin,
			['op' => 'handle'] + $this->press(false, $this->session()),
			['op' => 'notice', 'get' => self::ANSWERED] + $this->session(),
			['op' => 'handle'] + $this->press(true, $admin, server: ['HTTP_SEC_FETCH_SITE' => 'cross-site']),
			['op' => 'notice', 'get' => self::ANSWERED] + $admin,
		], [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60]]);
		$said = static fn(int $at, string $words): bool => str_contains((string)($results[$at] ?? ''), $words);
		
		return ($results[0] ?? null) === ['redirect', $marked]
			&& $said(1, 'Nothing was changed') === false && str_contains((string)($results[1] ?? ''), '>Stop blocking this here</button>')
			&& $said(2, 'Nothing was changed: your browser did not say a person pressed the button. To stop that block, press its button yourself, or stop it in codesafe. The Shield keeps blocking it.')
			&& ($results[3] ?? null) === ['redirect', $marked] && ($results[4] ?? null) === ['redirect', 'https://site.example/wp-admin/'] && ($results[5] ?? null) === ''
			&& $said(6, 'The Shield no longer blocks that request on this site, for anyone, visitors who are not signed in included. codesafe is told, and the block returns after 30 days, or sooner when codesafe sets the rule again.')
			&& ($results[7] ?? null) === '' && ($results[8] ?? null) === ''
			&& $said(10, 'That refusal is no longer offered') && ($results[11] ?? null) === ''
			&& $said(13, 'Nothing was changed: only an administrator who may switch plugins off here can answer a refusal')
			&& $said(15, '<div class="notice notice-warning is-dismissible"><p>Nothing was changed: your browser did not say the press came from a page of this site, or the request was not signed in by your WordPress login. Press the button on the notice yourself, or stop the block in codesafe. The Shield keeps blocking it.</p></div>')
			&& $said(15, 'only an administrator') === false;
	}
	
	/**
	 * RULE: a step back pressed while the store's ruleset file takes no
	 * record and still reads, where no APCu holds the record, is answered as
	 * stopped at this stage alone (OUTCOME_STEPPED_HERE): the next admin page
	 * says the layers before WordPress may still refuse the request, and not
	 * that it is blocked for no one. A file that does not read either judges
	 * nothing, and with APCu every layer reads the one record: both answer
	 * as any step back, as does a store nothing is noted of. Falsify: answer
	 * `stepped` whatever the store — the administrator reads that the block
	 * stopped for anyone while the stub refuses the visitor; or leave the
	 * outcome out of OFFER_OUTCOMES — the page after the press says nothing.
	 */
	public function aStepBackTheLayersBeforeWordPressDoNotReadIsSaidSo(): bool
	{
		$admin = $this->admin();
		$seed = [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60]];
		$back = ['HTTP_REFERER' => 'https://site.example/wp-admin/edit.php'];
		$pressed = fn(array $store): mixed => $this->stage([$this->press(true, $admin) + $store], $seed)[0] ?? null;
		$frozen = $pressed(['store' => Adapter::STORE_FROZEN]);
		$unreadable = $pressed(['store' => Adapter::STORE_UNREADABLE]);
		$whole = $pressed([]);
		$told = $this->stage([
			['op' => 'handle', 'store' => Adapter::STORE_FROZEN] + $this->press(true, $admin, server: $back),
			['op' => 'notice', 'get' => self::ANSWERED] + $admin,
		], $seed);
		$notice = (string)($told[1] ?? '');
		$pure = Adapter::stopsHereAlone(Adapter::STORE_FROZEN, false)
			&& Adapter::stopsHereAlone(Adapter::STORE_FROZEN, true) === false
			&& Adapter::stopsHereAlone(Adapter::STORE_UNREADABLE, false) === false
			&& Adapter::stopsHereAlone(Adapter::STORE_MISSING, false) === false
			&& Adapter::stopsHereAlone('', false) === false;
		$here = '<div class="notice notice-warning is-dismissible"><p>The Shield no longer blocks that request where WordPress loads this plugin, and codesafe is told. The layers before WordPress (the auto_prepend_file stub, the must-use plugin) still judge by the rules they read last';
		
		return $pure
			&& $frozen === Adapter::OUTCOME_STEPPED_HERE
			&& $unreadable === 'stepped'
			&& $whole === 'stepped'
			&& str_contains($notice, $here)
			&& str_contains($notice, 'they may still refuse that request')
			&& str_contains($notice, 'for anyone, visitors who are not signed in included') === false;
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
		
		return $pure && $results === [['redirect', 'https://site.example/wp-admin/?ovos-codesafe-answered=1']];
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
			&& ($results[5] ?? null) === ['redirect', '/wp-admin/?ovos-codesafe-answered=1'] && ($results[6] ?? null) === ['stepped' => [83], 'offers' => [81]];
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
	 * administrator's own post of a step back the row never offered, which
	 * is told the row's reason (`held`), the rule still refusing the
	 * request. Falsify: drop the nonce or the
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
			&& $onSite === [['died', '403'], 'refused', ['nonce', ''], ['nonce', ''], 'foreign', 'held', ['stepped' => [], 'offers' => [81]], ['died', '403']];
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
	 * off. Such a press is told the row's own reason (`held`), the notice
	 * after it repeating the row's words, not the sentence for who may
	 * answer. The administrator's step back of their other browser's
	 * refusal of rule 85 goes through. Falsify: drop any one of the four
	 * checks, from the row or from the press — its row shows the button, or
	 * its press stops the block; or answer a held press as `refused` — the
	 * administrator reads that only an administrator may answer.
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
			['op' => 'handle'] + $this->press(true, $admin, rule: 84),
			['op' => 'notice', 'get' => self::ANSWERED] + $admin,
		], [['rule' => 84, 'cookie' => self::ADMIN_OTHER, 'age' => 300], ['rule' => 83, 'cookie' => self::OTHER, 'age' => 240],
			['rule' => 81, 'cookie' => self::STRANGER, 'age' => 180], ['rule' => 81, 'cookie' => self::EDITOR, 'age' => 150],
			['rule' => 85, 'cookie' => self::ADMIN_OTHER, 'age' => 120]]);
		$rows = static fn(mixed $view): array => array_slice(explode('<div class="ovos-codesafe-shield-offer">', (string)$view), 1);
		// the administrator's other browser, read by the administrator
		$administrator = '<p>From your account, in another browser · ';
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
		
		// three entries, each user's rows after the first folded: every row is in the notice, none past it
		return $expected($notice) && count($notice) === 5 && str_contains((string)($results[1] ?? ''), 'more: see') === false
			&& $expected($settings) && count($settings) === 5 && str_contains($settings[3], $editor) && str_contains($settings[3], ' · rule 81 · ')
			&& $held($settings[3], 'Not offered to stop: o&#039;brien may not switch plugins off on this site. The block can be stopped in codesafe, or here by an administrator who sends the same request from their own browser.')
			&& str_contains($settings[4], '<p>Refused for a signed-in session WordPress no longer knows · ')
			&& $held($settings[4], 'Not offered to stop: WordPress no longer knows the signed-in session that sent it.')
			&& array_slice($results, 3, 4) === ['held', 'held', 'held', 'held']
			&& str_contains((string)($results[11] ?? ''), '<div class="notice notice-error is-dismissible"><p>Nothing was changed. Not offered to stop: admin does not hold manage_options, which this rule asks of whoever sent the request. The Shield keeps blocking it.</p></div>')
			// the editor's own row: codesafe, or an administrator who sends it again, can stop it
			&& count($own) === 1 && str_contains($own[0], 'If it was your own work, the block can be stopped in codesafe')
			&& ($results[8] ?? null) === 'stepped' && ($results[9] ?? null) === ['stepped' => [85], 'offers' => [84, 83, 81, 81]];
	}
	
	/**
	 * RULE: an administrator stops their own refusals alone, from any of
	 * their browsers: another administrator's refusal is shown with whose it
	 * is and why it is not offered to stop, and Dismiss alone, and its step
	 * back pressed all the same changes nothing. A row says "From your
	 * browser" for this browser session's refusal and "From your account,
	 * in another browser" for another of the user's own sessions. Falsify:
	 * offer every administrator's refusal to every administrator — the other
	 * administrator's row carries a Stop button and its press steps the
	 * rule back.
	 */
	public function anotherAdministratorsRefusalOffersDismissAlone(): bool
	{
		$root = 'root|1999999999|eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee|hmac';
		$users = self::USERS + ['root' => [2, 'root@site.example', self::ADMIN_CAPS, 'Rob Root', ['administrator']]];
		$seeds = [['rule' => 81, 'cookie' => $root, 'age' => 60], ['rule' => 83, 'cookie' => self::ADMIN_OTHER, 'age' => 30]];
		$results = $this->stage([
			['op' => 'notice', 'pagenow' => 'index.php'] + $this->admin(),
			$this->press(true, $this->admin(), self::key($root)),
			['op' => 'state'],
		], $seeds, users: $users, owners: self::OWNERS + [$root => 2]);
		$notice = (string)($results[0] ?? '');
		$rows = explode('<div class="ovos-codesafe-shield-offer">', $notice);
		$other = (string)($rows[1] ?? '');
		$own = (string)($rows[2] ?? '');
		
		return count($rows) === 3 && str_contains($other, '<p>Refused for <bdi>root</bdi> (<bdi>Rob Root</bdi>, Administrator) · ')
			&& str_contains($other, '<p>Not offered to stop here: it was refused for another user, root. They can stop it from their own browser, or it can be stopped in codesafe.</p>')
			&& substr_count($other, '<form') === 1 && str_contains($other, 'Stop blocking') === false
			&& str_contains($own, '<p>From your account, in another browser · ') && str_contains($own, '>Stop blocking this here</button>')
			&& ($results[1] ?? null) === 'held' && ($results[2] ?? null) === ['stepped' => [], 'offers' => [81, 83]];
	}
	
	/**
	 * RULE: a refusal keeps an offer only for a browser that opened wp-admin
	 * as the session's user: an admin screen, where WordPress signs a user
	 * in by the auth cookie alone, sets the proof beside the login cookie
	 * (a keyed hash of the session's token), and the early layers and the
	 * adapter keep an offer only where the request carries it. A login
	 * cookie copied into a fresh browser, which wp-admin does not sign in,
	 * carries none: its refusal plants nothing, though the session is
	 * vouched for. A front page sets no proof, nor a second admin screen of
	 * a browser that holds it. Through php-cgi, whose headers the stage
	 * reads. Falsify: keep an offer for the login cookie alone — the copied
	 * cookie plants one; set the proof on any page WordPress proved the
	 * session on — the front page that copied cookie opens sets it.
	 */
	public function aCopiedLoginCookieKeepsNoOffer(): bool
	{
		$refused = ['op' => 'prepend', 'wordpress' => true, 'server' => ['REQUEST_URI' => '/?action=fx_offer', 'HTTP_SEC_FETCH_SITE' => 'same-origin',
			'HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_DEST' => 'document'], 'get' => ['action' => 'fx_offer']];
		$copied = $this->stage([
			// a fresh browser: the login cookie alone
			['op' => 'load', 'bare' => true] + $this->admin(),
			['op' => 'cookies_set'],
			$refused + ['bare' => true] + $this->admin(),
			['op' => 'state'],
			['op' => 'vouched', 'bare' => true] + $this->admin(),
			// the adapter judging at plugins_loaded, as where no early layer runs
			$this->refusal(['bare' => true] + $this->admin()),
			['op' => 'state'],
		]);
		$opened = $this->stage([
			['op' => 'load', 'define' => ['WP_BLOG_ADMIN'], 'bare' => true, 'server' => ['REQUEST_URI' => '/wp-admin/']] + $this->admin(),
			['op' => 'cookies_set'],
			['op' => 'prove', 'server' => ['REQUEST_URI' => '/wp-admin/']] + $this->admin(),
			$refused + $this->admin(),
			['op' => 'state'],
		]);
		
		$named = (string)($opened[1][0] ?? '');
		
		return $copied === [null, [], [81, true], ['stepped' => [], 'offers' => []], [1, true], ['died', '403'], ['stepped' => [], 'offers' => []]]
			&& count($opened[1] ?? []) === 1 && str_starts_with($named, Prepend::BROWSER_COOKIE)
			&& array_replace($opened, [1 => $named]) === [null, $named, null, [81, true], ['stepped' => [], 'offers' => [81]]];
	}
	
	/**
	 * RULE: the first admin screen after a sign-in writes nothing while it is
	 * served: the browser's proof goes out with its headers, and the vouch —
	 * the record under its lock, the sessions option — is written at the end
	 * of that request, after the visitor is let go. An administrator refused
	 * right after it keeps an offer, sees it, and stops the block with its
	 * button. Falsify: write the vouch as the page is judged — the page
	 * waits for the record's write; leave it unwritten, or never register
	 * its write for the request's end — the refusal keeps no offer and the
	 * administrator has no button, or the request ends without the vouch.
	 */
	public function theFirstAdminScreenAfterASignInWritesTheVouchAtItsEnd(): bool
	{
		// the request's own end: a screen judged and nothing settled by hand
		$ended = $this->stage([
			['op' => 'judged', 'define' => ['WP_BLOG_ADMIN'], 'bare' => true, 'server' => ['REQUEST_URI' => '/wp-admin/']] + $this->admin(),
			['op' => 'vouched'] + $this->admin(),
		]);
		$atEnd = $this->after;
		$refused = ['op' => 'prepend', 'wordpress' => true, 'server' => ['REQUEST_URI' => '/?action=fx_offer', 'HTTP_SEC_FETCH_SITE' => 'same-origin',
			'HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_DEST' => 'document'], 'get' => ['action' => 'fx_offer']];
		$screen = ['define' => ['WP_BLOG_ADMIN'], 'bare' => true, 'server' => ['REQUEST_URI' => '/wp-admin/']];
		$results = $this->stage([
			['op' => 'judged'] + $screen + $this->admin(),
			['op' => 'cookies_set'],
			['op' => 'vouched'] + $this->admin(),
			['op' => 'settle'],
			['op' => 'vouched'] + $this->admin(),
			$refused + $this->admin(),
			['op' => 'shown', 'server' => ['REQUEST_URI' => '/wp-admin/']] + $this->admin(),
			['op' => 'handle'] + $this->press(true, $this->admin(), self::key(self::ADMIN), server: ['HTTP_REFERER' => '/wp-admin/']),
			['op' => 'state'],
		]);
		
		$named = (string)($results[1][0] ?? '');
		
		return $ended === [null, [0, false]] && $atEnd === ['vouched' => 1]
			&& count($results[1] ?? []) === 1 && str_starts_with($named, Prepend::BROWSER_COOKIE)
			&& array_replace($results, [1 => $named]) === [null, $named, [0, false], null, [1, true], [81, true], [true, [[81, true, '']]],
				['redirect', '/wp-admin/?ovos-codesafe-answered=1'], ['stepped' => [81], 'offers' => []]];
	}
	
	/**
	 * RULE: a sign-in page asked again (wp-login.php?reauth=1) clears the
	 * cookies of a session WordPress still holds: its vouch and its offers
	 * stay. A real sign-out, which destroys the session before it clears the
	 * cookies, and a cookie WordPress refuses, drop them. Falsify: withdraw
	 * at every clear_auth_cookie — the reauth page erases the session's
	 * offers.
	 */
	public function aReauthPageKeepsTheSessionsOffers(): bool
	{
		$seeds = [['rule' => 81, 'cookie' => self::EDITOR, 'age' => 120], ['rule' => 83, 'cookie' => self::OTHER, 'age' => 60]];
		$results = $this->stage([
			['op' => 'signout'] + $this->session(),
			['op' => 'state'],
			['op' => 'signout'] + $this->session(proven: false),
			['op' => 'state'],
		], $seeds);
		
		return $results === [null, ['stepped' => [], 'offers' => [81, 83]], null, ['stepped' => [], 'offers' => [83]]];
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
			// wp_logout() destroys the session before it clears the cookies: the cookie names none WordPress holds
			['op' => 'signout'] + $this->session(proven: false),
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
	 * RULE: a session WordPress destroys — by Log Out Everywhere, a new
	 * password, a sign-out — frees its places among the record's twenty
	 * offers and its vouch at once, as WordPress's store of sessions tells
	 * it changed: the user's sessions it no longer holds go, with every
	 * offer, the others stay; every user's where it drops them all. Any
	 * other meta of a user reads nothing. A sign-out, which destroys the
	 * session before it clears the cookie, leaves nothing behind. A session
	 * that ended unheard — a store of sessions that tells no hook — goes at
	 * its user's next sign-in before any session that still holds, in the
	 * one write of the option that notes the new one. Falsify:
	 * hear no change of the sessions — a destroyed session's offers keep
	 * their places for the hour; withdraw every session of the user — the
	 * ones still signed in lose their offers; crowd out by age alone — the
	 * ended session stays and one still signed in goes; or write the option
	 * for the session left out — the sign-in writes it twice.
	 */
	public function aSessionWordPressDestroysFreesItsPlacesAndItsVouchAtOnce(): bool
	{
		$users = self::USERS + ['mallory' => [11, 'mal@site.example', ['edit_posts'], 'Mal Lory', ['contributor']]];
		$mallory = array_map(static fn(int $i): string => 'mallory|1999999999|' . str_pad((string)$i, 43, 'm', STR_PAD_LEFT) . '|hmac', range(0, 3));
		$owners = self::OWNERS + array_fill_keys($mallory, 11);
		// twenty offers, three to a session but the last: the record's every place taken
		$seeds = [];
		$age = 900;
		foreach([...array_slice($mallory, 0, 3), self::EDITOR, self::OTHER, self::ADMIN, self::ADMIN_OTHER] as $cookie)
		{
			foreach([81, 83, 85] as $rule)
			{
				$seeds[] = ['rule' => $rule, 'cookie' => $cookie, 'age' => $age];
				$age -= 20;
			}
		}
		$seeds = array_slice($seeds, 0, 20);
		$results = $this->stage([
			['op' => 'state'],
			['op' => 'destroy', 'user' => 7, 'key' => 'nickname', 'cookies' => [self::OTHER]],
			['op' => 'reads'],
			['op' => 'vouched'] + $this->session(cookie: self::OTHER),
			['op' => 'destroy', 'user' => 7],
			['op' => 'vouched'] + $this->session(cookie: self::OTHER),
			['op' => 'vouched'] + $this->session(),
			['op' => 'destroy', 'user' => 11, 'cookies' => array_slice($mallory, 0, 3)],
			['op' => 'state'],
			['op' => 'sessions'],
			['op' => 'destroy', 'user' => 0, 'cookies' => [self::ADMIN_OTHER]],
			['op' => 'sessions'],
			['op' => 'destroy', 'user' => 7, 'cookies' => [self::EDITOR]],
			['op' => 'signout'] + $this->session(),
			['op' => 'state'],
			['op' => 'sessions'],
			['op' => 'vouched'] + $this->admin(),
		], $seeds, users: $users, owners: $owners);
		// three of mallory's sessions vouched, the second ended unheard; the fourth signs in
		$unheard = $this->stage([
			['op' => 'end', 'cookie' => $mallory[1]],
			['op' => 'load', 'server' => ['REQUEST_URI' => '/wp-admin/edit.php']] + $this->session(cookie: $mallory[3], user: 11),
			['op' => 'sessions'],
			...array_map(fn(string $cookie): array => ['op' => 'vouched'] + $this->session(cookie: $cookie, user: 11), $mallory),
		], vouched: array_map(static fn(string $cookie, int $age): array => ['cookie' => $cookie, 'age' => $age], array_slice($mallory, 0, 3), [600, 500, 400]),
			users: $users, owners: $owners);
		// the ended session left out and the new one noted in one write of the option
		$noted = $this->whole['writes'][Adapter::SESSIONS] ?? null;
		$all = [81, 83, 85, 81, 83, 85, 81, 83, 85, 81, 83, 85, 81, 83, 85, 81, 83, 85, 81, 83];
		
		return $results === [['stepped' => [], 'offers' => $all], null, 0, [7, true], null, [6, false], [6, true], null,
			['stepped' => [], 'offers' => [81, 83, 85, 81, 83, 85, 81, 83]], [7, 1, 1], null, [7, 1], null, null, ['stepped' => [], 'offers' => [81, 83, 85]], [1],
			[1, true]]
			&& $unheard === [null, null, [11, 11, 11], [3, true], [3, false], [3, true], [3, true]] && $noted === 1;
	}
	
	/**
	 * RULE: the plugin notes whose session it vouches for when it vouches,
	 * written once a VOUCH_AGAIN: a user who may edit posts, signed in by the
	 * login cookie; a subscriber's session is not noted, nor one whose vouch
	 * the store did not take. Falsify: note no one — every row names a
	 * session WordPress no longer knows; note it whatever the vouch — a
	 * session the record does not know is noted; or write it on every page.
	 */
	public function theVouchNotesWhoseSessionItIs(): bool
	{
		$page = ['server' => ['REQUEST_URI' => '/wp-admin/edit.php']];
		// a vouch the store did not take notes no one
		$untaken = $this->stage([
			['op' => 'unvouchable', 'cookie' => self::EDITOR],
			['op' => 'load'] + $page + $this->session(),
			['op' => 'sessions'],
		], owners: [self::EDITOR => 7]);
		$untakenWrites = $this->whole['writes'][Adapter::SESSIONS] ?? 0;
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
		return array_slice($results, 0, 6) === [null, [], null, null, [7], ['died', '403']] && $writes === 1 && $untaken === [null, null, []] && $untakenWrites === 0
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
	 * RULE: the scan's notice says how the pass stands as the settings page
	 * renders, not the word its round redirected with alone: a round another
	 * request held while this page goes on with a manual pass by itself
	 * reads as that pass in progress, never "try again in a minute"; a round
	 * that left a pass running which ended meanwhile reads as finished, and
	 * as nothing where no pass ever ended; a busy round with no manual pass,
	 * a running one with its pass in progress, and a finished one read as
	 * they came. The Continue form says it continues (ScanRunner's own field);
	 * Scan now's does not; posted after background work finished the pass,
	 * it shows that pass and starts none. Falsify: print the word alone — the busy notice
	 * flashes while the page continues 400 ms later, and "Scan in progress"
	 * stands above a page with no pass to continue.
	 */
	public function theScanNoticeSaysHowThePassStandsAsThePageRenders(): bool
	{
		$admin = $this->admin(['edit_posts', 'activate_plugins', 'manage_options']);
		$pass = ['phases' => [['uploads']], 'phase' => 0, 'areas' => [['files' => 3]], 'findings' => []];
		$last = ['finished' => time() - 60, 'sent' => -1, 'report' => ['scan' => ['counts' => []], 'findings' => []]];
		// the word the round redirected with, and the scan's option as the page reads it
		$cases = [
			['busy', ['state' => $pass + ['mode' => 'manual']]],
			['busy', ['state' => $pass + ['mode' => 'background']]],
			['busy', []],
			['running', ['last' => $last]],
			['running', []],
			['running', ['state' => $pass + ['mode' => 'manual']]],
			['done', ['last' => $last]],
		];
		$pages = $this->stage(array_map(static fn(array $case): array => ['op' => 'page', 'scan' => $case[1], 'get' => ['ovos-codesafe-scan' => $case[0]]] + $admin,
			$cases));
		$sentences = ['running' => 'Scan in progress — this page continues it until the pass is complete.',
			'busy' => 'Another request is scanning right now — try again in a minute.', 'done' => 'Scan finished — the findings are below.'];
		$read = [];
		foreach($pages as $page)
		{
			$read[] = array_keys(array_filter($sentences, static fn(string $sentence): bool => str_contains((string)$page, '<p>' . $sentence . '</p>')));
		}
		
		// the page's Continue, posted when background work finished the pass just before: the finished pass is shown, none starts
		$ended = ['state' => null, 'last' => $last];
		$continued = $this->stage([['op' => 'post', 'form' => 'scan', 'form_nonce' => [Settings::NONCE, ScanRunner::ACTION], 'scan' => $ended,
			'post' => [ScanRunner::FIELD_CONTINUE => '1'], 'server' => ['REQUEST_METHOD' => 'POST']] + $admin, ['op' => 'scanned']]);
		
		return $read === [['running'], ['busy'], ['busy'], ['done'], [], ['running'], ['done']]
			&& $continued === [['redirect', 'https://site.example/wp-admin/options-general.php?page=ovos-codesafe&ovos-codesafe-scan=done'], $ended]
			&& str_contains((string)($pages[0] ?? ''), 'id="ovos-codesafe-scan-continue"') && str_contains((string)($pages[0] ?? ''), '.submit();')
			&& str_contains((string)($pages[0] ?? ''), '<input type="hidden" name="' . ScanRunner::FIELD_CONTINUE . '" value="1"><input type="submit"')
			&& str_contains((string)($pages[6] ?? ''), ScanRunner::FIELD_CONTINUE) === false;
	}
	
	/**
	 * RULE: a block an administrator stopped here that refuses again under
	 * the decision it was stopped under — the record that kept the step back
	 * replaced, as a pull whole replaces it — is named in the admin notice of
	 * those who may answer a refusal, on every admin page but the plugin's
	 * settings, whose status line says it; not to an editor, not while the
	 * record keeps the step back, nor once codesafe decides on the rule
	 * again. Falsify: say it on the settings page alone — an administrator
	 * on the dashboard never learns the block is back; or to anyone signed
	 * in — an editor reads of rules they cannot stop.
	 */
	public function anAdministratorsNoticeNamesABlockStoppedHereThatRefusesAgain(): bool
	{
		$admin = $this->admin();
		$settings = ['pagenow' => 'options-general.php', 'get' => ['page' => Settings::PAGE]];
		// each notice a request of its own, as a page is: the kernel reads the record once a request
		$notices = $this->stage([
			$this->press(true, $admin),
			['op' => 'notice', 'fresh' => true] + $admin,
			// pulled whole: rule 81 under the same decision, the step back gone
			['op' => 'decide', 'rule' => 81, 'at' => self::AT],
			['op' => 'notice', 'fresh' => true] + $admin,
			['op' => 'notice', 'fresh' => true] + $settings + $admin,
			['op' => 'notice', 'fresh' => true] + $this->session(),
			['op' => 'decide', 'rule' => 81, 'at' => self::AT + 5],
			['op' => 'notice', 'fresh' => true] + $admin,
		], [['rule' => 81, 'cookie' => self::ADMIN_OTHER, 'age' => 60]]);
		$again = '<div class="notice notice-warning"><p>Rule 81, which an administrator stopped here, blocks again: the stop ended (a stop lasts 30 days) or the record that kept it was replaced, and codesafe still serves that block. Stop it again from its next refusal, or in codesafe.</p></div>';
		$named = array_map(static fn(mixed $view): bool => str_contains((string)$view, $again), array_slice($notices, 1));
		
		return ($notices[0] ?? null) === 'stepped' && $named === [false, false, true, false, false, false, false]
			&& str_contains((string)($notices[4] ?? ''), 'blocks again') === false && str_contains((string)($notices[5] ?? ''), 'blocks again') === false;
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
	 * back changes nothing and is told the row's reason (`held`), and the
	 * editor is not told an administrator can stop it; nor do the rows close
	 * with what a press of Stop tells codesafe. Falsify: offer the buttons
	 * whatever loads the plugin — an administrator stops a block they could
	 * not switch off; or close every administrator's rows alike — the line
	 * speaks of a press no row offers.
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
			&& substr_count((string)$view, '<form') === 2 && str_contains((string)$view, 'Stop blocking') === false
			&& str_contains((string)$view, 'there is no undo here') === false;
		
		return $why($unlisted[0] ?? '', 'Not offered to stop: this plugin is not switched on in the plugins list, a must-use plugin or this site&#039;s configuration loads it, so it cannot be switched off here. Change it there.')
			&& ($unlisted[1] ?? null) === 'held' && str_contains((string)($unlisted[2] ?? ''), 'can be stopped') === false
			&& str_contains((string)($unlisted[2] ?? ''), 'refused this request from your browser') && ($unlisted[3] ?? null) === $kept
			&& $why($constant[0] ?? '', 'Not offered to stop: this site&#039;s configuration pins the Shield on. Change it there.')
			&& ($constant[1] ?? null) === 'held' && ($constant[2] ?? null) === $kept;
	}
	
	/**
	 * RULE: a flood reads as one row: the administrator's notice groups the
	 * rows by the user each was refused for, shows each user's first row
	 * and one line under it that counts the rest, folded, and shows three
	 * such entries, then how many rows more the settings page lists, which
	 * lists every user's. One user's whole notice is one row and a line,
	 * however many sessions and offers they fill. A user's own notice shows
	 * the first row of their browser and folds the rest alike. Falsify: show
	 * every row in the notice — one user's script pushes everyone else's out
	 * of sight; fold a user's rows only past three — one session's three
	 * offers stand open, three rows high; or fold no user's rows.
	 */
	public function aFloodOfRefusalsReadsAsOneLineAndTheNoticeShowsThreeEntries(): bool
	{
		$admin = $this->admin();
		$reader = 'reader|1999999999|fffffffffffffffffffffffffffffffffffffffffff|hmac';
		$results = $this->stage([['op' => 'notice'] + $admin, ['op' => 'settings'] + $admin, ['op' => 'notice'] + $this->session()], [
			['rule' => 81, 'cookie' => self::EDITOR, 'age' => 600], ['rule' => 83, 'cookie' => self::EDITOR, 'age' => 550],
			['rule' => 84, 'cookie' => self::EDITOR, 'age' => 520], ['rule' => 81, 'cookie' => self::OTHER, 'age' => 300],
			['rule' => 83, 'cookie' => self::ADMIN, 'age' => 500], ['rule' => 83, 'cookie' => self::ADMIN_OTHER, 'age' => 150],
			['rule' => 81, 'cookie' => self::ADMIN, 'age' => 100], ['rule' => 81, 'cookie' => $reader, 'age' => 450],
			['rule' => 83, 'cookie' => $reader, 'age' => 250], ['rule' => 81, 'cookie' => self::STRANGER, 'age' => 400],
		], owners: self::OWNERS + [$reader => 9]);
		$row = '<div class="ovos-codesafe-shield-offer">';
		$fold = static fn(string $more): string => '</div><details class="ovos-codesafe-shield-offers"><summary>' . $more . ' in the last hour</summary>' . '<div class="ovos-codesafe-shield-offer">';
		$editor = $fold('3 more refusals for <bdi>o&#039;brien</bdi> (<bdi>Pat O&#039;Brien</bdi>, Editor)');
		$administrator = $fold('2 more refusals for <bdi>admin</bdi> (<bdi>Ada Admin</bdi>, Administrator)');
		$subscriber = $fold('1 more refusal for <bdi>reader</bdi> (<bdi>Rea Reader</bdi>, Subscriber)');
		[$notice, $settings, $own] = array_map(static fn(mixed $view): string => (string)$view, $results + ['', '', '']);
		// each user's entry: their first row, the fold under it, the next user's first row after the fold
		$entries = static fn(string $view): array => array_map(static fn(string $entry): int => substr_count($entry, $row),
			explode('</details>', (string)preg_replace('~^.*?(?=' . preg_quote($row, '~') . ')~s', '', $view)));
		
		return substr_count($notice, $editor) === 1 && substr_count($notice, $administrator) === 1 && substr_count($notice, $subscriber) === 1
			&& substr_count($notice, '<details') === 3 && substr_count($notice, $row) === 9 && array_slice($entries($notice), 0, 3) === [4, 3, 2]
			&& str_contains($notice, '</details><p>and 1 more: see <a href="https://site.example/wp-admin/options-general.php?page=ovos-codesafe">Settings → ovos codesafe</a></p>')
			&& substr_count($settings, $editor) === 1 && substr_count($settings, $administrator) === 1 && substr_count($settings, $subscriber) === 1
			&& substr_count($settings, '<details') === 3 && substr_count($settings, $row) === 10 && str_contains($settings, 'more: see') === false
			&& str_contains($settings, '<p>Refused for a signed-in session WordPress no longer knows · ')
			&& substr_count($own, $row) === 3 && substr_count($own, $fold('2 more refusals from your browser')) === 1;
	}
	
	/**
	 * RULE: a row names its user login first, then the display name — which
	 * a user chooses for themselves — as core's own screens show what
	 * WordPress stored: its entities read once ("Tom & Jerry" is stored as
	 * `Tom &amp; Jerry`), its bidi controls left out, as characters or as
	 * entities (an override, an isolate, the three marks), an entity the
	 * reading leaves shown as written, cut after 120 characters as the path
	 * is, escaped once; then the role, in the notice and on the settings
	 * page alike. Falsify: escape the name as stored — "Tom & Jerry" reads
	 * `Tom &amp; Jerry`; escape it leaving its entities — the `&amp;rlm;` a
	 * user typed turns the line around; read the entities twice — that
	 * `&amp;rlm;` is lost; leave the controls out before the entities are
	 * read — a `&rlm;` turns the line; keep a control character — an
	 * override inside the name's own brackets makes it read as another,
	 * "…(admin)"; leave the name whole — a long one reads as "Site
	 * Administrator" and pushes the login out of sight; or cut it by bytes —
	 * a name in another script ends in half a character.
	 */
	public function aRowNamesItsUserByLoginThenTheirNameAsWrittenAndCut(): bool
	{
		// the name as WordPress stored it => the row's HTML of it
		$names = [
			// an override, an entity, every spelling of a control's entity, an isolate, the marks, an entity no semicolon ends (text in a
			// browser as on core's screens), and an entity that is no control; 120 characters: the name's 29 left before the ñ's
			"Site\u{202E}&lt;b&gt;Admin&rlm;&#x202e;&#8238;&#X0202E\u{2066}\u{200F}\u{061C}istrator&#82345;" . str_repeat('ñ', 150)
				=> "Site&lt;b&gt;Admin&amp;#X0202Eistrator\u{141A9}" . str_repeat('ñ', 91) . '…',
			// what WordPress stores of what a user typed: "Tom & Jerry", then `&lt;b&gt;` and `&amp;rlm;` as text, shown as `<b>` and
			// `&rlm;`, never a tag or a mark
			'Tom &amp; Jerry' => 'Tom &amp; Jerry',
			'&lt;b&gt;' => '&lt;b&gt;',
			'&amp;rlm;' => '&amp;rlm;',
		];
		$shown = [];
		foreach($names as $name => $html)
		{
			$users = ["o'brien" => [7, 'pat@site.example', ['edit_posts'], (string)$name, ['editor']]] + self::USERS;
			$results = $this->stage([['op' => 'notice'] + $this->admin(), ['op' => 'settings'] + $this->admin()],
				[['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60]], users: $users);
			$named = '<p>Refused for <bdi>o&#039;brien</bdi> (<bdi>' . $html . '</bdi>, Editor) · ';
			foreach($results as $view)
			{
				$shown[] = str_contains((string)$view, $named) && preg_match(Adapter::BIDI, (string)$view) === 0;
			}
		}
		
		return $shown === array_fill(0, 8, true);
	}
	
	/**
	 * RULE: a display name that is no valid UTF-8 — written to the database
	 * past WordPress's own screens — has its bidi controls left out as
	 * characters: a broken byte reads as U+FFFD first, so bytes around a
	 * control left out never close up into another, and what the row prints
	 * holds none. Falsify: leave the controls out by their bytes — the
	 * bytes either side of a removed override form U+202E again.
	 */
	public function aBrokenDisplayNameClosesUpIntoNoControl(): bool
	{
		$unturned = new ReflectionMethod(Adapter::class, 'unturned');
		$text = new ReflectionMethod(Adapter::class, 'offerText');
		$cut = new ReflectionMethod(Adapter::class, 'cut');
		$shown = [];
		// an override inside its own broken halves, as a character and as an entity, and a mark between a lone lead byte and its tail
		foreach(["\xE2\x80\u{202E}\xAEadmin", "\xE2\x80&#x202e;\xAEadmin", "\xE2\u{200F}\x80\x8Fadmin"] as $name)
		{
			$name = (string)$unturned->invoke(null, $name);
			$row = (string)$text->invoke(null, (string)$cut->invoke(null, $name));
			$shown[] = [preg_match('~~u', $name), preg_match(Adapter::BIDI, $name), str_contains($row, "\u{202E}") || str_contains($row, "\u{200F}"),
				str_ends_with($name, 'admin')];
		}
		
		return $shown === array_fill(0, 3, [1, 0, false, true]);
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
	
	/**
	 * RULE: no element the plugin prints in wp-admin carries an id core's
	 * own scripts look up, and no two carry the same: the notice with an
	 * administrator's five offer forms on a user's profile, the settings
	 * page's Shield section, and the whole settings page — CONNECT, the
	 * options form, the test error, Scan now, then a pass's Continue. Every
	 * nonce of the plugin's own forms sits under the plugin's own name
	 * without an id, and only that name answers: an offer's press, the test
	 * error, CONNECT and Scan now each end as WordPress ends a request
	 * without its nonce when the same nonce comes as `_wpnonce`. options.php
	 * still finds its own nonce under `_wpnonce`, beside the referer it sends
	 * the browser back to. Falsify: print an offer's nonce with
	 * wp_nonce_field() — the notice holds `#_wpnonce` five times and core's
	 * Log Out Everywhere posts the notice's nonce; print the settings form's
	 * with settings_fields(), or a button with submit_button()'s default
	 * name — the page holds `#_wpnonce`, or `#submit` four times; or check
	 * one of the forms under core's name — its press under the plugin's name
	 * ends.
	 */
	public function noFormThePluginPrintsHoldsAnIdOfCore(): bool
	{
		$admin = $this->admin(['edit_posts', 'activate_plugins', 'manage_options']);
		$scan = ['state' => ['phases' => [['uploads']], 'phase' => 0, 'areas' => [['files' => 3]], 'findings' => [], 'mode' => 'manual']];
		$posts = [];
		foreach(['test' => 'ovos_codesafe_test', 'connect' => 'ovos_codesafe_connect_start', 'scan' => 'ovos_codesafe_scan'] as $form => $action)
		{
			foreach([Settings::NONCE, '_wpnonce'] as $field)
			{
				$posts[] = ['op' => 'post', 'form' => $form, 'form_nonce' => [$field, $action], 'post' => ['url' => 'https://console.example'],
					'server' => ['REQUEST_METHOD' => 'POST']] + $admin;
			}
		}
		$results = $this->stage([
			['op' => 'notice', 'pagenow' => 'user-edit.php'] + $admin,
			['op' => 'settings'] + $admin,
			['op' => 'page'] + $admin,
			['op' => 'page', 'scan' => $scan] + $admin,
			['nonce_field' => '_wpnonce'] + $this->press(false, $admin, self::key(self::ADMIN_OTHER), rule: 85),
			$this->press(false, $admin, self::key(self::ADMIN_OTHER), rule: 85),
			...$posts,
		], [['rule' => 83, 'cookie' => self::ADMIN, 'age' => 120], ['rule' => 85, 'cookie' => self::ADMIN_OTHER, 'age' => 90],
			['rule' => 81, 'cookie' => self::EDITOR, 'age' => 60]]);
		[$notice, $section, $page, $continued] = array_map(static fn(mixed $html): string => is_string($html) ? $html : '', array_slice($results, 0, 4));
		$own = '~<input type="hidden" name="' . Settings::NONCE . '" value="[0-9a-f]{10}">~';
		$notices = preg_match_all('~<input type="hidden" name="' . Adapter::NONCE . '" value="[0-9a-f]{10}">~', $notice) === 5
			&& substr_count($notice, '<input') === 25 && preg_match_all('~<input type="hidden" name="' . Adapter::NONCE . '"~', $section) === 5;
		// the offers' five forms, the options form as settings_fields() prints it but without an id, the plugin's three under its own name
		$forms = substr_count($page, '<form ') === 9 && preg_match_all($own, $page) === 3
			&& preg_match('~<input type="hidden" name="option_page" value="ovos_codesafe"><input type="hidden" name="action" value="update">'
				. '<input type="hidden" name="_wpnonce" value="[0-9a-f]{10}"><input type="hidden" name="_wp_http_referer" value="/" />~', $page) === 1
			&& substr_count($page, '_wpnonce') === 1 && preg_match_all('~<input type="submit" class="button[^"]*" value="[^"]+" />~', $page) === 4
			&& str_contains($continued, '<form method="post" id="ovos-codesafe-scan-continue"') && preg_match_all($own, $continued) === 3
			&& str_contains($continued, 'value="Continue" />');
		$redirects = array_map(static fn(mixed $result): string => is_array($result) && $result[0] === 'redirect'
			? (string)preg_replace('~\?.*~', '', (string)$result[1]) : (is_array($result) ? (string)$result[0] : ''), array_slice($results, 6));
		
		return self::idsHold($notice) && self::idsHold($section) && self::idsHold($page) && self::idsHold($continued) && $notices && $forms
			&& array_slice($results, 4, 2) === [['nonce', ''], 'dismissed']
			&& $redirects === ['https://site.example/wp-admin/options-general.php', 'nonce', 'https://console.example/#/connect', 'nonce',
				'https://site.example/wp-admin/options-general.php', 'nonce'];
	}
	
	/**
	 * RULE: the settings page and the plugin's own forms hold beside a class
	 * of 1.0.3 an opcode cache or an update that copies file by file keeps:
	 * beside 1.0.3's Inventory, which has no status line, the whole page is
	 * printed without the inventory's row; beside 1.0.3's Settings, which
	 * names no nonce field of the plugin's own, CONNECT and Scan now end as a
	 * press without its nonce ends, the form's `_wpnonce` refused. Falsify:
	 * ask 1.0.3's Inventory for its line, or read Settings::NONCE without
	 * asking — the page or the press dies on a method or a constant that is
	 * not there.
	 */
	public function theSettingsPageAndItsFormsHoldBesideOlderClasses(): bool
	{
		$admin = $this->admin(['edit_posts', 'activate_plugins', 'manage_options']);
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-offer-released-' . uniqid();
		mkdir($dir, 0700, true);
		try
		{
			$page = $this->stage([['op' => 'page'] + $admin], released: [$this->released('v1.0.3', 'src/Inventory.php', $dir)])[0] ?? null;
			$posts = $this->stage(array_map(static fn(array $form): array => ['op' => 'post', 'form' => $form[0], 'form_nonce' => ['_wpnonce', $form[1]],
				'post' => ['url' => 'https://console.example'], 'server' => ['REQUEST_METHOD' => 'POST']] + $admin,
				[['connect', 'ovos_codesafe_connect_start'], ['scan', 'ovos_codesafe_scan']]), released: [$this->released('v1.0.3', 'src/Settings.php', $dir)]);
			$checked = $this->whole['checked'] ?? null;
			// this version's page names the line
			$current = $this->stage([['op' => 'page'] + $admin])[0] ?? null;
		}
		finally
		{
			self::clear($dir);
		}
		
		return is_string($page) && str_contains($page, 'Software inventory') === false && str_contains($page, 'Shield status')
			&& str_contains($page, 'value="Scan now" /></form></div>') && is_string($current) && str_contains($current, 'Software inventory')
			&& $posts === [['nonce', ''], ['nonce', '']] && $checked === ['ovos_codesafe_connect_start', 'ovos_codesafe_scan'];
	}
	
	// ---- helpers --------------------------------------------------------------
	
	/**
	 * Whether no two elements of $html carry the same id, and none an id
	 * core's own forms and scripts use: wp_nonce_field()'s, submit_button()'s
	 */
	protected static function idsHold(
		string $html,
	): bool
	{
		preg_match_all('~\sid\s*=\s*["\']([^"\']*)["\']~i', $html, $ids);
		
		return $html !== '' && count($ids[1]) === count(array_unique($ids[1])) && array_intersect($ids[1], ['_wpnonce', '_wp_http_referer', 'submit']) === [];
	}
	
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
		array $released = [],
	): array
	{
		$binary = $cli ? PHP_BINARY : $this->cgiBinary();
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'offer-stage.file.php';
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-offer-stage-' . uniqid();
		mkdir($dir, 0700, true);
		$given = $dir . DIRECTORY_SEPARATOR . 'stage.json';
		file_put_contents($given, (string)json_encode(['dir' => $dir, 'rules' => self::RULES, 'seed' => $seed, 'vouched' => $vouched, 'users' => $users,
			'owners' => $owners, 'noted' => $noted, 'kernel_without' => $without, 'released' => $released, 'steps' => $steps]));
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
		$after = $dir . DIRECTORY_SEPARATOR . 'after.json';
		$left = is_file($after) ? json_decode((string)file_get_contents($after), true) : null;
		$this->after = is_array($left) ? $left : null;
		self::clear($dir);
		// php-cgi writes its headers first
		$body = $cli ? $output : (explode("\r\n\r\n", $output, 2)[1] ?? '');
		$decoded = json_decode($body, true);
		$this->whole = is_array($decoded) ? $decoded : [];
		
		return is_array($decoded) ? $decoded['results'] : ['output' => $output];
	}
	
	/**
	 * A file of one of the plugin's released versions, as its git tag holds
	 * it, written under $dir; the test is skipped where git or the tag is not
	 * there (a shallow checkout)
	 */
	protected function released(
		string $tag,
		string $file,
		string $dir,
	): string
	{
		$path = $dir . DIRECTORY_SEPARATOR . str_replace('.', '-', $tag) . '-' . basename($file);
		try
		{
			$process = proc_open(['git', '-C', dirname(__DIR__), 'show', $tag . ':' . $file], [1 => ['file', $path, 'w'], 2 => ['pipe', 'w']], $pipes);
		}
		catch(Throwable)
		{
			// no git on this box: PHP throws where it cannot start the command
			throw new SkipException('No git to read ' . $tag . ':' . $file . ' with.');
		}
		$status = 1;
		if(is_resource($process))
		{
			stream_get_contents($pipes[2]);
			fclose($pipes[2]);
			$status = proc_close($process);
		}
		if($status !== 0 || is_file($path) === false || filesize($path) === 0)
		{
			throw new SkipException('No ' . $tag . ':' . $file . ' in this checkout.');
		}
		
		return $path;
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

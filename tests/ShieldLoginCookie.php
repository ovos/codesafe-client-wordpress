<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;
use Ovos\Test\Internal;
use RuntimeException;

use function array_column;
use function array_fill_keys;
use function array_intersect_key;
use function array_key_exists;
use function array_map;
use function array_slice;
use function base64_encode;
use function basename;
use function bin2hex;
use function copy;
use function count;
use function dirname;
use function escapeshellarg;
use function exec;
use function explode;
use function fclose;
use function file_get_contents;
use function file_put_contents;
use function getenv;
use function hash;
use function hash_hmac;
use function implode;
use function in_array;
use function is_dir;
use function is_file;
use function is_resource;
use function json_encode;
use function md5;
use function mkdir;
use function proc_close;
use function proc_open;
use function random_bytes;
use function rawurlencode;
use function realpath;
use function rename;
use function rmdir;
use function scandir;
use function str_contains;
use function str_replace;
use function stream_get_contents;
use function strlen;
use function substr;
use function sys_get_temp_dir;
use function time;
use function uniqid;
use function unlink;
use function var_export;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;
use const PHP_BINARY;
use const PHP_OS_FAMILY;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
// the kernel file holds Store, Ruleset and Verdict beside Kernel: the adapter's require brings it
require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Adapter.php';

/**
 * The login cookie at the must-use stage, checked there as WordPress will
 * check it with the core code loaded before the must-use plugins: a cookie
 * that signs no one in leaves the request anonymous, judged whole before any
 * plugin's own code runs; a valid one waits for plugins_loaded, which judges
 * it as its user; what this stage cannot reproduce waits as before. Judged
 * against rule 41, a blocking virtual patch for anonymous callers on
 * ?action=fx_save, and rule 8, an observing uri rule.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class ShieldLoginCookie extends Test
{
	/** the API key the store is sealed under */
	protected const string KEY = 'login-cookie-key';
	
	/** the ruleset's name the consent carries */
	protected const string RULES_NAME = 'shield-cdcdcdcdcdcdcdcdcdcdcdcd.json';
	
	/** the site URL WordPress hashes into the cookie's name */
	protected const string SITE = 'https://shop.example';
	
	/** a session token as WP_Session_Tokens::create() draws one */
	protected const string TOKEN = 'jK3nP8qR2sT5vW9xZ1aB4cD7eF0gH6iL3mN8oQ2rS5u';
	
	/** a phpass hash: the fragment is Lm9K, its last four sAe/ */
	protected const string PHPASS = '$P$BqXw2Lm9KZ8vYt3RpNc5Hd0FgJ1sAe/';
	
	/** a 6.8 bcrypt hash behind WordPress's own prefix */
	protected const string WP_BCRYPT = '$wp$2y$10$Hq7cV0sKpL3mN6oR9tW2yOeA5dG8jB1nQ4uX7zC0fI3kM6pS9vY2a';
	
	/** a bcrypt hash a plugin stored before 6.8 */
	protected const string BCRYPT = '$2y$10$Tq4wE7rY0uI3oP6aS9dF2gHjK5lZ8xC1vB4nM7qW0eR3tY6uI9oPa';
	
	/** wp-config's salts as these tests define them, each its own */
	protected const array CONSTANTS = [
		'AUTH_KEY' => 'ak-Vb8!Zp2#Lr5$Qm9&Wt3*Xc6^Ny1@Hs4%Jd7(Kf0)Ge2_Bv5+',
		'SECURE_AUTH_KEY' => 'sk-Mn3!Pq6#Rs9$Tu2&Vw5*Xy8^Za1@Bc4%De7(Fg0)Hi3_Jk6+',
		'LOGGED_IN_KEY' => 'lk-Qa1!Ws2#Ed3$Rf4&Tg5*Yh6^Uj7@Ik8%Ol9(Pm0)Nb1_Vc2+',
		'NONCE_KEY' => 'nk-Zx9!Cv8#Bn7$Mq6&Wl5*Ek4^Rj3@Th2%Yg1(Uf0)Id9_Os8+',
		'AUTH_SALT' => 'as-Pl0!Ok9#Ij8$Uh7&Yg6*Tf5^Rd4@Es3%Wa2(Qz1)Xc0_Vb9+',
		'SECURE_AUTH_SALT' => 'ss-Gh5!Jk6#Lz7$Xc8&Vb9*Nm0^Qw1@Er2%Ty3(Ui4)Op5_As6+',
		'LOGGED_IN_SALT' => 'ls-Df7!Gh8#Jk9$Lq0&Wv1*Eb2^Rn3@Tm4%Yx5(Uc6)Iz7_Oa8+',
		'NONCE_SALT' => 'ns-Kj4!Hg5#Fd6$Sa7&Qw8*Er9^Ty0@Ui1%Op2(Az3)Sx4_Dc5+',
	];
	
	/** the logged_in salt the site options hold, where the constants do not give it */
	protected const array OPTIONS = ['logged_in_key' => 'lko-Rt6!Yu7#Io8$Pa9&Sd0*Fg1^Hj2@Kl3%', 'logged_in_salt' => 'lso-Zx4!Cv5#Bn6$Mq7&Wl8*Ek9^Rj0@Th1%'];
	
	/** a virtual patch for anyone on ?action=fx_sweep: it refuses whoever asks, as every sweep guard does */
	protected const array SWEEP_GUARD = ['id' => 43, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven',
		'expires_at' => null, 'who' => 'anyone', 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_sweep']]];
	
	/** the second the machine decided the block below */
	protected const int AT = 1789990000;
	
	/** a block the machine set on ?action=fx_trial for anyone: a signed-in user who may edit posts steps it back */
	protected const array TRIAL_GUARD = ['id' => 44, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven',
		'expires_at' => null, 'who' => 'anyone', 'trial' => ['at' => self::AT, 'can' => 'edit_posts'],
		'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_trial']]];
	
	/** a person's block on the same request: it carries no trial */
	protected const array TRIAL_TWIN = ['id' => 45, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven',
		'expires_at' => null, 'who' => 'anyone', 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_trial']]];
	
	/** the site's roles as WordPress keeps them in wp_user_roles: an editor may edit posts, a subscriber only read */
	protected const array ROLES = [
		'editor' => ['name' => 'Editor', 'capabilities' => ['read' => true, 'edit_posts' => true]],
		'subscriber' => ['name' => 'Subscriber', 'capabilities' => ['read' => true]],
	];
	
	/** a nonce where WordPress reads its REST nonce: whether it holds only WordPress can tell, after the early layers */
	protected const string NONCE = '0123456789';
	
	/** the users table the check reads: login => [ID, user_pass] */
	protected const array USERS = [
		'editor' => [8, self::PHPASS],
		'modern' => [9, self::WP_BCRYPT],
		'vanilla' => [10, self::BCRYPT],
		"o'brien" => [11, self::PHPASS],
	];
	
	protected string $dir;
	
	protected string $root;
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		$this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-cookie-' . uniqid();
		mkdir($this->dir . DIRECTORY_SEPARATOR . 'site', 0700, true);
		file_put_contents($this->dir . DIRECTORY_SEPARATOR . 'site' . DIRECTORY_SEPARATOR . 'index.php', "<?php\n");
		$this->root = str_replace('\\', '/', (string)realpath($this->dir . DIRECTORY_SEPARATOR . 'site'));
		$GLOBALS['wp']['options'] = ['siteurl' => self::SITE] + self::OPTIONS;
		$live = [hash('sha256', self::TOKEN) => ['expiration' => time() + 3600]];
		$GLOBALS['wp']['user_meta'] = [8 => ['session_tokens' => $live], 9 => ['session_tokens' => $live], 10 => ['session_tokens' => $live],
			11 => ['session_tokens' => $live]];
		$GLOBALS['wpdb'] = $this->users(self::USERS);
		$this->ruleset();
		Prepend::writeConsent($this->dir, $this->consent());
		unset($GLOBALS[Prepend::STASH]);
	}
	
	#[Internal]
	public function finalize(): void
	{
		wp_shim_reset();
		unset($GLOBALS['wpdb'], $GLOBALS[Prepend::STASH]);
		$this->remove($this->dir);
	}
	
	/**
	 * RULE: at the must-use stage a cookie by the site's login cookie name
	 * whose hmac WordPress rejects signs no one in: the request is judged
	 * whole there as anonymous — rule 41 refuses it, and its report counts no
	 * one signed in — before any plugin's own code runs, whether the judge is
	 * handed the check's answer or makes the check itself. Before WordPress
	 * the cookie cannot be checked and the request still waits. Falsify: judge
	 * without the check — a forged `wordpress_logged_in_<hash>` walks the
	 * exploit past both early layers to every plugin's include-time code.
	 */
	public function aForgedLoginCookieIsRefusedAtTheMustUseStage(): bool
	{
		$forged = [self::name() => 'editor|' . (time() + 3600) . '|' . self::TOKEN . '|' . bin2hex(random_bytes(32))];
		$signedIn = $this->check($forged);
		$ran = null;
		$refused = $this->judged($forged, $signedIn, $ran);
		$checkedHere = $this->judged($forged, null);
		$prepend = Prepend::judge($this->dir, $this->server(), [], $forged);
		
		return $signedIn === false
			&& ($refused['verdict'] ?? null)?->isBlock() === true && (int)$refused['verdict']->rule['id'] === 41 && $ran === true
			&& ($refused['report'][0] ?? '') === Verdict::KIND_BLOCK && ($refused['report'][2]['authed'] ?? null) === false
			&& ($checkedHere['verdict'] ?? null)?->isBlock() === true && (int)$checkedHere['verdict']->rule['id'] === 41
			&& $prepend === null;
	}
	
	/**
	 * RULE: the must-use stage reads the database for a login cookie only once
	 * the request has rules to be judged by: not with detection off or the
	 * kill constant set, not without a ruleset this layer can read. Falsify:
	 * check the cookie first — every signed-in page view on a site whose
	 * Shield is off pays a users query.
	 */
	public function theCookieIsCheckedOnlyWhenThereIsSomethingToJudge(): bool
	{
		$forged = [self::name() => 'editor|' . (time() + 3600) . '|' . self::TOKEN . '|' . bin2hex(random_bytes(32))];
		$asked = function(array $with) use ($forged): array
		{
			Prepend::writeConsent($this->dir, $with + $this->consent());
			$GLOBALS['wpdb']->asked = [];
			$judged = $this->judged($forged, null);
			
			return [$judged, count($GLOBALS['wpdb']->asked)];
		};
		[$off, $offAsked] = $asked(['detect' => false]);
		[$killed, $killedAsked] = $asked(['kill' => true]);
		[$unsealed, $unsealedAsked] = $asked(['seal' => Kernel::sealKey('another-key')]);
		[$judged, $judgedAsked] = $asked([]);
		
		return $off === null && $offAsked === 0
			&& $killed === null && $killedAsked === 0
			&& $unsealed === null && $unsealedAsked === 0
			&& ($judged['verdict'] ?? null)?->isBlock() === true && $judgedAsked === 1;
	}
	
	/**
	 * RULE: a cookie WordPress would turn away before or after its hmac signs
	 * no one in, and the request is refused: expired (its session still live),
	 * a login no user has, a session token destroyed, a value that is no
	 * `login|expiration|token|hmac`. Falsify: skip the session — a cookie
	 * stolen before its user logged out keeps deferring.
	 */
	public function aCookieWordPressTurnsAwaySignsNoOneIn(): bool
	{
		$now = time();
		$expired = [self::name() => $this->editor($now - 7200)];
		$unknown = [self::name() => $this->cookie('ghost', $now + 3600, substr(self::PHPASS, 8, 4))];
		$valid = [self::name() => $this->editor($now + 3600)];
		$malformed = [];
		foreach(['editor|' . ($now + 3600) . '|' . self::TOKEN, $this->editor($now + 3600) . '|x', '', '0'] as $value)
		{
			$malformed[] = $this->check([self::name() => $value]);
		}
		$malformed[] = $this->check([self::name() => ['x']]);
		$expiredSays = $this->check($expired);
		$unknownSays = $this->check($unknown);
		$validSays = $this->check($valid);
		$GLOBALS['wp']['user_meta'][8]['session_tokens'] = [hash('sha256', 'another-session') => ['expiration' => $now + 3600]];
		$destroyedSays = $this->check($valid);
		$refused = static fn(?array $judged): bool => ($judged['verdict'] ?? null)?->isBlock() === true && (int)$judged['verdict']->rule['id'] === 41;
		
		return $expiredSays === false && $refused($this->judged($expired, $expiredSays))
			&& $unknownSays === false && $refused($this->judged($unknown, $unknownSays))
			&& $validSays === true
			&& $destroyedSays === false && $refused($this->judged($valid, $destroyedSays))
			&& $malformed === [false, false, false, false, false];
	}
	
	/**
	 * RULE: a cookie WordPress will sign its user in with waits for
	 * plugins_loaded, unjudged here, and the adapter judges it as that user —
	 * rule 41 holds for anonymous callers, not for them. Falsify: answer true
	 * as false — every editor's save of a page an anonymous vpatch guards is
	 * refused before WordPress knows who they are.
	 */
	public function aValidCookieWaitsForTheAdapterWhichJudgesItsUser(): bool
	{
		$valid = [self::name() => $this->editor(time() + 3600)];
		$signedIn = $this->check($valid);
		$ran = null;
		$waits = $this->judged($valid, $signedIn, $ran);
		$reports = [];
		$adapter = $this->adapter($reports);
		$request = [$this->server(), ['action' => 'fx_save'], [], $valid, []];
		// WordPress's answer at plugins_loaded: the editor is signed in
		$asUser = $adapter->judgeRequest($request, Adapter::caller($request[0], $request[1], [], true, false), '203.0.113.9', 'wp-json');
		$asAnonymous = $adapter->judgeRequest($request, Adapter::caller($request[0], $request[1], [], false, false), '203.0.113.9', 'wp-json');
		
		return $signedIn === true && $waits === null && $ran === false
			&& $asUser?->isPass() === true
			&& $asAnonymous?->isBlock() === true && (int)$asAnonymous->rule['id'] === 41
			&& count($reports) === 1;
	}
	
	/**
	 * RULE: WordPress reads its login cookie by the site's name alone, and so
	 * does this check: a valid value under another `wordpress_logged_in_`
	 * name signs no one in, and junk beside the site's own cookie changes
	 * nothing. Falsify: read any name with the prefix — a forger copies a
	 * real cookie of another site on the server to defer again.
	 */
	public function aCookieUnderAnotherNameIsIgnoredAsWordPressIgnoresIt(): bool
	{
		$value = $this->editor(time() + 3600);
		$other = ['wordpress_logged_in_' . md5('https://other.example') => $value];
		$beside = [self::name() => $value, 'wordpress_logged_in_abc' => 'junk'];
		$otherSays = $this->check($other);
		
		return $otherSays === false
			&& ($this->judged($other, $otherSays)['verdict'] ?? null)?->isBlock() === true
			&& $this->check($beside) === true;
	}
	
	/**
	 * RULE: the salt is wp_salt('logged_in')'s: LOGGED_IN_KEY and
	 * LOGGED_IN_SALT, each taken only while it is set, not the sample's phrase
	 * and not a value another of the ten constants shares, SECRET_KEY before
	 * the key's site option, else the logged_in_key and logged_in_salt site
	 * options — the network's on a multisite network. The sample's phrase is
	 * the English one alone, whatever __() answers: the must-use stage runs
	 * before WordPress loads its translations, and the adapter vouches only
	 * where WordPress's own salt is this one. Falsify: drop the duplicate
	 * rule — a site whose wp-config repeats one phrase has every genuine
	 * cookie read as forged, its editors refused.
	 */
	public function theSaltIsWpSaltsConstantsThenTheSiteOptions(): bool
	{
		$constants = self::CONSTANTS;
		$byOptions = [self::name() => $this->editor(time() + 3600, self::OPTIONS['logged_in_key'] . self::OPTIONS['logged_in_salt'])];
		$byConstants = [self::name() => $this->editor(time() + 3600)];
		$withoutPair = $constants;
		unset($withoutPair['LOGGED_IN_KEY'], $withoutPair['LOGGED_IN_SALT']);
		$sample = ['LOGGED_IN_KEY' => 'put your unique phrase here'] + $constants;
		$sampleCookie = [self::name() => $this->editor(time() + 3600, self::OPTIONS['logged_in_key'] . $constants['LOGGED_IN_SALT'])];
		$shared = ['LOGGED_IN_SALT' => $constants['NONCE_SALT']] + $constants;
		$sharedCookie = [self::name() => $this->editor(time() + 3600, $constants['LOGGED_IN_KEY'] . self::OPTIONS['logged_in_salt'])];
		$empty = ['LOGGED_IN_KEY' => ''] + $constants;
		$secret = ['SECRET_KEY' => 'sec-Wq2!Er3#Ty4$'] + $withoutPair;
		$secretCookie = [self::name() => $this->editor(time() + 3600, 'sec-Wq2!Er3#Ty4$' . self::OPTIONS['logged_in_salt'])];
		$results = [
			$this->check($byConstants, $constants),
			$this->check($byOptions, $constants),
			$this->check($byOptions, $withoutPair),
			$this->check($byConstants, $withoutPair),
			$this->check($sampleCookie, $sample),
			$this->check($sharedCookie, $shared),
			$this->check($sampleCookie, $empty),
			$this->check($secretCookie, $secret),
			$this->check($byOptions, $secret),
		];
		// a translation loaded changes nothing: the localized placeholder is keyed as written, the English one never
		$GLOBALS['wp']['translations'] = ['put your unique phrase here' => 'hier einen eindeutigen Begriff eingeben'];
		$results[] = $this->check([self::name() => $this->editor(time() + 3600, 'hier einen eindeutigen Begriff eingeben' . $constants['LOGGED_IN_SALT'])],
			['LOGGED_IN_KEY' => 'hier einen eindeutigen Begriff eingeben'] + $constants);
		$results[] = $this->check($sampleCookie, $sample);
		// a network keeps them among its own options
		$GLOBALS['wp']['multisite'] = true;
		$GLOBALS['wp']['site_options'] = ['siteurl' => self::SITE, 'logged_in_key' => 'net-key', 'logged_in_salt' => 'net-salt'];
		$network = $this->check([self::name() => $this->editor(time() + 3600, 'net-keynet-salt')], $withoutPair);
		
		return $results === [true, false, true, false, true, true, true, true, false, true, true]
			&& $network === true;
	}
	
	/**
	 * RULE: what this stage cannot reproduce exactly leaves the request
	 * waiting, as before: no name from the adapter (it found WordPress's
	 * check replaced, or its init has not run yet), a name other than the
	 * one WordPress will define now, a filter on the salt or on the session
	 * store, a salt option not there yet, a salt constant that is no string,
	 * no database or one that failed. Falsify: read any of them as forged —
	 * a site whose sessions live in Redis has every editor refused.
	 */
	public function whatThisStageCannotReproduceKeepsTheRequestWaiting(): bool
	{
		$forged = [self::name() => 'editor|' . (time() + 3600) . '|' . self::TOKEN . '|' . bin2hex(random_bytes(32))];
		$consent = Prepend::consent($this->dir);
		$withoutPair = self::CONSTANTS;
		unset($withoutPair['LOGGED_IN_KEY'], $withoutPair['LOGGED_IN_SALT']);
		$results = [
			$this->check($forged, consent: ['login_cookie' => ''] + $consent),
			$this->check($forged, consent: ['login_cookie' => 'wordpress_logged_in_' . md5('https://old.example')] + $consent),
			$this->check($forged, ['AUTH_KEY' => true] + self::CONSTANTS),
			$this->check(['' => 'x'], ['LOGGED_IN_COOKIE' => ''] + self::CONSTANTS, consent: ['login_cookie' => ''] + $consent),
		];
		$GLOBALS['wp']['filters']['salt'] = [static fn(string $salt): string => $salt];
		$results[] = $this->check($forged);
		$GLOBALS['wp']['filters'] = ['session_token_manager' => [static fn(string $class): string => $class]];
		$results[] = $this->check($forged);
		$GLOBALS['wp']['filters'] = [];
		unset($GLOBALS['wp']['options']['logged_in_salt']);
		$results[] = $this->check($forged, $withoutPair);
		$GLOBALS['wpdb']->last_error = 'MySQL server has gone away';
		$results[] = $this->check($forged);
		unset($GLOBALS['wpdb']);
		$results[] = $this->check($forged);
		
		return $results === [null, null, null, null, null, null, null, null, null]
			&& $this->judged($forged, null) === null;
	}
	
	/**
	 * RULE: the site's cookie name is the one WordPress defines after the
	 * must-use plugins: LOGGED_IN_COOKIE where wp-config sets it, else the
	 * prefix and COOKIEHASH where set, else the md5 of the site URL — and it
	 * must be the one the adapter wrote. Falsify: always hash the site URL —
	 * a site naming its cookie in wp-config has every genuine one read as
	 * absent and its editors refused.
	 */
	public function theCookieNameIsTheOneWordPressDefines(): bool
	{
		$value = $this->editor(time() + 3600);
		$consent = Prepend::consent($this->dir);
		$named = $this->check(['shop_login' => $value], ['LOGGED_IN_COOKIE' => 'shop_login'] + self::CONSTANTS, consent: ['login_cookie' => 'shop_login'] + $consent);
		$hashed = $this->check(['wordpress_logged_in_abc' => $value], ['COOKIEHASH' => 'abc'] + self::CONSTANTS,
			consent: ['login_cookie' => 'wordpress_logged_in_abc'] + $consent);
		$GLOBALS['wp']['options']['siteurl'] = '';
		$unhashed = $this->check(['wordpress_logged_in_' => $value], consent: ['login_cookie' => 'wordpress_logged_in_'] + $consent);
		
		return $named === true && $hashed === true && $unhashed === true;
	}
	
	/**
	 * RULE: a site served under two host names, whose wp-config builds the
	 * site URL from the request, names its login cookie after each: the
	 * consent keeps every name the adapter vouched for, written once each,
	 * so the requests of one host never rewrite it for the other's and the
	 * cookie is checked on both; a name never vouched still waits, '' clears
	 * them all, and at most LOGIN_COOKIES_MAX are kept, the oldest going
	 * first. Falsify: keep the last name alone — the consent is rewritten
	 * whenever the host changes, and the other host's cookies wait.
	 */
	public function everyHostNamesCookieIsKept(): bool
	{
		$valid = $this->editor(time() + 3600);
		$other = 'wordpress_logged_in_' . md5('https://www.shop.example');
		$writes = [Prepend::writeLoginCookie($this->dir, $other), Prepend::writeLoginCookie($this->dir, self::name()), Prepend::writeLoginCookie($this->dir, $other)];
		$here = $this->check([self::name() => $valid]);
		$GLOBALS['wp']['options']['siteurl'] = 'https://www.shop.example';
		$there = $this->check([$other => $valid]);
		$GLOBALS['wp']['options']['siteurl'] = 'https://elsewhere.example';
		$elsewhere = $this->check(['wordpress_logged_in_' . md5('https://elsewhere.example') => $valid]);
		$GLOBALS['wp']['options']['siteurl'] = self::SITE;
		$cleared = Prepend::writeLoginCookie($this->dir, '');
		$afterClear = $this->check([self::name() => $valid]);
		for($host = 0; $host <= Prepend::LOGIN_COOKIES_MAX; $host++)
		{
			Prepend::writeLoginCookie($this->dir, 'wordpress_logged_in_' . $host);
		}
		$kept = explode(' ', (string)(Prepend::consent($this->dir)['login_cookie'] ?? ''));
		
		return $writes === [true, false, false] && $here === true && $there === true && $elsewhere === null
			&& $cleared === true && $afterClear === null
			&& count($kept) === Prepend::LOGIN_COOKIES_MAX && $kept[0] === 'wordpress_logged_in_' . Prepend::LOGIN_COOKIES_MAX
			&& in_array('wordpress_logged_in_0', $kept, true) === false;
	}
	
	/**
	 * RULE: a cookie holds through the second it expires, as WordPress's
	 * `$expired < time()` holds it, and the hour of grace
	 * wp_validate_auth_cookie() gives a POST or an Ajax call past it is given
	 * here too, and no more. Falsify: give none — an editor's form posted in
	 * the last minute of the session is refused here and saved by WordPress.
	 */
	public function theGraceHourIsWordPresss(): bool
	{
		$now = time();
		$late = [self::name() => $this->editor($now - 1800)];
		$gone = [self::name() => $this->editor($now - 7200)];
		$edge = [self::name() => $this->editor($now)];
		$atEdge = $this->check($edge, now: $now);
		$pastEdge = $this->check($edge, now: $now + 1);
		$get = $this->check($late);
		$post = $this->check($late, server: ['REQUEST_METHOD' => 'POST']);
		$gonePost = $this->check($gone, server: ['REQUEST_METHOD' => 'POST']);
		$GLOBALS['wp']['doing_ajax'] = true;
		$ajax = $this->check($late);
		
		return $atEdge === true && $pastEdge === false
			&& $get === false && $post === true && $gonePost === false && $ajax === true;
	}
	
	/**
	 * RULE: the password hash's fragment in the key is WordPress's: 8..11 of a
	 * phpass or bcrypt hash, as every version takes it; of any other hash the
	 * last four, as 6.8 and later take it, or 8..11, as earlier versions did.
	 * Falsify: accept both for every hash — a phpass user's cookie is checked
	 * more loosely than WordPress checks it.
	 */
	public function theHashFragmentIsTheOneWordPressTakes(): bool
	{
		$at = time() + 3600;
		$cookie = fn(string $login, string $fragment): array => [self::name() => $this->cookie($login, $at, $fragment)];
		
		return $this->check($cookie('editor', substr(self::PHPASS, 8, 4))) === true
			&& $this->check($cookie('editor', substr(self::PHPASS, -4))) === false
			&& $this->check($cookie('vanilla', substr(self::BCRYPT, 8, 4))) === true
			&& $this->check($cookie('vanilla', substr(self::BCRYPT, -4))) === false
			&& $this->check($cookie('modern', substr(self::WP_BCRYPT, -4))) === true
			&& $this->check($cookie('modern', substr(self::WP_BCRYPT, 8, 4))) === true;
	}
	
	/**
	 * RULE: the user is read with one prepared query for ID and user_pass by
	 * the login as the cookie spells it, and only once the cookie is well
	 * formed and not expired, as WordPress orders its checks. Falsify: put the
	 * login into the SQL — `'` in a cookie is an injection before any plugin
	 * loads.
	 */
	public function theUserIsReadWithOnePreparedQuery(): bool
	{
		$this->check([self::name() => $this->editor(time() - 7200)]);
		$this->check([self::name() => 'x|y']);
		$early = $GLOBALS['wpdb']->asked;
		$quoted = $this->check([self::name() => $this->cookie("o'brien", time() + 3600, substr(self::PHPASS, 8, 4))]);
		
		return $early === []
			&& $quoted === true
			&& $GLOBALS['wpdb']->asked === [['SELECT ID, user_pass FROM wp_users WHERE user_login = %s LIMIT 1', ["o'brien"]]];
	}
	
	/**
	 * RULE: the consent carries the login cookie's name the adapter writes;
	 * the plugin's early write, which cannot know it, keeps it, and init
	 * rewrites it only when it changed — here to '', as the shim's
	 * pluggables are no core file; a name no browser can send reads as none.
	 * Falsify: drop it on the early write — the check stops on every other
	 * request.
	 */
	public function theConsentCarriesTheLoginCookieAndInitWritesItWhenItChanged(): bool
	{
		$consent = $this->consent();
		unset($consent['login_cookie']);
		$kept = Prepend::writeConsent($this->dir, $consent);
		$read = Prepend::consent($this->dir)['login_cookie'];
		$cleared = Adapter::syncLoginCookie($this->dir);
		$clearedTo = Prepend::consent($this->dir)['login_cookie'];
		$again = Adapter::syncLoginCookie($this->dir);
		$written = Prepend::writeLoginCookie($this->dir, self::name());
		$same = Prepend::writeLoginCookie($this->dir, self::name());
		$named = Prepend::consent($this->dir)['login_cookie'];
		$fresh = $this->dir . DIRECTORY_SEPARATOR . 'fresh';
		mkdir($fresh);
		$none = Prepend::writeLoginCookie($fresh, self::name());
		Prepend::writeLoginCookie($this->dir, "wordpress_logged_in_x\nSet-Cookie: y");
		$unprintable = Prepend::consent($this->dir)['login_cookie'];
		
		return $kept === false && $read === self::name()
			&& $cleared === true && $clearedTo === '' && $again === false
			&& $written === true && $same === false && $named === self::name()
			&& $none === false && is_file($fresh . DIRECTORY_SEPARATOR . Prepend::CONSENT) === false
			&& $unprintable === '';
	}
	
	/**
	 * RULE: the adapter vouches for WordPress's own check, by naming the
	 * cookie, only while the five pluggable functions on its path are core's
	 * own, no filter changes the salt or the session store, no salt
	 * wp_salt('logged_in') reads holds the sample's placeholder, in English or
	 * in the site's language — LOGGED_IN_KEY, LOGGED_IN_SALT, and SECRET_KEY
	 * where the key falls back to it — and the salt the must-use stage
	 * reproduces is the one wp_salt() answers, whatever makes them differ. WordPress tells a localized
	 * placeholder only once its translations are loaded, so a site keeping one
	 * is withheld whenever its salt was first asked for. In a process of its
	 * own: the constants and functions would reach every other class.
	 * Falsify: compare the salts alone — the site is named on every request
	 * whose salt was asked for before the translations, and its editors are
	 * refused as forged.
	 */
	public function theAdapterVouchesOnlyForWordPresssOwnCheck(): bool
	{
		$site = $this->dir . DIRECTORY_SEPARATOR . 'core';
		mkdir($site . DIRECTORY_SEPARATOR . 'wp-includes', 0700, true);
		$files = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR;
		copy($files . 'pluggable.file.php', $site . DIRECTORY_SEPARATOR . 'wp-includes' . DIRECTORY_SEPARATOR . 'pluggable.php');
		$answers = [];
		foreach(['core', 'localized-late', 'localized-early', 'secret-early', 'secret-shared', 'secret-unread', 'english', 'english-localized', 'diverged', 'salt',
			'session', 'replaced', 'unnamed'] as $variant)
		{
			$output = [];
			exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($files . 'vouch.file.php') . ' ' . escapeshellarg($site) . ' ' . $variant . ' 2>&1', $output);
			$answers[$variant] = implode('', $output);
		}
		
		return $answers === ['core' => '[wordpress_logged_in_0123]', 'localized-late' => '[]', 'localized-early' => '[]', 'secret-early' => '[]',
			'secret-shared' => '[]', 'secret-unread' => '[wordpress_logged_in_0123]', 'english' => '[]', 'english-localized' => '[]', 'diverged' => '[]',
			'salt' => '[]', 'session' => '[]', 'replaced' => '[]', 'unnamed' => '[]'];
	}
	
	/**
	 * RULE: through php-cgi, as a site runs it — the prepend stub, then
	 * WordPress up to its must-use plugins: the prepend leaves a request with
	 * a login cookie to WordPress, and the must-use stage checks the cookie.
	 * A forged one is refused there, 403 with the rule and the layer, the
	 * block queued as anonymous; passed, the request is marked judged, and
	 * observed its verdict is stashed with its report — either way plugins_loaded only lends
	 * the Sender, never judges it again. A valid cookie leaves nothing marked:
	 * plugins_loaded judges it whole. Without the prepend the must-use stage
	 * refuses the forged cookie alone; without the adapter's word the cookie
	 * waits as before. With detection off, or no ruleset either layer can
	 * read, the users table is never read. Falsify: return at the must-use
	 * stage once the prepend ran — a forged cookie reaches every plugin
	 * unjudged.
	 */
	public function theMustUseStageDecidesWhatThePrependLeftIt(): bool
	{
		$cgi = $this->cgiBinary();
		$stub = Prepend::ensureStub($this->dir);
		$mu = Prepend::ensureMuPlugin($this->dir, $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins');
		$entry = $this->root . '/index.php';
		file_put_contents($entry, "<?php\nrequire " . var_export(__DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'mu-stage.file.php', true) . ";\n");
		$state = $this->dir . DIRECTORY_SEPARATOR . 'state.json';
		$live = [hash('sha256', self::TOKEN) => ['expiration' => time() + 3600]];
		file_put_contents($state, json_encode([
			'options' => ['siteurl' => self::SITE],
			'user_meta' => ['8' => ['session_tokens' => $live]],
			'users' => self::USERS,
			'constants' => self::CONSTANTS,
			'root' => $this->root,
			'mu_plugin' => $mu,
		]));
		$forged = self::name() . '=' . rawurlencode('editor|' . (time() + 3600) . '|' . self::TOKEN . '|' . bin2hex(random_bytes(32)));
		$valid = self::name() . '=' . rawurlencode($this->editor(time() + 3600));
		$run = function(string $cookie, string $query, bool $prepend = true) use ($cgi, $stub, $entry, $state): array
		{
			$output = $this->runCgi($cgi, $prepend ? $stub : '', $entry, $query, $cookie, $state);
			$queued = [];
			Prepend::drain($this->dir, static function(string $kind, string $message, array $extra) use (&$queued): void
			{
				$queued[] = [$kind, $extra];
			});
			
			return [$output, $queued];
		};
		[$refused, $blocks] = $run($forged, 'action=fx_save');
		[$passed, $none] = $run($forged, 'x=1');
		[$observed] = $run($forged, 'include=../x');
		[$valued, $nothing] = $run($valid, 'action=fx_save');
		[$alone, $aloneBlocks] = $run($forged, 'action=fx_save', false);
		Prepend::writeConsent($this->dir, ['login_cookie' => ''] + $this->consent());
		[$unvouched] = $run($forged, 'action=fx_save');
		$quiet = [];
		foreach([['detect' => false], ['seal' => Kernel::sealKey('another-key')]] as $with)
		{
			Prepend::writeConsent($this->dir, $with + $this->consent());
			$quiet[] = $run($forged, 'action=fx_save')[0];
			$quiet[] = $run($forged, 'action=fx_save', false)[0];
		}
		$untouched = '{"plugins":true,"judged":false,"mark":false,"stash":null,"reports":0,"queries":0}';
		
		return str_contains($refused, 'Status: 403') && str_contains($refused, 'X-Shield-Rule: 41') && str_contains($refused, 'X-Shield-Layer: prepend')
			&& str_contains($refused, '"plugins"') === false
			&& count($blocks) === 1 && $blocks[0][0] === Verdict::KIND_BLOCK && ($blocks[0][1]['rule'] ?? 0) === 41 && ($blocks[0][1]['authed'] ?? null) === false
			&& str_contains($passed, '{"plugins":true,"judged":true,"mark":false,"stash":null,"reports":0,"queries":1}') && $none === []
			// the observe's report stashed for the adapter to claim
			&& str_contains($observed, '{"plugins":true,"judged":false,"mark":true,"stash":"observe","reports":1,"queries":1}')
			&& str_contains($valued, '{"plugins":true,"judged":false,"mark":false,"stash":null,"reports":0,"queries":1}') && $nothing === []
			&& str_contains($alone, 'Status: 403') && str_contains($alone, 'X-Shield-Rule: 41') && count($aloneBlocks) === 1
			&& str_contains($unvouched, $untouched)
			&& count($quiet) === 4 && str_contains(implode('', $quiet), 'Status: 403') === false
			&& str_contains($quiet[0], $untouched) && str_contains($quiet[1], $untouched) && str_contains($quiet[2], $untouched) && str_contains($quiet[3], $untouched);
	}
	
	/**
	 * RULE: through php-cgi, the must-use stage alone: a token on a script
	 * WordPress runs while it installs (wp-activate.php, the installer, the
	 * upgrader define WP_INSTALLING, and no plugin loads after the must-use
	 * ones) is no one there — rule 41 for anonymous callers refuses it, its
	 * block queued; WordPress's own wp_installing() is asked where it is
	 * there. The same token on index.php, where the plugins load and this one
	 * is active, is left to the adapter, which reads the caller WordPress
	 * holds at plugins_loaded. Falsify: take WordPress for loading its plugins on every script it
	 * runs — the token on wp-activate.php waits for an adapter that never
	 * runs, and no rule that asks who calls judges it; ignore wp_installing()
	 * — WordPress's own answer goes unheard.
	 */
	public function aTokenWhereWordPressInstallsIsJudgedAsNoOne(): bool
	{
		$cgi = $this->cgiBinary();
		$mu = Prepend::ensureMuPlugin($this->dir, $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins');
		$fixture = "<?php\nrequire " . var_export(__DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'mu-stage.file.php', true) . ";\n";
		$activate = $this->root . '/wp-activate.php';
		$index = $this->root . '/index.php';
		$asked = $this->root . '/wp-admin/upgrade.php';
		mkdir(dirname($asked));
		file_put_contents($activate, $fixture);
		file_put_contents($index, $fixture);
		// WordPress's own answer, with no constant beside it to read instead
		file_put_contents($asked, "<?php\nfunction wp_installing(): bool\n{\n\treturn true;\n}\n" . substr($fixture, strlen("<?php\n")));
		$state = function(bool $installing) use ($mu): string
		{
			$path = $this->dir . DIRECTORY_SEPARATOR . ($installing ? 'installing' : 'running') . '.json';
			// the plugin active, as WordPress lists it
			file_put_contents($path, json_encode(['options' => ['siteurl' => self::SITE, 'active_plugins' => ['ovos-codesafe/' . Prepend::MAIN_FILE]], 'user_meta' => [], 'users' => self::USERS,
				'constants' => self::CONSTANTS + ($installing ? ['WP_INSTALLING' => true] : []), 'root' => $this->root, 'mu_plugin' => $mu]));
			
			return $path;
		};
		$token = ['HTTP_AUTHORIZATION' => 'Bearer x'];
		$activated = $this->runCgi($cgi, '', $activate, 'action=fx_save', '', $state(true), $token);
		$queued = [];
		Prepend::drain($this->dir, static function(string $kind, string $message, array $extra) use (&$queued): void
		{
			$queued[] = [$kind, $extra];
		});
		$left = $this->runCgi($cgi, '', $index, 'action=fx_save', '', $state(false), $token);
		$upgraded = $this->runCgi($cgi, '', $asked, 'action=fx_save', '', $state(false), $token);
		
		return str_contains($activated, 'Status: 403') && str_contains($activated, 'X-Shield-Rule: 41') && str_contains($activated, '"plugins"') === false
			&& count($queued) === 1 && $queued[0][0] === Verdict::KIND_BLOCK && ($queued[0][1]['rule'] ?? 0) === 41
			&& str_contains($left, 'Status: 403') === false && str_contains($left, '{"plugins":true,"judged":false,"mark":false,"stash":null')
			&& str_contains($upgraded, 'Status: 403') && str_contains($upgraded, 'X-Shield-Rule: 41');
	}
	
	/**
	 * RULE: through php-cgi, with a copy of the plugin as WordPress keeps it
	 * and both early layers including the copy: a token waits for the
	 * adapter only where one will run. The plugin's files there and the
	 * plugin active, rule 41 for anonymous callers leaves the token to
	 * plugins_loaded; its main file gone, as while an update replaces the
	 * directory, the prepend refuses it as no one; its files there but the
	 * plugin switched off, as the upgrader leaves it for the swap, the prepend
	 * leaves it and the must-use stage refuses it, or the must-use stage
	 * alone does, one block queued; network-active on a multisite it waits
	 * on the main site, while on another site, which has no adapter, the
	 * must-use stage refuses it, or the prepend alone leaves it, unable to
	 * tell the site before WordPress, its consent naming no must-use
	 * directory. A check that cannot be made, a function
	 * disabled or an option that throws, leaves it waiting. A valid login
	 * cookie and Basic credentials on REST wait in every one of these states,
	 * as they always did. Falsify: leave the token to the adapter whatever
	 * the plugin's state — while an update swaps the plugin nothing judges
	 * who calls, and the exploit reaches every init hook; on a subsite the
	 * same for good.
	 */
	public function aTokenWaitsOnlyForAnAdapterThatWillRun(): bool
	{
		$cgi = $this->cgiBinary();
		$prepend = $this->stagedPlugin();
		$main = dirname($prepend, 3) . DIRECTORY_SEPARATOR . Prepend::MAIN_FILE;
		$store = var_export($this->dir, true);
		$stub = $this->dir . DIRECTORY_SEPARATOR . Prepend::STUB;
		file_put_contents($stub, Prepend::stubText($prepend, $store));
		mkdir($this->dir . DIRECTORY_SEPARATOR . 'mu-plugins');
		$mu = $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins' . DIRECTORY_SEPARATOR . Prepend::MU_PLUGIN;
		file_put_contents($mu, Prepend::muPluginText($prepend, $store));
		// a must-use plugin that does nothing: the prepend stands alone
		$idle = $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins' . DIRECTORY_SEPARATOR . 'idle.php';
		file_put_contents($idle, "<?php\n");
		$entry = $this->root . '/index.php';
		file_put_contents($entry, "<?php\nrequire " . var_export(__DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'mu-stage.file.php', true) . ";\n");
		$live = [hash('sha256', self::TOKEN) => ['expiration' => time() + 3600]];
		$active = ['ovos-codesafe/' . Prepend::MAIN_FILE];
		$token = ['HTTP_AUTHORIZATION' => 'Bearer x'];
		$basic = ['HTTP_AUTHORIZATION' => 'Basic ' . base64_encode('editor:abcd efgh ijkl mnop qrst uvwx')];
		$valid = self::name() . '=' . rawurlencode($this->editor(time() + 3600));
		// one request: the stub unless the must-use stage stands alone, the site's options and network, what was queued
		$run = function(array $headers, array $wp, string $muPlugin = '', bool $stubbed = true, string $cookie = '', string $query = 'action=fx_save',
			array $ini = []) use ($cgi, $stub, $mu, $entry, $live): array
		{
			$state = $this->dir . DIRECTORY_SEPARATOR . 'state-' . uniqid() . '.json';
			file_put_contents($state, json_encode(['options' => ['siteurl' => self::SITE] + ($wp['options'] ?? []), 'user_meta' => ['8' => ['session_tokens' => $live]],
				'users' => self::USERS, 'constants' => self::CONSTANTS, 'root' => $this->root, 'mu_plugin' => $muPlugin !== '' ? $muPlugin : $mu]
				+ array_intersect_key($wp, ['multisite' => true, 'main_site' => true, 'site_options' => true, 'throwing' => true])));
			$output = $this->runCgi($cgi, $stubbed ? $stub : '', $entry, $query, $cookie, $state, $headers, $ini);
			$queued = [];
			Prepend::drain($this->dir, static function(string $kind, string $message, array $extra) use (&$queued): void
			{
				$queued[] = [$kind, $extra['rule'] ?? 0, $extra['authed'] ?? null];
			});
			
			return [$output, $queued];
		};
		$refused = static fn(array $run): bool => str_contains($run[0], 'Status: 403') && str_contains($run[0], 'X-Shield-Rule: 41')
			&& $run[1] === [[Verdict::KIND_BLOCK, 41, false]];
		$waits = static fn(array $run): bool => str_contains($run[0], 'Status: 403') === false && str_contains($run[0], '"plugins":true,"judged":false,"mark":false')
			&& $run[1] === [];
		$on = ['options' => ['active_plugins' => $active]];
		$off = ['options' => ['active_plugins' => ['another/another.php']]];
		
		$waiting = $waits($run($token, $on));
		// the main file gone: the prepend has no adapter to leave the token to
		rename($main, $main . '.gone');
		$gone = $refused($run($token, $on));
		$goneCookie = $waits($run([], $on, '', true, $valid));
		$goneBasic = $waits($run($basic, $on, '', true, '', 'rest_route=/fx/v1/save&action=fx_save'));
		// the check cannot be made where dirname() is disabled: the token waits, while the layers still judge
		$goneUnchecked = $waits($run($token, $on, '', true, '', 'action=fx_save', ['disable_functions=dirname']));
		$goneJudging = $refused($run([], $on, '', true, '', 'action=fx_save', ['disable_functions=dirname']));
		rename($main . '.gone', $main);
		// the files there, the plugin switched off
		$offPrepend = $waits($run($token, $off, $idle));
		$switchedOff = [$refused($run($token, $off)), $refused($run($token, $off, '', false)), $waits($run([], $off, '', true, $valid)),
			$waits($run($basic, $off, '', true, '', 'rest_route=/fx/v1/save&action=fx_save')),
			$waits($run($token, ['throwing' => ['active_plugins']] + $off)), $waits($run($token, $off, '', true, '', 'action=fx_save', ['disable_functions=dirname']))];
		$networked = ['options' => ['active_plugins' => []], 'multisite' => true, 'site_options' => ['active_sitewide_plugins' => [$active[0] => time()]]];
		$network = $waits($run($token, $networked));
		// another site of the network: no adapter there
		$sub = ['main_site' => false] + $networked;
		$subsite = [$refused($run($token, $sub)), $refused($run($token, $sub, '', false)), $waits($run($token, $sub, $idle)), $waits($run([], $sub, '', true, $valid)),
			$waits($run($basic, $sub, '', true, '', 'rest_route=/fx/v1/save&action=fx_save'))];
		
		return $waiting && $gone && $goneCookie && $goneBasic && $goneUnchecked && $goneJudging && $offPrepend && $switchedOff === [true, true, true, true, true, true] && $network
			&& $subsite === [true, true, true, true, true];
	}
	
	/**
	 * RULE: through php-cgi, on a network whose consent names its must-use
	 * directory, as the main site writes it, the plugin active for the
	 * network. With the must-use file there the prepend leaves a token: the
	 * main site's adapter judges it, another site's must-use stage refuses
	 * it. With the file not in place, its directory closed to the plugin,
	 * the prepend alone refuses the token as no one on every site, one block
	 * queued. A check that throws, and a consent without the field, leave
	 * the token waiting as before. A valid login cookie and Basic credentials
	 * on REST wait in every one of these states, on both sites. Falsify:
	 * leave the token before WordPress whatever the must-use file — with the
	 * prepend alone a token on a site with no adapter reaches every init hook,
	 * and no rule that asks who calls judges it.
	 */
	public function aTokenBeforeWordPressOnANetworkWaitsOnlyWhereTheMustUseFileIs(): bool
	{
		$cgi = $this->cgiBinary();
		// the path PHP names the included file by, which the must-use file must name too
		$prepend = str_replace('\\', '/', (string)realpath($this->stagedPlugin()));
		$store = var_export($this->dir, true);
		$stub = $this->dir . DIRECTORY_SEPARATOR . Prepend::STUB;
		file_put_contents($stub, Prepend::stubText($prepend, $store));
		// the stub after a stream layer that throws at every look at the must-use file, as a host's may
		$probing = $this->dir . DIRECTORY_SEPARATOR . 'probing.php';
		file_put_contents($probing, "<?php\nrequire " . var_export(__DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'store-probe.file.php', true) . ";\n"
			. "stream_wrapper_register(Tests\\Files\\StoreProbe::SCHEME, Tests\\Files\\StoreProbe::class);\n"
			. "Tests\\Files\\StoreProbe::\$throws = " . var_export(Prepend::MU_PLUGIN, true) . ";\nrequire " . var_export($stub, true) . ";\n");
		$muDir = $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins';
		mkdir($muDir);
		$mu = $muDir . DIRECTORY_SEPARATOR . Prepend::MU_PLUGIN;
		file_put_contents($mu, Prepend::muPluginText($prepend, $store));
		// a must-use plugin that does nothing: the prepend stands alone
		$idle = $muDir . DIRECTORY_SEPARATOR . 'idle.php';
		file_put_contents($idle, "<?php\n");
		$entry = $this->root . '/index.php';
		file_put_contents($entry, "<?php\nrequire " . var_export(__DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'mu-stage.file.php', true) . ";\n");
		$live = [hash('sha256', self::TOKEN) => ['expiration' => time() + 3600]];
		$network = ['ovos-codesafe/' . Prepend::MAIN_FILE => time()];
		$token = ['HTTP_AUTHORIZATION' => 'Bearer x'];
		$basic = ['HTTP_AUTHORIZATION' => 'Basic ' . base64_encode('editor:abcd efgh ijkl mnop qrst uvwx')];
		$valid = self::name() . '=' . rawurlencode($this->editor(time() + 3600));
		$rest = 'rest_route=/fx/v1/save&action=fx_save';
		// one request on the main site or another: the PHP prepend file, the must-use plugin WordPress loads, what was queued
		$run = function(bool $main, array $headers, string $prepended, string $muPlugin, string $cookie = '', string $query = 'action=fx_save')
			use ($cgi, $entry, $live, $network): array
		{
			$state = $this->dir . DIRECTORY_SEPARATOR . 'state-' . uniqid() . '.json';
			file_put_contents($state, json_encode(['options' => ['siteurl' => self::SITE, 'active_plugins' => []], 'user_meta' => ['8' => ['session_tokens' => $live]],
				'users' => self::USERS, 'constants' => self::CONSTANTS, 'root' => $this->root, 'mu_plugin' => $muPlugin, 'multisite' => true, 'main_site' => $main,
				'site_options' => ['active_sitewide_plugins' => $network]]));
			$output = $this->runCgi($cgi, $prepended, $entry, $query, $cookie, $state, $headers);
			$queued = [];
			Prepend::drain($this->dir, static function(string $kind, string $message, array $extra) use (&$queued): void
			{
				$queued[] = [$kind, $extra['rule'] ?? 0, $extra['authed'] ?? null];
			});
			
			return [$output, $queued];
		};
		$refused = static fn(array $run): bool => str_contains($run[0], 'Status: 403') && str_contains($run[0], 'X-Shield-Rule: 41')
			&& $run[1] === [[Verdict::KIND_BLOCK, 41, false]];
		$waits = static fn(array $run): bool => str_contains($run[0], 'Status: 403') === false && str_contains($run[0], '"plugins":true,"judged":false,"mark":false')
			&& $run[1] === [];
		// a valid login cookie and Basic credentials on REST, on the main site and another
		$others = static fn(string $prepended, string $muPlugin): array => [$waits($run(true, [], $prepended, $muPlugin, $valid)),
			$waits($run(false, [], $prepended, $muPlugin, $valid)), $waits($run(true, $basic, $prepended, $muPlugin, '', $rest)),
			$waits($run(false, $basic, $prepended, $muPlugin, '', $rest))];
		Prepend::writeConsent($this->dir, ['network_mu' => $muDir] + $this->consent());
		$placed = [$waits($run(true, $token, $stub, $mu)), $refused($run(false, $token, $stub, $mu)), ...$others($stub, $mu)];
		// the must-use file not in place: the prepend stands alone
		unlink($mu);
		$unplaced = [$refused($run(true, $token, $stub, $idle)), $refused($run(false, $token, $stub, $idle)), ...$others($stub, $idle)];
		Prepend::writeConsent($this->dir, ['network_mu' => 'ovos-probe://' . $muDir] + $this->consent());
		$throwing = [$waits($run(true, $token, $probing, $idle)), $waits($run(false, $token, $probing, $idle))];
		// a consent without the field: a single site's, or one an older version wrote
		Prepend::writeConsent($this->dir, $this->consent());
		$unnamed = [$waits($run(true, $token, $stub, $idle)), $waits($run(false, $token, $stub, $idle))];
		$all = [true, true, true, true, true, true];
		
		return $placed === $all && $unplaced === $all && $throwing === [true, true] && $unnamed === [true, true];
	}
	
	/**
	 * RULE: where the must-use stage proves the login cookie and a rule that
	 * refuses whoever asks (rule 43, as every sweep guard) refuses the
	 * request, the refusal names its user: the check hands back the id of the
	 * user it signs in, the reports say signed in, and the queue keeps the id
	 * beside the refused request's facts — the id alone, neither the cookie
	 * nor the login — which the drain hands the Sender as that request's
	 * `userId`. Falsify: hand back the check's answer alone, or leave the id
	 * out of the queue — the refusal reaches codesafe naming no one, and the
	 * alarm never sees an editor a guard turns away.
	 */
	public function aProvenCookiesRefusalNamesItsUser(): bool
	{
		$this->ruleset(self::SWEEP_GUARD);
		$valid = [self::name() => $this->signedIn(time() + 3600)];
		$server = $this->server('action=fx_sweep');
		$userId = null;
		$says = Prepend::loginCookieSignsIn($valid, $server, (array)Prepend::consent($this->dir), null, [], $userId);
		$judged = $this->judged($valid, null, server: $server);
		Prepend::queueRefused($this->dir, $judged['reports'] ?? [], $server, 403, '203.0.113.9', $judged['user'] ?? null);
		$file = (string)file_get_contents($this->dir . DIRECTORY_SEPARATOR . Prepend::QUEUE);
		$queued = $this->drainedQueue();
		
		return $says === true && $userId === 8
			&& ($judged['verdict'] ?? null)?->isBlock() === true && (int)$judged['verdict']->rule['id'] === 43
			&& $judged['user'] === 8
			&& ($judged['report'][2]['authed'] ?? null) === true && array_key_exists('known', $judged['report'][2]) === false
			&& count($queued) === 1 && ($queued[0][2]['userId'] ?? null) === 8 && ($queued[0][1]['authed'] ?? null) === true
			&& (Adapter::drained($queued[0][2])['userId'] ?? null) === '8'
			&& str_contains($file, self::TOKEN) === false && str_contains($file, 'editor') === false;
	}
	
	/**
	 * RULE: only a cookie the must-use stage proves names a user. One that
	 * signs no one in — forged, expired, its session ended — leaves the
	 * caller anonymous, judged whole: the refusal names no one and says no
	 * more than the kernel. One this stage cannot check waits as before, and
	 * its refusal by a rule for anyone says the caller could not be told
	 * (`known` false). No cookie names no one. Falsify: take the id of the
	 * user the cookie's login names before the hmac is checked — a forged
	 * cookie for any login makes a probe a signed-in refusal on codesafe.
	 */
	public function aCookieThatProvesNoOneNamesNoUser(): bool
	{
		$this->ruleset(self::SWEEP_GUARD);
		$server = $this->server('action=fx_sweep');
		$consent = (array)Prepend::consent($this->dir);
		$forged = [self::name() => 'editor|' . (time() + 3600) . '|' . self::TOKEN . '|' . bin2hex(random_bytes(32))];
		$expired = [self::name() => $this->signedIn(time() - 7200)];
		$ended = [self::name() => $this->signedIn(time() + 3600)];
		// each check starts from a value the caller left: the answer sets it
		$ids = [];
		foreach([$forged, $expired] as $cookies)
		{
			$userId = 7;
			Prepend::loginCookieSignsIn($cookies, $server, $consent, null, [], $userId);
			$ids[] = $userId;
		}
		$judgedForged = $this->judged($forged, null, server: $server);
		$judgedExpired = $this->judged($expired, null, server: $server);
		$GLOBALS['wp']['user_meta'][8]['session_tokens'] = [hash('sha256', 'another-session') => ['expiration' => time() + 3600]];
		$userId = 7;
		$endedSays = Prepend::loginCookieSignsIn($ended, $server, $consent, null, [], $userId);
		$ids[] = $userId;
		$judgedEnded = $this->judged($ended, null, server: $server);
		$none = $this->judged([], null, server: $server);
		// the adapter named no cookie: this stage cannot check it
		Prepend::writeConsent($this->dir, ['login_cookie' => ''] + $this->consent());
		$unchecked = $this->judged($ended, null, server: $server);
		$anonymous = static fn(?array $judged): bool => ($judged['verdict'] ?? null)?->isBlock() === true && (int)$judged['verdict']->rule['id'] === 43
			&& $judged['user'] === null && ($judged['report'][2]['authed'] ?? null) === false && array_key_exists('known', $judged['report'][2]) === false;
			
		return $ids === [null, null, null] && $endedSays === false
			&& $anonymous($judgedForged) && $anonymous($judgedExpired) && $anonymous($judgedEnded) && $anonymous($none)
			&& ($unchecked['verdict'] ?? null)?->isBlock() === true && $unchecked['user'] === null
			&& ($unchecked['report'][2]['known'] ?? null) === false && ($unchecked['report'][2]['authed'] ?? null) === false;
	}
	
	/**
	 * RULE: a proven cookie names its user only where WordPress runs the
	 * request as that user. A REST request needs a wp_rest nonce for it —
	 * X-WP-Nonce, or _wpnonce in the query or the form — and without one
	 * WordPress runs it as no one (rest_cookie_check_errors()), whether the
	 * route is in the path or in rest_route; on an XML-RPC call WordPress
	 * signs no cookie in at all. There the refusal names no one and says the
	 * caller could not be told. Falsify: name the cookie's user on every
	 * request — a front-end script's nonce-less REST call reads as a
	 * signed-in refusal here and as anonymous at plugins_loaded.
	 */
	public function aRequestWordPressRunsAsNoOneNamesNoUser(): bool
	{
		$this->ruleset(self::SWEEP_GUARD);
		$valid = [self::name() => $this->signedIn(time() + 3600)];
		$rest = ['REQUEST_URI' => '/wp-json/fx/v1/sweep?action=fx_sweep'] + $this->server();
		$ran = null;
		$cases = [
			'bare' => $this->judged($valid, null, server: $rest),
			'rest_route' => $this->judged($valid, null, server: ['REQUEST_URI' => '/?rest_route=/fx/v1/sweep&action=fx_sweep'] + $this->server()),
			'header' => $this->judged($valid, null, server: ['HTTP_X_WP_NONCE' => 'a1b2c3d4e5'] + $rest),
			'query' => $this->judged($valid, null, server: ['REQUEST_URI' => '/wp-json/fx/v1/sweep?action=fx_sweep&_wpnonce=a1b2c3d4e5'] + $rest),
			'form' => Prepend::judge($this->dir, ['REQUEST_METHOD' => 'POST'] + $rest, ['_wpnonce' => 'a1b2c3d4e5'], $valid, null, null, $ran, null, [], true),
			'xmlrpc' => $this->judged($valid, null, server: ['REQUEST_URI' => '/xmlrpc.php?action=fx_sweep', 'SCRIPT_FILENAME' => $this->root . '/xmlrpc.php'] + $this->server()),
		];
		$said = array_map(static fn(?array $judged): array => [($judged['verdict'] ?? null)?->isBlock() === true ? (int)$judged['verdict']->rule['id'] : 0,
			$judged['user'] ?? null, $judged['report'][2]['authed'] ?? null, $judged['report'][2]['known'] ?? null], $cases);
			
		return $said === [
			'bare' => [43, null, false, false],
			'rest_route' => [43, null, false, false],
			'header' => [43, 8, true, null],
			'query' => [43, 8, true, null],
			'form' => [43, 8, true, null],
			'xmlrpc' => [43, null, false, false],
		];
	}
	
	/**
	 * RULE: through php-cgi, as a site runs it. Without the prepend, the
	 * must-use stage proves the login cookie and refuses the request by rule
	 * 43 (for anyone), 403: the queued report names the user and says signed
	 * in; a forged cookie's refusal names no one. With the prepend, the layer
	 * before WordPress refuses the request first, where no cookie can be
	 * proven: its report names no one and says the caller could not be told.
	 * Falsify: queue the must-use stage's refusal without judge()'s user — a
	 * signed-in editor a guard turns away reaches codesafe as no one.
	 */
	public function theMustUseStageQueuesTheUserItProved(): bool
	{
		$cgi = $this->cgiBinary();
		$this->ruleset(self::SWEEP_GUARD);
		$stub = Prepend::ensureStub($this->dir);
		$mu = Prepend::ensureMuPlugin($this->dir, $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins');
		$entry = $this->root . '/index.php';
		file_put_contents($entry, "<?php\nrequire " . var_export(__DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'mu-stage.file.php', true) . ";\n");
		$state = $this->dir . DIRECTORY_SEPARATOR . 'state.json';
		$live = [hash('sha256', self::TOKEN) => ['expiration' => time() + 3600]];
		file_put_contents($state, json_encode(['options' => ['siteurl' => self::SITE], 'user_meta' => ['8' => ['session_tokens' => $live]], 'users' => self::USERS,
			'constants' => self::CONSTANTS, 'root' => $this->root, 'mu_plugin' => $mu]));
		$valid = self::name() . '=' . rawurlencode($this->editor(time() + 3600));
		$forged = self::name() . '=' . rawurlencode('editor|' . (time() + 3600) . '|' . self::TOKEN . '|' . bin2hex(random_bytes(32)));
		// each run's queue: the rule, the user, and what the report says of the caller
		$run = function(string $stub, string $cookie) use ($cgi, $entry, $state): array
		{
			$output = $this->runCgi($cgi, $stub, $entry, 'action=fx_sweep', $cookie, $state);
			
			return [str_contains($output, 'Status: 403') && str_contains($output, 'X-Shield-Rule: 43'), array_map(static fn(array $one): array => [$one[1]['rule'] ?? 0,
				$one[2]['userId'] ?? null, $one[1]['authed'] ?? null, $one[1]['known'] ?? null], $this->drainedQueue())];
		};
		
		return $run('', $valid) === [true, [[43, 8, true, null]]]
			&& $run('', $forged) === [true, [[43, null, false, null]]]
			&& $run($stub, $valid) === [true, [[43, null, false, false]]];
	}
	
	/**
	 * RULE: before WordPress, a block the machine set that a capable user may
	 * step back (rule 44, its trial naming edit_posts) is left to the
	 * must-use stage for a request carrying a login cookie by name that a
	 * user may have sent on purpose from the site's own page — Sec-Fetch-Site
	 * same-origin, and a form post or a GET carrying a nonce where WordPress
	 * reads its REST nonce (`_wpnonce`, X-WP-Nonce) — while that stage's file
	 * is in place in the must-use directory the consent names (`mu_dir`, or a
	 * network's `network_mu`) and no one else's code runs before it: no
	 * drop-in in the content directory, no must-use plugin whose name sorts
	 * before ours in byte order (a file that is no PHP, and one sorting
	 * after ours, do not count). Nothing judged, counted or reported here.
	 * Refused here as ever: the request without the cookie; a GET or a HEAD
	 * without a nonce (a link or an image on the site's own page), one opened
	 * from a mail (`none`) even with a nonce, a post from another site or
	 * saying nothing of where it came from; a person's block (rule 43), the
	 * machine's block beside a person's on the same request (rule 45); a
	 * direct hit on a plugin file, which never loads WordPress; an XML-RPC
	 * call; the cookie where a drop-in or an earlier must-use plugin is
	 * there, where the consent names no content directory, where the
	 * must-use file is not in place, where it is left in a directory
	 * WordPress no longer loads, or where the consent names no must-use
	 * directory. Falsify: leave every block with a cookie — a person's block
	 * no longer refuses before the plugins load; leave a GET without a nonce
	 * — a link planted anywhere on the site walks a junk cookie past this
	 * layer; leave the plugin file's hit — the exploit runs before anything
	 * judges it; leave without the must-use file, for one WordPress does not
	 * load, or past a drop-in or an earlier must-use plugin — a junk cookie
	 * takes the block into someone else's code.
	 */
	public function aMachinesBlockWithALoginCookieGoesOnToTheMustUseStage(): bool
	{
		$this->ruleset(self::TRIAL_GUARD, self::SWEEP_GUARD);
		$muDir = $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins';
		$mu = Prepend::ensureMuPlugin($this->dir, $muDir);
		$content = $this->root . '/wp-content';
		$site = ['mu_dir' => $muDir, 'content' => $content] + $this->consent();
		Prepend::writeConsent($this->dir, $site);
		$plugin = $content . '/plugins/fx/ajax.php';
		mkdir(dirname($plugin), 0700, true);
		file_put_contents($plugin, "<?php\n");
		file_put_contents($this->root . '/xmlrpc.php', "<?php\n");
		$forged = [self::name() => 'editor|' . (time() + 3600) . '|' . self::TOKEN . '|' . bin2hex(random_bytes(32))];
		// before WordPress: the rule that refused (0 for none), whether the request was left for its cookie, and whether for a step back;
		// a form posted from the site's own page, but for what $server and $site say
		$before = function(array $cookies, string $query = 'action=fx_trial', array $server = [], string $site = 'same-origin'): array
		{
			$left = null;
			$trial = null;
			$judged = Prepend::judge($this->dir, $server + $this->deliberate($query, $site), [], $cookies, null, null, $ran, null, [], null, null, null, $left, null,
				$waits, $trial);
			
			return [($judged['verdict'] ?? null)?->isBlock() === true ? (int)$judged['verdict']->rule['id'] : 0, $left, $trial];
		};
		$get = ['REQUEST_METHOD' => 'GET'];
		$cases = [
			'cookie' => $before($forged),
			'nonce' => $before($forged, 'action=fx_trial&_wpnonce=' . self::NONCE, $get),
			'header' => $before($forged, 'action=fx_trial', ['HTTP_X_WP_NONCE' => self::NONCE] + $get),
			'link' => $before($forged, 'action=fx_trial', $get),
			'image' => $before($forged, 'action=fx_trial', ['HTTP_SEC_FETCH_DEST' => 'image'] + $get),
			'head' => $before($forged, 'action=fx_trial', ['REQUEST_METHOD' => 'HEAD']),
			'mail' => $before($forged, 'action=fx_trial&_wpnonce=' . self::NONCE, $get, 'none'),
			'cross' => $before($forged, 'action=fx_trial', [], 'cross-site'),
			'unsaid' => $before($forged, 'action=fx_trial', [], ''),
			'none' => $before([]),
			'person' => $before($forged, 'action=fx_sweep'),
			'plugin' => $before($forged, 'action=fx_trial', ['REQUEST_URI' => '/wp-content/plugins/fx/ajax.php?action=fx_trial', 'SCRIPT_FILENAME' => $plugin]),
			'xmlrpc' => $before($forged, 'action=fx_trial', ['REQUEST_URI' => '/xmlrpc.php?action=fx_trial', 'SCRIPT_FILENAME' => $this->root . '/xmlrpc.php']),
		];
		// the person's block judged after the machine's: the verdict is the machine's, the request still refused
		$this->ruleset(self::TRIAL_GUARD, self::TRIAL_TWIN);
		$cases['beside'] = $before($forged);
		$this->ruleset(self::TRIAL_GUARD);
		// a must-use plugin that sorts after ours, and a file before it that is no PHP: WordPress runs neither first
		file_put_contents($muDir . DIRECTORY_SEPARATOR . 'zz-idle.php', "<?php\n");
		file_put_contents($muDir . DIRECTORY_SEPARATOR . '0-notes.txt', "notes\n");
		$cases['after'] = $before($forged);
		// one that sorts before ours, in byte order: capitals before small letters
		foreach(['aaa-loader.php', 'Zeta.php'] as $name)
		{
			file_put_contents($muDir . DIRECTORY_SEPARATOR . $name, "<?php\n");
			$cases[$name] = $before($forged);
			unlink($muDir . DIRECTORY_SEPARATOR . $name);
		}
		// each drop-in WordPress may load before the must-use plugins
		$dropIns = ['advanced-cache.php', 'db.php', 'fatal-error-handler.php', 'maintenance.php', 'object-cache.php', 'sunrise.php'];
		foreach($dropIns as $name)
		{
			file_put_contents($content . '/' . $name, "<?php\n");
			$cases[$name] = $before($forged);
			unlink($content . '/' . $name);
		}
		Prepend::writeConsent($this->dir, ['network_mu' => $muDir, 'content' => $content] + $this->consent());
		$cases['network'] = $before($forged);
		// a consent that names no content directory, as an older version wrote it
		Prepend::writeConsent($this->dir, ['mu_dir' => $muDir] + $this->consent());
		$cases['uncontained'] = $before($forged);
		Prepend::writeConsent($this->dir, $site);
		unlink($mu);
		$cases['unplaced'] = $before($forged);
		Prepend::ensureMuPlugin($this->dir, $muDir);
		// the file left below the content directory, while WordPress loads the must-use plugins from another one
		$elsewhere = $this->dir . DIRECTORY_SEPARATOR . 'mu-elsewhere';
		mkdir($elsewhere);
		Prepend::writeConsent($this->dir, ['mu_dir' => $elsewhere, 'content' => $content] + $this->consent());
		$cases['stale'] = $before($forged);
		// a consent that names no must-use directory, as an older version wrote it
		Prepend::writeConsent($this->dir, ['content' => $content] + $this->consent());
		$cases['unnamed'] = $before($forged);
		$left = [0, true, true];
		$refused = [44, false, false];
		
		return $cases === [
			'cookie' => $left,
			'nonce' => $left,
			'header' => $left,
			'link' => $refused,
			'image' => $refused,
			'head' => $refused,
			'mail' => $refused,
			'cross' => $refused,
			'unsaid' => $refused,
			'none' => $refused,
			'person' => [43, false, false],
			'plugin' => $refused,
			'xmlrpc' => $refused,
			'beside' => $refused,
			'after' => $left,
			'aaa-loader.php' => $refused,
			'Zeta.php' => $refused,
			...array_fill_keys($dropIns, $refused),
			'network' => $left,
			'uncontained' => $refused,
			'unplaced' => $refused,
			'stale' => $refused,
			'unnamed' => $refused,
		];
	}
	
	/**
	 * RULE: the code of others WordPress runs before the must-use stage is
	 * named as found (Prepend::loadsBefore()): a drop-in in the content
	 * directory, else the first must-use plugin whose name sorts before ours
	 * in byte order; '' for none, a file that is no PHP and one sorting after
	 * ours included; null where the consent names no content or must-use
	 * directory, or the directory cannot be listed. The settings line says
	 * that no one steps such a block back on this site while the
	 * auto_prepend_file stub runs (Adapter::trialLine()); nothing where it
	 * does not or where no such file is there. Falsify: sort the names as a
	 * person reads them — a must-use plugin named in capitals runs before
	 * ours unseen; or read a directory that cannot be listed as empty.
	 */
	public function theCodeThatRunsBeforeTheMustUseStageIsNamed(): bool
	{
		$content = $this->root . '/wp-content';
		$muDir = $content . '/mu-plugins';
		mkdir($muDir, 0700, true);
		Prepend::ensureMuPlugin($this->dir, $muDir);
		$consent = ['content' => $content, 'mu_dir' => $muDir];
		$named = ['clean' => Prepend::loadsBefore($consent)];
		file_put_contents($muDir . '/zz-late.php', "<?php\n");
		file_put_contents($muDir . '/0-notes.txt', "notes\n");
		$named['after'] = Prepend::loadsBefore($consent);
		file_put_contents($muDir . '/b-loader.php', "<?php\n");
		file_put_contents($muDir . '/Z-first.php', "<?php\n");
		$named['before'] = Prepend::loadsBefore($consent);
		$named['network'] = Prepend::loadsBefore(['content' => $content, 'network_mu' => $muDir]);
		$named['unlisted'] = Prepend::loadsBefore(['content' => $content, 'mu_dir' => $content . '/missing']);
		file_put_contents($content . '/object-cache.php', "<?php\n");
		$named['dropin'] = Prepend::loadsBefore($consent);
		$named['uncontained'] = Prepend::loadsBefore(['mu_dir' => $muDir]);
		$named['unnamed'] = Prepend::loadsBefore(['content' => $content]);
		$lines = [Adapter::trialLine('active', 'wp-content/object-cache.php'), Adapter::trialLine('legacy', 'mu-plugins/Z-first.php'),
			Adapter::trialLine('inactive', 'wp-content/object-cache.php'), Adapter::trialLine('other', 'wp-content/object-cache.php'),
			Adapter::trialLine('active', ''), Adapter::trialLine('active', null)];
		
		return $named === ['clean' => '', 'after' => '', 'before' => 'mu-plugins/Z-first.php', 'network' => 'mu-plugins/Z-first.php', 'unlisted' => null,
			'dropin' => 'wp-content/object-cache.php', 'uncontained' => null, 'unnamed' => null]
			&& str_contains($lines[0], 'cannot be stepped back on this site: wp-content/object-cache.php runs before')
			&& str_contains($lines[1], ': mu-plugins/Z-first.php runs before')
			&& array_slice($lines, 2) === ['', '', '', ''];
	}
	
	/**
	 * RULE: at the must-use stage a block the machine set that a capable
	 * user may step back (rule 44, edit_posts) goes on to the adapter only for
	 * a login cookie this stage proves, on a request sent on purpose from the
	 * site's own page (a form post here), where the adapter runs, and only
	 * where that cookie's user may hold edit_posts on this site as WordPress
	 * keeps it before any plugin loads: the roles their `wp_capabilities`
	 * names, read from the site's `wp_user_roles` (wp-config's
	 * $wp_user_roles over it), their own capabilities over the roles'; on a
	 * network a super admin holds every capability. Unjudged then, nothing
	 * counted or reported, whether the judge makes the check or is handed its
	 * answer with the user it proved. Refused here as rule 44 refuses
	 * anyone: a forged cookie, one this stage cannot check (the adapter named
	 * no cookie), a proven one handed in without its user, one on a GET
	 * without a nonce, a subscriber, an editor whose own edit_posts is
	 * switched off or whom wp-config's roles give none, a user whose roles
	 * cannot be read (a filter on the option throws, the database cannot say
	 * the site's prefix), on a network a user with no role on the site who is
	 * no super admin, and a proven one while the plugin is switched off, as
	 * while it updates; a person's block (rule 43) refuses the proven cookie
	 * too, the refusal naming its user. Falsify: leave a cookie this stage
	 * could not prove — a junk cookie gets every plugin's include-time code
	 * past the block; leave it for any proven user — anyone who registered on
	 * the site does; leave it where no adapter runs — no one judges it at all.
	 */
	public function atTheMustUseStageOnlyAProvenCookieGoesOnToTheAdapter(): bool
	{
		$this->ruleset(self::TRIAL_GUARD, self::SWEEP_GUARD);
		$active = ['ovos-codesafe/' . Prepend::MAIN_FILE];
		$GLOBALS['wp']['options']['active_plugins'] = $active;
		$GLOBALS['wp']['options']['wp_user_roles'] = self::ROLES;
		$roles = static function(array $capabilities): void
		{
			$GLOBALS['wp']['user_meta'][8]['wp_capabilities'] = $capabilities;
		};
		$roles(['editor' => true]);
		$valid = [self::name() => $this->signedIn(time() + 3600)];
		$forged = [self::name() => 'editor|' . (time() + 3600) . '|' . self::TOKEN . '|' . bin2hex(random_bytes(32))];
		// inside WordPress: the rule that refused, the user it names, whether left for the cookie, whether for a step back, whether
		// judged; a form posted from the site's own page, but for what $server says
		$inside = function(array $cookies, string $query = 'action=fx_trial', ?bool $signedIn = null, ?int $userId = null, array $server = []): array
		{
			$ran = null;
			$left = null;
			$trial = null;
			$judged = Prepend::judge($this->dir, $server + $this->deliberate($query), [], $cookies, null, null, $ran, null, [], true, null, $signedIn, $left, null,
				$waits, $trial, $userId);
			
			return [($judged['verdict'] ?? null)?->isBlock() === true ? (int)$judged['verdict']->rule['id'] : 0, $judged['user'] ?? null, $left, $trial, $ran];
		};
		$cases = [
			'proven' => $inside($valid),
			'told' => $inside($valid, 'action=fx_trial', true, 8),
			'toldAlone' => $inside($valid, 'action=fx_trial', true),
			'forged' => $inside($forged),
			'person' => $inside($valid, 'action=fx_sweep'),
			'link' => $inside($valid, 'action=fx_trial', null, null, ['REQUEST_METHOD' => 'GET']),
		];
		// the user's own capabilities over the role's: none to edit posts, granted to a subscriber, taken from an editor
		$roles(['subscriber' => true]);
		$cases['subscriber'] = $inside($valid);
		$roles(['subscriber' => true, 'edit_posts' => true]);
		$cases['granted'] = $inside($valid);
		$roles(['editor' => true, 'edit_posts' => false]);
		$cases['revoked'] = $inside($valid);
		$roles(['editor' => true]);
		// wp-config's own roles over the option's
		$GLOBALS['wp_user_roles'] = ['editor' => ['name' => 'Editor', 'capabilities' => ['read' => true]]];
		$cases['configured'] = $inside($valid);
		unset($GLOBALS['wp_user_roles']);
		// the roles cannot be read: a filter on the option throws, then the database cannot say the site's prefix
		$GLOBALS['wp']['filters']['option_wp_user_roles'][] = static fn(): never => throw new RuntimeException('unreadable roles');
		$cases['unreadable'] = $inside($valid);
		unset($GLOBALS['wp']['filters']['option_wp_user_roles']);
		$GLOBALS['wpdb']->blogPrefix = null;
		$cases['noPrefix'] = $inside($valid);
		$GLOBALS['wpdb']->blogPrefix = 'wp_';
		// a network's main site, which alone runs the adapter: its own editors, and a super admin with no role on it; the network
		// keeps the site URL and the salts the cookie is checked by
		$GLOBALS['wp']['multisite'] = true;
		$GLOBALS['wp']['site_options'] = ['siteurl' => self::SITE] + self::OPTIONS;
		$cases['networkEditor'] = $inside($valid);
		$roles([]);
		$cases['networkNoRole'] = $inside($valid);
		$GLOBALS['wp']['site_options']['site_admins'] = ['editor'];
		$cases['superAdmin'] = $inside($valid);
		$GLOBALS['wp']['multisite'] = false;
		$roles(['editor' => true]);
		$GLOBALS['wp']['options']['active_plugins'] = [];
		$cases['inactive'] = $inside($valid);
		$cases['inactiveTold'] = $inside($valid, 'action=fx_trial', true, 8);
		$GLOBALS['wp']['options']['active_plugins'] = $active;
		Prepend::writeConsent($this->dir, ['login_cookie' => ''] + $this->consent());
		$cases['unchecked'] = $inside($valid);
		$left = [0, null, true, true, false];
		$refused = [44, 8, false, false, true];
		
		return $cases === [
			'proven' => $left,
			'told' => $left,
			'toldAlone' => [44, null, false, false, true],
			'forged' => [44, null, false, false, true],
			'person' => [43, 8, false, false, true],
			'link' => $refused,
			'subscriber' => $refused,
			'granted' => $left,
			'revoked' => $refused,
			'configured' => $refused,
			'unreadable' => $refused,
			'noPrefix' => $refused,
			'networkEditor' => $left,
			'networkNoRole' => $refused,
			'superAdmin' => $left,
			'inactive' => $refused,
			'inactiveTold' => $refused,
			'unchecked' => [44, null, false, false, true],
		]
			&& $GLOBALS['wpdb']->named === [8, 8, 8];
	}
	
	/**
	 * RULE: through php-cgi, as a site runs it, the plugin active and its
	 * must-use file in WordPress's default directory: a block the machine set
	 * that a capable user may step back (rule 44), each request a GET from
	 * the site's own page carrying `_wpnonce`. An editor's proven login
	 * cookie passes both early layers unjudged and waits for the adapter, the
	 * cookie checked once. Refused at the must-use stage, one block queued: a
	 * forged cookie, one that stage cannot check, a subscriber's proven one,
	 * and a proven one while the plugin is switched off. The prepend refuses
	 * even the proven cookie, the caller not told: a GET without the nonce,
	 * the must-use file not in place, left in a directory WordPress no longer
	 * loads the must-use plugins from, or a drop-in in the content directory.
	 * The must-use stage alone leaves the proven cookie and refuses the
	 * forged one. Once the adapter judged an editor who may edit posts, who
	 * posted from the site's own page, the record keeps the step back, and
	 * both early layers pass the next request, a plain GET with a forged
	 * cookie or none, observed. Falsify: leave the block in recheck() for any
	 * cookie the prepend left — the forged one reaches every plugin
	 * unjudged; leave it for any proven cookie — a subscriber's does; or keep
	 * the early layers from reading the step back — the site refuses everyone
	 * after the editor.
	 */
	public function aMachinesBlockWaitsThroughBothStagesForAProvenCookieAlone(): bool
	{
		$cgi = $this->cgiBinary();
		$this->ruleset(self::TRIAL_GUARD);
		$stub = Prepend::ensureStub($this->dir);
		$muDir = $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins';
		$mu = Prepend::ensureMuPlugin($this->dir, $muDir);
		// a must-use plugin that does nothing, sorting after ours: where WordPress loads it alone the prepend stands alone
		$idle = $muDir . DIRECTORY_SEPARATOR . 'zz-idle.php';
		file_put_contents($idle, "<?php\n");
		$content = $this->root . '/wp-content';
		mkdir($content);
		Prepend::writeConsent($this->dir, ['mu_dir' => $muDir, 'content' => $content] + $this->consent());
		$entry = $this->root . '/index.php';
		file_put_contents($entry, "<?php\nrequire " . var_export(__DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'mu-stage.file.php', true) . ";\n");
		$live = [hash('sha256', self::TOKEN) => ['expiration' => time() + 3600]];
		$valid = self::name() . '=' . rawurlencode($this->editor(time() + 3600));
		$forged = self::name() . '=' . rawurlencode('editor|' . (time() + 3600) . '|' . self::TOKEN . '|' . bin2hex(random_bytes(32)));
		// one request: the stub unless the must-use stage stands alone, the must-use plugin WordPress loads, whether this plugin is
		// active, the editor's roles, the query and the browser's Sec-Fetch-Site ('' for none); each queued report's kind, rule, what it
		// says of whether the caller was told, and the step back it names
		$run = function(string $cookie, bool $stubbed = true, string $muPlugin = '', bool $active = true, array $roles = ['editor' => true],
			string $query = 'action=fx_trial&_wpnonce=' . self::NONCE, string $site = 'same-origin') use ($cgi, $stub, $mu, $entry, $live): array
		{
			$state = $this->dir . DIRECTORY_SEPARATOR . 'state-' . uniqid() . '.json';
			file_put_contents($state, json_encode(['options' => ['siteurl' => self::SITE, 'active_plugins' => $active ? ['ovos-codesafe/' . Prepend::MAIN_FILE] : [],
				'wp_user_roles' => self::ROLES], 'user_meta' => ['8' => ['session_tokens' => $live, 'wp_capabilities' => $roles]], 'users' => self::USERS,
				'constants' => self::CONSTANTS, 'root' => $this->root, 'mu_plugin' => $muPlugin !== '' ? $muPlugin : $mu]));
			$output = $this->runCgi($cgi, $stubbed ? $stub : '', $entry, $query, $cookie, $state, $site === '' ? [] : ['HTTP_SEC_FETCH_SITE' => $site]);
			
			return [$output, array_map(static fn(array $one): array => [$one[0], $one[1]['rule'] ?? 0, $one[1]['known'] ?? null, $one[1]['stepped'] ?? null],
				$this->drainedQueue())];
		};
		$refused = static fn(array $run, ?bool $known = null): bool => str_contains($run[0], 'Status: 403') && str_contains($run[0], 'X-Shield-Rule: 44')
			&& $run[1] === [[Verdict::KIND_BLOCK, 44, $known, null]];
		$waits = static fn(array $run): bool => str_contains($run[0], '{"plugins":true,"judged":false,"mark":false,"stash":null,"reports":0,"queries":1}')
			&& $run[1] === [];
		$cases = [
			'valid' => $waits($run($valid)),
			'forged' => $refused($run($forged)),
			'inactive' => $refused($run($valid, true, '', false)),
			'subscriber' => $refused($run($valid, true, '', true, ['subscriber' => true])),
			'alone' => $waits($run($valid, false)),
			'aloneForged' => $refused($run($forged, false)),
			'link' => $refused($run($valid, true, '', true, ['editor' => true], 'action=fx_trial'), false),
		];
		// a drop-in in the content directory runs before the must-use stage
		file_put_contents($content . '/db.php', "<?php\n");
		$cases['dropin'] = $refused($run($valid), false);
		unlink($content . '/db.php');
		// the must-use file not in place: the prepend stands alone
		unlink($mu);
		$cases['unplaced'] = $refused($run($valid, true, $idle), false);
		Prepend::ensureMuPlugin($this->dir, $muDir);
		// the file still there, while WordPress loads the must-use plugins from another directory, which holds none
		$elsewhere = $this->dir . DIRECTORY_SEPARATOR . 'mu-elsewhere';
		mkdir($elsewhere);
		Prepend::writeConsent($this->dir, ['mu_dir' => $elsewhere, 'content' => $content] + $this->consent());
		$cases['stale'] = $refused($run($valid, true, $idle), false);
		Prepend::writeConsent($this->dir, ['mu_dir' => $muDir, 'content' => $content, 'login_cookie' => ''] + $this->consent());
		$cases['unchecked'] = $refused($run($valid), false);
		Prepend::writeConsent($this->dir, ['mu_dir' => $muDir, 'content' => $content] + $this->consent());
		// plugins_loaded: the editor signed in and allowed to edit posts, the request posted from the site's own page
		$reports = [];
		$GLOBALS['wp']['logged_in'] = true;
		$GLOBALS['wp']['user_id'] = 8;
		$GLOBALS['wp']['current_caps'] = ['edit_posts'];
		// signed in by the login cookie, as WordPress records a cookie it checked
		$GLOBALS['wp_rest_auth_cookie'] = true;
		$request = [$this->deliberate('action=fx_trial'), ['action' => 'fx_trial'], [], [], []];
		$stepped = $this->adapter($reports)->judgeRequest($request, Adapter::caller($request[0], $request[1], [], true, false), '203.0.113.9', 'wp-json');
		$kept = array_column((new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->read()['stepped'] ?? [], 'rule');
		// no adapter in the fixture to claim the stash: the observe is queued at shutdown, naming the step back
		$observed = static fn(array $run): bool => str_contains($run[0], 'Status: 403') === false && str_contains($run[0], '"mark":true,"stash":"observe","reports":1')
			&& $run[1] === [[Verdict::KIND_OBSERVE, 44, null, self::AT]];
		$after = [$observed($run($forged, query: 'action=fx_trial', site: '')), $observed($run('', query: 'action=fx_trial', site: ''))];
		
		return $cases === ['valid' => true, 'forged' => true, 'inactive' => true, 'subscriber' => true, 'alone' => true, 'aloneForged' => true, 'link' => true,
			'dropin' => true, 'unplaced' => true, 'stale' => true, 'unchecked' => true]
			&& $stepped?->outcome === Verdict::OBSERVE && $stepped->reason === Verdict::REASON_STEPPED && $kept === [44]
			&& count($reports) === 1 && ($reports[0][2]['tags'] ?? null) === [Verdict::TAG_STEPPED]
			&& $after === [true, true];
	}
	
	// ---- helpers --------------------------------------------------------------
	
	/**
	 * A copy of the plugin below the test's directory, as WordPress keeps it
	 * in its plugins directory: the main file and the Shield's four files the
	 * early layers and the adapter load. The copy's Prepend.php, as the stub
	 * and the must-use file name it
	 */
	protected function stagedPlugin(): string
	{
		$source = dirname(__DIR__);
		$plugin = $this->dir . DIRECTORY_SEPARATOR . 'plugins' . DIRECTORY_SEPARATOR . 'ovos-codesafe';
		$shield = 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR;
		mkdir($plugin . DIRECTORY_SEPARATOR . $shield, 0700, true);
		foreach([Prepend::MAIN_FILE, $shield . 'Prepend.php', $shield . 'Kernel.php', $shield . 'Wordpress.php', $shield . 'Adapter.php'] as $file)
		{
			copy($source . DIRECTORY_SEPARATOR . $file, $plugin . DIRECTORY_SEPARATOR . $file);
		}
		
		return str_replace('\\', '/', $plugin . DIRECTORY_SEPARATOR . $shield . 'Prepend.php');
	}
	
	/** the site's login cookie name, as WordPress defines it from the site URL */
	protected static function name(): string
	{
		return 'wordpress_logged_in_' . md5(self::SITE);
	}
	
	/** the consent the adapter keeps for this site, the cookie's name with it */
	protected function consent(): array
	{
		return ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => $this->root, 'rules' => self::RULES_NAME,
			'seal' => Kernel::sealKey(self::KEY), 'login_cookie' => self::name()];
	}
	
	/** a GET to the front end's index.php carrying ?action=fx_save, or the query given */
	protected function server(
		string $query = 'action=fx_save',
	): array
	{
		return [
			'REQUEST_METHOD' => 'GET',
			'REQUEST_URI' => '/?' . $query,
			'HTTP_USER_AGENT' => 'Mozilla/5.0',
			'REMOTE_ADDR' => '203.0.113.9',
			'SCRIPT_FILENAME' => $this->root . '/index.php',
		];
	}
	
	/**
	 * A form posted to the front end's index.php from the site's own page,
	 * the query given: Sec-Fetch-Site as $site says, none for ''
	 */
	protected function deliberate(
		string $query = 'action=fx_save',
		string $site = 'same-origin',
	): array
	{
		return ['REQUEST_METHOD' => 'POST'] + ($site === '' ? [] : ['HTTP_SEC_FETCH_SITE' => $site]) + $this->server($query);
	}
	
	/** the must-use stage's check of these cookies, with these wp-config constants */
	protected function check(
		array $cookies,
		array $constants = self::CONSTANTS,
		array $server = [],
		?array $consent = null,
		?int $now = null,
	): ?bool
	{
		return Prepend::loginCookieSignsIn($cookies, $server + $this->server(), $consent ?? (array)Prepend::consent($this->dir), $now, $constants);
	}
	
	/** the must-use stage's judge of the front-end request, or the one $server names, given what the check said */
	protected function judged(
		array $cookies,
		?bool $signedIn,
		?bool &$ran = null,
		?array $server = null,
	): ?array
	{
		return Prepend::judge($this->dir, $server ?? $this->server(), [], $cookies, null, null, $ran, null, [], true, null, $signedIn);
	}
	
	/** the store sealed with rules 41 and 8, and the rules given beside them */
	protected function ruleset(
		array ...$more,
	): void
	{
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => [
				['id' => 41, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null,
					'who' => 'anonymous', 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_save']]],
				['id' => 8, 'origin' => 'finding', 'finding' => 'f', 'cve' => 'CVE-2099-0001', 'field' => 'uri', 'op' => 'regex', 'value' => '[?&]include=[^&]*\.\./',
					'ci' => true, 'mode' => 'observe', 'expires_at' => null],
				...$more,
			],
		], time(), platforms: Prepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
	}
	
	/**
	 * The queue drained, oldest first: each report's kind, its extras and the
	 * refused request's facts as the queue held them
	 *
	 * @return list<array{0: string, 1: array, 2: array}>
	 */
	protected function drainedQueue(): array
	{
		$queued = [];
		Prepend::drain($this->dir, static function(string $kind, string $message, array $extra, array $context) use (&$queued): void
		{
			$queued[] = [$kind, $extra, $context];
		});
		
		return $queued;
	}
	
	/** a login cookie as wp_generate_auth_cookie() makes it, keyed by the salt and the password hash's fragment */
	protected function cookie(
		string $login,
		int $expiration,
		string $fragment,
		?string $salt = null,
	): string
	{
		$salt ??= self::CONSTANTS['LOGGED_IN_KEY'] . self::CONSTANTS['LOGGED_IN_SALT'];
		$key = hash_hmac('md5', $login . '|' . $fragment . '|' . $expiration . '|' . self::TOKEN, $salt);
		
		return $login . '|' . $expiration . '|' . self::TOKEN . '|' . hash_hmac('sha256', $login . '|' . $expiration . '|' . self::TOKEN, $key);
	}
	
	/** the editor's login cookie as this process's own check proves it: no salt constant is defined here, so under the site options' salt */
	protected function signedIn(
		int $expiration,
	): string
	{
		return $this->editor($expiration, self::OPTIONS['logged_in_key'] . self::OPTIONS['logged_in_salt']);
	}
	
	/** the editor's login cookie, under the constants' salt unless another is given */
	protected function editor(
		int $expiration,
		?string $salt = null,
	): string
	{
		return $this->cookie('editor', $expiration, substr(self::PHPASS, 8, 4), $salt);
	}
	
	/**
	 * A users table behind $wpdb that records every prepared lookup it
	 * answers, the site's table prefix (none: the database cannot say), and
	 * the ids whose login it was asked by
	 */
	protected function users(
		array $rows,
	): object
	{
		return new class($rows)
		{
			public string $users = 'wp_users';
			
			public string $last_error = '';
			
			public array $asked = [];
			
			public ?string $blogPrefix = 'wp_';
			
			/** @var list<int> */
			public array $named = [];
			
			public function __construct(
				protected array $rows,
			)
			{
			}
			
			public function prepare(
				string $query,
				mixed ...$arguments,
			): array
			{
				return [$query, $arguments];
			}
			
			public function get_row(
				array $prepared,
			): ?object
			{
				$this->asked[] = $prepared;
				if($this->last_error !== '' || $prepared[0] !== 'SELECT ID, user_pass FROM wp_users WHERE user_login = %s LIMIT 1')
				{
					return null;
				}
				$row = $this->rows[$prepared[1][0] ?? ''] ?? null;
				
				return $row === null ? null : (object)['ID' => (string)$row[0], 'user_pass' => $row[1]];
			}
			
			public function get_blog_prefix(): string
			{
				return $this->blogPrefix ?? throw new RuntimeException('no table prefix');
			}
			
			/** a user's login by their id, as the must-use stage asks it on a network */
			public function get_var(
				array $prepared,
			): ?string
			{
				if($prepared[0] !== 'SELECT user_login FROM wp_users WHERE ID = %d LIMIT 1')
				{
					return null;
				}
				$this->named[] = $prepared[1][0];
				foreach($this->rows as $login => $row)
				{
					if($row[0] === $prepared[1][0])
					{
						return (string)$login;
					}
				}
				
				return null;
			}
		};
	}
	
	/** an adapter judging with this test's rules, blocking on, its kernel's reports recorded into $reports */
	protected function adapter(
		array &$reports,
	): Adapter
	{
		$kernel = new Kernel('', '', new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''),
			static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''],
			static function(string $kind, string $message, array $extra) use (&$reports): void
			{
				$reports[] = [$kind, $message, $extra];
			}, platforms: Prepend::platforms(), sealKey: Kernel::sealKey(self::KEY));
		$config = new class extends Config
		{
			public function __construct()
			{
			}
			
			public function enabled(): bool
			{
				return true;
			}
			
			public function shieldDetect(): bool
			{
				return true;
			}
			
			public function shieldEnforce(): bool
			{
				return true;
			}
			
			public function shieldKill(): bool
			{
				return false;
			}
		};
		
		return new Adapter($config, new Sender(new Config), $kernel);
	}
	
	/** php-cgi beside this PHP — the SAPI a site's prepend runs in; the test is skipped without one */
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
	
	/**
	 * One GET through php-cgi with no php.ini but the $ini settings given, the
	 * stub as auto_prepend_file unless $stub is '', the cookie, the query and
	 * the request headers given (as CGI names them, HTTP_*), and the fake
	 * WordPress's state: what it printed, headers and body
	 *
	 * @param array<string, string> $headers
	 * @param list<string> $ini
	 */
	protected function runCgi(
		string $cgi,
		string $stub,
		string $script,
		string $query,
		string $cookie,
		string $state,
		array $headers = [],
		array $ini = [],
	): string
	{
		$environment = ['GATEWAY_INTERFACE' => 'CGI/1.1', 'SCRIPT_FILENAME' => $script, 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/?' . $query,
			'QUERY_STRING' => $query, 'HTTP_COOKIE' => $cookie, 'REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => 'Mozilla/5.0',
			'CODESAFE_MU_STATE' => $state] + $headers;
		// Windows' own libraries need it in any process
		if(getenv('SYSTEMROOT') !== false)
		{
			$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
		}
		// no OPcache: on Windows a php-cgi runs the code another php-cgi alive at that moment cached, and code cached while other functions
		// were disabled calls the wrong ones
		$command = [$cgi, '-n', '-d', 'cgi.force_redirect=0', '-d', 'opcache.enable=0'];
		if($stub !== '')
		{
			$command[] = '-d';
			$command[] = 'auto_prepend_file=' . $stub;
		}
		foreach($ini as $setting)
		{
			$command[] = '-d';
			$command[] = $setting;
		}
		// stdin from the null device: php-cgi takes an inherited pipe for a FastCGI server and answers nothing
		$process = proc_open($command, [0 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $this->dir, $environment);
		if(is_resource($process) === false)
		{
			return '';
		}
		$output = (string)stream_get_contents($pipes[1]) . (string)stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		proc_close($process);
		
		return $output;
	}
	
	/** a temp directory and everything under it */
	protected function remove(
		string $dir,
	): void
	{
		if(is_dir($dir) === false)
		{
			return;
		}
		foreach(scandir($dir) ?: [] as $name)
		{
			if($name === '.' || $name === '..')
			{
				continue;
			}
			$path = $dir . DIRECTORY_SEPARATOR . $name;
			is_dir($path) ? $this->remove($path) : unlink($path);
		}
		rmdir($dir);
	}
}

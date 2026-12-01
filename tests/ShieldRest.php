<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Consent;
use Ovos\Codesafe\Shield\Facts;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Test;
use Ovos\Test\Internal;
use stdClass;

use function array_column;
use function array_key_exists;
use function array_fill;
use function array_filter;
use function array_map;
use function array_values;
use function count;
use function hash;
use function implode;
use function intdiv;
use function ksort;
use function is_dir;
use function is_file;
use function is_user_logged_in;
use function mkdir;
use function rmdir;
use function scandir;
use function str_split;
use function sys_get_temp_dir;
use function time;
use function uniqid;
use function unlink;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;
use const PHP_INT_MAX;
use const PHP_INT_MIN;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
// the kernel file holds Facts, Store and Ruleset beside Kernel: the adapter's require brings it
require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Adapter.php';

/**
 * The Shield and the REST API: who a REST request is at plugins_loaded, as
 * WordPress will authenticate it later — an application password in Basic
 * credentials is its user, a login cookie without a wp_rest nonce is no one,
 * what cannot be told is held — and the REST prefix the early layers tell a
 * REST request by. Judged against two blocking virtual patches on one route:
 * rule 21 for anonymous callers, rule 22 for callers lacking manage_options.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class ShieldRest extends Test
{
	protected const string PASSWORD = 'abcd1234EFGH5678ijkl9012';
	
	protected const string ROUTE = '/wp-json/fx/v1/save';
	
	protected const string NONCE = 'a1b2c3d4e5';
	
	/** the project key the store is sealed under: the kernels here hold only its seal key, as the prepend layer does */
	protected const string KEY = 'rest-key';
	
	protected string $dir;
	
	protected Kernel $kernel;
	
	/** store files an adapter with a kernel of its own wrote */
	protected array $files = [];
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		$GLOBALS['wp']['users'] = [
			'integration' => [7, 'integration@example.com', ['manage_options', 'edit_posts']],
			'editor' => [8, 'editor@example.com', ['edit_posts']],
		];
		$GLOBALS['wp']['app_passwords'] = [
			7 => [['uuid' => 'u7', 'password' => hash('sha256', self::PASSWORD)]],
			8 => [['uuid' => 'u8', 'password' => hash('sha256', self::PASSWORD)]],
		];
		$this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-rest-' . uniqid();
		mkdir($this->dir, 0700, true);
		
		$route = [['target' => 'path', 'test' => 'prefix', 'value' => '/wp-json/fx/v1/']];
		$store = new Store($this->dir . DIRECTORY_SEPARATOR . 'shield-efefefefefefefefefefefef.json', '');
		$store->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => [
				['id' => 21, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'block', 'expires_at' => null,
					'who' => 'anonymous', 'conditions' => $route],
				['id' => 22, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'block', 'expires_at' => null,
					'who' => 'lacks:manage_options', 'conditions' => $route],
			],
		], time())->toRecord(Kernel::sealKey(self::KEY)));
		$this->kernel = new Kernel('', '', $store,
			static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''],
			static function(): void
			{
			}, sealKey: Kernel::sealKey(self::KEY));
	}
	
	#[Internal]
	public function finalize(): void
	{
		wp_shim_reset();
		foreach($this->files as $file)
		{
			if(is_file($file))
			{
				unlink($file);
			}
		}
		$this->remove($this->dir);
	}
	
	/**
	 * RULE: Basic credentials holding a user's application password make a
	 * REST request that user's at plugins_loaded — signed in, counted by
	 * their id, their capabilities answered for them — by login or by e-mail,
	 * the password's grouping spaces ignored; the nonce answer is left open,
	 * WordPress checks one for that user, not the current one. Falsify: read
	 * is_user_logged_in() alone — WordPress checks the password only later,
	 * the integration looks anonymous and rule 21 refuses it.
	 */
	public function anApplicationPasswordIsItsUserOnARestRequest(): bool
	{
		$caller = Adapter::caller($this->basic('integration', implode(' ', str_split(self::PASSWORD, 4))), [], [], false, true);
		$facts = $this->facts($caller);
		$byEmail = Adapter::caller($this->basic('integration@example.com', self::PASSWORD), [], [], false, true);
		$editor = Adapter::caller($this->basic('editor', self::PASSWORD), [], [], false, true);
		// outside the REST API WordPress does not check them: anonymous, as ever
		$page = Adapter::caller($this->basic('integration', self::PASSWORD), [], [], false, false);
		
		return $caller['authed'] === true && $caller['user'] === 'user:7'
			&& $facts->can('manage_options') === true && $facts->can('delete_users') === false
			&& $facts->nonceValid('wp_rest', self::NONCE) === null
			&& $this->judged($caller)->isPass()
			&& $byEmail['user'] === 'user:7' && $this->judged($byEmail)->isPass()
			&& $editor['user'] === 'user:8' && ($this->judged($editor)->rule['id'] ?? 0) === 22
			&& $page['authed'] === false && ($this->judged($page)->rule['id'] ?? 0) === 21;
	}
	
	/**
	 * RULE: Basic credentials WordPress would refuse leave the request
	 * anonymous: a wrong password, an unknown user, half the credentials,
	 * application passwords refused to the user, never used on the network or
	 * switched off. Falsify: take the login for the user — anyone naming an
	 * administrator in a Basic header walks past rule 21.
	 */
	public function aWrongOrUnusableApplicationPasswordIsAnonymous(): bool
	{
		$anonymous = fn(array $server): bool => Adapter::caller($server, [], [], false, true)['authed'] === false;
		$wrong = Adapter::caller($this->basic('integration', 'x' . self::PASSWORD), [], [], false, true);
		$unknown = $anonymous($this->basic('nobody', self::PASSWORD));
		$half = $anonymous(['PHP_AUTH_USER' => 'integration'] + $this->server());
		$GLOBALS['wp']['app_passwords_refused'] = [7];
		$refused = $anonymous($this->basic('integration', self::PASSWORD));
		$GLOBALS['wp']['app_passwords_refused'] = [];
		$GLOBALS['wp']['app_passwords_in_use'] = false;
		$unused = $anonymous($this->basic('integration', self::PASSWORD));
		$GLOBALS['wp']['app_passwords_in_use'] = true;
		$GLOBALS['wp']['app_passwords_available'] = false;
		$off = $anonymous($this->basic('integration', self::PASSWORD));
		
		return $wrong['authed'] === false && ($this->judged($wrong)->rule['id'] ?? 0) === 21
			&& $unknown && $half && $refused && $unused && $off;
	}
	
	/**
	 * RULE: a REST request the login cookie signed in counts as signed in only
	 * with a valid wp_rest nonce — without one WordPress runs it as user 0,
	 * with a wrong one it refuses it — while a page request keeps the cookie's
	 * user, and a user signed in by other means needs no nonce. Falsify: take
	 * is_user_logged_in() for a REST request — a subscriber's cookie carries
	 * a request WordPress runs anonymous past rule 21.
	 */
	public function aRestCookieWithoutTheNonceIsNoOne(): bool
	{
		$GLOBALS['wp']['nonces'] = ['wp_rest' => self::NONCE];
		$GLOBALS['wp_rest_auth_cookie'] = true;
		$bare = Adapter::caller($this->server(), [], [], true, true);
		$wrong = Adapter::caller(['HTTP_X_WP_NONCE' => 'ffffffffff'] + $this->server(), [], [], true, true);
		// the form's _wpnonce over the query's, as WordPress merges $_REQUEST
		$overridden = Adapter::caller($this->server(), ['_wpnonce' => self::NONCE], ['_wpnonce' => 'ffffffffff'], true, true);
		$page = Adapter::caller($this->server(), [], [], true, false);
		unset($GLOBALS['wp_rest_auth_cookie']);
		$otherMeans = Adapter::caller($this->server(), [], [], true, true);
		
		return $bare['authed'] === false && ($this->judged($bare)->rule['id'] ?? 0) === 21
			&& $this->facts($bare)->can('manage_options') === false
			&& $this->facts($bare)->nonceValid('fx_save', self::NONCE) === null
			&& $wrong['authed'] === false
			&& $overridden['authed'] === false
			&& $page['authed'] === true
			&& $otherMeans['authed'] === true;
	}
	
	/**
	 * RULE: the login cookie with a valid wp_rest nonce — the X-WP-Nonce header
	 * or _wpnonce in the request — is the cookie's user, their capabilities
	 * answered. Falsify: drop every cookie-signed REST request to anonymous —
	 * the block editor's own saves meet rule 21.
	 */
	public function aRestCookieWithAValidNonceIsSignedIn(): bool
	{
		$GLOBALS['wp']['nonces'] = ['wp_rest' => self::NONCE];
		$GLOBALS['wp']['current_caps'] = ['manage_options'];
		$GLOBALS['wp_rest_auth_cookie'] = true;
		$header = Adapter::caller(['HTTP_X_WP_NONCE' => self::NONCE] + $this->server(), [], [], true, true);
		$query = Adapter::caller($this->server(), ['_wpnonce' => self::NONCE], [], true, true);
		$form = Adapter::caller($this->server(), [], ['_wpnonce' => self::NONCE], true, true);
		
		return $header['authed'] === true && $this->judged($header)->isPass()
			&& $this->facts($header)->can('manage_options') === true
			&& $query['authed'] === true
			&& $form['authed'] === true;
	}
	
	/**
	 * RULE: where the caller cannot be told — here the application passwords
	 * cannot be read — the caller is unknown, with no answers: rule 21 (for
	 * anonymous callers) and rule 22 (for those lacking manage_options) both
	 * wait, the first held as unanswered, observing. Falsify: count it
	 * anonymous — a hiccup in the user store refuses every integration.
	 */
	public function whatCannotBeToldIsHeldNotRefused(): bool
	{
		$GLOBALS['wp']['app_passwords_throw'] = true;
		$caller = Adapter::caller($this->basic('integration', self::PASSWORD), [], [], false, true);
		$facts = $this->facts($caller);
		$verdict = $this->judged($caller);
		
		return $caller['known'] === false && $caller['can'] === null
			&& $facts->callerKnown === false
			&& $facts->can('manage_options') === null
			&& $facts->nonceValid('wp_rest', self::NONCE) === null
			&& $verdict->outcome === Verdict::OBSERVE
			&& $verdict->reason === Verdict::REASON_UNANSWERED
			&& ($verdict->rule['id'] ?? 0) === 21;
	}
	
	/**
	 * RULE: a caller WordPress tells only later is unknown at plugins_loaded —
	 * a REST request with a token another plugin reads (Bearer), every
	 * XML-RPC call — while a REST request with no credentials is the
	 * anonymous caller it is, and Basic credentials an application password
	 * signs in are known. Falsify: read a Bearer request as anonymous — rule
	 * 21 refuses every JWT integration before its plugin has signed it in.
	 */
	public function aTokenOrAnXmlRpcCallerIsUnknown(): bool
	{
		$bearer = Adapter::caller(['HTTP_AUTHORIZATION' => 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.x'] + $this->server(), [], [], false, true);
		$xmlrpc = Adapter::caller(['REQUEST_URI' => '/xmlrpc.php'] + $this->server(), [], [], false, false, true);
		$plain = Adapter::caller($this->server(), [], [], false, true);
		$password = Adapter::caller($this->basic('integration', self::PASSWORD), [], [], false, true);
		
		return $bearer['known'] === false && $xmlrpc['known'] === false
			&& $plain['known'] === true && $plain['authed'] === false
			&& $password['known'] === true && $password['authed'] === true
			&& $this->judged($bearer)->reason === Verdict::REASON_UNANSWERED
			&& $this->judged($plain)->isBlock();
	}
	
	/**
	 * RULE: a held request waits on the hook where WordPress has settled its
	 * caller — the last rest_authentication_errors callback for REST, after
	 * every authentication method and also when one refuses the credentials,
	 * for an XML-RPC call set_current_user, which a method's login fires, and
	 * xmlrpc_call, before any plugin's default priority, and xmlrpc_methods
	 * last to guard a plugin's own methods while a rule waits — and on WordPress's
	 * shutdown action; a known caller's request waits on nothing. Falsify:
	 * wait on rest_pre_dispatch — a token plugin that refuses a junk token
	 * stops the dispatch, and the request is settled only at shutdown; or on
	 * init — a token is still unread there.
	 */
	public function aHeldRequestWaitsOnTheHookWordPressSettlesItsCallerOn(): bool
	{
		$reports = [];
		$rest = $this->adapter($reports);
		$token = [['HTTP_AUTHORIZATION' => 'Bearer forged'] + $this->server(), [], [], [], []];
		$rest->judgeRequest($token, Adapter::caller($token[0], [], [], false, true), '203.0.113.9', 'wp-json');
		$restHooks = $GLOBALS['wp']['hooked'];
		$GLOBALS['wp']['hooked'] = [];
		$xmlrpc = $this->adapter($reports);
		$call = [$this->server(), [], [], [], []];
		$xmlrpc->judgeRequest($call, Adapter::caller($call[0], [], [], false, false, true), '203.0.113.9', 'wp-json', true);
		$xmlrpcHooks = $GLOBALS['wp']['hooked'];
		$GLOBALS['wp']['hooked'] = [];
		$this->adapter($reports)->judgeRequest($call, Adapter::caller($call[0], [], [], false, true), '203.0.113.9', 'wp-json');
		
		return $restHooks === [['rest_authentication_errors', [$rest, 'judgeAgain'], PHP_INT_MAX, 1], ['shutdown', [$rest, 'settleHeld'], Adapter::HOOK_PRIORITY, 1]]
			&& $xmlrpcHooks === [['set_current_user', [$xmlrpc, 'judgeSignedIn'], Adapter::HOOK_PRIORITY, 1], ['xmlrpc_call', [$xmlrpc, 'judgeAgain'], Adapter::HOOK_PRIORITY, 1],
				['xmlrpc_methods', [$xmlrpc, 'guardMethods'], PHP_INT_MAX, 1], ['shutdown', [$xmlrpc, 'settleHeld'], Adapter::HOOK_PRIORITY, 1]]
			&& $GLOBALS['wp']['hooked'] === [];
	}
	
	/**
	 * RULE: an unknown caller's request is held, not settled: nothing is
	 * counted or reported until WordPress has settled the user. Judged again
	 * then (rest_authentication_errors, xmlrpc_call), it is refused for an
	 * anonymous caller and served for one holding manage_options, once; never
	 * judged again, WordPress's shutdown reports the observe it was, once for
	 * each rule that observed it (21 for anyone anonymous, 22 for anyone
	 * lacking manage_options). Falsify: report the held verdict at once — every JWT call is reported
	 * twice; or judge it again with the unknown caller — a forged Bearer
	 * header turns every block into an observe.
	 */
	public function anUnknownCallerIsJudgedAgainOnceWordPressHasTheUser(): bool
	{
		$reports = [];
		$adapter = $this->adapter($reports);
		$request = [['HTTP_AUTHORIZATION' => 'Bearer forged'] + $this->server(), [], [], [], []];
		$unknown = Adapter::caller($request[0], [], [], false, true);
		$anonymous = ['authed' => false, 'user' => '', 'can' => static fn(string $capability): bool => false, 'nonce' => null, 'known' => true];
		$admin = ['authed' => true, 'user' => 'user:7', 'can' => static fn(string $capability): bool => true, 'nonce' => null, 'known' => true];
		
		$held = $adapter->judgeRequest($request, $unknown, '203.0.113.9', 'wp-json');
		$heldReports = count($reports);
		$adapter->judgeAgain(null, $anonymous);
		$refused = $reports;
		// judged once: the filter applied again finds nothing held
		$adapter->judgeAgain(null, $anonymous);
		$once = count($reports);
		
		$reports = [];
		$adapter->judgeRequest($request, $unknown, '203.0.113.9', 'wp-json');
		$served = $adapter->judgeAgain('kept', $admin);
		$adminReports = count($reports);
		
		$reports = [];
		$adapter->judgeRequest($request, $unknown, '203.0.113.9', 'wp-json');
		$adapter->settleHeld();
		$adapter->settleHeld();
		$settled = $reports;
		
		return $held === null && $heldReports === 0
			&& count($refused) === 1 && $refused[0][0] === Verdict::KIND_BLOCK && $refused[0][2]['rule'] === 21 && $once === 1
			&& $served === 'kept' && $adminReports === 0
			&& $this->reported($settled) === [[Verdict::KIND_OBSERVE, 21], [Verdict::KIND_OBSERVE, 22]];
	}
	
	/**
	 * RULE: every request the adapter settles tallies its evidence once, as
	 * Kernel::handle() does — the counting's heartbeat (rule 0's entry, its
	 * spared the same count) and each vpatch's entry, match, authed and
	 * spared — a held one only when it is
	 * settled, for the caller WordPress settled; a request an earlier layer
	 * judged is tallied too, judged nothing and reported nothing. Falsify:
	 * count and report by hand without tally() — no WordPress site sends a
	 * vpatch's evidence or the heartbeat, and nothing it carries is ever
	 * counted; or tally a held request at once — it counts twice.
	 */
	public function everySettledRequestTalliesItsEvidenceOnce(): bool
	{
		$reports = [];
		$prefix = 'shield-rest-tally-' . uniqid();
		$store = new Store($this->dir . DIRECTORY_SEPARATOR . 'shield-tally.json', $prefix);
		$store->write($this->kernel->store()->read());
		$adapter = $this->adapter($reports, $store);
		$request = [$this->server(), [], [], [], []];
		$admin = ['authed' => true, 'user' => 'user:7', 'can' => static fn(string $capability): bool => true, 'nonce' => null, 'known' => true];
		$anonymous = ['authed' => false, 'user' => '', 'can' => static fn(string $capability): bool => false, 'nonce' => null, 'known' => true];
		$unknown = Adapter::caller(['HTTP_AUTHORIZATION' => 'Bearer forged'] + $this->server(), [], [], false, true);
		$this->taken($store);
		
		// served: the administrator holds manage_options and is signed in
		$adapter->judgeRequest($request, $admin, '203.0.113.9', 'wp-json');
		$served = $this->taken($store);
		// held, then judged again for an anonymous caller: tallied once, then
		$adapter->judgeRequest($request, $unknown, '203.0.113.9', 'wp-json');
		$whileHeld = $this->taken($store);
		$adapter->judgeAgain(null, $anonymous);
		$adapter->judgeAgain(null, $anonymous);
		$settled = $this->taken($store);
		// an earlier layer judged it: only the evidence
		$reports = [];
		$adapter->tallyRequest($request, $admin, '203.0.113.9', 'wp-json');
		$early = $this->taken($store);
		
		// rules 21 and 22 test nothing beyond their route: neither ever counts a request spared
		$entered = $this->counts(entry: 1);
		
		return $served === [0 => $this->heartbeat(), 21 => $entered, 22 => $entered]
			&& $whileHeld === []
			&& $settled[0] === $this->heartbeat() && $settled[21] === $this->counts(block: 1, entry: 1, match: 1)
			&& $settled[22] === $this->counts(entry: 1, match: 1)
			&& $early === [0 => $this->heartbeat(), 21 => $entered, 22 => $entered] && $reports === [];
	}
	
	/**
	 * RULE: a REST request with a token WordPress reads only later — here a
	 * junk one, which no plugin signs in — is settled where WordPress has
	 * authenticated it, while it serves REST: nothing is counted at
	 * plugins_loaded, nor where the filter is applied before WordPress serves
	 * REST; then it is the anonymous caller WordPress runs, an observing
	 * vpatch's match reported and tallied as not signed in, a blocking one
	 * for anonymous callers refusing it. Falsify: settle the observe at once —
	 * every match of a forged Bearer header reads as signed in, and one probe
	 * holds the rule's promotion for good; or settle it wherever the filter
	 * is applied — before WordPress serves REST the token is unread.
	 */
	public function aJunkTokenIsAnonymousOnceWordPressHasAuthenticatedIt(): bool
	{
		$request = [['HTTP_AUTHORIZATION' => 'Bearer x'] + $this->server(), [], [], [], []];
		$unknown = Adapter::caller($request[0], [], [], false, true);
		$reports = [];
		$store = $this->store([$this->vpatch(31, 'observe', 'anonymous')]);
		$adapter = $this->adapter($reports, $store);
		$this->taken($store);
		
		$adapter->judgeRequest($request, $unknown, '203.0.113.9', 'wp-json');
		$atPluginsLoaded = [$reports, $this->taken($store)];
		$early = $adapter->judgeAgain('early');
		$beforeServing = [$reports, $this->taken($store)];
		$GLOBALS['wp']['serving_rest'] = true;
		$adapter->judgeAgain(null);
		$observed = $reports;
		$observedHits = $this->taken($store);
		
		$refusals = [];
		$blocking = $this->store([$this->vpatch(21, 'block', 'anonymous')]);
		$refusing = $this->adapter($refusals, $blocking);
		$this->taken($blocking);
		$refusing->judgeRequest($request, $unknown, '203.0.113.9', 'wp-json');
		$refusing->judgeAgain(null);
		$refusedHits = $this->taken($blocking);
		
		return $unknown['known'] === false
			&& $atPluginsLoaded === [[], []] && $early === 'early' && $beforeServing === [[], []]
			&& count($observed) === 1 && $observed[0][0] === Verdict::KIND_OBSERVE && $observed[0][2]['rule'] === 31
			&& $observed[0][2]['authed'] === false
			&& $observedHits === [0 => $this->heartbeat(), 31 => $this->counts(observe: 1, entry: 1, match: 1)]
			&& count($refusals) === 1 && $refusals[0][0] === Verdict::KIND_BLOCK && $refusals[0][2]['rule'] === 21
			&& $refusals[0][2]['authed'] === false
			&& $refusedHits[21] === $this->counts(block: 1, entry: 1, match: 1);
	}
	
	/**
	 * RULE: a token another plugin signs in — its determine_current_user
	 * filter, which reads the token only while WordPress serves REST — is
	 * that user once WordPress has authenticated the request, and the request
	 * is judged again for them: a vpatch for anonymous callers is not theirs,
	 * one for anyone is reported and tallied as signed in. Falsify: settle the
	 * unknown caller at plugins_loaded — the anonymous rule's match is charged
	 * to an integration it never applies to.
	 */
	public function aValidTokenIsItsUserOnceWordPressHasAuthenticatedIt(): bool
	{
		$GLOBALS['wp']['filters']['determine_current_user'] = [static fn(mixed $user): mixed => $GLOBALS['wp']['serving_rest'] ? 7 : $user];
		$GLOBALS['wp']['current_caps'] = ['edit_posts'];
		$request = [['HTTP_AUTHORIZATION' => 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.x'] + $this->server(), [], [], [], []];
		$reports = [];
		$store = $this->store([$this->vpatch(31, 'observe', 'anonymous'), $this->vpatch(33, 'observe', 'anyone')]);
		$adapter = $this->adapter($reports, $store);
		$this->taken($store);
		
		// plugins_loaded: the token plugin has not read the token yet
		$caller = Adapter::caller($request[0], [], [], is_user_logged_in(), true);
		$adapter->judgeRequest($request, $caller, '203.0.113.9', 'wp-json');
		$atPluginsLoaded = [$reports, $this->taken($store)];
		$GLOBALS['wp']['serving_rest'] = true;
		$adapter->judgeAgain(null);
		$hits = $this->taken($store);
		
		return $caller['known'] === false && $atPluginsLoaded === [[], []]
			&& count($reports) === 1 && $reports[0][0] === Verdict::KIND_OBSERVE && $reports[0][2]['rule'] === 33
			&& $reports[0][2]['authed'] === true
			&& $hits === [0 => $this->heartbeat(), 31 => $this->counts(entry: 1), 33 => $this->counts(observe: 1, entry: 1, match: 1, authed: 1)];
	}
	
	/**
	 * RULE: an unknown caller is refused at plugins_loaded by a rule that
	 * holds for anyone, though a rule for anonymous callers before it waits,
	 * and nothing is held; WordPress has signed no one in when it refuses and
	 * never reads the token, so the refusal is reported and tallied as not
	 * signed in. Falsify: hold a block too — a Bearer header carries the
	 * exploit past plugins_loaded into the plugins' own init hooks; or count
	 * the refusal for the unknown caller — one probe with a Bearer header
	 * raises a signed-in refusal on codesafe.
	 */
	public function aRuleForAnyoneRefusesAnUnknownCallerAtPluginsLoaded(): bool
	{
		$request = [['HTTP_AUTHORIZATION' => 'Bearer x'] + $this->server(), [], [], [], []];
		$reports = [];
		$store = $this->store([$this->vpatch(35, 'block', 'anonymous'), $this->vpatch(34, 'block', 'anyone')]);
		$adapter = $this->adapter($reports, $store);
		$this->taken($store);
		
		$verdict = $adapter->judgeRequest($request, Adapter::caller($request[0], [], [], false, true), '203.0.113.9', 'wp-json');
		$hits = $this->taken($store);
		
		return $verdict?->isBlock() === true && ($verdict->rule['id'] ?? 0) === 34
			&& $GLOBALS['wp']['hooked'] === []
			&& count($reports) === 1 && $reports[0][0] === Verdict::KIND_BLOCK && $reports[0][2]['rule'] === 34
			&& $reports[0][2]['authed'] === false
			&& $hits[34] === $this->counts(block: 1, entry: 1, match: 1)
			&& $hits[35] === $this->counts(entry: 1, match: 1);
	}
	
	/**
	 * RULE: an XML-RPC call is settled as the caller its method signed in: on
	 * xmlrpc_call, after the method's login, as that user; never signed in by
	 * then — a failed login, a body no method reads — WordPress ran it as
	 * user 0 throughout, and its shutdown settles it as anonymous, every rule
	 * that observed it reported and counted, the first served first. Falsify:
	 * settle the call at plugins_loaded — every password guess against
	 * xmlrpc.php reads as a signed-in match; or wait for WordPress to serve
	 * REST — a signed-in call is settled only at shutdown, as no one; or
	 * report the first observing rule alone — rule 36's matches never reach
	 * codesafe.
	 */
	public function anXmlRpcCallIsTheCallerItsMethodSignedIn(): bool
	{
		$call = [['REQUEST_URI' => '/xmlrpc.php'] + $this->server(), [], [], [], []];
		$unknown = Adapter::caller($call[0], [], [], false, false, true);
		$reports = [];
		$store = $this->store([$this->vpatch(37, 'observe', 'anonymous', '/xmlrpc.php'), $this->vpatch(36, 'observe', 'anyone', '/xmlrpc.php')]);
		$this->taken($store);
		
		$guessed = $this->adapter($reports, $store);
		$guessed->judgeRequest($call, $unknown, '203.0.113.9', 'wp-json', true);
		$atPluginsLoaded = [$reports, $this->taken($store)];
		$guessed->settleHeld();
		$guess = $reports;
		$guessHits = $this->taken($store);
		
		$reports = [];
		$signed = $this->adapter($reports, $store);
		$signed->judgeRequest($call, $unknown, '203.0.113.9', 'wp-json', true);
		$GLOBALS['wp']['logged_in'] = true;
		$signed->judgeAgain('wp.getUsersBlogs');
		$signedIn = $reports;
		$signedHits = $this->taken($store);
		
		return $unknown['known'] === false && $atPluginsLoaded === [[], []]
			&& count($guess) === 2 && $guess[0][0] === Verdict::KIND_OBSERVE && $guess[0][2]['rule'] === 37 && $guess[0][2]['authed'] === false
			&& $guess[1][0] === Verdict::KIND_OBSERVE && $guess[1][2]['rule'] === 36 && $guess[1][2]['authed'] === false
			&& $guessHits === [0 => $this->heartbeat(), 36 => $this->counts(observe: 1, entry: 1, match: 1), 37 => $this->counts(observe: 1, entry: 1, match: 1)]
			&& count($signedIn) === 1 && $signedIn[0][2]['rule'] === 36 && $signedIn[0][2]['authed'] === true
			&& $signedHits === [0 => $this->heartbeat(), 36 => $this->counts(observe: 1, entry: 1, match: 1, authed: 1), 37 => $this->counts(entry: 1)];
	}
	
	/**
	 * RULE: a held request no rule over it decided — passed, or observed as a
	 * listed address the section only observes — is not judged again once
	 * WordPress has the user: the rate rules counted it at plugins_loaded,
	 * once, and the next request from each address is the one past the
	 * limit. Falsify: judge every held request again — a token-carrying
	 * integration is charged twice and meets a rate rule's limit at half its
	 * rate.
	 */
	public function aHeldRequestIsChargedToARateRuleOnce(): bool
	{
		$request = [['HTTP_AUTHORIZATION' => 'Bearer x'] + $this->server(), [], [], [], []];
		$unknown = Adapter::caller($request[0], [], [], false, true);
		$plain = [$this->server(), [], [], [], []];
		$anonymous = Adapter::caller($plain[0], [], [], false, true);
		$reports = [];
		$store = $this->store([['id' => 41, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'uri', 'op' => 'prefix',
			'value' => '/wp-json/fx/v1/', 'ci' => true, 'mode' => 'observe', 'expires_at' => null, 'kind' => 'rate',
			'rate' => ['key' => 'ip', 'limit' => 1, 'window' => 60]]], ['mode' => 'observe', 'addresses' => ['198.51.100.7']]);
		$adapter = $this->adapter($reports, $store);
		$GLOBALS['wp']['serving_rest'] = true;
		
		$passed = $adapter->judgeRequest($request, $unknown, '203.0.113.9', 'wp-json');
		$adapter->judgeAgain(null);
		$listed = $adapter->judgeRequest($request, $unknown, '198.51.100.7', 'wp-json');
		$adapter->judgeAgain(null);
		$settled = $reports;
		$next = $adapter->judgeRequest($plain, $anonymous, '203.0.113.9', 'wp-json');
		$listedNext = $adapter->judgeRequest($plain, $anonymous, '198.51.100.7', 'wp-json');
		
		return $passed === null && $listed === null && $settled === []
			&& $next?->isRate() === true && $listedNext?->isRate() === true
			&& count($reports) === 2 && $reports[0][0] === Verdict::KIND_RATE && $reports[1][0] === Verdict::KIND_RATE;
	}
	
	/**
	 * RULE: a held request an observing rule matched — a token-carrying REST
	 * request, signed in only later — is charged to a rate rule once: the
	 * rate rules counted it at plugins_loaded beside the observe, and judged
	 * again once WordPress has the user it is counted no more, so settling it
	 * reports the observe alone and the next request from the address is the
	 * one past the limit. Falsify: judge the held request again with judge()
	 * — it is charged twice and meets the limit at half its rate.
	 */
	public function aHeldRequestAnObservingRuleMatchedIsChargedOnce(): bool
	{
		$request = [['HTTP_AUTHORIZATION' => 'Bearer x'] + $this->server(), [], [], [], []];
		$unknown = Adapter::caller($request[0], [], [], false, true);
		$plain = [$this->server(), [], [], [], []];
		$anonymous = Adapter::caller($plain[0], [], [], false, true);
		$reports = [];
		$store = $this->store([$this->vpatch(43, 'observe', 'anyone'), ['id' => 44, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'uri',
			'op' => 'prefix', 'value' => '/wp-json/fx/v1/', 'ci' => true, 'mode' => 'observe', 'expires_at' => null, 'kind' => 'rate',
			'rate' => ['key' => 'ip', 'limit' => 1, 'window' => 60]]]);
		$adapter = $this->adapter($reports, $store);
		$GLOBALS['wp']['serving_rest'] = true;
		
		$held = $adapter->judgeRequest($request, $unknown, '203.0.113.9', 'wp-json');
		$adapter->judgeAgain(null);
		$settled = $this->reported($reports);
		$reports = [];
		$next = $adapter->judgeRequest($plain, $anonymous, '203.0.113.9', 'wp-json');
		
		return $held === null && $settled === [[Verdict::KIND_OBSERVE, 43]]
			&& ($next?->rule['id'] ?? 0) === 43 && $this->reported($reports) === [[Verdict::KIND_OBSERVE, 43], [Verdict::KIND_RATE, 44]];
	}
	
	/**
	 * RULE: a request an earlier layer judged with its caller unknown is
	 * tallied once WordPress has settled the caller, as that caller, once,
	 * and reported nothing. Falsify: tally it at plugins_loaded — the prepend
	 * layer's observe of a forged Bearer header reaches codesafe as a
	 * signed-in match.
	 */
	public function anEarlierLayersRequestIsTalliedForTheCallerWordPressSettled(): bool
	{
		$request = [['HTTP_AUTHORIZATION' => 'Bearer x'] + $this->server(), [], [], [], []];
		$reports = [];
		$store = $this->store([$this->vpatch(31, 'observe', 'anonymous')]);
		$adapter = $this->adapter($reports, $store);
		$this->taken($store);
		
		$adapter->tallyRequest($request, Adapter::caller($request[0], [], [], false, true), '203.0.113.9', 'wp-json');
		$atPluginsLoaded = $this->taken($store);
		$GLOBALS['wp']['serving_rest'] = true;
		$adapter->judgeAgain(null);
		$adapter->settleHeld();
		$hits = $this->taken($store);
		
		return $atPluginsLoaded === [] && $reports === []
			&& $hits === [0 => $this->heartbeat(), 31 => $this->counts(entry: 1, match: 1)];
	}
	
	/**
	 * RULE: a held request a vpatch lets pass counts as spared as the rest of
	 * its evidence counts: once, where WordPress has settled the caller, and
	 * only for a rule that is for that caller — a token that signs no one in
	 * is spared by the rules for anonymous callers, for those lacking
	 * manage_options and for anyone; an administrator's token by the rule
	 * for anyone alone, the other two reached and nothing more; an earlier
	 * layer's request alike. Falsify: tally the held request at
	 * plugins_loaded — its caller is unknown there, every rule counts it
	 * spared then and once more when it is settled; or settle it for the
	 * current user over the caller WordPress settled — the administrator's
	 * request counts as spared by the rules not for them.
	 */
	public function aHeldRequestIsSparedOnceForTheCallerWordPressSettled(): bool
	{
		$request = [['HTTP_AUTHORIZATION' => 'Bearer x'] + $this->server(), [], ['x' => 'plain'], [], []];
		$unknown = Adapter::caller($request[0], [], $request[2], false, true);
		$anonymous = ['authed' => false, 'user' => '', 'can' => static fn(string $capability): bool => false, 'nonce' => null, 'known' => true];
		$admin = ['authed' => true, 'user' => 'user:7', 'can' => static fn(string $capability): bool => true, 'nonce' => null, 'known' => true];
		// what each rule tests beyond its route, which the honest body gives a value
		$tested = [['target' => 'body:x', 'test' => 'contains', 'value' => 'evil']];
		$reports = [];
		$store = $this->store([$this->vpatch(61, 'observe', 'anonymous', tested: $tested), $this->vpatch(62, 'observe', 'lacks:manage_options', tested: $tested),
			$this->vpatch(63, 'observe', 'anyone', tested: $tested)]);
		$this->taken($store);
		
		// a token that signs no one in: settled as anonymous, the filter applied twice
		$noOne = $this->adapter($reports, $store);
		$noOne->judgeRequest($request, $unknown, '203.0.113.9', 'wp-json');
		$atPluginsLoaded = $this->taken($store);
		$noOne->judgeAgain(null, $anonymous);
		$noOne->judgeAgain(null, $anonymous);
		$noOneHits = $this->taken($store);
		// an administrator's token
		$signed = $this->adapter($reports, $store);
		$signed->judgeRequest($request, $unknown, '203.0.113.9', 'wp-json');
		$signed->judgeAgain(null, $admin);
		$signedHits = $this->taken($store);
		// an earlier layer judged it: its tally waits as well
		$early = $this->adapter($reports, $store);
		$early->tallyRequest($request, $unknown, '203.0.113.9', 'wp-json');
		$earlyAtPluginsLoaded = $this->taken($store);
		$early->judgeAgain(null, $admin);
		$earlyHits = $this->taken($store);
		
		$spared = $this->counts(entry: 1, spared: 1);
		
		return $unknown['known'] === false && $atPluginsLoaded === [] && $earlyAtPluginsLoaded === [] && $reports === []
			&& $noOneHits === [0 => $this->heartbeat(), 61 => $spared, 62 => $spared, 63 => $spared]
			&& $signedHits === [0 => $this->heartbeat(), 61 => $this->counts(entry: 1), 62 => $this->counts(entry: 1), 63 => $spared]
			&& $earlyHits === $signedHits;
	}
	
	/**
	 * RULE: a REST request is told by the prefix as a path segment anywhere in
	 * the path, decoded once or twice, or by a rest_route WordPress's empty()
	 * takes — and the adapter takes it for one only where WordPress routes it,
	 * the front end's index.php. Falsify: answer admin-ajax.php's rest_route
	 * field — an administrator's cookie without a REST nonce turns anonymous.
	 */
	public function aRestRequestIsToldByItsAddressAndWhereWordPressRoutesIt(): bool
	{
		$rest = static fn(string $uri, string $prefix = 'wp-json', array $get = [], array $post = []): bool => Prepend::isRest(['REQUEST_URI' => $uri], $get, $post, $prefix);
		$front = Adapter::servesRest(['REQUEST_URI' => self::ROUTE], [], [], 'wp-json');
		$GLOBALS['pagenow'] = 'admin-ajax.php';
		$ajax = Adapter::servesRest(['REQUEST_URI' => '/wp-admin/admin-ajax.php'], [], ['rest_route' => '/fx/v1/save'], 'wp-json');
		
		return $rest('/wp-json/wp/v2/posts') && $rest('/wp-json') && $rest('/wp-json/?context=edit')
			&& $rest('/blog/wp-json/wp/v2/posts') && $rest('/index.php/wp-json/wp/v2/posts')
			&& $rest('/wp%2Djson/wp/v2/posts') && $rest('/wp%252Djson/wp/v2/posts')
			&& $rest('/?rest_route=/wp/v2/posts', get: ['rest_route' => '/wp/v2/posts']) && $rest('/', post: ['rest_route' => '/'])
			&& $rest('/api/v1/x', '/api/') && $rest('/wp-json/x', 'api') === false
			&& $rest('/wp-jsonx/y') === false && $rest('/shop/') === false
			&& $rest('/', get: ['rest_route' => '']) === false && $rest('/', get: ['rest_route' => '0']) === false
			&& $front && $ajax === false;
	}
	
	/**
	 * RULE: init, last, writes the site's REST prefix — rest_get_url_prefix()
	 * with every filter in place — into the consent the early layers read,
	 * only when it changed (a consent never fed knows none, so the first init
	 * writes even WordPress's default), and the plugin's own write before
	 * plugins_loaded keeps it. Falsify: write it on every request — a file write per page
	 * view; leave it to the early write — a custom prefix is lost every
	 * request and the site's integrations are judged as anonymous.
	 */
	public function theInitHookWritesThePrefixOnlyWhenItChanged(): bool
	{
		$consent = ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => ''];
		$none = Adapter::syncRestPrefix($this->dir);
		Prepend::writeConsent($this->dir, $consent);
		$default = Adapter::syncRestPrefix($this->dir);
		$GLOBALS['wp']['filters']['rest_url_prefix'] = [static fn(string $prefix): string => 'api'];
		$changed = Adapter::syncRestPrefix($this->dir);
		$again = Adapter::syncRestPrefix($this->dir);
		$kept = Prepend::writeConsent($this->dir, $consent);
		
		return $none === false && $default === true
			&& $changed === true && $again === false
			&& $kept === false
			&& Prepend::consent($this->dir)['rest_prefix'] === 'api';
	}
	
	/**
	 * RULE: a refusal at plugins_loaded names the user the request was
	 * judged as, whom the Sender's flush cannot know: an application
	 * password's user — WordPress signs it in only once it serves REST, so
	 * the flush of a request refused before that names no one — and the
	 * cookie's user with a wp_rest nonce. A REST request whose login cookie
	 * comes without a nonce is no one, as WordPress runs it, though the flush
	 * would name the cookie's user. Falsify: send the kernel's report without
	 * the user it was judged for — the editor's refused integration reaches
	 * codesafe as anonymous, and a nonce-less request that WordPress runs as
	 * no one as the editor's.
	 */
	public function aRefusalNamesTheUserItWasJudgedAs(): bool
	{
		$GLOBALS['wp']['nonces'] = ['wp_rest' => self::NONCE];
		$sent = [];
		// by application password: WordPress holds no user yet
		$password = $this->recordingSender();
		$this->ownAdapter($password)->judgeRequest([$this->basic('editor', self::PASSWORD), [], [], [], []],
			Adapter::caller($this->basic('editor', self::PASSWORD), [], [], false, true), '203.0.113.9', 'wp-json');
		$sent['password'] = $password->sentContexts();
		// by login cookie, which WordPress holds from plugins_loaded on
		$GLOBALS['wp']['logged_in'] = true;
		$GLOBALS['wp']['user_id'] = 8;
		$GLOBALS['wp_rest_auth_cookie'] = true;
		foreach(['nonce' => ['HTTP_X_WP_NONCE' => self::NONCE], 'bare' => []] as $case => $header)
		{
			$sender = $this->recordingSender();
			$this->ownAdapter($sender)->judgeRequest([$header + $this->server(), [], [], [], []], Adapter::caller($header + $this->server(), [], [], true, true),
				'203.0.113.9', 'wp-json');
			$sent[$case] = $sender->sentContexts();
		}
		unset($GLOBALS['wp_rest_auth_cookie']);
		
		return $sent === [
			'password' => [[22, false, '8']],
			'nonce' => [[22, true, '8']],
			'bare' => [[21, true, null]],
		];
	}
	
	/**
	 * RULE: a report names a user only where the request was judged as one:
	 * signed in, told, and keyed by that user's id, as caller() keys them; a
	 * login name typed into a sign-in form — `user:1` too — a caller still to
	 * be told, no one and a malformed key name no one. Falsify: read the id
	 * off any `user:` key — a refused sign-in typed as `user:1` reaches
	 * codesafe as the administrator's own refused request.
	 */
	public function aReportNamesOnlyAUserItWasJudgedAs(): bool
	{
		$named = fn(bool $authed, string $user, bool $known = true): ?string => Adapter::reportedUser($this->facts(['authed' => $authed, 'user' => $user,
			'can' => null, 'nonce' => null, 'known' => $known]));
			
		return $named(true, 'user:8') === '8'
			&& $named(true, 'user:9223372036854775807') === '9223372036854775807'
			&& $named(false, 'user:1') === null
			&& $named(true, 'user:8', false) === null
			&& $named(false, '') === null
			&& $named(true, 'user:0') === null
			&& $named(true, 'user:08') === null
			&& $named(true, 'user:8 ') === null
			&& $named(true, 'editor') === null;
	}
	
	/**
	 * RULE: on a REST request a block the machine set that names edit_posts
	 * (rule 23) steps back only for the user WordPress runs the request as.
	 * The editor's login cookie with a valid wp_rest nonce, sent from the
	 * site's own page, steps it back: one observe through the Sender, tagged
	 * and naming the decision, the editor as its user, and the record keeps
	 * the step back. Refused, nothing kept: the same cookie without the
	 * nonce, which WordPress runs as no one, and the editor's application
	 * password from a client that says nothing of where it came from.
	 * Falsify: take a nonce-less cookie for its user — a request WordPress
	 * runs as no one switches the block off for everyone.
	 */
	public function aRestRequestStepsAMachinesBlockBackOnlyAsTheUserWordPressRunsItAs(): bool
	{
		$GLOBALS['wp']['nonces'] = ['wp_rest' => self::NONCE];
		$at = 1789990000;
		$machine = $this->vpatch(23, 'block', 'anyone') + ['trial' => ['at' => $at, 'can' => 'edit_posts']];
		$same = ['HTTP_SEC_FETCH_SITE' => 'same-origin'];
		// one request through an adapter of its own: the verdict, what the Sender was handed, the user each event names, what the record keeps
		$run = function(array $server, bool $signedIn) use ($machine): array
		{
			$sender = $this->recordingSender();
			$adapter = $this->ownAdapter($sender, [$machine]);
			$verdict = $adapter->judgeRequest([$server, [], [], [], []], Adapter::caller($server, [], [], $signedIn, true), '203.0.113.9', 'wp-json');
			
			return [$verdict, $sender->handed, array_column($sender->sentContexts(), 2), array_column($adapter->kernel()->store()->read()['stepped'] ?? [], 'rule')];
		};
		$password = $run($this->basic('editor', self::PASSWORD), false);
		// by login cookie, which WordPress holds from plugins_loaded on
		$GLOBALS['wp']['logged_in'] = true;
		$GLOBALS['wp']['user_id'] = 8;
		$GLOBALS['wp']['current_caps'] = ['edit_posts'];
		$GLOBALS['wp_rest_auth_cookie'] = true;
		$bare = $run($same + $this->server(), true);
		$nonce = $run(['HTTP_X_WP_NONCE' => self::NONCE] + $same + $this->server(), true);
		unset($GLOBALS['wp_rest_auth_cookie']);
		$refused = static fn(array $run): bool => $run[0]?->isBlock() === true && (int)$run[0]->rule['id'] === 23 && $run[3] === [];
		
		return $refused($password) && $refused($bare) && $bare[2] === [null]
			&& $nonce[0]?->outcome === Verdict::OBSERVE && $nonce[0]->reason === Verdict::REASON_STEPPED && $nonce[3] === [23]
			&& count($nonce[1]) === 1 && $nonce[1][0][0] === Verdict::KIND_OBSERVE
			&& ($nonce[1][0][2]['tags'] ?? null) === [Verdict::TAG_STEPPED] && ($nonce[1][0][2]['stepped'] ?? null) === $at
			&& $nonce[2] === ['8'];
	}
	
	/**
	 * RULE: only a browser session WordPress proved by the login cookie
	 * steps a machine's block back. A caller proven by a credential the
	 * client sends itself is refused, nothing kept, whatever Sec-Fetch-Site
	 * it sends: the editor's application password on a REST route with
	 * `same-origin` and with `none`, and an editor another plugin signs in on
	 * a page request by a token, with no login cookie checked. The editor
	 * the login cookie signed in, with the REST nonce, steps it back. Falsify:
	 * read an application password's user as a session, or any signed-in
	 * user as one — a client that sets one header switches the block off for
	 * everyone.
	 */
	public function aCallerProvenByItsOwnCredentialStepsNothingBack(): bool
	{
		$GLOBALS['wp']['nonces'] = ['wp_rest' => self::NONCE];
		$machine = $this->vpatch(23, 'block', 'anyone') + ['trial' => ['at' => 1789990000, 'can' => 'edit_posts']];
		$page = ['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_trial'];
		$machinePage = ['id' => 24, 'conditions' => [$page]] + $machine;
		// one request through an adapter of its own: the rule that answered, whether refused, what the record keeps
		$run = function(array $server, array $get, bool $signedIn, bool $rest) use ($machine, $machinePage): array
		{
			$adapter = $this->ownAdapter($this->recordingSender(), [$machine, $machinePage]);
			$verdict = $adapter->judgeRequest([$server, $get, [], [], []], Adapter::caller($server, $get, [], $signedIn, $rest), '203.0.113.9', 'wp-json');
			
			return [(int)($verdict?->rule['id'] ?? 0), $verdict?->isBlock(), array_column($adapter->kernel()->store()->read()['stepped'] ?? [], 'rule')];
		};
		$results = [];
		foreach(['same-origin', 'none'] as $site)
		{
			$results['password ' . $site] = $run(['HTTP_SEC_FETCH_SITE' => $site] + $this->basic('editor', self::PASSWORD), [], false, true);
		}
		// a page request: the editor signed in by another plugin's token, no login cookie checked
		$GLOBALS['wp']['logged_in'] = true;
		$GLOBALS['wp']['user_id'] = 8;
		$GLOBALS['wp']['current_caps'] = ['edit_posts'];
		$results['token'] = $run(['HTTP_SEC_FETCH_SITE' => 'same-origin', 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/?action=fx_trial',
			'HTTP_USER_AGENT' => 'Mozilla/5.0', 'REMOTE_ADDR' => '203.0.113.9'], ['action' => 'fx_trial'], true, false);
		// the login cookie checked, with the REST nonce
		$GLOBALS['wp_rest_auth_cookie'] = true;
		$results['cookie'] = $run(['HTTP_X_WP_NONCE' => self::NONCE, 'HTTP_SEC_FETCH_SITE' => 'same-origin'] + $this->server(), [], true, true);
		unset($GLOBALS['wp_rest_auth_cookie']);
		
		return $results === ['password same-origin' => [23, true, []], 'password none' => [23, true, []], 'token' => [24, true, []],
			'cookie' => [23, false, [23]]];
	}
	
	/**
	 * RULE: on a REST request the adapter hands the kernel the wp_rest nonce
	 * as it verified it for the user the login cookie signed in
	 * (`nonceVerified`: true, false for one that failed, null for none
	 * checked), and a step back needs that nonce or a method no link sends.
	 * The editor's REST GET from the site's own page with a valid X-WP-Nonce
	 * steps rule 23 back. Refused, nothing kept: the GET without a nonce, with
	 * a wrong one, or with one WordPress cannot check; a POST with a valid
	 * nonce where WordPress's word on the login cookie ($wp_rest_auth_cookie)
	 * is `expired` or `bad_hash`, the user signed in by other means, on a page
	 * too (rule 24), where a form post from the editor steps a block back; and
	 * where the login cookie names another user than the one WordPress holds,
	 * or no one. The cookie's check is WordPress's own (wp_validate_auth_cookie() for
	 * logged_in) and leaves $wp_rest_auth_cookie as the sign-in left it. Code
	 * outside a handler is a browser session only with that nonce verified
	 * (standingOf()). Falsify: hand the kernel a nonce as verified that was
	 * only sent; take any word in $wp_rest_auth_cookie for the cookie's; skip
	 * the comparison of the users; leave the check's own word behind; or hand
	 * code outside a handler the session whatever the nonce.
	 */
	public function aStepBackOnRestNeedsTheNonceTheAdapterVerified(): bool
	{
		$GLOBALS['wp']['nonces'] = ['wp_rest' => self::NONCE];
		$machine = $this->vpatch(23, 'block', 'anyone') + ['trial' => ['at' => 1789990000, 'can' => 'edit_posts']];
		$machinePage = ['id' => 24, 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_trial']]] + $machine;
		$same = ['HTTP_SEC_FETCH_SITE' => 'same-origin'];
		$get = ['REQUEST_METHOD' => 'GET'] + $same + $this->server();
		$post = $same + $this->server();
		$page = ['REQUEST_URI' => '/?action=fx_trial', 'HTTP_USER_AGENT' => 'Mozilla/5.0'] + $post;
		// one request through an adapter of its own, a REST one unless a page's query is given: the rule that answered, whether
		// refused, what the record keeps, the nonce handed in
		$run = function(array $server, ?array $query = null) use ($machine, $machinePage): array
		{
			$adapter = $this->ownAdapter($this->recordingSender(), [$machine, $machinePage]);
			$caller = Adapter::caller($server, $query ?? [], [], true, $query === null);
			$verdict = $adapter->judgeRequest([$server, $query ?? [], [], [], []], $caller, '203.0.113.9', 'wp-json');
			
			return [(int)($verdict?->rule['id'] ?? 0), $verdict?->isBlock(), array_column($adapter->kernel()->store()->read()['stepped'] ?? [], 'rule'),
				array_key_exists('nonceVerified', $caller) ? $caller['nonceVerified'] : 'unset'];
		};
		// the editor, whom WordPress holds from plugins_loaded on
		$GLOBALS['wp']['logged_in'] = true;
		$GLOBALS['wp']['user_id'] = 8;
		$GLOBALS['wp']['current_caps'] = ['edit_posts'];
		$GLOBALS['wp_rest_auth_cookie'] = true;
		$results = [
			'get nonce' => $run(['HTTP_X_WP_NONCE' => self::NONCE] + $get),
			'get bare' => $run($get),
			'get wrong' => $run(['HTTP_X_WP_NONCE' => 'ffffffffff'] + $get),
		];
		$GLOBALS['wp']['nonces'] = new stdClass();
		$results['get unchecked'] = $run(['HTTP_X_WP_NONCE' => self::NONCE] + $get);
		$GLOBALS['wp']['nonces'] = ['wp_rest' => self::NONCE];
		$results['page'] = $run($page, ['action' => 'fx_trial']);
		// the login cookie names the editor, while WordPress's own word on it says it failed
		$GLOBALS['wp']['cookie_user'] = 8;
		foreach(['expired', 'bad_hash'] as $word)
		{
			$GLOBALS['wp_rest_auth_cookie'] = $word;
			$results['post ' . $word] = $run(['HTTP_X_WP_NONCE' => self::NONCE] + $post);
			$results['page ' . $word] = $run($page, ['action' => 'fx_trial']);
		}
		unset($GLOBALS['wp']['cookie_user']);
		$GLOBALS['wp_rest_auth_cookie'] = true;
		$checks = $GLOBALS['wp']['cookie_checks'];
		// the login cookie names user 9, then no one, while WordPress holds the editor
		$GLOBALS['wp']['cookie_user'] = 9;
		$results['other user'] = $run(['HTTP_X_WP_NONCE' => self::NONCE] + $post);
		$GLOBALS['wp']['cookie_user'] = false;
		$results['no one'] = $run(['HTTP_X_WP_NONCE' => self::NONCE] + $post);
		$word = $GLOBALS['wp_rest_auth_cookie'];
		unset($GLOBALS['wp']['cookie_user']);
		// code outside a handler, as judge() hands it in: a REST request, an XML-RPC call, a page
		$session = static fn(?bool $verified, bool $rest = true, bool $xmlrpc = false): ?bool
			=> Adapter::standingOf(['nonceVerified' => $verified], true, $rest, $xmlrpc)['session'] ?? null;
		$standing = [$session(true), $session(null), $session(false), $session(null, false, true), $session(true, false)];
		
		return $results === [
			'get nonce' => [23, false, [23], true],
			'get bare' => [23, true, [], null],
			'get wrong' => [23, true, [], false],
			'get unchecked' => [23, true, [], null],
			'page' => [24, false, [24], null],
			'post expired' => [23, true, [], null],
			'page expired' => [24, true, [], null],
			'post bad_hash' => [23, true, [], null],
			'page bad_hash' => [24, true, [], null],
			'other user' => [23, true, [], true],
			'no one' => [23, true, [], true],
		]
			&& $checks !== [] && $checks === array_fill(0, count($checks), ['', 'logged_in']) && $word === true
			&& $standing === [true, false, false, true, null];
	}
	
	/**
	 * RULE: the adapter judges at plugins_loaded before every plugin's own
	 * callback there, whatever its priority (Adapter::HOOK_PRIORITY,
	 * PHP_INT_MIN): a hole a plugin opens on that hook runs only after the
	 * request was judged. Falsify: hook at 0 — a plugin's callback at -1 runs
	 * the exploit first.
	 */
	public function theAdapterJudgesBeforeEveryPluginsOwnCallbackAtPluginsLoaded(): bool
	{
		$reports = [];
		$adapter = $this->adapter($reports);
		$adapter->register();
		$hooked = array_values(array_filter($GLOBALS['wp']['hooked'], static fn(array $hook): bool => $hook[0] === 'plugins_loaded'));
		
		return Adapter::HOOK_PRIORITY === PHP_INT_MIN && $hooked === [['plugins_loaded', [$adapter, 'judge'], PHP_INT_MIN, 1]];
	}
	
	// ---- helpers --------------------------------------------------------------
	
	/**
	 * A Sender that keeps each security event it is handed and answers the
	 * context it would send each with, over the base its flush would build
	 * now (sentContexts())
	 */
	protected function recordingSender(): Sender
	{
		return new class(new Config()) extends Sender
		{
			/** @var list<array{0: string, 1: string, 2: array, 3: array}> */
			public array $handed = [];
			
			public function reportRefusal(
				string $kind,
				string $message = '',
				array $extra = [],
				array $context = [],
				?int $priority = null,
			): void
			{
				$this->handed[] = [$kind, $message, $extra, $context];
			}
			
			/**
			 * Each event's rule, whether the flush's base named a user, and the user it sends, null for none
			 *
			 * @return list<array{0: int, 1: bool, 2: ?string}>
			 */
			public function sentContexts(): array
			{
				$base = $this->buildContext();
				
				return array_map(fn(array $handed): array => [(int)($handed[2]['rule'] ?? 0), isset($base['context']['userId']),
					$this->decorate($this->securityPayload($handed[0], $handed[1], $handed[2], $handed[3], null), $base)['context']['userId'] ?? null],
					$this->handed);
			}
			
			protected function isCli(): bool
			{
				return false;
			}
		};
	}
	
	/** an adapter with a kernel of its own, as the plugin makes it — its reports reach $sender — holding rules 21 and 22, or the rules given */
	protected function ownAdapter(
		Sender $sender,
		?array $rules = null,
	): Adapter
	{
		$GLOBALS['wp']['options']['home'] = 'https://rest-' . uniqid() . '.invalid';
		$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://codesafe.invalid', 'api_key' => self::KEY,
			'shield_detect' => true, 'shield_enforce' => true];
		$adapter = new Adapter(new Config(), $sender);
		$this->files[] = $adapter->file();
		$adapter->kernel()->store()->write(Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => $rules ?? [
			$this->vpatch(21, 'block', 'anonymous'),
			$this->vpatch(22, 'block', 'lacks:manage_options'),
		]], time(), platforms: Prepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		
		return $adapter;
	}
	
	/** the REST request rules 21 and 22 watch */
	protected function server(): array
	{
		return [
			'REQUEST_METHOD' => 'POST',
			'REQUEST_URI' => self::ROUTE,
			'HTTP_USER_AGENT' => 'fx-integration/2.1',
			'REMOTE_ADDR' => '203.0.113.9',
		];
	}
	
	/** an adapter judging with this test's rules, blocking on, its kernel's reports recorded into $reports */
	protected function adapter(
		array &$reports,
		?Store $store = null,
	): Adapter
	{
		$kernel = new Kernel('', '', $store ?? $this->kernel->store(),
			static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''],
			static function(string $kind, string $message, array $extra) use (&$reports): void
			{
				$reports[] = [$kind, $message, $extra];
			}, sealKey: Kernel::sealKey(self::KEY));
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
	
	/**
	 * a virtual patch on the paths under $path, as the door serves one, testing $tested beyond that entry point: one that tests
	 * nothing more never counts a request spared
	 */
	protected function vpatch(
		int $id,
		string $mode,
		string $who,
		string $path = '/wp-json/fx/v1/',
		array $tested = [],
	): array
	{
		return ['id' => $id, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => $mode, 'expires_at' => null,
			'who' => $who, 'conditions' => [['target' => 'path', 'test' => 'prefix', 'value' => $path], ...$tested]];
	}
	
	/** a store holding these rules and this threat section sealed, counting in APCu under a prefix of its own */
	protected function store(
		array $rules,
		?array $threats = null,
	): Store
	{
		$payload = ['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => $rules] + ($threats === null ? [] : ['threats' => $threats]);
		$store = new Store($this->dir . DIRECTORY_SEPARATOR . 'shield-' . uniqid() . '.json', 'shield-rest-' . uniqid());
		$store->write(Ruleset::fromPayload($payload, time())->toRecord(Kernel::sealKey(self::KEY)));
		
		return $store;
	}
	
	/**
	 * What the store counted since the last call, by rule — the minute the
	 * tally ran in, and the one either side should the clock turn
	 *
	 * @return array<int, array{observe: int, block: int, entry: int, match: int, authed: int, spared: int}>
	 */
	protected function taken(
		Store $store,
	): array
	{
		$minute = intdiv(time(), 60);
		$hits = [];
		foreach([$minute - 1, $minute, $minute + 1] as $at)
		{
			foreach($store->takeHits($at) as $id => $counts)
			{
				foreach($counts as $outcome => $count)
				{
					$hits[$id][$outcome] = ($hits[$id][$outcome] ?? 0) + $count;
				}
			}
		}
		ksort($hits);
		
		return $hits;
	}
	
	/**
	 * each report as its kind and its rule
	 *
	 * @return list<array{0: string, 1: int}>
	 */
	protected function reported(
		array $reports,
	): array
	{
		return array_map(static fn(array $report): array => [$report[0], (int)$report[2]['rule']], $reports);
	}
	
	/** one rule's counts as the store hands them back, every outcome present */
	protected function counts(
		int $observe = 0,
		int $block = 0,
		int $entry = 0,
		int $match = 0,
		int $authed = 0,
		int $spared = 0,
	): array
	{
		return ['observe' => $observe, 'block' => $block, 'entry' => $entry, 'match' => $match, 'authed' => $authed, 'spared' => $spared];
	}
	
	/** rule 0's counts for one request the counting ran on: its entry, and its spared, which the store copies off the entry to say the kernel counts spared requests (Store::takeHits()) */
	protected function heartbeat(): array
	{
		return $this->counts(entry: 1, spared: 1);
	}
	
	/** the request with Basic credentials as WordPress leaves them by plugins_loaded */
	protected function basic(
		string $login,
		string $password,
	): array
	{
		return ['PHP_AUTH_USER' => $login, 'PHP_AUTH_PW' => $password] + $this->server();
	}
	
	protected function facts(
		array $caller,
	): Facts
	{
		return Adapter::facts($this->server(), [], [], [], [], $caller, '203.0.113.9');
	}
	
	/** the kernel's verdict on the route for this caller, with blocking on */
	protected function judged(
		array $caller,
	): Verdict
	{
		return $this->kernel->judge($this->facts($caller), new Consent(true, true, false));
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

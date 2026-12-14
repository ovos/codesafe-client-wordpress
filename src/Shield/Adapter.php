<?php
declare(strict_types=1);

namespace Ovos\Codesafe\Shield;

use CurlHandle;
use LengthException;
use Ovos\Codesafe\Config;
use Ovos\Codesafe\Entries;
use Ovos\Codesafe\Guard;
use Ovos\Codesafe\Legacy;
use Ovos\Codesafe\Plugin;
use Ovos\Codesafe\Redactor;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Settings;
use Ovos\Codesafe\Spool;
use Ovos\Codesafe\Shield\Armed;
use Ovos\Codesafe\Shield\Consent;
use Ovos\Codesafe\Shield\Facts;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Platform;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Codesafe\Shield\Witness;
use Ovos\Codesafe\Shield\Wordpress;
use ReflectionClass;
use ReflectionFunction;
use ReflectionMethod;
use ReflectionParameter;
use RuntimeException;
use Throwable;
use WeakMap;
use WP_Application_Passwords;
use WP_Error;
use WP_HTTP_Proxy;
use WP_REST_Request;
use WP_REST_Response;
use WP_Session_Tokens;
use WP_User;

use function __;
use function _n;
use function add_action;
use function add_filter;
use function add_query_arg;
use function admin_url;
use function apcu_delete;
use function apcu_fetch;
use function apcu_store;
use function apply_filters;
use function array_column;
use function array_diff;
use function array_diff_key;
use function array_filter;
use function array_flip;
use function array_key_exists;
use function array_keys;
use function array_map;
use function array_slice;
use function array_sum;
use function array_unique;
use function array_values;
use function basename;
use function bin2hex;
use function call_user_func;
use function ceil;
use function check_admin_referer;
use function class_exists;
use function constant;
use function content_url;
use function count;
use function ctype_digit;
use function curl_getinfo;
use function current_user_can;
use function define;
use function defined;
use function delete_transient;
use function did_action;
use function dirname;
use function esc_attr;
use function esc_html;
use function esc_html__;
use function esc_url;
use function explode;
use function fclose;
use function file_get_contents;
use function file_put_contents;
use function fopen;
use function function_exists;
use function get_current_blog_id;
use function get_current_user_id;
use function get_option;
use function get_site_by_path;
use function get_site_option;
use function get_transient;
use function get_user_by;
use function get_userdata;
use function has_filter;
use function hash;
use function hash_equals;
use function header;
use function header_remove;
use function headers_sent;
use function home_url;
use function html_entity_decode;
use function htmlspecialchars;
use function htmlspecialchars_decode;
use function implode;
use function in_array;
use function ini_get;
use function intdiv;
use function interface_exists;
use function is_admin;
use function is_array;
use function is_callable;
use function is_dir;
use function is_email;
use function is_file;
use function is_int;
use function is_link;
use function is_main_network;
use function is_main_site;
use function is_multisite;
use function is_numeric;
use function is_object;
use function is_scalar;
use function is_ssl;
use function is_string;
use function is_user_logged_in;
use function is_wp_error;
use function is_writable;
use function json_decode;
use function ltrim;
use function max;
use function maybe_unserialize;
use function mb_strlen;
use function mb_substr;
use function md5;
use function method_exists;
use function mkdir;
use function parse_str;
use function parse_url;
use function posix_geteuid;
use function posix_getpwuid;
use function preg_match;
use function preg_replace;
use function property_exists;
use function random_bytes;
use function rawurlencode;
use function realpath;
use function register_shutdown_function;
use function remove_action;
use function rest_get_url_prefix;
use function restore_current_blog;
use function rtrim;
use function sanitize_text_field;
use function set_transient;
use function setcookie;
use function site_url;
use function sprintf;
use function stat;
use function status_header;
use function str_contains;
use function str_ends_with;
use function str_replace;
use function str_starts_with;
use function strlen;
use function strpos;
use function strtolower;
use function strtoupper;
use function strtr;
use function substr;
use function switch_to_blog;
use function sys_get_temp_dir;
use function time;
use function translate_user_role;
use function trim;
use function uasort;
use function unserialize;
use function update_option;
use function update_site_option;
use function user_can;
use function var_export;
use function wp_cache_get;
use function wp_check_password;
use function wp_create_nonce;
use function wp_date;
use function wp_die;
use function wp_doing_ajax;
use function wp_doing_cron;
use function wp_get_current_user;
use function wp_get_nocache_headers;
use function wp_get_referer;
use function wp_get_upload_dir;
use function wp_is_application_passwords_available;
use function wp_is_application_passwords_available_for_user;
use function wp_is_serving_rest_request;
use function wp_kses_normalize_entities;
use function wp_kses_post;
use function wp_load_alloptions;
use function wp_remote_get;
use function wp_remote_retrieve_body;
use function wp_remote_retrieve_headers;
use function wp_remote_retrieve_response_code;
use function wp_roles;
use function wp_safe_redirect;
use function wp_salt;
use function wp_unslash;
use function wp_using_ext_object_cache;
use function wp_validate_auth_cookie;
use function wp_verify_nonce;

use const ABSPATH;
use const ARRAY_FILTER_USE_BOTH;
use const DIRECTORY_SEPARATOR;
use const ENT_HTML5;
use const ENT_QUOTES;
use const ENT_SUBSTITUTE;
use const LOGGED_IN_COOKIE;
use const PHP_INT_MAX;
use const PHP_INT_MIN;
use const PHP_SAPI;
use const PHP_URL_PATH;
use const PHP_URL_QUERY;
use const WP_CONTENT_DIR;
use const WPINC;

// the kernel is one vendored multi-class file (ovos/console client-php/Shield.php,
// byte-identical here as Kernel.php); a plain class binds at compile time, so
// the guard sits at the include, never inside the file
try
{
	// an upgrade copies the plugin file by file, and an uninstall or update removes the folder under a running request: a
	// require of a file not there is a fatal no catch stops, so each is included: one gone after its is_file() costs a warning, never the request
	if(class_exists(Kernel::class, false) === false && is_file(__DIR__ . DIRECTORY_SEPARATOR . 'Kernel.php'))
	{
		include_once __DIR__ . DIRECTORY_SEPARATOR . 'Kernel.php';
	}
	// WordPress's kernel module (Wordpress.php, byte-identical as client-php/Shield/Wordpress.php),
	// right after the kernel and by path: autoloaded first, it would not find the kernel's Platform;
	// another plugin's kernel older than Platform (php-library up to v8.5.46) takes no module at all
	if(class_exists(Wordpress::class, false) === false && interface_exists(Platform::class, false) && is_file(__DIR__ . DIRECTORY_SEPARATOR . 'Wordpress.php'))
	{
		include_once __DIR__ . DIRECTORY_SEPARATOR . 'Wordpress.php';
	}
}
catch(Throwable)
{
	// a half-copied file, or the module before its kernel: no kernel is built, every hook fails open
}

/**
 * The Shield in WordPress — the adapter around the console's request-side
 * kernel (Kernel.php beside this file). The kernel pulls this site's LIVE
 * exploit rules from the console the plugin already reports to (the request
 * shapes of the CVEs the software inventory matched), judges every request
 * against them before WordPress runs, and reports a match as a security
 * event; this class reads the site owner's consent, names the store, hands
 * the match to the Sender and turns a `block` into WordPress's own 403.
 *
 * Consent is two settings, on by default, read per request and never cached
 * in the ruleset — switching one off stops the next request, not the next
 * pull: `shield_detect` (pull and OBSERVE, report matches, block nothing; off
 * with CODESAFE_SHIELD_DETECT false) and `shield_enforce` (403 on a rule set
 * to BLOCK, inert without detection; off with CODESAFE_SHIELD_ENFORCE
 * false). `CODESAFE_SHIELD_KILL`
 * is a constant only: off entirely, no network — the switch for a host that
 * must never call home. Four gates stand before any request is refused: the
 * console's per-project switch, the rule's `block` mode, and these two.
 *
 * Hooked at `plugins_loaded`, its first priority — every plugin has loaded,
 * nothing of the application has run (an mu-plugin fires earlier but a
 * normal plugin is not loaded yet when it does). The store is APCu plus a
 * ruleset file under `WP_CONTENT_DIR/ovos-codesafe/` (or CODESAFE_STORE_DIR)
 * whose name the consent draws, beside files that each begin with a PHP exit,
 * behind a deny .htaccess and an index.php; a host without APCu runs on the
 * file alone. On a multisite network the main site alone drives it. The pull
 * rides a shutdown function: one cache read per request, a conditional GET
 * only when the kernel's five-minute interval is due.
 *
 * Who the request is, is asked as WordPress will answer it (caller()). At
 * plugins_loaded a REST request is not authenticated yet: an application
 * password in Basic credentials is checked here, read-only, and is its
 * user; a login cookie without a valid wp_rest nonce is no one, as
 * WordPress runs it. A caller WordPress tells only later — a REST request
 * with a token another plugin reads, every XML-RPC call — is unknown to the
 * kernel. But code outside a handler, every plugin's init hook, runs before
 * WordPress settles that caller, as the user WordPress holds at
 * plugins_loaded (standing()): a REST or XML-RPC request stands as that
 * user, and a rule that names no REST or XML-RPC handler is judged as it
 * too, here (Kernel::callerOf()) — no one for an XML-RPC call, an
 * application password or a token WordPress has not checked. A rule on a
 * handler that cannot be answered yet is judged again, counted and
 * reported where WordPress has settled the user (judgeRequest()): held,
 * never refused, and never counted as signed in on a guess.
 *
 * Every REST handler WordPress dispatches — the request's own, each item of
 * a batch, an internal dispatch — is judged again where WordPress hands it
 * over (rest_request_before_callbacks, judgeRoute()), on the route its REST
 * server matched, by the vpatches with a `rest` condition: no spelling of
 * the URL reaches a handler past them, save where WordPress matches a
 * route's own pattern character — a route registered as `/gx/v1.0/save`
 * also runs for `/gx/v1x0/save`, which a `rest` value compared as written
 * does not name. A rule naming a REST route by its path or by a
 * `rest_route` field keeps the URL reading alone. One request is counted,
 * reported and tallied once for each rule and outcome, whichever layer
 * found it.
 *
 * Fails open on everything: the shield may never be why a page does not
 * load. Beside another plugin's copy of the kernel too old for this class
 * (tooOld()), loaded first, nothing is judged, pulled or counted, and the
 * settings line says so.
 *
 * The optional layer BEFORE this one (Prepend, ovos/console docs/plans/
 * shield-prepend.md): an operator may point PHP's auto_prepend_file at the
 * stub in the store directory, and anonymous requests are then judged
 * before WordPress exists — direct hits on plugin files included. This
 * adapter keeps that layer fed (the consent file and the stub, synced on
 * every request), reports what it stashed instead of judging twice, and
 * drains the blocks it queued.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
final class Adapter
{
	/**
	 * plugins_loaded: the first callback, before any plugin's own, whatever its priority — a hole on that hook runs only
	 * after the request was judged
	 */
	public const HOOK_PRIORITY = PHP_INT_MIN;
	
	/** the action WordPress fires before curl sends a request: curl's handle, the request's arguments, its URL */
	public const CURL_SENDS = 'http_api_curl';
	
	/** the argument the pull's own request carries, so its handle is told from any other request's */
	public const PULL_MARK = 'ovos_codesafe_pull';
	
	/** the hooks whose callbacks are handed curl's handle or the request's options: one of them can name a proxy */
	public const HANDLE_HOOKS = [
		'http_api_curl', 'requests-curl.before_request', 'requests-curl.before_send', 'requests-requests.before_request',
	];
	
	/** rest_authentication_errors: the last callback, once every authentication method has read its credentials */
	public const AUTHENTICATED_PRIORITY = PHP_INT_MAX;
	
	/** rest_request_before_callbacks: the first callback, before any other plugin's hears of the handler (judgeRoute()) */
	public const ROUTE_PRIORITY = PHP_INT_MIN;
	
	/** rest_request_before_callbacks: the last callback, where a refusal a later one replaced comes back (holdRoute()) */
	public const ROUTE_HOLD_PRIORITY = PHP_INT_MAX;
	
	/** rest_post_dispatch: before WordPress's rest_send_allow_header() at 10, which calls the matched route's permission callbacks (closeRoute()) */
	public const ROUTE_CLOSE_PRIORITY = 9;
	
	/** the REST error code a refused handler answers with */
	public const ROUTE_ERROR = 'ovos_codesafe_shield';
	
	public const DIR = 'ovos-codesafe';
	
	/** the system temp dir's folder the ruleset falls back to without a store directory or a consent (tempFile()) */
	public const TEMP_DIR = 'ovos-codesafe-shield';
	
	/** the store directory under the plugin's first name, ovos-console */
	public const LEGACY_DIR = 'ovos-console';
	
	public const FILE = Prepend::RULES;
	
	public const HEADER_RULE = 'X-Shield-Rule';
	
	/** admin-post's action that stops the rule of an offer blocking on this site (confirmOffer(), Kernel::stepBack()) */
	public const ACTION_STEP_BACK = 'ovos_codesafe_shield_step_back';
	
	/** admin-post's action that drops an offer (confirmOffer(), Kernel::dismiss()) */
	public const ACTION_DISMISS = 'ovos_codesafe_shield_dismiss';
	
	/**
	 * the name of an offer's nonce field: never core's `_wpnonce`, whose id
	 * core's own scripts look up on the page (user-profile.js reads
	 * `#_wpnonce` for Log Out Everywhere)
	 */
	public const NONCE = 'ovos_codesafe_shield_nonce';
	
	/** the transient, by user id, that keeps what that user's last press of an offer's button did (answered(), outcome()) */
	public const OUTCOME = 'ovos_codesafe_shield_outcome_';
	
	/** the seconds an outcome waits for the page after the press */
	public const OUTCOME_LIFE = 60;
	
	/**
	 * the query field the press's way back carries, `1`: the page after a press reads the outcome (outcome()), no other page
	 * asks for it. It says only that one may wait, never which
	 */
	public const ANSWERED = 'ovos-codesafe-answered';
	
	/** what a user must hold to answer an offer on a single site (answerCapability()) */
	public const ANSWER_CAPABILITY = 'activate_plugins';
	
	/** what a user must hold to answer an offer on a network, where one record judges every site */
	public const ANSWER_NETWORK_CAPABILITY = 'manage_network_plugins';
	
	/** what the user of a proven browser session must hold for the session to be vouched for (vouchFor()) */
	public const VOUCH_CAPABILITY = 'edit_posts';
	
	/** the most browser sessions of one user vouched for at once: another one's vouch withdraws the oldest (vouchFor()) */
	public const SESSIONS_PER_USER = 3;
	
	/**
	 * The transient, by session key, that keeps when the store did not take
	 * that session's vouch (Store::vouchFailed()) where no APCu keeps it past
	 * the request: not asked again for Ruleset::VOUCH_AGAIN (vouchFor())
	 */
	public const VOUCH_FAILED = 'ovos_codesafe_shield_vouch_failed_';
	
	/**
	 * What confirmOffer() answers and the next admin page tells: stopped,
	 * stopped at this stage alone (OUTCOME_STEPPED_HERE), dismissed, no
	 * longer offered, refused, and a step back the browser did not say a
	 * person pressed. A request that is no button's form at all is
	 * `ignored`, which is kept for no one
	 */
	public const OFFER_OUTCOMES = [
		'stepped',
		self::OUTCOME_STEPPED_HERE,
		'dismissed',
		'gone',
		'refused',
		'foreign',
		'unpressed',
		'held',
		'unable',
		'off',
	];
	
	/**
	 * confirmOffer(): the block is stopped in this stage's record, which the
	 * layers before WordPress do not read now (stopsHereAlone()): they may
	 * still refuse the request
	 */
	public const OUTCOME_STEPPED_HERE = 'stepped_here';
	
	/** the characters of a refused path, of the page it was sent from, or of a user's display name, an offer's row shows; the kernel keeps more */
	public const OFFER_PATH_SHOWN = 120;
	
	/**
	 * the bidi controls a display name may hold, left out of a row's name
	 * once its entities are read (unturned()): the embeddings and overrides
	 * U+202A–202E, the isolates U+2066–2069 and the marks U+200E, U+200F,
	 * U+061C — as characters, in a name made valid UTF-8 first: bytes left
	 * out of a broken one could close up into a control
	 */
	public const BIDI = '~[\x{202A}-\x{202E}\x{2066}-\x{2069}\x{200E}\x{200F}\x{061C}]~u';
	
	/**
	 * The site option — the network's on a network — that names the user of
	 * each browser session the adapter vouched for (rememberSession()):
	 * session key => that user's id, the session's verifier as WordPress keys
	 * its sessions, and until when. Never the session's token
	 */
	public const SESSIONS = 'ovos_codesafe_shield_sessions';
	
	/**
	 * The site option — the network's on a network — that keeps each block
	 * an administrator stopped here (confirmOffer()) beside the record: rule
	 * id => the decision's second it was stopped under. The status line
	 * reads it to say when such a block refuses again under that very
	 * decision, its step back gone: ended Ruleset::STEP_LIFE after it was
	 * written, or with a record that was replaced (storeLine())
	 */
	public const STEPPED = 'ovos_codesafe_shield_stepped';
	
	/**
	 * The site option — the network's on a network — naming the plugin
	 * version whose pull codesafe last answered (tick()): until this
	 * version's first answered pull, the end of every request forces one
	 * (pullOwed()). Autoloaded on a single site: every request's tick reads
	 * it. Kept in APCu under the same name too (notePulled())
	 */
	public const PULLED = 'ovos_codesafe_shield_pulled';
	
	/**
	 * The option, each site's own and autoloaded, naming the stub PHP
	 * prepended to one of its requests (noteStub()): the uninstall keeps that
	 * stub where wp-admin's own requests do not show the line
	 * (Lifecycle::stubNamed())
	 */
	public const STUB_SEEN = 'ovos_codesafe_shield_stub';
	
	/**
	 * The site option — the network's on a network — that keeps what the
	 * last check of the store over HTTP found (checkExposure()): `at`, and
	 * `exposed`, the store's files the web server handed out with their bytes
	 */
	public const EXPOSED = 'ovos_codesafe_shield_exposed';
	
	/** seconds between two checks of the store over HTTP */
	public const EXPOSURE_EVERY = 86400;
	
	/**
	 * The site option — the network's on a network — that keeps what the
	 * last pull's write found of the ruleset file the layers before WordPress
	 * read (noteWrite()): storeState()'s `state`, `dir` and `file`
	 */
	public const STORE_NOTED = 'ovos_codesafe_shield_store';
	
	/** storeState(): no store directory at all — none could be made — so no layer before WordPress runs */
	public const STORE_MISSING = 'missing';
	
	/**
	 * storeState(): the store directory cannot be written, or the ruleset's
	 * file refused the last pull's record — the layers before WordPress judge
	 * by what they read there last
	 */
	public const STORE_FROZEN = 'frozen';
	
	/**
	 * storeState(): as STORE_FROZEN, and the ruleset's file cannot be read
	 * or is not there — the layers before WordPress judge nothing
	 */
	public const STORE_UNREADABLE = 'unreadable';
	
	/** the states of storeState() in which a layer before WordPress runs on rules other than this stage's */
	public const STORE_STUCK = [self::STORE_FROZEN, self::STORE_UNREADABLE];
	
	/** the Site Health test of the store (healthTests()) */
	public const HEALTH_TEST = 'ovos_codesafe_shield_health';
	
	/**
	 * Seconds between two pages' drains of the reports queued before
	 * WordPress (drain()): beside a stream of refusals one page in this time
	 * hands a batch on, not every page, and a page within it pays one stat.
	 * With a batch of Sender::MAX_BATCH a drain each second keeps up with
	 * that many refusals a second; a report waits about this long before a
	 * page hands it on
	 */
	public const DRAIN_EVERY = 1;
	
	/** the deny .htaccess a store directory is made with (made()): the uninstall removes it only while it holds this */
	public const STORE_HTACCESS = "# ovos codesafe: the shield's rule cache is read by PHP alone\nRequire all denied\n";
	
	/** the index.php a store directory is made with (made()): the uninstall removes it only while it holds this */
	public const STORE_INDEX = "<?php\n// silence is golden\n";
	
	/**
	 * the kinds a pull names (Kernel::KINDS) for the record to hold what this
	 * version reads: a machine block's trial and the sign-in forms' fields.
	 * A kernel loaded before an update names fewer (pullsOwnKinds())
	 */
	public const PULL_KINDS = ['trial'];
	
	/** the entries the admin notice shows before it points at the settings page (offerRows()) */
	public const OFFER_ROWS_SHOWN = 3;
	
	/**
	 * The rollup field prefix of each outcome the kernel store counts: the
	 * verdicts, then a vpatch's evidence (Kernel::tallied()). Closed: an
	 * outcome it does not name is not sent, and one the kernel does not count
	 * sends nothing
	 */
	public const HIT_FIELDS = [
		'so:' => 'observe',
		'sb:' => 'block',
		'se:' => 'entry',
		'sm:' => 'match',
		'sa:' => 'authed',
		'sp:' => 'spared',
		'su:' => 'unread',
	];
	
	/** what checking an application password needs of WordPress — all of it loaded by plugins_loaded */
	protected const APPLICATION_PASSWORD_FUNCTIONS = ['wp_is_application_passwords_available',
		'wp_is_application_passwords_available_for_user', 'get_user_by', 'is_email'];
	
	/** the pluggable functions WordPress's check of its login cookie runs (wp_validate_logged_in_cookie()) */
	protected const LOGIN_COOKIE_FUNCTIONS = ['wp_validate_auth_cookie', 'wp_parse_auth_cookie', 'get_user_by', 'wp_hash', 'wp_salt'];
	
	protected ?Kernel $kernel = null;
	
	protected ?string $prefix = null;
	
	/**
	 * The request held until WordPress has settled its caller: what it was
	 * judged on, whether it is an XML-RPC call, the verdict that waits — null
	 * for a request an earlier layer judged, which waits for its tally alone
	 * (judgeRequest(), tallyRequest()) — and whom code outside a handler runs
	 * as, kept as plugins_loaded read it (standing())
	 *
	 * @var ?array{request: array{0: array, 1: array, 2: array, 3: array, 4: array, 5?: array}, ip: string, restPrefix: string, xmlrpc: bool, verdict: ?Verdict, standing: ?array}
	 */
	protected ?array $held = null;
	
	/**
	 * The vouch vouchFor() found due, written at the end of the request
	 * (settleVouch()): the session's token and key, when, whose, and the
	 * session's own token as WordPress keys it
	 *
	 * @var ?array{0: string, 1: string, 2: int, 3: int, 4: string}
	 */
	protected ?array $vouchDue = null;
	
	/**
	 * The request as plugins_loaded read it, for the REST handlers judged
	 * later (judgeRoute()): WordPress slashes the superglobals after it
	 *
	 * @var ?array{request: array{0: array, 1: array, 2: array, 3: array, 4: array, 5?: array}, ip: string, restPrefix: string, standing: ?array}
	 */
	protected ?array $snapshot = null;
	
	/** the request as its REST handlers are judged, read again whenever WordPress's current user changes (routeFacts()) */
	protected ?Facts $outer = null;
	
	/** the current user $outer was read for: signed in or not, and their id */
	protected string $outerCaller = '';
	
	/** @var array<string, true> what this request counted and reported, by `<rule id>:<outcome>`: once each (ledgered()) */
	protected array $ledger = [];
	
	/** @var array<int, list<string>> the evidence this request's tallies counted, by rule id: once each (tallied()) */
	protected array $tallies = [];
	
	/** @var list<Facts> REST handlers dispatched while the request was held, tallied after its own tally (tallyWaiting()) */
	protected array $waiting = [];
	
	/** the refusals of this request's REST handlers and their rules, by their WP_REST_Request (holdRoute(), closeRoute()) */
	protected ?WeakMap $refusals = null;
	
	/** the layer whose reports the kernel sends now, said in each (`route` at a REST handler); null for none */
	protected ?string $layer = null;
	
	/** the Sender's per-event context of the reports the kernel sends now (reportAs()): the user they were judged for; [] for none */
	protected array $judgedFor = [];
	
	/**
	 * The request for the caller WordPress settled, while its answer may
	 * carry the decoy's header (baitLine()); null before, and for a refusal
	 */
	protected ?Facts $settled = null;
	
	/** the decoy's header line this answer carries (setBait()); null for none */
	protected ?string $bait = null;
	
	/**
	 * WordPress's witnesses of the request this process serves, where the
	 * kernel armed it (armFor()); null for none. Kept for the process: a
	 * request read a second time is watched once
	 */
	protected ?Witness $witness = null;
	
	/** what a press of an offer's button was refused for (confirmOffer()): the row's reason for `held`, the capability for `unable` */
	protected string $refusedFor = '';
	
	/** @var array<string, true> the store directories this request has made sure of */
	protected static array $made = [];
	
	/** @var array<string, string> what tooOld() answered, by the kernel classes it was asked about: read once a request */
	protected static array $older = [];
	
	/** @var array<string, bool> what standsReady() answered, by the classes it was asked about: read once a request */
	protected static array $stands = [];
	
	/** @var array<string, bool> what sessionReady() answered, by the class it was asked about: read once a request */
	protected static array $sessions = [];
	
	/**
	 * @var ?array{0: ?bool} what the lists of active plugins this request
	 * loaded said of this plugin (activeInCache()), read once a request:
	 * a persistent object cache asked for its own copy may keep that copy in
	 * the request's place
	 */
	protected static ?array $loaded = null;
	
	/**
	 * What hears the software version the pull's answer carries
	 * (X-Codesafe-Software) — the inventory's nudge; null = nothing listens
	 *
	 * @var callable(string): mixed|null
	 */
	protected $software = null;
	
	/**
	 * The routes a queued report may name (drained()): the ones the layer
	 * before WordPress names (PrependQueue::ROUTES, ROUTE_ADMIN,
	 * ROUTE_UNMATCHED). Tests\Prepend holds both equal
	 */
	public const QUEUED_ROUTES = ['/xmlrpc', '/login', '/cron', '/admin/ajax', '/admin', '__unmatched'];
	
	/** $kernel stands in for the one kernel() builds from the configuration */
	public function __construct(
		protected Config $config,
		protected Sender $sender,
		?Kernel $kernel = null,
	)
	{
		$this->kernel = $kernel;
	}
	
	public function register(): void
	{
		// the must-use stage leaves to this adapter what it may: told here that one will judge it (Prepend::orphan()); an older stage
		// loaded before an update has no such constant and leaves nothing
		if(self::prependHas('ADAPTER') && defined(Prepend::ADAPTER) === false)
		{
			define(Prepend::ADAPTER, true);
		}
		add_action('plugins_loaded', self::behindGuard([$this, 'judge']), self::HOOK_PRIORITY);
		// every REST handler WordPress dispatches, on the route its server matched
		add_filter('rest_request_before_callbacks', self::behindGuard([$this, 'judgeRoute']), self::ROUTE_PRIORITY, 3);
		add_filter('rest_request_before_callbacks', self::behindGuard([$this, 'holdRoute']), self::ROUTE_HOLD_PRIORITY, 3);
		add_filter('rest_post_dispatch', self::behindGuard([$this, 'closeRoute']), self::ROUTE_CLOSE_PRIORITY, 3);
		register_shutdown_function(self::behindGuard([$this, 'tick']));
		// a refusal of a signed-in user's request, offered in the admin to those who may switch the plugin off (answerCapability());
		// admin-post fires these for a signed-in user only
		add_action('admin_notices', self::behindGuard([$this, 'offersNotice']));
		add_action('network_admin_notices', self::behindGuard([$this, 'offersNotice']));
		// the store's files a web server hands out, found by a WP-Cron run (checkExposure())
		add_action('admin_notices', self::behindGuard([self::class, 'exposureNotice']));
		add_action('network_admin_notices', self::behindGuard([self::class, 'exposureNotice']));
		// whether the layers before WordPress can read what this stage pulls, among Site Health's tests
		add_filter('site_status_tests', self::behindGuard([self::class, 'healthTests']));
		add_action('admin_post_' . self::ACTION_STEP_BACK, self::behindGuard([$this, 'handleStepBack']));
		add_action('admin_post_' . self::ACTION_DISMISS, self::behindGuard([$this, 'handleDismiss']));
		// the press's mark leaves the address bar as WordPress's own do
		add_filter('removable_query_args', self::behindGuard([self::class, 'removableArgs']));
		// a session signed out or destroyed, a user deleted, removed from the site or left without edit_posts by a role: no longer
		// vouched for (withdraw()); a capability taken by any other route is found at that user's next page (vouchFor())
		add_action('clear_auth_cookie', self::behindGuard([$this, 'signedOut']));
		add_action('updated_user_meta', self::behindGuard([$this, 'sessionsChanged']), 10, 3);
		add_action('deleted_user_meta', self::behindGuard([$this, 'sessionsChanged']), 10, 3);
		add_action('deleted_user', self::behindGuard([$this, 'userGone']));
		add_action('remove_user_from_blog', self::behindGuard([$this, 'userGone']));
		add_action('set_user_role', self::behindGuard([$this, 'roleChanged']));
		add_action('add_user_role', self::behindGuard([$this, 'roleChanged']));
		add_action('remove_user_role', self::behindGuard([$this, 'roleChanged']));
		// the decoy: a line of the robots answer, and a header that follows the answer's status behind every
		// other callback
		add_filter('robots_txt', self::behindGuard([$this, 'robotsLine']), PHP_INT_MAX);
		add_filter('status_header', self::behindGuard([$this, 'baitStatus']), PHP_INT_MAX, 2);
		add_filter('wp_redirect', self::behindGuard([$this, 'baitStatus']), PHP_INT_MAX, 2);
		add_action('set_logged_in_cookie', self::behindGuard([$this, 'baitSignedIn']));
	}
	
	/** the software version on the pull's answer goes to $hook — the inventory's nudge */
	public function onSoftware(
		callable $hook,
	): void
	{
		$this->software = $hook;
	}
	
	/** the plugin's master switch and transport, detection ticked, the kill constant not set */
	public function isEnabled(): bool
	{
		return $this->config->enabled()
			&& $this->config->url() !== ''
			&& $this->config->apiKey() !== ''
			&& $this->consent()->active();
	}
	
	/** the site owner's word, read now — never from the cached ruleset */
	public function consent(): Consent
	{
		return new Consent(
			$this->config->shieldDetect(),
			$this->config->shieldEnforce(),
			$this->config->shieldKill(),
		);
	}
	
	/** plugins_loaded: judge, count, report, tally the evidence — and refuse a block the WordPress way */
	public function judge(): void
	{
		try
		{
			if(PHP_SAPI === 'cli' || $this->isEnabled() === false)
			{
				return;
			}
			// the blocks the prepend layer refused since the last request, through the
			// Sender now — HERE, at plugins_loaded, because the Sender flushes its queue
			// at shutdown before this adapter's own tick runs, and a report handed over
			// in the tick would have been lost (the bed found exactly that, 2026-09-24)
			$this->drain();
			// another plugin's older kernel, loaded first, lacks what the rest reads: the request goes unjudged without a throw
			if(self::tooOld() !== '')
			{
				return;
			}
			// before the vouch below writes onto the record, which would give an older version's record a revision
			$this->forgetRolledBack();
			// asked first: it settles the current user, and with it $wp_rest_auth_cookie
			$signedIn = function_exists('is_user_logged_in') && is_user_logged_in();
			$restPrefix = self::restPrefix();
			// xmlrpc.php says so before it loads WordPress
			$xmlrpc = defined('XMLRPC_REQUEST') && constant('XMLRPC_REQUEST') === true;
			$rest = self::servesRest($_SERVER, $_GET, $_POST, $restPrefix);
			// plugins_loaded runs before wp_magic_quotes(): the superglobals are still unslashed
			$caller = self::caller($_SERVER, $_GET, $_POST, $signedIn, $rest, $xmlrpc);
			// a proven browser session of a user who writes on this site: a later refusal of its requests keeps an offer
			$this->vouchFor($caller, $_SERVER, $_COOKIE, $rest || $xmlrpc);
			// whom code outside a REST or XML-RPC handler runs as: the user WordPress holds now, until a handler signs one in
			$standing = $rest || $xmlrpc ? self::standing($signedIn) : null;
			// $_REQUEST as PHP built it: WordPress rebuilds it from the query and the form only after plugins_loaded
			$request = [$_SERVER, $_GET, $_POST, $_COOKIE, $_FILES, $_REQUEST];
			$ip = $this->sender->clientIp();
			// kept before an earlier layer's verdict is counted against it
			$this->remember($request, $ip, $restPrefix, $standing);
			// a layer before WordPress judged this request: its verdict stands only where it judged by the
			// rules this stage holds (earlyStands()); a store it cannot read anew leaves it on older ones
			$early = defined(Prepend::MARK) || defined(Prepend::JUDGED);
			$stands = $early && $this->earlyStands();
			// the prepend layer judged this request already: one verdict, one count —
			// this hook only lends it the Sender, with the request's full context;
			// claiming the stash tells the layer's shutdown that it need not queue it
			if($stands && defined(Prepend::MARK))
			{
				$this->sendClaimed();
				$this->tallyRequest($request, $caller, $ip, $restPrefix, $xmlrpc, $standing);
				
				return;
			}
			// the mu-plugin or the prepend judged it and passed it: judged again
			// here, a rate rule would count it twice — only its evidence is counted
			if($stands)
			{
				$this->tallyRequest($request, $caller, $ip, $restPrefix, $xmlrpc, $standing);
				
				return;
			}
			// judged again by this stage's newer rules: the layer's reports, of rules as they were, go nowhere
			if($early)
			{
				$this->dropClaimed();
			}
			$this->judgeRequest($request, $caller, $ip, $restPrefix, $xmlrpc, $standing);
		}
		catch(Throwable)
		{
			// fail open: served as if the shield were not there
		}
	}
	
	/**
	 * The reports the layers before WordPress queued, through the Sender
	 * (Prepend::drain()), by one page in DRAIN_EVERY seconds at most;
	 * $unattended, a run nobody waits for (cronDrain()), drains without the
	 * interval as a page PHP released does. Where the store cannot lock, only
	 * a WP-Cron run drains (cronRun()): its runs follow one another. Never
	 * throws: the request is judged whatever the drain did
	 */
	public function drain(
		bool $unattended = false,
	): void
	{
		try
		{
			$dir = self::storeDir();
			if($dir !== '')
			{
				$sender = $this->sender;
				// a Sender.php older than this file, met while an upgrade copies the files, drains all as it did
				$releasable = $unattended || method_exists(Sender::class, 'releasable') === false || Sender::releasable();
				// the spool asked only where reports wait, so no page without them loads its class; a Prepend.php older than this file takes a number
				$limit = static fn(): int => self::drainLimit($releasable, Spool::forSite() !== null);
				Prepend::drain($dir, static fn(string $kind, string $message, array $extra, array $context) => $sender->reportRefusal($kind, $message, $extra, self::drained($context)),
					defined(Prepend::class . '::PARTS') ? $limit : $limit(), $unattended ? 0 : self::DRAIN_EVERY, self::cronRun());
			}
		}
		catch(Throwable)
		{
			// the reports wait for the next request's drain
		}
	}
	
	/**
	 * Every report the slots hold, handed to $sender, which posts them at
	 * the end of this request: the deactivation's, before the slots are
	 * removed, so a version rolled back to, which reads none of them, loses
	 * none that the Sender can post or count. How many. Never throws
	 */
	public static function drainAll(
		string $dir,
		Sender $sender,
	): int
	{
		try
		{
			return Prepend::drain($dir, static fn(string $kind, string $message, array $extra, array $context) => $sender->reportRefusal($kind, $message, $extra, self::drained($context)));
		}
		catch(Throwable)
		{
			return 0;
		}
	}
	
	/**
	 * STUB_SEEN set once a site to PHP's auto_prepend_file where it names a
	 * stub of this plugin's, whether the Shield is on or off (Plugin calls it
	 * on every web request): the uninstall then keeps the stub, inert
	 * (Lifecycle::stubNamed()), where the line is set for the front end
	 * alone. Written where nothing is noted yet: any noted path keeps the
	 * stub, so a second pool that spells it otherwise writes nothing. A
	 * request without such a line asks nothing more; the option is
	 * autoloaded, so one with it costs no query once noted. Nothing on the
	 * command line, whose configuration is not the web server's. Never throws
	 */
	public static function noteStub(): void
	{
		try
		{
			$ini = PHP_SAPI !== 'cli' && function_exists('ini_get') ? trim((string)ini_get('auto_prepend_file')) : '';
			if($ini === '' || in_array(basename(str_replace('\\', '/', $ini)), Prepend::STUB_NAMES, true) === false
				|| trim((string)get_option(self::STUB_SEEN, '')) !== '')
			{
				return;
			}
			update_option(self::STUB_SEEN, $ini, true);
		}
		catch(Throwable)
		{
			// the uninstall reads PHP's configuration and the site's files all the same
		}
	}
	
	/**
	 * How many queued reports a page drains (Prepend::drain()): all of them
	 * where PHP releases the visitor before the Sender posts ($releasable,
	 * Sender::releasable()) and a spool keeps what one flush does not post
	 * ($spooled), else one batch (Sender::MAX_BATCH), so the visitor waits
	 * for one post, nothing drained is lost, and the next page drains the rest
	 */
	public static function drainLimit(
		bool $releasable,
		bool $spooled = true,
	): int
	{
		return $releasable && $spooled ? 0 : Sender::MAX_BATCH;
	}
	
	/**
	 * Whether the verdict a layer before WordPress reached for this request
	 * stands: it read this stage's own ruleset file, one record for both
	 * (Prepend::judgedBy()), or rules this stage holds none newer than
	 * (takesEarly()). Where its store cannot be written this stage keeps
	 * its record in the temp copy (file()) and pulls there, and the layer
	 * judges by what it read in the store last
	 */
	protected function earlyStands(): bool
	{
		$kernel = $this->kernel();
		// a Prepend.php older than this file, met while an update copies the files, may lack either: it tells no record
		if(self::prependHas('judgedBy') && Prepend::judgedBy($kernel->store()->file) !== null)
		{
			return true;
		}
		$early = self::prependHas('judgedRules') ? Prepend::judgedRules() : null;
		// this stage's record is read only where it can change the answer
		$own = $early === null ? null : $kernel->ruleset();
		
		return self::takesEarly($early, $own);
	}
	
	/**
	 * Pure: whether this stage takes the verdict of a layer that judged by
	 * $early, holding $own itself — yes where either is not known (a layer
	 * of an older build tells none; this stage has no record yet, and the
	 * layer's is the best the request has), where both hold the same rules
	 * (the door's digest), or where $own was pulled no later than $early;
	 * no where this stage pulled other rules since
	 */
	public static function takesEarly(
		?Ruleset $early,
		?Ruleset $own,
	): bool
	{
		if($early === null || $own === null)
		{
			return true;
		}
		
		return $own->digest === $early->digest || $own->fetchedAt <= $early->fetchedAt;
	}
	
	/** the stash of a layer before WordPress claimed and left unsent: its shutdown queues none of it */
	protected function dropClaimed(): void
	{
		// a Prepend.php older than this file, met while an update copies the files, has claim() alone
		method_exists(Prepend::class, 'claimAll') ? Prepend::claimAll() : Prepend::claim();
	}
	
	/**
	 * The reports the prepend layer stashed for this request (Prepend::claimAll()),
	 * each through the Sender with the request's full context, marked as the
	 * layer's; how many
	 */
	public function sendClaimed(): int
	{
		// the layer counted every rule its verdict holds: a REST handler judged later counts and reports none of them again
		$stashed = defined(Prepend::class . '::STASH') ? ($GLOBALS[Prepend::STASH]['verdict'] ?? null) : null;
		if($stashed instanceof Verdict)
		{
			$this->ledgered($stashed);
		}
		// a Prepend.php older than this file, met while an upgrade copies the files, has claim() alone
		$claimed = method_exists(Prepend::class, 'claimAll') ? Prepend::claimAll() : Prepend::claim();
		$sent = 0;
		foreach(self::claimed($claimed) as $report)
		{
			$extra = $report[2];
			$extra['layer'] = 'prepend';
			$this->sender->reportRefusal($report[0], $report[1], $extra);
			// a stash without its verdict still names each report's rule and kind
			$outcome = match($report[0])
			{
				Verdict::KIND_BLOCK => Verdict::BLOCK,
				Verdict::KIND_OBSERVE => Verdict::OBSERVE,
				default => null,
			};
			if($outcome !== null && is_int($extra['rule'] ?? null))
			{
				$this->ledger[$extra['rule'] . ':' . $outcome] = true;
			}
			$sent++;
		}
		
		return $sent;
	}
	
	/**
	 * Pure: what the prepend layer's claim answered, as a list of reports —
	 * claimAll()'s list, or the one report, or null, of an older claim();
	 * anything that is no report is left out
	 *
	 * @return list<array{0: string, 1: string, 2: array}>
	 */
	public static function claimed(
		mixed $claimed,
	): array
	{
		if(is_array($claimed) === false)
		{
			return [];
		}
		// one report starts with its kind, a string; a list starts with a report
		$reports = is_string($claimed[0] ?? null) ? [$claimed] : $claimed;
		$kept = [];
		foreach($reports as $report)
		{
			if(is_array($report) && is_string($report[0] ?? null) && is_string($report[1] ?? null))
			{
				$kept[] = [$report[0], $report[1], is_array($report[2] ?? null) ? $report[2] : []];
			}
		}
		
		return $kept;
	}
	
	/**
	 * One request judged — counted, reported, a block refused — for the
	 * caller WordPress runs it as. A REST or XML-RPC request also stands as
	 * the caller WordPress holds at plugins_loaded ($standing, standing()):
	 * code outside a handler — every plugin's init hook — runs as that one,
	 * and the kernel judges each rule that names no handler as it too
	 * (Kernel::callerOf()). A caller WordPress tells only later (caller()
	 * `known` false) is refused here by a rule that holds for anyone or for
	 * the standing caller, and that refusal counts no one signed in:
	 * WordPress has signed no one in yet and never reads the credentials. Any
	 * other verdict on it is held: settled where WordPress has settled the
	 * user (judgeAgain(): the last rest_authentication_errors callback for
	 * REST; for XML-RPC set_current_user after a method's login, xmlrpc_call
	 * for a method that signs no one in, and a plugin's own method as it is
	 * called, guarded()), else on WordPress's shutdown (settleHeld()). The
	 * verdict, null while held; null and nothing judged beside a kernel too
	 * old for this adapter (tooOld())
	 *
	 * @param array{0: array<string, mixed>, 1: array<string, mixed>, 2: array<string, mixed>, 3: array<string, mixed>, 4: array<string, mixed>} $request
	 *     the server parameters, the query, the form, the cookies and the uploads
	 * @param array{authed: bool, user: string, can: ?Closure(string): bool, nonce: ?Closure(string, string): bool, known?: bool} $caller
	 * @param ?array{authed: bool, can: Closure(string): ?bool, nonce: ?Closure(string, string): bool} $standing whom code outside a handler
	 *     runs as (standing()); null where that is the caller itself
	 */
	public function judgeRequest(
		array $request,
		array $caller,
		string $ip,
		string $restPrefix,
		bool $xmlrpc = false,
		?array $standing = null,
	): ?Verdict
	{
		if(self::tooOld() !== '')
		{
			return null;
		}
		$this->remember($request, $ip, $restPrefix, $standing);
		// a refusal keeps an offer for the browser session that sent it (who())
		$facts = self::facts($request[0], $request[1], $request[2], $request[3], $request[4], $caller, $ip, $restPrefix, $request[5] ?? null, $standing,
			$this->offerWho($request[0], $request[3]));
		$verdict = $this->kernel()->judge($facts, $this->consent());
		if(($caller['known'] ?? true) === false)
		{
			if($verdict->isBlock() === false)
			{
				$this->hold($request, $ip, $restPrefix, $xmlrpc, $verdict, $standing);
				
				return null;
			}
			// the kernel tallies an unknown caller's match as signed in: one junk token would then hold every rule it matches
			$facts = self::facts($request[0], $request[1], $request[2], $request[3], $request[4], self::anonymous(), $ip, $restPrefix, $request[5] ?? null, $standing);
		}
		$this->settle($facts, $verdict);
		
		return $verdict;
	}
	
	/**
	 * The held request settled, once, for the caller WordPress has settled
	 * by now — $caller when given, else the current user (resolve()) — and
	 * refused as any verdict. A REST request stays held while WordPress is
	 * not serving REST: the filter applied anywhere else meets a user the
	 * token has not signed in yet. A filter's value goes back unchanged;
	 * never throws
	 *
	 * @param ?array{authed: bool, user: string, can: ?Closure(string): bool, nonce: ?Closure(string, string): bool, known?: bool} $caller
	 */
	public function judgeAgain(
		mixed $result = null,
		?array $caller = null,
	): mixed
	{
		try
		{
			$held = $this->held;
			if($held !== null && ($caller !== null || $held['xmlrpc'] || self::servingRest()))
			{
				$this->resolve($caller, true);
			}
		}
		catch(Throwable)
		{
			// fail open: served as if the shield were not there
		}
		
		return $result;
	}
	
	/**
	 * The evidence of a request an earlier layer judged — the vpatches it
	 * reached and the counting's heartbeat (Kernel::tally()) — for the caller
	 * WordPress runs it as, which the layer before WordPress could not tell;
	 * an unknown caller's is held until WordPress has settled the user
	 * (resolve()). Judged nothing, counted nothing else, and nothing at all
	 * beside a kernel too old for this adapter (tooOld()); never throws
	 *
	 * @param array{0: array<string, mixed>, 1: array<string, mixed>, 2: array<string, mixed>, 3: array<string, mixed>, 4: array<string, mixed>} $request
	 * @param array{authed: bool, user: string, can: ?Closure(string): bool, nonce: ?Closure(string, string): bool, known?: bool} $caller
	 * @param ?array{authed: bool, can: Closure(string): ?bool, nonce: ?Closure(string, string): bool} $standing whom code outside a handler
	 *     runs as (standing()); null where that is the caller itself
	 */
	public function tallyRequest(
		array $request,
		array $caller,
		string $ip,
		string $restPrefix,
		bool $xmlrpc = false,
		?array $standing = null,
	): void
	{
		$refusal = null;
		try
		{
			if(self::tooOld() !== '')
			{
				return;
			}
			$this->remember($request, $ip, $restPrefix, $standing);
			if(($caller['known'] ?? true) === false)
			{
				$this->hold($request, $ip, $restPrefix, $xmlrpc, null, $standing);
				
				return;
			}
			$facts = self::facts(
				$request[0],
				$request[1],
				$request[2],
				$request[3],
				$request[4],
				$caller,
				$ip,
				$restPrefix,
				$request[5] ?? null,
				$standing,
			);
			$this->tallied($this->kernel()->tally($facts, $this->consent()));
			$this->baitFor($facts);
			$refusal = $this->armFor($facts);
		}
		catch(Throwable)
		{
			// a lost count never breaks the host site
		}
		// outside the try: what ends the request is not a failure to swallow
		$this->refuseHeld($refusal);
	}
	
	/**
	 * The request as plugins_loaded read it, kept for the REST handlers it
	 * dispatches (judgeRoute()): WordPress slashes the superglobals after
	 * that hook, and its $_REQUEST is rebuilt. Another request read by the
	 * same adapter starts its own count, reports and tallies
	 *
	 * @param array{0: array<string, mixed>, 1: array<string, mixed>, 2: array<string, mixed>, 3: array<string, mixed>, 4: array<string, mixed>, 5?: array<string, mixed>} $request
	 * @param ?array{authed: bool, can: Closure(string): ?bool, nonce: ?Closure(string, string): bool} $standing whom code outside a handler runs as
	 */
	protected function remember(
		array $request,
		string $ip,
		string $restPrefix,
		?array $standing = null,
	): void
	{
		$snapshot = ['request' => $request, 'ip' => $ip, 'restPrefix' => $restPrefix, 'standing' => $standing];
		if($this->snapshot === $snapshot)
		{
			return;
		}
		$this->snapshot = $snapshot;
		$this->outer = null;
		$this->ledger = [];
		$this->tallies = [];
		$this->waiting = [];
		$this->refusals = null;
		$this->settled = null;
		$this->bait = null;
	}
	
	/** WordPress's shutdown: a held request nobody settled is settled for the caller WordPress ran it as, too late to refuse */
	public function settleHeld(): void
	{
		try
		{
			if($this->held !== null)
			{
				$this->resolve(null, false);
			}
		}
		catch(Throwable)
		{
			// never break the host site
		}
	}
	
	/**
	 * The request kept for the hook where WordPress settles its caller, and
	 * for WordPress's shutdown should that hook never fire. An XML-RPC call is
	 * settled at the first of: a method's login signing a user in
	 * (set_current_user, judgeSignedIn()), xmlrpc_call, which the methods that
	 * sign no one in fire first, and a plugin's own method as it is called
	 * (guardMethods()), while a rule waits on who calls
	 *
	 * @param array{0: array<string, mixed>, 1: array<string, mixed>, 2: array<string, mixed>, 3: array<string, mixed>, 4: array<string, mixed>} $request
	 * @param ?array{authed: bool, can: Closure(string): ?bool, nonce: ?Closure(string, string): bool} $standing whom code outside a handler runs as
	 */
	protected function hold(
		array $request,
		string $ip,
		string $restPrefix,
		bool $xmlrpc,
		?Verdict $verdict,
		?array $standing = null,
	): void
	{
		$this->held = ['request' => $request, 'ip' => $ip, 'restPrefix' => $restPrefix, 'xmlrpc' => $xmlrpc, 'verdict' => $verdict, 'standing' => $standing];
		if(function_exists('add_filter') === false || function_exists('add_action') === false)
		{
			return;
		}
		if($xmlrpc)
		{
			// a method's login signs its user in through wp_set_current_user(), before the method's own work
			add_action('set_current_user', self::behindGuard([$this, 'judgeSignedIn']), self::HOOK_PRIORITY);
			// the methods that sign no one in fire xmlrpc_call first; the others fire it after their login
			add_action('xmlrpc_call', self::behindGuard([$this, 'judgeAgain']), self::HOOK_PRIORITY);
			// a plugin's own method may do neither: judged as it is called, for the caller it stands as then
			if($verdict !== null && self::waits($verdict))
			{
				add_filter('xmlrpc_methods', self::behindGuard([$this, 'guardMethods']), PHP_INT_MAX);
			}
		}
		else
		{
			// WP_REST_Server::check_authentication() runs this filter after serve_request() cleared a cached user 0: by
			// its last callback every method has read its credentials, and it runs when one refuses them, where dispatch never does
			add_filter('rest_authentication_errors', self::behindGuard([$this, 'judgeAgain']), self::AUTHENTICATED_PRIORITY);
		}
		// WordPress's shutdown action runs before the plugins' shutdown functions, the Sender's flush among them
		add_action('shutdown', self::behindGuard([$this, 'settleHeld']), self::HOOK_PRIORITY);
	}
	
	/**
	 * set_current_user, while an XML-RPC call is held: a method's login
	 * signed its user in, before the method's own work — the held request is
	 * settled as that user. A user set to no one (WordPress's own user 0
	 * for an XML-RPC call) settles nothing. Never throws
	 */
	public function judgeSignedIn(): void
	{
		try
		{
			if($this->held !== null && $this->held['xmlrpc'] && function_exists('is_user_logged_in') && is_user_logged_in())
			{
				$this->judgeAgain();
			}
		}
		catch(Throwable)
		{
			// fail open: served as if the shield were not there
		}
	}
	
	/**
	 * xmlrpc_methods, last, while a rule waits on who calls: each method a
	 * plugin adds — a function's name or an object's method, what IXR_Server
	 * calls — is called through a guard (guarded()) that settles the held
	 * request as the caller stands then: no one, until the method's own
	 * login. Core's methods (`this:` strings), which sign their caller in
	 * through login(), and anything IXR_Server would not call stay as they
	 * are. Never throws
	 *
	 * @param mixed $methods method name => callback
	 */
	public function guardMethods(
		mixed $methods,
	): mixed
	{
		try
		{
			if(is_array($methods) === false)
			{
				return $methods;
			}
			foreach($methods as $name => $callback)
			{
				$plugins = (is_string($callback) && str_starts_with($callback, 'this:') === false && function_exists($callback))
					|| (is_array($callback) && is_callable($callback));
				if($plugins)
				{
					$methods[$name] = $this->guarded($callback);
				}
			}
		}
		catch(Throwable)
		{
			// fail open: the methods as WordPress built them
		}
		
		return $methods;
	}
	
	/**
	 * A plugin's XML-RPC method behind the guard: an object whose call()
	 * settles the held request (judgeAgain()) — refused there as any
	 * refusal, with an XML-RPC fault — then runs the method with the
	 * arguments IXR_Server hands it, its answer the method's
	 *
	 * @return array{0: object, 1: string}
	 */
	protected function guarded(
		callable $method,
	): array
	{
		$guard = new class($this, $method)
		{
			public function __construct(
				protected Adapter $adapter,
				protected mixed $method,
			)
			{
			}
			
			public function call(
				mixed $arguments,
			): mixed
			{
				$this->adapter->judgeAgain();
				
				return call_user_func($this->method, $arguments);
			}
		};
		
		return [$guard, 'call'];
	}
	
	/**
	 * Whether a held verdict is one settling judges again (resolve()): a rule
	 * matched it, or it waits on who calls; a pass, a rate rule's verdict and
	 * an observed listed address stand as they are
	 */
	protected static function waits(
		Verdict $verdict,
	): bool
	{
		$ruled = $verdict->rule !== null && $verdict->isRate() === false && ($verdict->rule['kind'] ?? '') !== Ruleset::KIND_THREAT;
		
		return $ruled || $verdict->reason === Verdict::REASON_UNANSWERED;
	}
	
	/**
	 * The held request settled, once, for $caller, else the current user —
	 * the one WordPress has settled, or never will now. What an earlier layer
	 * judged is only tallied. A verdict a rule over the request decided, or
	 * that waited on who the caller is, is judged again (Kernel::rejudge()),
	 * the rate rules counted only where the first judgement did not count
	 * them (a held verdict); by judge() where the kernel loaded is older and
	 * has no rejudge(). A pass, a rate rule's verdict or an observed
	 * listed address stands, counted, reported and tallied for that caller.
	 * Without $refuses what would block is the observe it was
	 */
	protected function resolve(
		?array $caller,
		bool $refuses,
	): void
	{
		$held = $this->held;
		$this->held = null;
		if($held === null)
		{
			return;
		}
		[$server, $get, $post, $cookies, $files] = $held['request'];
		$caller ??= self::caller($server, $get, $post, function_exists('is_user_logged_in') && is_user_logged_in(), false);
		// the standing caller as plugins_loaded read it: a rule judged as it gives its first answer, which the ledger drops
		$facts = self::facts($server, $get, $post, $cookies, $files, $caller, $held['ip'], $held['restPrefix'], $held['request'][5] ?? null, $held['standing'] ?? null,
			$this->offerWho($server, $cookies));
		$consent = $this->consent();
		$verdict = $held['verdict'];
		if($verdict === null)
		{
			$this->tallied($this->kernel()->tally($facts, $consent));
			$this->tallyWaiting($consent);
			$this->baitFor($facts);
			$this->refuseHeld($this->armFor($facts, null, $refuses));
			
			return;
		}
		if(self::waits($verdict))
		{
			$kernel = $this->kernel();
			$judgedUnder = $refuses ? $consent : new Consent($consent->detect, false, $consent->kill);
			// an older kernel loaded first — php-library's, bundled by another plugin, or this one's mid-upgrade — has judge() alone
			$verdict = method_exists($kernel, 'rejudge') ? $kernel->rejudge($verdict, $facts, $judgedUnder) : $kernel->judge($facts, $judgedUnder);
		}
		$this->settle($facts, $verdict, $refuses);
	}
	
	/**
	 * A verdict counted, reported and its evidence tallied as Kernel::handle()
	 * would, and a block refused the WordPress way. Without $refuses the
	 * request has run already, and a request the kernel would hold is only
	 * reported
	 */
	protected function settle(
		Facts $facts,
		Verdict $verdict,
		bool $refuses = true,
	): void
	{
		$kernel = $this->kernel();
		$new = $this->ledgered($verdict);
		if($new !== null)
		{
			$kernel->count($new);
			$this->reportAs($kernel, $new, $facts);
		}
		// before the refusal: wp_die() ends the request
		$consent = $this->consent();
		$this->tallied($kernel->tally($facts, $consent));
		$this->tallyWaiting($consent);
		if($verdict->isBlock() && $verdict->rule !== null)
		{
			$this->refuse((int)$verdict->rule['id'], $verdict->status(), $verdict->retryAfter);
		}
		// a refusal carries no decoy
		$this->baitFor($verdict->isBlock() ? null : $facts);
		$this->refuseHeld($this->armFor($facts, $verdict, $refuses));
	}
	
	/**
	 * The request armed for the caller WordPress settled, once: where the
	 * kernel arms it (Kernel::arm()), WordPress's witnesses watch what the
	 * site does with it and report at the shutdown (Witness). Without a
	 * verdict the request is armed by its values alone. Nothing beside an
	 * older kernel loaded first, which arms none; never throws.
	 *
	 * An armed request is held first where the kernel holds it
	 * (Kernel::hold()): the refusal codesafe signed for it comes back, for
	 * refuseHeld(), and such a request is not watched. Without $refuses
	 * the request has run already and codesafe is not asked
	 */
	protected function armFor(
		Facts $facts,
		?Verdict $verdict = null,
		bool $refuses = true,
	): ?Verdict
	{
		try
		{
			$kernel = $this->kernel();
			if($this->witness !== null || method_exists($kernel, 'arm') === false)
			{
				return null;
			}
			$began = $_SERVER['REQUEST_TIME_FLOAT'] ?? null;
			$started = is_numeric($began) ? (float)$began : null;
			$armed = $kernel->arm($facts, $this->consent(), $verdict ?? Verdict::pass('none'), $started);
			if($armed === null)
			{
				return null;
			}
			$held = $this->heldBy($kernel, $armed, $facts, $refuses);
			if($held !== null)
			{
				return $held;
			}
			$this->witness = new Witness($armed, fn(Armed $saw) => $this->land($kernel, $saw, $facts));
			$this->witness->watch();
		}
		catch(Throwable)
		{
			// fail open: served as if the sensor were not there
		}
		
		return null;
	}
	
	/**
	 * The armed request held before the site runs it (Kernel::hold()), its
	 * report naming the user it was judged for: the refusal where
	 * codesafe's signed answer refuses it, else null. null beside an older
	 * kernel loaded first, which holds none, and where WordPress cannot
	 * refuse: then nobody is asked
	 */
	protected function heldBy(
		Kernel $kernel,
		Armed $armed,
		Facts $facts,
		bool $refuses,
	): ?Verdict
	{
		if(method_exists($kernel, 'hold') === false)
		{
			return null;
		}
		$this->judgedFor = ['userId' => self::reportedUser($facts)];
		try
		{
			return $kernel->hold($armed, $facts, $this->consent(), null, $refuses && function_exists('wp_die'));
		}
		finally
		{
			$this->judgedFor = [];
		}
	}
	
	/**
	 * A held request codesafe refused, ended the WordPress way: no rule of
	 * the site's decided it, so it names rule 0, and it carries no decoy
	 */
	protected function refuseHeld(
		?Verdict $refusal,
	): void
	{
		if($refusal === null || $refusal->isBlock() === false)
		{
			return;
		}
		$this->baitFor(null);
		$this->refuse(0, $refusal->status());
	}
	
	/** what the witnesses of an armed request saw, reported through the kernel as a request of no user */
	protected function land(
		Kernel $kernel,
		Armed $armed,
		Facts $facts,
	): void
	{
		$this->judgedFor = ['userId' => self::reportedUser($facts)];
		try
		{
			$kernel->landed($armed, $facts);
		}
		finally
		{
			$this->judgedFor = [];
		}
	}
	
	/**
	 * The request as WordPress settled its caller, kept for the decoy's
	 * header (baitLine()), and the header set where its answer may carry
	 * one before its status is known; null takes it off: a refusal, a caller
	 * who signs in on this answer
	 */
	protected function baitFor(
		?Facts $facts,
	): void
	{
		$this->settled = $facts;
		$this->setBait(null);
	}
	
	/**
	 * The decoy's header line for the caller WordPress settled, at the
	 * answer's $status, null while that is not known. Null where none is
	 * handed (Kernel::bait()), before the caller is settled, and beside an
	 * older kernel loaded first, which has no bait
	 */
	public function baitLine(
		?int $status = null,
	): ?string
	{
		$kernel = $this->settled === null ? null : $this->kernel();
		if($kernel === null || method_exists($kernel, 'bait') === false)
		{
			return null;
		}
		$path = $kernel->bait($this->settled, $this->consent(), $status);
		
		return $path === null ? null : Kernel::HEADER_BAIT . ': ' . self::folder() . $path;
	}
	
	/** the decoy's header line this answer carries; null for none */
	public function bait(): ?string
	{
		return $this->bait;
	}
	
	/** the answer carries the decoy's header exactly where one is handed at $status: set, or taken off again */
	protected function setBait(
		?int $status,
	): void
	{
		$line = $this->baitLine($status);
		if($line === $this->bait)
		{
			return;
		}
		$this->bait = $line;
		if(headers_sent())
		{
			return;
		}
		if($line === null)
		{
			header_remove(Kernel::HEADER_BAIT);
			
			return;
		}
		header($line);
	}
	
	/**
	 * status_header and wp_redirect: the answer's status is known, and the
	 * decoy's header follows it — handed from 400 on, where a GET's answer
	 * carries the path every reader gets, taken off a redirect and off a
	 * page a cache may keep. The filter's value goes back unchanged; never
	 * throws
	 */
	public function baitStatus(
		mixed $value = null,
		mixed $status = null,
	): mixed
	{
		try
		{
			if(is_numeric($status))
			{
				$this->setBait((int)$status);
			}
		}
		catch(Throwable)
		{
			// the answer goes out as WordPress made it
		}
		
		return $value;
	}
	
	/** set_logged_in_cookie: the caller signs in on this answer, which carries no decoy; never throws */
	public function baitSignedIn(): void
	{
		try
		{
			$this->baitFor(null);
		}
		catch(Throwable)
		{
			// never break the sign-in
		}
	}
	
	/**
	 * robots_txt: the decoy's path disallowed for every reader, in a group
	 * of its own, so it stands whatever the text above it holds. Only while
	 * the Shield is on; the text goes back unchanged otherwise; never throws
	 */
	public function robotsLine(
		mixed $output = '',
	): mixed
	{
		try
		{
			$path = is_string($output) && $this->isEnabled() ? Kernel::decoyPath($this->config->apiKey()) : '';
			if($path !== '')
			{
				$output.= "\nUser-agent: *\nDisallow: " . self::folder() . $path . "\n";
			}
		}
		catch(Throwable)
		{
			// an older kernel loaded first has no decoy: the robots answer goes out as WordPress made it
		}
		
		return $output;
	}
	
	/** the folder the site is served under, '' at its host's root: the decoy's path is shown under it */
	protected static function folder(): string
	{
		$path = function_exists('home_url') ? parse_url(home_url('/'), PHP_URL_PATH) : null;
		
		return is_string($path) ? rtrim($path, '/') : '';
	}
	
	/**
	 * A verdict's reports through the kernel, each naming the user the
	 * request was judged as (reportedUser()) in its per-event context: the
	 * Sender's flush would name the user WordPress holds at shutdown, no one
	 * for an application password refused at plugins_loaded, and the
	 * cookie's user for a REST request WordPress runs as no one
	 */
	protected function reportAs(
		Kernel $kernel,
		Verdict $verdict,
		Facts $facts,
	): void
	{
		// null takes the flush's user off the report
		$this->judgedFor = ['userId' => self::reportedUser($facts)];
		try
		{
			$kernel->report($verdict, $facts);
		}
		finally
		{
			$this->judgedFor = [];
		}
	}
	
	/**
	 * The id of the user a request was judged as, as the Sender sends one:
	 * signed in, told (Facts::$callerKnown) and keyed by caller() as
	 * `user:<id>`; null for anyone else — no one, a caller not told yet, a
	 * login name a sign-in form tries
	 */
	public static function reportedUser(
		Facts $facts,
	): ?string
	{
		if($facts->authed === false || $facts->callerKnown === false || preg_match('~^user:([1-9][0-9]{0,18})$~D', $facts->user, $found) !== 1)
		{
			return null;
		}
		
		return $found[1];
	}
	
	/**
	 * The REST handlers dispatched while the request was held, tallied once
	 * its own tally, which counts every rule, has run: each rule's evidence
	 * once
	 */
	protected function tallyWaiting(
		Consent $consent,
	): void
	{
		$waiting = $this->waiting;
		$this->waiting = [];
		foreach($waiting as $facts)
		{
			$this->tallied($this->kernel()->tally($facts, $consent, null, $this->tallies));
		}
	}
	
	/**
	 * rest_request_before_callbacks, first: a REST handler WordPress
	 * dispatches — the request's own, each item of a batch, an internal
	 * dispatch — judged on the route its REST server matched
	 * (Kernel::routed()) by the vpatches with a `rest` condition, before any
	 * other plugin's callback, the handler's permission check and the
	 * handler; WordPress has validated and sanitized the route's arguments
	 * by then, with the route's own callbacks. A block is refused with a
	 * REST error (refusedRoute()), which spares the rest of the page an
	 * internal dispatch runs in; WordPress then asks the refused handler's
	 * permission callback nothing (closeRoute()). What this request counted
	 * and reported already is not counted or reported again (ledgered(),
	 * tallied()), and its rate rules counted it at plugins_loaded alone.
	 * Nothing beside a kernel or a module that cannot (routeReady()), nor for
	 * a request plugins_loaded did not judge. Fails open: $response comes
	 * back as it came
	 */
	public function judgeRoute(
		mixed $response,
		mixed $handler = null,
		mixed $request = null,
	): mixed
	{
		try
		{
			if($this->snapshot === null || $request instanceof WP_REST_Request === false || self::routeReady() === false || $this->isEnabled() === false)
			{
				return $response;
			}
			$facts = $this->routeFacts($request, is_array($handler) ? $handler : []);
			$kernel = $this->kernel();
			$consent = $this->consent();
			$verdict = $kernel->routed($facts, $consent);
			$new = $this->ledgered($verdict);
			if($new !== null)
			{
				$kernel->count($new);
				// each report says it was found on the route WordPress matched
				$this->layer = 'route';
				$kernel->report($new, $facts);
				$this->layer = null;
			}
			// a held request's own tally, still to come, counts every rule: this handler's waits for it
			if($this->held !== null)
			{
				$this->waiting[] = $facts;
			}
			else
			{
				$this->tallied($kernel->tally($facts, $consent, null, $this->tallies));
			}
			if($verdict->isBlock() && $verdict->rule !== null)
			{
				return $this->refusedRoute($request, (int)$verdict->rule['id']);
			}
		}
		catch(Throwable)
		{
			$this->layer = null;
			// fail open: served as if the shield were not there
		}
		
		return $response;
	}
	
	/**
	 * rest_request_before_callbacks, last: a refusal judgeRoute() made stands
	 * whatever a callback after it answered — one that hands back null would
	 * otherwise run the handler. Never throws
	 */
	public function holdRoute(
		mixed $response,
		mixed $handler = null,
		mixed $request = null,
	): mixed
	{
		try
		{
			if(is_object($request) && $this->refusals !== null && isset($this->refusals[$request]))
			{
				return $this->refusals[$request]['refusal'];
			}
		}
		catch(Throwable)
		{
			// never break the host site
		}
		
		return $response;
	}
	
	/**
	 * rest_post_dispatch, before WordPress's own: the response of a handler
	 * judgeRoute() refused names no matched route, since
	 * rest_send_allow_header() would call that route's permission callbacks
	 * for its Allow header. The response that is the refusal carries its rule
	 * in X-Shield-Rule and the no-cache headers wp_die() sends: on the
	 * response, so WordPress sends them for the request it serves, a batch
	 * keeps an item's in that item's answer, and an internal dispatch, whose
	 * refusal WordPress does not pass through this filter, gets none. Never
	 * throws
	 */
	public function closeRoute(
		mixed $response,
		mixed $server = null,
		mixed $request = null,
	): mixed
	{
		try
		{
			$refused = is_object($request) && $this->refusals !== null && isset($this->refusals[$request]) ? $this->refusals[$request] : null;
			if($refused === null || $response instanceof WP_REST_Response === false)
			{
				return $response;
			}
			$response->set_matched_route('');
			// a later rest_request_after_callbacks may have answered in the refusal's place
			$data = $response->get_data();
			if($response->get_status() !== 403 || is_array($data) === false || ($data['code'] ?? null) !== self::ROUTE_ERROR)
			{
				return $response;
			}
			$response->header(self::HEADER_RULE, (string)$refused['rule']);
			foreach(function_exists('wp_get_nocache_headers') ? wp_get_nocache_headers() : [] as $name => $value)
			{
				// Last-Modified comes as false: WordPress removes it
				if(is_string($value) && $value !== '')
				{
					$response->header((string)$name, $value);
				}
			}
		}
		catch(Throwable)
		{
			// never break the host site
		}
		
		return $response;
	}
	
	/**
	 * Whether the kernel and WordPress's module loaded judge a REST handler on
	 * the route WordPress matched — Kernel::routed() and the module's
	 * OPTION_ROUTE and OPTION_METHODS — which another plugin's older copy,
	 * loaded first, lacks: the Shield then reads the URL alone. $kernel and
	 * $module stand in for the classes loaded
	 */
	public static function routeReady(
		string $kernel = Kernel::class,
		string $module = Wordpress::class,
	): bool
	{
		return method_exists($kernel, 'routed') && defined($module . '::OPTION_ROUTE') && defined($module . '::OPTION_METHODS');
	}
	
	/**
	 * A REST handler's dispatch as the kernel reads it (Kernel::routed()):
	 * derived from the request plugins_loaded read, its caller the user
	 * WordPress has signed in by this dispatch (resolve()'s reading), read
	 * again only when that user changed, so the dispatches of one caller
	 * spend one budget; the method WordPress dispatched, the route its server
	 * matched under the REST prefix, the query, the form, the JSON body
	 * (routeJson()) and the headers WordPress hands the handler, and the
	 * route and the handler's other methods for WordPress's module
	 * (Wordpress::OPTION_ROUTE, OPTION_METHODS)
	 *
	 * @param array<string, mixed> $handler the handler WordPress matched, its `methods` among it
	 */
	public function routeFacts(
		WP_REST_Request $request,
		array $handler,
	): Facts
	{
		$snapshot = $this->snapshot ?? ['request' => [[], [], [], [], []], 'ip' => '', 'restPrefix' => 'wp-json'];
		[$server, $get, $post, $cookies, $files] = $snapshot['request'];
		$signedIn = function_exists('is_user_logged_in') && is_user_logged_in();
		// an application password WordPress checks after an earlier internal dispatch, or wp_set_current_user(), changes who calls
		$caller = ($signedIn ? 'in:' : 'out:') . (function_exists('get_current_user_id') ? (int)get_current_user_id() : 0);
		if($this->outer === null || $this->outerCaller !== $caller)
		{
			$this->outer = self::facts($server, $get, $post, $cookies, $files, self::caller($server, $get, $post, $signedIn, false), $snapshot['ip'],
				$snapshot['restPrefix'], $snapshot['request'][5] ?? null, $snapshot['standing'] ?? null, $this->offerWho($server, $cookies));
			$this->outerCaller = $caller;
		}
		$method = strtoupper((string)$request->get_method());
		$route = (string)$request->get_route();
		$headers = [];
		foreach((array)$request->get_headers() as $name => $values)
		{
			// WordPress keeps a header by its name lower-cased with `_` for `-`, its values a list it reads joined with `,`
			// (WP_REST_Request::get_header()): each a scalar as PHP writes it, anything else empty, as the module reads a batch's item
			$headers[str_replace('_', '-', strtolower((string)$name))] = implode(',', array_map(static fn(mixed $one): string => is_scalar($one) ? (string)$one : '',
				is_array($values) ? array_values($values) : [$values]));
		}
		// HEAD on a handler without a HEAD method runs its GET one (WP_REST_Server::match_request_to_handler())
		$methods = $method === 'HEAD' && empty($handler['methods']['HEAD']) ? ['GET'] : [];
		
		// the route as a path, a `?` or `#` in it a character of it as Facts::decodeUri() keeps one
		return $this->outer->derived($method, '/' . $snapshot['restPrefix'] . strtr($route, ['?' => '%3F', '#' => '%23']), (array)$request->get_query_params(),
			(array)$request->get_body_params(), self::routeJson($request, $headers['content-type'] ?? '', $this->outer->platforms), $headers, null,
			[Wordpress::OPTION_ROUTE => $route, Wordpress::OPTION_METHODS => $methods]);
	}
	
	/**
	 * The JSON body a REST handler reads: the body as sent, decoded as the
	 * kernel decodes one (Facts::jsonReader()) where its type is JSON to
	 * WordPress, within Facts::JSON_CAP — never the copy WordPress sanitized
	 * for the route's arguments; past the cap WordPress's own JSON
	 * parameters; else the body parameters, as a batch's item carries its
	 * body (Wordpress::subRequest())
	 *
	 * @param list<Platform> $platforms
	 */
	protected static function routeJson(
		WP_REST_Request $request,
		string $contentType,
		array $platforms,
	): mixed
	{
		$body = (string)$request->get_body();
		$reader = $body === '' ? null : Facts::jsonReader($contentType, static fn(): string => $body, platforms: $platforms);
		try
		{
			$json = $reader === null ? null : $reader();
		}
		catch(LengthException)
		{
			$json = null;
		}
		
		return $json ?? $request->get_json_params() ?? $request->get_body_params();
	}
	
	/**
	 * A REST handler refused with WordPress's own error, 403, kept with its
	 * rule by its request for holdRoute() and closeRoute(); the page an
	 * internal dispatch runs in goes on
	 */
	protected function refusedRoute(
		WP_REST_Request $request,
		int $ruleId,
	): WP_Error
	{
		$refusal = new WP_Error(self::ROUTE_ERROR, __('Forbidden', 'ovos-codesafe'), ['status' => 403]);
		$this->refusals ??= new WeakMap();
		$this->refusals[$request] = ['refusal' => $refusal, 'rule' => $ruleId];
		
		return $refusal;
	}
	
	/**
	 * The part of a verdict this request has not counted and reported yet,
	 * by rule and outcome — an observe an earlier layer reported is not
	 * reported again, a block found later is — recorded as counted now; the
	 * verdict itself when all of it is new, null when none is
	 */
	protected function ledgered(
		Verdict $verdict,
	): ?Verdict
	{
		// an older kernel (this plugin's up to 1.0.2, php-library's up to v8.5.52) reports one rule a request: its Verdict has no `also`
		$all = [$verdict, ...($verdict->also ?? [])];
		$new = [];
		foreach($all as $one)
		{
			$key = $one->rule === null ? '' : (int)$one->rule['id'] . ':' . $one->outcome;
			if($one->isPass() || $key === '' || isset($this->ledger[$key]))
			{
				continue;
			}
			$this->ledger[$key] = true;
			$new[] = $one;
		}
		if($new === [] || count($new) === count($all))
		{
			return $new === [] ? null : $verdict;
		}
		
		// the first new one stands for the verdict, the rest beside it: only a kernel with `also` gets here
		return new Verdict($new[0]->outcome, $new[0]->rule, $new[0]->matched, $new[0]->reason, $new[0]->count, $new[0]->retryAfter, array_slice($new, 1),
			$verdict->rated ?? false);
	}
	
	/** what a tally counted (Kernel::tally()), kept: no later reading of this request counts it again */
	protected function tallied(
		mixed $counted,
	): void
	{
		// a kernel older than tally()'s answer says nothing
		foreach(is_array($counted) ? $counted : [] as $id => $outcomes)
		{
			foreach(is_array($outcomes) ? $outcomes : [] as $outcome)
			{
				$this->tallies[(int)$id][] = (string)$outcome;
			}
		}
	}
	
	/**
	 * shutdown: the conditional GET when the interval is due, or at once
	 * where no pull of this plugin version was answered yet (pullOwed()) —
	 * off under kill, without detection, or beside a kernel too old for this
	 * adapter (tooOld()). A pull codesafe answered is noted (PULLED); one
	 * that brought rules drops the blocks stopped here that codesafe now
	 * serves otherwise (forgetSteps())
	 */
	public function tick(): void
	{
		try
		{
			if($this->isEnabled() === false || self::tooOld() !== '')
			{
				return;
			}
			// the command line runs no page: a WP-Cron run there drains, nothing else
			if(PHP_SAPI === 'cli')
			{
				$this->cronDrain();
				// a WP-Cron run on the command line asks the web server too (checkExposure())
				if(self::cronRun())
				{
					$this->checkExposure(self::storeDir());
				}
				
				return;
			}
			// a request judge() did not run in; where it did, the answer is kept and nothing is read again
			$this->forgetRolledBack();
			$owed = $this->pullOwed();
			// the kernel's own forced pull: a failure holds the next one off Kernel::RETRY, as any pull's
			if($owed)
			{
				$this->kernel()->store()->forcePull();
			}
			$pulled = $this->kernel()->pull($this->consent());
			// a kernel whose pull side is missing or of another build pulls nothing: kept as a missed class, which the admin pages
			// name (Plugin::lostNotice()); the kernel logs its own line. A kernel or a Plugin.php without these asks nothing
			if($pulled === Kernel::PULL_FAILED && method_exists(Kernel::class, 'pairFault') && Kernel::pairFault() !== ''
				&& is_callable([Plugin::class, 'missing']))
			{
				Plugin::missing(Pull::class);
			}
			// answered, a 304 and codesafe's refusal of the key included: no later request of this version forces one again
			if($owed && in_array($pulled, [Kernel::PULL_FRESH, Kernel::PULL_UNCHANGED, Kernel::PULL_REFUSED], true))
			{
				$this->notePulled($pulled);
			}
			if($pulled === Kernel::PULL_FRESH)
			{
				$this->forgetSteps();
			}
			$asked = in_array($pulled, [Kernel::PULL_SKIPPED, Kernel::PULL_OFF], true) === false;
			// once a pull interval: whether the ruleset's file the layers before WordPress read took what this stage
			// pulled
			if($asked)
			{
				$this->noteWrite($pulled);
			}
			// once a pull interval, never a listing on every request: the temps a dead writer left, the store's and the stubs'
			$dir = self::storeDir();
			if($dir !== '' && $asked)
			{
				Prepend::pruneTemps($dir);
				self::dropStubTemps();
			}
			// the queue's files a removal alone clears, in a WP-Cron run alone: unlink() empties PHP's realpath cache, and a page, an
			// admin's too, opens no slot. Every empty slot goes, so a version rolled back to, which reads none, finds none. A
			// Prepend.php older than this file, met while an update copies the files, has no tidy
			if($dir !== '' && self::cronRun() && method_exists(Prepend::class, 'tidyQueue'))
			{
				Prepend::tidyQueue($dir, true);
			}
			// once a day in a WP-Cron run, where nobody waits for the answer: whether the web server hands out the store's files
			if(self::cronRun())
			{
				$this->checkExposure($dir);
			}
		}
		catch(Throwable)
		{
			// never break the host site
		}
	}
	
	/**
	 * Whether the web server hands out the store's files, asked of the
	 * site's own address for them once in EXPOSURE_EVERY, in a WP-Cron run
	 * (tick()), and noted in EXPOSED for exposureNotice(): the files
	 * exposedFiles() finds. A time noted ahead of the clock counts as due.
	 * A store outside the site's folders has no address and is not asked;
	 * a check that cannot reach the site notes nothing found. Never throws
	 */
	protected function checkExposure(
		string $dir,
	): void
	{
		try
		{
			$noted = get_site_option(self::EXPOSED, []);
			$at = is_array($noted) ? (int)($noted['at'] ?? 0) : 0;
			$now = time();
			if($dir === '' || ($at <= $now && $at > $now - self::EXPOSURE_EVERY))
			{
				return;
			}
			$content = defined('WP_CONTENT_DIR') && function_exists('content_url') ? [[(string)constant('WP_CONTENT_DIR'), (string)content_url()]] : [];
			$root = defined('ABSPATH') && function_exists('site_url') ? [[(string)constant('ABSPATH'), (string)site_url()]] : [];
			$url = self::storeUrl($dir, [...$content, ...$root]);
			// the site's own address: a certificate a loopback cannot check is checked as WordPress's own loopbacks are
			$verify = (bool)(function_exists('apply_filters') ? apply_filters('https_local_ssl_verify', false) : false);
			$fetch = static function(string $file) use ($verify): array
			{
				$response = wp_remote_get($file, ['timeout' => 3, 'redirection' => 0, 'limit_response_size' => 1024, 'sslverify' => $verify]);
				
				return is_wp_error($response) ? [0, ''] : [(int)wp_remote_retrieve_response_code($response), (string)wp_remote_retrieve_body($response)];
			};
			$exposed = $url === '' ? [] : self::exposedFiles($dir, $url, $fetch);
			// autoloaded: the admin pages read it with the options WordPress loads anyway (exposureNotice())
			self::writeShared(self::EXPOSED, ['at' => $now, 'exposed' => $exposed], true);
		}
		catch(Throwable)
		{
			// asked again at the next WP-Cron run
		}
	}
	
	/**
	 * The store's address on the web: the folder $bases names that holds
	 * $dir — [path, its URL], the content folder first — and the rest of the
	 * path; '' where none holds it (CODESAFE_STORE_DIR outside the site)
	 *
	 * @param list<array{0: string, 1: string}> $bases
	 */
	public static function storeUrl(
		string $dir,
		array $bases,
	): string
	{
		$spelled = static fn(string $path): string => rtrim(str_replace('\\', '/', $path), '/');
		$store = $spelled((string)(realpath($dir) ?: $dir));
		foreach($bases as [$path, $url])
		{
			$base = $spelled((string)(realpath($path) ?: $path));
			if($base !== '' && $url !== '' && str_starts_with(strtolower($store) . '/', strtolower($base) . '/'))
			{
				$rest = array_filter(explode('/', substr($store, strlen($base))), static fn(string $part): bool => $part !== '');
				
				return rtrim($url, '/') . implode('', array_map(static fn(string $part): string => '/' . rawurlencode($part), $rest));
			}
		}
		
		return '';
	}
	
	/**
	 * The store's files the web server hands out with their bytes, asked of
	 * $url, the store's address, through $fetch (a URL to [status, body]):
	 * the consent, whose GUARD comes back where PHP does not run in the
	 * folder, and the ruleset, whose JSON comes back where the folder's
	 * .htaccess is not read
	 *
	 * @param callable(string): array{0: int, 1: string} $fetch
	 * @return list<string>
	 */
	public static function exposedFiles(
		string $dir,
		string $url,
		callable $fetch,
	): array
	{
		$exposed = [];
		// a consent that names no ruleset leaves the consent alone to ask about
		foreach(array_filter([Prepend::CONSENT => Prepend::GUARD, basename(Prepend::rules($dir)) => '{'], static fn(mixed $start, mixed $name): bool => $name !== '',
			ARRAY_FILTER_USE_BOTH) as $name => $start)
		{
			[$status, $body] = $fetch(rtrim($url, '/') . '/' . rawurlencode((string)$name));
			if($status === 200 && str_starts_with(ltrim($body), $start))
			{
				$exposed[] = (string)$name;
			}
		}
		
		return $exposed;
	}
	
	/**
	 * admin_notices, and the network admin's: the store's files the web
	 * server handed out at the last check (EXPOSED), to those who may change
	 * the plugin's settings; gone with the next day's check that finds
	 * none. On a single site it is read among the autoloaded options alone:
	 * before the first check, and for anyone else, the page asks the
	 * database nothing. Never throws
	 */
	public static function exposureNotice(): void
	{
		try
		{
			$network = function_exists('is_multisite') && is_multisite();
			if(current_user_can($network ? 'manage_network_options' : 'manage_options') === false)
			{
				return;
			}
			// a missing option is a query on every page; the check writes it autoloaded (checkExposure())
			$noted = $network ? get_site_option(self::EXPOSED, []) : (wp_load_alloptions()[self::EXPOSED] ?? []);
			$noted = is_string($noted) ? maybe_unserialize($noted) : $noted;
			if(is_array($noted) === false)
			{
				return;
			}
			// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built escaped by exposureLine()
			echo self::exposureLine(is_array($noted['exposed'] ?? null) ? $noted['exposed'] : [], self::storePaths()['store']);
		}
		catch(Throwable)
		{
			// fail open: the admin page renders without the notice
		}
	}
	
	/**
	 * The notice for the store's files the web server hands out ($exposed)
	 * from the folder $dir, escaped; '' for none
	 *
	 * @param list<mixed> $exposed
	 */
	public static function exposureLine(
		array $exposed,
		string $dir,
	): string
	{
		$names = array_values(array_filter($exposed, 'is_string'));
		if($names === [])
		{
			return '';
		}
		
		return '<div class="notice notice-error"><p>' . esc_html(sprintf(
			/* translators: 1: file names, 2: a folder on the server */
			__('codesafe: this web server hands out the Shield\'s store files: %1$s answered over the web with their contents. The folder\'s .htaccess is not read here, or PHP does not run there. Deny %2$s in the server\'s configuration, or move the store out of the web root with CODESAFE_STORE_DIR. This is checked again once a day.', 'ovos-codesafe'),
			implode(', ', $names), $dir)) . '</p></div>';
	}
	
	/** whether this request is a WP-Cron run, over HTTP or on the command line */
	protected static function cronRun(): bool
	{
		return function_exists('wp_doing_cron') && wp_doing_cron();
	}
	
	/**
	 * The end of a WP-Cron run on the command line (a system cron's
	 * `php wp-cron.php`, WP-CLI's cron commands), where no page drains: the
	 * reports the early stages queued handed to the Sender, which flushed
	 * at this shutdown already and so posts them in a flush of its own, then
	 * every empty slot removed. Nothing for any other command
	 */
	protected function cronDrain(): void
	{
		$dir = self::cronRun() ? self::storeDir() : '';
		if($dir === '')
		{
			return;
		}
		$this->drain(true);
		$this->sender->flush();
		if(method_exists(Prepend::class, 'tidyQueue'))
		{
			Prepend::tidyQueue($dir, true);
		}
	}
	
	/** the temps replaceFile() left beside the stub and the must-use file (Prepend::dropStubTemps()) */
	protected static function dropStubTemps(): void
	{
		$stubDir = self::stubDir();
		if($stubDir !== '')
		{
			Prepend::dropStubTemps($stubDir);
		}
		if(defined('WPMU_PLUGIN_DIR'))
		{
			Prepend::dropStubTemps((string)constant('WPMU_PLUGIN_DIR'));
		}
	}
	
	/**
	 * Whether the record waits for a pull this plugin version makes: PULLED
	 * names another version, or none — the plugin was updated, and the
	 * record an older kernel pulled lacks what codesafe sends only a kernel
	 * that names this one's kinds (Kernel::KINDS: the trials an offer is
	 * kept under, the sign-in forms' own fields). Kept outside the record,
	 * so a write onto it since the update (a vouch, an offer), which saves
	 * the older record in this kernel's layout, does not hide it; forgotten
	 * again where an older version wrote the record since (forgetRolledBack()). False
	 * beside a store that cannot force a pull, and beside a kernel that
	 * names fewer kinds (pullsOwnKinds()): one a request loaded before the
	 * update put this adapter in place, which codesafe answers with the
	 * record it has already (304) — the next request, on this version's
	 * kernel, forces the pull
	 */
	protected function pullOwed(): bool
	{
		$store = $this->kernel()->store();
		if(self::pulledNoted() === Plugin::VERSION || method_exists($store, 'forcePull') === false || self::pullsOwnKinds() === false
			|| (self::storeHasApcu($store) && apcu_fetch($this->prefix() . ':' . self::PULLED) === Plugin::VERSION))
		{
			return false;
		}
		// codesafe refused the key: its stand-in holds no rules to bring up to date, and the kernel asks again by its interval
		$ruleset = $this->kernel()->ruleset();
		
		return ($ruleset !== null && method_exists($ruleset, 'isRefused') && $ruleset->isRefused()) === false;
	}
	
	/**
	 * PULLED forgotten, here and in APCu, and the kernel's pull forced,
	 * where the record the kernel reads carries no revision
	 * (Ruleset::revisionOf() 0): every write of this kernel goes one
	 * revision on (Ruleset::after()), so an older version's kernel wrote
	 * it — the plugin was rolled back and came forward again, and the note
	 * still names this version while the record lacks what its pull
	 * brings. Asked before the request writes onto the record (judge(),
	 * ahead of the vouch): such a write saves the older record in this
	 * kernel's layout one revision on, and would hide it from every later
	 * request; the pull stays owed (pullOwed()) until codesafe answers it
	 * (notePulled()). A record this kernel pulled or changed forces
	 * nothing, nor does a refused key's stand-in, a store without a
	 * record, or a kernel older than the revision. Never throws
	 */
	protected function forgetRolledBack(): void
	{
		try
		{
			$store = $this->kernel()->store();
			$memo = self::storeHasApcu($store) ? $this->prefix() . ':' . self::PULLED : '';
			// nothing noted for this version: the pull is owed already, or another version runs
			if(self::pulledNoted() !== Plugin::VERSION && ($memo === '' || apcu_fetch($memo) !== Plugin::VERSION))
			{
				return;
			}
			// the record the early stage judged this request by, from the same file: read once in the request
			$judged = method_exists(Prepend::class, 'judgedBy') ? Prepend::judgedBy($this->kernel()->store()->file) : null;
			$ruleset = $judged ?? $this->kernel()->ruleset();
			if($ruleset === null || property_exists($ruleset, 'revision') === false || $ruleset->revision !== 0
				|| (method_exists($ruleset, 'isRefused') && $ruleset->isRefused()))
			{
				return;
			}
			self::writeShared(self::PULLED, '', true);
			if($memo !== '')
			{
				apcu_delete($memo);
			}
			// this request's own end pulls, where the option's write was refused too
			if(method_exists($store, 'forcePull'))
			{
				$store->forcePull();
			}
		}
		catch(Throwable)
		{
			// the pull by its interval brings the record up to date
		}
	}
	
	/** the plugin version PULLED names, '' for none */
	protected static function pulledNoted(): string
	{
		$noted = function_exists('get_site_option') ? get_site_option(self::PULLED, '') : '';
		
		return is_string($noted) ? $noted : '';
	}
	
	/** whether $store keeps its copy in APCu; a store older than hasApcu() says nothing */
	protected static function storeHasApcu(
		object $store,
	): bool
	{
		return method_exists($store, 'hasApcu') && $store->hasApcu();
	}
	
	/**
	 * Whether the kernel loaded names every kind this version reads in its
	 * pull (PULL_KINDS in Kernel::KINDS): one a request loaded before an
	 * update swapped the files pulls a record without them. $kernel stands
	 * in for the class loaded
	 */
	public static function pullsOwnKinds(
		string $kernel = Kernel::class,
	): bool
	{
		return defined($kernel . '::KINDS') && array_diff(self::PULL_KINDS, explode(',', (string)constant($kernel . '::KINDS'))) === [];
	}
	
	/**
	 * A forced pull codesafe answered, noted (PULLED) and kept in APCu beside
	 * the option, so a site whose write of the option is refused — a
	 * read-only database, a filter that keeps the old value — forces no pull
	 * on every request. Without APCu such a site waits the kernel's RETRY
	 * before the next forced pull, as after a failed one; never after a
	 * refusal of the key, whose stand-in pullOwed() forces nothing for
	 */
	protected function notePulled(
		string $pulled,
	): void
	{
		self::writeShared(self::PULLED, Plugin::VERSION, true);
		$store = $this->kernel()->store();
		if(self::storeHasApcu($store))
		{
			apcu_store($this->prefix() . ':' . self::PULLED, Plugin::VERSION);
			
			return;
		}
		// the write did not hold: the record pulled is usable, so the status line reads nothing into the failure's time
		if(self::pulledNoted() !== Plugin::VERSION && $pulled !== Kernel::PULL_REFUSED && method_exists($store, 'pullFailed'))
		{
			$store->pullFailed(time());
		}
	}
	
	/**
	 * The blocks stopped here (STEPPED) that the record just pulled serves
	 * as no block, or under another decision, dropped: codesafe set them
	 * apart itself, and the status line has nothing to say of them. A rule
	 * the pull did not bring stays, as does everything beside a ruleset
	 * this version cannot run. Never throws
	 */
	protected function forgetSteps(): void
	{
		try
		{
			$kept = self::stepsKept();
			$ruleset = $kept === [] ? null : $this->kernel()->ruleset();
			if($ruleset === null || $ruleset->usable === false)
			{
				return;
			}
			$left = $kept;
			foreach($ruleset->rules as $rule)
			{
				$id = is_array($rule) && is_int($rule['id'] ?? null) ? $rule['id'] : 0;
				if(isset($left[$id]) && (Ruleset::blocks($rule['mode'] ?? '') === false || (Ruleset::trialOf($rule)['at'] ?? null) !== $left[$id]))
				{
					unset($left[$id]);
				}
			}
			if(count($left) !== count($kept))
			{
				self::writeShared(self::STEPPED, $left, true);
			}
		}
		catch(Throwable)
		{
			// kept as it was: the status line names no block by it that codesafe does not serve as one
		}
	}
	
	/**
	 * The rules' hits of one minute as rollup fields — `so:<id>` observed,
	 * `sb:<id>` blocked, and a vpatch's evidence: `se:<id>` reached,
	 * `sm:<id>` matched, `sa:<id>` matched signed in, `sp:<id>` let through
	 * by its test with the fields it tests sent (`sp:0` beside `se:0` says
	 * the kernel counts them) — taken from the kernel store once, for the
	 * Rollup's flush hook; nothing while the shield is not enabled, nor
	 * beside a kernel too old for this adapter (tooOld())
	 *
	 * @return array<string, int>
	 */
	public function hits(
		int $minute,
	): array
	{
		if($this->isEnabled() === false || self::tooOld() !== '')
		{
			return [];
		}
		
		return self::hitFields($this->kernel()->store()->takeHits($minute));
	}
	
	/**
	 * The kernel store's taken hits ({rule id: {outcome: count}}) as rollup
	 * fields by HIT_FIELDS: a zero, an outcome the row lacks and one the map
	 * does not name send nothing
	 *
	 * @param array<int, array<string, int>> $hits
	 * @return array<string, int>
	 */
	public static function hitFields(
		array $hits,
	): array
	{
		$fields = [];
		foreach($hits as $id => $counts)
		{
			foreach(self::HIT_FIELDS as $prefix => $outcome)
			{
				if(($counts[$outcome] ?? 0) > 0)
				{
					$fields[$prefix . $id] = $counts[$outcome];
				}
			}
		}
		
		return $fields;
	}
	
	/**
	 * The settings page's one line about the Shield (Settings::shieldStatusRow):
	 * why it is off, or what the store holds — the rules live, how many of
	 * them are set to BLOCK and so may block, when the ruleset was pulled, and
	 * whether this site blocks. Read off the store alone, no network, and only
	 * a record sealed under this site's key counts; a consent file the early
	 * layers judge by that the plugin could not rewrite is said with it, and
	 * a store they read that cannot be written or read (storeWords()).
	 * Where it is off, a layer that still judges by such a file is said too
	 * (stillJudged()).
	 * Beside another plugin's kernel too old for this adapter, that copy
	 * alone (tooOldLine()). Where neither layer before the plugins runs, the
	 * pages WordPress serves without them are said unjudged (earlyLine()).
	 * $dir is the store directory, storeDir() by default; $muDir WordPress's
	 * must-use directory, WPMU_PLUGIN_DIR by default
	 */
	public function status(
		?string $dir = null,
		?string $muDir = null,
	): string
	{
		$dir ??= self::storeDir();
		$muDir ??= defined('WPMU_PLUGIN_DIR') ? (string)constant('WPMU_PLUGIN_DIR') : '';
		// the consent the layers before the plugins read, also where no store can be written now
		$read = $dir === '' ? self::storePaths()['store'] : $dir;
		$prepend = static fn(): string => (string)self::prependStatus()['state'];
		if($this->config->shieldKill())
		{
			return __('off — CODESAFE_SHIELD_KILL is set: nothing is pulled, nothing is matched, no one is called.', 'ovos-codesafe')
				. self::stillJudged($read, $muDir, $prepend(), true);
		}
		if($this->config->shieldDetect() === false)
		{
			return __('off — CODESAFE_SHIELD_DETECT switches detection off on this site: no rules are pulled and no request is matched.', 'ovos-codesafe')
				. self::stillJudged($read, $muDir, $prepend(), false);
		}
		if($this->config->enabled() === false || $this->config->url() === '' || $this->config->apiKey() === '')
		{
			return __('off — the codesafe URL and API key above are what the rules are pulled with.', 'ovos-codesafe')
				. self::stillJudged($read, $muDir, $prepend(), false);
		}
		// nothing is judged then: the store's rules and the route sentence would describe a Shield that is not running
		$older = self::tooOld();
		if($older !== '')
		{
			return self::tooOldLine(self::loadedFrom($older));
		}
		$line = $this->storeLine() . self::routeLine(self::routeReady()) . self::standLine(self::standsReady());
		$consent = $dir . DIRECTORY_SEPARATOR . Prepend::CONSENT;
		// a store there that cannot be written or read: what the layers before WordPress judge by, and the fix
		$state = self::storeState();
		$user = self::processUser();
		$stuck = in_array($state['state'], self::STORE_STUCK, true) ? self::storeWords($state, $user) : '';
		// no store directory on a WordPress that has a content directory: none could be made or written
		$kind = $dir === '' && defined('WP_CONTENT_DIR') ? 'store' : self::staleConsent($this->config, $dir);
		$line = match($stuck !== '' ? 'stuck' : $kind)
		{
			'stuck' => $line . ' ' . $stuck,
			'store' => $line . ' ' . __('WARNING: no store directory can be written (wp-content/ovos-codesafe/, or the one CODESAFE_STORE_DIR names), so the plugin cannot write the consent the layers before WordPress (the auto_prepend_file stub, the must-use plugin) read. Where one is still there they keep judging by it as it was last written, switches included; where there is none they judge nothing and requests are judged at plugins_loaded. Check that the web server can write that directory.', 'ovos-codesafe'),
			'unreadable' => $line . ' ' . sprintf(
				/* translators: %s: the consent file's path */
				__('WARNING: the layers before WordPress (the auto_prepend_file stub, the must-use plugin) cannot read their consent file %s, so they judge nothing until the plugin can write it again; requests are judged at plugins_loaded. Check that the web server can write that file and its directory.', 'ovos-codesafe'), $consent),
			'seal' => $line . ' ' . sprintf(
				/* translators: %s: the consent file's path */
				__('WARNING: the layers before WordPress (the auto_prepend_file stub, the must-use plugin) cannot read the rules: their consent file %s was not rewritten after the API key changed, so requests are judged only at plugins_loaded and direct hits on plugin files pass unjudged. Check that the web server can write that file and its directory.', 'ovos-codesafe'), $consent),
			'settings' => $line . ' ' . sprintf(
				/* translators: %s: the consent file's path */
				__('WARNING: the layers before WordPress (the auto_prepend_file stub, the must-use plugin) judge by switches this page no longer shows: their consent file %s could not be rewritten. Check that the web server can write that file and its directory.', 'ovos-codesafe'), $consent),
			default => $line,
		};
		
		// a store no one can write is still the one the must-use file names: it is in place and runs on the consent there
		return $line . self::earlyLine($read, $muDir, $prepend());
	}
	
	/**
	 * What the settings line adds where the Shield is switched off on this
	 * site and a layer before the plugins still judges: the consent in the
	 * store $dir says the Shield is on, since the plugin could not rewrite
	 * it, and one of the layers that judge by it runs — the stub PHP
	 * prepends ($prepend: Prepend::status()'s state), which knows that file
	 * alone, or the must-use file in $muDir. The must-use file reads the
	 * kill constant itself (Prepend::consentHere()), so it is no such layer
	 * where that constant is what switched the Shield off ($killed). ''
	 * where none judges. Never throws
	 */
	public static function stillJudged(
		string $dir,
		string $muDir,
		string $prepend,
		bool $killed,
	): string
	{
		try
		{
			$written = $dir === '' ? null : Prepend::consent($dir);
			if($written === null || $written['kill'] || $written['detect'] === false)
			{
				return '';
			}
			$file = $dir . DIRECTORY_SEPARATOR . Prepend::CONSENT;
			$stub = in_array($prepend, ['active', 'legacy'], true);
			$muFile = rtrim($muDir, '/\\') . DIRECTORY_SEPARATOR . Prepend::MU_PLUGIN;
			$mu = $killed === false && $muDir !== '' && is_file($muFile);
			if($mu)
			{
				/* translators: %s: the consent file's path */
				return ' ' . sprintf(__('WARNING: this has not reached the layers before WordPress (the auto_prepend_file stub, the must-use plugin): they still judge and may refuse requests by their consent file %s, which the plugin could not rewrite. Check that the web server can write that file and its directory, or delete the file.', 'ovos-codesafe'), $file);
			}
			if($stub)
			{
				/* translators: %s: the consent file's path */
				return ' ' . sprintf(__('WARNING: this has not reached the stage before WordPress (the auto_prepend_file stub): it still judges and may refuse requests by its consent file %s, which the plugin could not rewrite. Check that the web server can write that file and its directory, or delete the file.', 'ovos-codesafe'), $file);
			}
		}
		catch(Throwable)
		{
			// the settings page never fails over this line
		}
		
		return '';
	}
	
	/**
	 * What the settings line adds where neither layer before the plugins
	 * runs: the must-use file is not in place as syncPrepend() writes it for
	 * the store $dir (it could not be written, or another file holds its
	 * name) and no auto_prepend_file runs this plugin's stub ($prepend:
	 * Prepend::status()'s state). WordPress serves wp-activate.php and the
	 * installer's pages without loading a plugin, so nothing judges them
	 * then. '' where either layer runs, or where no must-use directory is
	 * known ($muDir '')
	 */
	public static function earlyLine(
		string $dir,
		string $muDir,
		string $prepend,
	): string
	{
		if($muDir === '' || in_array($prepend, ['active', 'legacy'], true))
		{
			return '';
		}
		$file = rtrim($muDir, '/\\') . DIRECTORY_SEPARATOR . Prepend::MU_PLUGIN;
		$text = is_file($file) ? (string)file_get_contents($file) : '';
		// what ensureMuPlugin() takes for the current file of this store
		if(str_contains($text, sprintf('%s v%d', Prepend::MU_MARKER, Prepend::MU_VERSION)) && str_contains($text, Prepend::source())
			&& str_contains($text, '::run(' . var_export($dir, true) . ')'))
		{
			return '';
		}
		
		return ' ' . sprintf(
			/* translators: %s: the must-use file's path, such as wp-content/mu-plugins/ovos-codesafe-shield.php */
			__('WARNING: the must-use file %s is not in place and no auto_prepend_file runs the Shield, so requests WordPress serves without loading plugins (wp-activate.php, the installer\'s pages) are not judged. Check that the web server can write that file and its directory.', 'ovos-codesafe'), $file);
	}
	
	/**
	 * What the settings line adds where REST handlers are not judged on the
	 * route WordPress matched ($ready: routeReady()) — another plugin's older
	 * Shield kernel or module loaded first; '' where they are
	 */
	public static function routeLine(
		bool $ready,
	): string
	{
		return $ready ? '' : ' ' . __('REST requests are judged on their URL alone, not on the route WordPress matched: another plugin, a must-use plugin or a drop-in loaded an older copy of the Shield kernel or its WordPress module first.', 'ovos-codesafe');
	}
	
	/**
	 * What the settings line adds where rules are not judged as the caller
	 * their code runs as ($ready: standsReady()) — another plugin's older
	 * Shield kernel or module loaded first; '' where they are. What asks who
	 * calls then waits: for XML-RPC until a method's login, xmlrpc_call or,
	 * for a plugin's own method, the guard as WordPress calls it (hold()),
	 * all after init; for REST until rest_authentication_errors
	 */
	public static function standLine(
		bool $ready,
	): string
	{
		return $ready ? '' : ' ' . __('For XML-RPC calls and REST requests whose credentials WordPress checks later, rules that ask who calls are judged only after the init code of other plugins has run: another plugin, a must-use plugin or a drop-in loaded an older copy of the Shield kernel or its WordPress module first.', 'ovos-codesafe');
	}
	
	/**
	 * Whether the Prepend class this request loaded has $member, a constant
	 * or a method. A request that loaded an older version's must-use stage
	 * goes on, while an update replaces the plugin, with this version's
	 * classes autoloaded beside it: a member that class lacks is an Error,
	 * fatal wherever no try catches it
	 */
	public static function prependHas(
		string $member,
	): bool
	{
		return defined(Prepend::class . '::' . $member) || method_exists(Prepend::class, $member);
	}
	
	/** whether the kernel loaded keeps offers (Prepend::offers()), asked of a Prepend class that can tell */
	protected static function offersKept(): bool
	{
		return self::prependHas('offers') && Prepend::offers();
	}
	
	/**
	 * The class of the kernel loaded that lacks a member this adapter reads
	 * without asking first — Facts::fromServer()'s `request` argument
	 * (facts()), Facts::normalPath() (servesRest(), through
	 * Prepend::pathsOf()) and Kernel::BODY_MAX (transport()) — or, while the
	 * module loaded is this plugin's own (ownModule()), one that module reads
	 * on every request without asking: Facts::appMethod(), kept(), raw() and
	 * RAW_CAP. '' when it has them all, or when no kernel is loaded at all.
	 * Another plugin's copy, loaded first, that is this plugin's 1.0.0 or
	 * php-library's up to v8.5.47 lacks the first three, and every kernel
	 * before those lacks `request`; this plugin's 1.0.1 and php-library's
	 * v8.5.48 to v8.5.50, loaded without their own module (php-library's
	 * default), lack the module's: beside one the Shield judges, pulls and
	 * counts nothing, and the settings line says so (tooOldLine()). Read
	 * once a request; $kernel, $facts and $module stand in for the classes
	 * loaded, $own for this plugin's module file
	 */
	public static function tooOld(
		string $kernel = Kernel::class,
		string $facts = Facts::class,
		string $module = Wordpress::class,
		string $own = __DIR__ . DIRECTORY_SEPARATOR . 'Wordpress.php',
	): string
	{
		return self::$older[$kernel . '|' . $facts . '|' . $module . '|' . $own] ??= self::lacking($kernel, $facts, $module, $own);
	}
	
	/** tooOld(), read now */
	protected static function lacking(
		string $kernel,
		string $facts,
		string $module,
		string $own,
	): string
	{
		// no kernel at all (an upgrade still copying its file): every hook fails open on its own
		if(class_exists($kernel, false) === false || class_exists($facts, false) === false)
		{
			return '';
		}
		$parameters = method_exists($facts, 'fromServer') ? (new ReflectionMethod($facts, 'fromServer'))->getParameters() : [];
		$named = array_map(static fn(ReflectionParameter $parameter): string => $parameter->getName(), $parameters);
		if(in_array('request', $named, true) === false || method_exists($facts, 'normalPath') === false)
		{
			return $facts;
		}
		if(defined($kernel . '::BODY_MAX') === false)
		{
			return $kernel;
		}
		// this plugin's module beside another plugin's kernel that came without one: the module's own unasked reads
		$reads = method_exists($facts, 'appMethod') && method_exists($facts, 'kept') && method_exists($facts, 'raw') && defined($facts . '::RAW_CAP');
		
		return $reads || self::ownModule($module, $own) === false ? '' : $facts;
	}
	
	/** whether $module is loaded from $own, this plugin's module file, rather than from another plugin's copy */
	protected static function ownModule(
		string $module,
		string $own,
	): bool
	{
		try
		{
			$file = class_exists($module, false) ? (new ReflectionClass($module))->getFileName() : false;
		}
		catch(Throwable)
		{
			$file = false;
		}
		$own = realpath($own);
		
		return is_string($file) && $own !== false && realpath($file) === $own;
	}
	
	/**
	 * The settings line beside a kernel too old for this adapter
	 * (tooOld()): the Shield is off, and $file names where that copy was
	 * loaded from (loadedFrom()) when PHP can tell
	 */
	public static function tooOldLine(
		string $file,
	): string
	{
		if($file === '')
		{
			return __('off — another plugin, a must-use plugin or a drop-in loaded an older copy of the Shield\'s code first, too old for this plugin: no rules are pulled and no request is matched while it is loaded.', 'ovos-codesafe');
		}
		
		return sprintf(
			/* translators: %s: the file the older copy was loaded from, such as wp-content/plugins/another-plugin/vendor/…/Kernel.php */
			__('off — another plugin, a must-use plugin or a drop-in loaded an older copy of the Shield\'s code first (%s), too old for this plugin: no rules are pulled and no request is matched while it is loaded.', 'ovos-codesafe'), $file);
	}
	
	/**
	 * The file $class was loaded from, as the settings line names it: under
	 * the content directory's own name (wp-content/plugins/…), else under
	 * the site root, else whole; '' where PHP cannot tell
	 */
	public static function loadedFrom(
		string $class,
	): string
	{
		try
		{
			$file = class_exists($class, false) ? (new ReflectionClass($class))->getFileName() : false;
		}
		catch(Throwable)
		{
			$file = false;
		}
		if(is_string($file) === false || $file === '')
		{
			return '';
		}
		$file = str_replace('\\', '/', $file);
		$content = defined('WP_CONTENT_DIR') ? realpath((string)WP_CONTENT_DIR) : false;
		$site = defined('ABSPATH') ? realpath((string)ABSPATH) : false;
		// the content directory's parent, so the path starts with that directory's own name
		foreach(array_filter([$content === false ? false : dirname($content), $site], is_string(...)) as $root)
		{
			$root = rtrim(str_replace('\\', '/', $root), '/') . '/';
			if(str_starts_with($file, $root))
			{
				return substr($file, strlen($root));
			}
		}
		
		return $file;
	}
	
	/**
	 * What the store holds, as the kernel judges by it: the rules live, how
	 * many may block, when they were pulled, whether this site blocks; how
	 * many of those an administrator may stop blocking here from the admin
	 * notice a refusal offers (offersNotice()), which a rule that refuses
	 * admin-post.php keeps them from confirming; how many were stopped here,
	 * which only observe, and a block stopped here that refuses again
	 * because its step back ended (Ruleset::STEP_LIFE) or the record that
	 * kept it was replaced (STEPPED); a record file that does not read
	 * while the copy in memory does
	 * (fileUnusable()). Without a usable ruleset, why, and when codesafe is
	 * asked again: every minute after a pull that failed, nothing blocked
	 * meanwhile
	 */
	protected function storeLine(): string
	{
		try
		{
			$kernel = $this->kernel();
			$record = $kernel->store()->read();
			// as the kernel judges by it: sealed under this site's key and pulled with its modules, else no ruleset at all; another
			// plugin's kernel without sealKey() (this plugin's 1.0.1, php-library's up to v8.5.50) reads its record unsealed
			$ruleset = method_exists(Kernel::class, 'sealKey') ? Ruleset::fromRecord($record, Kernel::sealKey($this->config->apiKey()),
				array_map(static fn(Platform $platform): string => $platform->name(), $kernel->platforms())) : Ruleset::fromRecord($record);
			// a pull that failed: the kernel asks again Kernel::RETRY after it, not after the interval, while it holds no usable ruleset
			$failed = method_exists($kernel->store(), 'pullFailedAt') ? $kernel->store()->pullFailedAt() : 0;
		}
		catch(Throwable)
		{
			$record = null;
			$ruleset = null;
			$failed = 0;
		}
		if(is_array($record) === false && $failed > 0)
		{
			return sprintf(
				/* translators: 1: a time of day, 2: how long ago, such as "3 minutes" (ago()) */
				__('no ruleset — codesafe has not answered the pull (last asked %1$s, %2$s ago): nothing is blocked now; it is asked again every minute.', 'ovos-codesafe'),
				wp_date('H:i', $failed), self::ago(time() - $failed));
		}
		if(is_array($record) === false)
		{
			return __('no ruleset yet — the first request after saving pulls it from codesafe (then every five minutes).', 'ovos-codesafe');
		}
		// planted, sealed under another key, or unsealed: the kernel judges nothing by it and pulls the ruleset whole
		if($ruleset === null)
		{
			return __('no ruleset in use — the stored one is not sealed under this site\'s key (another key, an older plugin version, or not written by this plugin) and is ignored; the ruleset is pulled whole from codesafe at the end of this request.', 'ovos-codesafe');
		}
		// what the pull writes in a refused record's place while the console does not answer; a kernel without isRefused() writes none
		if(method_exists($ruleset, 'isRefused') && $ruleset->isRefused() && $failed > 0)
		{
			return __('no ruleset in use — the stored one was not sealed under this site\'s key and codesafe has not answered the pull that replaces it yet: nothing is blocked now; it is asked again every minute.', 'ovos-codesafe');
		}
		// the same stand-in written for codesafe's 401 to this key: the interval applies
		if(method_exists($ruleset, 'isRefused') && $ruleset->isRefused())
		{
			return __('no ruleset in use — codesafe refused this site\'s API key at the last pull (a key rotated, or its project switched off or deleted): nothing is blocked now; it is asked again every five minutes.', 'ovos-codesafe');
		}
		// the rules as a request is judged now: none past its expiry, one stepped back here observing; a kernel without current() keeps them as stored
		$rules = (method_exists($ruleset, 'current') ? $ruleset->current(time()) : $ruleset)->rules;
		$blocks = 0;
		$offered = 0;
		$stepped = 0;
		foreach($rules as $rule)
		{
			// `block`, or `proven` from a codesafe before rule modes
			if(is_array($rule) && Ruleset::blocks($rule['mode'] ?? ''))
			{
				$blocks++;
				// a machine's block that names the capability a user must hold to stop it here; a kernel without trials offers none
				if(self::offersKept() && isset(Ruleset::trialOf($rule)['can']))
				{
					$offered++;
				}
			}
			// the decision's second the step back holds under, kept on the rule it turned to observe
			if(is_array($rule) && isset($rule['stepped']))
			{
				$stepped++;
			}
		}
		$fetchedAt = $ruleset->fetchedAt;
		$pulled = $fetchedAt > 0
			? sprintf(
				/* translators: 1: a time of day, 2: how long ago, such as "3 minutes" (ago()) */
				__('pulled %1$s (%2$s ago)', 'ovos-codesafe'), wp_date('H:i', $fetchedAt), self::ago(time() - $fetchedAt))
			: __('never pulled', 'ovos-codesafe');
		$network = function_exists('is_multisite') && is_multisite();
		$blocking = $this->config->shieldEnforce()
			? __('blocking ON — a request a rule set to BLOCK matches is answered 403', 'ovos-codesafe')
			: __('blocking off — every match is reported, nothing is refused', 'ovos-codesafe');
		// a sentence of its own: the line may go on with another (the route sentence, the unusable pull)
		$line = sprintf(
			/* translators: 1: number of live rules, 2: number of rules set to block, 3: when the ruleset was pulled, 4: the blocking state */
			_n('%1$d rule live, %2$d of them set to BLOCK — %3$s · %4$s', '%1$d rules live, %2$d of them set to BLOCK — %3$s · %4$s', count($rules), 'ovos-codesafe'),
			count($rules), $blocks, $pulled, $blocking) . '.';
		if($offered > 0)
		{
			$line .= ' ' . sprintf($network
				/* translators: %d: number of rules set to block that a network administrator may stop blocking on every site of the network */
				? _n('%d of them a network administrator may stop blocking on every site of this network: when it refuses a request from the browser of a user who writes here, an admin notice shows it to those who may switch plugins off on the network, its buttons posting to wp-admin/admin-post.php — a rule that refuses that page leaves the offer unanswered.',
					'%d of them a network administrator may stop blocking on every site of this network: when one refuses a request from the browser of a user who writes here, an admin notice shows it to those who may switch plugins off on the network, its buttons posting to wp-admin/admin-post.php — a rule that refuses that page leaves the offer unanswered.', $offered, 'ovos-codesafe')
				/* translators: %d: number of rules set to block that an administrator may stop blocking on this site */
				: _n('%d of them an administrator may stop blocking here: when it refuses a request from the browser of a user who writes here, an admin notice shows it to those who may switch plugins off, its buttons posting to wp-admin/admin-post.php — a rule that refuses that page leaves the offer unanswered.',
					'%d of them an administrator may stop blocking here: when one refuses a request from the browser of a user who writes here, an admin notice shows it to those who may switch plugins off, its buttons posting to wp-admin/admin-post.php — a rule that refuses that page leaves the offer unanswered.', $offered, 'ovos-codesafe'),
				$offered);
		}
		if($stepped > 0)
		{
			$line .= ' ' . sprintf($network
				/* translators: %d: number of rules an administrator stopped blocking on the sites of the network */
				? _n('%d stopped by an administrator who confirmed it: it only reports on the sites of this network for 30 days from the stop, or until codesafe sets it again.',
					'%d stopped by administrators who confirmed them: they only report on the sites of this network for 30 days from each stop, or until codesafe sets them again.', $stepped, 'ovos-codesafe')
				/* translators: %d: number of rules an administrator stopped blocking on this site */
				: _n('%d stopped here by an administrator who confirmed it: it only reports on this site for 30 days from the stop, or until codesafe sets it again.',
					'%d stopped here by administrators who confirmed them: they only report on this site for 30 days from each stop, or until codesafe sets them again.', $stepped, 'ovos-codesafe'),
				$stepped);
		}
		$again = self::againSentence(self::blocksAgain($rules));
		if($again !== '')
		{
			$line .= ' ' . $again;
		}
		if($this->fileUnusable($kernel))
		{
			$line .= ' ' . __('The record file on disk does not read under this site\'s key: the copy in memory judges until the next pull writes the file again, within five minutes; if it does not, the folder is not writable.', 'ovos-codesafe');
		}
		if($ruleset->usable === false)
		{
			$line .= ' ' . __('The last pull carried a ruleset this version cannot run; the rules above are the ones kept.', 'ovos-codesafe');
		}
		
		return $line;
	}
	
	/**
	 * The blocks stopped here that refuse again under the decision they were
	 * stopped under — their step back ended Ruleset::STEP_LIFE after it was
	 * written, or the record that kept it was replaced, lost or pulled whole,
	 * while codesafe still serves the block — of $rules as a
	 * request is judged by them now (Ruleset::current()): a block with no step
	 * back of its own whose trial's second is the one kept beside the record
	 * (STEPPED). The option is read only where such a block is served
	 *
	 * @param array<mixed> $rules
	 * @return list<int>
	 */
	protected static function blocksAgain(
		array $rules,
	): array
	{
		// another plugin's older kernel without trials keeps no step back
		if(method_exists(Ruleset::class, 'trialOf') === false)
		{
			return [];
		}
		$again = [];
		$kept = null;
		foreach($rules as $rule)
		{
			$at = is_array($rule) ? (Ruleset::trialOf($rule)['at'] ?? null) : null;
			if(is_int($at) === false || isset($rule['stepped']) || Ruleset::blocks($rule['mode'] ?? '') === false || is_int($rule['id'] ?? null) === false)
			{
				continue;
			}
			$kept ??= self::stepsKept();
			if(($kept[$rule['id']] ?? null) === $at)
			{
				$again[] = $rule['id'];
			}
		}
		
		return $again;
	}
	
	/**
	 * What the status line and an administrator's admin notice say of the
	 * blocks stopped here that refuse again (blocksAgain()): which, why, and
	 * what to do; '' for none
	 *
	 * @param list<int> $again
	 */
	protected static function againSentence(
		array $again,
	): string
	{
		if($again === [])
		{
			return '';
		}
		$network = function_exists('is_multisite') && is_multisite();
		
		return sprintf($network
			/* translators: %s: the numbers of the rules, such as "106, 107" */
			? _n('Rule %s, which a network administrator stopped, blocks again: the stop ended (a stop lasts 30 days) or the record that kept it was replaced, and codesafe still serves that block. Stop it again from its next refusal, or in codesafe.',
				'Rules %s, which network administrators stopped, block again: the stops ended (a stop lasts 30 days) or the record that kept them was replaced, and codesafe still serves those blocks. Stop each again from its next refusal, or in codesafe.', count($again), 'ovos-codesafe')
			/* translators: %s: the numbers of the rules, such as "106, 107" */
			: _n('Rule %s, which an administrator stopped here, blocks again: the stop ended (a stop lasts 30 days) or the record that kept it was replaced, and codesafe still serves that block. Stop it again from its next refusal, or in codesafe.',
				'Rules %s, which administrators stopped here, block again: the stops ended (a stop lasts 30 days) or the record that kept them was replaced, and codesafe still serves those blocks. Stop each again from its next refusal, or in codesafe.', count($again), 'ovos-codesafe'),
			implode(', ', $again));
	}
	
	/**
	 * Whether the store keeps its record in memory (APCu) and in a file, and
	 * the file's record does not read sealed under this site's key — gone,
	 * damaged, planted — while the status line read a good copy from memory:
	 * the kernel judges by that copy, and a process without it reads the
	 * file. The next pull writes both again. False on any error
	 */
	protected function fileUnusable(
		Kernel $kernel,
	): bool
	{
		try
		{
			$store = $kernel->store();
			if($store->hasApcu() === false || $store->file === '' || method_exists(Kernel::class, 'sealKey') === false)
			{
				return false;
			}
			$record = is_link($store->file) || is_file($store->file) === false ? null : json_decode((string)file_get_contents($store->file), true);
			$ruleset = is_array($record) ? Ruleset::fromRecord($record, Kernel::sealKey($this->config->apiKey()),
				array_map(static fn(Platform $platform): string => $platform->name(), $kernel->platforms())) : null;
			
			// a stand-in the kernel sealed for a key codesafe refused reads: memory holds the same
			return $ruleset === null;
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/**
	 * $seconds as the status line says how long ago, in the plugin's own
	 * words: seconds, minutes, hours or days, the whole ones
	 */
	public static function ago(
		int $seconds,
	): string
	{
		$seconds = max(0, $seconds);
		[$count, $words] = match(true)
		{
			/* translators: %d: a number of seconds */
			$seconds < 60 => [$seconds, _n('%d second', '%d seconds', $seconds, 'ovos-codesafe')],
			/* translators: %d: a number of minutes */
			$seconds < 3600 => [intdiv($seconds, 60), _n('%d minute', '%d minutes', intdiv($seconds, 60), 'ovos-codesafe')],
			/* translators: %d: a number of hours */
			$seconds < 86400 => [intdiv($seconds, 3600), _n('%d hour', '%d hours', intdiv($seconds, 3600), 'ovos-codesafe')],
			/* translators: %d: a number of days */
			default => [intdiv($seconds, 86400), _n('%d day', '%d days', intdiv($seconds, 86400), 'ovos-codesafe')],
		};
		
		return sprintf($words, $count);
	}
	
	/**
	 * The token of the browser session that sent the request, as the layers
	 * before WordPress make it (Prepend::whoOf()): the login cookie by the
	 * name WordPress gives it (LOGGED_IN_COOKIE), under the seal key the
	 * store is sealed with. $server and $cookies as the browser sent them:
	 * WordPress slashes the superglobals after plugins_loaded
	 * (wp_magic_quotes()), and a slashed value gives another token than the
	 * early layers'. Unchecked here: only a session WordPress proved is
	 * vouched for (vouchFor()) or shown an offer (offersShown()). Null
	 * without that cookie, without a key, and beside a kernel that keeps no
	 * offers
	 *
	 * @param array<string, mixed> $server
	 * @param array<string, mixed> $cookies
	 */
	public function who(
		array $server,
		array $cookies,
	): ?string
	{
		try
		{
			if(self::offersKept() === false || defined('LOGGED_IN_COOKIE') === false)
			{
				return null;
			}
			
			return Prepend::whoOf($cookies, $server, Kernel::sealKey($this->config->apiKey()), [(string)LOGGED_IN_COOKIE]);
		}
		catch(Throwable)
		{
			return null;
		}
	}
	
	/**
	 * The token a refusal of this request keeps an offer for (who()), only
	 * beside the proof that the browser opened wp-admin as the session's
	 * user (Prepend::provenWho(), proveBrowser()); null otherwise. A copy
	 * of the adapter's class older than Prepend's method gives the token
	 * alone, as it did
	 *
	 * @param array<string, mixed> $server
	 * @param array<string, mixed> $cookies
	 */
	public function offerWho(
		array $server,
		array $cookies,
	): ?string
	{
		try
		{
			if(self::offersKept() === false || defined('LOGGED_IN_COOKIE') === false)
			{
				return null;
			}
			
			return method_exists(Prepend::class, 'provenWho')
				? Prepend::provenWho($cookies, $server, Kernel::sealKey($this->config->apiKey()), [(string)LOGGED_IN_COOKIE])
				: $this->who($server, $cookies);
		}
		catch(Throwable)
		{
			return null;
		}
	}
	
	/**
	 * The proof that this browser opened wp-admin as the user of its login
	 * cookie (Prepend::browserProof()), set beside that cookie where it lacks
	 * it, on an admin screen alone: there WordPress signs a user in by the
	 * auth cookie and never by the login cookie (adminScreen()), so a login
	 * cookie copied into another browser never gets it, and no refusal of
	 * that browser keeps an offer (Prepend::provenWho()). For as long as the
	 * login cookie's own time, on the site's cookie path, HttpOnly, Secure
	 * where the login cookie is. Nothing once the page has sent its headers.
	 * What it set, [name, value], null for nothing. Never throws
	 *
	 * @param array<string, mixed> $cookies
	 * @return ?array{0: string, 1: string}
	 */
	public function proveBrowser(
		string $who,
		array $cookies,
	): ?array
	{
		try
		{
			if(self::adminScreen() === false || headers_sent() || method_exists(Prepend::class, 'browserProof') === false)
			{
				return null;
			}
			$seal = Kernel::sealKey($this->config->apiKey());
			$name = Prepend::browserCookie($seal);
			$proof = Prepend::browserProof($who, $seal);
			if(($cookies[$name] ?? null) === $proof)
			{
				return null;
			}
			$login = defined('LOGGED_IN_COOKIE') ? $cookies[(string)constant('LOGGED_IN_COOKIE')] ?? '' : '';
			// as core sets the login cookie: Secure only where the site's home is https too
			$secure = function_exists('is_ssl') && is_ssl() && function_exists('get_option') && str_starts_with((string)get_option('home'), 'https:');
			$set = setcookie($name, $proof, [
				'expires' => (int)(explode('|', is_string($login) ? $login : '')[1] ?? 0),
				'path' => defined('COOKIEPATH') && is_string(constant('COOKIEPATH')) && constant('COOKIEPATH') !== '' ? (string)constant('COOKIEPATH') : '/',
				'domain' => defined('COOKIE_DOMAIN') && is_string(constant('COOKIE_DOMAIN')) ? (string)constant('COOKIE_DOMAIN') : '',
				'secure' => $secure,
				'httponly' => true,
				'samesite' => 'Lax',
			]);
			
			return $set ? [$name, $proof] : null;
		}
		catch(Throwable)
		{
			// the browser's refusals keep no offer until a later admin screen sets it
			return null;
		}
	}
	
	/**
	 * Whether this request is an admin screen — a site's, the network's or a
	 * user's — where WordPress signs a user in by the auth cookie alone
	 * (wp_validate_logged_in_cookie() reads no login cookie there);
	 * admin-ajax.php and admin-post.php are none
	 */
	protected static function adminScreen(): bool
	{
		foreach(['WP_BLOG_ADMIN', 'WP_NETWORK_ADMIN', 'WP_USER_ADMIN'] as $constant)
		{
			if(defined($constant) && constant($constant) === true)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * The browser session that sent this request vouched for
	 * (Kernel::vouch()): the kernel keeps an offer only for a vouched
	 * session's refusal, so a login cookie anyone can make up never fills
	 * the record. A session WordPress proved by the login cookie ($caller's
	 * `session`, cookieSession()) of a user who holds VOUCH_CAPABILITY on
	 * this site; the kernel writes once a VOUCH_AGAIN per session, and in
	 * between nothing else is read or written. Not asked on the calls a page
	 * sends by itself and often — REST and XML-RPC ($api), Ajax (the
	 * heartbeat among them), cron: a page the user opens vouches. Before it
	 * writes, that user's other sessions WordPress ended go, and the oldest
	 * of the rest where they would make more than SESSIONS_PER_USER
	 * (crowded()), so one account's many sign-ins never crowd out other
	 * users' offers. The writes wait for the end of the request
	 * (settleVouch()), after the visitor is let go: the page the user opened
	 * — the first after a sign-in among them — waits for none of them, and
	 * a refusal of that browser's next request finds the session vouched
	 * for. A vouch the store did
	 * not take is not asked again for Ruleset::VOUCH_AGAIN, kept in a
	 * transient (VOUCH_FAILED) where no APCu keeps the kernel's word past the
	 * request (vouchMemo()). Whose session it is is kept beside it
	 * (rememberSession()), never in the record. A user who lost
	 * VOUCH_CAPABILITY by a route no hook tells of — a capability taken, a
	 * role editor — loses every session's vouch at the first page they open
	 * while the record still vouches for that one. Never throws
	 *
	 * @param array{session?: bool} $caller
	 * @param array<string, mixed> $server
	 * @param array<string, mixed> $cookies
	 */
	public function vouchFor(
		array $caller,
		array $server,
		array $cookies,
		bool $api,
	): bool
	{
		try
		{
			if($api || ($caller['session'] ?? false) !== true || self::offersKept() === false || (function_exists('wp_doing_ajax') && wp_doing_ajax())
				|| (function_exists('wp_doing_cron') && wp_doing_cron()))
			{
				return false;
			}
			$who = $this->who($server, $cookies);
			if($who === null)
			{
				return false;
			}
			$key = hash('sha256', $who);
			$now = time();
			$user = (int)get_current_user_id();
			// the record this request is judged by, read once a request anyway
			$stored = $this->kernel()->ruleset();
			if(current_user_can(self::VOUCH_CAPABILITY) !== true)
			{
				// the sessions option asked only where the record still vouches for this session
				if($stored !== null && method_exists($stored, 'vouches') && $stored->vouches($key, $now))
				{
					$this->withdraw(array_values(array_unique([...self::sessionsOf($user), $key])));
				}
				
				return false;
			}
			// on an admin screen, the browser's proof beside its login cookie: its refusals keep offers
			$this->proveBrowser($who, $cookies);
			// vouched for within the hour: the kernel writes nothing, and nothing is read or written here either
			if($stored !== null && $stored->withVouch($key, $now) === $stored)
			{
				return true;
			}
			// the record's write under its lock and the options': at the end of the request, once, after the visitor is let go
			if($this->vouchDue === null)
			{
				register_shutdown_function(self::behindGuard([$this, 'settleVouch']));
			}
			$this->vouchDue = [$who, $key, $now, $user, self::sessionToken($cookies)];
			
			return true;
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/**
	 * PHP's shutdown after a request vouchFor() found a vouch due on: the
	 * visitor let go where PHP can (Sender::releaseVisitor(); WordPress has
	 * flushed the page at its own shutdown already), then the user's ended
	 * and surplus sessions withdrawn (crowded()), the kernel's vouch written
	 * (Kernel::vouch()), and whose session it is kept (remembered()): the
	 * sessions option written once for both, and not at all where neither
	 * changed it. A vouch the store did not take is not asked again for
	 * Ruleset::VOUCH_AGAIN, kept in a transient (VOUCH_FAILED) where no APCu
	 * keeps the kernel's word (vouchMemo()). Once; never throws
	 */
	public function settleVouch(): void
	{
		$due = $this->vouchDue;
		$this->vouchDue = null;
		if($due === null)
		{
			return;
		}
		try
		{
			[$who, $key, $now, $user, $token] = $due;
			// an older Sender.php, met while an update copies the files, has no release of its own
			if(method_exists(Sender::class, 'releaseVisitor'))
			{
				Sender::releaseVisitor();
			}
			$memo = $this->vouchMemo();
			// when the store did not take it, as vouchFailed() keeps it
			if($memo !== null && is_int(get_transient(self::VOUCH_FAILED . $key)))
			{
				return;
			}
			$read = self::sessions($now);
			$sessions = $this->crowded($read, $key, $user);
			$vouched = $this->kernel()->vouch($who, $now);
			// the row of a later refusal names this user, and shows a button only while this session holds (offerStanding()); a
			// database write costs more than all the rest, so the sessions crowded() withdrew leave the option in the same one
			$kept = $vouched ? self::remembered($sessions, $key, $user, $token, $now) : $sessions;
			if($kept !== $read)
			{
				self::writeSessions($kept);
			}
			if($vouched === false)
			{
				$failed = $memo?->vouchFailedAt($key) ?? 0;
				if($failed !== 0)
				{
					set_transient(self::VOUCH_FAILED . $key, $failed, Ruleset::VOUCH_AGAIN);
				}
			}
		}
		catch(Throwable)
		{
			// asked again at the session's next page
		}
	}
	
	/**
	 * $sessions (sessions()) once session $key of user $user may be vouched
	 * for: the user's other sessions WordPress no longer holds
	 * (sessionHolds()) withdrawn from the record (withdraw()) and left out —
	 * a store of sessions that tells no hook (sessionsChanged()) ends them
	 * unheard — then, where the user holds SESSIONS_PER_USER others or more,
	 * the oldest of them — the soonest to lapse — alike, so that $key makes
	 * SESSIONS_PER_USER. The caller writes what is left to the option
	 *
	 * @param array<string, array{user: int, verifier: string, until: int}> $sessions
	 * @return array<string, array{user: int, verifier: string, until: int}>
	 */
	protected function crowded(
		array $sessions,
		string $key,
		int $user,
	): array
	{
		$others = array_filter($sessions, static fn(array $session, string $held): bool => $session['user'] === $user && $held !== $key, ARRAY_FILTER_USE_BOTH);
		$going = array_keys(array_filter($others, static fn(array $session): bool => self::sessionHolds($user, $session['verifier']) === false));
		$others = array_diff_key($others, array_flip($going));
		if(count($others) >= self::SESSIONS_PER_USER)
		{
			// the soonest to lapse first; of those noted in one second, the one noted first
			uasort($others, static fn(array $one, array $other): int => $one['until'] <=> $other['until']);
			$going = [...$going, ...array_keys(array_slice($others, 0, count($others) - self::SESSIONS_PER_USER + 1, true))];
		}
		$this->withdraw($going, false);
		
		return array_diff_key($sessions, array_flip($going));
	}
	
	/**
	 * The kernel's store where it keeps a vouch it did not take for this
	 * request alone (no APCu: Store::vouchFailed()) and can tell it
	 * (Store::vouchFailedAt()): vouchFor() keeps that in a transient. Null
	 * where APCu keeps it for the pool, and beside a store that cannot tell
	 */
	protected function vouchMemo(): ?Store
	{
		$kernel = $this->kernel();
		$store = method_exists($kernel, 'store') ? $kernel->store() : null;
		
		return $store !== null && method_exists($store, 'hasApcu') && method_exists($store, 'vouchFailedAt') && $store->hasApcu() === false ? $store : null;
	}
	
	/**
	 * The capability a user must hold to answer an offer, and to see every
	 * open one: activate_plugins, or on a network, where one record judges
	 * every site, manage_network_plugins. Such a user could switch the
	 * plugin off anyway: a script running in their browser gains nothing
	 * from the buttons it could not take already. Whatever capability the
	 * rule names
	 */
	public static function answerCapability(): string
	{
		return function_exists('is_multisite') && is_multisite() ? self::ANSWER_NETWORK_CAPABILITY : self::ANSWER_CAPABILITY;
	}
	
	/** whether this request's user holds answerCapability() */
	protected static function mayAnswer(): bool
	{
		return function_exists('current_user_can') && current_user_can(self::answerCapability()) === true;
	}
	
	/**
	 * $caller as caller() tells it, as the kernel checks a step back for it
	 * (Kernel::stepBack()): the capability the rule names counts only for a
	 * user who also holds answerCapability()
	 *
	 * @param array{can: ?Closure(string): bool} $caller
	 * @return array{can: Closure(string): bool}
	 */
	public static function answering(
		array $caller,
	): array
	{
		$can = $caller['can'];
		$caller['can'] = static fn(string $capability): bool => $can !== null && self::mayAnswer() && $can($capability) === true;
		
		return $caller;
	}
	
	/**
	 * The Shield's offers as this request's user is shown them, only where
	 * WordPress signed that user in by the login cookie (cookieSession(): an
	 * application password or a token is shown none). A user who may answer
	 * them (answerCapability(), `answer` true) sees every offer that holds
	 * (Kernel::offers()), from whichever browser it came, each `own` where it
	 * came from this one; any other such user sees the offers of their own
	 * browser session alone (Kernel::offersFor()), to read. On a network each
	 * names the site its path is under (siteOf()). Each says whose refusal
	 * it is and why no button may stop it (offerStanding()); the sessions
	 * option is read only where there is an offer to show. The record is read
	 * once, and only where the ruleset this request was judged by holds an
	 * offer (Ruleset::offersHeld()): an admin page with none reads nothing
	 * more. Nothing while the Shield is off, beside a kernel too old for this
	 * adapter, and on any error
	 *
	 * @param array<string, mixed> $server as the browser sent it: unslashed (who())
	 * @param array<string, mixed> $cookies as the browser sent them: unslashed
	 * @return array{answer: bool, offers: list<array{rule: int, at: int, key: string, method: string, path: string, query: bool, body: bool, matched: list<string>, from: ?string, ts: int, can: string, cve: string, finding: string, own: bool, site: string, user: int, name: string, login: string, roles: string, held: string, elsewhere: bool}>}
	 */
	public function offersShown(
		array $server,
		array $cookies,
	): array
	{
		$none = ['answer' => false, 'offers' => []];
		try
		{
			if($this->isEnabled() === false || self::tooOld() !== '' || self::offersKept() === false
				|| self::cookieSession(function_exists('is_user_logged_in') && is_user_logged_in()) === false)
			{
				return $none;
			}
			$answer = self::mayAnswer();
			// the ruleset this request was judged by, read once a request anyway: with no offer in it the record is not read again
			$ruleset = $this->kernel()->ruleset();
			if($ruleset === null || (method_exists($ruleset, 'offersHeld') && $ruleset->offersHeld(time()) === []))
			{
				return ['answer' => $answer, 'offers' => []];
			}
			$who = $this->who($server, $cookies);
			$own = $who === null ? null : self::sessionKey($who);
			$offers = [];
			$sessions = null;
			$pinned = null;
			// one read of the record: every offer for a user who may answer them, this browser session's own told by its key
			foreach($answer ? $this->kernel()->offers() : ($who === null ? [] : $this->kernel()->offersFor($who)) as $offer)
			{
				// asked of the database once, where there is an offer to show
				$pinned ??= $this->pinned();
				$sessions ??= self::sessions(time());
				$offers[] = $offer + ['own' => $own !== null && $offer['key'] === $own, 'site' => self::siteOf($offer['path'], $server)]
					+ self::offerStanding($offer, $sessions[$offer['key']] ?? null, $pinned, self::blogOf($offer['path'], $server));
			}
			
			return ['answer' => $answer, 'offers' => $offers];
		}
		catch(Throwable)
		{
			return $none;
		}
	}
	
	/**
	 * The key the record keeps browser session $who by, as the kernel makes
	 * it (Kernel::whoKey()): a sha256 in hex; null for a token that is none
	 */
	protected static function sessionKey(
		string $who,
	): ?string
	{
		return $who === '' || strlen($who) > Facts::WHO_MAX ? null : hash('sha256', $who);
	}
	
	/**
	 * On a network, the site an offer's path is under as its row names it:
	 * the one WordPress routes that path to on this request's host
	 * (get_site_by_path(), as ms-settings.php reads the host), its domain and
	 * path. '' on a single site and where WordPress finds none
	 *
	 * @param array<string, mixed> $server
	 */
	protected static function siteOf(
		string $path,
		array $server,
	): string
	{
		if(function_exists('is_multisite') === false || is_multisite() === false || function_exists('get_site_by_path') === false)
		{
			return '';
		}
		$host = (string)preg_replace('~:(?:80|443)$~D', '', strtolower(is_string($server['HTTP_HOST'] ?? null) ? $server['HTTP_HOST'] : ''));
		$site = get_site_by_path($host, $path);
		
		return is_object($site) ? (string)($site->domain ?? '') . (string)($site->path ?? '') : '';
	}
	
	/**
	 * What the settings page's coverage row adds on a network ($multisite)
	 * with BASIC coverage, nothing of the plugin running before WordPress
	 * ($prepend: Prepend::status()'s state): the must-use stage of a site
	 * other than the main one keeps no offer, so a block refused there is
	 * never offered to stop. '' otherwise, and where the Shield is not
	 * available at all
	 */
	public static function networkOfferLine(
		bool $multisite,
		string $prepend,
	): string
	{
		return $multisite && in_array($prepend, ['active', 'legacy', 'unavailable'], true) === false
			? __('On this network, a request refused on a site other than the main one is never offered to stop: with BASIC coverage only the main site keeps such offers.', 'ovos-codesafe')
			: '';
	}
	
	/**
	 * On a network, the id of the site an offer's path is under, as siteOf()
	 * finds it: where the rule's capability is asked (userCan()). 0 on a
	 * single site and where WordPress finds none
	 *
	 * @param array<string, mixed> $server
	 */
	protected static function blogOf(
		string $path,
		array $server,
	): int
	{
		if(function_exists('is_multisite') === false || is_multisite() === false || function_exists('get_site_by_path') === false)
		{
			return 0;
		}
		$host = (string)preg_replace('~:(?:80|443)$~D', '', strtolower(is_string($server['HTTP_HOST'] ?? null) ? $server['HTTP_HOST'] : ''));
		$site = get_site_by_path($host, $path);
		
		return is_object($site) ? (int)($site->blog_id ?? 0) : 0;
	}
	
	/**
	 * Whose refusal $offer is, as its row names them, and why no button may
	 * stop it. `user` is the id of the user WordPress holds for the offer's
	 * session ($session, sessions()), 0 where it knows none: a session never
	 * vouched for here, one past its vouch, a user deleted since; `name`,
	 * `login` and `roles` as the row shows them. `held` says in plain words
	 * why no button is shown, '' where they are: the user is still there,
	 * the session WordPress signed them in with still holds, nothing pins
	 * the Shield on here ($pinned, pinned()), the user is the one asking (an
	 * administrator stops their own refusals alone, from any of their
	 * browsers), and on the site the path is under ($blog) the user could
	 * switch the plugin off themselves (answerCapability()) and holds the
	 * capability the rule names. Anyone
	 * else's refusal is stopped in codesafe, or by an administrator who sends
	 * the same request from their own browser: `elsewhere` says that alone
	 * keeps the row from its buttons
	 *
	 * @param array{can: string} $offer
	 * @param ?array{user: int, verifier: string, until: int} $session
	 * @return array{user: int, name: string, login: string, roles: string, held: string, elsewhere: bool}
	 */
	protected static function offerStanding(
		array $offer,
		?array $session,
		string $pinned,
		int $blog,
	): array
	{
		$user = $session === null || function_exists('get_userdata') === false ? false : get_userdata($session['user']);
		if($user instanceof WP_User === false)
		{
			return ['user' => 0, 'name' => '', 'login' => '', 'roles' => '',
				'held' => __('Not offered to stop: WordPress no longer knows the signed-in session that sent it.', 'ovos-codesafe'), 'elsewhere' => false];
		}
		$named = ['user' => (int)$user->ID, 'name' => (string)$user->display_name, 'login' => (string)$user->user_login, 'roles' => self::roleNames($user)];
		$holds = self::sessionHolds($named['user'], $session['verifier']);
		// a user who could not switch the plugin off here: their browser, or a script in it, never brings a button to anyone
		$elsewhere = $holds && $pinned === '' && self::userCan($named['user'], self::answerCapability(), $blog) === false;
		$network = function_exists('is_multisite') && is_multisite();
		$held = match(true)
		{
			$holds === false => __('Not offered to stop: the session that sent it has ended, signed out or its login expired.', 'ovos-codesafe'),
			$pinned !== '' => $pinned,
			$elsewhere => sprintf($network
				/* translators: %s: a user's login name */
				? __('Not offered to stop: %s may not switch plugins off on this network. The block can be stopped in codesafe, or here by a network administrator who sends the same request from their own browser.', 'ovos-codesafe')
				/* translators: %s: a user's login name */
				: __('Not offered to stop: %s may not switch plugins off on this site. The block can be stopped in codesafe, or here by an administrator who sends the same request from their own browser.', 'ovos-codesafe'),
				$named['login']),
			// an administrator stops their own refusals alone, from any of their browsers
			$named['user'] !== (function_exists('get_current_user_id') ? (int)get_current_user_id() : 0) => sprintf(
				/* translators: %s: a user's login name */
				__('Not offered to stop here: it was refused for another user, %s. They can stop it from their own browser, or it can be stopped in codesafe.', 'ovos-codesafe'),
				$named['login']),
			self::userCan($named['user'], $offer['can'], $blog) === false => sprintf(
				/* translators: 1: a user's login name, 2: a WordPress capability, such as edit_posts */
				__('Not offered to stop: %1$s does not hold %2$s, which this rule asks of whoever sent the request.', 'ovos-codesafe'), $named['login'], $offer['can']),
			default => '',
		};
		
		return $named + ['held' => $held, 'elsewhere' => $elsewhere];
	}
	
	/** a user's roles on this site by the names WordPress shows them, comma-separated; a role it does not name by its slug */
	protected static function roleNames(
		WP_User $user,
	): string
	{
		$names = function_exists('wp_roles') ? wp_roles()->role_names : [];
		$named = [];
		foreach((array)$user->roles as $role)
		{
			$name = is_string($names[$role] ?? null) ? $names[$role] : (string)$role;
			$named[] = function_exists('translate_user_role') ? translate_user_role($name) : $name;
		}
		
		return implode(', ', $named);
	}
	
	/**
	 * Whether WordPress still holds user $user's session that $verifier names
	 * (WP_Session_Tokens, whichever store the site uses), not expired: a
	 * session that signed out, or whose sessions were destroyed, holds no
	 * longer. False where it cannot tell
	 */
	protected static function sessionHolds(
		int $user,
		string $verifier,
	): bool
	{
		if(class_exists(WP_Session_Tokens::class) === false)
		{
			return false;
		}
		// the store's own reading, protected: asked as WP_Session_Tokens::verify() asks it, by the verifier alone
		$session = (fn(string $verifier): ?array => $this->get_session($verifier))->call(WP_Session_Tokens::get_instance($user), $verifier);
		
		return is_array($session) && is_int($session['expiration'] ?? null) && $session['expiration'] >= time();
	}
	
	/** whether user $user holds $capability on site $blog (0: this one), as a block's step back asks it of the user whose refusal it is */
	protected static function userCan(
		int $user,
		string $capability,
		int $blog,
	): bool
	{
		if($capability === '' || function_exists('user_can') === false)
		{
			return false;
		}
		$switch = $blog > 0 && function_exists('switch_to_blog') && function_exists('get_current_blog_id') && $blog !== get_current_blog_id();
		if($switch)
		{
			switch_to_blog($blog);
		}
		try
		{
			return user_can($user, $capability) === true;
		}
		finally
		{
			if($switch)
			{
				restore_current_blog();
			}
		}
	}
	
	/**
	 * Why no one here could switch the Shield off, in plain words, so that no
	 * button stops a block: the plugin loaded otherwise than from the plugins
	 * list (activeInDatabase() false, or a database that cannot tell), or a
	 * CODESAFE_* constant holding detection or blocking on. '' where an
	 * administrator could
	 */
	protected function pinned(): string
	{
		foreach(['shield_detect', 'shield_enforce'] as $key)
		{
			if($this->config->isConstant($key) && (bool)$this->config->get($key))
			{
				return __('Not offered to stop: this site\'s configuration pins the Shield on. Change it there.', 'ovos-codesafe');
			}
		}
		try
		{
			$listed = self::activeInDatabase();
		}
		catch(Throwable)
		{
			$listed = false;
		}
		
		return $listed ? '' : __('Not offered to stop: this plugin is not switched on in the plugins list, a must-use plugin or this site\'s configuration loads it, so it cannot be switched off here. Change it there.', 'ovos-codesafe');
	}
	
	/**
	 * The sessions vouched for here and whose they are (SESSIONS), those
	 * still within their vouch at $now; an entry of another shape is left out
	 *
	 * @return array<string, array{user: int, verifier: string, until: int}>
	 */
	protected static function sessions(
		int $now,
	): array
	{
		$stored = function_exists('get_site_option') ? get_site_option(self::SESSIONS, []) : [];
		$sessions = [];
		foreach(is_array($stored) ? $stored : [] as $key => $entry)
		{
			if(is_string($key) && is_array($entry) && is_int($entry['user'] ?? null) && is_string($entry['verifier'] ?? null) && is_int($entry['until'] ?? null)
				&& $entry['until'] > $now)
			{
				$sessions[$key] = ['user' => $entry['user'], 'verifier' => $entry['verifier'], 'until' => $entry['until']];
			}
		}
		
		return $sessions;
	}
	
	/**
	 * Session $key, just vouched for, as user $user's session that $token
	 * names: kept for Ruleset::VOUCH_LIFE, the VOUCHED_MAX vouched for last,
	 * as the record keeps its vouches. Written once a VOUCH_AGAIN at most,
	 * as the kernel writes its vouch; nothing for a user or a token that is
	 * none
	 *
	 * @param array<string, array{user: int, verifier: string, until: int}>|null $sessions what sessions() read, null to read it
	 */
	protected static function rememberSession(
		string $key,
		int $user,
		string $token,
		int $now,
		?array $sessions = null,
	): void
	{
		$sessions ??= self::sessions($now);
		$kept = self::remembered($sessions, $key, $user, $token, $now);
		if($kept !== $sessions)
		{
			self::writeSessions($kept);
		}
	}
	
	/**
	 * $sessions with session $key kept as rememberSession() keeps it; the
	 * same array where nothing changes
	 *
	 * @param array<string, array{user: int, verifier: string, until: int}> $sessions
	 * @return array<string, array{user: int, verifier: string, until: int}>
	 */
	protected static function remembered(
		array $sessions,
		string $key,
		int $user,
		string $token,
		int $now,
	): array
	{
		if($user <= 0 || $token === '')
		{
			return $sessions;
		}
		$verifier = hash('sha256', $token);
		$held = $sessions[$key] ?? null;
		if($held !== null && $held['user'] === $user && $held['verifier'] === $verifier && $held['until'] - $now > Ruleset::VOUCH_LIFE - Ruleset::VOUCH_AGAIN)
		{
			return $sessions;
		}
		$sessions[$key] = ['user' => $user, 'verifier' => $verifier, 'until' => $now + Ruleset::VOUCH_LIFE];
		uasort($sessions, static fn(array $one, array $other): int => $other['until'] <=> $one['until']);
		
		return array_slice($sessions, 0, Ruleset::VOUCHED_MAX, true);
	}
	
	/** the sessions option written (writeShared()) */
	protected static function writeSessions(
		array $sessions,
	): void
	{
		self::writeShared(self::SESSIONS, $sessions);
	}
	
	/** option $name written as the record is shared: the network's on a network, else the site's, autoloaded only where $autoload says */
	protected static function writeShared(
		string $name,
		array|string $value,
		bool $autoload = false,
	): void
	{
		if(function_exists('is_multisite') && is_multisite())
		{
			update_site_option($name, $value);
			
			return;
		}
		update_option($name, $value, $autoload);
	}
	
	/**
	 * The blocks stopped here (STEPPED): rule id => the decision's second;
	 * an entry of another shape left out. On a single site read among the
	 * autoloaded options, as it is written: every admin page asks (offersNotice()),
	 * and an option never written would be a query on each
	 *
	 * @return array<int, int>
	 */
	protected static function stepsKept(): array
	{
		$network = function_exists('is_multisite') && is_multisite();
		$stored = match(true)
		{
			$network => get_site_option(self::STEPPED, []),
			function_exists('wp_load_alloptions') => wp_load_alloptions()[self::STEPPED] ?? [],
			default => [],
		};
		$stored = is_string($stored) ? maybe_unserialize($stored) : $stored;
		
		return array_filter(is_array($stored) ? $stored : [], static fn(mixed $at, mixed $rule): bool => is_int($rule) && is_int($at), ARRAY_FILTER_USE_BOTH);
	}
	
	/**
	 * Rule $rule's step back under decision $at kept beside the record
	 * (STEPPED), the newest Ruleset::STEPPED_MAX, as the record keeps them;
	 * an entry of the same rule replaced, as a new decision replaces it in
	 * the record. Never throws: the step back stands in the record whatever
	 * this keeps
	 */
	protected static function keepStep(
		int $rule,
		int $at,
	): void
	{
		try
		{
			$kept = self::stepsKept();
			unset($kept[$rule]);
			$kept[$rule] = $at;
			self::writeShared(self::STEPPED, array_slice($kept, -Ruleset::STEPPED_MAX, null, true), true);
		}
		catch(Throwable)
		{
			// the status line then cannot tell this block's step back ended or was lost
		}
	}
	
	/**
	 * The session token of the login cookie as the browser sent it, its third
	 * field as WordPress writes it (wp_parse_auth_cookie()); '' for none
	 *
	 * @param array<string, mixed> $cookies unslashed
	 */
	protected static function sessionToken(
		array $cookies,
	): string
	{
		$cookie = defined('LOGGED_IN_COOKIE') ? ($cookies[(string)constant('LOGGED_IN_COOKIE')] ?? null) : null;
		
		return is_string($cookie) ? (explode('|', $cookie)[2] ?? '') : '';
	}
	
	/**
	 * clear_auth_cookie: the session the login cookie of this request names
	 * no longer vouched for (withdraw()) where WordPress no longer holds it:
	 * wp_logout() destroys the session before it clears the cookies, and a
	 * cookie WordPress refuses names no session it holds. A sign-in page
	 * asked again (wp-login.php?reauth=1) clears the cookies of a session
	 * that still holds: its vouch and offers stay. Never throws
	 */
	public function signedOut(): void
	{
		try
		{
			$cookies = wp_unslash($_COOKIE);
			$who = $this->who(wp_unslash($_SERVER), $cookies);
			$cookie = defined('LOGGED_IN_COOKIE') ? $cookies[(string)constant('LOGGED_IN_COOKIE')] ?? null : null;
			if($who === null || (is_string($cookie) && function_exists('wp_validate_auth_cookie') && wp_validate_auth_cookie($cookie, 'logged_in') !== false))
			{
				return;
			}
			$this->withdraw([hash('sha256', $who)]);
		}
		catch(Throwable)
		{
			// the vouch lapses by itself, and the row shows no button once the session is gone
		}
	}
	
	/** deleted_user, remove_user_from_blog: every session of user $user no longer vouched for (withdraw()). Never throws */
	public function userGone(
		mixed $user,
	): void
	{
		try
		{
			$this->withdraw(self::sessionsOf((int)$user));
		}
		catch(Throwable)
		{
			// the row names no one and shows no button once the user is gone
		}
	}
	
	/** set_user_role, add_user_role, remove_user_role: user $user's sessions no longer vouched for where they leave them without VOUCH_CAPABILITY. Never throws */
	public function roleChanged(
		mixed $user,
	): void
	{
		try
		{
			if(function_exists('user_can') && user_can((int)$user, self::VOUCH_CAPABILITY) !== true)
			{
				$this->withdraw(self::sessionsOf((int)$user));
			}
		}
		catch(Throwable)
		{
			// the row shows no button while the user lacks the rule's capability
		}
	}
	
	/**
	 * updated_user_meta, deleted_user_meta: where WordPress's own store of
	 * sessions changed ($key `session_tokens`: a session destroyed by a
	 * sign-out, by Log Out Everywhere, by a new password), user $user's
	 * sessions noted here that it no longer holds (sessionHolds()) no longer
	 * vouched for (withdraw()), each with its offers, at once; for $user 0
	 * (every user's sessions dropped) every user's. Core fires these after
	 * its cache of the meta is cleared. A store of sessions other than the
	 * user meta fires none: its ended sessions go at their user's next vouch
	 * (crowded()). Never throws
	 */
	public function sessionsChanged(
		mixed $meta,
		mixed $user,
		mixed $key,
	): void
	{
		try
		{
			// any other meta of a user, written far more often, reads nothing
			if($key !== 'session_tokens' || class_exists(WP_Session_Tokens::class) === false)
			{
				return;
			}
			$user = (int)$user;
			$this->withdraw(array_keys(array_filter(self::sessions(time()), static fn(array $session): bool => ($user === 0 || $session['user'] === $user)
				&& self::sessionHolds($session['user'], $session['verifier']) === false)));
		}
		catch(Throwable)
		{
			// the row shows no button once its session is gone, and the vouch lapses by itself
		}
	}
	
	/** the keys of user $user's sessions vouched for (sessions()) */
	protected static function sessionsOf(
		int $user,
	): array
	{
		return array_keys(array_filter(self::sessions(time()), static fn(array $session): bool => $session['user'] === $user));
	}
	
	/**
	 * Sessions $keys no longer vouched for: left out of the sessions option
	 * (unless $option is false: the caller writes it), and out of the record
	 * with every offer kept for them (Kernel::unvouch()) where the kernel
	 * loaded can; beside one that cannot they stay vouched until their vouch
	 * lapses, their rows naming no one and showing no button
	 *
	 * @param list<string> $keys
	 */
	protected function withdraw(
		array $keys,
		bool $option = true,
	): void
	{
		if($keys === [])
		{
			return;
		}
		$sessions = $option ? self::sessions(time()) : [];
		$left = array_diff_key($sessions, array_flip($keys));
		if(count($left) !== count($sessions))
		{
			self::writeSessions($left);
		}
		if(self::offersKept() && method_exists(Kernel::class, 'unvouch'))
		{
			foreach($keys as $key)
			{
				$this->kernel()->unvouch($key);
			}
		}
	}
	
	/**
	 * admin_notices, and the network admin's: what this user's last button
	 * did (outcome(), offerResult()), then one notice with the offers this
	 * user is shown (offersShown(), offerRows()), OFFER_ROWS_SHOWN entries
	 * of them. The plugin's settings page shows them all in its own section
	 * instead (Settings::renderShieldOffers()). A user who may answer them
	 * reads besides which blocks stopped here refuse again (againNotice()),
	 * which the settings page says in its status line. Never throws
	 */
	public function offersNotice(): void
	{
		try
		{
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- which admin page this is, compared with fixed words
			$settings = ($GLOBALS['pagenow'] ?? '') === 'options-general.php' && ($_GET['page'] ?? null) === Settings::PAGE;
			$shown = $settings ? ['answer' => false, 'offers' => []] : $this->offersShown(wp_unslash($_SERVER), wp_unslash($_COOKIE));
			$rows = self::offerRows($shown['offers'], $shown['answer'], self::OFFER_ROWS_SHOWN);
			// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built escaped by offerResult(), againNotice() and offerRows()
			echo self::offerResult(...self::outcome()) . ($shown['answer'] ? $this->againNotice() : '')
				. ($rows === '' ? '' : '<div class="notice notice-warning">' . $rows . '</div>');
		}
		catch(Throwable)
		{
			// fail open: the admin page renders without the notice
		}
	}
	
	/**
	 * The blocks stopped here that refuse again (blocksAgain(),
	 * againSentence()) as a notice of its own, of the rules the kernel judges
	 * by; '' for none, and on any error
	 */
	protected function againNotice(): string
	{
		try
		{
			$ruleset = $this->kernel()->ruleset();
			$sentence = $ruleset === null ? '' : self::againSentence(self::blocksAgain($ruleset->current(time())->rules));
		}
		catch(Throwable)
		{
			$sentence = '';
		}
		
		return $sentence === '' ? '' : '<div class="notice notice-warning"><p>' . esc_html($sentence) . '</p></div>';
	}
	
	/**
	 * What this user's last button did (answered()), read once, on the page
	 * the press went back to (ANSWERED in its query) alone: its transient goes
	 * as it is read; the outcome, and the words a refusal names (refusedFor),
	 * '' for none; ['', ''] for none and for a word it does not know. Any
	 * other admin page asks the database nothing for it
	 *
	 * @return array{0: string, 1: string}
	 */
	protected static function outcome(): array
	{
		$user = function_exists('get_current_user_id') ? (int)get_current_user_id() : 0;
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- a mark compared with a fixed word: whether to read this user's own transient
		if($user <= 0 || ($_GET[self::ANSWERED] ?? null) !== '1')
		{
			return ['', ''];
		}
		$kept = get_transient(self::OUTCOME . $user);
		[$outcome, $detail] = is_array($kept) ? [$kept[0] ?? null, $kept[1] ?? null] : [$kept, ''];
		if(is_string($outcome) === false || is_string($detail) === false || in_array($outcome, self::OFFER_OUTCOMES, true) === false)
		{
			return ['', ''];
		}
		delete_transient(self::OUTCOME . $user);
		
		return [$outcome, $detail];
	}
	
	/**
	 * What an offer's button did, in plain words, as a notice
	 * (confirmOffer()'s outcome), with the words a refusal names ($detail:
	 * the row's reason for `held`, the capability for `unable`); '' for none
	 * or a word it does not know
	 */
	public static function offerResult(
		string $outcome,
		string $detail = '',
	): string
	{
		$network = function_exists('is_multisite') && is_multisite();
		[$class, $message] = match($outcome)
		{
			'stepped' => ['notice-success', $network
				? __('The Shield no longer blocks that request on any site of this network, for anyone, visitors who are not signed in included. codesafe is told, and the block returns after 30 days, or sooner when codesafe sets the rule again.', 'ovos-codesafe')
				: __('The Shield no longer blocks that request on this site, for anyone, visitors who are not signed in included. codesafe is told, and the block returns after 30 days, or sooner when codesafe sets the rule again.', 'ovos-codesafe')],
			self::OUTCOME_STEPPED_HERE => ['notice-warning', __('The Shield no longer blocks that request where WordPress loads this plugin, and codesafe is told. The layers before WordPress (the auto_prepend_file stub, the must-use plugin) still judge by the rules they read last, because the Shield\'s store cannot be written: until it can, they may still refuse that request, a visitor\'s who is not signed in included. The Shield line on the plugin\'s settings page says what to repair.', 'ovos-codesafe')],
			'dismissed' => ['notice-info', __('Dismissed. The Shield keeps blocking that request.', 'ovos-codesafe')],
			'gone' => ['notice-warning', __('That refusal is no longer offered: it was answered already, it expired after an hour, or codesafe decided on its rule again. The Shield keeps blocking it.', 'ovos-codesafe')],
			'refused' => ['notice-error', __('Nothing was changed: only an administrator who may switch plugins off here can answer a refusal, signed in, with its button on a page of this site. The Shield keeps blocking it.', 'ovos-codesafe')],
			'foreign' => ['notice-warning', __('Nothing was changed: your browser did not say the press came from a page of this site, or the request was not signed in by your WordPress login. Press the button on the notice yourself, or stop the block in codesafe. The Shield keeps blocking it.', 'ovos-codesafe')],
			'unpressed' => ['notice-warning', __('Nothing was changed: your browser did not say a person pressed the button. To stop that block, press its button yourself, or stop it in codesafe. The Shield keeps blocking it.', 'ovos-codesafe')],
			/* translators: %s: why the refusal is not offered to stop, as its row says it */
			'held' => ['notice-error', sprintf(__('Nothing was changed. %s The Shield keeps blocking it.', 'ovos-codesafe'), $detail)],
			/* translators: %s: a WordPress capability, such as edit_posts */
			'unable' => ['notice-error', sprintf(__('Nothing was changed: stopping this block asks for %s, which you do not hold. The Shield keeps blocking it.', 'ovos-codesafe'), $detail)],
			'off' => ['notice-error', $network
				? __('Nothing was changed: on this network the Shield answers a refusal on the main site alone, while it runs there and no other plugin loaded a copy of it too old for this one.', 'ovos-codesafe')
				: __('Nothing was changed: the Shield answers no refusal on this site now. It is switched off here, or another plugin loaded a copy of it too old for this one.', 'ovos-codesafe')],
			default => ['', ''],
		};
		
		return $message === '' ? '' : '<div class="notice ' . esc_attr($class) . ' is-dismissible"><p>' . esc_html($message) . '</p></div>';
	}
	
	/**
	 * The offers as the admin shows them (offerRow()). For a user who may
	 * answer ($answer), grouped by the user each was refused for, in the
	 * order of each one's oldest: each user's first row, then one line that
	 * counts the rest, folded under it, so a flood reads as one row: one
	 * user holds up to nine (three sessions, three offers each); $shown
	 * above 0 shows that many entries — a user's row with its fold — then
	 * how many rows more the settings page lists, 0 all of them; a closing
	 * line says what a press tells codesafe, where a row shown carries the
	 * Stop button (offerRow(): no `held`). Anyone else reads the rows of
	 * their own browser, as many as the kernel keeps for one session
	 * (Ruleset::OFFERS_PER_SESSION), the first, then the rest folded alike.
	 * '' for none
	 *
	 * @param list<array{rule: int, at: int, key: string, method: string, path: string, query: bool, body: bool, matched: list<string>, from: ?string, ts: int, can: string, cve: string, finding: string, own?: bool, site?: string, user?: int, name?: string, login?: string, roles?: string, held?: string, elsewhere?: bool}> $offers
	 */
	public static function offerRows(
		array $offers,
		bool $answer,
		int $shown = 0,
	): string
	{
		if($offers === [])
		{
			return '';
		}
		$groups = [];
		foreach($offers as $offer)
		{
			$groups[$answer ? (int)($offer['user'] ?? 0) : 0][] = $offer;
		}
		$shown = $answer ? $shown : 0;
		// each entry the rows it holds, its markup, and whether a row of it carries the Stop button (offerRow())
		$entries = [];
		foreach($groups as $group)
		{
			$count = count($group);
			$first = self::offerRow($group[0], $answer);
			$stoppable = $answer && array_filter($group, static fn(array $offer): bool => (string)($offer['held'] ?? '') === '') !== [];
			if($count === 1)
			{
				$entries[] = [1, $first, $stoppable];
				
				continue;
			}
			$summary = $answer
				/* translators: 1: how many refusals more, 2: the user they were refused for */
				? sprintf(esc_html(_n('%1$d more refusal for %2$s in the last hour', '%1$d more refusals for %2$s in the last hour', $count - 1, 'ovos-codesafe')),
					$count - 1, self::named($group[0]))
				/* translators: %d: how many refusals more */
				: sprintf(esc_html(_n('%d more refusal from your browser in the last hour', '%d more refusals from your browser in the last hour', $count - 1,
					'ovos-codesafe')), $count - 1);
			$entries[] = [$count, $first . '<details class="ovos-codesafe-shield-offers"><summary>' . $summary . '</summary>'
				. implode('', array_map(static fn(array $offer): string => self::offerRow($offer, $answer), array_slice($group, 1))) . '</details>', $stoppable];
		}
		$left = $shown > 0 ? array_slice($entries, $shown) : [];
		$listed = $shown > 0 ? array_slice($entries, 0, $shown) : $entries;
		$html = implode('', array_column($listed, 1));
		$more = array_sum(array_column($left, 0));
		if($more > 0)
		{
			$html .= '<p>' . sprintf(
				/* translators: 1: how many refusals more, 2: a link to the plugin's settings page */
				esc_html(_n('and %1$d more: see %2$s', 'and %1$d more: see %2$s', $more, 'ovos-codesafe')), $more,
				'<a href="' . esc_url(admin_url('options-general.php?page=' . Settings::PAGE)) . '">' . esc_html__('Settings → ovos codesafe', 'ovos-codesafe') . '</a>') . '</p>';
		}
		
		return $html . (in_array(true, array_column($listed, 2), true) ? '<p class="description">' . esc_html__('codesafe is told who stopped a block, and the block returns after 30 days, or sooner when codesafe sets the rule again; there is no undo here.', 'ovos-codesafe') . '</p>' : '');
	}
	
	/**
	 * One offer's row: whose refusal it is (named()) or that it came from
	 * this browser, when in the site's time zone, the rule, its CVE and its
	 * finding as codesafe names them, on a network the site; then what the
	 * browser sent, labelled as such and quoted, never set as the plugin's
	 * own words — the method and the path, the path cut at OFFER_PATH_SHOWN,
	 * whether it carried a query or a form body, the names of the fields the
	 * rule read, the page it was sent from, cut alike. For a user who may
	 * answer ($answer), what stopping does — the request goes through for
	 * everyone, visitors who are not signed in included — and when to
	 * dismiss, then the two forms (offerForm()), Dismiss first; where no
	 * button may stop it, why (offerStanding()), and Dismiss alone. Anyone
	 * else reads that codesafe, or an administrator who sends the same
	 * request, can stop it, where only that they could not switch the plugin
	 * off keeps a button away (`elsewhere`). Every word of the offer is
	 * escaped as written (offerText()), each free text isolated from the
	 * line's direction
	 *
	 * @param array{rule: int, at: int, key: string, method: string, path: string, query: bool, body: bool, matched: list<string>, from: ?string, ts: int, can: string, cve: string, finding: string, own?: bool, site?: string, user?: int, name?: string, login?: string, roles?: string, held?: string, elsewhere?: bool} $offer
	 */
	protected static function offerRow(
		array $offer,
		bool $answer,
	): string
	{
		$network = function_exists('is_multisite') && is_multisite();
		$held = (string)($offer['held'] ?? '');
		$named = array_filter([
			match(true)
			{
				$answer === false => '',
				($offer['own'] ?? false) === true => esc_html__('From your browser', 'ovos-codesafe'),
				// another of this user's signed-in browsers
				(int)($offer['user'] ?? 0) > 0 && function_exists('get_current_user_id') && (int)$offer['user'] === (int)get_current_user_id()
					=> esc_html__('From your account, in another browser', 'ovos-codesafe'),
				/* translators: %s: the user a request was refused for, their login, name and role */
				default => sprintf(esc_html__('Refused for %s', 'ovos-codesafe'), self::named($offer)),
			},
			esc_html(wp_date('Y-m-d H:i', $offer['ts'])),
			/* translators: %d: the Shield rule's number in codesafe */
			sprintf(esc_html__('rule %d', 'ovos-codesafe'), $offer['rule']),
			self::offerText($offer['cve']),
			self::offerText($offer['finding']),
			/* translators: %s: a site of the network, its domain and path, such as example.com/shop/ */
			($offer['site'] ?? '') === '' ? '' : sprintf(esc_html__('on %s', 'ovos-codesafe'), self::offerText($offer['site'])),
		], static fn(string $part): bool => $part !== '');
		// what the request carried, by kind and by name alone: the kernel keeps no value
		$carried = array_filter([
			$offer['query'] ? esc_html__('with a query', 'ovos-codesafe') : '',
			$offer['body'] ? esc_html__('with a form body', 'ovos-codesafe') : '',
			/* translators: %s: the names of the request's fields the rule read, such as "query:action, body:content" */
			$offer['matched'] === [] ? '' : sprintf(esc_html__('the rule read %s', 'ovos-codesafe'), self::offerText(implode(', ', $offer['matched']))),
		], static fn(string $part): bool => $part !== '');
		$html = '<div class="ovos-codesafe-shield-offer"><p>' . implode(' · ', $named) . '</p>'
			/* translators: %s: the refused request's method and path, as the browser sent them */
			. '<p>' . sprintf(esc_html__('Request, as the browser sent it: “%s”', 'ovos-codesafe'), '<bdi>' . self::offerText($offer['method'] . ' ' . self::cut($offer['path'])) . '</bdi>')
			. ($carried === [] ? '' : ' · ' . implode(' · ', $carried)) . '</p>'
			/* translators: %s: the path of the page the refused request was sent from, as the browser named it */
			. ($offer['from'] === null ? '' : '<p>' . sprintf(esc_html__('Sent from, as the browser sent it: “%s”', 'ovos-codesafe'), '<bdi>' . self::offerText(self::cut($offer['from'])) . '</bdi>') . '</p>');
		if($answer === false)
		{
			$stoppable = ($offer['elsewhere'] ?? false) === true ? ' ' . esc_html($network
				? __('If it was your own work, the block can be stopped in codesafe, or by a network administrator who sends the same request from their own browser.', 'ovos-codesafe')
				: __('If it was your own work, the block can be stopped in codesafe, or by an administrator of this site who sends the same request from their own browser.', 'ovos-codesafe')) : '';
			
			return $html . '<p>' . esc_html__('codesafe\'s Shield refused this request from your browser.', 'ovos-codesafe') . $stoppable . '</p></div>';
		}
		// no step back here; the offer can still be dropped
		if($held !== '')
		{
			return $html . '<p>' . esc_html($held) . '</p><div>' . self::offerForm($offer, self::ACTION_DISMISS, __('Dismiss', 'ovos-codesafe'), 'button-secondary') . '</div></div>';
		}
		
		return $html . '<p>' . esc_html($network
				? __('codesafe\'s Shield refused this request. Stop blocking it only if it was work someone here meant to do: the request then goes through on every site of this network for everyone, visitors who are not signed in included, and the rule only reports it for 30 days, or until codesafe sets it again. If no one here meant to send it, dismiss it: a link, an image or a script on a page can make a browser send a request its user never chose.', 'ovos-codesafe')
				: __('codesafe\'s Shield refused this request. Stop blocking it only if it was work someone here meant to do: the request then goes through on this site for everyone, visitors who are not signed in included, and the rule only reports it for 30 days, or until codesafe sets it again. If no one here meant to send it, dismiss it: a link, an image or a script on a page can make a browser send a request its user never chose.', 'ovos-codesafe'))
			. '</p>'
			. '<div>' . self::offerForm($offer, self::ACTION_DISMISS, __('Dismiss', 'ovos-codesafe'), 'button-primary')
			. self::offerForm($offer, self::ACTION_STEP_BACK, $network ? __('Stop blocking this on every site', 'ovos-codesafe') : __('Stop blocking this here', 'ovos-codesafe'), 'button-secondary')
			. '</div></div>';
	}
	
	/**
	 * Whom an offer was refused for, as its row names them: their login,
	 * then their display name — anyone may choose it: read as core's own
	 * screens show what WordPress stored, its bidi controls left out
	 * (unturned()), then escaped once and cut as the request is
	 * (offerText(), cut()) — and their roles, each isolated from the line's
	 * direction; a session WordPress no longer knows as such
	 *
	 * @param array{user?: int, name?: string, login?: string, roles?: string} $offer
	 */
	protected static function named(
		array $offer,
	): string
	{
		if(($offer['user'] ?? 0) <= 0)
		{
			return esc_html__('a signed-in session WordPress no longer knows', 'ovos-codesafe');
		}
		$roles = (string)($offer['roles'] ?? '');
		
		return '<bdi>' . self::offerText((string)($offer['login'] ?? '')) . '</bdi> (<bdi>' . self::offerText(self::cut(self::unturned((string)($offer['name'] ?? '')))) . '</bdi>'
			. ($roles === '' ? '' : ', ' . esc_html($roles)) . ')';
	}
	
	/**
	 * A display name as WordPress stored it, read once — the entities its
	 * own filters wrote (`Tom &amp; Jerry`) and those a user typed, as
	 * core's screens show them — and without its bidi controls (BIDI),
	 * characters or entities: inside its own brackets an override still
	 * turns the name around, so that it reads as another, "…(admin)". An
	 * entity the reading leaves (`&amp;rlm;` read as `&rlm;`) is text the
	 * row escapes and shows as written. A byte that starts no character
	 * reads as U+FFFD before the controls go, as the row prints it anyway
	 */
	protected static function unturned(
		string $name,
	): string
	{
		$read = html_entity_decode($name, ENT_QUOTES | ENT_HTML5, 'UTF-8');
		// escaped and read back, the text is as it was but every broken byte is U+FFFD: no mbstring needed
		$valid = htmlspecialchars_decode(htmlspecialchars($read, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'), ENT_QUOTES);
		
		return (string)preg_replace(self::BIDI, '', $valid);
	}
	
	/**
	 * An offer's words as a row prints them: every character escaped, an
	 * entity written into them shown as written, never read as one (unlike
	 * esc_html(), which leaves an entity as it is)
	 */
	protected static function offerText(
		string $text,
	): string
	{
		return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8', true);
	}
	
	/** a text of the request, or a user's display name, cut after OFFER_PATH_SHOWN characters, with an ellipsis; one of exactly that many whole */
	protected static function cut(
		string $text,
	): string
	{
		// by character: a display name may be written in any script
		return mb_strlen($text, 'UTF-8') > self::OFFER_PATH_SHOWN ? mb_substr($text, 0, self::OFFER_PATH_SHOWN, 'UTF-8') . '…' : $text;
	}
	
	/**
	 * One button of an offer's row: a form posted to admin-post.php with the
	 * action, the offer's rule, decision and session key, and a nonce
	 * WordPress makes for this user's session, this action and this offer
	 * (offerNonce()), under NONCE and without an id; no referer field, so
	 * the post carries nothing of the page it was on
	 *
	 * @param array{rule: int, at: int, key: string} $offer
	 */
	protected static function offerForm(
		array $offer,
		string $action,
		string $label,
		string $class,
	): string
	{
		return '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="display: inline-block; margin: 0 8px 8px 0;">'
			. '<input type="hidden" name="action" value="' . esc_attr($action) . '">'
			. '<input type="hidden" name="rule" value="' . esc_attr((string)$offer['rule']) . '">'
			. '<input type="hidden" name="at" value="' . esc_attr((string)$offer['at']) . '">'
			. '<input type="hidden" name="key" value="' . esc_attr($offer['key']) . '">'
			// the nonce under NONCE and without an id: a second element with core's id would answer core's scripts
			. '<input type="hidden" name="' . self::NONCE . '" value="' . esc_attr(wp_create_nonce(self::offerNonce($action, $offer['rule'], $offer['at'], $offer['key']))) . '">'
			. '<button type="submit" class="button ' . esc_attr($class) . '">' . esc_html($label) . '</button>'
			. '</form>';
	}
	
	/** the action an offer's nonce is made for: the button's action, the rule, the decision it was offered under and its session's key */
	public static function offerNonce(
		string $action,
		int $rule,
		int $at,
		string $key,
	): string
	{
		return $action . ':' . $rule . ':' . $at . ':' . $key;
	}
	
	/** admin-post: the rule of the offer the form names stopped from blocking (confirmOffer()), then back */
	public function handleStepBack(): void
	{
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- confirmOffer() checks the offer's own nonce first
		$this->answered($this->confirmOffer(true, wp_unslash($_SERVER), wp_unslash($_POST), wp_unslash($_COOKIE)));
	}
	
	/** admin-post: the offer the form names dismissed (confirmOffer()), then back */
	public function handleDismiss(): void
	{
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- confirmOffer() checks the offer's own nonce first
		$this->answered($this->confirmOffer(false, wp_unslash($_SERVER), wp_unslash($_POST), wp_unslash($_COOKIE)));
	}
	
	/**
	 * Back to the admin page the button was on (backTo()), the outcome kept
	 * for this user for OUTCOME_LIFE seconds, which that page reads once
	 * (outcome()), told by ANSWERED in its query that one waits: the outcome
	 * itself never goes into the query, where anyone could put it into a link
	 */
	protected function answered(
		string $outcome,
	): never
	{
		$user = function_exists('get_current_user_id') ? (int)get_current_user_id() : 0;
		$back = self::backTo(wp_get_referer(), admin_url());
		// `ignored`: a link anyone can make, which no one is told of; a refusal for a reason with the words that name it
		if($user > 0 && in_array($outcome, self::OFFER_OUTCOMES, true))
		{
			set_transient(self::OUTCOME . $user, in_array($outcome, ['held', 'unable'], true) ? [$outcome, $this->refusedFor] : $outcome, self::OUTCOME_LIFE);
			$back = add_query_arg(self::ANSWERED, '1', $back);
		}
		wp_safe_redirect($back);
		
		exit;
	}
	
	/**
	 * removable_query_args: ANSWERED among the fields WordPress takes out of
	 * the address bar once the page is shown, so a reload or a bookmark
	 * carries no mark
	 *
	 * @param mixed $args
	 * @return mixed
	 */
	public static function removableArgs(
		mixed $args,
	): mixed
	{
		return is_array($args) ? [...$args, self::ANSWERED] : $args;
	}
	
	/**
	 * Where a button's post goes back to: $back, the page it was on as
	 * WordPress read it (wp_get_referer(), which compares the host alone),
	 * where it is a path of this site or names the host and the port of
	 * $admin, this site's admin; $admin otherwise
	 */
	public static function backTo(
		mixed $back,
		string $admin,
	): string
	{
		if(is_string($back) === false || $back === '')
		{
			return $admin;
		}
		// a path of this site: what wp_get_referer() answers for a form's own referer field
		if(str_starts_with($back, '/') && str_starts_with($back, '//') === false && str_contains($back, '\\') === false)
		{
			return $back;
		}
		$there = parse_url($back);
		$here = parse_url($admin);
		$origin = is_array($there) ? self::origin($there) : null;
		
		return $origin !== null && is_array($here) && $origin === self::origin($here) ? $back : $admin;
	}
	
	/**
	 * A URL's host in lower case and its port, the scheme's own where it
	 * names none; null without a host, or with a scheme other than http and
	 * https
	 *
	 * @param array{scheme?: string, host?: string, port?: int} $parts parse_url()'s answer
	 */
	protected static function origin(
		array $parts,
	): ?string
	{
		$port = $parts['port'] ?? match(strtolower($parts['scheme'] ?? ''))
		{
			'http' => 80,
			'https' => 443,
			default => null,
		};
		
		return isset($parts['host']) && $port !== null ? strtolower($parts['host']) . ':' . $port : null;
	}
	
	/**
	 * What a press of an offer's button did (offerRows()): `stepped` where
	 * the kernel stopped the rule blocking (Kernel::stepBack()), `dismissed`
	 * where it dropped the offer (Kernel::dismiss()), `gone` where no such
	 * offer holds or the kernel would not take it, `refused` for a user who
	 * may not answer it, `foreign` for one who may, from a request that did
	 * not come as their press on a page of the site (the Fetch headers
	 * below) or in a session the login cookie does not prove (cookieSession()),
	 * `off` where the Shield keeps no offer now
	 * (switched off, or beside a kernel too old for this adapter), `held` for
	 * a step back the row shows no button for, `unable` for one whose rule
	 * asks a capability the user pressing lacks — those two with their words
	 * in refusedFor — `unpressed` for a step back the browser did not
	 * say a person pressed (Sec-Fetch-User ?1: a script's form.submit() sends
	 * none), which changes nothing. What answers is the user: one WordPress
	 * signed in by the login cookie (cookieSession(): no application
	 * password, no token) who holds answerCapability() — and, to stop a
	 * block, the capability the rule names, which the kernel asks again
	 * (answering()). The rest are cheap extras, not the protection: a script
	 * on a page of the site sends them as a person's press does, and only
	 * that capability keeps it from answering — a form post (never a link)
	 * to admin-post.php alone (postedToAdmin()), with the nonce WordPress
	 * made for this session, this action and this offer (offerNonce(),
	 * checked by check_admin_referer(), which ends any other request as
	 * WordPress does), Sec-Fetch-Site same-origin, Sec-Fetch-Mode navigate.
	 * The offer is the one of the session the form names by its key, as
	 * Kernel::offers() lists it, and a step back holds only while the row
	 * shows its button (offerStanding()). A request that is no such form at all —
	 * no rule, decision or key, not a post to admin-post.php — is `ignored`
	 * before its nonce is asked, and tells no one anything (answered()).
	 * Never throws, but for WordPress ending a request whose nonce does not
	 * hold
	 *
	 * @param array<string, mixed> $server unslashed
	 * @param array<string, mixed> $post unslashed
	 * @param array<string, mixed> $cookies unslashed
	 */
	public function confirmOffer(
		bool $stepBack,
		array $server,
		array $post,
		array $cookies,
	): string
	{
		$action = $stepBack ? self::ACTION_STEP_BACK : self::ACTION_DISMISS;
		$rule = self::digits($post['rule'] ?? null);
		$at = self::digits($post['at'] ?? null);
		$key = self::keyOf($post['key'] ?? null);
		// the form's own fields, posted to admin-post.php: a link or a query names nothing, and no other door answers an offer
		if($rule === null || $at === null || $key === null || ($server['REQUEST_METHOD'] ?? null) !== 'POST' || self::postedToAdmin() === false)
		{
			return 'ignored';
		}
		check_admin_referer(self::offerNonce($action, $rule, $at, $key), self::NONCE);
		try
		{
			$signedIn = function_exists('is_user_logged_in') && is_user_logged_in();
			// what keeps a request from answering is the capability, which only a user who could switch the plugin off holds
			if(self::mayAnswer() === false)
			{
				return 'refused';
			}
			// the Fetch headers are a cheap extra, never the protection: a script on a page of the site sends them as a person's press
			// does; the user who may answer is told to press it themselves
			if(($server['HTTP_SEC_FETCH_SITE'] ?? null) !== Kernel::OFFER_SITE || ($server['HTTP_SEC_FETCH_MODE'] ?? null) !== 'navigate'
				|| self::cookieSession($signedIn) === false)
			{
				return 'foreign';
			}
			// the Shield keeps no offer here now: switched off, or beside a kernel too old for this adapter
			if(self::offersKept() === false || $this->isEnabled() === false || self::tooOld() !== '')
			{
				return 'off';
			}
			$held = null;
			foreach($this->kernel()->offers() as $offer)
			{
				if($offer['rule'] === $rule && $offer['at'] === $at && $offer['key'] === $key)
				{
					$held = $offer;
					
					break;
				}
			}
			if($held === null)
			{
				return 'gone';
			}
			if($stepBack === false)
			{
				return $this->kernel()->dismiss($rule, key: $key) ? 'dismissed' : 'gone';
			}
			// the user whose refusal it is, their session and their capability, as the row asks them before it shows the button
			$standing = self::offerStanding($held, self::sessions(time())[$key] ?? null, $this->pinned(), self::blogOf($held['path'], $server));
			// the row's own reason, which the outcome repeats (refusedFor)
			if($standing['held'] !== '')
			{
				$this->refusedFor = $standing['held'];
				
				return 'held';
			}
			// the user who presses holds the rule's capability too, as the kernel asks again (answering())
			if(current_user_can($held['can']) !== true)
			{
				$this->refusedFor = $held['can'];
				
				return 'unable';
			}
			// a person's press: a script on a page that submits the form by itself sends no Sec-Fetch-User
			if(($server['HTTP_SEC_FETCH_USER'] ?? null) !== '?1')
			{
				return 'unpressed';
			}
			// the confirming request as the kernel checks it again: its user, the session, both capabilities
			$facts = self::facts($server, [], $post, $cookies, [], self::answering(self::caller($server, [], $post, $signedIn, false)), $this->sender->clientIp(),
				self::restPrefix());
			
			if($this->kernel()->stepBack($rule, $at, $facts, null, $key) === false)
			{
				return 'gone';
			}
			self::keepStep($rule, $at);
			$apcu = function_exists('apcu_enabled') && apcu_enabled();
			
			return self::stopsHereAlone(self::storeState()['state'], $apcu) ? self::OUTCOME_STEPPED_HERE : 'stepped';
		}
		catch(Throwable)
		{
			return 'refused';
		}
	}
	
	/**
	 * Whether a block stopped at this stage may still be refused by a layer
	 * before WordPress: the store's ruleset file took no record at the last
	 * pull and still reads ($state: STORE_FROZEN), so this stage keeps its
	 * record, the stop with it, in the temp copy (file()) while those layers
	 * judge by the file as it was. With APCu ($apcu) every layer reads the
	 * one record there, and a file that does not read judges nothing
	 */
	public static function stopsHereAlone(
		string $state,
		bool $apcu,
	): bool
	{
		return $state === self::STORE_FROZEN && $apcu === false;
	}
	
	/**
	 * Whether this request is a browser's post to wp-admin/admin-post.php,
	 * the one door an offer is answered at: never the command line, cron,
	 * an Ajax call, a REST request or an XML-RPC call, whatever a plugin
	 * fires there
	 */
	protected static function postedToAdmin(): bool
	{
		return PHP_SAPI !== 'cli' && ($GLOBALS['pagenow'] ?? null) === 'admin-post.php' && defined('XMLRPC_REQUEST') === false && self::servingRest() === false
			&& (function_exists('wp_doing_cron') && wp_doing_cron()) === false && (function_exists('wp_doing_ajax') && wp_doing_ajax()) === false;
	}
	
	/** a form field that holds a whole number as digits alone, at most 18 of them; null for anything else */
	protected static function digits(
		mixed $value,
	): ?int
	{
		return is_string($value) && preg_match('~^[0-9]{1,18}\z~', $value) === 1 ? (int)$value : null;
	}
	
	/** a form field that holds an offer's session key as Kernel::offers() lists it — a sha256 in lowercase hex — else null */
	protected static function keyOf(
		mixed $value,
	): ?string
	{
		return is_string($value) && preg_match('~^[0-9a-f]{64}\z~', $value) === 1 ? $value : null;
	}
	
	/**
	 * Whether the consent the early layers read lags behind this request's
	 * configuration — syncPrepend() rewrites it on every request, so a lag is
	 * a file the plugin could not write (its owner, its permissions, a
	 * read-only filesystem): 'seal' when it holds another key's seal, so
	 * those layers read no rules; 'settings' when another field differs;
	 * 'unreadable' when the file is there and does not read; '' when it is
	 * current, or there is none
	 */
	protected static function staleConsent(
		Config $config,
		string $dir,
	): string
	{
		try
		{
			$written = $dir === '' ? null : Prepend::consent($dir);
			if($written === null)
			{
				// there and unusable: the early layers judge nothing by it
				return $dir !== '' && is_file($dir . DIRECTORY_SEPARATOR . Prepend::CONSENT) ? 'unreadable' : '';
			}
			$wanted = self::consentOf($config);
			if($written['seal'] !== $wanted['seal'])
			{
				return 'seal';
			}
			foreach($wanted as $field => $value)
			{
				if(($written[$field] ?? null) !== $value)
				{
					return 'settings';
				}
			}
		}
		catch(Throwable)
		{
			// the settings page never fails over this line
		}
		
		return '';
	}
	
	/**
	 * codesafe's answer said the project's ruleset version (an ingest answer's
	 * `shield`, ovos/codesafe docs/plans/shield-auto-deploy.md P7.d): the
	 * kernel pulls on its next tick when it differs. Nothing while the
	 * shield is off, nor beside a kernel too old for this adapter (tooOld())
	 */
	public function nudge(
		string $version,
	): bool
	{
		try
		{
			return $this->isEnabled() && self::tooOld() === '' && $this->kernel()->nudge($version);
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	public function kernel(): Kernel
	{
		return $this->kernel ??= new Kernel(
			$this->config->url(),
			$this->config->apiKey(),
			new Store($this->file(), $this->prefix()),
			[$this, 'transport'],
			// a report found at a REST handler says so (judgeRoute()), one settle() makes names the user it was judged for (reportAs())
			fn(string $kind, string $message, array $extra) => $this->sender->reportRefusal($kind, $message, $this->layer === null ? $extra : $extra + ['layer' => $this->layer],
				$this->judgedFor),
			// WordPress's module: without it the pull would leave every REST, shortcode and block rule out
			platforms: Prepend::platforms(),
		);
	}
	
	/**
	 * The durable tier: the ruleset in the store directory under the name the
	 * consent drew (Prepend::rules) — JSON that is never included, and that no
	 * one can ask a web server for by name. With no store or no consent yet,
	 * or a ruleset file there that refused the last pull's record
	 * (noteWrite()), the system temp dir under a name of the install and the
	 * key (tempFile()), never APCu alone: an idle eviction (apc.ttl) would
	 * empty it, and past the ceiling a site cut off from codesafe holds its
	 * blocking rules only while there is a record to hold them
	 */
	public function file(): string
	{
		$dir = self::storeDir();
		$file = $dir === '' ? '' : Prepend::rules($dir);
		$noted = $file === '' ? null : self::storeNoted();
		// a ruleset file that refused the last pull's record: the temp copy keeps the rules current, and each pull
		// tries the file again (noteWrite())
		if($noted !== null && $noted['state'] !== '' && $noted['file'] === $file)
		{
			$file = '';
		}
		
		return $file !== '' ? $file : self::tempFile($this->prefix(), $this->config->apiKey());
	}
	
	/**
	 * The ruleset's file in the temp dir's own folder (TEMP_DIR; `$temp`, the
	 * system's when null), named by the install prefix and the key, so two
	 * installs on one box never read each other's record; the kernel seals it
	 * under the key, so a record another writer of the shared folder plants
	 * reads as none
	 */
	public static function tempFile(
		string $prefix,
		string $key,
		?string $temp = null,
	): string
	{
		$temp = rtrim($temp ?? sys_get_temp_dir(), '/\\');
		$dir = $temp . DIRECTORY_SEPARATOR . self::TEMP_DIR;
		// a folder that cannot be made or written (a file in its place, one another user of a shared temp dir made) falls
		// back to the temp dir itself: on APCu alone an idle eviction would lose the record
		if((is_dir($dir) === false && @mkdir($dir, 0700, true) === false) || is_writable($dir) === false)
		{
			$dir = $temp;
		}
		
		return $dir . DIRECTORY_SEPARATOR . 'shield-' . substr(hash('sha256', $prefix . '|' . $key), 0, 16) . '.json';
	}
	
	/**
	 * Where the store's DATA lives — the consent, the ruleset, the queued
	 * reports and the executed-file lists: the directory CODESAFE_STORE_DIR
	 * names when it is set and can be written (an absolute path OUTSIDE the
	 * document root is what it is for — security audit 2026-10-03 M13), else
	 * the stub's own directory under wp-content. '' when neither can be
	 * written
	 */
	public static function storeDir(): string
	{
		$named = defined('CODESAFE_STORE_DIR') ? trim((string)constant('CODESAFE_STORE_DIR')) : '';
		if($named !== '')
		{
			$dir = self::made(rtrim($named, '/\\'));
			if($dir !== '')
			{
				return $dir;
			}
		}
		
		return self::stubDir();
	}
	
	/**
	 * wp-content/ovos-codesafe/, made once with its deny .htaccess and
	 * index.php: where the prepend stub lives whatever CODESAFE_STORE_DIR says
	 * — the path an operator pasted into PHP's configuration never moves —
	 * and the data with it unless the constant moves that. '' when
	 * wp-content is not there or cannot be written
	 */
	public static function stubDir(): string
	{
		if(defined('WP_CONTENT_DIR') === false)
		{
			return '';
		}
		
		return self::made(rtrim((string)WP_CONTENT_DIR, '/\\') . DIRECTORY_SEPARATOR . self::DIR);
	}
	
	/**
	 * The store's directories spelled as storeDir(), stubDir() and
	 * legacyStub() spell them, creating nothing: the integrity scan reads the
	 * store and may not write. The spelling matters, since the stub and the
	 * mu-plugin carry the data directory's path as PHP source. '' for a
	 * directory that cannot be named
	 *
	 * @return array{store: string, stub: string, legacy: string}
	 */
	public static function storePaths(): array
	{
		$content = defined('WP_CONTENT_DIR') ? rtrim((string)WP_CONTENT_DIR, '/\\') : '';
		$stub = $content === '' ? '' : $content . DIRECTORY_SEPARATOR . self::DIR;
		$named = defined('CODESAFE_STORE_DIR') ? rtrim(trim((string)constant('CODESAFE_STORE_DIR')), '/\\') : '';
		
		return [
			// storeDir() falls back to the stub's directory when the named one cannot be written
			'store' => $named !== '' && is_dir($named) && is_writable($named) ? $named : $stub,
			'stub' => $stub,
			'legacy' => $content === '' ? '' : $content . DIRECTORY_SEPARATOR . self::LEGACY_DIR,
		];
	}
	
	/**
	 * Whether the store's data is out of the web's reach by its PLACE — the
	 * CODESAFE_STORE_DIR directory, or a server that reads the deny .htaccess
	 * (Apache, LiteSpeed). Elsewhere the files' GUARD and the ruleset's drawn
	 * name are what protect them, and the settings page says so
	 */
	public static function storeIsShielded(): bool
	{
		$data = self::storeDir();
		
		return ($data !== '' && $data !== self::stubDir()) || self::readsHtaccess();
	}
	
	/** WordPress's own answer to "does this server read .htaccess" — Apache and LiteSpeed */
	public static function readsHtaccess(): bool
	{
		return ($GLOBALS['is_apache'] ?? false) === true;
	}
	
	/**
	 * The store the layers before WordPress read, as every page asks it (the
	 * hello, the status line, Site Health): where no store directory can be
	 * written, found now (storeFolder()) — a healthy site never pays for it;
	 * else as the last pull's write found the ruleset's file (noteWrite()):
	 * a file the kernel may not write in place it replaces where the folder
	 * can be written, so only a write it could not make is said. `dir` the
	 * store directory, `file` the ruleset's file ('' where none is named).
	 * Never throws
	 *
	 * @return array{state: string, dir: string, file: string}
	 */
	public static function storeState(): array
	{
		try
		{
			return self::storeDir() === '' ? self::storeFolder() : self::storeNoted();
		}
		catch(Throwable)
		{
			return ['state' => '', 'dir' => '', 'file' => ''];
		}
	}
	
	/**
	 * The store where no store directory can be written (storeDir() ''),
	 * its ruleset's file opened and never written: STORE_MISSING where no
	 * store directory is there at all, STORE_FROZEN where its ruleset's file
	 * reads — the layers before WordPress judge by it —, STORE_UNREADABLE
	 * where it does not or is not there
	 *
	 * @return array{state: string, dir: string, file: string}
	 */
	protected static function storeFolder(): array
	{
		$dir = self::storeLeft();
		if($dir === '')
		{
			return ['state' => self::STORE_MISSING, 'dir' => self::storePaths()['stub'], 'file' => ''];
		}
		$file = Prepend::rules($dir);
		$reads = $file !== '' && is_file($file) && self::opens($file, 'rb');
		
		return ['state' => $reads ? self::STORE_FROZEN : self::STORE_UNREADABLE, 'dir' => $dir, 'file' => $file];
	}
	
	/**
	 * The store directory the layers before WordPress read where none can be
	 * written (storeDir() ''): CODESAFE_STORE_DIR's, else the stub's, the
	 * first that is a directory; '' where neither is
	 */
	protected static function storeLeft(): string
	{
		$named = defined('CODESAFE_STORE_DIR') ? rtrim(trim((string)constant('CODESAFE_STORE_DIR')), '/\\') : '';
		foreach([$named, self::storePaths()['stub']] as $dir)
		{
			if($dir !== '' && is_dir($dir))
			{
				return $dir;
			}
		}
		
		return '';
	}
	
	/** whether the file $path opens in $mode: a probe, closed at once and never written */
	protected static function opens(
		string $path,
		string $mode,
	): bool
	{
		$handle = @fopen($path, $mode);
		if($handle === false)
		{
			return false;
		}
		fclose($handle);
		
		return true;
	}
	
	/**
	 * What noteWrite() kept (STORE_NOTED), a state of '' where nothing is.
	 * On a single site read among the autoloaded options, as it is written:
	 * every page asks, and an option never written would be a query on each
	 *
	 * @return array{state: string, dir: string, file: string}
	 */
	protected static function storeNoted(): array
	{
		$network = function_exists('is_multisite') && is_multisite();
		$stored = match(true)
		{
			$network => get_site_option(self::STORE_NOTED, []),
			function_exists('wp_load_alloptions') => wp_load_alloptions()[self::STORE_NOTED] ?? [],
			default => [],
		};
		$stored = is_string($stored) ? maybe_unserialize($stored) : $stored;
		$stored = is_array($stored) ? $stored : [];
		$state = $stored['state'] ?? '';
		
		return [
			'state' => in_array($state, self::STORE_STUCK, true) ? $state : '',
			'dir' => is_string($stored['dir'] ?? null) ? $stored['dir'] : '',
			'file' => is_string($stored['file'] ?? null) ? $stored['file'] : '',
		];
	}
	
	/**
	 * What the write of this request's pull ($pulled, Kernel::pull()) found
	 * of the store's ruleset file, noted for the pages after it
	 * (storeState(), file()), autoloaded and written only where it changed:
	 * a record the file refused (Store::fileRefused(): a file made read-only
	 * on Windows, where nothing is renamed over it; elsewhere the kernel
	 * replaces a file it may not write in place) as STORE_FROZEN, or
	 * STORE_UNREADABLE where the file does not read either; a record it took
	 * clears the note. A pull that wrote nothing — codesafe not answering,
	 * another process's lock — notes nothing. Where this stage keeps its
	 * rules in the temp copy for such a file, the record a pull wrote there
	 * is written to the store's file too: the file heals by itself once it
	 * takes one. Never throws
	 */
	protected function noteWrite(
		string $pulled,
	): void
	{
		try
		{
			$dir = self::storeDir();
			$file = $dir === '' ? '' : Prepend::rules($dir);
			// a store directory that cannot be written is found on every page (storeFolder()); without a ruleset's name
			// nothing was written
			if($file === '')
			{
				return;
			}
			$store = $this->kernel()->store();
			$wrote = in_array($pulled, [Kernel::PULL_FRESH, Kernel::PULL_UNCHANGED, Kernel::PULL_REFUSED], true);
			// the temp copy took this pull (file()): the store's file is given the same record, under its own lock
			if($store->file !== $file)
			{
				$record = $wrote && $store->fileRefused() === false ? $store->read() : null;
				$store = new Store($file, '', false);
				if($record === null || $store->hold() === false)
				{
					return;
				}
				try
				{
					$store->write($record);
				}
				finally
				{
					$store->release();
				}
			}
			$refused = $store->fileRefused();
			if($refused === false && $wrote === false)
			{
				return;
			}
			$reads = $refused && self::opens($file, 'rb');
			$state = match(true)
			{
				$refused === false => ['state' => '', 'dir' => '', 'file' => ''],
				$reads => ['state' => self::STORE_FROZEN, 'dir' => $dir, 'file' => $file],
				default => ['state' => self::STORE_UNREADABLE, 'dir' => $dir, 'file' => $file],
			};
			$noted = self::storeNoted();
			if($state['state'] === $noted['state'] && $state['file'] === $noted['file'])
			{
				return;
			}
			self::writeShared(self::STORE_NOTED, $state, true);
		}
		catch(Throwable)
		{
			// asked again at the next pull
		}
	}
	
	/**
	 * What a store in state $state (storeState()) does to the Shield and how
	 * to set it right, in plain words, with the path and the user PHP runs
	 * as ($user, processUser()) where it is known; '' for a store that is fine
	 *
	 * @param array{state: string, dir: string, file: string} $state
	 */
	public static function storeWords(
		array $state,
		string $user = '',
	): string
	{
		$as = $user === '' ? '' : sprintf(
			/* translators: %s: the user name PHP runs as, such as www-data */
			__(' (user %s)', 'ovos-codesafe'), $user);
		$fix = $user === ''
			? sprintf(
				/* translators: %s: a folder on the server */
				__('give the web server\'s user read and write access to %s and the files in it again',
					'ovos-codesafe'), $state['dir'])
			: sprintf(
				/* translators: 1: the user name PHP runs as, 2: a folder on the server */
				__('make %2$s and the files in it the web server\'s own again, for example: chown -R %1$s %2$s',
					'ovos-codesafe'), $user, $state['dir']);
		
		return match($state['state'])
		{
			self::STORE_FROZEN => sprintf(
				/* translators: 1: " (user www-data)" or nothing, 2: a folder on the server, 3: what to do */
				__('WARNING: the web server%1$s cannot write the Shield\'s store %2$s. The layers before WordPress (the auto_prepend_file stub, the must-use plugin) keep judging by the rules they read there last: rules codesafe sent since are judged only once WordPress loads the plugins, and a direct hit on a plugin file is judged by the old rules. To fix it, %3$s.', 'ovos-codesafe'), $as, $state['dir'], $fix),
			self::STORE_UNREADABLE => sprintf(
				/* translators: 1: " (user www-data)" or nothing, 2: a folder on the server, 3: what to do */
				__('WARNING: the web server%1$s cannot read the Shield\'s rules in its store %2$s. The layers before WordPress (the auto_prepend_file stub, the must-use plugin) judge nothing: direct hits on plugin files pass unjudged, and requests are judged only once WordPress loads the plugins. To fix it, %3$s.', 'ovos-codesafe'), $as, $state['dir'], $fix),
			self::STORE_MISSING => sprintf(
				/* translators: 1: " (user www-data)" or nothing, 2: a folder on the server */
				__('The web server%1$s could not make the Shield\'s store %2$s, so no layer runs before WordPress: requests are judged once WordPress loads the plugins, and direct hits on plugin files pass unjudged. To fix it, let the web server write the folder that holds it, or define CODESAFE_STORE_DIR in wp-config.php as a folder it can write outside the document root.', 'ovos-codesafe'), $as, $state['dir']),
			default => '',
		};
	}
	
	/** the user PHP runs as, where POSIX can tell it; '' elsewhere (Windows, PHP without its posix functions) */
	public static function processUser(): string
	{
		if(function_exists('posix_geteuid') === false || function_exists('posix_getpwuid') === false)
		{
			return '';
		}
		$entry = posix_getpwuid(posix_geteuid());
		
		return is_array($entry) && is_string($entry['name'] ?? null) ? $entry['name'] : '';
	}
	
	/** site_status_tests: the Shield's store among Tools › Site Health's tests (storeHealth()) */
	public static function healthTests(
		mixed $tests,
	): mixed
	{
		if(is_array($tests) === false)
		{
			return $tests;
		}
		$tests['direct'][self::HEALTH_TEST] = [
			'label' => __('The Shield\'s store', 'ovos-codesafe'),
			'test' => [self::class, 'storeHealth'],
		];
		
		return $tests;
	}
	
	/**
	 * The store as Site Health reports a direct test's result: good where
	 * the layers before WordPress read what this stage pulls, critical
	 * where they judge by older rules or none (STORE_STUCK), recommended
	 * where there is no store; $state and $user as this request finds them
	 * when null
	 *
	 * @param ?array{state: string, dir: string, file: string} $state
	 * @return array{label: string, status: string, badge: array{label: string, color: string}, description: string,
	 *     actions: string, test: string}
	 */
	public static function storeHealth(
		?array $state = null,
		?string $user = null,
	): array
	{
		$state??= self::storeState();
		$status = match($state['state'])
		{
			'' => 'good',
			self::STORE_MISSING => 'recommended',
			default => 'critical',
		};
		$label = match($state['state'])
		{
			self::STORE_FROZEN => __('The Shield\'s store cannot be written: its early checks use old rules',
				'ovos-codesafe'),
			self::STORE_UNREADABLE => __('The Shield\'s store cannot be read: its early checks judge nothing',
				'ovos-codesafe'),
			self::STORE_MISSING => __('The Shield has no store: it judges once WordPress loads plugins',
				'ovos-codesafe'),
			default => __('The Shield\'s store can be read and written', 'ovos-codesafe'),
		};
		$words = $status === 'good'
			? __('The layers before WordPress judge by the rules the plugin pulls from codesafe.', 'ovos-codesafe')
			: self::storeWords($state, $user ?? self::processUser());
		
		return [
			'label' => $label,
			'status' => $status,
			'badge' => ['label' => __('Security', 'ovos-codesafe'), 'color' => $status === 'good' ? 'blue' : 'red'],
			'description' => '<p>' . esc_html($words) . '</p>',
			'actions' => '',
			'test' => self::HEALTH_TEST,
		];
	}
	
	/** a store directory, made with its deny .htaccess and index.php when it is not there; '' when it cannot be */
	protected static function made(
		string $dir,
	): string
	{
		// asked several times a request (the sync, the drain, the store, the
		// watch): the stats are paid once
		if(isset(self::$made[$dir]))
		{
			return $dir;
		}
		try
		{
			if(is_dir($dir) === false && @mkdir($dir, 0755, true) === false)
			{
				return '';
			}
			if(is_writable($dir) === false)
			{
				return '';
			}
			if(is_file($dir . DIRECTORY_SEPARATOR . '.htaccess') === false)
			{
				@file_put_contents($dir . DIRECTORY_SEPARATOR . '.htaccess', self::STORE_HTACCESS);
			}
			if(is_file($dir . DIRECTORY_SEPARATOR . 'index.php') === false)
			{
				@file_put_contents($dir . DIRECTORY_SEPARATOR . 'index.php', self::STORE_INDEX);
			}
		}
		catch(Throwable)
		{
			return '';
		}
		self::$made[$dir] = true;
		
		return $dir;
	}
	
	/**
	 * The prepend layer kept fed (ovos/console docs/plans/shield-prepend.md):
	 * the consent file with the two checkboxes, the kill constant and the store
	 * prefix as this request read them, rewritten only when it changed, and
	 * the stub the directive points at, and the must-use stage. Runs on every
	 * request whether or not detection is on — an unticked box has to reach
	 * the layer too. Beside a kernel too old for this adapter (tooOld()) the
	 * must-use stage is kept all the same, since it loads this plugin's
	 * kernel first from the next request on, and the rest only for a site
	 * not connected yet, whose consent needs no seal. A request whose view of
	 * the active plugins is out of date (stale()) switches neither the
	 * consent nor the must-use stage on. Never throws
	 */
	public static function syncPrepend(
		Config $config,
	): void
	{
		try
		{
			// on a multisite network the store is ONE for every site and the
			// layer cannot tell them apart: the main site's word alone (M14)
			if(PHP_SAPI === 'cli' || $config->ownsSharedStore() === false)
			{
				return;
			}
			$connected = $config->enabled() && $config->url() !== '' && $config->apiKey() !== '';
			// the must-use stage: the judge before the other plugins load, kept while the Shield is on. It loads this plugin's
			// own kernel before any other plugin's copy, so it is written before anything here needs a kernel: beside an older
			// copy loaded first it is what makes this plugin's kernel the one loaded from the next request on
			$judges = $config->shieldDetect() && $connected && $config->shieldKill() === false;
			$dir = self::storeDir();
			$stubDir = self::stubDir();
			if($dir === '' || $stubDir === '')
			{
				// no store to write: the must-use stage still goes while the Shield is off
				if($judges === false && defined('WPMU_PLUGIN_DIR'))
				{
					Prepend::removeMuPlugin((string)constant('WPMU_PLUGIN_DIR'));
				}
				// the consent the early layers still read there: a switch turned off removes or empties it where it can
				$there = self::storePaths()['store'];
				if($there !== '' && is_file($there . DIRECTORY_SEPARATOR . Prepend::CONSENT))
				{
					Prepend::writeConsent($there, self::consentOf($config), self::stale(...));
				}
				
				return;
			}
		}
		catch(Throwable)
		{
			// the layer then judges on what it last had, or nothing
			return;
		}
		// each step fails alone: a must-use file that cannot be written never keeps the consent from being written
		self::step(static function() use ($dir, $judges): void
		{
			if(defined('WPMU_PLUGIN_DIR'))
			{
				if($judges)
				{
					Prepend::ensureMuPlugin($dir, (string)constant('WPMU_PLUGIN_DIR'), self::stale(...));
				}
				else
				{
					Prepend::removeMuPlugin((string)constant('WPMU_PLUGIN_DIR'));
				}
			}
		});
		// a connected site's consent is sealed by Kernel::sealKey(), which another plugin's older kernel lacks:
		// the early layers keep the consent they have, without a throw on every request
		if(self::step(static fn(): bool => self::tooOld() !== '') !== false && $connected)
		{
			return;
		}
		self::step(static fn(): bool => Prepend::writeConsent($dir, self::consentOf($config), self::stale(...)));
		// 1.0.2's plain-JSON files, or a store CODESAFE_STORE_DIR has moved since
		self::step(static function() use ($dir, $stubDir): void
		{
			if(is_file($stubDir . DIRECTORY_SEPARATOR . 'shield-consent.json')
				|| ($dir !== $stubDir && is_file($stubDir . DIRECTORY_SEPARATOR . Prepend::CONSENT)))
			{
				Prepend::migrate($stubDir, $dir);
			}
		});
		// the stub stays where the operator's configuration names it; it judges
		// against the data wherever that lives
		self::step(static fn(): string => Prepend::ensureStub($dir, $dir === $stubDir ? null : $stubDir . DIRECTORY_SEPARATOR . Prepend::STUB));
		// PHP may still name an older stub — this directory's prepend.php, or
		// the one ovos-console left: kept running this plugin, never deleted
		// while named, since PHP fails every request whose prepend file is gone
		self::step(static fn(): string => Prepend::tendOldStub($dir, $stubDir, Prepend::status($stubDir, null, self::legacyStub() ?: null)));
		// the REST prefix the early layers tell a REST request by, the login
		// cookie the must-use stage checks and the uploads directories the
		// guard refuses scripts under: known only once the other plugins and
		// the theme have added their filters and pluggable functions
		if($judges)
		{
			self::step(static function(): void
			{
				add_action('init', self::behindGuard([self::class, 'syncRestPrefix']), PHP_INT_MAX);
				add_action('init', self::behindGuard([self::class, 'syncLoginCookie']), PHP_INT_MAX);
				add_action('init', self::behindGuard([self::class, 'syncUploads']), PHP_INT_MAX);
			});
		}
	}
	
	/** one step of syncPrepend(), its answer; null when it threw */
	protected static function step(
		callable $step,
	): mixed
	{
		try
		{
			return $step();
		}
		catch(Throwable)
		{
			return null;
		}
	}
	
	/**
	 * Whether this request's view of the active plugins is out of date: the
	 * lists it loaded name this plugin, and the database's lists do not, as
	 * when WordPress saved a deactivation after the request loaded them.
	 * Such a request switches the early layers on nowhere
	 * (Prepend::writeConsent(), Prepend::ensureMuPlugin(), which ask only
	 * for a write that switches them on). Behind a persistent object cache
	 * only where that cache's own copy does not name it either: the next
	 * requests load the plugin from there. False wherever it cannot tell:
	 * loaded lists that name no plugin of this name (WordPress loaded it
	 * another way, as through a filter on active_plugins or a loader among
	 * the must-use plugins), a list or the database that cannot be read. The
	 * request then writes as its settings say. Never throws
	 */
	public static function stale(): bool
	{
		try
		{
			self::$loaded ??= [self::activeInCache(false)];
			
			return self::$loaded[0] === true
				&& (wp_using_ext_object_cache() !== true || self::activeInCache(true) === false)
				&& self::activeInDatabase() === false;
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/**
	 * Whether the lists of active plugins in WordPress's object cache name
	 * this plugin: the site's active_plugins as the request loaded it, with
	 * the autoloaded options or alone, and on a network also the network's
	 * active_sitewide_plugins; stored values, no filter applied. $fresh asks
	 * a persistent object cache for its own copy instead of the request's.
	 * True where a list names it; false where every list reads and none
	 * does; null where one cannot be read and none names it
	 */
	public static function activeInCache(
		bool $fresh,
	): ?bool
	{
		global $wpdb;
		$all = wp_cache_get('alloptions', 'options', $fresh);
		$named = [self::namesPlugin(is_array($all) && array_key_exists('active_plugins', $all) ? $all['active_plugins'] : wp_cache_get('active_plugins', 'options', $fresh))];
		if(is_multisite())
		{
			$named[] = self::namesPlugin(wp_cache_get($wpdb->siteid . ':active_sitewide_plugins', 'site-options', $fresh), true);
		}
		
		return match(true)
		{
			in_array(true, $named, true) => true,
			in_array(null, $named, true) => null,
			default => false,
		};
	}
	
	/**
	 * Whether the database lists this plugin as active: the site's
	 * active_plugins, on a network also the network's
	 * active_sitewide_plugins, each read from its table, never from this
	 * request's options or an object cache: the request loaded them before
	 * a deactivation saved its own. A row that is not there lists nothing.
	 * Throws where the database cannot be asked or a list cannot be read
	 */
	public static function activeInDatabase(): bool
	{
		global $wpdb;
		$read = static function(string $query, bool $keys) use ($wpdb): bool
		{
			$stored = $wpdb->get_var($query);
			// a query that failed answers null as a missing row does: only its error tells them apart
			if($stored === null && ($wpdb->last_error ?? '') === '')
			{
				return false;
			}
			
			return self::namesPlugin($stored, $keys) ?? throw new RuntimeException('the active plugins cannot be read from the database');
		};
		if($read($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", 'active_plugins'), false))
		{
			return true;
		}
		
		return is_multisite() && $read($wpdb->prepare("SELECT meta_value FROM {$wpdb->sitemeta} WHERE meta_key = %s AND site_id = %d LIMIT 1",
			'active_sitewide_plugins', $wpdb->siteid), true);
	}
	
	/**
	 * Whether $stored, a list of active plugins as WordPress keeps it,
	 * serialized or not, names this plugin: an entry is told by the plugin's
	 * main file in any folder, as Prepend::adapterRuns() tells it, and the
	 * network's list by its keys. Null where it is no list
	 */
	protected static function namesPlugin(
		mixed $stored,
		bool $keys = false,
	): ?bool
	{
		// an object in a stored list is never built
		$list = is_string($stored) ? @unserialize($stored, ['allowed_classes' => false]) : $stored;
		if(is_array($list) === false)
		{
			return null;
		}
		$named = static fn(mixed $entry): bool => is_string($entry) && str_ends_with('/' . $entry, '/' . Prepend::MAIN_FILE);
		
		return array_filter($keys ? array_keys($list) : $list, $named) !== [];
	}
	
	/**
	 * The consent the prepend layer reads, as this request's configuration
	 * gives it (Prepend::consent()). It carries the seal key of the API key,
	 * never the key: syncPrepend() compares it on every request, so a new
	 * key — a settings save, a Connect, a constant — reaches the file on the
	 * next one, whose shutdown pull seals the store under that key. On a
	 * network it also names the must-use directory (networkMu()), and a
	 * request through a front controller outside WordPress's own directory
	 * names that file (frontSeen())
	 *
	 * @return array{detect: bool, enforce: bool, kill: bool, prefix: string, root: string, content: string, plugins: string, uploads_guard: bool, entries: bool, proxy_header: string, proxies: list<string>, seal: string, network_mu?: string}
	 */
	public static function consentOf(
		Config $config,
	): array
	{
		$connected = $config->enabled() && $config->url() !== '' && $config->apiKey() !== '';
		$mu = self::networkMu();
		
		return [
			'detect' => $config->shieldDetect() && $connected,
			'enforce' => $config->shieldEnforce(),
			'kill' => $config->shieldKill(),
			'prefix' => self::prefixOf(),
			// the executed-file watch (Entries) rides the same layer with its own switch
			'root' => Entries::root(),
			// the update working directories the layer's guard refuses scripts in lie below it
			'content' => self::contentRoot(),
			// an uploads directory at or above it is never guarded (Prepend::safeBase())
			'plugins' => self::pluginsRoot(),
			// the uploads directories themselves are written at init (syncUploads()), never here
			'uploads_guard' => $config->uploadsGuard(),
			'entries' => $config->entryWatch() && $connected,
			// the visitor's address behind a proxy the site trusts
			'proxy_header' => $config->trustedProxyHeader(),
			'proxies' => $config->trustedProxies(),
			// the key kernel() seals the store under: the layer reads the record with it and the same modules (Prepend::platforms());
			// another plugin's kernel without sealKey() (this plugin's 1.0.1, php-library's up to v8.5.50) seals nothing
			'seal' => $connected && class_exists(Kernel::class, false) && method_exists(Kernel::class, 'sealKey') ? Kernel::sealKey($config->apiKey()) : '',
		] + ($mu === '' ? [] : ['network_mu' => $mu]) + self::frontSeen($_SERVER, Entries::root(), self::themed());
	}
	
	/** whether this request runs WordPress as its front controller does: wp-blog-header.php, the theme wanted */
	protected static function themed(): bool
	{
		return defined('WP_USE_THEMES') && constant('WP_USE_THEMES') === true;
	}
	
	/**
	 * The consent's `front` this request tells (Prepend::frontOf()): the
	 * script it runs, where that is an index.php outside the site root in a
	 * directory above it and WordPress runs through it as a front controller
	 * ($themed) — WordPress in its own directory. The stage before WordPress
	 * leaves a signed-in caller to this plugin only on a file it knows to
	 * load WordPress (Prepend::loadsWordPress()), and this file it cannot
	 * know by its place. Nothing on any other request: the consent keeps
	 * what an earlier one told
	 *
	 * @param array<string, mixed> $server
	 * @param string $root the site root (Entries::root())
	 * @return array{front?: array{file: string, size: int, mtime: int}}
	 */
	public static function frontSeen(
		array $server,
		string $root,
		bool $themed,
	): array
	{
		$script = $server['SCRIPT_FILENAME'] ?? '';
		$file = $themed && $root !== '' && is_string($script) && $script !== '' ? realpath($script) : false;
		if($file === false)
		{
			return [];
		}
		$file = str_replace('\\', '/', $file);
		$root = rtrim(str_replace('\\', '/', $root), '/') . '/';
		$above = str_ends_with($file, '/' . Prepend::FRONT)
			&& str_starts_with($file, $root) === false
			&& str_starts_with($root, substr($file, 0, -strlen(Prepend::FRONT)));
		$now = $above ? @stat($file) : false;
		if($now === false)
		{
			return [];
		}
		
		return Prepend::frontOf(['file' => $file, 'size' => $now['size'], 'mtime' => $now['mtime']]);
	}
	
	/**
	 * On a network, the must-use directory WordPress loads the must-use
	 * plugins from: the layer before WordPress cannot tell which site a
	 * request is for, so it leaves a token to what follows only while the
	 * must-use file is there to tell it (Prepend::adapterRuns()). '' on a
	 * single site
	 */
	public static function networkMu(): string
	{
		if(function_exists('is_multisite') === false || is_multisite() === false || defined('WPMU_PLUGIN_DIR') === false)
		{
			return '';
		}
		
		return (string)constant('WPMU_PLUGIN_DIR');
	}
	
	/** what the settings page says about the prepend layer: its state, PHP's ini value, the stub and the two lines to paste */
	public static function prependStatus(): array
	{
		$dir = self::stubDir();
		if($dir === '')
		{
			return ['state' => 'unavailable', 'ini' => '', 'stub' => '', 'lines' => ['ini' => '', 'htaccess' => '']];
		}
		
		return Prepend::status($dir, null, self::legacyStub() ?: null) + ['lines' => Prepend::lines($dir)];
	}
	
	/** WP_CONTENT_DIR resolved, with forward slashes and no trailing one: what the prepend layer's guard measures against; '' when unknown */
	public static function contentRoot(): string
	{
		if(defined('WP_CONTENT_DIR') === false)
		{
			return '';
		}
		
		$content = realpath(WP_CONTENT_DIR);
		
		return $content === false ? '' : rtrim(str_replace('\\', '/', $content), '/');
	}
	
	/** WP_PLUGIN_DIR resolved as contentRoot() resolves WP_CONTENT_DIR; '' when unknown */
	public static function pluginsRoot(): string
	{
		if(defined('WP_PLUGIN_DIR') === false)
		{
			return '';
		}
		
		$plugins = realpath((string)constant('WP_PLUGIN_DIR'));
		
		return $plugins === false ? '' : rtrim(str_replace('\\', '/', $plugins), '/');
	}
	
	/**
	 * init, last: the uploads directories (uploadBases()) into the consent the
	 * early layers read, written only when they changed — by now every
	 * upload_dir filter is in place, which syncPrepend(), before
	 * plugins_loaded, cannot see. On a network only the main network's main
	 * site writes them, so no other site's own directory can flap the file.
	 * $dir is the store, storeDir() when empty. Never throws
	 */
	public static function syncUploads(
		string $dir = '',
	): bool
	{
		try
		{
			$network = function_exists('is_multisite') && is_multisite();
			if($network && (function_exists('is_main_network') === false || is_main_network() === false || is_main_site() === false))
			{
				return false;
			}
			$dir = $dir === '' ? self::storeDir() : $dir;
			// the variant that makes no directory
			$basedir = function_exists('wp_get_upload_dir') ? (string)(wp_get_upload_dir()['basedir'] ?? '') : '';
			// a network whose sites keep their files apart from uploads (ms_files_rewriting, from before WordPress 3.5)
			$blogs = $network && (bool)get_site_option('ms_files_rewriting')
				? (defined('UPLOADBLOGSDIR') && defined('ABSPATH') ? (string)constant('ABSPATH') . (string)constant('UPLOADBLOGSDIR') : (string)WP_CONTENT_DIR . '/blogs.dir')
				: '';
			
			return $dir !== '' && Prepend::writeUploads($dir, self::uploadBases($basedir, $network, $blogs, Entries::root(), self::contentRoot(), self::pluginsRoot()));
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/**
	 * The uploads directories the guard refuses scripts under, each as
	 * written and as resolved: the site's upload base — on a network its
	 * base without `/sites/N`, so every site's files are under it — and
	 * where given the old network's blogs.dir. A directory Prepend::safeBase()
	 * refuses is left out whole, both spellings; none at all (an unknown site
	 * root or content directory) leaves the layer its own <content>/uploads,
	 * which it checks the same way
	 *
	 * @return list<string>
	 */
	public static function uploadBases(
		string $basedir,
		bool $network,
		string $blogs,
		string $root,
		string $content,
		string $plugins,
	): array
	{
		if($root === '' || $content === '')
		{
			return [];
		}
		$bases = [];
		foreach([$basedir, $blogs] as $base)
		{
			// slashes only: lexicalPath() renames a directory whose real name ends in a dot or holds a colon,
			// and collapses `..` across a link, before realpath() could read it; uploadsOf() spells it after
			$written = rtrim(str_replace('\\', '/', trim($base)), '/');
			if($network)
			{
				$written = (string)preg_replace('~/sites/\d+$~', '', $written);
			}
			// safeBase() turns down an empty or relative one before anything resolves it
			if(Prepend::safeBase($written, $root, $content, $plugins) === false)
			{
				continue;
			}
			$bases[] = $written;
			$resolved = realpath($written);
			if($resolved !== false)
			{
				$bases[] = $resolved;
			}
		}
		
		return Prepend::uploadsOf($bases);
	}
	
	/** where ovos-console wrote its prepend stub, wp-content/ovos-console/prepend.php */
	public static function legacyStub(): string
	{
		if(defined('WP_CONTENT_DIR') === false)
		{
			return '';
		}
		
		return rtrim((string)WP_CONTENT_DIR, '/\\') . DIRECTORY_SEPARATOR . self::LEGACY_DIR . DIRECTORY_SEPARATOR . Prepend::LEGACY_STUB;
	}
	
	/**
	 * The pull's transport: WordPress's own HTTP API, so a proxy, the
	 * ovos_codesafe_sslverify filter (a console behind a self-signed
	 * certificate opts out the way it does for the Sender) and the site's
	 * HTTP settings all apply. The kernel's shape: status, lowercase
	 * headers, body; a transport error is status 0 and the cache is left alone.
	 * `address` is where curl connected for this very request, asked of
	 * the handle WordPress made for it (PULL_MARK tells it from the handle
	 * of a request another callback makes while the pull runs). Said only
	 * where that is codesafe's own address: not where another transport made
	 * the connection, a callback answered in the request's place, a proxy
	 * stood between (throughProxy(), reached()) or it cannot be told. A held
	 * request's question goes to that address (Kernel::learn()), so no name
	 * is resolved for it, at the pull or later
	 *
	 * @param list<string> $headers `Name: value` lines
	 */
	public function transport(
		string $url,
		array $headers,
		int $timeoutMs,
	): array
	{
		$named = [];
		foreach($headers as $line)
		{
			$at = strpos((string)$line, ':');
			if($at !== false)
			{
				$named[trim(substr((string)$line, 0, $at))] = trim(substr((string)$line, $at + 1));
			}
		}
		$mark = bin2hex(random_bytes(8));
		$own = [];
		$alone = self::untouched(0);
		// the handle of the request that carries this pull's mark and URL: no other request's is taken
		$seen = static function(
			mixed $handle = null,
			mixed $request = null,
			mixed $asked = null,
		) use (&$own, &$alone, $mark, $url): void
		{
			$marked = is_array($request) && ($request[self::PULL_MARK] ?? null) === $mark;
			if($handle instanceof CurlHandle && $marked && $asked === $url)
			{
				$own[] = $handle;
				$alone = $alone && self::untouched(1);
			}
		};
		// the guarded callback is kept: only the very one hooked can be taken off again
		add_action(self::CURL_SENDS, $note = self::behindGuard($seen), PHP_INT_MAX, 3);
		try
		{
			$response = wp_remote_get($url, [
				'timeout' => max(1, (int)ceil($timeoutMs / 1000)),
				'redirection' => 0,
				// the kernel refuses an answer past BODY_MAX unread: one byte more is all it needs to see
				'limit_response_size' => Kernel::BODY_MAX + 1,
				'headers' => $named,
				'user-agent' => Kernel::USER_AGENT . ' wordpress',
				'sslverify' => (bool)Legacy::filter('ovos_codesafe_sslverify', true),
				self::PULL_MARK => $mark,
			]);
		}
		finally
		{
			remove_action(self::CURL_SENDS, $note, PHP_INT_MAX);
		}
		if(is_wp_error($response))
		{
			return ['status' => 0, 'headers' => [], 'body' => ''];
		}
		$lower = [];
		$raw = wp_remote_retrieve_headers($response);
		foreach((is_array($raw) ? $raw : $raw->getAll()) as $name => $value)
		{
			$lower[strtolower((string)$name)] = is_array($value) ? (string)($value[0] ?? '') : (string)$value;
		}
		$status = (int)wp_remote_retrieve_response_code($response);
		// codesafe's software version rides the pull, the 200 and the 304
		// alike — read here, so the vendored kernel stays as it is
		$software = Sender::token($lower['x-codesafe-software'] ?? '');
		if($this->software !== null && ($status === 200 || $status === 304) && $software !== '')
		{
			try
			{
				($this->software)($software);
			}
			catch(Throwable)
			{
				// the pull never fails over a listener
			}
		}
		
		$answer = [
			'status' => $status,
			'headers' => $lower,
			'body' => (string)wp_remote_retrieve_body($response),
		];
		
		// two handles with the pull's mark: which one answered cannot be told
		$reached = count($own) === 1 ? static::reached($own[0], $url, $alone) : '';
		
		return $reached === '' || self::throughProxy($url) ? $answer : $answer + ['address' => $reached];
	}
	
	/**
	 * The address curl connected to for the pull's own request; '' where it
	 * names none, the handle's last URL is another door than the pull's, or
	 * a proxy stood between: curl says so itself where PHP can ask it, and
	 * where it cannot, only a handle no other callback was handed ($alone)
	 * is known to have gone straight
	 */
	protected static function reached(
		CurlHandle $handle,
		string $url,
		bool $alone,
	): string
	{
		$said = static::connectionOf($handle);
		$direct = $said['proxied'] === false || ($said['proxied'] === null && $alone);
		$door = self::doorOf($url);
		
		return $direct && $door !== '' && self::doorOf($said['url']) === $door ? $said['address'] : '';
	}
	
	/**
	 * curl's own account of a request it made: the address it connected to,
	 * the URL it asked last, and whether it went through a proxy (null where
	 * this PHP or its curl cannot say)
	 *
	 * @return array{address: string, url: string, proxied: ?bool}
	 */
	protected static function connectionOf(
		CurlHandle $handle,
	): array
	{
		$info = curl_getinfo($handle);
		$info = is_array($info) ? $info : [];
		$used = defined('CURLINFO_USED_PROXY') ? curl_getinfo($handle, (int)constant('CURLINFO_USED_PROXY')) : null;
		
		return [
			'address' => is_string($info['primary_ip'] ?? null) ? $info['primary_ip'] : '',
			'url' => is_string($info['url'] ?? null) ? $info['url'] : '',
			'proxied' => is_int($used) ? $used !== 0 : null,
		];
	}
	
	/** a URL's scheme, host and port in one spelling, '' where it names no host: two URLs with the same are one door */
	protected static function doorOf(
		string $url,
	): string
	{
		$parts = parse_url($url);
		$host = is_array($parts) ? strtolower((string)($parts['host'] ?? '')) : '';
		if($host === '')
		{
			return '';
		}
		$scheme = strtolower((string)($parts['scheme'] ?? ''));
		
		return $scheme . '://' . $host . ':' . (int)($parts['port'] ?? ($scheme === 'http' ? 80 : 443));
	}
	
	/**
	 * Whether no callback but the pull's own ($own of them on CURL_SENDS)
	 * stands on a hook that is handed curl's handle or the request's options.
	 * False too where WordPress's registry cannot be read
	 */
	protected static function untouched(
		int $own,
	): bool
	{
		foreach(self::HANDLE_HOOKS as $hook)
		{
			if(self::hookedOn($hook) !== ($hook === self::CURL_SENDS ? $own : 0))
			{
				return false;
			}
		}
		
		return true;
	}
	
	/** how many callbacks WordPress holds for a hook; null where its registry cannot be read */
	protected static function hookedOn(
		string $hook,
	): ?int
	{
		$registry = $GLOBALS['wp_filter'] ?? null;
		if(is_array($registry) === false)
		{
			return null;
		}
		$held = $registry[$hook] ?? null;
		if($held === null)
		{
			return 0;
		}
		$callbacks = is_object($held) ? ($held->callbacks ?? null) : null;
		
		return is_array($callbacks) ? array_sum(array_map(count(...), $callbacks)) : null;
	}
	
	/** whether WordPress sends a request for this URL through the proxy its configuration names */
	protected static function throughProxy(
		string $url,
	): bool
	{
		if(class_exists(WP_HTTP_Proxy::class) === false)
		{
			return false;
		}
		$proxy = new WP_HTTP_Proxy();
		
		return $proxy->is_enabled() && $proxy->send_through_proxy($url);
	}
	
	/** this site's APCu namespace, the Rollup's scheme: the home URL's hash keeps two sites in one pool apart */
	public function prefix(): string
	{
		return $this->prefix ??= self::prefixOf();
	}
	
	/**
	 * A queued report's request facts, as the Sender's row takes them: the
	 * strings sanitized the way the Sender reads $_SERVER, the URL copies
	 * read raw and scrubbed of secrets (the people in them left for codesafe
	 * to mask and keep, like the Sender's own uri), the status and the time as
	 * integers,
	 * and the request section rebuilt from the refused URI's query and the
	 * refused request's Fetch Metadata — the Sender would otherwise attach
	 * the DRAINING request's GET and headers (the body is not kept: the
	 * kernel's report says whether one was read), and the id of the user its
	 * proven login cookie signs in, and the route the layer named
	 * (QUEUED_ROUTES). Nothing else from the file reaches the payload
	 *
	 * @param array<string, mixed> $context
	 * @return array<string, mixed>
	 */
	public static function drained(
		array $context,
	): array
	{
		$text = static fn(string $key): string => sanitize_text_field(wp_unslash((string)($context[$key] ?? '')));
		// the two URLs raw, like the Sender's own (Redactor::rawUrl()):
		// sanitize_text_field() strips the percent-encoded octets
		$url = static fn(string $key): string => Redactor::scrubUrl(
			Redactor::rawUrl(wp_unslash((string)($context[$key] ?? ''))), identities: false);
		$uri = $url('uri');
		$get = [];
		parse_str((string)(parse_url($uri, PHP_URL_QUERY) ?: ''), $get);
		$request = $get !== [] ? ['get' => Redactor::scrub($get, identities: false)] : [];
		// the four names alone, each value a token again: the file is read back, never trusted. An
		// older layer loaded beside this adapter has no fetchToken() and kept no headers
		$headers = [];
		if(is_array($context['headers'] ?? null) && method_exists(Prepend::class, 'fetchToken'))
		{
			foreach(Prepend::FETCH_HEADERS as $name)
			{
				$value = $context['headers'][$name] ?? null;
				$token = is_scalar($value) ? Prepend::fetchToken((string)$value) : '';
				if($token !== '')
				{
					$headers[$name] = $token;
				}
			}
		}
		if($headers !== [])
		{
			$request['headers'] = $headers;
		}
		$clean = [
			'uri' => $uri,
			'method' => $text('method'),
			'ip' => $text('ip'),
			'ua' => $text('ua'),
			'referer' => $url('referer'),
			'host' => $text('host'),
			// rebuilt from the uri scrubUrl() answered above: the query names are
			// [redacted] before the bag is parsed, the people in it kept for
			// codesafe to mask and vault
			'request' => $request,
		];
		foreach(['status', 'at'] as $number)
		{
			if(is_int($context[$number] ?? null) && $context[$number] > 0)
			{
				$clean[$number] = $context[$number];
			}
		}
		// the route the layer named, one of its few words alone: the file is read back, never trusted;
		// an older layer named none
		$route = $context['route'] ?? null;
		if(is_string($route) && in_array($route, self::QUEUED_ROUTES, true))
		{
			$clean['route'] = $route;
		}
		// the user the must-use stage proved the refused request's login cookie signs in (Prepend::queueRefused()), as the
		// Sender sends an id: a positive integer alone, else no one. The Sender keeps it, and takes no user of the sending request
		if(is_int($context['userId'] ?? null) && $context['userId'] > 0)
		{
			$clean['userId'] = (string)$context['userId'];
		}
		
		return array_filter($clean, static fn(mixed $value): bool => $value !== '');
	}
	
	/**
	 * This install's APCu key prefix — the same for the adapter and the
	 * prepend layer, which reads it from the consent — off the site's home URL
	 * as stored and the install's directory. Not the home URL as get_option()
	 * filters it: a wp-config that builds WP_HOME from the request's host would
	 * give each host name its own prefix, and every request under the other
	 * one would rewrite the consent. The directory keeps two installs apart in
	 * one APCu pool where one is a copy of the other's database. $root stands
	 * in for ABSPATH
	 */
	public static function prefixOf(
		?string $root = null,
	): string
	{
		$stored = function_exists('wp_load_alloptions') ? (wp_load_alloptions()['home'] ?? null) : null;
		$site = is_string($stored) && $stored !== '' ? $stored : (function_exists('get_option') ? (string)get_option('home') : '');
		$root ??= defined('ABSPATH') ? (string)constant('ABSPATH') : '';
		
		return 'ovos:codesafe:shield:' . substr(md5($site . '|' . $root), 0, 8) . ':';
	}
	
	/**
	 * The request as the kernel reads it at plugins_loaded: the parsed bags a
	 * virtual patch's conditions read, and who the caller is (caller()) —
	 * whether signed in, and WordPress's two answers for them: whether they
	 * have a capability, whether a nonce is valid. Either answer is null
	 * where it cannot be given: the rule then only observes; and, read by
	 * WordPress's kernel module (Prepend::platforms()), the REST prefix a
	 * `rest` condition finds the route after
	 *
	 * @param array<string, mixed> $server
	 * @param array<string, mixed> $get
	 * @param array<string, mixed> $post
	 * @param array<string, mixed> $cookies
	 * @param array<string, mixed> $files
	 * @param array{authed: bool, user: string, can: ?Closure(string): bool, nonce: ?Closure(string, string): bool, known?: bool, session?: bool} $caller
	 *     its `session` handed to a kernel that reads it (sessionReady()); a caller without one is no browser session
	 * @param ?array{authed: bool, can: Closure(string): ?bool, nonce: ?Closure(string, string): bool, session: bool} $standing whom code outside
	 *     a handler runs as (standing()), handed to a kernel that reads it (standsReady()); null where that is the caller itself
	 * @param ?string $who the browser session that sent the request (who()), handed to a kernel that keeps offers (Prepend::offers())
	 */
	public static function facts(
		array $server,
		array $get,
		array $post,
		array $cookies,
		array $files,
		array $caller,
		string $ip,
		string $restPrefix = 'wp-json',
		?array $request = null,
		?array $standing = null,
		?string $who = null,
	): Facts
	{
		return Facts::fromServer(
			$server,
			$post,
			static fn(): string => (string)file_get_contents('php://input'),
			$caller['authed'],
			// an older kernel has no such argument: named to it, the call would throw
			...($standing !== null && self::standsReady() ? ['standing' => $standing] : []),
			// only a browser session WordPress proved by the login cookie may confirm a step back (Kernel::stepBack())
			...(self::sessionReady() ? ['session' => ($caller['session'] ?? false) === true] : []),
			// a refusal keeps an offer for that session, and only that session confirms it
			...($who !== null && self::offersKept() ? ['who' => $who] : []),
			ip: $ip,
			user: $caller['user'],
			get: $get,
			cookies: $cookies,
			files: $files,
			can: $caller['can'],
			nonce: $caller['nonce'],
			callerKnown: $caller['known'] ?? true,
			kses: function_exists('wp_kses_post') ? self::htmlUnsafe(...) : null,
			platforms: Prepend::platforms(),
			options: [Wordpress::OPTION_REST_PREFIX => $restPrefix],
			request: $request,
		);
	}
	
	/**
	 * Whether WordPress's post filter would take markup out of a value (a
	 * vpatch's unsafe_html): wp_kses_post() against the value, both with
	 * their entities normalized and `&lt;`/`&gt;` read as the brackets — so
	 * `a & b` or `5 > 3`, which the filter only spells otherwise, is no
	 * markup, and a `<script>` or an `onclick` it strips is
	 */
	public static function htmlUnsafe(
		string $value,
	): bool
	{
		$spelled = static fn(string $html): string => str_replace(['&lt;', '&gt;'], ['<', '>'], wp_kses_normalize_entities($html));
		
		return $spelled(wp_kses_post($value)) !== $spelled($value);
	}
	
	/**
	 * Who WordPress will run the request as, told at plugins_loaded: whether
	 * signed in, the key a `user` rate rule counts, the capability and nonce
	 * answers for that user, and whether it is known yet. A REST request
	 * (servesRest()) is answered as WordPress decides it later: the login
	 * cookie counts only with a valid wp_rest nonce (rest_cookie_check_errors()),
	 * and Basic credentials holding an application password are that
	 * password's user. A caller WordPress tells only later — a REST request
	 * with a token another plugin reads (Bearer, JWT, OAuth), every XML-RPC
	 * call, whose credentials are checked inside each method — and one that
	 * cannot be told are unknown (`known` false): a rule that asks waits.
	 * `session` says whether the caller is the user the login cookie signed
	 * in (cookieSession()): an application password's user, one an unknown
	 * caller may be and no one are none
	 *
	 * @param array<string, mixed> $server
	 * @param array<string, mixed> $get
	 * @param array<string, mixed> $post
	 * @return array{authed: bool, user: string, can: ?Closure(string): bool, nonce: ?Closure(string, string): bool, known: bool, session: bool}
	 */
	public static function caller(
		array $server,
		array $get,
		array $post,
		bool $signedIn,
		bool $rest,
		bool $xmlrpc = false,
	): array
	{
		$current = [
			'authed' => $signedIn,
			'user' => self::userOf($signedIn, $server, $post),
			'can' => function_exists('current_user_can') ? static fn(string $capability): bool => current_user_can($capability) : null,
			// 1 or 2 is a valid nonce (its age), false an invalid one
			'nonce' => function_exists('wp_verify_nonce') ? static fn(string $action, string $value): bool => wp_verify_nonce($value, $action) !== false : null,
			'known' => true,
			'session' => self::cookieSession($signedIn),
		];
		$unknown = ['authed' => true, 'user' => '', 'can' => null, 'nonce' => null, 'known' => false, 'session' => false];
		if($xmlrpc)
		{
			return $unknown;
		}
		if($rest === false)
		{
			return $current;
		}
		try
		{
			if($signedIn)
			{
				// signed in by other means than the login cookie: WordPress asks no nonce
				if(($GLOBALS['wp_rest_auth_cookie'] ?? null) !== true)
				{
					return $current;
				}
				
				return match(self::restNonce($server, $get, $post))
				{
					true => $current,
					// WordPress runs it as user 0, or refuses it: a nonce is checked for user 0 then, not for the current user
					false => self::anonymous(),
					null => ['user' => $current['user']] + $unknown,
				};
			}
			$user = self::applicationPasswordUser($server);
			if($user === false)
			{
				// a token another plugin reads signs the request in only when WordPress asks it, after this hook
				return Prepend::carriesToken($server) ? $unknown : $current;
			}
			if($user === null)
			{
				return $unknown;
			}
			
			return [
				'authed' => true,
				'user' => 'user:' . $user->ID,
				'can' => function_exists('user_can') ? static fn(string $capability): bool => user_can($user, $capability) : null,
				// WordPress checks a nonce for the user it runs as, and this one is not the current user yet
				'nonce' => null,
				'known' => true,
				// a password the client sends itself, whatever its Sec-Fetch-Site says
				'session' => false,
			];
		}
		catch(Throwable)
		{
			return $unknown;
		}
	}
	
	/**
	 * The caller WordPress runs a request as when no one is signed in:
	 * lacking every capability, no nonce answered for them
	 *
	 * @return array{authed: bool, user: string, can: Closure(string): bool, nonce: null, known: bool, session: bool}
	 */
	protected static function anonymous(): array
	{
		return ['authed' => false, 'user' => '', 'can' => static fn(string $capability): bool => false, 'nonce' => null, 'known' => true, 'session' => false];
	}
	
	/**
	 * Whether the user WordPress holds was signed in by the login cookie,
	 * its HMAC and its session token checked: wp_validate_auth_cookie() then
	 * fires auth_cookie_valid, which core's rest_cookie_collect_status()
	 * keeps as true in $wp_rest_auth_cookie, the word WordPress's own REST
	 * nonce check reads. Another plugin that signs a user in by a token on
	 * every request leaves it unset, so that user is no browser session; and
	 * that word says only that some cookie held, so the user WordPress holds
	 * must also be the one the login cookie names (cookieUser()): a plugin
	 * that signs another user in after a subscriber's valid cookie does not
	 * make that user a browser session
	 */
	protected static function cookieSession(
		bool $signedIn,
	): bool
	{
		if($signedIn === false || ($GLOBALS['wp_rest_auth_cookie'] ?? null) !== true || function_exists('get_current_user_id') === false)
		{
			return false;
		}
		$current = (int)get_current_user_id();
		
		return $current > 0 && self::cookieUser() === $current;
	}
	
	/**
	 * The user the login cookie names, by WordPress's own check of it — its
	 * HMAC and its session — as wp_validate_logged_in_cookie() asks it; 0
	 * for no one, or where the check cannot run. The check fires the
	 * auth_cookie_* actions again, and core keeps what they say in
	 * $wp_rest_auth_cookie for its REST nonce check: put back as it was, so
	 * that check reads the word WordPress's own sign-in left
	 */
	protected static function cookieUser(): int
	{
		if(function_exists('wp_validate_auth_cookie') === false)
		{
			return 0;
		}
		$kept = array_key_exists('wp_rest_auth_cookie', $GLOBALS);
		$status = $GLOBALS['wp_rest_auth_cookie'] ?? null;
		try
		{
			// '' reads the cookie WordPress names LOGGED_IN_COOKIE
			$user = wp_validate_auth_cookie('', 'logged_in');
		}
		catch(Throwable)
		{
			$user = false;
		}
		finally
		{
			if($kept)
			{
				$GLOBALS['wp_rest_auth_cookie'] = $status;
			}
			else
			{
				unset($GLOBALS['wp_rest_auth_cookie']);
			}
		}
		
		return is_int($user) || (is_string($user) && ctype_digit($user)) ? (int)$user : 0;
	}
	
	/**
	 * Whom code outside a REST or XML-RPC handler runs as — every plugin's
	 * init hook: the user WordPress holds at plugins_loaded ($signedIn, read
	 * by is_user_logged_in() there), who stays until the REST server
	 * authenticates or an XML-RPC method signs one in. That user's answers,
	 * kept: a capability asked of that very user (user_can()), a nonce
	 * answered as first asked — WordPress checks one for its current user,
	 * who may change before the request is judged again. No one lacks every
	 * capability. Null where WordPress cannot say who that is: what asks who
	 * calls then waits for WordPress to sign the caller in
	 *
	 * @return ?array{authed: bool, can: Closure(string): ?bool, nonce: ?Closure(string, string): bool, session: bool}
	 */
	public static function standing(
		bool $signedIn,
	): ?array
	{
		try
		{
			$user = $signedIn && function_exists('wp_get_current_user') ? wp_get_current_user() : null;
		}
		catch(Throwable)
		{
			return null;
		}
		$nonces = [];
		
		return [
			'authed' => $signedIn,
			// a user WordPress signed in but who cannot be read is asked nothing: what lacks a capability then waits
			'can' => match(true)
			{
				$signedIn === false => static fn(string $capability): bool => false,
				$user instanceof WP_User && function_exists('user_can') => static fn(string $capability): bool => user_can($user, $capability),
				default => static fn(string $capability): ?bool => null,
			},
			'nonce' => function_exists('wp_verify_nonce')
				? static function(string $action, string $value) use (&$nonces): bool
				{
					return $nonces[$action . "\0" . $value] ??= wp_verify_nonce($value, $action) !== false;
				}
				: null,
			'session' => self::cookieSession($signedIn),
		];
	}
	
	/**
	 * Whether the kernel and WordPress's module loaded judge a rule as the
	 * caller its code runs as — Facts::fromServer()'s `standing` and the
	 * module's behindSignIn() — which another plugin's older copy, loaded
	 * first, lacks: no standing caller is handed to it, and a rule that asks
	 * who calls waits for WordPress to sign the caller in. $facts and $module stand in for
	 * the classes loaded; read once a request
	 */
	public static function standsReady(
		string $facts = Facts::class,
		string $module = Wordpress::class,
	): bool
	{
		return self::$stands[$facts . '|' . $module] ??= self::standingRead($facts, $module);
	}
	
	/**
	 * Whether the kernel loaded takes Facts' `session` — another plugin's
	 * older copy, loaded first, does not: named to it, the call would throw.
	 * Read once a request
	 */
	public static function sessionReady(
		string $facts = Facts::class,
	): bool
	{
		return self::$sessions[$facts] ??= method_exists($facts, 'fromServer')
			&& in_array('session', array_map(static fn(ReflectionParameter $parameter): string => $parameter->getName(),
				(new ReflectionMethod($facts, 'fromServer'))->getParameters()), true);
	}
	
	/** standsReady(), read now */
	protected static function standingRead(
		string $facts,
		string $module,
	): bool
	{
		if(method_exists($facts, 'fromServer') === false || method_exists($module, 'behindSignIn') === false)
		{
			return false;
		}
		$named = array_map(static fn(ReflectionParameter $parameter): string => $parameter->getName(), (new ReflectionMethod($facts, 'fromServer'))->getParameters());
		
		return in_array('standing', $named, true);
	}
	
	/** whether WordPress is serving a REST request now: rest_api_loaded() defines REST_REQUEST just before it does */
	protected static function servingRest(): bool
	{
		if(function_exists('wp_is_serving_rest_request'))
		{
			return (bool)wp_is_serving_rest_request();
		}
		
		return defined('REST_REQUEST') && constant('REST_REQUEST') === true;
	}
	
	/**
	 * Whether WordPress will answer this request from its REST API: addressed
	 * to it (Prepend::isRest()) and run through the front end's index.php,
	 * the one place WordPress routes a REST request — an admin page or
	 * admin-ajax.php with a rest_route field is none
	 *
	 * @param array<string, mixed> $server
	 * @param array<string, mixed> $get
	 * @param array<string, mixed> $post
	 */
	public static function servesRest(
		array $server,
		array $get,
		array $post,
		string $prefix,
	): bool
	{
		if((function_exists('is_admin') && is_admin()) || ($GLOBALS['pagenow'] ?? 'index.php') !== 'index.php')
		{
			return false;
		}
		
		return Prepend::isRest($server, $get, $post, $prefix);
	}
	
	/**
	 * The REST prefix this site's requests are told by: the one the init hook
	 * stored for the early layers (syncRestPrefix()), every plugin's and the
	 * theme's filter applied, else WordPress's answer at this point. The
	 * kernel's Facts carry it for WordPress's module (Wordpress::OPTION_REST_PREFIX)
	 */
	public static function restPrefix(): string
	{
		$dir = self::storeDir();
		$consent = $dir === '' ? null : Prepend::consent($dir);
		if($consent !== null && $consent['rest_prefix'] !== '')
		{
			return $consent['rest_prefix'];
		}
		
		return Prepend::restPrefixOf(function_exists('rest_get_url_prefix') ? rest_get_url_prefix() : null);
	}
	
	/**
	 * init, last: the site's REST prefix into the consent the early layers
	 * read, written only when it changed — by now every plugin's and the
	 * theme's rest_url_prefix filter is in place, which syncPrepend(), before
	 * plugins_loaded, cannot see. $dir is the store, storeDir() when empty
	 * (init hands its callbacks an empty string). Never throws
	 */
	public static function syncRestPrefix(
		string $dir = '',
	): bool
	{
		try
		{
			$dir = $dir === '' ? self::storeDir() : $dir;
			$prefix = function_exists('rest_get_url_prefix') ? rest_get_url_prefix() : null;
			
			return $dir !== '' && is_string($prefix) && Prepend::writeRestPrefix($dir, $prefix);
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/**
	 * init, last: the site's login cookie name (loginCookie()) into the
	 * consent the early layers read, written only when it changed. $dir is
	 * the store, storeDir() when empty. Never throws
	 */
	public static function syncLoginCookie(
		string $dir = '',
	): bool
	{
		try
		{
			$dir = $dir === '' ? self::storeDir() : $dir;
			
			return $dir !== '' && Prepend::writeLoginCookie($dir, self::loginCookie());
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/**
	 * The site's login cookie name while WordPress's own check of it runs
	 * here — the pluggable functions on its path are wp-includes/pluggable.php's,
	 * no filter changes the salt or the session store, no salt it reads holds
	 * the sample's placeholder, and the salt the must-use stage reproduces is
	 * wp_salt('logged_in') — else '': the
	 * must-use stage reproduces that check alone (Prepend::loginCookieSignsIn())
	 * and leaves a request carrying a login cookie to plugins_loaded where it
	 * differs. Asked once every plugin and the theme have loaded
	 */
	public static function loginCookie(): string
	{
		try
		{
			if(defined('LOGGED_IN_COOKIE') === false || defined('ABSPATH') === false || defined('WPINC') === false || function_exists('has_filter') === false)
			{
				return '';
			}
			$core = realpath(ABSPATH . WPINC . DIRECTORY_SEPARATOR . 'pluggable.php');
			foreach(self::LOGIN_COOKIE_FUNCTIONS as $function)
			{
				// a plugin's own version of one: WordPress checks the cookie its way
				if($core === false || function_exists($function) === false || realpath((string)(new ReflectionFunction($function))->getFileName()) !== $core)
				{
					return '';
				}
			}
			if(has_filter('salt') !== false || has_filter('session_token_manager') !== false)
			{
				return '';
			}
			// a placeholder left in a salt, in English or in the site's language: WordPress tells a translated one only
			// once its translations are loaded, so its salt turns on when it was first asked for, and this answer would too
			// phpcs:ignore WordPress.WP.I18n.MissingArgDomain -- core's own string, in WordPress's text domain
			if(Prepend::placeholderSalt([Prepend::SAMPLE_PHRASE, (string)__('put your unique phrase here')]))
			{
				return '';
			}
			// the salt as the must-use stage computes it, before WordPress has loaded its translations, against the one
			// WordPress keys its cookies with now: a localized placeholder left in wp-config, for one, makes them differ
			$salt = Prepend::loggedInSalt();
			if($salt === null || hash_equals((string)wp_salt('logged_in'), $salt) === false)
			{
				return '';
			}
			
			return (string)LOGGED_IN_COOKIE;
		}
		catch(Throwable)
		{
			return '';
		}
	}
	
	/**
	 * Who a `user`-keyed rate rule counts: the signed-in user's id, else the
	 * name a wp-login.php POST tries — '' otherwise, and the rule skips the
	 * request. Only ever a counter's key: it is not sent anywhere
	 *
	 * @param array<string, mixed> $server
	 * @param array<string, mixed> $post
	 */
	public static function userOf(
		bool $signedIn,
		array $server,
		array $post,
	): string
	{
		if($signedIn && function_exists('get_current_user_id'))
		{
			$id = (int)get_current_user_id();
			if($id > 0)
			{
				return 'user:' . $id;
			}
		}
		
		return Prepend::loginName($server, $post);
	}
	
	/**
	 * The wp_rest nonce of a cookie-signed REST request, read where
	 * rest_cookie_check_errors() reads it — _wpnonce from the request (the
	 * form's over the query's, as WordPress merges $_REQUEST), else
	 * X-WP-Nonce: true when valid, false when absent or invalid, null when
	 * it cannot be checked
	 *
	 * @param array<string, mixed> $server
	 * @param array<string, mixed> $get
	 * @param array<string, mixed> $post
	 */
	protected static function restNonce(
		array $server,
		array $get,
		array $post,
	): ?bool
	{
		$nonce = $post['_wpnonce'] ?? $get['_wpnonce'] ?? $server['HTTP_X_WP_NONCE'] ?? null;
		// none: WordPress runs the request anonymous; an array is no nonce it accepts
		if(is_string($nonce) === false)
		{
			return false;
		}
		if(function_exists('wp_verify_nonce') === false)
		{
			return null;
		}
		
		return wp_verify_nonce($nonce, 'wp_rest') !== false;
	}
	
	/**
	 * The user Basic credentials sign in with one of their application
	 * passwords, checked as wp_authenticate_application_password() checks
	 * them, read-only: no action fires, no use is recorded. False when they
	 * sign no one in — WordPress then runs the request anonymous — null when
	 * that cannot be told
	 *
	 * @param array<string, mixed> $server
	 */
	protected static function applicationPasswordUser(
		array $server,
	): WP_User|false|null
	{
		$login = $server['PHP_AUTH_USER'] ?? null;
		$password = $server['PHP_AUTH_PW'] ?? null;
		// WordPress tries the two together or not at all
		if(is_string($login) === false || is_string($password) === false)
		{
			return false;
		}
		foreach(self::APPLICATION_PASSWORD_FUNCTIONS as $function)
		{
			if(function_exists($function) === false)
			{
				return null;
			}
		}
		if(class_exists(WP_Application_Passwords::class) === false)
		{
			return null;
		}
		// switched off by a filter or by plain HTTP, or never used on this network
		if((bool)wp_is_application_passwords_available() === false || WP_Application_Passwords::is_in_use() === false)
		{
			return false;
		}
		$user = get_user_by('login', $login);
		if($user === false && is_email($login) !== false)
		{
			$user = get_user_by('email', $login);
		}
		if($user instanceof WP_User === false || (bool)wp_is_application_passwords_available_for_user($user) === false)
		{
			return false;
		}
		// 6.8 hashes them with wp_fast_hash(), which wp_check_password() cannot read
		$check = match(true)
		{
			method_exists(WP_Application_Passwords::class, 'check_password') => WP_Application_Passwords::check_password(...),
			function_exists('wp_check_password') => wp_check_password(...),
			default => null,
		};
		if($check === null)
		{
			return null;
		}
		// generated passwords are letters and digits; the spaces that group them are not part of one
		$password = (string)preg_replace('/[^a-z\d]/i', '', $password);
		foreach(WP_Application_Passwords::get_user_application_passwords($user->ID) as $item)
		{
			if(is_string($item['password'] ?? null) && (bool)$check($password, $item['password']))
			{
				return $user;
			}
		}
		
		return false;
	}
	
	/**
	 * WordPress's own refusal — wp_die knows whether this is a page, an
	 * XML-RPC call or a REST request: 403 for a match rule, 429 with
	 * Retry-After for a rate rule past its limit
	 */
	protected function refuse(
		int $ruleId,
		int $status = 403,
		int $retryAfter = 0,
	): void
	{
		if(function_exists('wp_die') === false)
		{
			return;
		}
		$limited = $status === 429;
		if(headers_sent() === false)
		{
			header(self::HEADER_RULE . ': ' . $ruleId);
			if($limited)
			{
				header('Retry-After: ' . max(1, $retryAfter));
			}
			// before xmlrpc.php has built its server, wp_die() prints nothing for an XML-RPC call and sets no status (_xmlrpc_wp_die_handler())
			if(defined('XMLRPC_REQUEST') && constant('XMLRPC_REQUEST') === true && empty($GLOBALS['wp_xmlrpc_server']) && function_exists('status_header'))
			{
				status_header($limited ? 429 : 403);
			}
		}
		// the plugin's words load only from init on: asked for at plugins_loaded, WordPress warns that they load too early
		$translated = function_exists('did_action') && did_action('init') > 0;
		$words = match(true)
		{
			$translated && $limited => esc_html__('Too Many Requests', 'ovos-codesafe'),
			$translated => esc_html__('Forbidden', 'ovos-codesafe'),
			// fixed words, nothing to escape
			$limited => 'Too Many Requests',
			default => 'Forbidden',
		};
		wp_die($words, $words, ['response' => $limited ? 429 : 403]);
	}
	
	/**
	 * $callback behind a Guard, or as it is where Guard's file is not there:
	 * an update that copies the files one by one can bring this file before
	 * it, beside a Plugin of the version before, and the request then runs
	 * as that version did, without the Guard
	 */
	protected static function behindGuard(
		callable $callback,
	): callable
	{
		return class_exists(Guard::class) ? new Guard($callback) : $callback;
	}
}

<?php
declare(strict_types=1);

namespace Ovos\Codesafe\Shield;

use Closure;
use Ovos\Codesafe\Shield\Consent;
use Ovos\Codesafe\Shield\Facts;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Platform;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Wordpress;
use stdClass;
use Throwable;
use WP_Session_Tokens;

use function add_action;
use function apcu_add;
use function apcu_dec;
use function apcu_enabled;
use function apcu_fetch;
use function apcu_inc;
use function array_filter;
use function array_is_list;
use function array_key_exists;
use function array_keys;
use function array_map;
use function array_pop;
use function array_replace;
use function array_reverse;
use function array_shift;
use function array_slice;
use function array_unique;
use function array_values;
use function basename;
use function bin2hex;
use function class_exists;
use function clearstatcache;
use function closedir;
use function constant;
use function count;
use function current_user_can;
use function define;
use function defined;
use function dirname;
use function explode;
use function fclose;
use function fflush;
use function file_get_contents;
use function file_put_contents;
use function filemtime;
use function filesize;
use function flock;
use function fopen;
use function fseek;
use function fstat;
use function fsync;
use function ftruncate;
use function function_exists;
use function fwrite;
use function get_current_user_id;
use function get_option;
use function get_site_option;
use function glob;
use function has_filter;
use function hash;
use function hash_equals;
use function hash_hmac;
use function header;
use function headers_sent;
use function http_response_code;
use function implode;
use function in_array;
use function inet_pton;
use function ini_get;
use function intdiv;
use function interface_exists;
use function is_array;
use function is_dir;
use function is_file;
use function is_int;
use function is_link;
use function is_main_site;
use function is_multisite;
use function is_object;
use function is_scalar;
use function is_string;
use function is_user_logged_in;
use function json_decode;
use function json_encode;
use function lstat;
use function max;
use function md5;
use function md5_file;
use function method_exists;
use function microtime;
use function mkdir;
use function opcache_invalidate;
use function opendir;
use function parse_str;
use function preg_match;
use function preg_replace;
use function preg_replace_callback;
use function random_bytes;
use function random_int;
use function range;
use function rawurldecode;
use function rawurlencode;
use function readdir;
use function realpath;
use function register_shutdown_function;
use function rename;
use function rest_get_url_prefix;
use function rtrim;
use function sort;
use function sprintf;
use function stat;
use function str_contains;
use function str_ends_with;
use function str_ireplace;
use function str_pad;
use function str_replace;
use function str_starts_with;
use function strcspn;
use function stream_get_contents;
use function stream_get_meta_data;
use function strlen;
use function strpos;
use function strtolower;
use function strtoupper;
use function strtr;
use function substr;
use function time;
use function touch;
use function trim;
use function uniqid;
use function unlink;
use function usleep;
use function usort;
use function var_export;
use function wp_doing_ajax;
use function wp_installing;
use function wp_verify_nonce;

use const DIRECTORY_SEPARATOR;
use const JSON_HEX_TAG;
use const JSON_INVALID_UTF8_SUBSTITUTE;
use const LOCK_EX;
use const LOCK_NB;
use const LOCK_UN;
use const PHP_INT_MAX;
use const PHP_INT_MIN;
use const PHP_SAPI;
use const SEEK_END;
use const SORT_STRING;

// the kernel is one vendored multi-class file; a plain class binds at compile
// time, so the guard sits at the require, never inside the file
try
{
	// an upgrade copies the plugin file by file: a require of a file not there yet is a fatal no catch stops
	if(class_exists(Kernel::class, false) === false && is_file(__DIR__ . DIRECTORY_SEPARATOR . 'Kernel.php'))
	{
		require_once __DIR__ . DIRECTORY_SEPARATOR . 'Kernel.php';
	}
	// WordPress's kernel module, right after the kernel and by path: it implements the
	// kernel's Platform, which no autoloader finds, and the stubs include this file with none;
	// another plugin's kernel older than Platform (php-library up to v8.5.46) takes no module at all
	if(class_exists(Wordpress::class, false) === false && interface_exists(Platform::class, false) && is_file(__DIR__ . DIRECTORY_SEPARATOR . 'Wordpress.php'))
	{
		require_once __DIR__ . DIRECTORY_SEPARATOR . 'Wordpress.php';
	}
}
catch(Throwable)
{
	// a half-copied file, or the module before its kernel: the request goes unjudged (ready())
}

/**
 * The Shield before WordPress (ovos/console docs/plans/shield-prepend.md): the
 * optional `auto_prepend_file` layer. The operator points PHP's prepend at a
 * stub the plugin writes into its own store directory; the stub calls run(),
 * which judges the request against the cached ruleset with the cached consent
 * — no WordPress, no options table, no constants of wp-config.php exist yet —
 * and either stashes an observe verdict for the plugins_loaded adapter to
 * report, or refuses with 403 and queues the block's report for the plugin's
 * next request.
 *
 * What makes it safe to switch on:
 *
 * - the stub lives OUTSIDE the plugin directory (wp-content/ovos-codesafe/), so
 *   removing the plugin never leaves PHP with a missing prepend file — a fatal
 *   on every request — and the stub itself includes this file only if it is
 *   there;
 * - a request carrying a WordPress login cookie to a file WordPress runs
 *   through is judged here as a caller this layer cannot tell: only
 *   WordPress can say who the user is, so what depends on who, and every
 *   observe (reported with the user on the row), is left to the
 *   plugins_loaded judge, unjudged and uncounted here; but the cookie's NAME
 *   is anyone's to send, and mu-plugins, drop-ins and plugin files run
 *   before plugins_loaded, so a block that holds whoever asks — a match
 *   rule, a vpatch for anyone — is refused here. The must-use stage, inside
 *   WordPress, checks the cookie as WordPress will (loginCookieSignsIn()):
 *   one that signs no one in leaves the caller anonymous, and the request
 *   is judged there whole. A refusal names the user the must-use stage
 *   proved the cookie signs in, and else says its caller could not be told
 *   (told()). Anywhere else — a direct hit on a plugin's
 *   file — no adapter will ever run, so this layer judges the request whole
 *   (loadsWordPress()); a REST request carrying Basic credentials is judged
 *   the same way — an application password, which WordPress checks only
 *   after this layer, makes it a user's (isRest(), by the REST prefix the
 *   plugin keeps in the consent). A token another plugin may sign in waits
 *   for the adapter only while one will run (adapterRuns()): while WordPress
 *   updates the plugin, its files gone or the plugin switched off, and on a
 *   network's sites but the main one, the token is judged as no one. Before
 *   WordPress nothing tells which site of a network a request is for, so
 *   there a token waits only where the must-use stage runs next and can;
 * - every file it reads or writes but the stub and the kernel's ruleset
 *   begins with `<?php exit; ?>` (GUARD), and the ruleset's name is drawn at
 *   random: the directory's .htaccess is read by Apache alone (1.0.3);
 * - the consent is what the plugin last wrote (shield-consent.php): the two
 *   checkboxes and the kill constant as of the site's last request, so an
 *   unticked box reaches this layer one request later than it reaches the
 *   adapter; with them the key the ruleset is sealed under, never the API
 *   key: this layer checks the rules the adapter pulled and cannot pull;
 * - everything fails open — no consent, no ruleset, a throw of any kind, the
 *   request goes on as if this layer were not there.
 *
 * One verdict per request: the adapter sees Prepend::MARK defined and claims
 * the stash instead of judging again. A request WordPress never loads for
 * (a direct hit on a plugin file, the shape this layer exists for) leaves
 * the stash unclaimed: settle(), at shutdown, queues its reports beside the
 * blocks', and the site's next request drains them. Hits are the kernel's
 * (Store::hit) and ride the traffic rollups like the adapter's own.
 *
 * The same layer carries the executed-file watch (ovos/codesafe
 * docs/plans/prepend-entry-watch.md): before the Shield judges, entry()
 * looks at the file PHP is about to run and records it when it is neither
 * a WordPress root entry nor in the known set the plugin exported — the
 * dropped shell, the moment it is used. This half only writes; the plugin
 * (Entries) judges the record against what wordpress.org shipped on the
 * site's next request and reports what nobody shipped.
 *
 * Before any rule, guard() holds two invariants: a script under WordPress's
 * update working directories (wp-content/upgrade/, upgrade-temp-backup/) is
 * a staged or parked copy the upgrader never requests over HTTP, and a
 * script under uploads is something a visitor or a plugin wrote there, which
 * nothing honest requests either; both are refused under the same consent a
 * rule set to block meets, rule or not. The uploads guard needs PHP's
 * auto_prepend_file: a direct hit on a script under uploads never loads
 * WordPress, so the mu-plugin never sees it. A .user.ini or .htaccess under
 * uploads can switch the prepend off for the scripts there: the integrity
 * scan reports that (`prepend_off_uploads`).
 *
 * @author Marcin Gil <mg@ovos.at>
 */
final class Prepend
{
	/**
	 * The ruleset's name before 1.0.3, a fixed one in a web-served directory.
	 * Since then the kernel's store is `shield-<24 hex>.json`, the name drawn
	 * once and kept in the consent (rules()): the kernel writes plain JSON and
	 * is not this plugin's to change, so where no .htaccess is read (nginx,
	 * IIS) an unguessable name is what keeps the CVE patterns off the web
	 * (security audit 2026-10-03 M13). migrate() renames an old one
	 */
	public const RULES = 'shield.json';
	
	/** the ruleset's name, as the consent may carry it */
	public const RULES_PATTERN = '~^shield-[0-9a-f]{24}\.json$~';
	
	/**
	 * The stub the directive points at, beside the store: named for the
	 * product and its job, as a host's other prepend files are — a bare
	 * prepend.php reads as malware persistence to people and to scanners
	 */
	public const STUB = 'codesafe-shield.php';
	
	/**
	 * The stub's earlier name in the same directory, which a site's PHP
	 * configuration may still name: kept current while the file is there,
	 * never removed but by the uninstall (status() `legacy`, tendOldStub())
	 */
	public const STUB_OLD = 'prepend.php';
	
	/** the stub's name in the directory ovos-console left (wp-content/ovos-console/), which a configuration may still name */
	public const LEGACY_STUB = 'prepend.php';
	
	/** every name this plugin's stub has in its directory: the integrity scan and the uninstall know both */
	public const STUB_NAMES = [self::STUB, self::STUB_OLD];
	
	/**
	 * What every file this layer and the plugin write begins with (1.0.3,
	 * M13): served by a web server that ignores the directory's .htaccess,
	 * the file is PHP that exits before a byte of its JSON goes out
	 */
	public const GUARD = "<?php exit; ?>\n";
	
	/** the consent the plugin writes for this layer */
	public const CONSENT = 'shield-consent.php';
	
	/**
	 * The file writeConsent(), and a write of the must-use file where there
	 * is none, hold an exclusive lock on while they check and rename into
	 * place the new file they wrote before; the consent's write reads the
	 * file again under it too (consentLocked()); empty
	 */
	public const CONSENT_LOCK = 'shield-consent.lock';
	
	/** how long one request's waits for that lock may add up to, ms: past it a write goes on without the lock */
	public const CONSENT_WAIT_MS = 200;
	
	/** how long each of a deactivation's writes waits for that lock, ms: the off switch is the write that must not be lost */
	public const CONSENT_OFF_WAIT_MS = 2000;
	
	/**
	 * The queue file: the drain's sign that reports wait in the slots
	 * (QUEUE_IDLE, QUEUE_WAITING), and where 1.0.3 queued its reports as a
	 * list, which the drain still reads
	 */
	public const QUEUE = 'shield-reports.php';
	
	/** the queue file with nothing waiting, as this build leaves it: an empty list to 1.0.3 */
	public const QUEUE_IDLE = self::GUARD . "[]\n";
	
	/**
	 * The queue file with nothing waiting as 1.0.3 and the builds before
	 * this one leave it, one byte shorter than QUEUE_IDLE: their drains and
	 * marks do not tell of every record this build's slots hold, so the next
	 * drain reads the slots whatever the file says (drain())
	 */
	public const QUEUE_IDLE_OLDER = self::GUARD . '[]';
	
	/** the queue file while a slot holds reports: still an empty list to 1.0.3, one byte longer than QUEUE_IDLE */
	public const QUEUE_WAITING = self::GUARD . "[]\n\n";
	
	/**
	 * How many refusal reports were given up where no slot took them (every
	 * slot full, or none could be written): the GUARD, then the count as
	 * GIVEN_UP_WIDTH characters, digits then spaces, overwritten in place.
	 * The next drain hands the count on as one report and sets it to 0
	 */
	public const GIVEN_UP = 'shield-reports-given-up.php';
	
	/** the width of that count */
	public const GIVEN_UP_WIDTH = 20;
	
	/** where the count is kept when that file cannot be written either: APCu, under this and the store's hash */
	public const GIVEN_UP_KEY = 'ovos:codesafe:shield:given-up:';
	
	/** the report a drain hands on for that count (handedGivenUp()) */
	public const GIVEN_UP_MESSAGE = 'Reports of refusals given up before WordPress: %d. The plugin\'s store could not keep them (every queue slot full, or the store not writable); the refusals themselves stood.';
	
	/** the names before 1.0.3 — plain JSON, served wherever .htaccess is not read — and what each became */
	public const LEGACY_FILES = [
		'shield-consent.json' => self::CONSENT,
		'shield-reports.json' => self::QUEUE,
		'entries.json' => self::ENTRIES,
		'entries-seen.json' => self::SEEN,
	];
	
	/** the file the drain and tidyQueue() hold an exclusive lock on, asked once; empty, its time the last drain's */
	public const QUEUE_LOCK = 'shield-reports.lock';
	
	/** the file record() and forget() hold an exclusive lock on around their read and write of the seen list; empty */
	public const SEEN_LOCK = 'entries-seen.lock';
	
	/**
	 * How the seen list's body starts: its `dropped` count comes first, as
	 * SEEN_COUNTER characters, so a hit past SEEN_MAX overwrites that count
	 * in place and nothing else of the file (seenCounted())
	 */
	public const SEEN_HEAD = '{"dropped":';
	
	/** the width of the seen list's dropped count, digits then spaces: JSON reads the spaces as whitespace */
	public const SEEN_COUNTER = 20;
	
	/**
	 * The most bytes a store file of this plugin holds — a slot, the queue,
	 * the seen list — read whole: a file there that is larger is no file of
	 * this plugin's, and is never read nor written
	 */
	public const STORE_READ_MAX = 1048576;
	
	/** the most bytes a lock file holds: this plugin's are empty */
	public const LOCK_FILE_MAX = 64;
	
	/**
	 * How JSON goes into a store file: bytes of a request that are no valid
	 * UTF-8 (a User-Agent, a Referer) as U+FFFD, so the report stays, and
	 * every `<` as <, so nothing a visitor sent can open PHP again after
	 * the GUARD's `?>`: fetched over HTTP, the file prints nothing and never
	 * fails to parse
	 */
	public const JSON_FLAGS = JSON_INVALID_UTF8_SUBSTITUTE | JSON_HEX_TAG;
	
	/** how long a record waits for the seen list's lock, ms, once a request: past it the record is written without it */
	public const SEEN_WAIT_MS = 50;
	
	/** the queue an earlier build's drainer took by rename: tidyQueue() carries what it holds into a slot */
	public const QUEUE_CLAIM = 'shield-reports-claimed.php';
	
	/**
	 * The slots requests append their reports to (appended()): the prefix,
	 * then 00 to QUEUE_SLOTS - 1. An earlier build wrote up to 99, which the
	 * drain still reads
	 */
	public const QUEUE_PART = 'shield-reports-';
	
	/** the name of a slot, this build's or an earlier one's */
	public const QUEUE_PART_PATTERN = '~^shield-reports-[0-9]{2}\.php$~';
	
	/** how many slots requests append to: one request's write never keeps another waiting, and a drain opens few files */
	public const QUEUE_SLOTS = 16;
	
	/**
	 * A slot takes a refusal's record while it holds fewer bytes than this,
	 * an observe's while it holds fewer than half: past that a report is
	 * given up, the observes first, and the hits still count every refusal
	 */
	public const SLOT_MAX = 65536;
	
	/**
	 * A file write() renames over its target: the target's name, 16 hex and
	 * `.tmp.php`, behind the GUARD as the target is; the target's name is
	 * the first group
	 */
	public const TEMP_PATTERN = '~^(.+)\.[0-9a-f]{16}\.tmp\.php$~';
	
	/**
	 * The temp replaceFile() writes the stub or the must-use file to: the
	 * file's name without `.php` (the first group), 16 hex and `.tmp`, never
	 * `.php`, so neither WordPress nor a server takes it for PHP
	 */
	public const STUB_TEMP_PATTERN = '~^(.+)\.[0-9a-f]{16}\.tmp$~';
	
	/** the names replaceFile()'s temps start with: the stubs' and the must-use file's, without `.php` */
	public const STUB_STEMS = ['codesafe-shield', 'prepend', 'ovos-codesafe-shield'];
	
	/** the data files write() replaces by a temp (TEMP_PATTERN's first group): pruneTemps() removes no other temp */
	public const DATA_FILES = [self::CONSENT, self::QUEUE, self::ENTRIES, self::SEEN, self::QUEUE_CLAIM];
	
	/**
	 * the kernel's temp (`<ruleset>.<24 hex>.tmp`), failed pull
	 * (`<ruleset>.failed`) and second copy of the record (`<ruleset>.second`,
	 * Store::SECOND) beside a ruleset: the ruleset's name, then which
	 */
	public const KERNEL_FILE_PATTERN = '~^(shield-[0-9a-f]{24}\.json)\.(failed|second|[0-9a-f]{24}\.tmp)$~';
	
	/** a temp file older than this, seconds, is no writer at work: the next rewrite of the consent removes it */
	public const TEMP_AGE = 60;
	
	/** renames tried before write() writes in place: Windows refuses one over a file another process holds open */
	public const RENAME_TRIES = 5;
	
	/** reads of a store file that is there but does not decode, a few ms apart, before it reads as none */
	public const READ_TRIES = 4;
	
	/** the login cookie names the consent keeps, newest first: one for each host name a site URL built per request gives */
	public const LOGIN_COOKIES_MAX = 8;
	
	/** whether this request waited for the seen list's lock past SEEN_WAIT_MS: once a request */
	protected static bool $seenWaited = false;
	
	/** how long this request waited for the consent's lock, ms: its waits share CONSENT_WAIT_MS */
	protected static float $consentWaitedMs = 0.0;
	
	/** @var array<string, true> the store files read unusable this request, by path: their retries are paid once */
	protected static array $unusable = [];
	
	/** defined by run() so the plugins_loaded adapter knows the request was judged */
	public const MARK = 'CODESAFE_SHIELD_PREPENDED';
	
	/**
	 * defined by run() as it starts: of the prepend and the mu-plugin, the first judges and the second only checks
	 * what the first left to WordPress, a login cookie or a token (recheck())
	 */
	public const RAN = 'CODESAFE_SHIELD_RAN';
	
	/** defined by run() before WordPress when it left a request to WordPress for a login cookie it cannot check */
	public const DEFERRED = 'CODESAFE_SHIELD_DEFERRED';
	
	/**
	 * defined by run() before WordPress when a token left who calls to the adapter while the plugin's files were there:
	 * the must-use stage judges the request whole when WordPress will not load the plugin
	 */
	public const TOKEN_LEFT = 'CODESAFE_SHIELD_TOKEN_LEFT';
	
	/** the plugin's main file, beside src/: WordPress's lists of active plugins name it after the plugin's directory */
	public const MAIN_FILE = 'ovos-codesafe.php';
	
	/** defined by run() when it judged the request and passed it: judged again at plugins_loaded, a rate rule would count it twice */
	public const JUDGED = 'CODESAFE_SHIELD_JUDGED';
	
	/** defined by the plugin's adapter as it hooks plugins_loaded (Adapter::register()): it judges what this layer left (orphan()) */
	public const ADAPTER = 'CODESAFE_SHIELD_ADAPTER';
	
	/** the mu-plugin the plugin keeps in WPMU_PLUGIN_DIR (ovos/codesafe docs/plans/shield-auto-deploy.md P7.g) */
	public const MU_PLUGIN = 'ovos-codesafe-shield.php';
	
	/** the mu-plugin's marker: a newer plugin rewrites an older one, and only a file carrying it is ever touched */
	public const MU_MARKER = 'ovos codesafe shield mu-plugin';
	
	public const MU_VERSION = 2;
	
	/** the global the stash rides in: ['verdict' => Verdict, 'reports' => list of [kind, message, extra], 'claimed' => bool] */
	public const STASH = 'ovos_codesafe_shield_prepend';
	
	public const HEADER_RULE = 'X-Shield-Rule';
	
	public const HEADER_LAYER = 'X-Shield-Layer';
	
	/** the stub's marker — a newer plugin rewrites an older stub */
	public const STUB_VERSION = 2;
	
	/** the words every stub this plugin wrote carries before its version */
	public const STUB_MARKER = 'ovos codesafe shield prepend';
	
	/** WordPress's login cookie prefix — a request carrying one is the adapter's to judge */
	public const LOGIN_COOKIE = 'wordpress_logged_in_';
	
	/** what browserProof() hashes before the token, and browserCookie() before its name: neither is of use as a token */
	public const BROWSER_WORD = 'ovos-codesafe-browser:';
	
	/** the start of the name of the cookie that proves a browser opened wp-admin (browserCookie()) */
	public const BROWSER_COOKIE = 'ovos_codesafe_browser_';
	
	/** what whoOf() hashes before the host and the cookie: its token is of no use as another HMAC under the seal key */
	public const WHO_WORD = 'codesafe-shield-who:';
	
	/** wp-config's constants the login cookie's check reads: its name, then the ten wp_salt() reads */
	public const COOKIE_CONSTANTS = ['LOGGED_IN_COOKIE', 'COOKIEHASH', 'AUTH_KEY', 'AUTH_SALT', 'SECURE_AUTH_KEY', 'SECURE_AUTH_SALT',
		'LOGGED_IN_KEY', 'LOGGED_IN_SALT', 'NONCE_KEY', 'NONCE_SALT', 'SECRET_KEY', 'SECRET_SALT'];
	
	/** the phrase wp-config-sample.php ships in every salt: wp_salt() never takes it for a secret */
	public const SAMPLE_PHRASE = 'put your unique phrase here';
	
	/** the grace wp_validate_auth_cookie() gives a POST or an Ajax call past the cookie's expiration, in seconds */
	public const COOKIE_GRACE = 3600;
	
	/** WordPress's REST prefix unless a filter changes it (rest_get_url_prefix()) */
	public const REST_PREFIX = 'wp-json';
	
	/** the executed-file watch's known set, exported by the plugin (Entries): {core, plugin, known: {path: core|learnt}} */
	public const ENTRIES = 'entries.php';
	
	/** the executed files waiting for the plugin's judge: {paths: {path: record}, dropped} */
	public const SEEN = 'entries-seen.php';
	
	/** at most this many distinct paths wait; a flood past it is counted, not listed */
	public const SEEN_MAX = 100;
	
	/**
	 * WordPress's own entry points in the document root — the request that is
	 * the site, checked against a static list so it never costs a file read
	 * (Sender::CORE_ROOT_FILES restated: the layer references no other
	 * class). wp-admin's entries are deliberately NOT a pattern here —
	 * `wp-admin/evil.php` would match one; they come from the core checksum
	 * list, through the known set the plugin exports
	 */
	public const ROOT_ENTRIES = ['index.php', 'wp-activate.php', 'wp-blog-header.php', 'wp-comments-post.php',
		'wp-config.php', 'wp-config-sample.php', 'wp-cron.php', 'wp-links-opml.php', 'wp-load.php', 'wp-login.php',
		'wp-mail.php', 'wp-settings.php', 'wp-signup.php', 'wp-trackback.php', 'xmlrpc.php'];
	
	/**
	 * The root entries a request runs WordPress THROUGH — every plugin loaded,
	 * plugins_loaded fired, the adapter judging with the user known. Only a
	 * request to one of these (or to wp-admin's own, loadsWordPress()) may
	 * leave a login cookie to the adapter: on any other file nothing would
	 * judge it at all (security audit 2026-10-03 M12)
	 */
	public const LOADS_WORDPRESS = ['index.php', 'wp-blog-header.php', 'wp-comments-post.php',
		'wp-cron.php', 'wp-links-opml.php', 'wp-load.php', 'wp-login.php', 'wp-mail.php', 'wp-signup.php',
		'wp-trackback.php', 'xmlrpc.php'];
	
	/**
	 * wp-admin files that load WordPress without its plugins — the adapter
	 * never runs there: the two asset loaders, and the installer, the
	 * upgrader and the config setup, which define WP_INSTALLING (as does
	 * wp-activate.php, which LOADS_WORDPRESS leaves out for it)
	 */
	public const ADMIN_WITHOUT_PLUGINS = ['load-scripts.php', 'load-styles.php', 'install.php', 'upgrade.php', 'setup-config.php'];
	
	/**
	 * WordPress's update working directories below the content directory:
	 * the upgrader unpacks a package into the first and parks the copy it
	 * replaces in the second, and reads both through the filesystem, never
	 * over HTTP. A script run from either is a staged or parked copy (guard())
	 */
	public const UPGRADE_DIRS = ['upgrade', 'upgrade-temp-backup'];
	
	/** the guard's name: its report's `guard` and `action`, and its refusal's X-Shield-Guard */
	public const GUARD_UPGRADE = 'upgrade_dir';
	
	/** the guard's two report messages, fixed: codesafe tells the guard's rows by them */
	public const GUARD_REFUSED = 'shield guard refused a script in the upgrade working directory';
	
	public const GUARD_OBSERVED = 'shield guard observed a script in the upgrade working directory';
	
	/** the uploads guard's name: its report's `guard` and `action`, and its refusal's X-Shield-Guard */
	public const GUARD_UPLOADS = 'uploads';
	
	/** the uploads guard's two report messages, fixed like the upgrade guard's */
	public const GUARD_UPLOADS_REFUSED = 'shield guard refused a script under uploads';
	
	public const GUARD_UPLOADS_OBSERVED = 'shield guard observed a script under uploads';
	
	/** at most this many uploads directories ride in the consent, each as written and as resolved */
	public const UPLOADS_MAX = 16;
	
	/** the kernel's two report kinds (Verdict::KIND_BLOCK, Verdict::KIND_OBSERVE) restated: the guard runs without the kernel */
	public const GUARD_KINDS = ['block' => 'shield_block', 'observe' => 'shield_observe'];
	
	public const HEADER_GUARD = 'X-Shield-Guard';
	
	/** a refused request's uri as the queue and the seen list hold it, at most, in bytes (contextOf()) */
	public const CONTEXT_URI_MAX = 2048;
	
	/** its user agent, referer and host, each at most, in bytes */
	public const CONTEXT_FIELD_MAX = 512;
	
	/**
	 * The browser's Fetch Metadata a refused request carried, kept with its
	 * facts (contextOf()) as the Sender keeps them on its own requests:
	 * codesafe reads them to tell a request a page on another site made a
	 * visitor's browser send from one the visitor or a scanner sent.
	 * Sender::FETCH_HEADERS restated: this layer references no other plugin
	 * class. Tests\FetchMetadata holds both equal
	 */
	public const FETCH_HEADERS = ['sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest', 'sec-fetch-user'];
	
	/** a Fetch Metadata value's characters at most: each is a short token */
	public const FETCH_VALUE_MAX = 32;
	
	/**
	 * Redactor's secret names and query names, restated: this layer references
	 * no other plugin class, and a queued uri is scrubbed BEFORE it is written
	 * (M13). Tests\Prepend holds both copies equal to Redactor's
	 */
	public const SECRET_NAMES = 'pass(?:word|wd)?|pwd|token|secret|authorization|cookie|api[-_]key'
		. '|jwt|bearer|signature'
		. '|(?<![a-z])nonce|wpnonce'
		. '|rp[-_]?key'
		. '|card[-_]?(?:num(?:ber)?|no(?![a-z])|code|cvc|cvv|exp(?:iry|iration|(?![a-z])))'
		. '|cc[-_]?(?:num(?:ber)?|no(?![a-z]))'
		. '|(?<![a-z])(?:cvv2?|cvc2?|csc|ccv)(?![a-z])|security[-_]?code'
		. '|(?:account|acct)[-_]?(?:num(?:ber)?|no(?![a-z]))|(?<![a-z])iban(?![a-z])'
		// the credentials beside password and token, as codesafe's own scrubber
		// has them: an API key without a separator, a credential, the keys that
		// name what they unlock, a second factor's backup and auth codes (the
		// Two-Factor plugin's `authcode`), a CSRF value, a session id; a
		// one-time code and a bare `auth` only as a word of the name
		. '|apikey|credential|(?:private|access|consumer|licen[cs]e|encryption|signing)[-_]?key|backup[-_]?codes?|auth[-_]?code'
		. '|csrf|xsrf|sess(?:ion)?[-_]?id|(?<![a-z0-9])(?:otp|totp|mfa|2fa)(?:[-_]?codes?)?(?![a-z0-9])|(?<![a-z])auth(?![a-z])';
	
	public const QUERY_NAMES = ['key', 'auth', 'code', 'sig', 'signature', 'otp', 'pin', 'hash'];
	
	/**
	 * The stub's one call. Never throws, never blocks a request it cannot
	 * judge; exits only on a block
	 */
	public static function run(
		string $dir,
	): void
	{
		if(PHP_SAPI === 'cli')
		{
			return;
		}
		// each step below fails alone: a throw costs that step, never the steps after it, and no
		// function is called outside a step: any of them may be disabled
		if(self::attempt(static fn(): bool => self::fetchesStub($dir, $_SERVER)) === true)
		{
			return;
		}
		if(self::attempt(static fn(): bool => defined(self::RAN)) === true)
		{
			self::attempt(static fn() => self::recheck($dir));
			
			return;
		}
		// unmarked, the must-use stage judges again: a count twice, never a refusal lost
		self::attempt(static fn(): bool => define(self::RAN, true));
		$consent = self::attempt(static fn(): ?array => self::consent($dir));
		if($consent === null)
		{
			return;
		}
		$ip = self::attempt(static fn(): string => self::clientIp($_SERVER, $consent['proxy_header'], $consent['proxies']))
			?? self::attempt(static fn(): string => (string)($_SERVER['REMOTE_ADDR'] ?? '')) ?? '';
		// WordPress's update working directories and uploads, before any rule: nothing honest runs a script there
		$guard = self::attempt(static fn(): ?array => self::guard($_SERVER, $consent));
		// the executed-file watch records whatever the Shield's boxes say, a signed-in
		// request like any other, and whether the guard kept the file from running
		self::attempt(static fn(): ?string => self::entry($dir, $_SERVER, $consent, null, $guard !== null && $guard['block']));
		if($guard !== null)
		{
			if($guard['block'])
			{
				self::queueRefused($dir, [$guard['report']], $_SERVER, 403, $ip);
				self::refuse(0, 403, 0, $guard['guard']);
			}
			// observed: queued with the status the request ends with, and the rules still judge it
			$report = $guard['report'];
			self::attempt(static fn() => register_shutdown_function(static fn() => self::queueAtEnd($dir, $report, $ip)));
		}
		self::attempt(static fn() => self::decide($dir, $consent, $ip));
	}
	
	/**
	 * Whether the request runs a stub of the store $dir as its own script —
	 * the stub fetched over HTTP where the store's .htaccess is not read:
	 * run() then does nothing, so such a fetch writes no file of the store
	 * and judges nothing. By the spelling alone, no file call
	 *
	 * @param array<string, mixed> $server
	 */
	protected static function fetchesStub(
		string $dir,
		array $server,
	): bool
	{
		$script = is_string($server['SCRIPT_FILENAME'] ?? null) ? self::spelled($server['SCRIPT_FILENAME']) : '';
		foreach(self::STUB_NAMES as $name)
		{
			if($script !== '' && $script === self::spelled($dir . DIRECTORY_SEPARATOR . $name))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * One step of run(), its answer; null when it threw. The layer fails open
	 * step by step: a guard that throws still leaves the rules to judge
	 */
	protected static function attempt(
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
	 * The mu-plugin's call after the prepend's: a request the prepend left to
	 * WordPress for a login cookie it could not check, having a ruleset to
	 * judge it by, is checked here, inside WordPress, and decided whole when
	 * the cookie signs no one in; one it left for a token is decided whole,
	 * the token as no one, when no adapter will judge it: WordPress will not
	 * load the plugin, or this is a network's site other than the main one
	 * (adapterRuns()). Nothing for a request a layer
	 * judged already, or one the cookie signs in: the adapter judges that one
	 * as its user
	 */
	protected static function recheck(
		string $dir,
	): void
	{
		if(defined('ABSPATH') === false || defined(self::MARK) || defined(self::JUDGED))
		{
			return;
		}
		$deferred = defined(self::DEFERRED);
		// a token the prepend left to the adapter is judged here as no one where no adapter runs: WordPress will not load the
		// plugin, as while it updates it, or a network's other site; a check that throws reads as an adapter that runs
		$token = $deferred === false && defined(self::TOKEN_LEFT) && self::attempt(static fn(): bool => self::adapterRuns(true)) === false;
		if($deferred === false && $token === false)
		{
			// a token left for the adapter this stage expects: judged at plugins_loaded where none hooked itself
			if(defined(self::TOKEN_LEFT))
			{
				self::leaveTo($dir);
			}
			
			return;
		}
		$consent = self::consent($dir);
		// the switches read again before the database: one may have changed after the prepend read them
		if($consent === null || $consent['kill'] || $consent['detect'] === false)
		{
			return;
		}
		// a cookie that signs its user in: the adapter judges the request as that user, or orphan() where none hooked itself
		if($deferred && self::loginCookieSignsIn($_COOKIE, $_SERVER, $consent) !== false)
		{
			self::leaveTo($dir);
			
			return;
		}
		self::decide($dir, $consent, self::clientIp($_SERVER, $consent['proxy_header'], $consent['proxies']), $deferred ? false : null, $token ? false : null);
	}
	
	/**
	 * The request judged and what follows: a block refused here with its
	 * report queued, an observe's reports stashed for the adapter to claim (or
	 * queued at shutdown), a pass marked judged. $signedIn is the login cookie's check
	 * made already; inside WordPress the judge makes it otherwise, and before
	 * WordPress a request left to WordPress for its login cookie, or for a
	 * token, is marked for the must-use stage, and inside WordPress hooked
	 * for plugins_loaded (leaveTo()). $adapter is whether the plugin's
	 * adapter will judge the request, asked already (judge()); $holder the
	 * caller orphan() judges it for, leaving nothing
	 *
	 * @param array{proxy_header: string, proxies: list<string>, login_cookie: string} $consent
	 * @param ?array{authed: bool, id: ?int, can: Closure(string): bool, nonce: ?Closure(string, string): bool} $holder
	 */
	protected static function decide(
		string $dir,
		array $consent,
		string $ip,
		?bool $signedIn = null,
		?bool $adapter = null,
		?array $holder = null,
	): void
	{
		// the mu-plugin stage runs inside WordPress, which defined ABSPATH; the prepend layer runs before it
		$wordpress = self::attempt(static fn(): bool => defined('ABSPATH')) === true;
		// inside WordPress the plugins load after the must-use ones, but not while it installs (wp-activate.php, the
		// installer, the upgrader): no adapter judges those requests, so this stage judges them as no one
		$loads = $wordpress ? self::attempt(static fn(): bool => self::installing()) !== true : null;
		$ran = false;
		$left = false;
		$waits = false;
		$judged = self::judge($dir, $_SERVER, $_POST, $_COOKIE, null, $consent, $ran, $_GET, $_FILES, $loads, $_REQUEST, $signedIn, $left, $adapter, $waits, $holder);
		if($judged === null)
		{
			if($ran)
			{
				self::attempt(static fn(): bool => defined(self::JUDGED) || define(self::JUDGED, true));
			}
			// the must-use stage checks the cookie this layer cannot (recheck())
			if($left && $wordpress === false)
			{
				self::attempt(static fn(): bool => defined(self::DEFERRED) || define(self::DEFERRED, true));
			}
			// and whether WordPress loads the plugin, which only the files tell here
			if($waits && $wordpress === false)
			{
				self::attempt(static fn(): bool => defined(self::TOKEN_LEFT) || define(self::TOKEN_LEFT, true));
			}
			// inside WordPress, what this stage leaves for the adapter is judged at plugins_loaded where none hooked itself
			if(($left || $waits) && $wordpress && $holder === null)
			{
				self::leaveTo($dir);
			}
			
			return;
		}
		self::attempt(static fn(): bool => defined(self::MARK) || define(self::MARK, true));
		$GLOBALS[self::STASH] = ['verdict' => $judged['verdict'], 'reports' => $judged['reports'], 'claimed' => false];
		$verdict = $judged['verdict'];
		if($verdict->isBlock() && $verdict->rule !== null)
		{
			// a refusal is the request's one report, none where a rate rule reported its window already
			self::queueRefused($dir, $judged['reports'], $_SERVER, $verdict->status(), $ip, $judged['user']);
			self::refuse((int)$verdict->rule['id'], $verdict->status(), $verdict->retryAfter);
		}
		// an observe verdict: the adapter claims it at plugins_loaded — unless
		// WordPress never loads for this request, when shutdown queues it
		register_shutdown_function(static fn(): bool => self::settle($dir, null, null, $ip));
	}
	
	/**
	 * The pure part: the consent gate, the login-cookie rule, the judge. Null
	 * when this layer has nothing to say (no consent, detection off, kill,
	 * the kernel not ready(), no ruleset it can read (the adapter then judges
	 * the request whole), anything but a block for a request carrying a
	 * login cookie that may sign its caller in or a REST request with Basic
	 * credentials); otherwise the verdict and the reports the kernel would
	 * have sent, `report` the first of them — the adapter sends them, or the
	 * queue holds them — and `user`, the id of the user a refused request's
	 * login cookie signs in where this stage proved it (runsAs()), else null.
	 * A refusal's reports say what this stage proved of the caller (told())
	 *
	 * @param array<string, mixed> $server
	 * @param array<string, mixed> $post
	 * @param array<string, mixed> $cookies
	 * @param ?array{detect: bool, enforce: bool, kill: bool, prefix: string, rest_prefix?: string, seal?: string, network_mu?: string} $consent the consent read already, or null to read it
	 * @param ?bool $judged set: whether the kernel judged the request (false when the layer left it alone)
	 * @param ?array<string, mixed> $get the parsed query; null = the raw URI's
	 * @param array<string, mixed> $files the uploads — a virtual patch reads their names
	 * @param ?bool $wordpress whether WordPress loads its plugins for this request: true from the mu-plugin stage,
	 *     which runs inside it, false there while WordPress installs (installing()); null tells it by the script
	 *     (loadsWordPress())
	 * @param ?array<string, mixed> $request PHP's $_REQUEST, which a request: rule reads beside the query and the form
	 * @param ?bool $signedIn the login cookie's check made already (loginCookieSignsIn()): false, it signs no one in and the
	 *     request is judged whole; true leaves a request carrying one to the adapter; null makes the check here where
	 *     WordPress runs ($wordpress true), once there is a ruleset to judge by, and leaves it to the adapter before
	 * @param ?bool $left set: whether a login cookie left the request to WordPress, judged here by the rules for anyone alone
	 * @param ?bool $adapter whether the plugin's adapter will judge the request at plugins_loaded: false judges a token as no
	 *     one here; null asks adapterRuns(), only for a request with a token, inside WordPress where $wordpress is true,
	 *     else before it, with the consent's must-use directory on a network
	 * @param ?bool $waits set: whether a token left the request to the adapter, judged here by the rules for anyone alone
	 * @param ?array{authed: bool, id: ?int, can: Closure(string): bool, nonce: ?Closure(string, string): bool} $holder the caller WordPress
	 *     holds at plugins_loaded (holder()), for a request no adapter judges (orphan()): judged whole for that caller, nothing left
	 * @return ?array{verdict: Verdict, report: ?array{0: string, 1: string, 2: array}, reports: list<array{0: string, 1: string, 2: array}>, user: ?int}
	 */
	public static function judge(
		string $dir,
		array $server,
		array $post = [],
		array $cookies = [],
		?int $now = null,
		?array $consent = null,
		?bool &$judged = null,
		?array $get = null,
		array $files = [],
		?bool $wordpress = null,
		?array $request = null,
		?bool $signedIn = null,
		?bool &$left = null,
		?bool $adapter = null,
		?bool &$waits = null,
		?array $holder = null,
	): ?array
	{
		$judged = false;
		$left = false;
		$waits = false;
		$consent ??= self::consent($dir);
		if($consent === null || $consent['kill'] || $consent['detect'] === false || self::ready() === false)
		{
			return null;
		}
		$loads = $wordpress ?? self::loadsWordPress($server, (string)($consent['root'] ?? ''));
		// a consent init has not fed yet knows no prefix: a request with Basic credentials is then the adapter's on any path
		$restKnown = self::restPrefixKnown($consent['rest_prefix'] ?? null) !== '';
		$restPrefix = self::restPrefixOf($consent['rest_prefix'] ?? null);
		$query = $get ?? self::queryOf($server);
		// every report the kernel makes of the request: a block is one, an observe one for each rule that observed
		$reports = [];
		$reporter = static function(string $kind, string $message, array $extra) use (&$reports): void
		{
			$reports[] = [$kind, $message, $extra];
		};
		$store = new Store(self::rules($dir, $consent), $consent['prefix']);
		// the adapter's seal key, not its API key: the record it pulled reads back only under that key and with the
		// adapter's modules, and a consent without one reads no record at all
		$seal = self::sealOf($consent['seal'] ?? null);
		// this layer never pulls: a transport that answers nothing keeps even a mis-call harmless
		$kernel = static fn(Store $store): Kernel => new Kernel('', '', $store, static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''],
			$reporter, platforms: self::platforms(), sealKey: $seal);
		$counting = $kernel($store);
		// no store this layer can read (none yet, or a consent the plugin could not rewrite after a key change): left to
		// the adapter whole — judged here, the request would be marked judged and only tallied at plugins_loaded, and the
		// kernel would force a pull on every request
		if($counting->ruleset() === null)
		{
			return null;
		}
		$cookie = self::carriesLoginCookie($cookies);
		// the user the login cookie signs in, where this stage checked it and it does
		$cookieUser = null;
		// inside WordPress the cookie is checked as WordPress will check it: a database read, made only now that
		// the request has rules to be judged by
		if($cookie && $signedIn === null && $wordpress === true && $holder === null)
		{
			$signedIn = self::loginCookieSignsIn($cookies, $server, $consent, $now, userId: $cookieUser);
		}
		// a login cookie, or Basic credentials on a REST request (an application password, which WordPress
		// checks only after this layer), signs a caller in where WordPress runs: the adapter names that user.
		// Anyone can send either by NAME, and plugin files run before the adapter, so this layer refuses what
		// holds whoever asks and leaves the rest to the adapter (deferred); where no adapter runs it judges
		// the request whole — a direct hit on a plugin file is the request it exists for. A login cookie the
		// must-use stage found to sign no one in defers nothing: the caller is anonymous
		$cookie = $cookie && $signedIn !== false;
		$deferred = $loads && ($cookie || (self::carriesBasicAuth($server) && ($restKnown === false || self::isRest($server, $query, $post, $restPrefix))));
		// who WordPress will run it as is told only later for a deferred request, an XML-RPC call (inside each
		// method) and a request with a token: another plugin may sign it in at determine_current_user on any
		// URL, before init. So the rules for anyone are judged here and what depends on who waits for the
		// adapter, which reads the caller WordPress holds at plugins_loaded; but for the code an XML-RPC call
		// runs before its method, which runs as no one
		$xmlrpc = $loads && self::isXmlRpc($server);
		// a token waits only for an adapter that will run: while WordPress updates the plugin none does, nor on a network's
		// other site, and the token is no one here, as on a plugin's own file. Before WordPress, on a network, it waits only
		// where the must-use stage runs next, the one stage that can tell which site the request is for. Asked only for a
		// token; a check that throws reads as an adapter that runs
		$runs = static fn(): bool => self::adapterRuns($wordpress === true, '', is_string($consent['network_mu'] ?? null) ? $consent['network_mu'] : '');
		$token = $loads && $deferred === false && $xmlrpc === false && self::carriesToken($server) && ($adapter ?? self::attempt($runs)) !== false;
		// judged for the caller WordPress holds at plugins_loaded where no adapter will: nothing waits, and a caller is known
		if($holder !== null)
		{
			$deferred = false;
			$token = false;
			$cookieUser = $holder['id'];
		}
		$known = $holder !== null || ($deferred || $xmlrpc || $token) === false;
		// an XML-RPC call is no one until a method signs its caller in, a cookie or Basic credentials included: what runs
		// before the method — every plugin's init hook — runs as no one, and a rule naming no XML-RPC method is judged so here
		$standing = $xmlrpc && self::stands() ? ['standing' => ['authed' => false, 'can' => static fn(string $capability): bool => false]] : [];
		// the browser session a refusal keeps an offer for, by the login cookie's value beside the proof that the browser opened
		// wp-admin (provenWho()): the kernel keeps one only for a session the adapter vouched for, and shows it only where the
		// cookie is proven (Adapter::offersShown()). Inside WordPress a network's site other than the main one hands none: no
		// adapter runs there to vouch for a session or show an offer (Config::ownsSharedStore())
		$who = self::offers() && ($wordpress !== true || self::attempt(static fn(): bool => is_multisite() === false || is_main_site()) !== false)
			? self::attempt(static fn(): ?string => self::provenWho($cookies, $server, $seal, self::loginCookieNames($consent['login_cookie'] ?? null)))
			: null;
		// before WordPress: no user (the request is anonymous here) and no nonce check — a
		// virtual patch that needs one only observes; at plugins_loaded the caller WordPress holds (orphan())
		$facts = Facts::fromServer($server, $post, static fn(): string => (string)file_get_contents('php://input'), $holder['authed'] ?? false, ...$standing,
			...($who === null ? [] : ['who' => $who]),
			...($holder === null ? [] : ['can' => $holder['can'], 'nonce' => $holder['nonce']]),
			ip: self::clientIp($server, (string)($consent['proxy_header'] ?? ''), (array)($consent['proxies'] ?? [])),
			user: $holder !== null && $holder['id'] !== null ? 'user:' . $holder['id'] : self::loginName($server, $post), get: $get, cookies: $cookies,
			files: $files, callerKnown: $known, platforms: $counting->platforms(), options: [Wordpress::OPTION_REST_PREFIX => $restPrefix], request: $request);
		// a deferred request the adapter judges again whole: judged here on the file tier alone, which counts no rate rule
		$judging = $deferred ? $kernel(new Store($store->file, '', false)) : $counting;
		$verdict = $judging->judge($facts, new Consent(true, $consent['enforce'], false), $now);
		// the offer a deferred refusal keeps went to the file alone: the pool's copy is brought up to it, only where one can
		// have been kept — a login cookie anyone can send takes no lock
		if($deferred && $verdict->isBlock() && self::attempt(static fn(): bool => self::vouched($judging, $who, $now ?? time())) === true)
		{
			self::attempt(static fn(): bool => self::caughtUp($store, $seal));
		}
		// a deferred request is refused here, or left to the adapter whole: counted and reported there, with its user
		if($deferred && $verdict->isBlock() === false)
		{
			$left = $cookie;
			
			return null;
		}
		// a blocking vpatch this layer could not answer (a nonce it cannot check): where
		// WordPress loads, the adapter judges it with wp_verify_nonce — left to it, counted
		// nowhere yet; a junk nonce must not turn a block into an observe here
		if($verdict->reason === Verdict::REASON_UNANSWERED && $loads && $holder === null)
		{
			// left for a token: the must-use stage asks again whether an adapter will run (recheck())
			$waits = $token;
			
			return null;
		}
		$judged = true;
		if($verdict->isPass())
		{
			return null;
		}
		// a verdict reached stands: its count and its reports fail alone
		self::attempt(static fn() => $counting->count($verdict, $now));
		self::attempt(static fn() => $counting->report($verdict, $facts));
		// the kernel's reports never name a user: a refusal's say what this stage proved of the caller, for codesafe's alarm
		$user = $verdict->isBlock() ? self::runsAs($cookieUser, $server, $query, $post, $restPrefix, $xmlrpc) : null;
		$told = $verdict->isBlock() ? self::told($user, $known) : [];
		foreach($reports as $at => $report)
		{
			$reports[$at][2] = array_replace($report[2], $told);
		}
		
		return ['verdict' => $verdict, 'report' => $reports[0] ?? null, 'reports' => $reports, 'user' => $user];
	}
	
	/**
	 * Whether the record $kernel judged by vouches for browser session $who
	 * (Kernel::vouch()), the one case a refusal keeps an offer for it: false
	 * for no session, a token the kernel keeps none for (Facts::WHO_MAX), or
	 * a ruleset without vouches. Read from the ruleset the judging already
	 * read, never from the file again
	 */
	protected static function vouched(
		Kernel $kernel,
		?string $who,
		int $now,
	): bool
	{
		if($who === null || $who === '' || strlen($who) > Facts::WHO_MAX)
		{
			return false;
		}
		$ruleset = $kernel->ruleset();
		
		return $ruleset !== null && method_exists($ruleset, 'vouches') && $ruleset->vouches(hash('sha256', $who), $now);
	}
	
	/**
	 * The pool's copy of the record — APCu under the consent's prefix, what
	 * the adapter judges by and lists from, and what a write falls back to
	 * where the file is damaged (Kernel::sharedRecord()) — brought up to the
	 * file after a deferred refusal: judge() judges it on the file tier
	 * alone, so the offer it keeps is written to the file only, and a copy
	 * left behind would lose that row with a damaged file. Copied while
	 * holding the record's lock, as the kernel's own writes do, so no writer
	 * stores between the reads and the copy; only a file record that reads
	 * under $seal with this stage's modules and is a later revision than the
	 * copy, never a damaged or foreign one. It asks for APCu, the store's
	 * lock file and the kernel's classes alone, nothing of WordPress. True
	 * where the copy took it
	 */
	protected static function caughtUp(
		Store $store,
		string $seal,
	): bool
	{
		if($store->file === '' || $store->hasApcu() === false || $store->hold() === false)
		{
			return false;
		}
		try
		{
			$file = (new Store($store->file, '', false))->read();
			// the copy alone: a store without a file reads and writes APCu only
			$memory = new Store('', $store->prefix);
			$copy = $memory->read();
			$names = array_map(static fn(Platform $platform): string => $platform->name(), self::platforms());
			if(Ruleset::fromRecord($file, $seal, $names) === null || (is_array($copy) && Ruleset::revisionOf($copy) >= Ruleset::revisionOf((array)$file)))
			{
				return false;
			}
			
			return $memory->write((array)$file, false);
		}
		finally
		{
			$store->release();
		}
	}
	
	/**
	 * The user WordPress runs a request as whose login cookie this stage
	 * proved ($user, loginCookieSignsIn()): that user, but not on an XML-RPC
	 * call, where WordPress signs no cookie in, nor on a REST request without
	 * a wp_rest nonce, which it runs as no one (rest_cookie_check_errors());
	 * null there and without a proven cookie
	 *
	 * @param array<string, mixed> $server
	 * @param array<string, mixed> $get
	 * @param array<string, mixed> $post
	 */
	protected static function runsAs(
		?int $user,
		array $server,
		array $get,
		array $post,
		string $restPrefix,
		bool $xmlrpc,
	): ?int
	{
		if($user === null || $xmlrpc)
		{
			return null;
		}
		// _wpnonce in the request, else X-WP-Nonce, where WordPress reads them; whether it is valid only WordPress can tell
		$nonce = isset($post['_wpnonce']) || isset($get['_wpnonce']) || isset($server['HTTP_X_WP_NONCE']);
		
		return $nonce || self::isRest($server, $get, $post, $restPrefix) === false ? $user : null;
	}
	
	/**
	 * What a refusal's reports say of its caller beside the kernel's word:
	 * signed in (`authed`) where this stage proved the user WordPress runs it
	 * as ($user), `known` false where the kernel judged a caller it could not
	 * tell ($known false: a login cookie not proven, Basic credentials, a
	 * token, an XML-RPC call), so codesafe reads that row as neither
	 * anonymous nor signed in; nothing for a caller it told
	 *
	 * @return array{authed?: true, known?: false}
	 */
	protected static function told(
		?int $user,
		bool $known,
	): array
	{
		return match(true)
		{
			$user !== null => ['authed' => true],
			$known === false => ['known' => false],
			default => [],
		};
	}
	
	/**
	 * The consent as the plugin last wrote it — null when the file is not
	 * there or does not parse: the layer then does nothing. `root` is the
	 * site root the executed-file watch measures against (realpath of
	 * ABSPATH), `entries` whether that watch is on, `rules` the ruleset's
	 * name in the store (RULES_PATTERN, '' for none), `proxy_header` and
	 * `proxies` the trusted proxy the site named (clientIp()), `rest_prefix`
	 * the site's REST prefix (restPrefixOf(), WordPress's default when none),
	 * `content` the content directory the guard measures against (realpath
	 * of WP_CONTENT_DIR, '' when unknown: the guard then says nothing),
	 * `plugins` the plugins directory (realpath of WP_PLUGIN_DIR, '' when
	 * unknown), `uploads` the uploads directories the uploads guard refuses
	 * scripts under (uploadsOf(); [] reads as <content>/uploads),
	 * `uploads_guard` whether that guard runs (on unless switched off),
	 * `seal` the key the ruleset is sealed under (sealOf(), '' when none:
	 * the kernel then reads no ruleset), `login_cookie` the site's login
	 * cookie names while WordPress's own check of them runs, newest first and
	 * one space apart: a site URL built from the request's host names a
	 * cookie for each host (loginCookieSignsIn(), loginCookiesOf(); '' when
	 * the check does not run or is not known yet: a login cookie then defers
	 * as it always did), and on a network only `network_mu`, the must-use
	 * directory the plugin keeps its must-use file in (adapterRuns()); not
	 * there on a single site, nor in a consent an older version wrote, which
	 * reads as no network. A file that is there but does not decode is read
	 * again (read()): a writer of another version may be in the middle of it
	 *
	 * @return ?array{detect: bool, enforce: bool, kill: bool, prefix: string, root: string, content: string, plugins: string, uploads: list<string>, uploads_guard: bool, entries: bool, rules: string, proxy_header: string, proxies: list<string>, rest_prefix: string, seal: string, login_cookie: string, network_mu?: string}
	 */
	public static function consent(
		string $dir,
	): ?array
	{
		$decoded = self::read($dir . DIRECTORY_SEPARATOR . self::CONSENT);
		if(is_array($decoded) === false)
		{
			return null;
		}
		$rules = is_string($decoded['rules'] ?? null) && preg_match(self::RULES_PATTERN, $decoded['rules']) === 1 ? $decoded['rules'] : '';
		$header = is_string($decoded['proxy_header'] ?? null) && preg_match('~^[A-Za-z0-9-]{1,64}$~', $decoded['proxy_header']) === 1
			? $decoded['proxy_header']
			: '';
		
		return [
			'detect' => ($decoded['detect'] ?? false) === true,
			'enforce' => ($decoded['enforce'] ?? false) === true,
			'kill' => ($decoded['kill'] ?? false) === true,
			'prefix' => is_string($decoded['prefix'] ?? null) ? $decoded['prefix'] : '',
			'root' => is_string($decoded['root'] ?? null) ? $decoded['root'] : '',
			'content' => is_string($decoded['content'] ?? null) ? $decoded['content'] : '',
			'plugins' => is_string($decoded['plugins'] ?? null) ? $decoded['plugins'] : '',
			'uploads' => self::uploadsOf($decoded['uploads'] ?? null),
			// on by default: a consent an older plugin wrote has no such key and keeps the guard
			'uploads_guard' => ($decoded['uploads_guard'] ?? true) !== false,
			'entries' => ($decoded['entries'] ?? false) === true,
			'rules' => $rules,
			'proxy_header' => $header,
			'proxies' => is_array($decoded['proxies'] ?? null) ? array_values(array_filter($decoded['proxies'], 'is_string')) : [],
			'rest_prefix' => self::restPrefixKnown($decoded['rest_prefix'] ?? null),
			'seal' => self::sealOf($decoded['seal'] ?? null),
			'login_cookie' => self::loginCookiesOf($decoded['login_cookie'] ?? null),
		] + self::networkMuOf($decoded['network_mu'] ?? null);
	}
	
	/**
	 * The consent's `network_mu` as it is kept: a string that is not empty,
	 * which only a network has; anything else means no network and leaves
	 * the field out. Reading and writing both use this, so a file reads back
	 * exactly as it was written
	 *
	 * @return array{network_mu?: string}
	 */
	protected static function networkMuOf(
		mixed $dir,
	): array
	{
		return is_string($dir) && $dir !== '' ? ['network_mu' => $dir] : [];
	}
	
	/**
	 * The plugin's half: the consent written when it differs from what is
	 * there (one small read per request, one write per change). The ruleset's
	 * name is drawn once and kept: the one there, else the one given, else
	 * the ruleset the store holds (a consent that cannot be read names none,
	 * and a new name would leave every layer without rules until the next
	 * pull), else a new one. The REST prefix, the login cookies' names and
	 * the uploads directories are kept unless given: the writer before
	 * plugins_loaded cannot know them (writeRestPrefix(), writeLoginCookie(),
	 * writeUploads()). The seal key is the given one, '' when none: a writer
	 * without the API key leaves the layer no ruleset to read. The network's
	 * must-use directory too, written only where one is given: a single
	 * site's file keeps the fields it always had. A rewrite leaves the store
	 * the one ruleset it names (prune()). Where the file differs, the new
	 * file is first written next to it; only then is CONSENT_LOCK taken, and
	 * under it the file is read again, the write decided on that read and
	 * the new file renamed into place (consentWritten()). So the lock is held
	 * only for that, and where the store cannot be written a request takes no
	 * lock at all. A write given $waitMs, a deactivation's, waits that long
	 * for the lock in any case, also where the file says what is wanted
	 * already or the store cannot be written, so a write another request has
	 * under way lands first. $consent is the consent wanted, or a Closure that
	 * answers it for the consent read, null for no write: a one-field
	 * writer's, asked again where the file changed before the lock, so what
	 * another writer changed meanwhile is kept. A write that switches the early
	 * layers on (switchesOn()) is not made where $stale answers true: a
	 * request whose view of the active plugins is out of date
	 * (Adapter::stale())
	 *
	 * @param array{detect: bool, enforce: bool, kill: bool, prefix: string, root?: string, content?: string, plugins?: string, uploads?: list<string>, uploads_guard?: bool, entries?: bool, rules?: string, proxy_header?: string, proxies?: list<string>, rest_prefix?: string, seal?: string, login_cookie?: string, network_mu?: string}|Closure(?array<string, mixed>): ?array<string, mixed> $consent
	 * @param ?callable(): bool $stale
	 * @return bool whether the file was (re)written
	 */
	public static function writeConsent(
		string $dir,
		array|Closure $consent,
		?callable $stale = null,
		?int $waitMs = null,
	): bool
	{
		$of = $consent instanceof Closure ? $consent : static fn(?array $current): array => $consent;
		$current = self::consent($dir);
		$given = $of($current);
		if($given === null)
		{
			return false;
		}
		$wanted = self::wantedConsent($dir, $given, $current);
		// a file that says what is wanted needs neither the lock nor another read: every request asks. A deactivation's write
		// ($waitMs) waits for the lock all the same, so a write that another request has under way lands before it
		if($waitMs === null && $current === $wanted)
		{
			return false;
		}
		$path = $dir . DIRECTORY_SEPARATOR . self::CONSENT;
		// the new file is written before the lock is taken, so the lock is held only to read again, ask and rename
		$new = $current === $wanted ? null : self::tempWritten($path, $wanted + ['written_at' => time()]);
		try
		{
			// the new file could not be written: a request then takes no lock and makes no database query. A switch turned off
			// still removes or empties the file
			if($new === null && $waitMs === null)
			{
				self::consentFailed($path, $current, $wanted);
				
				return false;
			}
			$written = self::consentLocked($dir, static fn(): ?array => self::consentWritten($dir, $of, $stale, $current, $wanted, $new), $waitMs);
		}
		finally
		{
			// a new file that was not renamed into place goes: refused, failed, or the question threw
			self::unlinked($new['temp'] ?? '');
		}
		if($written === null)
		{
			return false;
		}
		// outside the lock: prune() removes no file the lock guards
		self::prune($dir, $written['rules']);
		
		return true;
	}
	
	/**
	 * writeConsent()'s work under the lock, the consent it wrote; null where
	 * it wrote none. The file is read again. Where it reads as before the
	 * lock ($read), the new file written for that read ($new) is renamed into
	 * place. Where another request changed it meanwhile, the consent $of
	 * answers for the new read is worked out and its file written again, here
	 * under the lock. A write that switches the early layers on is not made
	 * where $stale answers true, and the file stays as it was; $stale is
	 * asked only where the new file is written, so a store that cannot be
	 * written costs no query. A write that is allowed and then fails is a
	 * failed write (consentFailed())
	 *
	 * @param Closure(?array<string, mixed>): ?array<string, mixed> $of
	 * @param ?callable(): bool $stale
	 * @param ?array<string, mixed> $read the consent as read before the lock
	 * @param array<string, mixed> $wanted the consent wanted for that read
	 * @param ?array{temp: string, body: string} $new its new file, null where it could not be written or none was needed
	 * @return ?array<string, mixed>
	 */
	protected static function consentWritten(
		string $dir,
		Closure $of,
		?callable $stale,
		?array $read,
		array $wanted,
		?array $new,
	): ?array
	{
		$path = $dir . DIRECTORY_SEPARATOR . self::CONSENT;
		$current = self::consent($dir);
		$again = null;
		try
		{
			// another request wrote the file after the first read: what is wanted now, and its new file, worked out again
			if($current !== $read)
			{
				$given = $of($current);
				if($given === null)
				{
					return null;
				}
				$wanted = self::wantedConsent($dir, $given, $current);
				$new = $again = $current === $wanted ? null : self::tempWritten($path, $wanted + ['written_at' => time()]);
			}
			if($current === $wanted)
			{
				return null;
			}
			// a request that loaded its active plugins before WordPress saved a deactivation switches nothing on
			if($new !== null && $stale !== null && self::switchesOn($current, $wanted) && $stale() === true)
			{
				return null;
			}
			if($new === null || self::landed($new, $path) === false)
			{
				self::consentFailed($path, $current, $wanted);
				
				return null;
			}
		}
		finally
		{
			// a new file written here and not renamed into place goes, also where the question threw
			self::unlinked($again['temp'] ?? '');
		}
		
		return $wanted;
	}
	
	/**
	 * A consent write of $wanted over $current that could not be made: where
	 * it turns off a switch $current has on, the file is removed, else
	 * emptied, so the switch the owner turned off stops the early layers all
	 * the same (with no consent they judge nothing)
	 *
	 * @param ?array<string, mixed> $current
	 * @param array<string, mixed> $wanted
	 */
	protected static function consentFailed(
		string $path,
		?array $current,
		array $wanted,
	): void
	{
		if($current !== null && self::switchesOff($current, $wanted))
		{
			self::unlinked($path);
			if(is_file($path))
			{
				@file_put_contents($path, '');
			}
		}
	}
	
	/**
	 * $work under the consent's lock (CONSENT_LOCK), its answer: waited for
	 * $waitMs, a deactivation's own wait, else for what is left of this
	 * request's CONSENT_WAIT_MS, which every wait uses up; past the wait, or
	 * on a store that cannot lock, run without the lock
	 *
	 * @template T
	 * @param callable(): T $work
	 * @return T
	 */
	public static function consentLocked(
		string $dir,
		callable $work,
		?int $waitMs = null,
	): mixed
	{
		$started = microtime(true);
		$waited = null;
		$answer = self::lockedQueue($dir, static function() use ($work, $started, &$waited): mixed
		{
			$waited = (microtime(true) - $started) * 1000;
			
			return $work();
		}, $waitMs ?? (int)max(0, self::CONSENT_WAIT_MS - self::$consentWaitedMs), self::CONSENT_LOCK);
		// a wait that ended with the lock uses the budget up as one that ran out
		self::$consentWaitedMs+= $waited ?? (microtime(true) - $started) * 1000;
		
		return $waited !== null ? $answer : $work();
	}
	
	/**
	 * The consent writeConsent() wants on disk for $consent, beside the
	 * consent there ($current, null for none)
	 *
	 * @param array<string, mixed> $consent
	 * @param ?array<string, mixed> $current
	 * @return array<string, mixed>
	 */
	protected static function wantedConsent(
		string $dir,
		array $consent,
		?array $current,
	): array
	{
		$held = '';
		$rules = match(true)
		{
			($current['rules'] ?? '') !== '' => $current['rules'],
			is_string($consent['rules'] ?? null) && preg_match(self::RULES_PATTERN, $consent['rules']) === 1 => $consent['rules'],
			($held = self::rulesetIn($dir)) !== '' => $held,
			default => self::newRulesetName(),
		};
		
		return [
			'detect' => $consent['detect'] === true,
			'enforce' => $consent['enforce'] === true,
			'kill' => $consent['kill'] === true,
			'prefix' => (string)$consent['prefix'],
			'root' => (string)($consent['root'] ?? ''),
			'content' => (string)($consent['content'] ?? ''),
			'plugins' => (string)($consent['plugins'] ?? ''),
			// sorted and deduplicated as consent() reads them: the comparison with the file is order-sensitive
			'uploads' => self::uploadsOf($consent['uploads'] ?? $current['uploads'] ?? null),
			'uploads_guard' => ($consent['uploads_guard'] ?? true) !== false,
			'entries' => ($consent['entries'] ?? false) === true,
			'rules' => $rules,
			'proxy_header' => (string)($consent['proxy_header'] ?? ''),
			'proxies' => array_values(array_filter((array)($consent['proxies'] ?? []), 'is_string')),
			'rest_prefix' => self::restPrefixKnown($consent['rest_prefix'] ?? $current['rest_prefix'] ?? null),
			'seal' => self::sealOf($consent['seal'] ?? null),
			'login_cookie' => self::loginCookiesOf($consent['login_cookie'] ?? $current['login_cookie'] ?? null),
		] + self::networkMuOf($consent['network_mu'] ?? null);
	}
	
	/**
	 * Whether $wanted turns off a switch $current has on: the kill constant
	 * set, or detection, blocking or the uploads guard switched off
	 *
	 * @param array<string, mixed> $current
	 * @param array<string, mixed> $wanted
	 */
	protected static function switchesOff(
		array $current,
		array $wanted,
	): bool
	{
		return ($wanted['kill'] === true && $current['kill'] !== true)
			|| ($wanted['detect'] === false && $current['detect'] === true)
			|| ($wanted['enforce'] === false && $current['enforce'] === true)
			|| ($wanted['uploads_guard'] === false && $current['uploads_guard'] === true);
	}
	
	/**
	 * Whether writing $wanted over $current switches the early layers on:
	 * there is no consent, or detection and the executed-file watch are both
	 * off, and $wanted has either on
	 *
	 * @param ?array<string, mixed> $current
	 * @param array<string, mixed> $wanted
	 */
	protected static function switchesOn(
		?array $current,
		array $wanted,
	): bool
	{
		return ($current === null || ($current['detect'] === false && $current['entries'] === false))
			&& ($wanted['detect'] === true || $wanted['entries'] === true);
	}
	
	/**
	 * The store's ruleset by name, the newest where there are several: what a
	 * consent that cannot be read stood for. '' for none
	 */
	public static function rulesetIn(
		string $dir,
	): string
	{
		$newest = '';
		$at = -1;
		foreach(self::listed($dir . DIRECTORY_SEPARATOR . 'shield-*.json') as $path)
		{
			$name = basename($path);
			$time = (int)@filemtime($path);
			if(preg_match(self::RULES_PATTERN, $name) === 1 && $time > $at)
			{
				$newest = $name;
				$at = $time;
			}
		}
		
		return $newest;
	}
	
	/**
	 * After a rewrite of the consent: every ruleset file but the one it names,
	 * once that one is there (until then another may be all a layer has), and
	 * every temp file a writer left more than TEMP_AGE ago, removed. Never
	 * throws
	 */
	protected static function prune(
		string $dir,
		string $rules,
	): void
	{
		try
		{
			if(is_file($dir . DIRECTORY_SEPARATOR . $rules))
			{
				foreach(self::listed($dir . DIRECTORY_SEPARATOR . 'shield-*.json') as $path)
				{
					$name = basename($path);
					if($name !== $rules && preg_match(self::RULES_PATTERN, $name) === 1)
					{
						@unlink($path);
					}
				}
			}
			// the kernel's own files beside a ruleset: a pruned one's temp, failed pull and second copy, the kept one's temp,
			// once no writer can be at work; never the kept one's failed pull or second copy, which the kernel still reads
			foreach(self::listed($dir . DIRECTORY_SEPARATOR . 'shield-*.json.*') as $path)
			{
				$name = basename($path);
				if(preg_match(self::KERNEL_FILE_PATTERN, $name, $match) === 1 && ($match[1] !== $rules || in_array($match[2], ['failed', 'second'], true) === false)
					&& (int)@filemtime($path) < time() - self::TEMP_AGE)
				{
					self::unlinked($path);
				}
			}
			self::pruneTemps($dir);
		}
		catch(Throwable)
		{
			// the store keeps a stale file: no request depends on it
		}
	}
	
	/**
	 * Every data temp a writer left more than TEMP_AGE ago, removed: at a
	 * rewrite of the consent and at the plugin's shutdown tick once a pull
	 * interval. Only a temp of one of DATA_FILES: a store CODESAFE_STORE_DIR
	 * shares with other files keeps theirs. Never throws
	 */
	public static function pruneTemps(
		string $dir,
	): void
	{
		try
		{
			foreach(self::listed($dir . DIRECTORY_SEPARATOR . '*.tmp.php') as $path)
			{
				if(preg_match(self::TEMP_PATTERN, basename($path), $match) === 1 && in_array($match[1], self::DATA_FILES, true)
					&& (int)@filemtime($path) < time() - self::TEMP_AGE)
				{
					self::unlinked($path);
				}
			}
		}
		catch(Throwable)
		{
			// a stale temp runs no code: it waits for the next prune
		}
	}
	
	/**
	 * The plugin's half at init: the site's REST prefix, every plugin's and
	 * the theme's filter applied, into the consent — rewritten only when it
	 * changed. False when it did not, or there is no consent to carry it
	 */
	public static function writeRestPrefix(
		string $dir,
		string $prefix,
	): bool
	{
		// asked again of the file as read under the lock: what another writer changed meanwhile is kept
		return self::writeConsent($dir, static function(?array $current) use ($prefix): ?array
		{
			if($current === null || $current['rest_prefix'] === self::restPrefixOf($prefix))
			{
				return null;
			}
			
			return ['rest_prefix' => $prefix] + $current;
		});
	}
	
	/**
	 * The plugin's half at init: the site's login cookie name while
	 * WordPress's own check of it runs, '' while it does not, into the
	 * consent. A name joins the ones kept, at the front, past
	 * LOGIN_COOKIES_MAX the oldest going; one kept already changes nothing,
	 * so the requests of two host names never rewrite the file for each
	 * other; '' clears them all. False when nothing changed, or there is no
	 * consent to carry it
	 */
	public static function writeLoginCookie(
		string $dir,
		string $name,
	): bool
	{
		// asked again of the file as read under the lock: a name another host added meanwhile is kept
		return self::writeConsent($dir, static function(?array $current) use ($name): ?array
		{
			if($current === null)
			{
				return null;
			}
			$kept = self::loginCookieNames($current['login_cookie']);
			$name = self::loginCookieOf($name);
			$wanted = match(true)
			{
				$name === '' => [],
				in_array($name, $kept, true) => $kept,
				default => array_slice([$name, ...$kept], 0, self::LOGIN_COOKIES_MAX),
			};
			if($wanted === $kept)
			{
				return null;
			}
			
			return ['login_cookie' => implode(' ', $wanted)] + $current;
		});
	}
	
	/**
	 * The plugin's half at init: the uploads directories, every upload_dir
	 * filter applied, into the consent — rewritten only when they changed.
	 * A directory the consent already names stays while it exists and
	 * safeBase() still passes it: an upload_dir filter that runs on some
	 * requests only would otherwise swap the list back and forth and leave
	 * the real directory unguarded in between. Past UPLOADS_MAX the given
	 * ones are kept first. False when nothing changed, or there is no
	 * consent to carry them
	 *
	 * @param list<string> $bases
	 */
	public static function writeUploads(
		string $dir,
		array $bases,
	): bool
	{
		// asked again of the file as read under the lock: what another writer changed meanwhile is kept
		return self::writeConsent($dir, static function(?array $current) use ($bases): ?array
		{
			if($current === null)
			{
				return null;
			}
			$wanted = self::uploadsOf($bases);
			foreach($current['uploads'] as $prior)
			{
				// the same checks the layer makes before it guards a directory, so a kept one never refuses the site
				if(in_array($prior, $wanted, true) === false && is_dir($prior)
					&& self::safeBase($prior, $current['root'], $current['content'], $current['plugins']))
				{
					$wanted[] = $prior;
				}
			}
			// cut before the sort, so a kept directory never pushes out a given one
			$wanted = self::uploadsOf(array_slice($wanted, 0, self::UPLOADS_MAX));
			if($current['uploads'] === $wanted)
			{
				return null;
			}
			
			return ['uploads' => $wanted] + $current;
		});
	}
	
	/**
	 * Uploads directories as the consent keeps them: absolute, spelled by
	 * lexicalPath(), deduplicated and sorted, at most UPLOADS_MAX; anything
	 * else is dropped. Only the shape: whether a directory is safe to guard
	 * is asked where it matches (safeBase())
	 *
	 * @return list<string>
	 */
	public static function uploadsOf(
		mixed $bases,
	): array
	{
		$kept = [];
		foreach(is_array($bases) ? $bases : [] as $base)
		{
			$path = is_string($base) ? self::lexicalPath($base) : '';
			if(self::absolute($path))
			{
				$kept[$path] = true;
			}
		}
		$kept = array_keys($kept);
		sort($kept, SORT_STRING);
		
		return array_slice($kept, 0, self::UPLOADS_MAX);
	}
	
	/**
	 * A path spelled the way a request's file is compared: forward slashes,
	 * no empty, `.` or `..` segment, and each segment cut at its first colon
	 * and stripped of trailing dots and spaces — Windows opens
	 * `uploads::$INDEX_ALLOCATION` and `uploads.` as `uploads`. A drive
	 * letter and a UNC host's leading `//` are kept; no trailing slash
	 */
	public static function lexicalPath(
		string $path,
	): string
	{
		$path = str_replace('\\', '/', trim($path));
		$lead = str_starts_with($path, '//') ? '//' : (str_starts_with($path, '/') ? '/' : '');
		$segments = [];
		foreach(explode('/', $path) as $at => $segment)
		{
			// a drive letter is the one segment whose colon is no stream name
			if($at === 0 && preg_match('~^[A-Za-z]:$~', $segment) === 1)
			{
				$segments[] = $segment;
				
				continue;
			}
			if($segment === '..')
			{
				// never above the drive or the top
				if($segments !== [] && preg_match('~^[A-Za-z]:$~', $segments[count($segments) - 1]) !== 1)
				{
					array_pop($segments);
				}
				
				continue;
			}
			$colon = strpos($segment, ':');
			$segment = rtrim($colon === false ? $segment : substr($segment, 0, $colon), '. ');
			if($segment !== '')
			{
				$segments[] = $segment;
			}
		}
		
		return $lead . implode('/', $segments);
	}
	
	/** a REST prefix as the consent keeps it: without its slashes; '' while init has not told it (unknown, never WordPress's default) */
	public static function restPrefixKnown(
		mixed $prefix,
	): string
	{
		return is_string($prefix) ? trim($prefix, '/') : '';
	}
	
	/** a REST prefix as a request is told by: without its slashes, WordPress's default when there is none */
	public static function restPrefixOf(
		mixed $prefix,
	): string
	{
		$prefix = is_string($prefix) ? trim($prefix, '/') : '';
		
		return $prefix === '' ? self::REST_PREFIX : $prefix;
	}
	
	/** a seal key as Kernel::sealKey() writes it, 64 lowercase hex; '' for anything else, which reads no ruleset */
	protected static function sealOf(
		mixed $seal,
	): string
	{
		return is_string($seal) && preg_match('~^[0-9a-f]{64}\z~', $seal) === 1 ? $seal : '';
	}
	
	/** a login cookie's name as the consent keeps it, printable ASCII; '' for anything else, which checks no cookie */
	protected static function loginCookieOf(
		mixed $name,
	): string
	{
		return is_string($name) && preg_match('~^[\x21-\x7E]{1,255}\z~', $name) === 1 ? $name : '';
	}
	
	/**
	 * The consent's login cookie names, one space apart, as it keeps them:
	 * each a name loginCookieOf() keeps, none twice, at most
	 * LOGIN_COOKIES_MAX; '' for anything else, which checks no cookie. An
	 * older copy of this file reads the space as no name at all, and defers
	 */
	protected static function loginCookiesOf(
		mixed $names,
	): string
	{
		if(is_string($names) === false || $names === '')
		{
			return '';
		}
		$listed = explode(' ', $names);
		foreach($listed as $name)
		{
			if(self::loginCookieOf($name) === '')
			{
				return '';
			}
		}
		
		return count($listed) <= self::LOGIN_COOKIES_MAX && count(array_unique($listed)) === count($listed) ? $names : '';
	}
	
	/**
	 * The names a consent's `login_cookie` keeps, newest first
	 *
	 * @return list<string>
	 */
	protected static function loginCookieNames(
		mixed $names,
	): array
	{
		$names = self::loginCookiesOf($names);
		
		return $names === '' ? [] : explode(' ', $names);
	}
	
	/**
	 * The kernel modules a WordPress site's kernel reads: WordPress's own, always —
	 * its REST routes and batches, its shortcode and block attributes. This layer
	 * and the adapter hand them to the kernel and to Facts alike
	 *
	 * @return list<Platform>
	 */
	public static function platforms(): array
	{
		return [new Wordpress()];
	}
	
	/**
	 * Whether the kernel and WordPress's module both loaded: while an upgrade
	 * is still copying them, the request goes unjudged, as on a site without the Shield
	 */
	public static function ready(): bool
	{
		return class_exists(Kernel::class, false) && class_exists(Wordpress::class, false);
	}
	
	/**
	 * Whether the kernel and WordPress's module loaded judge a rule as the
	 * caller its code runs as (Facts::stood(), the module's behindSignIn()):
	 * a copy older than this file, mid-upgrade, takes no standing caller and
	 * leaves what asks who calls to the adapter. $facts and $module stand in for
	 * the classes loaded
	 */
	public static function stands(
		string $facts = Facts::class,
		string $module = Wordpress::class,
	): bool
	{
		return method_exists($facts, 'stood') && method_exists($module, 'behindSignIn');
	}
	
	/**
	 * Whether the kernel loaded keeps a refusal's offer for the browser
	 * session that sent it (Facts::$who, Kernel::offersFor()), once the
	 * adapter vouched for that session (Kernel::vouch()), and lists them all
	 * (Kernel::offers()): a copy older than this file, mid-upgrade or another
	 * plugin's, takes no `who`, and named to it the call would throw.
	 * $kernel stands in for the class loaded
	 */
	public static function offers(
		string $kernel = Kernel::class,
	): bool
	{
		return method_exists($kernel, 'offersFor') && method_exists($kernel, 'stepBack') && method_exists($kernel, 'vouch') && method_exists($kernel, 'offers');
	}
	
	/**
	 * The token of the browser session that sent a request (Facts::$who): a
	 * keyed hash of the login cookie's value and the host the request named,
	 * under the seal key the store is sealed with ($seal, the consent's
	 * `seal`) and WHO_WORD — never the cookie, which signs its user in, and
	 * nothing anyone without that key can make for someone else's cookie. The
	 * cookie is read by its name, unchecked: a refusal keeps an offer for the
	 * token, which the admin shows only to the user whose proven cookie gives
	 * the same one on the same host. Of $names, the site's login cookie names,
	 * the first the request carries; where none is named, the first cookie by
	 * WordPress's login cookie prefix. Null without such a cookie, for a value
	 * that is no string or is empty, and without a seal key
	 *
	 * @param array<string, mixed> $cookies
	 * @param array<string, mixed> $server
	 * @param list<string> $names
	 */
	public static function whoOf(
		array $cookies,
		array $server,
		string $seal,
		array $names = [],
	): ?string
	{
		if($seal === '')
		{
			return null;
		}
		$value = null;
		// the names in the consent's order, newest first; else the cookies as sent
		foreach($names === [] ? array_keys($cookies) : $names as $name)
		{
			$name = (string)$name;
			if(($names !== [] || str_starts_with($name, self::LOGIN_COOKIE)) && array_key_exists($name, $cookies))
			{
				$value = $cookies[$name];
				
				break;
			}
		}
		if(is_string($value) === false || $value === '')
		{
			return null;
		}
		// the host as a browser keeps a cookie for it: lower case, no port, no trailing dot
		$host = rtrim(strtolower((string)preg_replace('~:[0-9]*$~D', '', trim(is_string($server['HTTP_HOST'] ?? null) ? $server['HTTP_HOST'] : ''))), '.');
		
		return hash_hmac('sha256', self::WHO_WORD . strlen($host) . ':' . $host . $value, $seal);
	}
	
	/**
	 * The name of the cookie that proves a browser opened wp-admin as the
	 * user of its login cookie (browserProof()): one per seal key, so two
	 * sites on one host never share it
	 */
	public static function browserCookie(
		string $seal,
	): string
	{
		return self::BROWSER_COOKIE . substr(hash_hmac('sha256', self::BROWSER_WORD . 'name', $seal), 0, 16);
	}
	
	/**
	 * What a browser holds beside its login cookie once it opened wp-admin
	 * (Adapter::proveBrowser()): a keyed hash of its token (whoOf()) under
	 * the seal key, which no one without that key can make
	 */
	public static function browserProof(
		string $who,
		string $seal,
	): string
	{
		return hash_hmac('sha256', self::BROWSER_WORD . $who, $seal);
	}
	
	/**
	 * The token of the browser session that sent a request (whoOf()), only
	 * where the request carries the proof that this browser opened wp-admin
	 * as that session's user (browserProof()): a refusal keeps an offer for
	 * no other. A login cookie copied into another browser, which wp-admin
	 * does not sign in without the auth cookie, carries none. Null without it
	 *
	 * @param array<string, mixed> $cookies
	 * @param array<string, mixed> $server
	 * @param list<string> $names
	 */
	public static function provenWho(
		array $cookies,
		array $server,
		string $seal,
		array $names = [],
	): ?string
	{
		$who = self::whoOf($cookies, $server, $seal, $names);
		$proof = $cookies[self::browserCookie($seal)] ?? null;
		
		return $who !== null && is_string($proof) && hash_equals(self::browserProof($who, $seal), $proof) ? $who : null;
	}
	
	/**
	 * Whether a request is addressed to WordPress's REST API: the prefix as a
	 * path segment anywhere in a reading of the path (pathsOf()) — a site in
	 * a subdirectory and /index.php/<prefix>/ included — decoded once or
	 * twice, as WordPress matches it, or a rest_route in the form or the
	 * query that WordPress's empty() takes. Which file runs is not asked
	 * here. $facts is the kernel's Facts class, a test's stand-in for an
	 * older one
	 *
	 * @param array<string, mixed> $server
	 * @param array<string, mixed> $get
	 * @param array<string, mixed> $post
	 */
	public static function isRest(
		array $server,
		array $get,
		array $post,
		string $prefix,
		string $facts = Facts::class,
	): bool
	{
		foreach([$post['rest_route'] ?? null, $get['rest_route'] ?? null] as $route)
		{
			if(is_string($route) && $route !== '' && $route !== '0')
			{
				return true;
			}
		}
		$needle = '/' . self::restPrefixOf($prefix) . '/';
		foreach(self::pathsOf($server, $facts) as $path)
		{
			if(str_contains($path . '/', $needle) || str_contains(rawurldecode($path) . '/', $needle))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * The request's path as the kernel reads REQUEST_URI (Facts::decodeUri()):
	 * cut at the first raw `?` or `#`, decoded once, an encoded `?` or `#`
	 * kept as `%3F` or `%23`. $facts is the kernel's Facts class, a test's
	 * stand-in for an older one
	 *
	 * @param array<string, mixed> $server
	 */
	public static function pathOf(
		array $server,
		string $facts = Facts::class,
	): string
	{
		$uri = is_string($server['REQUEST_URI'] ?? null) ? $server['REQUEST_URI'] : '';
		// a kernel older than this file (another plugin's php-library loaded first, or this plugin's mid-upgrade) has no
		// decodeUri(): the path cut at the raw `?` or `#` and decoded once is its reading
		if(method_exists($facts, 'decodeUri') === false)
		{
			return $facts::decodeOnce(substr($uri, 0, strcspn($uri, '?#')));
		}
		$read = $facts::decodeUri($uri);
		
		// decodeUri() keeps an encoded `?` or `#`: the first one the reading holds is raw
		return substr($read, 0, strcspn($read, '?#'));
	}
	
	/**
	 * Every path a server may run for the request, as the kernel's
	 * Facts::paths() reads them before they are mapped: pathOf(), and where
	 * a raw `#` stands before the query, the path read with it as a
	 * character up to the first raw `?` — LiteSpeed runs wp-login.php for
	 * /x#/../wp-login.php — and Apache's, as the kernel's
	 * Facts::pathResolvedFirst() reads it: resolved before it is decoded,
	 * only its unreserved characters decoded first — Apache runs
	 * wp-login.php for /a.php/x%2Fy/../../wp-login.php. Read here with what
	 * every kernel has, so it holds beside an older one. $facts as for
	 * pathOf()
	 *
	 * @param array<string, mixed> $server
	 * @return list<string>
	 */
	public static function pathsOf(
		array $server,
		string $facts = Facts::class,
	): array
	{
		$uri = is_string($server['REQUEST_URI'] ?? null) ? $server['REQUEST_URI'] : '';
		// beside a kernel without decodeUri(): the path cut at the raw `?` alone and decoded once, as pathOf() reads it there
		$hashed = method_exists($facts, 'decodeUri') ? explode('?', $facts::decodeUri($uri), 2)[0] : $facts::decodeOnce(explode('?', $uri, 2)[0]);
		$origin = method_exists($facts, 'originForm') ? $facts::originForm($uri) : $uri;
		// letters, digits, `-`, `.`, `_` and `~`: Apache decodes these alone before it resolves the dot segments
		$unreserved = (string)preg_replace_callback('~%(?:2[DEde]|3[0-9]|4[1-9A-Fa-f]|5[0-9Aa]|5[Ff]|6[1-9A-Fa-f]|7[0-9Aa]|7[Ee])~',
			static fn(array $match): string => rawurldecode($match[0]), substr($origin, 0, strcspn($origin, '?#')));
		// an encoded `?` or `#` kept as the kernel keeps it
		$apache = $facts::decodeOnce(str_ireplace(['%3F', '%23'], ['%253F', '%2523'], $facts::normalPath($unreserved)));
		
		return array_values(array_unique([self::pathOf($server, $facts), $hashed, $apache]));
	}
	
	/**
	 * Whether the request carries a cookie by WordPress's login cookie name —
	 * valid or not, which only WordPress can tell
	 *
	 * @param array<string, mixed> $cookies
	 */
	public static function carriesLoginCookie(
		array $cookies,
	): bool
	{
		foreach(array_keys($cookies) as $name)
		{
			if(str_starts_with((string)$name, self::LOGIN_COOKIE))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether the site's login cookie signs its caller in, checked as
	 * wp_validate_auth_cookie() checks it for wp_validate_logged_in_cookie(),
	 * with the core code WordPress loads before the must-use plugins: the
	 * cookie by the site's name, `login|expiration|token|hmac`, not expired,
	 * its hmac under the user's password fragment and wp_salt('logged_in'),
	 * its session live. True: WordPress will sign that user in. False: it
	 * signs no one in, an absent cookie included. Null: this cannot be told
	 * here — before WordPress, without the adapter's word that WordPress's own
	 * check runs on this site (the consent's `login_cookie`), with a filter on
	 * the salt or the session store, or a salt this cannot read. Never throws
	 *
	 * @param array<string, mixed> $cookies
	 * @param array<string, mixed> $server
	 * @param array{login_cookie?: string} $consent
	 * @param ?array<string, mixed> $constants wp-config's constants (COOKIE_CONSTANTS) by name; null reads this request's
	 * @param ?int $userId set: the id of the user the cookie signs in where the answer is true, else null
	 */
	public static function loginCookieSignsIn(
		array $cookies,
		array $server,
		array $consent,
		?int $now = null,
		?array $constants = null,
		?int &$userId = null,
	): ?bool
	{
		$userId = null;
		try
		{
			$names = self::loginCookieNames($consent['login_cookie'] ?? null);
			$wpdb = $GLOBALS['wpdb'] ?? null;
			// all of it core code WordPress loads before the must-use plugins: missing, this is no WordPress to check against
			if($names === [] || is_object($wpdb) === false || function_exists('get_site_option') === false || function_exists('has_filter') === false
				|| class_exists(WP_Session_Tokens::class, false) === false)
			{
				return null;
			}
			// a filter that changes the salt or where the sessions live: the check would not be WordPress's
			if(has_filter('salt') !== false || has_filter('session_token_manager') !== false)
			{
				return null;
			}
			$constants ??= self::configConstants();
			$name = self::loginCookieName($constants);
			// a name the adapter did not write: wp-config or the site URL changed after it wrote the consent
			if(in_array($name, $names, true) === false)
			{
				return null;
			}
			$value = $cookies[$name] ?? null;
			// wp_parse_auth_cookie(): none, or one of other than four parts, signs no one in
			if(is_string($value) === false)
			{
				return false;
			}
			$parts = explode('|', $value);
			if(count($parts) !== 4)
			{
				return false;
			}
			[$login, $expiration, $token, $hmac] = $parts;
			$grace = (function_exists('wp_doing_ajax') && (bool)wp_doing_ajax()) || ($server['REQUEST_METHOD'] ?? null) === 'POST' ? self::COOKIE_GRACE : 0;
			if((int)$expiration + $grace < ($now ?? time()))
			{
				return false;
			}
			// get_user_by() is pluggable and loads after the plugins: the two columns the hmac needs, by the login as sent
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one read by the users table's unique login, before the object cache's user functions exist
			$user = $wpdb->get_row($wpdb->prepare('SELECT ID, user_pass FROM ' . $wpdb->users . ' WHERE user_login = %s LIMIT 1', $login));
			if(is_object($user) === false)
			{
				// a query that failed proves no one anonymous
				return (string)($wpdb->last_error ?? '') === '' ? false : null;
			}
			$salt = self::loggedInSalt($constants);
			if($salt === null)
			{
				return null;
			}
			$signed = false;
			foreach(self::passFragments((string)($user->user_pass ?? '')) as $fragment)
			{
				// wp_hash() keys the cookie's hmac with the salt and the password fragment, so a new password ends it
				$key = hash_hmac('md5', $login . '|' . $fragment . '|' . $expiration . '|' . $token, $salt);
				$signed = $signed || hash_equals(hash_hmac('sha256', $login . '|' . $expiration . '|' . $token, $key), $hmac);
			}
			if($signed === false)
			{
				return false;
			}
			
			// a session destroyed or expired ends the cookie before its own expiration
			$live = WP_Session_Tokens::get_instance((int)($user->ID ?? 0))->verify($token);
			// the account the hmac binds the login to, by the id its row holds
			if($live === true && (int)($user->ID ?? 0) > 0)
			{
				$userId = (int)$user->ID;
			}
			
			return $live;
		}
		catch(Throwable)
		{
			return null;
		}
	}
	
	/**
	 * wp-config's constants the login cookie's check reads, as this request
	 * defined them
	 *
	 * @return array<string, mixed>
	 */
	protected static function configConstants(): array
	{
		$constants = [];
		foreach(self::COOKIE_CONSTANTS as $name)
		{
			if(defined($name))
			{
				$constants[$name] = constant($name);
			}
		}
		
		return $constants;
	}
	
	/**
	 * The login cookie's name as wp_cookie_constants() defines it after the
	 * must-use plugins: LOGGED_IN_COOKIE where set, else the prefix and
	 * COOKIEHASH where set, else the prefix and the site URL's md5 ('' without
	 * a site URL)
	 *
	 * @param array<string, mixed> $constants
	 */
	protected static function loginCookieName(
		array $constants,
	): string
	{
		if(array_key_exists('LOGGED_IN_COOKIE', $constants))
		{
			return (string)$constants['LOGGED_IN_COOKIE'];
		}
		if(array_key_exists('COOKIEHASH', $constants))
		{
			return self::LOGIN_COOKIE . (string)$constants['COOKIEHASH'];
		}
		$site = get_site_option('siteurl');
		
		return self::LOGIN_COOKIE . ((bool)$site ? md5((string)$site) : '');
	}
	
	/**
	 * wp_salt('logged_in') as it reads wp-config and the site options at the
	 * must-use stage: a value two of the ten constants share, or the sample's
	 * phrase, is no secret; SECRET_KEY is the key unless LOGGED_IN_KEY is a
	 * secret, LOGGED_IN_SALT the salt; what the constants leave empty comes
	 * from the logged_in_key and logged_in_salt site options. The phrase is
	 * the English one alone: WordPress loads its translations only after the
	 * must-use plugins, and the adapter vouches for this salt only where it
	 * is wp_salt()'s own (Adapter::loginCookie()). Null where wp_salt() would
	 * draw a new one (no option yet) or a constant is no string or integer:
	 * not reproduced here
	 *
	 * @param ?array<string, mixed> $constants wp-config's constants (COOKIE_CONSTANTS) by name; null reads this request's
	 */
	public static function loggedInSalt(
		?array $constants = null,
	): ?string
	{
		$constants ??= self::configConstants();
		$duplicated = [];
		foreach(['AUTH', 'SECURE_AUTH', 'LOGGED_IN', 'NONCE', 'SECRET'] as $first)
		{
			foreach(['KEY', 'SALT'] as $second)
			{
				$name = $first . '_' . $second;
				if(array_key_exists($name, $constants) === false)
				{
					continue;
				}
				$value = $constants[$name];
				// wp_salt() keys an array by the value
				if(is_string($value) === false && is_int($value) === false)
				{
					return null;
				}
				$duplicated[$value] = isset($duplicated[$value]);
			}
		}
		$duplicated[self::SAMPLE_PHRASE] = true;
		$secret = static fn(string $name): bool => array_key_exists($name, $constants) && (bool)$constants[$name]
			&& ($duplicated[$constants[$name]] ?? false) === false;
		$values = ['key' => $secret('SECRET_KEY') ? (string)$constants['SECRET_KEY'] : '', 'salt' => ''];
		foreach(['key', 'salt'] as $type)
		{
			if($secret('LOGGED_IN_' . strtoupper($type)))
			{
				$values[$type] = (string)$constants['LOGGED_IN_' . strtoupper($type)];
			}
			elseif($values[$type] === '')
			{
				$option = get_site_option('logged_in_' . $type);
				if(is_scalar($option) === false || (bool)$option === false)
				{
					return null;
				}
				$values[$type] = (string)$option;
			}
		}
		
		return $values['key'] . $values['salt'];
	}
	
	/**
	 * Whether a salt wp_salt('logged_in') reads still holds the sample's
	 * placeholder in one of these spellings: LOGGED_IN_KEY, LOGGED_IN_SALT,
	 * and SECRET_KEY where the key falls back to it — LOGGED_IN_KEY unset,
	 * empty, or a value another of the ten constants shares
	 *
	 * @param list<string> $phrases the placeholder as written and as the site's language spells it
	 * @param ?array<string, mixed> $constants wp-config's constants (COOKIE_CONSTANTS) by name; null reads this request's
	 */
	public static function placeholderSalt(
		array $phrases,
		?array $constants = null,
	): bool
	{
		$constants ??= self::configConstants();
		$key = $constants['LOGGED_IN_KEY'] ?? null;
		$read = [$key, $constants['LOGGED_IN_SALT'] ?? null];
		$shared = 0;
		foreach(['AUTH', 'SECURE_AUTH', 'LOGGED_IN', 'NONCE', 'SECRET'] as $first)
		{
			foreach(['KEY', 'SALT'] as $second)
			{
				if($key !== null && ($constants[$first . '_' . $second] ?? null) === $key)
				{
					$shared++;
				}
			}
		}
		if((bool)$key === false || $shared > 1)
		{
			$read[] = $constants['SECRET_KEY'] ?? null;
		}
		foreach($read as $value)
		{
			if(is_string($value) && in_array($value, $phrases, true))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * The password hash's fragment a login cookie's key holds: 8..11 of a
	 * phpass or a bcrypt hash, as every WordPress takes it; of any other hash
	 * the last four, as WordPress 6.8 and later take it, or 8..11, as the
	 * versions before take it
	 *
	 * @return list<string>
	 */
	protected static function passFragments(
		string $hash,
	): array
	{
		if(str_starts_with($hash, '$P$') || str_starts_with($hash, '$2y$'))
		{
			return [substr($hash, 8, 4)];
		}
		
		return [substr($hash, -4), substr($hash, 8, 4)];
	}
	
	/**
	 * Whether the request carries HTTP Basic credentials: parsed by the server
	 * already, or still in the Authorization header, which WordPress parses
	 * itself only once it loads
	 *
	 * @param array<string, mixed> $server
	 */
	public static function carriesBasicAuth(
		array $server,
	): bool
	{
		if(isset($server['PHP_AUTH_USER']))
		{
			return true;
		}
		foreach(['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'] as $key)
		{
			if(is_string($server[$key] ?? null) && preg_match('~^Basic ~i', $server[$key]) === 1)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether the request carries a token another plugin may sign it in with:
	 * an Authorization header that is no Basic credentials (Bearer, a JWT,
	 * OAuth, any other scheme)
	 *
	 * @param array<string, mixed> $server
	 */
	public static function carriesToken(
		array $server,
	): bool
	{
		foreach(['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'] as $key)
		{
			if(is_string($server[$key] ?? null) && trim($server[$key]) !== '' && preg_match('~^Basic ~i', $server[$key]) !== 1)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** whether the request runs WordPress's XML-RPC endpoint, whose methods sign their caller in themselves */
	public static function isXmlRpc(
		array $server,
	): bool
	{
		$script = str_replace('\\', '/', (string)($server['SCRIPT_FILENAME'] ?? ''));
		
		return strtolower(basename($script)) === 'xmlrpc.php';
	}
	
	/**
	 * The query as PHP parses it off the raw URI, for a caller without $_GET
	 *
	 * @param array<string, mixed> $server
	 * @return array<string, mixed>
	 */
	protected static function queryOf(
		array $server,
	): array
	{
		$query = [];
		$uri = is_string($server['REQUEST_URI'] ?? null) ? $server['REQUEST_URI'] : '';
		parse_str(explode('?', $uri, 2)[1] ?? '', $query);
		
		return $query;
	}
	
	/**
	 * The full path of the ruleset the kernel's store keeps — '' when there is
	 * no consent naming one: the kernel then runs on APCu alone
	 *
	 * @param ?array{rules: string} $consent the consent read already, or null to read it
	 */
	public static function rules(
		string $dir,
		?array $consent = null,
	): string
	{
		$consent ??= self::consent($dir);
		// a consent that cannot be read names none: the ruleset the store holds all the same, or the request is judged by nothing
		$name = $consent === null ? self::rulesetIn($dir) : (string)($consent['rules'] ?? '');
		
		return $name === '' ? '' : $dir . DIRECTORY_SEPARATOR . $name;
	}
	
	/**
	 * One of the store's files, read: the JSON after the GUARD (or a whole
	 * plain-JSON file, as a test or an older plugin writes it), null when the
	 * file is not there or does not parse. A file that is there and does not
	 * parse is read again, READ_TRIES times a few ms apart: a writer that
	 * writes in place (write()'s fallback, the seen list, an older copy of
	 * this file) may be in the middle of it. A link, anything but a regular
	 * file, or one past STORE_READ_MAX reads as none (plainFile())
	 */
	public static function read(
		string $path,
		int $tries = self::READ_TRIES,
	): mixed
	{
		// a file found unusable once this request is read once more, not waited for again
		$tries = isset(self::$unusable[$path]) ? 1 : $tries;
		for($try = 1; $try <= $tries; $try++)
		{
			if(self::plainFile($path) === false)
			{
				return null;
			}
			// Windows refuses the read while a writer holds its lock: an empty read, tried again
			$raw = (string)@file_get_contents($path);
			if(str_starts_with($raw, self::GUARD))
			{
				$raw = substr($raw, strlen(self::GUARD));
			}
			$decoded = json_decode($raw, true);
			if($decoded !== null)
			{
				unset(self::$unusable[$path]);
				
				return $decoded;
			}
			if($try >= $tries)
			{
				self::$unusable[$path] = true;
				
				return null;
			}
			// without a pause one more read at once, never a loop of them
			if(self::pause($try * 2000) === false)
			{
				$tries = $try + 1;
			}
		}
		
		return null;
	}
	
	/**
	 * Whether $path is a regular file of at most $max bytes, by one lstat():
	 * false for none, a link (the plugin makes none, and one may name a file
	 * outside the store), a directory, or a larger file. Never throws
	 */
	public static function plainFile(
		string $path,
		int $max = self::STORE_READ_MAX,
	): bool
	{
		try
		{
			return self::regular(@lstat($path), $max);
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/** whether a stat() answer names a regular file of at most $max bytes */
	protected static function regular(
		mixed $stat,
		int $max,
	): bool
	{
		// S_IFMT and S_IFREG: neither a link, a directory nor a device
		return is_array($stat) && ((int)$stat['mode'] & 0170000) === 0100000 && (int)$stat['size'] <= $max;
	}
	
	/**
	 * $path opened in $mode, never through a link: false where it is one,
	 * or cannot be opened. The caller checks what it opened (regular()) once
	 * it holds the lock. Never throws
	 *
	 * @return resource|false
	 */
	protected static function opened(
		string $path,
		string $mode,
	): mixed
	{
		try
		{
			// a link at one of the store's names would carry a write to the file it names
			if(function_exists('is_link') && @is_link($path))
			{
				return false;
			}
			
			return @fopen($path, $mode);
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/**
	 * One of the store's files, written behind the GUARD; false when it could
	 * not be. Written whole to a temp file beside it (TEMP_PATTERN) and renamed
	 * over it, so a reader without a lock — every layer reading the consent —
	 * reads the old file or the new one, never a part. Where the rename keeps
	 * failing (Windows, while another process holds the file open) the file is
	 * written in place under LOCK_EX and the temp file removed: read() then
	 * reads a file caught mid-write again
	 */
	public static function write(
		string $path,
		mixed $data,
	): bool
	{
		$new = self::tempWritten($path, $data);
		
		return $new !== null && self::landed($new, $path);
	}
	
	/**
	 * $data as write() writes it, into a temp file beside $path
	 * (TEMP_PATTERN), written whole: its name and bytes; null where it could
	 * not be, and then no temp is left. The consent's temp is synced too
	 * (writeWhole())
	 *
	 * @return ?array{temp: string, body: string}
	 */
	protected static function tempWritten(
		string $path,
		mixed $data,
	): ?array
	{
		$json = json_encode($data, self::JSON_FLAGS);
		if(is_string($json) === false)
		{
			return null;
		}
		$body = self::GUARD . $json;
		$temp = self::tempName($path, '.tmp.php');
		// a temp that cannot be made or written whole leaves the target as it is: written in place it could be cut
		if($temp === '' || self::writeWhole($temp, $body, basename($path) === self::CONSENT) === false)
		{
			self::unlinked($temp);
			
			return null;
		}
		
		return ['temp' => $temp, 'body' => $body];
	}
	
	/**
	 * A temp tempWritten() wrote, renamed over $path: whether $path holds its
	 * bytes now. Where the rename keeps failing they are written in place
	 * (writeInPlace()), the temp removed first. Never throws
	 *
	 * @param array{temp: string, body: string} $new
	 */
	protected static function landed(
		array $new,
		string $path,
	): bool
	{
		for($try = 1; $try <= self::RENAME_TRIES; $try++)
		{
			if(self::moved($new['temp'], $path))
			{
				unset(self::$unusable[$path]);
				
				return true;
			}
			// without a pause one try alone: tries at once would meet the same open file
			if(self::pause($try * 1000) === false)
			{
				break;
			}
		}
		// the rename keeps failing (Windows, a reader holds the file): the room is there, so in place, the temp gone first
		self::unlinked($new['temp']);
		$written = self::writeInPlace($path, $new['body']);
		if($written)
		{
			unset(self::$unusable[$path]);
		}
		
		return $written;
	}
	
	/**
	 * $body into a new file at $path, whole: false when it could not be made,
	 * the bytes written or its size read back are not the body's, or, where
	 * $sync asks and the file is a plain one, fsync() answered false. A
	 * stream that is no plain file cannot be synced at all and is held to
	 * the size alone, as where fsync() is missing
	 */
	public static function writeWhole(
		string $path,
		string $body,
		bool $sync,
	): bool
	{
		try
		{
			$handle = @fopen($path, 'xb');
			if($handle === false)
			{
				return false;
			}
			try
			{
				$written = @fwrite($handle, $body);
				$flushed = @fflush($handle);
				$plain = (stream_get_meta_data($handle)['wrapper_type'] ?? '') === 'plainfile';
				$synced = $sync === false || $plain === false || function_exists('fsync') === false || @fsync($handle);
			}
			finally
			{
				self::close($handle);
			}
			clearstatcache(true, $path);
			
			return $written === strlen($body) && $flushed && $synced && @filesize($path) === strlen($body);
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/**
	 * $body over the file at $path in place, under an exclusive lock asked
	 * without blocking, a few times a few ms apart; on a store that cannot
	 * lock at all (the lock fails with nobody holding it) without the lock.
	 * False when another holds the lock past the tries, or the write fails
	 */
	protected static function writeInPlace(
		string $path,
		string $body,
	): bool
	{
		try
		{
			$handle = self::opened($path, 'cb');
			if($handle === false)
			{
				return false;
			}
			try
			{
				$locked = false;
				for($try = 1; $try <= self::RENAME_TRIES; $try++)
				{
					$locked = function_exists('flock') && @flock($handle, LOCK_EX | LOCK_NB, $held);
					// held by nobody: this store cannot lock, and waiting would not change that
					if($locked || ($held ?? 0) !== 1 || self::pause($try * 1000) === false)
					{
						break;
					}
				}
				if($locked === false && ($held ?? 0) === 1)
				{
					return false;
				}
				$written = @ftruncate($handle, 0) && @fwrite($handle, $body) === strlen($body) && @fflush($handle);
				if($locked)
				{
					@flock($handle, LOCK_UN);
				}
				
				return $written;
			}
			finally
			{
				self::close($handle);
			}
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/** a file removed where it is there; never throws */
	protected static function unlinked(
		string $path,
	): void
	{
		try
		{
			if($path !== '' && is_file($path))
			{
				@unlink($path);
			}
		}
		catch(Throwable)
		{
			// a temp left behind goes past TEMP_AGE
		}
	}
	
	/**
	 * The store as 1.0.2 and earlier left it, brought to this version's: each
	 * plain-JSON file rewritten behind the GUARD (the queue and the seen list
	 * carry reports not sent yet), the ruleset renamed to the name the consent
	 * draws, and the old files gone. $to is where the data lives now
	 * (CODESAFE_STORE_DIR), $from by default: a store the constant moved is
	 * carried over the same way, the stub alone staying behind. Run by the
	 * plugin AFTER it wrote the consent in $to; returns how many files moved
	 */
	public static function migrate(
		string $from,
		?string $to = null,
	): int
	{
		$to ??= $from;
		$moved = 0;
		$files = self::LEGACY_FILES;
		if($to !== $from)
		{
			$files += [self::CONSENT => self::CONSENT, self::QUEUE => self::QUEUE, self::ENTRIES => self::ENTRIES, self::SEEN => self::SEEN];
		}
		foreach($files as $old => $new)
		{
			$path = $from . DIRECTORY_SEPARATOR . $old;
			if(is_file($path) === false)
			{
				continue;
			}
			$data = self::read($path);
			$target = $to . DIRECTORY_SEPARATOR . $new;
			// the consent is the plugin's, written in $to on this request; the
			// others carry what has not been judged or sent yet
			if($new !== self::CONSENT && is_array($data) && is_file($target) === false)
			{
				self::write($target, $data);
			}
			@unlink($path);
			$moved++;
		}
		// each slot's records carried along as one record into the new store's slots, and its queue file marked
		$carried = false;
		foreach($to === $from ? [] : (self::parts($from) ?? []) as $path)
		{
			$entries = self::takenSlot($path, 0)['entries'];
			$json = $entries === [] ? false : json_encode($entries, self::JSON_FLAGS);
			$carried = (is_string($json) && self::appended($to, $json, PHP_INT_MAX)) || $carried;
			@unlink($path);
			$moved++;
		}
		if($carried)
		{
			self::mark($to);
		}
		$rules = self::rules($to);
		$old = self::listed($from . DIRECTORY_SEPARATOR . 'shield*.json');
		foreach($old as $path)
		{
			$name = basename($path);
			if($name !== self::RULES && preg_match(self::RULES_PATTERN, $name) !== 1)
			{
				continue;
			}
			if($path === $rules)
			{
				continue;
			}
			if($rules !== '' && is_file($rules) === false && self::moved($path, $rules))
			{
				$moved++;
				
				continue;
			}
			@unlink($path);
		}
		
		return $moved;
	}
	
	/**
	 * The executed-file watch: the file PHP is about to run, recorded when
	 * it is neither a WordPress root entry nor known. Returns the path
	 * recorded, relative to the site root, or null when there was nothing
	 * to record — the request that is the site (index.php) costs a realpath
	 * and one isset() and never reads a file; a wp-admin page or a plugin's
	 * own endpoint reads the known set; only a stranger writes. Never
	 * throws, never refuses: this half is a recorder. $refused says a guard
	 * refuses this request, so the file does not run: the record counts it
	 * apart from the runs
	 *
	 * @param array<string, mixed> $server
	 * @param array{root: string, entries: bool} $consent
	 */
	public static function entry(
		string $dir,
		array $server,
		array $consent,
		?int $now = null,
		bool $refused = false,
	): ?string
	{
		try
		{
			if(($consent['entries'] ?? false) !== true || ($consent['root'] ?? '') === '')
			{
				return null;
			}
			$script = $server['SCRIPT_FILENAME'] ?? '';
			$file = is_string($script) && $script !== '' ? realpath($script) : false;
			if($file === false)
			{
				return null;
			}
			$file = str_replace('\\', '/', $file);
			$root = rtrim(str_replace('\\', '/', (string)$consent['root']), '/') . '/';
			if(str_starts_with($file, $root) === false)
			{
				// outside the site: a shared library, another vhost — cannot know
				return null;
			}
			$relative = substr($file, strlen($root));
			if(in_array($relative, self::ROOT_ENTRIES, true))
			{
				return null;
			}
			$known = self::known($dir);
			if($known === null || isset($known['known'][$relative]))
			{
				return null;
			}
			$context = self::record($dir, $relative, $file, $server, $now ?? time(),
				self::clientIp($server, (string)($consent['proxy_header'] ?? ''), (array)($consent['proxies'] ?? [])), $refused);
			if($context !== null)
			{
				// the status exists only once the file ran: written at this request's end
				register_shutdown_function(static fn() => self::recordStatus($dir, $relative, $context, http_response_code()));
			}
			
			return $relative;
		}
		catch(Throwable)
		{
			return null;
		}
	}
	
	/**
	 * The guards before every rule: a script run from one of WordPress's
	 * update working directories (UPGRADE_DIRS), or from under uploads
	 * (uploaded()), is refused while the blocking box is ticked and observed
	 * while it is not, as a rule set to block is; nothing with detection off
	 * or the kill constant set, and nothing from the uploads guard while
	 * `uploads_guard` is off. Null when neither has anything to say, else
	 * which guard, whether it refuses and the report it queues. Needs
	 * neither the kernel nor a ruleset
	 *
	 * @param array<string, mixed> $server
	 * @param array{detect?: bool, enforce?: bool, kill?: bool, root?: string, content?: string, plugins?: string, uploads?: list<string>, uploads_guard?: bool} $consent
	 * @return ?array{block: bool, guard: string, report: array{0: string, 1: string, 2: array<string, string>}}
	 */
	public static function guard(
		array $server,
		array $consent,
	): ?array
	{
		if(($consent['kill'] ?? false) === true || ($consent['detect'] ?? false) !== true)
		{
			return null;
		}
		$block = ($consent['enforce'] ?? false) === true;
		$staged = self::staged($server, $consent['content'] ?? '');
		if($staged !== null)
		{
			return self::guarded(self::GUARD_UPGRADE, $block, $block ? self::GUARD_REFUSED : self::GUARD_OBSERVED, $staged);
		}
		// the guard's own switch (CODESAFE_UPLOADS_GUARD), narrower than the blocking box
		$uploaded = ($consent['uploads_guard'] ?? true) === false ? null : self::uploaded($server, $consent);
		if($uploaded !== null)
		{
			return self::guarded(self::GUARD_UPLOADS, $block, $block ? self::GUARD_UPLOADS_REFUSED : self::GUARD_UPLOADS_OBSERVED, $uploaded);
		}
		
		return null;
	}
	
	/**
	 * One guard's answer: whether it refuses, its name, and the report it
	 * queues with the path it matched
	 *
	 * @return array{block: bool, guard: string, report: array{0: string, 1: string, 2: array<string, string>}}
	 */
	protected static function guarded(
		string $guard,
		bool $block,
		string $message,
		string $matched,
	): array
	{
		return [
			'block' => $block,
			'guard' => $guard,
			'report' => [
				self::GUARD_KINDS[$block ? 'block' : 'observe'],
				$message,
				[
					'guard' => $guard,
					// the event's sub-kind: codesafe files the guard's reports apart from every rule's
					'action' => $guard,
					'matched' => self::capped($matched, self::CONTEXT_FIELD_MAX),
				],
			],
		];
	}
	
	/**
	 * The path of a script this request runs from under one of the uploads
	 * directories (the consent's `uploads`, <content>/uploads when it has
	 * none), as `<the directory's name>/<the path below it>`; null for any
	 * other script. Matched on the script as the server spelled it, so a
	 * path-info or missing-file spelling that realpath() fails on still
	 * matches, and on its realpath(), so a link into uploads does too; both
	 * lexicalPath()'d and without case. A directory matched is guarded only
	 * when safeBase() says so: a broken upload_dir filter must never refuse
	 * the site's own entry points. Null without the site root and the
	 * content directory, which that check needs
	 *
	 * @param array<string, mixed> $server
	 * @param array{root?: string, content?: string, plugins?: string, uploads?: list<string>} $consent
	 */
	public static function uploaded(
		array $server,
		array $consent,
	): ?string
	{
		$root = self::lexicalPath((string)($consent['root'] ?? ''));
		$content = self::lexicalPath((string)($consent['content'] ?? ''));
		$script = $server['SCRIPT_FILENAME'] ?? '';
		if(self::absolute($root) === false || self::absolute($content) === false || is_string($script) === false || $script === '')
		{
			return null;
		}
		$bases = self::uploadsOf($consent['uploads'] ?? null);
		$bases = $bases === [] ? [$content . '/uploads'] : $bases;
		$spellings = [self::lexicalPath($script)];
		$real = realpath($script);
		if($real !== false)
		{
			$spellings[] = self::lexicalPath($real);
		}
		foreach($bases as $base)
		{
			$prefix = strtolower(rtrim($base, '/')) . '/';
			foreach($spellings as $file)
			{
				if(strlen($file) > strlen($prefix) && str_starts_with(strtolower($file), $prefix)
					&& self::safeBase($base, $root, $content, (string)($consent['plugins'] ?? '')))
				{
					return basename($base) . '/' . substr($file, strlen($prefix));
				}
			}
		}
		
		return null;
	}
	
	/**
	 * Whether an uploads directory may be guarded: absolute, and neither as
	 * written nor resolved the site root, the content directory, the plugins
	 * directory, wp-admin or wp-includes, nor above any of them — an empty
	 * `basedir` or an `upload_path` of `wp-content` would otherwise refuse
	 * every request, and WordPress would never boot to write a better one.
	 * Never resolves an empty or relative path: realpath() reads those
	 * against the working directory
	 */
	public static function safeBase(
		string $base,
		string $root,
		string $content,
		string $plugins = '',
	): bool
	{
		// resolved as given: lexicalPath() renames a directory whose real name ends in a dot or holds a colon,
		// and collapses `..` across a link, before realpath() could read it
		$given = str_replace('\\', '/', $base);
		$base = self::lexicalPath($base);
		$root = self::lexicalPath($root);
		if(self::absolute($base) === false || self::absolute($root) === false)
		{
			return false;
		}
		$spellings = [$base];
		$real = self::absolute($given) ? realpath($given) : false;
		if($real !== false)
		{
			$spellings[] = self::lexicalPath($real);
		}
		$kept = [$root, $root . '/wp-admin', $root . '/wp-includes', self::lexicalPath($content), self::lexicalPath($plugins)];
		foreach($spellings as $spelling)
		{
			$prefix = strtolower(rtrim($spelling, '/')) . '/';
			foreach($kept as $dir)
			{
				// the directory itself or one below it; a directory not known is left out, never read as the top
				if($dir !== '' && str_starts_with(strtolower(rtrim($dir, '/')) . '/', $prefix))
				{
					return false;
				}
			}
		}
		
		return true;
	}
	
	/** whether a lexicalPath() is absolute: a leading slash, or a drive letter and a slash */
	protected static function absolute(
		string $path,
	): bool
	{
		return str_starts_with($path, '/') || preg_match('~^[A-Za-z]:/~', $path) === 1;
	}
	
	/**
	 * The path below the content directory of a script this request runs
	 * from one of WordPress's update working directories (UPGRADE_DIRS);
	 * null for any other script, or while the content directory is unknown.
	 * Measured on the resolved path and without case: a case-blind
	 * filesystem serves the directory under any spelling
	 *
	 * @param array<string, mixed> $server
	 * @param string $content the content directory, resolved (the consent's `content`)
	 */
	public static function staged(
		array $server,
		string $content,
	): ?string
	{
		$script = $server['SCRIPT_FILENAME'] ?? '';
		$file = $content !== '' && is_string($script) && $script !== '' ? realpath($script) : false;
		if($file === false)
		{
			return null;
		}
		$file = str_replace('\\', '/', $file);
		$content = rtrim(str_replace('\\', '/', $content), '/') . '/';
		if(str_starts_with(strtolower($file), strtolower($content)) === false)
		{
			return null;
		}
		$relative = substr($file, strlen($content));
		// the directory itself, never a file beside it such as upgrade.php
		$top = explode('/', $relative, 2);
		
		return count($top) === 2 && in_array(strtolower($top[0]), self::UPGRADE_DIRS, true) ? $relative : null;
	}
	
	/**
	 * The known set the plugin exported — wp-admin's entries off the core
	 * checksum list (`core`) and the paths the judge found shipped
	 * (`learnt`) — or null when it never did: the watch then has nothing to
	 * measure against and records nothing
	 *
	 * @return ?array{core: string, plugin: string, known: array<string, string>}
	 */
	public static function known(
		string $dir,
	): ?array
	{
		$decoded = self::read($dir . DIRECTORY_SEPARATOR . self::ENTRIES);
		if(is_array($decoded) === false || is_array($decoded['known'] ?? null) === false)
		{
			return null;
		}
		
		return [
			'core' => is_string($decoded['core'] ?? null) ? $decoded['core'] : '',
			'plugin' => is_string($decoded['plugin'] ?? null) ? $decoded['plugin'] : '',
			'known' => $decoded['known'],
		];
	}
	
	/**
	 * The plugin's half: the known set, written whole
	 *
	 * @param array<string, string> $known path → core|learnt
	 */
	public static function writeKnown(
		string $dir,
		string $core,
		string $plugin,
		array $known,
	): bool
	{
		return self::write($dir . DIRECTORY_SEPARATOR . self::ENTRIES, [
			'core' => $core,
			'plugin' => $plugin,
			'known' => $known === [] ? new stdClass : $known,
			'written_at' => time(),
		]);
	}
	
	/**
	 * What waits for the judge: per path the hit count, how many of those
	 * hits a guard refused (`refused`, absent from a record an older plugin
	 * wrote), first and last time, the file as it was when first seen
	 * (size, mtime, md5 — the evidence that survives its deletion) and the
	 * last request's own facts (contextOf); `dropped` counts hits past
	 * SEEN_MAX
	 *
	 * @return array{paths: array<string, array>, dropped: int}
	 */
	public static function seen(
		string $dir,
	): array
	{
		return self::seenOf(self::read($dir . DIRECTORY_SEPARATOR . self::SEEN));
	}
	
	/**
	 * The seen list out of what its file decodes to: its records, each an
	 * array, and its dropped count
	 *
	 * @return array{paths: array<string, array>, dropped: int}
	 */
	protected static function seenOf(
		mixed $decoded,
	): array
	{
		$paths = is_array($decoded) && is_array($decoded['paths'] ?? null) ? array_filter($decoded['paths'], 'is_array') : [];
		
		return ['paths' => $paths, 'dropped' => is_array($decoded) ? max(0, (int)($decoded['dropped'] ?? 0)) : 0];
	}
	
	/**
	 * The plugin's half, after a judge: the judged paths leave the queue,
	 * whatever arrived meanwhile stays; the dropped count starts over
	 *
	 * @param list<string> $judged
	 */
	public static function forget(
		string $dir,
		array $judged,
	): void
	{
		self::seenLocked($dir, static fn(): bool => self::seenChanged($dir, static function(array $seen) use ($judged): array
		{
			foreach($judged as $relative)
			{
				unset($seen['paths'][$relative]);
			}
			$seen['dropped'] = 0;
			
			return $seen;
		}));
	}
	
	/**
	 * One executed stranger onto the queue: a path seen before counts one
	 * more hit and takes this request's facts; a new one is measured as it
	 * is right now, before whatever it does. $refused counts the hit as one
	 * a guard kept from running
	 *
	 * @param array<string, mixed> $server
	 * @return ?array<string, mixed> the facts it stored (contextOf()), null when the queue was full
	 */
	protected static function record(
		string $dir,
		string $relative,
		string $file,
		array $server,
		int $now,
		string $ip = '',
		bool $refused = false,
	): ?array
	{
		$context = self::contextOf($server, null, $ip);
		
		return self::seenLocked($dir, static fn(): ?array => self::recorded($dir, $relative, $file, $context, $now, $refused));
	}
	
	/**
	 * $work under the seen list's lock (SEEN_LOCK): waited for SEEN_WAIT_MS
	 * once a request, asked once after; past the wait, or on a store that
	 * cannot lock, run without it
	 *
	 * @template T
	 * @param callable(): T $work
	 * @return ?T
	 */
	protected static function seenLocked(
		string $dir,
		callable $work,
	): mixed
	{
		$wait = self::$seenWaited ? 0 : self::SEEN_WAIT_MS;
		$done = false;
		$answer = self::lockedQueue($dir, static function() use ($work, &$done): mixed
		{
			$done = true;
			
			return $work();
		}, $wait, self::SEEN_LOCK);
		if($done)
		{
			return $answer;
		}
		self::$seenWaited = true;
		
		return $work();
	}
	
	/**
	 * record()'s read, count and write of the seen list (seenChanged()): a
	 * hit past SEEN_MAX counts in the dropped count alone
	 *
	 * @param array<string, mixed> $context
	 * @return ?array<string, mixed>
	 */
	protected static function recorded(
		string $dir,
		string $relative,
		string $file,
		array $context,
		int $now,
		bool $refused,
	): ?array
	{
		$listed = false;
		self::seenChanged($dir, static function(array $seen) use ($relative, $file, $context, $now, $refused, &$listed): array
		{
			if(isset($seen['paths'][$relative]))
			{
				$seen['paths'][$relative]['n'] = (int)($seen['paths'][$relative]['n'] ?? 0) + 1;
				$seen['paths'][$relative]['refused'] = (int)($seen['paths'][$relative]['refused'] ?? 0) + ($refused ? 1 : 0);
				$seen['paths'][$relative]['last'] = $now;
				$seen['paths'][$relative]['context'] = $context;
				$listed = true;
				
				return $seen;
			}
			if(count($seen['paths']) >= self::SEEN_MAX)
			{
				$seen['dropped']++;
				
				return $seen;
			}
			$stat = @stat($file);
			$md5 = @md5_file($file);
			$seen['paths'][$relative] = [
				'n' => 1,
				'refused' => $refused ? 1 : 0,
				'first' => $now,
				'last' => $now,
				'size' => is_array($stat) ? (int)$stat['size'] : null,
				'mtime' => is_array($stat) ? (int)$stat['mtime'] : null,
				'md5' => is_string($md5) ? $md5 : '',
				'context' => $context,
			];
			$listed = true;
			
			return $seen;
		});
		
		return $listed ? $context : null;
	}
	
	/**
	 * The seen list changed by $change in place, under the caller's lock
	 * (seenLocked()): opened, made where it is not there, read, and handed
	 * to $change, which answers the list as it is to be, or null to leave
	 * it. Where only the dropped count moved and the file starts with
	 * SEEN_HEAD, those SEEN_COUNTER bytes alone are overwritten; any other
	 * change writes the whole body (seenBody()) over the file and cuts it to
	 * its length. A write cut short (a full disk) puts the bytes that were
	 * there back, which took no new room, so the list stays as it was.
	 * Never by temp and rename: rename() and unlink() empty PHP's realpath
	 * cache, and a hit on a stranger is a visitor's request.
	 * A list unchanged is not written, unless the file is new, damaged or
	 * of an earlier build (no SEEN_HEAD): then it is written whole once.
	 * A link, anything but a regular file, one past STORE_READ_MAX, or bytes
	 * that are no seen list (neither the GUARD nor JSON) are left as they
	 * are. Whether the file holds $change's list. One look at the name, by
	 * lstat() under the seen lock, tells a link, anything but a regular file
	 * and the size to read; opened()'s is_link() reads it from PHP's stat
	 * cache. Never throws, unless $change does
	 *
	 * @param callable(array{paths: array<string, array>, dropped: int}): ?array{paths: array<string, array>, dropped: int} $change
	 */
	protected static function seenChanged(
		string $dir,
		callable $change,
	): bool
	{
		$path = $dir . DIRECTORY_SEPARATOR . self::SEEN;
		clearstatcache();
		$stat = function_exists('lstat') ? @lstat($path) : false;
		if(is_array($stat) && self::regular($stat, self::STORE_READ_MAX) === false)
		{
			return false;
		}
		$handle = self::opened($path, 'c+b');
		if($handle === false)
		{
			return false;
		}
		try
		{
			$raw = self::seenRaw($handle, is_array($stat) ? (int)$stat['size'] : null);
			if($raw === null)
			{
				return false;
			}
			$guarded = str_starts_with($raw, self::GUARD);
			$seen = self::seenOf(json_decode($guarded ? substr($raw, strlen(self::GUARD)) : $raw, true));
			$new = $change($seen);
			$head = self::GUARD . self::SEEN_HEAD;
			if($new === null || ($new === $seen && str_starts_with($raw, $head)))
			{
				return $new !== null;
			}
			$counter = str_pad((string)max(0, (int)$new['dropped']), self::SEEN_COUNTER);
			// a hit past the cap: the count's bytes in place, the records as they are
			$counted = $new['paths'] === $seen['paths'] && str_starts_with($raw, $head)
				&& preg_match('~^\d+ *,~', substr($raw, strlen($head), self::SEEN_COUNTER + 1)) === 1;
			$at = $counted ? strlen($head) : 0;
			$bytes = $counted ? $counter : self::seenBody($new['paths'], $counter);
			if($bytes === null || @fseek($handle, $at) !== 0)
			{
				return false;
			}
			// the new bytes over the old, then the rest cut: a reader meanwhile meets a file that does not decode and reads again
			if(@fwrite($handle, $bytes) === strlen($bytes) && ($counted || @ftruncate($handle, strlen($bytes))) && @fflush($handle))
			{
				return true;
			}
			// cut short: the old bytes back over what went in, the file at its old length
			@fseek($handle, 0);
			@fwrite($handle, $raw);
			@ftruncate($handle, strlen($raw));
			@fflush($handle);
			
			return false;
		}
		catch(Throwable)
		{
			return false;
		}
		finally
		{
			self::close($handle);
		}
	}
	
	/**
	 * What the seen list's open file holds: '' for a new one; null for a
	 * file that is no seen list of this plugin's (anything but a regular
	 * file, past STORE_READ_MAX, or bytes that are neither the GUARD nor
	 * JSON). A file behind the GUARD that does not decode is read again,
	 * READ_TRIES times a few ms apart — a writer without the lock may be in
	 * the middle of it — and then reads as an empty list. $known is the size
	 * an lstat() under the lock gave, read on the first try without asking
	 * the open file; null, and on every later try, fstat() tells it
	 *
	 * @param resource $handle
	 */
	protected static function seenRaw(
		mixed $handle,
		?int $known = null,
	): ?string
	{
		for($try = 1; $try <= self::READ_TRIES; $try++)
		{
			// the caller checked $known against the bound already
			$size = $try === 1 ? $known : null;
			if($size === null)
			{
				$stat = @fstat($handle);
				if(self::regular($stat, self::STORE_READ_MAX) === false)
				{
					return null;
				}
				$size = (int)$stat['size'];
			}
			// to that size: reading to the end would ask it once more; a file that grew meanwhile reads cut, and again
			$raw = $size === 0 ? '' : (string)@stream_get_contents($handle, $size, 0);
			$guarded = str_starts_with($raw, self::GUARD);
			if($raw === '' || is_array(json_decode($guarded ? substr($raw, strlen(self::GUARD)) : $raw, true)))
			{
				return $raw;
			}
			if($guarded === false && str_starts_with(self::GUARD, $raw) === false)
			{
				return null;
			}
			if($try < self::READ_TRIES && self::pause($try * 2000) === false)
			{
				break;
			}
		}
		
		// this plugin's file, damaged: written again from an empty list, as a missing one is
		return self::GUARD;
	}
	
	/**
	 * The seen list's whole file: the GUARD, SEEN_HEAD, the dropped count
	 * $counter (SEEN_COUNTER bytes), the records; null where they do not
	 * encode
	 *
	 * @param array<string, array> $paths
	 */
	protected static function seenBody(
		array $paths,
		string $counter,
	): ?string
	{
		$json = json_encode($paths === [] ? new stdClass : $paths, self::JSON_FLAGS);
		
		return is_string($json) ? self::GUARD . self::SEEN_HEAD . $counter . ',"paths":' . $json . '}' : null;
	}
	
	/**
	 * The status the request that ran a recorded file ended with, onto its
	 * record — only while the record still holds that request's context: a
	 * later hit's facts, or a record the judge took meanwhile, stay as they are.
	 * Never throws
	 */
	public static function recordStatus(
		string $dir,
		string $relative,
		array $context,
		int|false $status,
	): void
	{
		try
		{
			if(is_int($status) === false || $status < 100 || $status > 599)
			{
				return;
			}
			self::seenLocked($dir, static fn(): bool => self::seenChanged($dir, static function(array $seen) use ($relative, $context, $status): ?array
			{
				if(($seen['paths'][$relative]['context'] ?? null) !== $context)
				{
					return null;
				}
				$seen['paths'][$relative]['context']['status'] = $status;
				
				return $seen;
			}));
		}
		catch(Throwable)
		{
			// a recorder: the status is a detail, the record stands without it
		}
	}
	
	/**
	 * The stub, written or refreshed: a comment with the version, the absolute
	 * path of this file, an include guarded by is_file() — nothing else. Returns
	 * the stub's path, '' when it could not be written.
	 *
	 * $at writes it somewhere else than $dir while it still judges against
	 * $dir: the stub ovos-console left in wp-content/ovos-console/, which a
	 * site's PHP configuration may still name, runs this plugin that way
	 */
	public static function ensureStub(
		string $dir,
		?string $at = null,
	): string
	{
		$path = $at ?? $dir . DIRECTORY_SEPARATOR . self::STUB;
		$source = self::source();
		// beside the data the stub runs against __DIR__, elsewhere against the data's path: the scan holds it to the same rule
		$store = $at === null || self::spelled(dirname($at)) === self::spelled($dir) ? '__DIR__' : var_export($dir, true);
		$text = self::stubText($source, $store);
		// told apart by its whole text: another version keeps the marker and the call
		if(is_file($path) && (string)@file_get_contents($path) === $text)
		{
			return $path;
		}
		
		return self::replaceFile($path, $text) ? $path : '';
	}
	
	/**
	 * A file PHP runs (the stub, the must-use file, the uninstall's inert
	 * stub) replaced whole: $text into a temp beside it that is no `.php`
	 * (STUB_TEMP_PATTERN), checked whole and synced, then renamed over it.
	 * On any failure the old file stays and the temp goes: written in place a
	 * cut file would fail every request. $gate, where given, is handed the
	 * rename once the temp is written, and answers whether it ran: a write
	 * that must be allowed first asks only where it can be made at all. The
	 * temp goes also where $gate answers false or throws. Once renamed, the
	 * opcode cache's copy is dropped (invalidated()). Never throws, unless
	 * $gate does
	 *
	 * @param ?Closure(Closure(): bool): bool $gate
	 */
	public static function replaceFile(
		string $path,
		string $text,
		?Closure $gate = null,
	): bool
	{
		$temp = self::tempName(dirname($path) . DIRECTORY_SEPARATOR . self::stemOf(basename($path)), '.tmp');
		if($temp === '' || self::writeWhole($temp, $text, true) === false)
		{
			self::unlinked($temp);
			
			return false;
		}
		$move = static function() use ($temp, $path): bool
		{
			for($try = 1; $try <= self::RENAME_TRIES; $try++)
			{
				if(self::moved($temp, $path))
				{
					self::invalidated($path);
					
					return true;
				}
				if(self::pause($try * 1000) === false)
				{
					break;
				}
			}
			self::unlinked($temp);
			
			return false;
		};
		if($gate === null)
		{
			return $move();
		}
		try
		{
			return $gate($move) === true;
		}
		finally
		{
			// a temp the gate kept from its place, or threw over, goes
			self::unlinked($temp);
		}
	}
	
	/**
	 * The opcode cache's copy of $path dropped, so the next request compiles
	 * the file now there: with opcache.validate_timestamps off PHP would run
	 * the old stub or must-use file until it restarts. Nothing where the
	 * opcode cache is off or its API restricted. Never throws
	 */
	protected static function invalidated(
		string $path,
	): void
	{
		try
		{
			if(function_exists('opcache_invalidate'))
			{
				@opcache_invalidate($path, true);
			}
		}
		catch(Throwable)
		{
			// the cached copy goes when PHP restarts
		}
	}
	
	/** a file's name without its `.php`: what its temp is named after, so the temp never reads as PHP */
	protected static function stemOf(
		string $name,
	): string
	{
		return str_ends_with(strtolower($name), '.php') ? substr($name, 0, -4) : $name;
	}
	
	/**
	 * The temps replaceFile() left in $dir (a request that died between the
	 * write and the rename) removed once older than TEMP_AGE; how many.
	 * Never throws
	 */
	public static function dropStubTemps(
		string $dir,
	): int
	{
		$dropped = 0;
		foreach(self::listed(rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . '*.tmp') as $path)
		{
			// only past TEMP_AGE: a younger one may be a writer's between its write and its rename
			if(preg_match(self::STUB_TEMP_PATTERN, basename($path), $match) === 1 && in_array($match[1], self::STUB_STEMS, true)
				&& (int)@filemtime($path) < time() - self::TEMP_AGE)
			{
				self::unlinked($path);
				$dropped++;
			}
		}
		
		return $dropped;
	}
	
	/** this file as the stub and the mu-plugin name it, with forward slashes on every OS */
	public static function source(): string
	{
		return str_replace('\\', '/', __FILE__);
	}
	
	/**
	 * The stub's exact text: what ensureStub() writes, and what the integrity
	 * scan holds a stub against byte for byte
	 *
	 * @param string $store the PHP expression run() is given: `__DIR__`, or an exported path
	 */
	public static function stubText(
		string $source,
		string $store,
	): string
	{
		return "<?php\n"
			. "// " . sprintf('%s v%d', self::STUB_MARKER, self::STUB_VERSION) . " — the Shield before WordPress (auto_prepend_file). Written by the\n"
			. "// ovos codesafe plugin. PHP's configuration names this file: while it does, every request\n"
			. "// fails without it, so remove that line first. Judges the request against the cached\n"
			. "// ruleset only if the plugin's Prepend.php is still where it was; fails open otherwise.\n"
			. "try\n"
			. "{\n"
			. "\t\$ovosCodesafePrepend = '" . str_replace("'", "\\'", $source) . "';\n"
			. "\tif(is_file(\$ovosCodesafePrepend))\n"
			. "\t{\n"
			. "\t\t// a Prepend another path loaded first (a copied site's configuration) runs as it is, never declared twice\n"
			. "\t\tif(class_exists('Ovos\\\\Codesafe\\\\Shield\\\\Prepend', false) === false)\n"
			. "\t\t{\n"
			. "\t\t\t@include_once \$ovosCodesafePrepend;\n"
			. "\t\t}\n"
			. "\t\tif(class_exists('Ovos\\\\Codesafe\\\\Shield\\\\Prepend', false))\n"
			. "\t\t{\n"
			. "\t\t\t\\Ovos\\Codesafe\\Shield\\Prepend::run(" . $store . ");\n"
			. "\t\t}\n"
			. "\t}\n"
			. "}\n"
			. "catch(\\Throwable \$ovosCodesafeError)\n"
			. "{\n"
			. "\t// a plugin file half copied by an update: the request goes on unjudged\n"
			. "}\n"
			. "unset(\$ovosCodesafePrepend, \$ovosCodesafeError);\n";
	}
	
	/**
	 * The mu-plugin: this layer's judge before the other plugins load — where
	 * a vulnerable plugin's own file has not run yet — without the server edit
	 * the prepend needs. It includes this file only while it is there, on the
	 * PHP this plugin needs, and calls run(): an anonymous request is judged
	 * whole, a login cookie that signs no one in included, a signed-in one on
	 * the rules that refuse whoever asks, the rest left to plugins_loaded.
	 * Written only when it is not the
	 * current one, never over a file by that name it did not write; '' when
	 * it is not there (the plugins_loaded judge then stands alone). Where
	 * there is none, writing one switches that stage on: decided under the
	 * consent's lock, as the deactivation's last removal is, and not made
	 * where $stale answers true (writeConsent()). Both are asked only once
	 * the new file is written beside its place (replaceFile()), so a
	 * directory that cannot be written costs neither
	 *
	 * @param ?callable(): bool $stale
	 */
	public static function ensureMuPlugin(
		string $dir,
		string $muDir,
		?callable $stale = null,
	): string
	{
		$path = rtrim($muDir, '/\\') . DIRECTORY_SEPARATOR . self::MU_PLUGIN;
		$source = self::source();
		$text = self::muPluginText($source, var_export($dir, true));
		$there = is_file($path);
		if($there)
		{
			$existing = (string)@file_get_contents($path);
			// told apart by its whole text: another version keeps the marker and the call
			if($existing === $text)
			{
				return $path;
			}
			if(str_contains($existing, self::MU_MARKER) === false)
			{
				return '';
			}
		}
		if(is_dir($muDir) === false && @mkdir($muDir, 0755, true) === false && is_dir($muDir) === false)
		{
			return '';
		}
		$gate = null;
		if($there === false && $stale !== null)
		{
			// a request that loaded its active plugins before WordPress saved a deactivation switches nothing on
			$gate = static fn(Closure $move): bool => self::consentLocked($dir, static fn(): bool => $stale() !== true && $move());
		}
		
		return self::replaceFile($path, $text, $gate) ? $path : '';
	}
	
	/**
	 * The mu-plugin's exact text: what ensureMuPlugin() writes, and what the
	 * integrity scan holds the file against byte for byte
	 *
	 * @param string $store the exported store path run() is given
	 */
	public static function muPluginText(
		string $source,
		string $store,
	): string
	{
		return "<?php\n"
			. "/*\n"
			. " * Plugin Name: ovos codesafe Shield, early stage\n"
			. " * Description: Judges anonymous requests against the Shield's rules before the other plugins load. Kept by the ovos codesafe plugin while its Shield is on.\n"
			. " */\n"
			. "// " . sprintf('%s v%d', self::MU_MARKER, self::MU_VERSION) . " — the plugin writes it again while its Shield is on.\n"
			. "// Does nothing once the plugin's Prepend.php is gone or the PHP is older than the plugin's.\n"
			. "try\n"
			. "{\n"
			. "\t\$ovosCodesafeShield = '" . str_replace("'", "\\'", $source) . "';\n"
			. "\tif(PHP_VERSION_ID >= 80300 && is_file(\$ovosCodesafeShield))\n"
			. "\t{\n"
			. "\t\t// a Prepend another path loaded first (a copied site's stub) runs as it is, never declared twice\n"
			. "\t\tif(class_exists('Ovos\\\\Codesafe\\\\Shield\\\\Prepend', false) === false)\n"
			. "\t\t{\n"
			. "\t\t\t@include_once \$ovosCodesafeShield;\n"
			. "\t\t}\n"
			. "\t\tif(class_exists('Ovos\\\\Codesafe\\\\Shield\\\\Prepend', false))\n"
			. "\t\t{\n"
			. "\t\t\t\\Ovos\\Codesafe\\Shield\\Prepend::run(" . $store . ");\n"
			. "\t\t}\n"
			. "\t}\n"
			. "}\n"
			. "catch(\\Throwable \$ovosCodesafeError)\n"
			. "{\n"
			. "\t// a plugin file half copied by an update: the request goes on unjudged\n"
			. "}\n"
			. "unset(\$ovosCodesafeShield, \$ovosCodesafeError);\n";
	}
	
	/** the mu-plugin taken away — only one this plugin wrote, never another file by that name */
	public static function removeMuPlugin(
		string $muDir,
	): bool
	{
		$path = rtrim($muDir, '/\\') . DIRECTORY_SEPARATOR . self::MU_PLUGIN;
		if(is_file($path) === false || str_contains((string)file_get_contents($path), self::MU_MARKER) === false)
		{
			return false;
		}
		
		return @unlink($path);
	}
	
	/**
	 * A report, kept for the plugin's next request — the layer has no
	 * Sender: appended as a record to one of the queue's slots (appended()),
	 * with no wait for a lock, no read of what others queued and no file
	 * renamed or removed. A refusal's ($refusal) fills a slot up to
	 * SLOT_MAX, an observe's up to half, so a full queue gives the observes
	 * up first: codesafe's alarm reads the blocks, a request may queue
	 * several observes, and the hits keep the count of every one. Never
	 * throws
	 *
	 * @param array{0: string, 1: string, 2: array} $report
	 * @param array<string, int|string> $context the request's facts (contextOf())
	 */
	public static function queue(
		string $dir,
		array $report,
		array $context = [],
		bool $refusal = true,
	): void
	{
		try
		{
			self::enqueue($dir, [self::entryOf($report, $context)], $refusal);
		}
		catch(Throwable)
		{
			// the report is lost, never the request
		}
	}
	
	/**
	 * A refusal's reports queued in one write, each with the refused
	 * request's facts (contextOf()) and, as `userId`, the id of the user its
	 * login cookie signs in where the must-use stage proved it ($userId,
	 * judge()'s `user`), before refuse() sends it: whatever fails here costs
	 * the reports, never the refusal. Never throws
	 *
	 * @param list<array{0: string, 1: string, 2: array}> $reports
	 * @param array<string, mixed> $server
	 */
	public static function queueRefused(
		string $dir,
		array $reports,
		array $server,
		int $status,
		string $ip,
		?int $userId = null,
	): void
	{
		// a refusal that reports nothing (a rate rule past its window's first, a blocked address) costs no file at all
		if($reports === [])
		{
			return;
		}
		try
		{
			$context = self::contextOf($server, $status, $ip);
			// the id alone: nothing else of the session, neither the cookie nor the login, enters the file
			if($userId !== null && $userId > 0)
			{
				$context['userId'] = $userId;
			}
			$entries = [];
			foreach($reports as $report)
			{
				$entries[] = self::entryOf($report, $context);
			}
			self::enqueue($dir, $entries, true);
		}
		catch(Throwable)
		{
			// without its own facts a report would wear the draining request's: none is queued
		}
	}
	
	/**
	 * One report as the queue holds it
	 *
	 * @param array{0: string, 1: string, 2: array} $report
	 * @param array<string, mixed> $context
	 * @return array<string, mixed>
	 */
	protected static function entryOf(
		array $report,
		array $context,
	): array
	{
		// `us`, the microsecond, orders the reports of one second wherever each was kept (queuedAt())
		return ['kind' => $report[0], 'message' => $report[1], 'extra' => $report[2], 'context' => $context, 'at' => time(),
			'us' => (int)(microtime(true) * 1000000)];
	}
	
	/**
	 * $entries queued: appended as one record to a slot (appended()), a
	 * refusal's up to SLOT_MAX, an observe's up to half, and the queue file
	 * marked once the record is there (mark()) where it is the slot's first:
	 * a slot that held a record already had a writer before this one, whose
	 * mark comes after its record, and a drain that meets a slot another
	 * request holds marks the queue file itself (takenSlot()). A refusal's
	 * reports no slot took are counted (gaveUp())
	 *
	 * @param list<array<string, mixed>> $entries
	 */
	protected static function enqueue(
		string $dir,
		array $entries,
		bool $refusal,
	): void
	{
		$json = json_encode($entries, self::JSON_FLAGS);
		if(is_string($json) && self::appended($dir, $json, $refusal ? self::SLOT_MAX : intdiv(self::SLOT_MAX, 2), $first))
		{
			// after the record, never before: a drain clears the mark before it reads the slots (drain())
			if($first)
			{
				self::mark($dir);
			}
			
			return;
		}
		// an observe given up is the cap's own choice (SLOT_MAX); the hits count it
		if($refusal)
		{
			self::gaveUp($dir, count($entries));
		}
	}
	
	/**
	 * $count refusal reports no slot took, counted where the next drain finds
	 * them: in the store's GIVEN_UP file, else in APCu (GIVEN_UP_KEY), as
	 * where the store cannot be written. Then the queue file is marked, so
	 * the next page drains the slots that were full. Where neither can be
	 * written nothing counts them. Never throws
	 */
	protected static function gaveUp(
		string $dir,
		int $count,
	): void
	{
		try
		{
			if(self::countedInFile($dir, $count) === false)
			{
				self::countedInApcu($dir, $count);
			}
			self::mark($dir);
		}
		catch(Throwable)
		{
			// the refusal stands; its report and its count are lost
		}
	}
	
	/**
	 * $count more in the store's GIVEN_UP file, in place under its lock (a
	 * few short waits for it); false where the file cannot be opened or
	 * written, is no file of this plugin's (a link, anything but a regular
	 * file, bytes that do not start with the GUARD), or another request held
	 * the lock past those waits
	 */
	protected static function countedInFile(
		string $dir,
		int $count,
	): bool
	{
		$handle = self::opened($dir . DIRECTORY_SEPARATOR . self::GIVEN_UP, 'c+b');
		if($handle === false)
		{
			return false;
		}
		$locked = null;
		try
		{
			$locked = self::lockedNow($handle);
			// another request counts at this moment: a millisecond each, three times at most
			for($wait = 0; $locked === null && $wait < 3 && self::pause(1000); $wait++)
			{
				$locked = self::lockedNow($handle);
			}
			$was = $locked === null ? null : self::givenUpIn($handle);
			// removed by the tidy while this request waited for the lock: the count goes to APCu instead (gaveUp())
			if($was === null || (int)(@fstat($handle)['nlink'] ?? 1) === 0)
			{
				return false;
			}
			$body = self::GUARD . str_pad((string)($was + $count), self::GIVEN_UP_WIDTH);
			
			return @fseek($handle, 0) === 0 && @fwrite($handle, $body) === strlen($body) && @fflush($handle);
		}
		finally
		{
			self::released($handle, $locked === true);
		}
	}
	
	/**
	 * The count a GIVEN_UP file open in $handle holds: 0 for an empty one,
	 * or one cut inside its GUARD; null for one that is no file of this
	 * plugin's
	 *
	 * @param resource $handle
	 */
	protected static function givenUpIn(
		mixed $handle,
	): ?int
	{
		if(self::regular(@fstat($handle), strlen(self::GUARD) + self::GIVEN_UP_WIDTH) === false)
		{
			return null;
		}
		$raw = (string)@stream_get_contents($handle, -1, 0);
		// new, or cut inside its GUARD by a write that failed
		if(str_starts_with(self::GUARD, $raw))
		{
			return 0;
		}
		$count = rtrim(substr($raw, strlen(self::GUARD)));
		
		return str_starts_with($raw, self::GUARD) && preg_match('~^[0-9]+$~D', $count) === 1 ? (int)$count : null;
	}
	
	/** $count more in APCu (GIVEN_UP_KEY), where APCu runs in this SAPI; false where it does not */
	protected static function countedInApcu(
		string $dir,
		int $count,
	): bool
	{
		if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
		{
			return false;
		}
		$key = self::givenUpKey($dir);
		// apcu_inc() makes a missing key itself; the add is for an increment that failed
		if(apcu_inc($key, $count, $success) === false || $success === false)
		{
			return apcu_add($key, $count);
		}
		
		return true;
	}
	
	/** the APCu key the given-up count of the store $dir is kept under: two stores in one pool never share it */
	protected static function givenUpKey(
		string $dir,
	): string
	{
		return self::GIVEN_UP_KEY . substr(hash('sha256', $dir), 0, 24);
	}
	
	/**
	 * The given-up count APCu holds for the store $dir, taken: what was read
	 * is taken off, so a count added meanwhile stays for the next drain. 0
	 * without APCu
	 */
	protected static function takenFromApcu(
		string $dir,
	): int
	{
		if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
		{
			return 0;
		}
		$key = self::givenUpKey($dir);
		$count = apcu_fetch($key);
		if(is_int($count) === false || $count <= 0)
		{
			return 0;
		}
		apcu_dec($key, $count);
		
		return $count;
	}
	
	/**
	 * The given-up count the store's GIVEN_UP file holds, taken under its
	 * lock, asked once, and set to 0 in place; 0 while another request
	 * holds it, where it cannot be written, or for a file that is no
	 * plugin's
	 */
	protected static function takenFromFile(
		string $dir,
	): int
	{
		$handle = self::opened($dir . DIRECTORY_SEPARATOR . self::GIVEN_UP, 'r+b');
		if($handle === false)
		{
			return 0;
		}
		$locked = null;
		try
		{
			$locked = self::lockedNow($handle);
			$count = $locked === null ? null : self::givenUpIn($handle);
			if($count === null || $count === 0)
			{
				return 0;
			}
			$body = self::GUARD . str_pad('0', self::GIVEN_UP_WIDTH);
			
			// set to 0 before the count is handed on: a drain that dies after it loses the count, never hands it twice
			return @fseek($handle, 0) === 0 && @fwrite($handle, $body) === strlen($body) && @fflush($handle) ? $count : 0;
		}
		finally
		{
			self::released($handle, $locked === true);
		}
	}
	
	/** $count reports given up, handed to $report as one report of a refusal; how many reports that was, 1 or 0 */
	protected static function handedGivenUp(
		callable $report,
		int $count,
	): int
	{
		if($count <= 0)
		{
			return 0;
		}
		$report('shield_block', sprintf(self::GIVEN_UP_MESSAGE, $count), ['summary' => true, 'suppressed' => $count, 'given_up' => $count, 'layer' => 'prepend'], []);
		
		return 1;
	}
	
	/**
	 * $json, one request's entries, appended as a record ("\n" and the JSON)
	 * to the first slot that this request locks without waiting, that still
	 * has its name (tidyQueue() may have removed it since it was opened) and
	 * that holds fewer than $cap bytes, from one drawn at random, so
	 * refusals at once spread over the slots instead of each trying the ones
	 * the others hold. A slot that is new, or cut inside its GUARD, starts
	 * with the GUARD, and $first says the record is its first. A link, or a
	 * file there that is no slot (anything but a regular file, past $cap, or
	 * shorter than the GUARD with bytes that are no part of it), is
	 * passed over and left as it is (appendedTo()). Nothing another request
	 * queued is read, nothing waited for, renamed or removed: PHP's unlink()
	 * and rename() empty the realpath cache of the process or thread that
	 * runs them, and the next request it serves resolves every path again.
	 * A write cut short is cut back off,
	 * so no partial record stays. False where every slot is full, busy or
	 * cannot be written: the report is given up
	 */
	protected static function appended(
		string $dir,
		string $json,
		int $cap,
		?bool &$first = null,
	): bool
	{
		$first = false;
		$from = self::drawn(self::QUEUE_SLOTS);
		for($try = 0; $try < self::QUEUE_SLOTS; $try++)
		{
			$path = self::slotPath($dir, ($from + $try) % self::QUEUE_SLOTS);
			$state = self::appendedTo($path, $json, $cap, false, $first);
			// shorter than the GUARD: opened again, to be read as well
			if($state === 'short')
			{
				$state = self::appendedTo($path, $json, $cap, true, $first);
			}
			if($state === 'written' || $state === 'failed')
			{
				return $state === 'written';
			}
		}
		
		return false;
	}
	
	/**
	 * $json appended as a record to the slot at $path, for appended():
	 * `written`; `failed` where the write was cut short (cut back off);
	 * `passed` where another request holds the slot, it is a link, no
	 * regular file, $cap long or longer, removed since it was opened, or
	 * its bytes are no part of the GUARD; `short` where it is shorter than
	 * the GUARD but not empty and $read is false. The slot is opened to
	 * append alone, so no byte of it can be read: a virus scanner that scans
	 * a changed file each time it is opened to be read (Windows Defender)
	 * keeps every refusal of a burst waiting on its open, and every refusal
	 * after a drain that emptied the slots. Only a slot shorter than the
	 * GUARD is read ($read): cut inside its GUARD by a writer that died, or
	 * another's short file, told apart by their bytes; an empty one is new,
	 * and one of the GUARD's length or longer is taken for a slot unread (a
	 * drain leaves the GUARD alone), while a drain reads and cuts only a
	 * file that starts with the GUARD
	 */
	protected static function appendedTo(
		string $path,
		string $json,
		int $cap,
		bool $read,
		?bool &$first,
	): string
	{
		$first = false;
		// appending: on a store that cannot lock, two writers never write over each other
		$handle = self::opened($path, $read ? 'a+b' : 'ab');
		if($handle === false)
		{
			return 'passed';
		}
		$locked = null;
		try
		{
			$locked = self::lockedNow($handle);
			$stat = $locked === null ? false : @fstat($handle);
			// another request writes or drains it, it is no regular file, it is full, or it was removed since it was opened (tidyQueue())
			if(self::regular($stat, $cap - 1) === false || (int)$stat['nlink'] === 0)
			{
				return 'passed';
			}
			$size = (int)$stat['size'];
			if($size > 0 && $size < strlen(self::GUARD) && $read === false)
			{
				return 'short';
			}
			// the slot's start: the GUARD, a part of it a writer that died left, or nothing yet; any other bytes are another's file
			$head = match(true)
			{
				$size === 0 => '',
				$read => (string)@stream_get_contents($handle, strlen(self::GUARD), 0),
				default => self::GUARD,
			};
			if(str_starts_with(self::GUARD, $head) === false)
			{
				return 'passed';
			}
			$first = $size <= strlen(self::GUARD);
			$record = "\n" . $json;
			// new, or cut inside its GUARD by a writer that died: the GUARD first, so the file prints nothing
			if($head !== self::GUARD)
			{
				$size = 0;
				$record = self::GUARD . $record;
				if(@ftruncate($handle, 0) === false)
				{
					$first = false;
					
					return 'passed';
				}
			}
			if(@fwrite($handle, $record) === strlen($record) && @fflush($handle))
			{
				return 'written';
			}
			// a full disk: the part that went in goes again, never a partial record left for the drain
			@ftruncate($handle, $size);
			$first = false;
			
			return 'failed';
		}
		finally
		{
			self::released($handle, $locked === true);
		}
	}
	
	/**
	 * The queue file set to QUEUE_WAITING in place where it says nothing
	 * waits (QUEUE_IDLE, an older version's QUEUE_IDLE_OLDER, not there yet,
	 * or cut short), after a record went into a slot; one that says reports
	 * wait already costs one lstat(), no lock and no write, and the look for
	 * a link before the open reads that lstat() from PHP's stat cache. While
	 * another request holds its lock it is left
	 * as it is: a drain holds it to clear it before it reads the slots, so it
	 * reads this record too, and a writer holds it to mark it. Anything
	 * longer is an earlier version's queue, which says already that reports
	 * wait. A link, or a short file there whose bytes are no part of
	 * QUEUE_IDLE, is another's, left as it is. Never throws
	 */
	protected static function mark(
		string $dir,
	): void
	{
		try
		{
			$path = $dir . DIRECTORY_SEPARATOR . self::QUEUE;
			// the size on disk: a drain sets the file idle before it reads the slots, so the record written before this look is
			// read by that drain; clearstatcache() without a path keeps the realpath cache
			clearstatcache();
			// lstat(), not stat(): opened()'s is_link() is then answered from PHP's stat cache, with no second look at the name
			$stat = function_exists('lstat') ? @lstat($path) : false;
			if(is_array($stat) && (int)$stat['size'] > strlen(self::QUEUE_IDLE))
			{
				return;
			}
			$handle = self::opened($path, 'c+b');
			if($handle === false)
			{
				return;
			}
			$locked = null;
			try
			{
				$locked = self::lockedNow($handle);
				$stat = $locked === null ? false : @fstat($handle);
				// no longer than QUEUE_IDLE, so read to that length: reading to the end would ask the file's size once more
				if(self::regular($stat, strlen(self::QUEUE_IDLE))
					&& str_starts_with(self::QUEUE_IDLE, (string)@stream_get_contents($handle, strlen(self::QUEUE_IDLE), 0)))
				{
					// at the start: QUEUE_IDLE's bytes, then the one byte that marks it
					@fseek($handle, 0);
					@fwrite($handle, self::QUEUE_WAITING);
					@fflush($handle);
				}
			}
			finally
			{
				self::released($handle, $locked === true);
			}
		}
		catch(Throwable)
		{
			// the records wait for the next writer's mark, or tidyQueue()'s
		}
	}
	
	/**
	 * $handle's exclusive lock, asked once: true when taken; null while
	 * another holds it; false where this store cannot lock (no flock(), or
	 * one that fails with nobody holding it, as on some network file
	 * systems), and the caller goes on without
	 *
	 * @param resource $handle
	 */
	protected static function lockedNow(
		mixed $handle,
	): ?bool
	{
		if(function_exists('flock') === false)
		{
			return false;
		}
		if(@flock($handle, LOCK_EX | LOCK_NB, $held))
		{
			return true;
		}
		
		return $held === 1 ? null : false;
	}
	
	/** a handle's lock let go where this request took it ($locked), then the handle closed; never throws */
	protected static function released(
		mixed $handle,
		bool $locked,
	): void
	{
		try
		{
			if($locked && function_exists('flock'))
			{
				@flock($handle, LOCK_UN);
			}
		}
		catch(Throwable)
		{
			// closed below all the same
		}
		self::close($handle);
	}
	
	/** one of $count at random; the first where no random number can be had */
	protected static function drawn(
		int $count,
	): int
	{
		try
		{
			return random_int(0, $count - 1);
		}
		catch(Throwable)
		{
			return 0;
		}
	}
	
	/** the path of slot $slot (QUEUE_PART) in $dir */
	protected static function slotPath(
		string $dir,
		int $slot,
	): string
	{
		return sprintf('%s%s%s%02d.php', $dir, DIRECTORY_SEPARATOR, self::QUEUE_PART, $slot);
	}
	
	/**
	 * The paths of the queue's slots in $dir (QUEUE_PART_PATTERN), by name;
	 * null where the directory cannot be read. $also names which of the
	 * queue's other files (QUEUE_CLAIM, GIVEN_UP) the same listing met
	 *
	 * @param list<string> $also
	 * @return ?list<string>
	 */
	protected static function parts(
		string $dir,
		?array &$also = null,
	): ?array
	{
		$also = [];
		try
		{
			$handle = function_exists('opendir') ? @opendir($dir) : false;
			if($handle === false)
			{
				return null;
			}
			$found = [];
			try
			{
				while(is_string($name = readdir($handle)))
				{
					if(preg_match(self::QUEUE_PART_PATTERN, $name) === 1)
					{
						$found[] = $name;
					}
					elseif($name === self::QUEUE_CLAIM || $name === self::GIVEN_UP)
					{
						$also[] = $name;
					}
				}
			}
			finally
			{
				closedir($handle);
			}
			sort($found);
			
			return array_map(static fn(string $name): string => $dir . DIRECTORY_SEPARATOR . $name, $found);
		}
		catch(Throwable)
		{
			return null;
		}
	}
	
	/**
	 * The queue's entries as a file holds them, each an array; [] for none
	 *
	 * @return list<array<string, mixed>>
	 */
	protected static function queued(
		string $path,
	): array
	{
		$queued = self::read($path);
		
		return is_array($queued) ? array_values(array_filter($queued, 'is_array')) : [];
	}
	
	/**
	 * $work run under the exclusive lock on the lock file $name in $dir, its
	 * answer: the queue's QUEUE_LOCK, unless another is named, as the
	 * consent's CONSENT_LOCK (consentLocked()). Null when another process
	 * held the lock past $waitMs (0: asked once): the caller goes on
	 * without. Where the store cannot lock at all (the lock file cannot be
	 * opened or is no lock of this plugin's, or flock() fails with no one
	 * holding it, as on some network file systems) $work runs without the
	 * lock, at once, unless $unlocked is false: then nothing runs and the
	 * answer is null. $ours says whether the lock file opened is this
	 * plugin's. The drain and tidyQueue() run in here
	 *
	 * @template T
	 * @param callable(): T $work
	 * @return ?T
	 */
	protected static function lockedQueue(
		string $dir,
		callable $work,
		int $waitMs,
		string $name = self::QUEUE_LOCK,
		bool $unlocked = true,
		?bool &$ours = null,
	): mixed
	{
		$lock = $dir . DIRECTORY_SEPARATOR . $name;
		$handle = self::lockHandle($lock);
		$ours = $handle !== false;
		// a lock file that cannot be opened, or no flock(): a lock that never comes, so the work runs without it where it may
		if($handle === false || function_exists('flock') === false)
		{
			try
			{
				return $unlocked ? $work() : null;
			}
			finally
			{
				self::close($handle);
			}
		}
		try
		{
			$deadline = microtime(true) + $waitMs / 1000;
			$locked = true;
			// asked without blocking, so the wait has its bound
			while(flock($handle, LOCK_EX | LOCK_NB, $held) === false)
			{
				// a lock that fails with no one holding it never comes: waiting would cost every refusal $waitMs and its report
				if($held !== 1)
				{
					if($unlocked === false)
					{
						return null;
					}
					$locked = false;
					
					break;
				}
				// without a pause the lock is asked once
				if(microtime(true) >= $deadline || self::pause(2000) === false)
				{
					return null;
				}
			}
			try
			{
				return $work();
			}
			finally
			{
				if($locked)
				{
					@flock($handle, LOCK_UN);
				}
			}
		}
		finally
		{
			self::close($handle);
		}
	}
	
	/**
	 * The lock file $lock (the queue's, the seen list's or the consent's),
	 * open, made where it is not there; false where it cannot be opened, and
	 * where what is there is no lock of this plugin's: a link, anything but a
	 * regular file, or one past LOCK_FILE_MAX. One another user made (PHP
	 * under a second account, a CLI run) still locks read-only. One look at
	 * the name tells all three: lstat(), whose answer opened()'s is_link()
	 * reads from PHP's stat cache
	 *
	 * @return resource|false
	 */
	protected static function lockHandle(
		string $lock,
	): mixed
	{
		try
		{
			if(function_exists('fopen') === false)
			{
				return false;
			}
			clearstatcache();
			$stat = function_exists('lstat') ? @lstat($lock) : false;
			if(is_array($stat) && self::regular($stat, self::LOCK_FILE_MAX) === false)
			{
				return false;
			}
			$handle = self::opened($lock, 'c');
			$handle = $handle === false ? self::opened($lock, 'r') : $handle;
			// where lstat() found nothing (a lock made now) or is missing, the open file is looked at instead
			if($handle !== false && is_array($stat) === false && self::regular(@fstat($handle), self::LOCK_FILE_MAX) === false)
			{
				self::close($handle);
				
				return false;
			}
			
			return $handle;
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/** a handle closed where there is one; never throws */
	protected static function close(
		mixed $handle,
	): void
	{
		try
		{
			if($handle !== false && $handle !== null && function_exists('fclose'))
			{
				@fclose($handle);
			}
		}
		catch(Throwable)
		{
			// the handle goes with the request
		}
	}
	
	/** a pause of $micro microseconds; false where usleep() is missing or failed, and the caller does not wait */
	protected static function pause(
		int $micro,
	): bool
	{
		try
		{
			if(function_exists('usleep') === false)
			{
				return false;
			}
			usleep($micro);
			
			return true;
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/** rename(); false where it is missing or failed */
	protected static function moved(
		string $from,
		string $to,
	): bool
	{
		try
		{
			return function_exists('rename') && @rename($from, $to);
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/**
	 * The files glob() lists for $pattern; [] where it is missing or failed
	 *
	 * @return list<string>
	 */
	protected static function listed(
		string $pattern,
	): array
	{
		try
		{
			return function_exists('glob') ? (glob($pattern) ?: []) : [];
		}
		catch(Throwable)
		{
			return [];
		}
	}
	
	/** $path with 16 random hex and $suffix: a temp file beside it; '' where no random bytes can be had */
	protected static function tempName(
		string $path,
		string $suffix,
	): string
	{
		try
		{
			return $path . '.' . bin2hex(random_bytes(8)) . $suffix;
		}
		catch(Throwable)
		{
			return '';
		}
	}
	
	/** a ruleset name drawn at random (RULES_PATTERN); where no random bytes can be had, one from the clock and the process */
	protected static function newRulesetName(): string
	{
		try
		{
			return 'shield-' . bin2hex(random_bytes(12)) . '.json';
		}
		catch(Throwable)
		{
			return 'shield-' . substr(md5(uniqid('', true) . microtime()), 0, 24) . '.json';
		}
	}
	
	/**
	 * The claim of an adapter older than this file, which sends one report:
	 * the first stashed, or null. The others stay in the stash for settle()
	 * to queue at shutdown, so none is lost while an upgrade has copied this
	 * file and not yet the adapter
	 *
	 * @return ?array{0: string, 1: string, 2: array}
	 */
	public static function claim(): ?array
	{
		$reports = self::claimAll();
		if($reports === [])
		{
			return null;
		}
		$first = array_shift($reports);
		if($reports !== [])
		{
			$GLOBALS[self::STASH]['reports'] = $reports;
			$GLOBALS[self::STASH]['claimed'] = false;
		}
		
		return $first;
	}
	
	/**
	 * The adapter's claim on this request's verdict: the stashed reports,
	 * once, and the stash marked claimed so settle() leaves it alone. None
	 * when this layer did not judge, had nothing to report, or was claimed
	 * already
	 *
	 * @return list<array{0: string, 1: string, 2: array}>
	 */
	public static function claimAll(): array
	{
		$stash = $GLOBALS[self::STASH] ?? null;
		if(is_array($stash) === false || ($stash['claimed'] ?? false) === true)
		{
			return [];
		}
		$GLOBALS[self::STASH]['claimed'] = true;
		$claimed = [];
		foreach(is_array($stash['reports'] ?? null) ? $stash['reports'] : [] as $report)
		{
			if(is_array($report) && is_string($report[0] ?? null) && is_string($report[1] ?? null))
			{
				$claimed[] = [$report[0], $report[1], is_array($report[2] ?? null) ? $report[2] : []];
			}
		}
		
		return $claimed;
	}
	
	/**
	 * Shutdown's half: a stash nobody claimed — WordPress never loaded for the
	 * request, so no adapter ran — goes to the queue for the site's next
	 * request, each report with this request's facts and the status it ended
	 * with. True when a report was queued
	 *
	 * @param ?array<string, mixed> $server the request, $_SERVER by default
	 * @param ?int $status the response status, PHP's own by default
	 * @param ?string $ip the visitor's address (clientIp()), REMOTE_ADDR by default
	 */
	public static function settle(
		string $dir,
		?array $server = null,
		?int $status = null,
		?string $ip = null,
	): bool
	{
		// a shutdown function never throws: a throw here would stop the ones after it
		try
		{
			$reports = self::claimAll();
			if($reports === [])
			{
				return false;
			}
			if($status === null)
			{
				$code = http_response_code();
				$status = is_int($code) ? $code : null;
			}
			foreach($reports as $report)
			{
				self::queue($dir, $report, self::contextOf($server ?? $_SERVER, $status, $ip), false);
			}
			
			return true;
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/**
	 * Shutdown's half for a report no stash carries (the guard's observe):
	 * queued with this request's facts and the status it ended with. Never
	 * throws
	 *
	 * @param array{0: string, 1: string, 2: array} $report
	 */
	protected static function queueAtEnd(
		string $dir,
		array $report,
		string $ip,
	): void
	{
		try
		{
			$code = http_response_code();
			self::queue($dir, $report, self::contextOf($_SERVER, is_int($code) ? $code : null, $ip), false);
		}
		catch(Throwable)
		{
			// the report is lost, never the request
		}
	}
	
	/**
	 * The refused request's own facts for its row — the plugin reports a
	 * queued verdict from a LATER request, whose URI, address and user agent
	 * are somebody else's; the console's offender score follows the ip. The
	 * uri and referer are scrubbed HERE, before the file holds them (scrubUri(),
	 * M13) — the adapter scrubs them again with the Redactor on the drain;
	 * the rest is raw (no WordPress to sanitize with) but the browser's Fetch
	 * Metadata, kept as tokens under `headers` (fetchHeaders())
	 *
	 * @param array<string, mixed> $server
	 * @param ?string $ip the visitor's address (clientIp()), REMOTE_ADDR by default
	 * @return array<string, int|string|array<string, string>>
	 */
	public static function contextOf(
		array $server,
		?int $status,
		?string $ip = null,
	): array
	{
		// capped: every hit rewrites the file that holds them
		$context = [
			'uri' => self::capped(self::scrubUri(trim((string)($server['REQUEST_URI'] ?? ''))), self::CONTEXT_URI_MAX),
			'method' => self::capped(trim((string)($server['REQUEST_METHOD'] ?? '')), self::CONTEXT_FIELD_MAX),
			'ip' => self::capped(trim($ip ?? (string)($server['REMOTE_ADDR'] ?? '')), self::CONTEXT_FIELD_MAX),
			'ua' => self::capped(trim((string)($server['HTTP_USER_AGENT'] ?? '')), self::CONTEXT_FIELD_MAX),
			'referer' => self::capped(self::scrubUri(trim((string)($server['HTTP_REFERER'] ?? ''))), self::CONTEXT_FIELD_MAX),
			'host' => self::capped(trim((string)($server['HTTP_HOST'] ?? '')), self::CONTEXT_FIELD_MAX),
			'at' => time(),
		];
		if($status !== null && $status >= 100 && $status <= 599)
		{
			$context['status'] = $status;
		}
		$headers = self::fetchHeaders($server);
		if($headers !== [])
		{
			$context['headers'] = $headers;
		}
		
		return $context;
	}
	
	/**
	 * FETCH_HEADERS out of a $_SERVER-shaped array, each value a token
	 * (fetchToken()); a header without a token is left out
	 *
	 * @param array<mixed> $server
	 * @return array<string, string>
	 */
	public static function fetchHeaders(
		array $server,
	): array
	{
		$headers = [];
		foreach(self::FETCH_HEADERS as $name)
		{
			$value = $server['HTTP_' . strtoupper(str_replace('-', '_', $name))] ?? null;
			$token = is_scalar($value) ? self::fetchToken((string)$value) : '';
			if($token !== '')
			{
				$headers[$name] = $token;
			}
		}
		
		return $headers;
	}
	
	/** a Fetch Metadata value as it is kept: lowercase, nothing but `[a-z0-9?-]`, FETCH_VALUE_MAX characters; '' for none */
	public static function fetchToken(
		string $value,
	): string
	{
		return substr((string)preg_replace('~[^a-z0-9?-]~', '', strtolower($value)), 0, self::FETCH_VALUE_MAX);
	}
	
	/** a value cut to $max bytes, never inside a UTF-8 character: the files are JSON, and a broken one fails the write */
	protected static function capped(
		string $value,
		int $max,
	): string
	{
		if(strlen($value) <= $max)
		{
			return $value;
		}
		
		// a character's lead byte and what is left of it at the cut go with it
		return (string)preg_replace('~[\xC0-\xFF][\x80-\xBF]*$~D', '', substr($value, 0, $max));
	}
	
	/**
	 * The plugin's half: the queued reports through the Sender, the oldest
	 * first — all of them, or about $limit where it is above 0: the slot
	 * that reaches it keeps its records past it, the slots after it are not
	 * opened, and the queue file is marked for the next drain. Returns how
	 * many were handed on. The report's fourth argument is the refused
	 * request's own facts (contextOf()) — the Sender's row for a report it
	 * sends from a later request must not wear that request's. A request
	 * with nothing to drain pays one stat, the queue file's size. Under the
	 * queue's lock, asked once (another drain holds it: nothing is drained
	 * this time, nothing lost, nothing waited for), the queue file is read
	 * and set to QUEUE_IDLE in place, then each slot is read and emptied in
	 * place under its own lock, so no record is handed on twice; a slot
	 * another request holds is left, and its writer marks the queue file
	 * after. Records leave their slot before they are handed on, so a drain
	 * that dies between loses them and never sends them twice; a record a
	 * writer left cut is dropped. Nothing is renamed or removed, so the page
	 * that drains keeps PHP's realpath cache. Where $every is above 0, a
	 * drain that took the lock less than $every seconds ago (the lock file's
	 * time, which each drain sets) leaves the reports for a later page; a
	 * time ahead of the clock (a clock set back, a store on a server whose
	 * clock is ahead) is no drain's and is set again. Where the store cannot
	 * lock, nothing is drained unless $unlocked allows it: two drains at once
	 * could hand on the same records. The queue file as 1.0.3 or an earlier
	 * build left it idle (QUEUE_IDLE_OLDER) is drained like one that says
	 * reports wait: after an update, or a version rolled back to and forward
	 * again, the first page reads every slot, an earlier build's past
	 * QUEUE_SLOTS too, and the queue an earlier build's drainer claimed
	 * (QUEUE_CLAIM), which is emptied in place. The refusal reports given up
	 * (gaveUp()) go first, as one report: APCu's count on every page, at no
	 * file call, the GIVEN_UP file's with the slots
	 *
	 * @param callable(string $kind, string $message, array $extra, array $context): mixed $report
	 */
	public static function drain(
		string $dir,
		callable $report,
		int $limit = 0,
		int $every = 0,
		bool $unlocked = true,
	): int
	{
		$path = $dir . DIRECTORY_SEPARATOR . self::QUEUE;
		// a store that could not be written counts in APCu alone, and no mark tells of it: asked on every page
		$handed = self::handedGivenUp($report, self::takenFromApcu($dir));
		// the size on disk, never one this process noted before; clearstatcache() without a path keeps the realpath cache
		clearstatcache();
		$size = @filesize($path);
		if($size === false || $size === strlen(self::QUEUE_IDLE))
		{
			return $handed;
		}
		$lock = $dir . DIRECTORY_SEPARATOR . self::QUEUE_LOCK;
		$last = (int)@filemtime($lock);
		$now = time();
		if($every > 0 && $last <= $now && $last > $now - $every)
		{
			return $handed;
		}
		self::lockedQueue($dir, static function() use ($dir, $path, $limit, $report, $lock, &$handed, &$ours): bool
		{
			// this drain's time, which the next one's $every counts from; never on a file that is no lock of this plugin's
			if($ours)
			{
				@touch($lock);
			}
			// the queue file first, the slots after: a record written once this has cleared it marks it again (enqueue())
			$queued = self::takenQueue($path);
			$left = false;
			// a directory that cannot be listed still holds this build's slots
			$slots = self::parts($dir, $also) ?? array_map(static fn(int $slot): string => self::slotPath($dir, $slot), range(0, self::QUEUE_SLOTS - 1));
			// the queue an earlier build's drainer claimed, emptied in place: tidyQueue() removes it where no visitor waits
			if(in_array(self::QUEUE_CLAIM, $also, true))
			{
				$queued = [...$queued, ...self::takenQueue($dir . DIRECTORY_SEPARATOR . self::QUEUE_CLAIM)];
			}
			// the count first: the reports after it may meet the Sender's budget
			$handed += in_array(self::GIVEN_UP, $also, true) ? self::handedGivenUp($report, self::takenFromFile($dir)) : 0;
			foreach($slots as $slot)
			{
				if($limit > 0 && count($queued) >= $limit)
				{
					$left = true;
					
					break;
				}
				$taken = self::takenSlot($slot, $limit > 0 ? $limit - count($queued) : 0);
				$queued = [...$queued, ...$taken['entries']];
				$left = $left || $taken['left'];
			}
			if($left)
			{
				self::mark($dir);
			}
			// the oldest first, wherever each was kept; a sort that keeps the order of equals
			usort($queued, static fn(array $one, array $two): int => self::queuedAt($one) <=> self::queuedAt($two));
			foreach($queued as $entry)
			{
				if(is_string($entry['kind'] ?? null) && is_string($entry['message'] ?? null))
				{
					$extra = is_array($entry['extra'] ?? null) ? $entry['extra'] : [];
					$extra['layer'] = 'prepend';
					$report($entry['kind'], $entry['message'], $extra, is_array($entry['context'] ?? null) ? $entry['context'] : []);
					$handed++;
				}
			}
			
			return true;
		}, 0, self::QUEUE_LOCK, $unlocked, $ours);
		
		return $handed;
	}
	
	/**
	 * What the queue file holds — an earlier version's queued entries, or
	 * none — taken under its lock, asked once, and the file set to
	 * QUEUE_IDLE in place. While another request holds the lock, or where
	 * the file cannot be set, nothing is taken and the file stays as it is:
	 * 1.0.3 writes its queue under the same lock
	 *
	 * @return list<array<string, mixed>>
	 */
	protected static function takenQueue(
		string $path,
	): array
	{
		try
		{
			$handle = self::opened($path, 'r+b');
			if($handle === false)
			{
				return [];
			}
			$locked = null;
			try
			{
				$locked = self::lockedNow($handle);
				if($locked === null || self::regular(@fstat($handle), self::STORE_READ_MAX) === false)
				{
					return [];
				}
				$raw = (string)@stream_get_contents($handle, -1, 0);
				// this plugin's queue file starts with the GUARD, or with a part of it where a write was cut; another's is left as it is
				if(str_starts_with($raw, self::GUARD) === false && str_starts_with(self::GUARD, $raw) === false)
				{
					return [];
				}
				$decoded = json_decode(str_starts_with($raw, self::GUARD) ? substr($raw, strlen(self::GUARD)) : $raw, true);
				// QUEUE_WAITING loses its last byte; an earlier version's list, or a file cut short, is written over
				$idle = str_starts_with($raw, self::QUEUE_IDLE) ? @ftruncate($handle, strlen(self::QUEUE_IDLE))
					: @ftruncate($handle, 0) && @fseek($handle, 0) === 0 && @fwrite($handle, self::QUEUE_IDLE) === strlen(self::QUEUE_IDLE);
				@fflush($handle);
				
				// entries the file still holds would be handed on again by the next drain
				return $idle && is_array($decoded) ? array_values(array_filter($decoded, 'is_array')) : [];
			}
			finally
			{
				self::released($handle, $locked === true);
			}
		}
		catch(Throwable)
		{
			return [];
		}
	}
	
	/**
	 * The entries a slot holds, taken under its lock, asked once, and the
	 * slot emptied to its GUARD in place before any is handed on. With $max
	 * above 0 the records past the one that reaches $max entries go back
	 * into the slot (`left`); where they cannot, they are taken too rather
	 * than lost. A record that does not decode — cut by a writer that died —
	 * is dropped. Nothing while another request holds the slot, or where it
	 * cannot be emptied: its records wait for a later drain, and `left` has
	 * the queue file marked for it. A link, or a file there that is no slot
	 * (anything but a regular file, past STORE_READ_MAX, bytes that do not
	 * start with the GUARD), is never read whole nor cut: left as it is
	 *
	 * @return array{entries: list<array<string, mixed>>, left: bool}
	 */
	protected static function takenSlot(
		string $path,
		int $max,
	): array
	{
		$none = ['entries' => [], 'left' => false];
		$waits = ['entries' => [], 'left' => true];
		try
		{
			$handle = self::opened($path, 'r+b');
			if($handle === false)
			{
				return $none;
			}
			$locked = null;
			try
			{
				$locked = self::lockedNow($handle);
				// its writer marks the queue file only for a slot's first record: the records of a slot left here are marked by the drain
				if($locked === null)
				{
					return $waits;
				}
				if(self::regular(@fstat($handle), self::STORE_READ_MAX) === false)
				{
					return $none;
				}
				$raw = (string)@stream_get_contents($handle, -1, 0);
				// nothing but the GUARD, a part of it a writer finishes, or another's bytes
				if(str_starts_with($raw, self::GUARD) === false || $raw === self::GUARD)
				{
					return $none;
				}
				$entries = [];
				$rest = [];
				foreach(explode("\n", substr($raw, strlen(self::GUARD))) as $line)
				{
					$record = $line === '' ? null : json_decode($line, true);
					// an empty line, or a record cut short: never handed on
					if(is_array($record) === false || array_is_list($record) === false)
					{
						continue;
					}
					if($max > 0 && count($entries) >= $max)
					{
						$rest[] = $line;
						
						continue;
					}
					$entries = [...$entries, ...array_values(array_filter($record, 'is_array'))];
				}
				// emptied before anything is handed on: a drain that dies after this line loses the records, never sends them twice;
				// a slot that cannot be emptied keeps the queue file marked
				if(@ftruncate($handle, strlen(self::GUARD)) === false || @fseek($handle, 0, SEEK_END) !== 0)
				{
					return $waits;
				}
				$back = "\n" . implode("\n", $rest);
				if($rest !== [] && @fwrite($handle, $back) !== strlen($back))
				{
					@ftruncate($handle, strlen(self::GUARD));
					foreach($rest as $line)
					{
						$entries = [...$entries, ...array_values(array_filter((array)json_decode($line, true), 'is_array'))];
					}
					$rest = [];
				}
				@fflush($handle);
				
				return ['entries' => $entries, 'left' => $rest !== []];
			}
			finally
			{
				self::released($handle, $locked === true);
			}
		}
		catch(Throwable)
		{
			return $none;
		}
	}
	
	/**
	 * The queue's files that only a removal clears, removed where no visitor
	 * waits for the page (Adapter::tick() in WP-Cron or wp-admin, and the
	 * deactivation), since unlink() empties the realpath cache: the claim an
	 * earlier build's drainer left (QUEUE_CLAIM), once what it holds is in a
	 * slot; every empty slot past QUEUE_SLOTS (an earlier build's); and with
	 * $all, in WP-Cron and at the deactivation, every empty one and the
	 * GIVEN_UP file once its count is handed on. An empty slot of the
	 * QUEUE_SLOTS stays otherwise: a writer would make it again, and the
	 * next removal empty a realpath cache again. Each goes under its own
	 * lock, and a writer that opened it before sees it nameless once it has
	 * the lock and takes another (appended()). Where a slot still holds
	 * records the queue file is marked, so the records of a writer that died
	 * before its mark() are drained too. Under the drain's lock, asked once.
	 * How many files went. Never throws
	 */
	public static function tidyQueue(
		string $dir,
		bool $all = false,
	): int
	{
		try
		{
			$claim = $dir . DIRECTORY_SEPARATOR . self::QUEUE_CLAIM;
			$also = [];
			$slots = self::parts($dir, $also) ?? [];
			$givenUp = in_array(self::GIVEN_UP, $also, true) ? $dir . DIRECTORY_SEPARATOR . self::GIVEN_UP : '';
			// nothing of the queue's to look at: not even the lock is asked
			if($slots === [] && is_file($claim) === false && $givenUp === '')
			{
				return 0;
			}
			
			return (int)self::lockedQueue($dir, static function() use ($dir, $claim, $slots, $all, $givenUp): int
			{
				$removed = 0;
				$waiting = false;
				if(is_file($claim))
				{
					$entries = self::queued($claim);
					$json = json_encode($entries, self::JSON_FLAGS);
					// kept where its entries found no slot: the next tidy tries again
					if($entries === [] || (is_string($json) && self::appended($dir, $json, PHP_INT_MAX)))
					{
						$waiting = $entries !== [];
						$removed += @unlink($claim) ? 1 : 0;
					}
				}
				foreach($slots as $path)
				{
					$beyond = (int)substr(basename($path), strlen(self::QUEUE_PART), 2) >= self::QUEUE_SLOTS;
					$state = self::tidiedSlot($path, $all || $beyond);
					$removed += $state === 'removed' ? 1 : 0;
					$waiting = $waiting || $state === 'waiting';
				}
				if($givenUp !== '')
				{
					$state = self::tidiedGivenUp($givenUp, $all);
					$removed += $state === 'removed' ? 1 : 0;
					$waiting = $waiting || $state === 'waiting';
				}
				if($waiting)
				{
					self::mark($dir);
				}
				
				return $removed;
			}, 0);
		}
		catch(Throwable)
		{
			return 0;
		}
	}
	
	/**
	 * One slot, for tidyQueue(): `removed` under its lock where it holds no
	 * record and $now says so; `waiting` where it holds more than its GUARD;
	 * `kept` otherwise, while another request holds it, where the store
	 * cannot lock (a writer may be at work in it), and for a file there that
	 * is no slot (a link, anything but a regular file, bytes that do not
	 * start with the GUARD), which is left as it is
	 */
	protected static function tidiedSlot(
		string $path,
		bool $now,
	): string
	{
		$handle = self::opened($path, 'r+b');
		if($handle === false)
		{
			return 'kept';
		}
		$locked = null;
		try
		{
			$locked = self::lockedNow($handle);
			$stat = $locked === null ? false : @fstat($handle);
			if(self::regular($stat, self::STORE_READ_MAX) === false)
			{
				return 'kept';
			}
			$head = (string)@stream_get_contents($handle, strlen(self::GUARD), 0);
			if((int)$stat['size'] > strlen(self::GUARD))
			{
				return $head === self::GUARD ? 'waiting' : 'kept';
			}
			
			// removed while its lock is held: a writer that opened it before finds it nameless once it has the lock
			return $now && $locked && str_starts_with(self::GUARD, $head) && @unlink($path) ? 'removed' : 'kept';
		}
		finally
		{
			self::released($handle, $locked === true);
		}
	}
	
	/**
	 * The GIVEN_UP file, for tidyQueue(): `waiting` while it holds a count,
	 * which the next drain hands on; `removed` under its lock where it holds
	 * none and $now says so; `kept` otherwise, while another request holds
	 * it, and for a file there that is no plugin's
	 */
	protected static function tidiedGivenUp(
		string $path,
		bool $now,
	): string
	{
		$handle = self::opened($path, 'r+b');
		if($handle === false)
		{
			return 'kept';
		}
		$locked = null;
		try
		{
			$locked = self::lockedNow($handle);
			$count = $locked === null ? null : self::givenUpIn($handle);
			if($count === null)
			{
				return 'kept';
			}
			if($count > 0)
			{
				return 'waiting';
			}
			
			// removed while its lock is held: a request that opened it before counts in APCu once it has the lock (countedInFile())
			return $now && $locked && @unlink($path) ? 'removed' : 'kept';
		}
		finally
		{
			self::released($handle, $locked === true);
		}
	}
	
	/** when a queued entry was queued, in microseconds: its `us`, else its second's start (an older version's entry) */
	protected static function queuedAt(
		array $entry,
	): int
	{
		return isset($entry['us']) ? (int)$entry['us'] : (int)($entry['at'] ?? 0) * 1000000;
	}
	
	/**
	 * What the settings page says about this layer, off PHP's own ini value:
	 * `active` when the directive names the stub, `other` when it names
	 * something else (a host's or another plugin's prepend — this one never
	 * chains), `legacy` when it names an older stub that runs this plugin all
	 * the same — this directory's STUB_OLD, or the one ovos-console left
	 * ($legacy) — `inactive` when there is none. `named` is the stub the
	 * directive names, '' for none of this plugin's
	 *
	 * @return array{state: string, ini: string, stub: string, named: string}
	 */
	public static function status(
		string $dir,
		?string $ini = null,
		?string $legacy = null,
	): array
	{
		$ini ??= (string)ini_get('auto_prepend_file');
		$ini = trim($ini);
		$stub = $dir . DIRECTORY_SEPARATOR . self::STUB;
		$named = '';
		if($ini === '' || strtolower($ini) === 'none')
		{
			$state = 'inactive';
		}
		elseif(self::spelled($ini) === self::spelled($stub))
		{
			$state = 'active';
			$named = $stub;
		}
		else
		{
			$state = 'other';
			foreach([$dir . DIRECTORY_SEPARATOR . self::STUB_OLD, $legacy] as $old)
			{
				if($old !== null && self::spelled($ini) === self::spelled($old))
				{
					$state = 'legacy';
					$named = $old;
					
					break;
				}
			}
		}
		
		return ['state' => $state, 'ini' => $ini, 'stub' => $stub, 'named' => $named];
	}
	
	/**
	 * The older stubs tended, the plugin's half after ensureStub(): the one
	 * PHP's configuration names (status() `legacy`) is kept current, and so
	 * is this directory's STUB_OLD whenever it is there and carries the
	 * stub's marker, named by this request's configuration or not — another
	 * directory's php.ini or .user.ini may still name it. Neither is ever
	 * removed here: PHP fails every request whose prepend file is gone, and
	 * only the uninstall, which knows which one is named, takes it away.
	 * `kept` when one was tended, '' when there was none
	 *
	 * @param array{state: string, named: string} $status status() as this request reads it
	 */
	public static function tendOldStub(
		string $dir,
		string $stubDir,
		array $status,
	): string
	{
		$tended = [];
		if($status['state'] === 'legacy' && $status['named'] !== '')
		{
			$tended[] = $status['named'];
		}
		$old = $stubDir . DIRECTORY_SEPARATOR . self::STUB_OLD;
		// a file by that name the plugin did not write is left as it is
		if(is_file($old) && str_contains((string)@file_get_contents($old), self::STUB_MARKER)
			&& in_array(self::spelled($old), array_map(self::spelled(...), $tended), true) === false)
		{
			$tended[] = $old;
		}
		$kept = '';
		foreach($tended as $path)
		{
			if(is_dir(dirname($path)) && self::ensureStub($dir, $path) !== '')
			{
				$kept = 'kept';
			}
		}
		
		return $kept;
	}
	
	/** a path as two spellings of it compare: forward slashes, no trailing one, lower case */
	protected static function spelled(
		string $path,
	): string
	{
		return strtolower(rtrim(str_replace('\\', '/', trim($path)), '/'));
	}
	
	/** the two lines an operator pastes — the ini form and the .htaccess form — for the settings page */
	public static function lines(
		string $dir,
	): array
	{
		$stub = $dir . DIRECTORY_SEPARATOR . self::STUB;
		
		return [
			'ini' => 'auto_prepend_file = "' . $stub . '"',
			'htaccess' => 'php_value auto_prepend_file "' . $stub . '"',
		];
	}
	
	/**
	 * What this stage leaves for the plugin's adapter, judged at
	 * plugins_loaded where no adapter hooked itself (orphan()), as the first
	 * callback there: a must-use plugin that loads after this one may filter
	 * the plugin out of the active ones for some URLs, and a network's site
	 * other than the main one builds no adapter
	 */
	protected static function leaveTo(
		string $dir,
	): void
	{
		if(function_exists('add_action'))
		{
			add_action('plugins_loaded', static fn() => self::orphan($dir), PHP_INT_MIN);
		}
	}
	
	/**
	 * plugins_loaded, the first callback (leaveTo()): a request the stages
	 * before it left for the plugin's adapter — a login cookie the must-use
	 * stage proved, or a token — judged here, whole, where no adapter hooked
	 * itself (ADAPTER) and no stage judged it, for the caller WordPress holds
	 * now (holder()): a token no plugin signed anyone in with is no one. A
	 * refusal ends the request here, its report queued as the must-use
	 * stage's. Nothing where the adapter runs next. Never throws
	 */
	public static function orphan(
		string $dir,
	): void
	{
		if(self::attempt(static fn(): bool => defined(self::MARK) || defined(self::JUDGED) || defined(self::ADAPTER)) !== false)
		{
			return;
		}
		$consent = self::attempt(static fn(): ?array => self::consent($dir));
		if($consent === null || $consent['kill'] || $consent['detect'] === false)
		{
			return;
		}
		$holder = self::attempt(static fn(): array => self::holder($_SERVER, $_GET, $_POST, self::restPrefixOf($consent['rest_prefix'] ?? null))) ?? self::nobody();
		self::attempt(static fn() => self::decide($dir, $consent, self::clientIp($_SERVER, $consent['proxy_header'], $consent['proxies']), holder: $holder));
	}
	
	/**
	 * Whom WordPress runs a request as at plugins_loaded, for orphan(): the
	 * user it holds — signed in by the login cookie, or by a token another
	 * plugin reads at determine_current_user — with that user's capabilities
	 * and nonces; no one where it holds none, for an XML-RPC call, whose
	 * method signs its caller in later, and for a REST request the login
	 * cookie signed in without a valid wp_rest nonce, which WordPress runs as
	 * no one (rest_cookie_check_errors()): REST by $restPrefix, the
	 * consent's, or by the prefix WordPress routes by now. Basic credentials
	 * WordPress has not read yet are no one
	 *
	 * @param array<string, mixed> $server
	 * @param array<string, mixed> $get
	 * @param array<string, mixed> $post
	 * @return array{authed: bool, id: ?int, can: Closure(string): bool, nonce: ?Closure(string, string): bool}
	 */
	public static function holder(
		array $server,
		array $get,
		array $post,
		string $restPrefix,
	): array
	{
		$id = function_exists('is_user_logged_in') && is_user_logged_in() ? (int)get_current_user_id() : 0;
		if($id <= 0 || self::isXmlRpc($server))
		{
			return self::nobody();
		}
		// the login cookie's word, kept as is_user_logged_in() checked it (rest_cookie_collect_status()); the prefix WordPress
		// routes by now as well as the consent's, which a site of a network or a filter the consent never saw may change
		$rest = self::isRest($server, $get, $post, $restPrefix)
			|| (function_exists('rest_get_url_prefix') && self::isRest($server, $get, $post, (string)rest_get_url_prefix()));
		if(($GLOBALS['wp_rest_auth_cookie'] ?? null) === true && $rest)
		{
			$nonce = $post['_wpnonce'] ?? $get['_wpnonce'] ?? $server['HTTP_X_WP_NONCE'] ?? null;
			if(is_string($nonce) === false || wp_verify_nonce($nonce, 'wp_rest') === false)
			{
				return self::nobody();
			}
		}
		
		return [
			'authed' => true,
			'id' => $id,
			'can' => static fn(string $capability): bool => current_user_can($capability) === true,
			'nonce' => static fn(string $action, string $value): bool => wp_verify_nonce($value, $action) !== false,
		];
	}
	
	/**
	 * No one: every capability lacking, no nonce answered
	 *
	 * @return array{authed: bool, id: ?int, can: Closure(string): bool, nonce: null}
	 */
	protected static function nobody(): array
	{
		return ['authed' => false, 'id' => null, 'can' => static fn(string $capability): bool => false, 'nonce' => null];
	}
	
	/**
	 * Inside WordPress: whether it installs, as wp-activate.php, the
	 * installer and the upgrader say by WP_INSTALLING. WordPress then loads
	 * the must-use plugins and none of the others (wp_get_active_and_valid_plugins())
	 */
	protected static function installing(): bool
	{
		if(function_exists('wp_installing'))
		{
			return wp_installing();
		}
		
		return defined('WP_INSTALLING') && (bool)constant('WP_INSTALLING');
	}
	
	/**
	 * Whether the plugin's adapter will judge this request at plugins_loaded:
	 * the plugin's main file and its Adapter.php are there, measured from
	 * this file's own place, and, asked inside WordPress ($inside), this is
	 * no network's other site, where the plugin builds no adapter
	 * (Config::ownsSharedStore()), and WordPress loads the plugin: active for
	 * the site, or on a network for every site. While WordPress updates the
	 * plugin neither holds: the upgrader switches it off, then replaces its
	 * directory. Before WordPress only files can be asked: the plugin's own,
	 * and on a network the must-use file in $networkMu (the consent's). Only
	 * the must-use stage can tell which site a request is for, and only the
	 * main site has an adapter, so without that file the answer is no, on
	 * every site. A missing function throws, which the layer reads as an
	 * adapter that runs. $plugin stands in for the plugin's directory
	 */
	public static function adapterRuns(
		bool $inside,
		string $plugin = '',
		string $networkMu = '',
	): bool
	{
		$plugin = $plugin !== '' ? $plugin : dirname(__DIR__, 2);
		foreach([self::MAIN_FILE, 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Adapter.php'] as $file)
		{
			if(is_file($plugin . DIRECTORY_SEPARATOR . $file) === false)
			{
				return false;
			}
		}
		if($inside === false)
		{
			// a single site, or a network whose must-use stage follows and tells the main site from the others
			return $networkMu === '' || self::muInPlace($networkMu);
		}
		// on a network the plugin builds its adapter on the main site alone: the test Config::ownsSharedStore() makes
		if(is_multisite() && is_main_site() === false)
		{
			return false;
		}
		// what wp-settings.php loads the plugins from, through the same filters, the entry told by its main file: the
		// directory may be a link of another name, and this file is included by its resolved path
		$named = static fn(mixed $entry): bool => is_string($entry) && str_ends_with('/' . $entry, '/' . self::MAIN_FILE);
		if(array_filter((array)get_option('active_plugins', []), $named) !== [])
		{
			return true;
		}
		
		return is_multisite() && array_filter(array_keys((array)get_site_option('active_sitewide_plugins', [])), $named) !== [];
	}
	
	/**
	 * Whether WordPress will run this layer's must-use stage from the
	 * must-use directory $muDir: the plugin's must-use file is there and
	 * loads this very file. Another plugin's file by that name runs no stage
	 */
	public static function muInPlace(
		string $muDir,
	): bool
	{
		$path = rtrim($muDir, '/\\') . DIRECTORY_SEPARATOR . self::MU_PLUGIN;
		if(is_file($path) === false)
		{
			return false;
		}
		// a file PHP cannot read, WordPress cannot load either
		$text = (string)@file_get_contents($path);
		
		return str_contains($text, self::MU_MARKER) && str_contains($text, self::source());
	}
	
	/**
	 * Whether the file this request runs is one WordPress runs through — a
	 * root entry of LOADS_WORDPRESS, or a file directly in wp-admin/,
	 * wp-admin/network/ or wp-admin/user/ but the two that load no plugin —
	 * measured against the site root the consent carries. False when the root
	 * is unknown or the file is outside it: then nothing proves the adapter
	 * will judge, and this layer does
	 *
	 * @param array<string, mixed> $server
	 */
	public static function loadsWordPress(
		array $server,
		string $root,
	): bool
	{
		$script = $server['SCRIPT_FILENAME'] ?? '';
		$file = $root !== '' && is_string($script) && $script !== '' ? realpath($script) : false;
		if($file === false)
		{
			return false;
		}
		$file = str_replace('\\', '/', $file);
		$root = rtrim(str_replace('\\', '/', $root), '/') . '/';
		if(str_starts_with($file, $root) === false)
		{
			return false;
		}
		$relative = substr($file, strlen($root));
		if(in_array($relative, self::LOADS_WORDPRESS, true))
		{
			return true;
		}
		
		return preg_match('~^wp-admin/(?:(?:network|user)/)?([a-z0-9_-]+\.php)$~', $relative, $match) === 1
			&& in_array($match[1], self::ADMIN_WITHOUT_PLUGINS, true) === false;
	}
	
	/**
	 * The visitor's address (security audit 2026-10-03 M5): REMOTE_ADDR, unless
	 * a header is named AND REMOTE_ADDR is in one of the trusted ranges — then
	 * the address that header carries. A list (X-Forwarded-For) is walked from
	 * the right, past every hop a trusted proxy added, to the first that is
	 * not one; anything that is not an address falls back to REMOTE_ADDR. The
	 * one rule for the whole plugin: the Sender, the security events and the
	 * adapter call this, the layer reads its header and ranges from the consent
	 *
	 * @param array<string, mixed> $server
	 * @param list<string> $ranges CIDRs or bare addresses (Kernel::inCidr)
	 */
	public static function clientIp(
		array $server,
		string $header = '',
		array $ranges = [],
	): string
	{
		$remote = trim(is_string($server['REMOTE_ADDR'] ?? null) ? $server['REMOTE_ADDR'] : '');
		if($header === '' || $ranges === [] || self::trusted($remote, $ranges) === false)
		{
			return $remote;
		}
		$value = $server['HTTP_' . strtoupper(str_replace('-', '_', $header))] ?? null;
		if(is_string($value) === false || trim($value) === '')
		{
			return $remote;
		}
		$visitor = $remote;
		foreach(array_reverse(explode(',', $value)) as $hop)
		{
			$hop = self::bareAddress($hop);
			if($hop === '')
			{
				return $remote;
			}
			$visitor = $hop;
			if(self::trusted($hop, $ranges) === false)
			{
				break;
			}
		}
		
		return $visitor;
	}
	
	/** whether $address is one of the trusted proxy $ranges, by the rule clientIp() reads a header by */
	public static function trustedProxy(
		string $address,
		array $ranges,
	): bool
	{
		return $address !== '' && self::trusted($address, $ranges);
	}
	
	/** whether an address is in one of the ranges */
	protected static function trusted(
		string $address,
		array $ranges,
	): bool
	{
		// the kernel not loaded (an upgrade still copying it): no range can be checked, so no header is trusted
		if(class_exists(Kernel::class, false) === false)
		{
			return false;
		}
		foreach($ranges as $range)
		{
			if(is_string($range) && Kernel::inCidr($range, $address))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** one hop of a forwarding header as a bare address — a port or IPv6 brackets dropped — '' when it is none */
	protected static function bareAddress(
		string $hop,
	): string
	{
		$hop = trim($hop);
		if(preg_match('~^\[([0-9A-Fa-f:.]+)\](?::\d+)?$~', $hop, $match) === 1)
		{
			$hop = $match[1];
		}
		elseif(preg_match('~^(\d{1,3}(?:\.\d{1,3}){3}):\d+$~', $hop, $match) === 1)
		{
			$hop = $match[1];
		}
		
		return @inet_pton($hop) === false ? '' : $hop;
	}
	
	/**
	 * A uri scrubbed before this layer writes it to a file (M13): the value of
	 * every secret-named query parameter (SECRET_NAMES, QUERY_NAMES) dropped,
	 * the name judged DECODED — percent-encoded, behind an encoded `=`
	 * (`token%3Dx`), or inside a URL carried as a value (wp-login's
	 * redirect_to) — exactly as Redactor::scrubUrl() judges it. SECRETS only
	 * since 1.0.6: the e-mails and usernames stay, as everywhere the plugin
	 * reports to codesafe, which masks them on arrival and keeps the original
	 * for an audited reveal (codesafe docs/plans/identity-round-2026-10.md).
	 * The adapter's Redactor adds what only it knows (token-shaped path
	 * segments) on the drain; Tests\Prepend holds the two equal on queries
	 */
	public static function scrubUri(
		string $uri,
		int $depth = 0,
	): string
	{
		$at = strpos($uri, '?');
		
		return $at === false ? $uri : substr($uri, 0, $at + 1) . self::scrubQuery(substr($uri, $at + 1), $depth);
	}
	
	/** scrubUri()'s query half — Redactor::scrubQuery() with the secrets alone */
	protected static function scrubQuery(
		string $query,
		int $depth,
	): string
	{
		return (string)preg_replace_callback('~(^|&)([^&]*)~', static function(array $match) use ($depth): string
		{
			$equals = strpos($match[2], '=');
			if($match[2] === '' || $equals === false)
			{
				$decoded = self::decoded($match[2]);
				$cut = strpos($decoded, '=');
				
				return $cut !== false && self::isSecretParameter(substr($decoded, 0, $cut))
					? $match[1] . strtr(rawurlencode(substr($decoded, 0, $cut)), ['%5B' => '[', '%5D' => ']']) . '=[redacted]'
					: $match[0];
			}
			$name = substr($match[2], 0, $equals);
			if(self::isSecretParameter(self::decoded($name)))
			{
				return $match[1] . $name . '=[redacted]';
			}
			$value = self::decoded(substr($match[2], $equals + 1));
			if($depth >= 3 || str_contains($value, '=') === false)
			{
				return $match[0];
			}
			$clean = str_contains($value, '?') ? self::scrubUri($value, $depth + 1) : self::scrubQuery($value, $depth + 1);
			
			return $clean === $value
				? $match[0]
				: $match[1] . $name . '=' . strtr(rawurlencode($clean), ['%40' => '@', '%2A' => '*', '%5B' => '[', '%5D' => ']']);
		}, $query);
	}
	
	/** a name whose value never leaves the site — Redactor::isSecretParameter() restated */
	protected static function isSecretParameter(
		string $name,
	): bool
	{
		return preg_match('/' . self::SECRET_NAMES . '/i', $name) === 1
			|| in_array(strtolower(trim($name)), self::QUERY_NAMES, true);
	}
	
	/** percent-decoded until it holds still, at most three rounds — Redactor::decoded() restated */
	protected static function decoded(
		string $value,
	): string
	{
		for($round = 0; $round < 3; $round++)
		{
			$next = rawurldecode($value);
			if($next === $value)
			{
				break;
			}
			$value = $next;
		}
		
		return $value;
	}
	
	/**
	 * Who a `user`-keyed rate rule counts on an anonymous request: the name a
	 * wp-login.php POST tries (`log`) — the spray against one account from
	 * many addresses; '' for anything else, and the rule skips the request.
	 * The script is the one the kernel reads in any reading of the path
	 * (pathsOf(), as Facts::scriptPath() cuts it), so an encoded spelling of
	 * it is it, and so is /wp-login.php/x, which Apache runs as wp-login.php,
	 * each reading also as a Windows host runs it (Facts::routedPaths():
	 * /wp-login.php., \wp-login.php) and without case, or the one the
	 * server says runs (SCRIPT_NAME, as the kernel's serverScriptOf() reads
	 * it). $facts is the kernel's Facts class, a test's stand-in for an
	 * older one
	 *
	 * @param array<string, mixed> $server
	 * @param array<string, mixed> $post
	 */
	public static function loginName(
		array $server,
		array $post,
		string $facts = Facts::class,
	): string
	{
		$name = $post['log'] ?? null;
		if(is_string($name) === false || trim($name) === '')
		{
			return '';
		}
		// beside a kernel without serverScriptOf() the server's script is unknown, and the path alone answers
		$scripts = [method_exists($facts, 'serverScriptOf') ? $facts::serverScriptOf($server) : ''];
		foreach(self::pathsOf($server, $facts) as $path)
		{
			// the path a server maps, and as a router or a Windows host runs it where the kernel reads a path so: a rate rule
			// that holds such a spelling then counts the name it tries
			$mapped = $facts::normalPath($path);
			foreach(method_exists($facts, 'routedPaths') ? $facts::routedPaths($mapped) : [$mapped] as $routed)
			{
				// cut after its first `.php` segment as the kernel's scriptPath() is
				$scripts[] = preg_match('~^.*?\.php(?=/)~i', $routed, $match) === 1 ? $match[0] : $routed;
			}
		}
		foreach($scripts as $script)
		{
			// a host whose files are named without case runs /WP-LOGIN.PHP too
			if(str_ends_with(strtolower($script), '/wp-login.php'))
			{
				return 'login:' . strtolower(trim($name));
			}
		}
		
		return '';
	}
	
	/**
	 * This layer's refusal: 403 for a match rule or the guard, 429 with
	 * Retry-After for a rate rule past its limit — the rule (or the guard)
	 * and the layer named, a plain body, and the request ends here
	 */
	protected static function refuse(
		int $ruleId,
		int $status = 403,
		int $retryAfter = 0,
		string $guard = '',
	): void
	{
		$limited = $status === 429;
		// nothing here may undo the refusal: a header that cannot be sent costs that header, the request still ends
		try
		{
			if(headers_sent() === false)
			{
				$code = $limited ? 429 : 403;
				header($guard === '' ? self::HEADER_RULE . ': ' . $ruleId : self::HEADER_GUARD . ': ' . $guard, true, $code);
				header(self::HEADER_LAYER . ': prepend');
				header('Content-Type: text/plain; charset=UTF-8');
				if($limited)
				{
					header('Retry-After: ' . max(1, $retryAfter));
				}
			}
		}
		catch(Throwable)
		{
			// the status went with the first header, or the server's default stands
		}
		echo $limited ? 'Too Many Requests' : 'Forbidden';
		exit;
	}
}

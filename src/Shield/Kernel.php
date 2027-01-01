<?php
declare(strict_types=1);

/**
 * ovos/codesafe Shield kernel — zero dependencies, vendor this file and the
 * pull side beside it (Shield-pull.php: this file's name with `-pull`).
 *
 *   require_once __DIR__ . '/Shield.php';                // loads Shield-pull.php itself, when a pull needs it
 *   require_once __DIR__ . '/Shield/Wordpress.php';     // a WordPress host only, always after this file
 *   use Ovos\Codesafe\Shield\{Kernel, Store, Facts, Consent, Verdict, Wordpress};
 *
 *   $kernel = new Kernel(
 *       'https://codesafe.example',                 // codesafe instance base URL
 *       $apiKey,                                   // the project api_key the sender already holds (secret!)
 *       new Store('/var/cache/app/shield.json', 'myapp:shield'),   // file tier + APCu prefix
 *       report: fn(string $kind, string $message, array $extra) => $sender->reportRefusal($kind, $message, $extra),
 *       platforms: [new Wordpress()],              // the platform modules loaded; none on a host that is no WordPress
 *   );
 *   $consent = new Consent(detect: $config['shield_detect'], enforce: $config['shield_enforce'], kill: $config['shield_kill']);
 *   $verdict = $kernel->handle(Facts::fromServer($_SERVER, $_POST, fn() => file_get_contents('php://input'),
 *       platforms: $kernel->platforms()), $consent);
 *   if($verdict->isBlock())
 *   {
 *       // the adapter's own 403 — the kernel never emits a response
 *   }
 *   // on the host's own tick (the sender's minute flush, a shutdown hook, cron):
 *   $kernel->pull($consent);
 *
 * The kernel knows three things — Facts (what the adapter says about the
 * request; the kernel never reads a superglobal), Consent (three switches
 * read from the host's OWN config on every request: detect = observe,
 * enforce = block on the rules set to block, kill = nothing and no network)
 * and the Store
 * (rules and counters, two tiers: APCu for speed, a JSON file for
 * durability — a cleared APCu re-primes from the file, a host without APCu
 * runs on the file alone; the record is sealed under a key derived from the
 * project key (Kernel::sealKey()), so what another writer of the file or
 * the pool puts there is no record, and a layer that holds the seal key
 * alone reads the store without the key that opens the door). It
 * does three things: pull() — a conditional GET
 * of the project's live rules under the store's lock, on the host's tick,
 * every INTERVAL seconds, a 304 costs nothing, a failure leaves the cache
 * alone; judge() — pure over the cached ruleset, returns pass | observe |
 * block and never a response; report() — hands each match to a callable the
 * adapter supplied (the host's sender) as a `shield_observe` /
 * `shield_block` security event, `matched` capped at 200 bytes, at most
 * Kernel::REPORTS_MAX of one request.
 *
 * Fails open on everything: a missing store, a stored record not sealed
 * under the seal key or pulled by another kernel (read as a missing store;
 * the next pull puts a sealed unusable record in its place until the door
 * answers), an unknown contract, a rule the engine cannot run, a thrown
 * anything — the request passes. A
 * missing store also forces the very next pull. Past CEILING (24 h since the last
 * good fetch: codesafe gone silent, or the site kept from it) the kernel keeps its
 * blocking rules, each until its own expires_at, and lets the rest lapse — what
 * only observes, and the threat section; it keeps judging, forcing a pull on every
 * request, a failed pull holding the next off for RETRY, until one — 200 or 304 —
 * renews the ruleset. The door's own 401 is codesafe refusing the key (rotated,
 * its project switched off or deleted), not a site cut off: every rule lifts at
 * once. The verdict is `block` only when the rule is set to block AND
 * consent.enforce is on; an `observe` rule never blocks whatever the
 * switches say — the per-rule safety lives here. A rule's blocking word is
 * `block`, served to a kernel that names `mode-block` in X-Shield-Kinds;
 * an older codesafe says `proven`, and this kernel reads both
 * (Ruleset::blocks()).
 *
 * Rules are codesafe's one grammar for every runtime (dialect re2-2026,
 * contract 1): {field: uri|ua|ip|body, op: equals|prefix|contains|cidr|regex,
 * value, ci}. Literal ops fold ASCII only; regex runs as `~…~D[i]`, never
 * `u` — the two semantics codesafe's conformance corpus pins. A pulled
 * regex is held to the dialect's gate first (RegexGate): a rule whose
 * pattern it refuses never enters the ruleset, whoever served it.
 *
 * Two kinds. A match rule (no `kind` key) decides on its own: observe or a
 * 403. A rate rule (`kind: rate`, `rate: {key: ip|user|route, limit,
 * window}`) is the same predicate plus a counter — over `limit` requests per
 * `window` seconds for one address, one user or the route itself, it
 * observes or answers 429 with Retry-After; an IPv6 address counts as its
 * /64, as in the Node twin (Kernel::rateAddress()). The match rules are judged
 * first: one that blocks ends judgement, one that observes does not, and a
 * rate rule counts every request no rule refused or held (Kernel::judge()).
 * Counting needs APCu (the file tier cannot count): without it rate rules are
 * skipped, and the limit is per POOL — one server's APCu, not the site's.
 * The pull names `X-Shield-Kinds: match,rate,threat,vpatch,mode-block,observe-all`, and the door
 * serves each kind only to a kernel that names it, so a kernel older than
 * rate rules never reads one as a match rule; `observe-all` says a match
 * that only observes never ends judgement here. A host adapter adds
 * `caller` or `caller-unknown` (Kernel::callerTold()): whether it tells who
 * is signed in; a kernel whose host cannot is served the threat section to
 * observe.
 *
 * Virtual patches (kind `vpatch`): an entry point, a parameter, a typed test
 * and WHO — `{who, conditions: [{target, decode, test, value, ci}]}`, every
 * condition holding, over the request as the platform parsed it (Facts'
 * query, form, JSON, cookies, headers, file names, and an upload's bytes,
 * read whole within Facts::FILE_BUDGET, when a condition names its
 * contents; a form PHP left out of $_POST on PUT, PATCH or DELETE the
 * kernel parses as WordPress's REST server does, Facts::formReader()).
 * `who` is anyone,
 * anonymous or lacks:<capability>, and a nonce test asks the platform: a
 * blocking vpatch whose who or nonce the adapter cannot answer, or that
 * reads an upload the host cannot read, is held with the reason
 * `unanswered` (Verdict::REASON_UNANSWERED), never blocked; so is one that
 * reads what the kernel could not where Kernel::REFUSE_UNREAD does not
 * name the place (a pattern kept at the floor alone, past what the floor
 * read, on a handler none of its other entries pins). On the handler its
 * other entries pin, and where REFUSE_UNREAD names the place (a JSON body
 * past Facts::JSON_CAP, a decode step's values past Facts::DECODED_BUDGET,
 * a WordPress batch whose body it could not read or an upload past
 * Facts::FILE_BUDGET, on a handler nothing pins), what the
 * kernel did not read whole is taken to carry what the condition looks
 * for, and the verdict says `unread` (Verdict::REASON_UNREAD): the app
 * reads it whole, padding must never turn a block into an observe, and an
 * honest heavy save refused there is reported as not read, never as an
 * exploit. A WordPress batch whose requests the kernel did not all read
 * (more than Wordpress::BATCH_MAX, or a body past the cap) is taken to
 * reach every vpatch one of its requests could meet
 * (Wordpress::batchReaches()), for the caller `who` names: WordPress
 * refuses a batch past its own count regardless.
 * Every vpatch a request reaches is counted per minute beside the hits,
 * whether or not it decided the verdict: `entry` (its selecting entries
 * held, Ruleset::selects()), `match` (it held on what it read whole, who
 * included), `authed` (a match by a caller signed in or one the host
 * cannot tell), `spared` (it let the request pass, the request read whole,
 * from a caller it is for, every condition it tests beyond its entry point
 * given a value that is not empty) and `unread` (it held only on what was
 * not read whole, a batch past what the kernel reads among it:
 * Kernel::tallied()) — the evidence codesafe reads an observing rule by. Every request the counting ran on is also an `entry`
 * of rule 0 (HEARTBEAT): against the site's request count it tells
 * codesafe this site counts, so a vpatch's zero is a zero and not a site
 * that cannot say; its `spared` is its `entry` (Store::takeHits()), which
 * tells codesafe this kernel counts `spared`.
 *
 * Threat addresses (kind `threat`, served to a kernel that names it): a
 * `threats` section beside the rules — `{mode, pass, pass_exact,
 * addresses}`, the addresses codesafe saw send exploits. They are judged
 * first: a request from one that is not signed in and not on its way to
 * sign in (where a person behind the same NAT signs in: the script it runs
 * ends in a `pass` path — and so does the script the server says it runs,
 * where it says one, for a `pass` naming a `.php` — or its whole path, as
 * mapped and as sent, is a `pass_exact` one or lies below a `pass_exact`
 * folder, written `/folder/*` (Kernel::covers()), no PATH_INFO follows the
 * script, no raw `#` stands in the path, and no platform module routes it
 * to a handler of its own) is
 * blocked under enforce when the mode blocks, else observed — counted as
 * hits of the reserved rule 0, never reported as an event, so a refusal
 * never feeds the score that listed it.
 *
 * Two callers. An app may run code before it settles whom a handler runs
 * as (WordPress: every plugin's init hook before an XML-RPC method signs its
 * caller in, or before a REST request's credentials are checked). A host
 * that knows whom that code runs as names it beside the caller it tells:
 * Facts' `standing`. A vpatch whose code a module says waits for sign-in
 * (Platform's optional behindSignIn()) is judged as the told caller; any
 * other as the standing caller where the told one is unknown, else as
 * whichever of the two it is for, so it holds when it holds for either
 * (Kernel::callerOf()). The threat section, a match rule's report and a
 * rate rule's are told by the told caller where it is known, else by the
 * standing one (Facts::known()). Facts without `standing` are one caller:
 * every rule is judged as the told one.
 *
 * Platform modules (Platform): what one platform's app makes of a request —
 * WordPress's REST routes and batches, its shortcode and block attributes,
 * the JSON types it reads — lives in a module of its own (Shield/Wordpress.php),
 * which the adapter loads after this file and hands the kernel and Facts.
 * A kernel drops a rule naming a module's words it was not given at the
 * pull, as it drops a kind it does not know, and Facts read none of them:
 * nothing is guessed. It reads every request with at least the modules it
 * pulled for, whatever its Facts name, and logs an entry of `platforms` that
 * is no module. The pull names the modules in X-Shield-Platforms, `core`
 * always first. A vpatch naming a handler whose method its app decides — by
 * a module's frame target or by the URL that reaches it
 * (Kernel::namesHandler()) — reads that method in `method`, where any other
 * vpatch reads the method sent too; and a host that hands the kernel the
 * handler its app matched, at the dispatch (WordPress's REST route), has the
 * vpatches on a module's frame target (Ruleset::framed()) judged there again
 * (routed()), their evidence counted once beside judge()'s (tally()).
 *
 * Fast pickup: the door says the project's ruleset version (X-Shield-Version,
 * one value whatever kinds a kernel reads) on every 200 and 304, and the
 * kernel stores it beside the rules. codesafe's ingest answers carry the
 * same version (`shield`); the host hands it to nudge(), which forces the
 * next pull when it differs — a rule switched off in codesafe lands on the
 * next tick after the site's next report, not at the interval.
 *
 * The pull side — the regex gate (RegexGate) and what only a pull runs of
 * the rules' intake (Pull) — lives in the file beside this one, named as
 * this one with `-pull` (Shield-pull.php; Kernel-pull.php beside a
 * Kernel.php). This file loads it (loadPull()) the first time a pull, a
 * record another kernel version wrote or a caller of those classes needs
 * it, through an autoloader it registers ahead of the others: a request
 * that only judges never compiles it. Copy both files together; they name
 * one build (PAIR). Where the pull file is missing, unreadable or of
 * another build (paired(), pairFault()) the kernel asks the door nothing,
 * logs why once per RETRY and judges by the ruleset it kept: a record of
 * this version as ever, one another version wrote in a reduced way —
 * every pattern weighed at its worst (weighs()), a value it read only in
 * part refused where REFUSE_UNREAD names the place, observed elsewhere —
 * and with no ruleset kept, by no rules at all. The next request after
 * both files are in place pulls.
 *
 * PHP 8.3 floor. codesafe's own suite tests both files (Tests\Shield\KernelSync
 * holds the vendored copies and the pair's stamp to them); consumers keep
 * them byte-identical (sha1-compare after sync) and load
 * this one with require_once — like any PHP class file, a second include is a
 * fatal error (the classes bind at compile time, so no guard can help). A
 * module is loaded the same way and after this file: it implements the
 * Platform interface declared here, which is no file a PSR-4 autoloader finds.
 *
 * @author Marcin Gil <mg@ovos.at>
 */

namespace Ovos\Codesafe\Shield;

use APCUIterator;
use Closure;
use InvalidArgumentException;
use LengthException;
use RuntimeException;
use Throwable;

use function abs;
use function apcu_add;
use function apcu_cas;
use function apcu_delete;
use function apcu_enabled;
use function apcu_exists;
use function apcu_fetch;
use function apcu_inc;
use function apcu_sma_info;
use function apcu_store;
use function array_column;
use function array_combine;
use function array_diff;
use function array_diff_key;
use function array_fill;
use function array_filter;
use function array_intersect;
use function array_is_list;
use function array_key_exists;
use function array_keys;
use function array_map;
use function array_merge;
use function array_pop;
use function array_push;
use function array_replace;
use function array_search;
use function array_slice;
use function array_sum;
use function array_unique;
use function array_values;
use function base64_decode;
use function basename;
use function bin2hex;
use function ceil;
use function chmod;
use function chown;
use function chr;
use function class_exists;
use function clearstatcache;
use function count;
use function count_chars;
use function decbin;
use function dechex;
use function dirname;
use function curl_exec;
use function curl_getinfo;
use function curl_init;
use function curl_setopt_array;
use function error_log;
use function explode;
use function fclose;
use function fflush;
use function file_exists;
use function file_get_contents;
use function filesize;
use function filter_var;
use function flock;
use function floor;
use function gmmktime;
use function ini_get;
use function fopen;
use function fstat;
use function ftruncate;
use function function_exists;
use function fwrite;
use function get_debug_type;
use function getenv;
use function gethostname;
use function getmyuid;
use function hash;
use function hash_equals;
use function hash_hmac;
use function hex2bin;
use function hexdec;
use function hrtime;
use function http_get_last_response_headers;
use function implode;
use function in_array;
use function inet_ntop;
use function inet_pton;
use function ini_set;
use function intval;
use function intdiv;
use function is_array;
use function is_bool;
use function is_callable;
use function is_dir;
use function is_file;
use function is_float;
use function is_infinite;
use function is_int;
use function is_link;
use function is_nan;
use function is_readable;
use function is_scalar;
use function is_string;
use function is_uploaded_file;
use function is_writable;
use function json_decode;
use function json_encode;
use function json_last_error;
use function link;
use function lstat;
use function ltrim;
use function max;
use function method_exists;
use function microtime;
use function min;
use function octdec;
use function ord;
use function parse_str;
use function posix_geteuid;
use function preg_grep;
use function parse_url;
use function preg_last_error;
use function preg_last_error_msg;
use function preg_match;
use function preg_match_all;
use function preg_quote;
use function preg_replace;
use function preg_replace_callback;
use function preg_split;
use function random_bytes;
use function rawurldecode;
use function realpath;
use function rename;
use function rtrim;
use function scandir;
use function serialize;
use function sort;
use function spl_autoload_register;
use function sprintf;
use function str_contains;
use function str_ends_with;
use function str_ireplace;
use function str_repeat;
use function stat;
use function str_split;
use function str_replace;
use function str_starts_with;
use function strcasecmp;
use function strcspn;
use function stream_context_create;
use function stream_get_contents;
use function stripos;
use function strlen;
use function strncasecmp;
use function strpbrk;
use function strpos;
use function strrpos;
use function strspn;
use function strtolower;
use function strtoupper;
use function strtr;
use function substr;
use function substr_compare;
use function substr_count;
use function time;
use function tmpfile;
use function trim;
use function umask;
use function unlink;
use function urldecode;
use function usleep;

use const CURLINFO_PRIMARY_IP;
use const CURLINFO_RESPONSE_CODE;
use const CURLOPT_CONNECTTIMEOUT_MS;
use const CURLOPT_HEADER;
use const CURLOPT_HTTPHEADER;
use const CURLOPT_NOSIGNAL;
use const CURLOPT_POST;
use const CURLOPT_POSTFIELDS;
use const CURLOPT_RESOLVE;
use const CURLOPT_RETURNTRANSFER;
use const CURLOPT_TIMEOUT_MS;
use const CURLOPT_URL;
use const CURLOPT_USERAGENT;
use const CURLOPT_WRITEFUNCTION;
use const DIRECTORY_SEPARATOR;
use const FILTER_VALIDATE_BOOLEAN;
use const FILTER_VALIDATE_IP;
use const JSON_BIGINT_AS_STRING;
use const JSON_ERROR_DEPTH;
use const JSON_INVALID_UTF8_SUBSTITUTE;
use const JSON_PRESERVE_ZERO_FRACTION;
use const JSON_UNESCAPED_LINE_TERMINATORS;
use const JSON_UNESCAPED_SLASHES;
use const JSON_UNESCAPED_UNICODE;
use const ARRAY_FILTER_USE_KEY;
use const LOCK_EX;
use const LOCK_NB;
use const LOCK_UN;
use const PHP_ZTS;
use const PCRE_JIT_SUPPORT;
use const PHP_INT_MAX;
use const PHP_INT_MIN;
use const PREG_BAD_UTF8_ERROR;
use const PREG_BAD_UTF8_OFFSET_ERROR;
use const PREG_OFFSET_CAPTURE;
use const PREG_SET_ORDER;

/**
 * A platform's kernel module: the vocabulary only its app gives a request a
 * meaning in — frame targets, decode steps, the requests a request carries
 * inside it, the JSON types it reads. Given to Kernel and Facts (their
 * `platforms`), it is asked where the core's own reading ends; a kernel
 * without it drops its rules at the pull and reads none of its words.
 *
 * Eight members are optional, asked only of a module that has them, so a
 * module written before them still loads: `prefixes(): list<string>`, its
 * targets that take a name (`xmlrpc:<path>`), read like a core parameter
 * and never a frame; `unread(string $target, Facts $facts): bool`, whether
 * it did not read one of its targets whole for this request, which then
 * holds as a JSON body past its cap does; `words(): list<string>`, what
 * X-Shield-Platforms names beside its name, the words it reads beyond its
 * first release, so a door serves a rule in them only to a kernel that
 * reads them; `appMethods(Facts $facts): list<string>`, the methods its app
 * may run the request as beside appMethod()'s where the server decides
 * which runs (Facts::appMethods()); `routesElsewhere(Facts $facts): bool`,
 * whether its app hands the request to a handler of its own whatever the
 * path names (WordPress's REST route), so no sign-in path passes it — a
 * module without it says so by any of its frame targets holding a value;
 * `namesHandler(array $rule, Facts $facts): bool`, whether a rule names a
 * handler of its app by the URL that reaches it, beside its frame targets
 * (Kernel::namesHandler()) — a module without it is taken to say yes;
 * `behindSignIn(array $rule, Facts $facts): bool`, whether a rule's code is
 * a handler its app runs only once it has signed the caller in, so the rule
 * is judged as the caller the host tells and never as the one the request
 * stands as (Kernel::callerOf()) — a module without it says no;
 * `decidesMethods(Facts $facts): bool`, whether it names the handler the
 * request reached and every method that handler runs as (a dispatch), so
 * a HEAD runs as GET only where its appMethods() say so (Kernel::values())
 * — a module without it says no
 */
interface Platform
{
	/** the word X-Shield-Platforms names it by */
	public function name(): string;
	
	/**
	 * Its frame targets (`rest`): named, no prefix; each selects the handler a
	 * request reaches whatever its test, and stands in as the frame value
	 *
	 * @return list<string>
	 */
	public function targets(): array;
	
	/**
	 * One of its targets' values over the request; [] when the request has none
	 *
	 * @return list<string>
	 */
	public function values(
		string $target,
		Facts $facts,
	): array;
	
	/** whether a decode step is one of its own and well formed */
	public function decodes(
		mixed $step,
	): bool;
	
	/**
	 * One of its steps over one value: the values it yields — none when it
	 * cannot read the value — and whether it read only part of it
	 *
	 * @return array{list<string>, bool}
	 */
	public function decode(
		string $step,
		string $value,
	): array;
	
	/**
	 * The requests inside this one that reach handlers of their own (a
	 * batch), and whether some of them could not be read
	 *
	 * @return array{list<Facts>, bool}
	 */
	public function subRequests(
		Facts $facts,
	): array;
	
	/** whether requests inside this one that could not be read (subRequests()) may have reached a vpatch */
	public function reaches(
		array $rule,
		Facts $facts,
	): bool;
	
	/**
	 * whether the requests inside this one run past the count the kernel reads,
	 * which the platform itself refuses to run: a vpatch they may reach fails
	 * closed, where a body the kernel could not read refuses only where
	 * Kernel::REFUSE_UNREAD names its place
	 */
	public function overflows(
		Facts $facts,
	): bool;
	
	/** whether its app reads a body of this content type as JSON where the core does not */
	public function jsonType(
		string $contentType,
	): bool;
	
	/**
	 * The method its app runs the request as, where that differs from the
	 * one sent (WordPress's REST method override); null = the one sent
	 */
	public function appMethod(
		Facts $facts,
	): ?string;
}

/**
 * What the adapter tells the kernel about the request. The kernel never
 * reads a superglobal; fromServer() takes the arrays as arguments so the
 * shaping — the URI decoded once (decodeUri()), the body flattened or capped — is shared
 * and tested while the reading stays the adapter's.
 */
final class Facts
{
	/** the largest length a `longer_than` test takes; a body rule reads the body up to RAW_CAP */
	public const BODY_CAP = 65536;
	
	/**
	 * a JSON body past this is not decoded (jsonUnread()): its json: conditions
	 * hold as answered where the rule's other entries pin the handler and,
	 * where Kernel::REFUSE_UNREAD names UNREAD_UNPINNED, where nothing pins it
	 * (Kernel::patched()) — padding never hides one. 4 MiB reads an
	 * editor's batch of 25 posts of 150 KiB whole; what decoding the bytes
	 * past JSON_UNCOUNTED_MAX costs is bounded by JSON_VALUES_MAX
	 */
	public const JSON_CAP = 4194304;
	
	/**
	 * the bytes of a JSON text decoded whatever its count of values, as
	 * 1.0.3 decoded every text up to its cap of 1 MiB: JSON_VALUES_MAX
	 * counts only a text past it
	 */
	public const JSON_UNCOUNTED_MAX = 1048576;
	
	/**
	 * the `[`, `{` and `,` a JSON text past JSON_UNCOUNTED_MAX holds at most
	 * to be decoded, counted before decoding (jsonTooLarge()): json_decode()
	 * builds every value, a one-element list about 240 bytes of memory, and
	 * every json: rule tests every leaf, so a megabyte of `[[0],…]` takes
	 * 72 MiB and a second. Past it the text is unread as one past JSON_CAP;
	 * a `,` inside a string counts too, which only leaves a text unread.
	 * Honest JSON runs 29 to 39 bytes a count: a 4 MiB save holds about
	 * 110000
	 */
	public const JSON_VALUES_MAX = 131072;
	
	/**
	 * how deep JSON may nest, as json_decode() counts it (512 holds containers
	 * 511 deep): its own default, so a document an app decodes is never one a
	 * rule cannot read
	 */
	public const JSON_DEPTH = 512;
	
	/**
	 * a form body the kernel parses itself (formReader(): PUT, PATCH, DELETE)
	 * is parsed up to this and cut at the last whole pair; the app parses it
	 * whole, so what lies past holds as a JSON body past JSON_CAP does
	 * (formUnread(), Kernel::condition())
	 */
	public const FORM_CAP = 1048576;
	
	/**
	 * the body as sent that a platform module parses as its app does
	 * (raw(): WordPress's XML-RPC server) is read up to this, PHP's default
	 * post_max_size, so a host on PHP's defaults receives none larger; past
	 * it the module's targets are unread, refused on the handler the rule's
	 * other entries pin and where Kernel::REFUSE_UNREAD names the place,
	 * observed elsewhere
	 */
	public const RAW_CAP = 8388608;
	
	/** the largest size a report's body_bytes names (bodyBytes()): 1 GiB, past any upload limit a site sets */
	public const BODY_BYTES_MAX = 1073741824;
	
	/** a path segment shaped as a Windows short name (8.3: `WP-CON~1`, `UPLOAD~1.PHP`): a `~` and a digit in it (longNamed()) */
	public const SHORT_NAME = '~/[^/]*\~[0-9]~';
	
	/**
	 * the upload bytes a request holds, every condition of every rule
	 * together, judge and tally alike (Kernel::contents()): an upload is read
	 * whole, once, by the first test that can afford it, and charged once at
	 * its size times the heaviest weight a test read it with (FILE_WEIGHTS);
	 * what the tests scan of it in all is FILE_READS_BUDGET's; past either a
	 * condition is cut (Kernel::patched())
	 */
	public const FILE_BUDGET = 16777216;
	
	/**
	 * the weighted upload bytes a request's file-content tests scan in all:
	 * each test its upload's size times its weight, in full however many
	 * tests read that upload before it (spendFile()), as each scans it again.
	 * Four times FILE_BUDGET, so the dozen tests a ruleset may hold over an
	 * upload of a few MiB are all read; a request reads its uploads for up
	 * to about 210 ms then whatever the rule count, 250 ms without the
	 * JIT; past it a condition is cut (Kernel::patched())
	 */
	public const FILE_READS_BUDGET = 4 * self::FILE_BUDGET;
	
	/** the least one test over one upload spends, as opening a small file costs more than its bytes: a request reads 256 small uploads at most */
	public const FILE_TEST_MIN = 65536;
	
	/**
	 * what a test over an upload's bytes weighs against a literal one where
	 * PCRE runs with its JIT, as PHP does by default: the markup test runs up
	 * to 46 ms a MiB and copies the value twice; the URL test (offsite) up to
	 * 17 ms a MiB, with the JIT or without (a value of tabs and newlines,
	 * dropped once in each of its two readings), so 8 MiB of it alone takes
	 * 120 ms and 16 MiB would take 270 ms, and the two tests for an inside
	 * address read a value as it does; the host's HTML filter
	 * (wp_kses_post()) up to 6 s; every other test weighs 1, a regex too: the
	 * JIT runs `+` in a line, and a pattern at the gate's ceiling
	 * (`\w{0,1023}x`) costs 0.57 s a MiB, so one such test over a 16 MiB
	 * upload takes 9 s. A regex the JIT runs without its early exit
	 * (RegexGate::loops()) weighs as without the JIT (fileWeight())
	 */
	public const FILE_WEIGHTS = [
		'has_markup' => 4,
		'offsite' => 2,
		'unsafe_html' => 512,
		'inside' => 2,
		'cloud_metadata' => 2,
	];
	
	/**
	 * the weights where PCRE runs without its JIT (pcre.jit off, or a PHP
	 * built without it): the interpreter backtracks the shapes the gate
	 * admits quadratically — `[a-z]+[0-9]*x` over 16 KiB of `a` takes 3.9 s,
	 * over 1 KiB 15 ms — so a regex with `+` reads 2 KiB of a request's
	 * uploads, one of counts alone weighs this times its cost over
	 * Kernel::RUN_COST_MAX (Kernel::weighted()); has_markup's own
	 * patterns run 340 ms over 4 MiB there; offsite weighs as with the JIT
	 * (FILE_WEIGHTS), its worst the same
	 */
	public const FILE_WEIGHTS_INTERPRETED = ['regex' => 8192, 'not_regex' => 8192, 'has_markup' => 8];
	
	/**
	 * without PCRE's JIT, a quantified regex reads at most this many bytes
	 * of a longer value that is no upload and that it may not read whole
	 * (REGEX_WHOLE_MAX_INTERPRETED, REGEX_WHOLE_BYTES_INTERPRETED,
	 * REGEX_WHOLE_BUDGET_INTERPRETED), as the
	 * Node twin does: the interpreter backtracks the shapes the gate admits
	 * quadratically and pcre.backtrack_limit counts a start at a time, so it
	 * never stops them (`\w+x` over 64 KiB: 27 s). Past the cut a value that
	 * matched nothing is unread: a blocking vpatch refuses it at the handler
	 * it pins and where nothing pins one (UNREAD_UNPINNED in REFUSE_UNREAD),
	 * and a blocking match rule refuses it too (UNREAD_MATCH); a pattern
	 * without a quantifier reads any value whole, and with the JIT every
	 * pattern does but one it runs without its
	 * early exit (RegexGate::loops())
	 */
	public const REGEX_SUBJECT_CAP = 1024;
	
	/**
	 * the longest value a quantified regex reads whole without the JIT, its
	 * bytes weighted by the pattern's cost (Kernel::weighted()): `\w+x` and
	 * `\w{1,4}\w{0,255}x` over 2 KiB 23 ms, the 1 KiB cut at most 28 ms
	 */
	public const REGEX_WHOLE_MAX_INTERPRETED = 2048;
	
	/**
	 * the most bytes a quantified regex reads whole without the JIT,
	 * whatever its cost: the cost is a model, and this bounds what its error
	 * can cost. It meets REGEX_WHOLE_MAX_INTERPRETED at a cost of 128, where
	 * `\w{0,127}x` takes the interpreter 24 ms over it; a pattern at the
	 * gate's ceiling would take 190 ms
	 */
	public const REGEX_WHOLE_BYTES_INTERPRETED = 16384;
	
	/**
	 * the weighted bytes a request's quantified regexes read whole past
	 * REGEX_SUBJECT_CAP without the JIT, every condition and match rule
	 * together: about 100 ms. The spellings and path readings beyond the URI
	 * decoded whole (wholeSubjects(), cutPaths()) spend as much again of
	 * their own, so they never take what that reading had
	 */
	public const REGEX_WHOLE_BUDGET_INTERPRETED = 8192;
	
	/**
	 * what a byte weighs beside a pattern's cost to a quantified regex that
	 * runs in a line here (Kernel::linearWeighted()), under the JIT: a
	 * pattern whose early exit it keeps (RegexGate::loops() false), or one
	 * that keeps its starts apart (RegexGate::lean()). Its cost is
	 * RegexGate::cost() with every unbounded quantifier read once. Measured
	 * over the gate's corpus at 1 MiB, a weighted MiB takes the JIT 0.91 ms
	 * at worst: `\w{0,1023}x` (cost 1024) 940 ms a MiB, `\w{1,4}\w+x` (8)
	 * 14 ms, `union\s+select` (1) 7 ms
	 */
	public const LINEAR_BASE_JIT = 11;
	
	/**
	 * what a weighted byte weighs under the JIT where PCRE runs a read as
	 * slowly as without it (Kernel::wordRead(), wordsRead(), gapRead()): a
	 * weighted MiB takes the interpreter 16.8 ms at worst
	 * (LINEAR_BASE_INTERPRETED) and the JIT 0.91 ms (LINEAR_BASE_JIT), so
	 * such a byte weighs as many of the JIT's
	 */
	public const INTERPRETED_WEIGHT_JIT = 18;
	
	/**
	 * the weighted bytes (LINEAR_BASE_JIT) a request's quantified regexes
	 * read whole under the JIT above what the floor reads (a raw body past
	 * BODY_CAP, a lean pattern that loops), every condition and match rule
	 * together, every read charged in full (spendLinear()): 160 weighted
	 * MiB, about 75 ms at worst — an 8 MiB body under a body rule
	 * of cost 8, 160 KiB at the gate's ceiling. Past it the read falls
	 * back to the floor (Kernel::regexFind()). The spellings and path
	 * readings beyond the URI decoded whole spend as much again of their
	 * own; the reads by words' starts spend a pool of their own
	 * (WORDS_BUDGET_JIT, WORDS_BUDGET_INTERPRETED), and the reads by two
	 * words' places another (GAP_BUDGET_JIT, GAP_BUDGET_INTERPRETED)
	 */
	public const REGEX_LINEAR_BUDGET_JIT = 167772160;
	
	/**
	 * the weighted bytes (LINEAR_BASE_JIT) the floor reads under the JIT
	 * (Kernel::regexRead()), every condition and match rule together, each
	 * read charged in full (floorCut()): 480 weighted MiB, about 225 ms at
	 * worst. A pattern at the gate's ceiling reads a MiB at the floor in
	 * about half a second, so without it a request's floor would read as
	 * long as its rules are many. Past it the floor reads a value's first
	 * bytes what is left pays for, and no match there leaves it unread
	 */
	public const FLOOR_BUDGET_JIT = 503316480;
	
	/**
	 * the least match limit a read whole within the linear budget runs with
	 * (Kernel::regexRun()): PHP's default for pcre.backtrack_limit. Above it
	 * the read's own weight is the limit: under the JIT `\S+[a-z]` over a
	 * MiB of `%` passes the default in 1.4 ms, where its weight is twelve
	 * a byte
	 */
	public const MATCH_LIMIT_MIN = 1000000;
	
	/** the most: PCRE takes the limit as a 32-bit count */
	public const MATCH_LIMIT_MAX = 4294967295;
	
	/**
	 * LINEAR_BASE_JIT where PCRE runs without its JIT, or a pattern without
	 * the JIT's early exit, for a lean pattern alone (RegexGate::lean()).
	 * Measured over the gate's lean corpus at 64 KiB, a weighted MiB takes
	 * the interpreter 16.8 ms at worst: `\bon\w+\s*=` (cost 1) 30 ms a MiB,
	 * `\w{0,1023}x` (1024) 17 s
	 */
	public const LINEAR_BASE_INTERPRETED = 1;
	
	/**
	 * the least a byte weighs without the JIT under a lean pattern that
	 * starts on more than a few bytes (Kernel::linearWeighted()): chained
	 * small counts (`\w{1,2}\w{1,2}\w{1,2}\w{1,2}x`, cost 16) take the
	 * interpreter 0.39 ms a KiB, 24 weighted bytes a byte; weighed at 32, 2048
	 * such values stop at 110 ms
	 */
	public const LINEAR_COST_MIN_INTERPRETED = 32;
	
	/**
	 * what one start of a pattern read a start at a time weighs beside what
	 * it reads (Kernel::wordRead()): the search for the next place its word
	 * stands and the call that runs it there
	 */
	public const WORD_START_WEIGHT = 64;
	
	/**
	 * the scanned bytes one stop of a word's search weighs
	 * (Kernel::wordsRead()): the search stops at each byte its word opens
	 * with, up to 5.6 ns each (`sr` repeated under `src=`), as long as the
	 * budgets give 11 scanned bytes without the JIT and 19 under it
	 * (NEEDS_SCAN_BYTES_INTERPRETED, NEEDS_SCAN_BYTES_JIT)
	 */
	public const WORD_HIT_BYTES = 24;
	
	/**
	 * what one place of a word weighs in a read by two words' places
	 * (Kernel::gapRead()) beside one for every 8 bytes of the longer word:
	 * the search for the next place, the step to it and the compare of the
	 * word there; a search for the next byte the gap leaves out weighs as
	 * much. Measured at a place on every byte of a MiB, a place takes up
	 * to 105 ns with a word of 6 bytes and 150 ns with one of 40, 6.6 and
	 * 9.4 weighted bytes without the JIT
	 */
	public const GAP_PLACE_WEIGHT = 8;
	
	/**
	 * what the reads a start at a time around the places a lean pattern's
	 * words stand (Kernel::wordsRead()) may spend under the JIT, a pool of
	 * their own of 160 weighted MiB: a read that fits spends it only where
	 * it weighs more than a share of what is left (HEAVY_READ_SHARE), so one
	 * heavy rule does not leave the rules after it short, and a request
	 * that spends it reads for up to about 150 ms more, the pool at the rate
	 * the budget is weighed at; a rule at the pool's edge takes 32 ms. The
	 * reads by two words' places spend a pool of their own beside it
	 * (GAP_BUDGET_JIT), and the reads of an upload past what its test's
	 * weight reads another (UPLOAD_READ_BUDGET_JIT), so a request reads for
	 * up to about 150 ms, 37 ms and 37 ms more in all
	 */
	public const WORDS_BUDGET_JIT = 167772160;
	
	/**
	 * WORDS_BUDGET_JIT without the JIT: 18 weighted MiB, up to about 300 ms
	 * more at the rate the budget is weighed at
	 */
	public const WORDS_BUDGET_INTERPRETED = 18874368;
	
	/**
	 * the share of what the request may still spend on reads in a line
	 * (Facts::linearLeft()) past which a read whole is heavy: one that has a
	 * cheaper way, its two words' places or its words' starts where they cost
	 * less than its read in a line, takes it first, from that way's own pool
	 * (Kernel::sideRead()), and reads in a line only where the way ends
	 * short. The budget is spent by every rule in turn, so one rule that
	 * weighs most of what is left would leave the rules after it short. An
	 * upload's read past its weight (readUpload()) has one pool for all
	 * three, so there no read is heavy
	 */
	public const HEAVY_READ_SHARE = 4;
	
	/**
	 * what the reads by two words' places (Kernel::gapRead()) may spend
	 * under the JIT, a pool of their own, a quarter of WORDS_BUDGET_JIT: a
	 * read that fits spends it only where it weighs more than a share of
	 * what is left (HEAVY_READ_SHARE), the reads by words' starts never, and
	 * a request that spends this pool reads for up to about 37 ms more, at
	 * the rate the budget is weighed at. Measured at the pool's edge, a
	 * request takes 37 ms more without the JIT and 42 ms with it
	 */
	public const GAP_BUDGET_JIT = self::WORDS_BUDGET_JIT / 4;
	
	/** GAP_BUDGET_JIT without the JIT, an eighth of WORDS_BUDGET_INTERPRETED */
	public const GAP_BUDGET_INTERPRETED = self::WORDS_BUDGET_INTERPRETED / 8;
	
	/**
	 * what the reads of an upload past what its test's weight reads
	 * (readUpload(), Kernel::contents()) may spend under the JIT, a pool of
	 * their own, a quarter of WORDS_BUDGET_JIT: every charge such a read makes
	 * is this pool's, never the budget a value's read spends nor the words'
	 * or the gap's pool, so every rule reads as it would without them, and a
	 * request that spends it reads for up to about 37 ms more, at the rate
	 * the budget is weighed at: about 150 ms, 37 ms and 37 ms more in all.
	 * Measured at the pool's edge, a request takes 28 ms more without
	 * the JIT; with it no shape measured reaches this pool: a pattern weighs
	 * 1 there, or needs a whole read, which this pool refuses
	 */
	public const UPLOAD_READ_BUDGET_JIT = self::WORDS_BUDGET_JIT / 4;
	
	/** UPLOAD_READ_BUDGET_JIT without the JIT, an eighth of WORDS_BUDGET_INTERPRETED */
	public const UPLOAD_READ_BUDGET_INTERPRETED = self::WORDS_BUDGET_INTERPRETED / 8;
	
	/**
	 * REGEX_LINEAR_BUDGET_JIT without the JIT: 27 weighted MiB, about
	 * 175 ms at worst — an 8 MiB body under three patterns without a
	 * quantifier that start on `<`, 4 MiB under three of cost 1, 27 KiB
	 * at the gate's ceiling
	 */
	public const REGEX_LINEAR_BUDGET_INTERPRETED = 28311552;
	
	/**
	 * what a pattern without a quantifier weighs (Kernel::widthWeighted()):
	 * a byte where no match can start costs a scan, a sixteenth of a
	 * weighted byte without the JIT and one under it; a start costs one,
	 * and its atoms (RegexGate::width()) WIDTH_QUARTERS quarters each.
	 * Measured at 1 MiB where every byte starts, an atom takes the JIT up
	 * to 1.06 ms a MiB (`[ab]` 149 times), the interpreter 36 ms (`.` 299
	 * times); `<\?php` over HTML reads only its `<`
	 */
	public const WIDTH_SCAN_INTERPRETED = 16;
	
	/**
	 * the bytes of a needs() scan (Kernel::lacks()) to a weighted byte under
	 * the JIT, and without it: strcspn() reads a MiB for a set of two bytes
	 * in 0.24 ms, a quarter of a weighted MiB under the JIT and a seventieth
	 * of one without it
	 */
	public const NEEDS_SCAN_BYTES_JIT = 3;
	
	public const NEEDS_SCAN_BYTES_INTERPRETED = 32;
	
	public const WIDTH_QUARTERS_JIT = 5;
	
	public const WIDTH_QUARTERS_INTERPRETED = 9;
	
	/**
	 * what a byte where no match can start weighs, in halves of a weighted
	 * byte, under a lean pattern with few first bytes
	 * (Kernel::linearWeighted()): its scan, and its read by the few starts
	 * a lean pattern lets reach it. Measured at 1 MiB of one start and its
	 * longest read, at most 1.28 ms a MiB under the JIT
	 * (`base64_decode\s*\(` over spaces) and 5.15 ms in the interpreter
	 * (`union[\s/*]+select` over slashes); every start costs its pattern's
	 * cost, LINEAR_BASE and its pattern's bytes as atoms (WIDTH_QUARTERS_JIT,
	 * LEAN_QUARTERS_INTERPRETED). A byte before the first start is only
	 * scanned for one, as a needs() scan reads (NEEDS_SCAN_BYTES)
	 */
	public const LINEAR_SCAN_HALVES_JIT = 4;
	
	public const LINEAR_SCAN_HALVES_INTERPRETED = 1;
	
	/**
	 * the quarters of a weighted byte each byte of a lean pattern weighs at
	 * every start without the JIT (Kernel::linearWeighted()): a start that
	 * reads 40 atoms takes the interpreter at most 3.8 ns a pattern byte
	 * (`\s`), a literal 2.8, a class 1.7, beside some 30 ns a start
	 * (LINEAR_BASE_INTERPRETED and the pattern's cost)
	 */
	public const LEAN_QUARTERS_INTERPRETED = 1;
	
	/**
	 * what each atom of a regex without a quantifier weighs where PCRE runs
	 * without its JIT (RegexGate::width()): every start compares its atoms
	 * in turn, up to 9 ms a MiB an atom, so `<\?(?:php|=)` (5) reads 800 KiB
	 * of a request's uploads and a 600-byte pattern 7 KiB
	 */
	public const LINEAR_ATOM_WEIGHT = 4;
	
	protected ?string $body = null;
	
	protected bool $bodyRead = false;
	
	protected bool $bodyCapped = false;
	
	protected mixed $json = null;
	
	protected bool $jsonRead = false;
	
	protected bool $jsonUnread = false;
	
	/** @var ?array<string, mixed> the form the kernel parsed itself (form()), once a rule asked */
	protected ?array $formParsed = null;
	
	/** whether the form the kernel parsed itself ran past FORM_CAP: what lies past is unread */
	protected bool $formCut = false;
	
	/** whether the host's input threw when the kernel parsed the form itself (formThrew()) */
	protected bool $formThrew = false;
	
	/** @var array<string, string|int|null> the uploads asked for, by temp path: the bytes, the length of one not read, null where the host cannot read it */
	protected array $fileContents = [];
	
	/** @var array<string, ?bool> the host's answers, by question: a rule judged twice asks once */
	protected array $answers = [];
	
	/** the request a sub-request came in, whose superglobals its handler reads too (derived()) */
	protected ?Facts $outer = null;
	
	/** @var ?Closure(list<Platform>): ?Closure fromServer()'s JSON reader for a list of modules: a copy read with others builds its own (withPlatforms()) */
	protected ?Closure $jsonFor = null;
	
	/** @var list<Platform> the platform modules the request is read with */
	public readonly array $platforms;
	
	/** the host's token for the browser session that sent the request (the constructor's $who); null for none */
	public readonly ?string $who;
	
	/** the bytes of the host's token for a browser session (who) a request keeps at most: a longer one is none */
	public const WHO_MAX = 256;
	
	/** the capability a vpatch's `lacks:` asks of the host's `staff` alone (can()) */
	public const STAFF = 'staff';
	
	/**
	 * the role names a host tells at most (rolesOf()), and one of them: 3 to 64 plain characters, a blank
	 * only inside
	 */
	public const ROLES_MAX = 16;
	
	public const ROLE = '~^[A-Za-z0-9_.:-][A-Za-z0-9_.: -]{1,62}[A-Za-z0-9_.:-]$~D';
	
	/**
	 * @var ?array{names: list<string>, longest: int, claim: string} the roles the host told, as a mark is read by
	 *     them (rolesOf()); null for none
	 */
	public readonly ?array $roles;
	
	/**
	 * the decoded values a request's conditions test at most, every condition
	 * of every rule together, judge and tally alike (Kernel::condition()): a
	 * literal test costs about a microsecond per value whatever its bytes, so
	 * the budget bounds a request at under 200 ms whatever the rule count
	 * (half of it measured at 50 ms for `contains`, 68 ms a regex, 88 ms
	 * `has_markup`), and a 30000-leaf page-builder save passes four blocking
	 * decode-bearing vpatches at one handler; past it a decode-bearing
	 * condition is cut (Kernel::patched())
	 */
	public const DECODED_BUDGET = 131072;
	
	/**
	 * the bytes of a decode step's values a literal test reads at once, joined
	 * by NUL (Kernel::joinedRead()), that cost the budget what one value read
	 * alone does: the joined read takes about a nanosecond a byte, a value
	 * read alone about a microsecond
	 */
	public const JOINED_BYTES = 1024;
	
	/** what a value the host's filter judges (unsafe_html) costs the budget: wp_kses_post() takes 2 to 33 µs where a literal test takes one */
	public const HOST_TEST_WEIGHT = 32;
	
	/**
	 * the work a request's conditions do at most, every condition of every
	 * rule together, judge and tally alike (spendWork()): a condition handed
	 * its values costs one, each value one more for every rule that reads
	 * it, a test other than a regex's one more for every WORK_BYTES of a
	 * value it reads (Kernel::conditionNow()), and each sub-request built
	 * WORK_SUB (Kernel::subRequests()). Past it the conditions left hold
	 * unread as a cut does and the report says `work` (Verdict::TAG_WORK).
	 * Above the largest honest request measured (4,560,501); a unit takes about 2.2 µs on PHP, 1.1 µs on Node
	 */
	public const WORK_BUDGET = 4718592;
	
	/** the bytes of a value a test other than a regex's reads that cost the work count one more (WORK_BUDGET) */
	public const WORK_BYTES = 4096;
	
	/** what a sub-request built costs the work count beside its conditions (WORK_BUDGET), as every rule judges it */
	public const WORK_SUB = 32;
	
	/**
	 * the fewest values whose work sum is kept for the request
	 * (Kernel::workOf()): fewer are summed where they are asked, for less
	 * than a kept sum's key and keep cost here (about 250 ns a keep, 50 ns a
	 * value)
	 */
	public const WORK_KEPT_MIN = 4;
	
	/**
	 * what the count of a spared request may decode of its own over the
	 * request, in what the steps read (spendSpared()): judging decoded no
	 * more of a field than the conditions it reached, and the count reads
	 * what that kept for free (Kernel::decodedCounted()). A raw value past it
	 * is never decoded for the count, and what the count decodes on a request
	 * costs about 0.25 ms at most, in either twin: a WordPress shortcode step
	 * over 1 KB of markup
	 */
	public const SPARED_DECODE_BUDGET = 1024;
	
	/** what each value a step reads costs SPARED_DECODE_BUDGET beside its bytes: the Node twin's JSON step takes up to about 11 µs to refuse one */
	public const SPARED_STEP_COST = 64;
	
	/** the budget spent so far (spend()); a sub-request's and a copy's is its request's */
	protected int $spent = 0;
	
	/** the work count spent so far (spendWork()); a sub-request's and a copy's is its request's */
	protected int $workSpent = 0;
	
	/** the limits the request is judged under (limitWith()); a sub-request's and a copy's are its request's */
	protected ?array $limits = null;
	
	/** the work count the request may spend (limits()); a sub-request's and a copy's is its request's */
	protected int $workBudget = self::WORK_BUDGET;
	
	/** the upload bytes spent so far (spendFile()); a sub-request's and a copy's is its request's */
	protected int $fileSpent = 0;
	
	/** @var array<string, int> the upload budget each upload was charged so far (spendFile()), by its temp path */
	protected array $fileCharged = [];
	
	/**
	 * the weighted upload bytes the tests scanned so far, each in full
	 * (spendFile()); a sub-request's and a copy's is its request's
	 */
	protected int $fileRead = 0;
	
	/** the weighted bytes quantified regexes read whole so far without the JIT (spendRegex()); a sub-request's and a copy's is its request's */
	protected int $regexSpent = 0;
	
	/** the same, spent by the spellings and path readings beyond the URI decoded whole (spendRegex()'s $extra) */
	protected int $regexExtraSpent = 0;
	
	/** the weighted bytes quantified regexes that run in a line read whole so far (spendLinear()), and the same by the spellings beyond the URI decoded whole */
	protected array $regexLinearSpent = [0, 0];
	
	/** the weighted bytes the floor read so far under the JIT (floorCut()); a sub-request's and a copy's is its request's */
	protected int $floorSpent = 0;
	
	/** the weighted bytes the reads by words' starts spent so far (spendWords()); a sub-request's and a copy's is its request's */
	protected int $wordsSpent = 0;
	
	/** the weighted bytes the reads by two words' places spent so far (spendGap()); a sub-request's and a copy's is its request's */
	protected int $gapSpent = 0;
	
	/** the weighted bytes the reads of an upload past its weight spent so far (readUpload()); a sub-request's and a copy's is its request's */
	protected int $uploadReadSpent = 0;
	
	/** whether a read of an upload past its weight runs (readUpload()): every regex charge is its pool's then */
	protected bool $uploadRead = false;
	
	/** what the count decoded of its own so far (spendSpared()); a sub-request's and a copy's is its request's */
	protected int $sparedSpent = 0;
	
	/** @var array<string, mixed> what was computed once for this request (kept()): what judge() read, tally() reads again for free */
	protected array $kept = [];
	
	/** the request whose budget and decoded values this one shares — the batch a sub-request came in, the request a copy was made of; null for a request of its own */
	protected ?Facts $root = null;
	
	/**
	 * @param string $uri the request URI as decodeUri() reads it
	 * @param array<string, mixed> $query the query as the platform parsed it ($_GET)
	 * @param array<string, mixed> $form the form fields as the platform parsed them ($_POST); form() is what a rule reads
	 * @param array<string, string> $headers lowercase names
	 * @param array<string, mixed> $files field => the uploaded file's name (or names)
	 * @param ?Closure(): mixed $jsonReader a JSON body, decoded; it throws a LengthException for a body too large to read
	 * @param ?Closure(string): ?bool $can whether the signed-in user has a capability; null when the host cannot say
	 * @param ?Closure(string, string): ?bool $nonce whether a nonce is valid for an action; null when the host cannot say
	 * @param bool $callerKnown whether the host could tell who the caller is: false leaves `authed` a guess,
	 *     and what depends on it — a vpatch's anonymous or lacks:, a threat address — only observes
	 * @param ?Closure(string): ?bool $kses whether the host's HTML filter would change a value (WordPress:
	 *     wp_kses_post()); null when the host cannot say
	 * @param array<string, mixed> $uploads field => the upload's temp path (or paths), nested as $files nests the names
	 * @param ?Closure(string, int, bool): (string|int|null) $fileReader an upload's bytes by its temp path when it
	 *     is at most the int long, else its length, unread; with true its first bytes up to the int (fileHead()),
	 *     where the host can read a head; null when the host cannot read it
	 * @param list<Platform> $platforms the platform modules the kernel was given (Kernel::platforms()); anything else is ignored
	 * @param array<string, mixed> $options what a platform module reads of the host, by the module's own key (WordPress's REST prefix;
	 *     at a REST dispatch, the route its server matched)
	 * @param ?array<string, mixed> $request the host's request bag ($_REQUEST), whose values a request: target reads beside the
	 *     query's and the form's; null where the host has none
	 * @param ?Closure(): array{array<string, mixed>, bool} $formReader the form a rule reads where the platform parsed none
	 *     (formReader()), and whether it ran past FORM_CAP; null = $form is the form
	 * @param ?Closure(): ?string $rawReader the body as sent, whatever its type (raw()); null where the host hands none
	 * @param string $serverScript the script the server says runs, as serverScriptOf() reads it; '' where the host does not say
	 * @param ?string $sentUri the request URI as the host handed it, before any decoding (REQUEST_URI, the request target);
	 *     null where the caller has only a decoded one
	 * @param ?array{authed: bool, can?: ?Closure(string): ?bool, nonce?: ?Closure(string, string): ?bool,
	 *     session?: ?bool, staff?: ?bool} $standing
	 *     the caller the request stands as until its handler signs one in — who code outside a handler runs as (WordPress's user
	 *     at plugins_loaded) — signed in or not, and the host's answers for them; null where the host tells one caller (stood())
	 * @param ?bool $session whether the host proved the caller by a browser session it checked (WordPress: the login cookie,
	 *     its session token verified): false for a credential the client sends itself — an application password, a token —
	 *     whose Sec-Fetch-Site is the client's own word; null where the host does not say. Only true confirms a step back
	 *     (Kernel::stepBack())
	 * @param ?string $who the host's opaque token for the browser session that sent the request (WordPress: a keyed hash of
	 *     the login cookie), never read but to tell one session from another: a refusal keeps an offer for it
	 *     (Kernel::offered()), and only the same token confirms it (Kernel::stepBack()); at most WHO_MAX bytes, '' or
	 *     longer is none; null where the host has none
	 * @param bool $caseless true where the host routes a path without case (a Windows server): a `path` condition then
	 *     reads it without case whatever its `ci`
	 * @param ?array<int|string, mixed> $roles the names of the roles that carry an administrator's rights on this host
	 *     (WordPress's `administrator`), as a request spells them: a request that names one carries a mark
	 *     (Kernel::markOf()). Read by rolesOf(); none where the host gives none
	 * @param ?bool $staff whether the signed-in caller is one of the people who run the site (WordPress: who may edit
	 *     posts): false for a member who only has an account, null where the host does not say. A member is armed as a
	 *     visitor is (Kernel::arm()), and `lacks:staff` is answered by this alone (can())
	 */
	public function __construct(
		public readonly string $method,
		public readonly string $uri,
		public readonly string $ua,
		public readonly string $ip,
		public readonly bool $authed = false,
		protected ?Closure $bodyReader = null,
		public readonly string $user = '',
		public readonly array $query = [],
		public readonly array $form = [],
		public readonly array $cookies = [],
		public readonly array $headers = [],
		public readonly array $files = [],
		protected ?Closure $jsonReader = null,
		protected ?Closure $can = null,
		protected ?Closure $nonce = null,
		public readonly bool $callerKnown = true,
		protected ?Closure $kses = null,
		public readonly array $uploads = [],
		protected ?Closure $fileReader = null,
		array $platforms = [],
		public readonly array $options = [],
		public readonly ?array $request = null,
		protected ?Closure $formReader = null,
		protected ?Closure $rawReader = null,
		protected string $serverScript = '',
		protected ?string $sentUri = null,
		protected ?array $standing = null,
		public readonly ?bool $session = null,
		?string $who = null,
		public readonly bool $caseless = false,
		?array $roles = null,
		public readonly ?bool $staff = null,
	)
	{
		$this->platforms = array_values(array_filter(
			$platforms,
			static fn(mixed $platform): bool => $platform instanceof Platform,
		));
		$this->standing = self::standingOf($standing);
		$this->who = $who !== null && $who !== '' && strlen($who) <= self::WHO_MAX ? $who : null;
		$this->roles = self::rolesOf($roles);
	}
	
	/**
	 * The roles a host says carry an administrator's rights, as a mark is
	 * read by them (Kernel::markOf()): the names in ASCII lower case, each
	 * once, ROLES_MAX at most, the longest one's length, and the pattern
	 * that finds a claim inside a text — `role… :` or `role… =`, then a
	 * name, alone or in a list. Null for none; what this gave is kept as it
	 * is, for a copy of the request
	 *
	 * @param ?array<int|string, mixed> $given
	 * @return ?array{names: list<string>, longest: int, claim: string}
	 */
	public static function rolesOf(
		?array $given,
	): ?array
	{
		if($given === null || isset($given['names'], $given['longest'], $given['claim']))
		{
			return $given;
		}
		$names = [];
		$longest = 0;
		foreach($given as $name)
		{
			$lower = is_string($name) && preg_match(self::ROLE, $name) === 1 ? strtolower($name) : '';
			if($lower !== '' && count($names) < self::ROLES_MAX && in_array($lower, $names, true) === false)
			{
				$names[] = $lower;
				$longest = max($longest, strlen($lower));
			}
		}
		if($names === [])
		{
			return null;
		}
		$any = implode('|', array_map(static fn(string $name): string => str_replace('.', '\\.', $name), $names));
		// `role`, the rest of its key, `:` or `=`, then the name: at once, or as one of a list's; a name is no part
		// of a longer word
		$before = 'role[a-z0-9_]{0,24}["\']?[\t\n\r ]{0,4}[:=][\t\n\r ]{0,4}(?:["\']?|\[[^\]]{0,256}?(?<![A-Za-z0-9_-]))';
		
		return [
			'names' => $names,
			'longest' => $longest,
			'claim' => '~' . $before . '(' . $any . ')(?![A-Za-z0-9_-])~i',
		];
	}
	
	/**
	 * A standing caller as stood() reads it: signed in only when `authed` is
	 * true, each answer a closure or none, `session` as the host said it;
	 * null for none given
	 *
	 * @return ?array{authed: bool, can: ?Closure, nonce: ?Closure, session: ?bool, staff: ?bool}
	 */
	protected static function standingOf(
		?array $standing,
	): ?array
	{
		if($standing === null)
		{
			return null;
		}
		$can = $standing['can'] ?? null;
		$nonce = $standing['nonce'] ?? null;
		
		return [
			'authed' => ($standing['authed'] ?? false) === true,
			'can' => is_callable($can) ? Closure::fromCallable($can) : null,
			'nonce' => is_callable($nonce) ? Closure::fromCallable($nonce) : null,
			'session' => is_bool($standing['session'] ?? null) ? $standing['session'] : null,
			'staff' => is_bool($standing['staff'] ?? null) ? $standing['staff'] : null,
		];
	}
	
	/**
	 * This request as the caller it stands as (the constructor's $standing):
	 * known, signed in as that caller is, the host's answers theirs — what a
	 * rule whose code runs outside a handler is judged as (Kernel::callerOf()).
	 * Every read goes through this request, as for withPlatforms(), and the
	 * budgets are this request's. This request itself where the host told one
	 * caller
	 */
	public function stood(): self
	{
		if($this->standing === null)
		{
			return $this;
		}
		
		return $this->kept('stood', function(): self
		{
			$standing = (array)$this->standing;
			$copy = new self(
				$this->method,
				$this->uri,
				$this->ua,
				$this->ip,
				$standing['authed'],
				fn(): array => [$this->body(), $this->bodyWasCapped()],
				$this->user,
				$this->query,
				$this->form,
				$this->cookies,
				$this->headers,
				$this->files,
				$this->jsonThrough(...),
				$standing['can'],
				$standing['nonce'],
				true,
				fn(string $value): ?bool => $this->htmlUnsafe($value),
				$this->uploads,
				fn(string $path, int $max): string|int|null => $this->fileContent($path, $max),
				$this->platforms,
				$this->options,
				$this->request,
				$this->formReader === null ? null : fn(): array => [$this->form(), $this->formUnread()],
				$this->rawReader === null ? null : fn(): ?string => $this->raw(),
				$this->serverScript,
				$this->sentUri,
				session: $standing['session'],
				who: $this->who,
				caseless: $this->caseless,
				roles: $this->roles,
				staff: $standing['staff'],
			);
			$copy->outer = $this->outer;
			$copy->jsonFor = $this->jsonFor;
			$copy->root = $this->root ?? $this;
			
			return $copy;
		});
	}
	
	/**
	 * This request as the caller known for it: the one the host tells where
	 * it can tell one, else the one the request stands as (stood()) — whom
	 * the threat section, a match rule's report and a rate rule's are told by
	 */
	public function known(): self
	{
		return $this->callerKnown ? $this : $this->stood();
	}
	
	/**
	 * A request inside this one as the handler it reaches sees it — a
	 * platform module shapes it (a WordPress batch's sub-request): its method,
	 * URI, query, form, JSON body and headers, and this request's caller,
	 * host answers, platforms and options, whom the platform runs it as. Its
	 * handler also reads the superglobals, which stay this request's: its
	 * cookies, uploads, query, form and headers count beside the
	 * sub-request's own (Kernel::values()), and its host is this request's
	 *
	 * @param array<string, string> $headers lowercase names
	 * @param ?string $sentUri the sub-request's URI as the request sent it, before any decoding; null where the caller has none
	 * @param array<string, mixed> $options what a module reads of this handler, over this request's options (Facts::$options):
	 *     WordPress's route as its REST server matched it; a null value takes the request's own out
	 */
	public function derived(
		string $method,
		string $uri,
		array $query,
		array $form,
		mixed $json,
		array $headers,
		?string $sentUri = null,
		array $options = [],
	): self
	{
		$sub = new self(
			$method,
			$uri,
			$this->ua,
			$this->ip,
			$this->authed,
			null,
			$this->user,
			$query,
			$form,
			[],
			$headers,
			[],
			static fn(): mixed => $json,
			$this->can,
			$this->nonce,
			$this->callerKnown,
			$this->kses,
			platforms: $this->platforms,
			options: $options + $this->options,
			sentUri: $sentUri,
			standing: $this->standing,
			session: $this->session,
			who: $this->who,
			caseless: $this->caseless,
			roles: $this->roles,
			staff: $this->staff,
		);
		$sub->outer = $this;
		// a batch's thousand sub-requests spend their request's one budget
		$sub->root = $this->root ?? $this;
		
		return $sub;
	}
	
	/**
	 * This request read with other platform modules — a kernel's, when the
	 * adapter handed Facts fewer (Kernel::judge(), tally()). Every read goes
	 * through this request, so its body, uploads and the host's answers are
	 * read once whichever asks, and what a report says of the body holds for
	 * both. A JSON body is decoded anew only by fromServer()'s reader, off the
	 * input's one read, and then takes the modules' JSON types too; a reader
	 * the adapter built stays its own. One copy per module set: judge() and
	 * tally() read the same one, so what the first read the second has; a
	 * form the kernel parses itself is parsed once, through this request
	 *
	 * @param list<Platform> $platforms
	 */
	public function withPlatforms(
		array $platforms,
	): self
	{
		$names = implode(
			',',
			array_map(
				static fn(mixed $platform): string => $platform instanceof Platform ? $platform->name() : '',
				$platforms,
			),
		);
		
		return $this->kept('with:' . $names, function() use ($platforms): self
		{
			$copy = new self(
				$this->method,
				$this->uri,
				$this->ua,
				$this->ip,
				$this->authed,
				fn(): array => [$this->body(), $this->bodyWasCapped()],
				$this->user,
				$this->query,
				$this->form,
				$this->cookies,
				$this->headers,
				$this->files,
				$this->jsonFor === null ? $this->jsonThrough(...) : ($this->jsonFor)($platforms),
				fn(string $capability): ?bool => $this->can($capability),
				fn(string $action, string $value): ?bool => $this->nonceValid($action, $value),
				$this->callerKnown,
				fn(string $value): ?bool => $this->htmlUnsafe($value),
				$this->uploads,
				fn(string $path, int $max): string|int|null => $this->fileContent($path, $max),
				$platforms,
				$this->options,
				$this->request,
				$this->formReader === null ? null : fn(): array => [$this->form(), $this->formUnread()],
				$this->rawReader === null ? null : fn(): ?string => $this->raw(),
				$this->serverScript,
				$this->sentUri,
				$this->standing,
				$this->session,
				$this->who,
				$this->caseless,
				$this->roles,
				$this->staff,
			);
			$copy->outer = $this->outer;
			$copy->jsonFor = $this->jsonFor;
			$copy->root = $this->root ?? $this;
			
			return $copy;
		});
	}
	
	/**
	 * This request without the parameters named: gone from its query, its
	 * form, its request bag and the top level of its JSON body; every other
	 * read goes through this request, as for withPlatforms(), and its budgets
	 * are this request's. What a machine's block is judged again on for a
	 * request that signs in (Kernel::asideFor())
	 *
	 * @param list<string> $names
	 */
	public function without(
		array $names,
	): self
	{
		return $this->kept('without:' . implode("\0", $names), function() use ($names): self
		{
			// PHP reads a numeric name as an int key: compared as the text it came as
			$drop = static fn(array $bag): array => array_filter(
				$bag,
				static fn(int|string $name): bool => in_array((string)$name, $names, true) === false,
				ARRAY_FILTER_USE_KEY,
			);
			$copy = new self(
				$this->method,
				$this->uri,
				$this->ua,
				$this->ip,
				$this->authed,
				fn(): array => [$this->body(), $this->bodyWasCapped()],
				$this->user,
				$drop($this->query),
				$drop($this->form),
				$this->cookies,
				$this->headers,
				$this->files,
				function() use ($drop): mixed
				{
					// past the cap it is unread here too (jsonThrough()); a list has no names
					$json = $this->jsonThrough();
					
					return is_array($json) && array_is_list($json) === false ? $drop($json) : $json;
				},
				fn(string $capability): ?bool => $this->can($capability),
				fn(string $action, string $value): ?bool => $this->nonceValid($action, $value),
				$this->callerKnown,
				fn(string $value): ?bool => $this->htmlUnsafe($value),
				$this->uploads,
				fn(string $path, int $max): string|int|null => $this->fileContent($path, $max),
				$this->platforms,
				$this->options,
				$this->request === null ? null : $drop($this->request),
				$this->formReader === null ? null : fn(): array => [$drop($this->form()), $this->formUnread()],
				$this->rawReader === null ? null : fn(): ?string => $this->raw(),
				$this->serverScript,
				$this->sentUri,
				$this->standing,
				$this->session,
				$this->who,
				$this->caseless,
				$this->roles,
				$this->staff,
			);
			$copy->outer = $this->outer;
			$copy->root = $this->root ?? $this;
			
			return $copy;
		});
	}
	
	/**
	 * Whether the request's budget still covers a test of this cost, which is
	 * spent: false past DECODED_BUDGET, where the rest goes unread
	 */
	public function spend(
		int $cost = 1,
	): bool
	{
		$root = $this->root ?? $this;
		$root->spent+= $cost;
		
		return $root->spent <= self::DECODED_BUDGET;
	}
	
	/** the budget left: what a decode step need still build */
	public function remaining(): int
	{
		return max(0, self::DECODED_BUDGET - ($this->root ?? $this)->spent);
	}
	
	/**
	 * Whether the request's work count still covers this cost, which is
	 * spent: false past WORK_BUDGET, where the conditions left hold unread
	 */
	public function spendWork(
		int $cost,
	): bool
	{
		$root = $this->root ?? $this;
		$root->workSpent+= $cost;
		
		return $root->workSpent <= $root->workBudget;
	}
	
	/** what the work count left (spendWork()): below zero once a cost ran past it */
	public function workLeft(): int
	{
		$root = $this->root ?? $this;
		
		return $root->workBudget - $root->workSpent;
	}
	
	/**
	 * The limits of the ruleset the request is judged under
	 * (Ruleset::limitsOf()), as the judge handed them (limitWith()); the
	 * shipped ones (Ruleset::LIMITS) before. A copy's and a sub-request's
	 * are its request's
	 *
	 * @return array<string, int|bool>
	 */
	public function limits(): array
	{
		return ($this->root ?? $this)->limits ?? Ruleset::LIMITS;
	}
	
	/** hands the request the limits of the ruleset it is judged under (Ruleset::limitsOf()), before a rule reads it */
	public function limitWith(
		array $limits,
	): void
	{
		$root = $this->root ?? $this;
		$root->limits = $limits;
		$root->workBudget = $limits['work_budget'];
	}
	
	/**
	 * Whether the request's upload budgets still cover a test of this cost,
	 * which is spent only then: an upload cut leaves the rest to the next.
	 * An upload's $path is charged FILE_BUDGET once at the heaviest cost a
	 * test read it with, so every rule reading one upload holds what the
	 * costliest of them weighs it at; FILE_READS_BUDGET is charged the cost
	 * in full each time, as each test scans the upload again
	 */
	public function spendFile(
		int $cost,
		?string $path = null,
	): bool
	{
		$root = $this->root ?? $this;
		$charged = $path === null ? 0 : ($root->fileCharged[$path] ?? 0);
		if($cost - $charged > self::FILE_BUDGET - $root->fileSpent)
		{
			return false;
		}
		// a test scans the upload whatever an earlier one held of it
		if($cost > self::FILE_READS_BUDGET - $root->fileRead)
		{
			return false;
		}
		$root->fileSpent+= max(0, $cost - $charged);
		$root->fileRead+= $cost;
		if($path !== null)
		{
			$root->fileCharged[$path] = max($charged, $cost);
		}
		
		return true;
	}
	
	/** the upload budget left: the most a test of weight 1 may still read, of $path what was charged for it already too */
	public function fileRemaining(
		?string $path = null,
	): int
	{
		$root = $this->root ?? $this;
		
		return self::FILE_BUDGET - $root->fileSpent + ($path === null ? 0 : ($root->fileCharged[$path] ?? 0));
	}
	
	/** whether what the count may decode of its own still covers this cost, which is spent only then (SPARED_DECODE_BUDGET) */
	public function spendSpared(
		int $cost,
	): bool
	{
		$root = $this->root ?? $this;
		if($cost > self::SPARED_DECODE_BUDGET - $root->sparedSpent)
		{
			return false;
		}
		$root->sparedSpent+= $cost;
		
		return true;
	}
	
	/** what the count may still decode of its own (spendSpared()) */
	public function sparedRemaining(): int
	{
		return self::SPARED_DECODE_BUDGET - ($this->root ?? $this)->sparedSpent;
	}
	
	/**
	 * Whether a quantified regex that runs in a line here may read a value
	 * of these weighted bytes (Kernel::linearWeighted()) whole, which are
	 * spent only then: against REGEX_LINEAR_BUDGET_JIT under the JIT,
	 * REGEX_LINEAR_BUDGET_INTERPRETED without it, a spelling or path
	 * reading beyond the URI decoded whole ($extra) against a budget of its
	 * own. Every read is charged in full, so the budget bounds what every
	 * rule reads, however many read one body. $spend false asks alone.
	 * While an upload past its weight is read (readUpload()), every charge
	 * is that read's pool's
	 */
	public function spendLinear(
		int $bytes,
		bool $extra = false,
		?bool $jit = null,
		bool $spend = true,
	): bool
	{
		$root = $this->root ?? $this;
		if($bytes > $this->linearLeft($extra, $jit))
		{
			return false;
		}
		if($spend === false)
		{
			return true;
		}
		if($root->uploadRead)
		{
			$root->uploadReadSpent+= $bytes;
		}
		else
		{
			$root->regexLinearSpent[$extra ? 1 : 0]+= $bytes;
		}
		
		return true;
	}
	
	/** what the request may still spend on reads in a line (spendLinear()); while an upload past its weight is read, what its pool left */
	public function linearLeft(
		bool $extra = false,
		?bool $jit = null,
	): int
	{
		$root = $this->root ?? $this;
		if($root->uploadRead)
		{
			return $this->uploadReadLeft($jit);
		}
		
		return (($jit ?? self::jit()) ? self::REGEX_LINEAR_BUDGET_JIT : self::REGEX_LINEAR_BUDGET_INTERPRETED) - $root->regexLinearSpent[$extra ? 1 : 0];
	}
	
	/**
	 * How many of a value's first $bytes the floor reads (Kernel::regexRead()),
	 * its read of all $length bytes weighing $weighted: under the JIT those
	 * FLOOR_BUDGET_JIT still pays for, spent then, and the first
	 * REGEX_SUBJECT_CAP at least; without the JIT all of them, the host's
	 * pcre.backtrack_limit bounding the read. $spend false asks alone
	 */
	public function floorCut(
		int $bytes,
		int $length,
		int $weighted,
		bool $jit,
		bool $spend = true,
	): int
	{
		if($jit === false)
		{
			return $bytes;
		}
		$root = $this->root ?? $this;
		// what a byte weighs, a start's own cost in it
		$each = max(intdiv($weighted, max($length, 1)), 1);
		$paid = min($bytes, intdiv($this->floorLeft(), $each));
		if($spend)
		{
			$root->floorSpent+= $paid * $each;
		}
		
		return max($paid, min($bytes, self::REGEX_SUBJECT_CAP));
	}
	
	/** what the floor may still read under the JIT (floorCut()) */
	public function floorLeft(): int
	{
		return self::FLOOR_BUDGET_JIT - ($this->root ?? $this)->floorSpent;
	}
	
	/**
	 * Whether a read by a lean pattern's words' starts (Kernel::wordsRead())
	 * may spend these weighted bytes, spent only then: against
	 * WORDS_BUDGET_JIT under the JIT and WORDS_BUDGET_INTERPRETED without it,
	 * a pool no other read spends; while an upload past its weight is read,
	 * that read's pool (readUpload()). Every read is charged in full, as
	 * spendLinear() charges it
	 */
	public function spendWords(
		int $bytes,
		?bool $jit = null,
	): bool
	{
		$root = $this->root ?? $this;
		if($bytes > $this->wordsLeft($jit))
		{
			return false;
		}
		if($root->uploadRead)
		{
			$root->uploadReadSpent+= $bytes;
		}
		else
		{
			$root->wordsSpent+= $bytes;
		}
		
		return true;
	}
	
	/** what the reads by words' starts may still spend (spendWords()); while an upload past its weight is read, what its pool left */
	public function wordsLeft(
		?bool $jit = null,
	): int
	{
		$root = $this->root ?? $this;
		
		return $root->uploadRead ? $this->uploadReadLeft($jit)
			: (($jit ?? self::jit()) ? self::WORDS_BUDGET_JIT : self::WORDS_BUDGET_INTERPRETED) - $root->wordsSpent;
	}
	
	/**
	 * Whether a read by two words' places (Kernel::gapRead()) may spend
	 * these weighted bytes, spent only then: against GAP_BUDGET_JIT under the
	 * JIT and GAP_BUDGET_INTERPRETED without it, a pool no other read spends,
	 * the reads by words' starts' pool neither; while an upload past its
	 * weight is read, that read's pool (readUpload()). Each read is charged in
	 * full, a subject's scans as often as a rule reads it, so the pool
	 * bounds what the request reads this way
	 */
	public function spendGap(
		int $bytes,
		?bool $jit = null,
	): bool
	{
		$root = $this->root ?? $this;
		if($bytes > $this->gapLeft($jit))
		{
			return false;
		}
		if($root->uploadRead)
		{
			$root->uploadReadSpent+= $bytes;
		}
		else
		{
			$root->gapSpent+= $bytes;
		}
		
		return true;
	}
	
	/** what the reads by two words' places may still spend (spendGap()); while an upload past its weight is read, what its pool left */
	public function gapLeft(
		?bool $jit = null,
	): int
	{
		$root = $this->root ?? $this;
		
		return $root->uploadRead ? $this->uploadReadLeft($jit)
			: (($jit ?? self::jit()) ? self::GAP_BUDGET_JIT : self::GAP_BUDGET_INTERPRETED) - $root->gapSpent;
	}
	
	/**
	 * $read run as a read of an upload past what its test's weight reads
	 * (Kernel::contents()): every charge it makes to the linear budget, the
	 * words' pool or the gap's (spendLinear(), spendWords(), spendGap()) is
	 * UPLOAD_READ_BUDGET_JIT's or UPLOAD_READ_BUDGET_INTERPRETED's, and a
	 * whole read without the JIT (spendRegex()) is refused, so no other read
	 * spends what it spends
	 */
	public function readUpload(
		Closure $read,
	): mixed
	{
		$root = $this->root ?? $this;
		$was = $root->uploadRead;
		$root->uploadRead = true;
		try
		{
			return $read();
		}
		finally
		{
			$root->uploadRead = $was;
		}
	}
	
	/**
	 * whether a read of an upload past its weight runs (readUpload()): the
	 * linear budget and both pools are its one pool then
	 */
	public function readsUpload(): bool
	{
		return ($this->root ?? $this)->uploadRead;
	}
	
	/** what the reads of an upload past its weight may still spend (readUpload()) */
	public function uploadReadLeft(
		?bool $jit = null,
	): int
	{
		return (($jit ?? self::jit()) ? self::UPLOAD_READ_BUDGET_JIT : self::UPLOAD_READ_BUDGET_INTERPRETED) - ($this->root ?? $this)->uploadReadSpent;
	}
	
	/**
	 * Whether a quantified regex may read a value of these weighted bytes
	 * whole without the JIT, which are spent only then: against
	 * REGEX_WHOLE_BUDGET_INTERPRETED, a spelling or path reading beyond the
	 * URI decoded whole ($extra) against a budget of its own
	 */
	public function spendRegex(
		int $bytes,
		bool $extra = false,
	): bool
	{
		$root = $this->root ?? $this;
		// a read of an upload past its weight reads nothing whole here: this budget is the values' (readUpload())
		if($root->uploadRead)
		{
			return false;
		}
		$spent = $extra ? $root->regexExtraSpent : $root->regexSpent;
		if($bytes > self::REGEX_WHOLE_BUDGET_INTERPRETED - $spent)
		{
			return false;
		}
		if($extra)
		{
			$root->regexExtraSpent+= $bytes;
		}
		else
		{
			$root->regexSpent+= $bytes;
		}
		
		return true;
	}
	
	/** whether PCRE runs with its JIT here: built in and pcre.jit on */
	public static function jit(): bool
	{
		// asked for every regex read: the setting's answer kept by its text, as a test may change it
		static $known = [];
		$setting = (string)ini_get('pcre.jit');
		
		return $known[$setting]??= PCRE_JIT_SUPPORT && filter_var($setting, FILTER_VALIDATE_BOOLEAN);
	}
	
	/**
	 * What a test over an upload's bytes weighs on the engine that runs it:
	 * PCRE's interpreter where its JIT is off or not built in, a regex there
	 * by its $pattern as the pull weighed it ($stored: Kernel::unpacked()) — its atoms when it holds no
	 * quantifier, else FILE_WEIGHTS_INTERPRETED weighted by its cost; a
	 * regex test without a pattern weighs as one with `+`
	 */
	public static function fileWeight(
		string $test,
		?string $pattern = null,
		bool $ci = true,
		mixed $stored = null,
	): int
	{
		$weighs = $pattern !== null && ($test === 'regex' || $test === 'not_regex') ? Kernel::unpacked($stored, $pattern, $ci) : null;
		// the JIT runs a pattern without its early exit as slowly as the interpreter does (RegexGate::loops())
		$loops = $weighs !== null && $weighs['loops'];
		if((self::jit() === false || $loops) && isset(self::FILE_WEIGHTS_INTERPRETED[$test]))
		{
			if(($test !== 'regex' && $test !== 'not_regex') || $pattern === null)
			{
				return self::FILE_WEIGHTS_INTERPRETED[$test];
			}
			$width = $weighs['width'];
			
			// a pattern without a quantifier reads each start once over: its atoms set its cost, never past a quantified one's
			return $width !== null
				? min(self::FILE_WEIGHTS_INTERPRETED[$test], max(1, self::LINEAR_ATOM_WEIGHT * $width))
				: Kernel::weighted(self::FILE_WEIGHTS_INTERPRETED[$test], $pattern, $ci, $weighs);
		}
		
		return self::FILE_WEIGHTS[$test] ?? 1;
	}
	
	/** what was computed once for this request under a key: what judge() read, tally() reads again for free */
	public function kept(
		string $key,
		Closure $compute,
	): mixed
	{
		if(array_key_exists($key, $this->kept) === false)
		{
			$this->kept[$key] = $compute();
		}
		
		return $this->kept[$key];
	}
	
	/**
	 * What $compute answered for this request under a key, kept beside what
	 * it read ($reads): asked again with identical reads (===), the kept
	 * answer; with other reads it computes again and keeps nothing, so the
	 * kept answer stays the one for the first reads
	 */
	public function keptAs(
		string $key,
		array $reads,
		Closure $compute,
	): mixed
	{
		if(array_key_exists($key, $this->kept) === false)
		{
			$answer = $compute();
			$this->kept[$key] = [$reads, $answer];
			
			return $answer;
		}
		
		return $this->kept[$key][0] === $reads ? $this->kept[$key][1] : $compute();
	}
	
	/** the same, shared with the request this one derives from (its batch, the request it copies): a value decoded once whichever reads it */
	public function keptShared(
		string $key,
		Closure $compute,
	): mixed
	{
		return ($this->root ?? $this)->kept($key, $compute);
	}
	
	/** whether keptShared() holds a value under a key, never computing one */
	public function hasShared(
		string $key,
	): bool
	{
		return array_key_exists($key, ($this->root ?? $this)->kept);
	}
	
	/** this request's JSON body as a copy's reader hands it over (withPlatforms()): unread there too */
	protected function jsonThrough(): mixed
	{
		$json = $this->json();
		if($this->jsonUnread())
		{
			throw new LengthException('a JSON body past what the kernel reads');
		}
		
		return $json;
	}
	
	/** the request this sub-request came in; null for a request of its own */
	public function outer(): ?Facts
	{
		return $this->outer;
	}
	
	/**
	 * The request as the client sent it: the one a sub-request came in or a
	 * copy was made of, this one where it is that request — whose headers
	 * and method the browser wrote, never a batch item's own nor the method
	 * an app runs it as (Kernel::offered())
	 */
	public function sent(): Facts
	{
		return $this->root ?? $this;
	}
	
	/**
	 * The bytes trimmed around a host (hostOf()): the blanks PHP's trim()
	 * and JavaScript's both take. A NUL, a form feed and a no-break space
	 * stay part of the host, which then is no host of the site's: each is
	 * trimmed by one of the two languages alone
	 */
	public const HOST_BLANKS = " \t\n\r\x0B";
	
	/** the host the request named (its Host header) as authorityHost() reads one: '' when it named none */
	public function host(): string
	{
		// a sub-request runs on the site its batch reached
		if($this->outer !== null)
		{
			return $this->outer->host();
		}
		
		return self::hostOf((string)($this->headers['host'] ?? ''));
	}
	
	/**
	 * A host and port as a host: the port gone (an IPv6 address keeps its
	 * brackets), lower case, no trailing dot. HOST_BLANKS alone are trimmed
	 * around it, the same bytes in both kernels
	 */
	public static function hostOf(
		string $hostPort,
	): string
	{
		$host = trim($hostPort, self::HOST_BLANKS);
		// the port: digits alone after the last `:`, found from its end; a regex would start at every `:`
		$colon = strrpos($host, ':');
		if($colon !== false && strspn($host, '0123456789', $colon + 1) === strlen($host) - $colon - 1)
		{
			$host = substr($host, 0, $colon);
		}
		
		return rtrim(strtolower($host), '.');
	}
	
	/**
	 * @param array<string, mixed> $server the request's server parameters ($_SERVER or a PSR-7 equivalent)
	 * @param array<string, mixed> $post the parsed form fields ($_POST) — files never
	 * @param ?callable(): string $input the raw body reader (fn() => file_get_contents('php://input')), called once at most
	 * @param string $user who a `user`-keyed rate rule counts: the signed-in identity, or the name a login POST tries ('' = none, the rule is skipped)
	 * @param ?array<string, mixed> $get the parsed query ($_GET); null = the raw URI's query through parse_str
	 * @param array<string, mixed> $cookies the parsed cookies ($_COOKIE)
	 * @param array<string, mixed> $files the uploads ($_FILES): their names, and their temp files for a file-content condition
	 * @param ?callable(string): ?bool $can whether the signed-in user has a capability (a vpatch's `lacks:`)
	 * @param ?callable(string, string): ?bool $nonce whether a nonce is valid for an action (a vpatch's nonce test)
	 * @param bool $callerKnown whether the host could tell who the caller is (Facts::$callerKnown)
	 * @param ?callable(string): ?bool $kses whether the host's HTML filter would change a value (a vpatch's unsafe_html)
	 * @param ?callable(string, int, bool): (string|int|null) $fileReader an upload's bytes by its temp path, its
	 *     length past the int, with true its head up to the int; null reads PHP's own (uploadReader())
	 * @param list<Platform> $platforms the platform modules the kernel was given (Kernel::platforms())
	 * @param array<string, scalar> $options what a platform module reads of the host (Facts::$options)
	 * @param ?array<string, mixed> $request the host's request bag ($_REQUEST), read by a request: target beside the query and the form
	 * @param ?array{authed: bool, can?: ?callable(string): ?bool, nonce?: ?callable(string, string): ?bool, session?: ?bool} $standing
	 *     the caller the request stands as until its handler signs one in (the constructor's); null where the host tells one caller
	 * @param ?bool $session whether the host proved the caller by a browser session it checked (Facts::$session)
	 * @param ?string $who the host's token for the browser session that sent the request (Facts::$who)
	 * @param ?array<int|string, mixed> $roles the names of the roles that carry an administrator's rights (the
	 *     constructor's)
	 * @param ?bool $staff whether the signed-in caller is one of the people who run the site (Facts::$staff)
	 */
	public static function fromServer(
		array $server,
		array $post = [],
		?callable $input = null,
		bool $authed = false,
		?string $ip = null,
		string $user = '',
		?array $get = null,
		array $cookies = [],
		array $files = [],
		?callable $can = null,
		?callable $nonce = null,
		bool $callerKnown = true,
		?callable $kses = null,
		?callable $fileReader = null,
		array $platforms = [],
		array $options = [],
		?array $request = null,
		?array $standing = null,
		?bool $session = null,
		?string $who = null,
		bool $caseless = false,
		?array $roles = null,
		?bool $staff = null,
	): self
	{
		$uri = is_string($server['REQUEST_URI'] ?? null) ? $server['REQUEST_URI'] : '/';
		$method = is_string($server['REQUEST_METHOD'] ?? null) ? $server['REQUEST_METHOD'] : 'GET';
		if($get === null)
		{
			// the RAW query, as PHP would have parsed it — the URI is decoded below (decodeUri())
			parse_str(self::rawQuery($uri), $get);
		}
		$contentType = is_string($server['CONTENT_TYPE'] ?? null) ? $server['CONTENT_TYPE'] : '';
		// the body's reader, the JSON readers and every copy's share one read: an input that cannot be rewound hands a second read nothing
		$input = $input === null ? null : self::readOnce($input);
		// a form PHP left out of $_POST (PUT, PATCH, DELETE) is the kernel's to parse, as the app parses it, once a rule asks
		$formReader = self::formReader($contentType, $post, $input);
		
		$facts = new self(
			$method,
			self::decodeUri($uri),
			is_string($server['HTTP_USER_AGENT'] ?? null) ? $server['HTTP_USER_AGENT'] : '',
			$ip ?? (is_string($server['REMOTE_ADDR'] ?? null) ? $server['REMOTE_ADDR'] : ''),
			$authed,
			self::bodyReader($contentType, $post, $input),
			$user,
			$get,
			$post,
			$cookies,
			self::headersOf($server),
			self::fileNames($files),
			self::jsonReader($contentType, $input, platforms: $platforms),
			$can === null ? null : Closure::fromCallable($can),
			$nonce === null ? null : Closure::fromCallable($nonce),
			$callerKnown,
			$kses === null ? null : Closure::fromCallable($kses),
			self::uploadPaths($files),
			$fileReader === null ? self::uploadReader() : Closure::fromCallable($fileReader),
			$platforms,
			$options,
			$request,
			$formReader,
			$input === null ? null : static function() use ($input): ?string
			{
				$raw = $input();
				
				return is_string($raw) ? $raw : null;
			},
			self::serverScriptOf($server),
			$uri,
			$standing,
			$session,
			$who,
			$caseless,
			$roles,
			$staff,
		);
		$facts->jsonFor = static fn(array $platforms): ?Closure => self::jsonReader(
			$contentType,
			$input,
			platforms: $platforms,
		);
		
		return $facts;
	}
	
	/**
	 * The script the server says runs — SCRIPT_NAME, set after its rewrite
	 * (Apache, nginx's $fastcgi_script_name, LiteSpeed, Caddy) — in the
	 * path's spelling: a `?` or `#` in it as `%3F` or `%23`, as decodeUri()
	 * keeps them, slash runs and dot segments resolved. '' where it is unset,
	 * no path, no `.php` (a CGI host names its php.cgi there), or names
	 * another file than SCRIPT_FILENAME, the file that runs: a config that
	 * gets it wrong reads as one that says nothing. On Windows a short name
	 * in it (8.3, `WP-CON~1`) is the long one the file system holds
	 * (longNamed()); where the params say nothing, so is one in the
	 * request's path that names a file under DOCUMENT_ROOT
	 * (shortNamedScript())
	 *
	 * @param array<string, mixed> $server the request's server parameters ($_SERVER or a PSR-7 equivalent)
	 */
	public static function serverScriptOf(
		array $server,
	): string
	{
		$name = $server['SCRIPT_NAME'] ?? null;
		$file = $server['SCRIPT_FILENAME'] ?? null;
		if(is_string($name) === false
			|| is_string($file) === false
			|| str_starts_with($name, '/') === false
			|| preg_match('~\.php$~i', $name) !== 1)
		{
			return self::shortNamedScript($server);
		}
		// the file's name, behind either separator: a Windows host's SCRIPT_FILENAME uses `\`
		$base = substr($name, (int)strrpos($name, '/') + 1);
		$tail = substr($file, -strlen($base) - 1);
		if($base === '' || ($tail !== '/' . $base && $tail !== '\\' . $base))
		{
			return self::shortNamedScript($server);
		}
		$script = self::normalPath(strtr($name, ['?' => '%3F', '#' => '%23']));
		
		// IIS serves a file by its short name where the volume keeps them: only a Windows host's file system has them
		return DIRECTORY_SEPARATOR === '\\' && preg_match(self::SHORT_NAME, $script) === 1 ? self::longNamed($script, $file) : $script;
	}
	
	/**
	 * A script's path with each Windows short-name segment (8.3,
	 * `WP-CON~1`) the long name the file system holds: realpath() of the
	 * file that runs ($file, SCRIPT_FILENAME) names every folder by its long
	 * name, and its segments are laid over the path's from the end, the file
	 * over the last one. PHP's realpath cache keeps the answer for the
	 * process. The path as it is where the file cannot be resolved, which
	 * IIS does not serve either
	 */
	public static function longNamed(
		string $path,
		string $file,
	): string
	{
		$real = realpath($file);
		if($real === false)
		{
			return $path;
		}
		$long = explode('/', strtr($real, '\\', '/'));
		$segments = explode('/', $path);
		for($back = 1; $back < count($segments) && $back <= count($long); $back++)
		{
			// a segment that is no short name keeps the case and the alias it was sent with
			if(preg_match(self::SHORT_NAME, '/' . $segments[count($segments) - $back]) === 1)
			{
				$segments[count($segments) - $back] = $long[count($long) - $back];
			}
		}
		
		return implode('/', $segments);
	}
	
	/**
	 * The script a Windows short name (8.3, `UPLOAD~1.PHP`) in the request's
	 * path names — the path decoded as decodeUri() reads it, before its
	 * query, slash runs and dot segments resolved, cut at its first `.php`
	 * (scriptOf()) — by its long names (longNamed()), where that is a file
	 * under DOCUMENT_ROOT: a Windows host serves an existing file by its
	 * short name whatever its params say (serverScriptOf()). '' on any other
	 * host, for a path without a short name or a `.php`, and where no such
	 * file is there, which no host serves either
	 *
	 * @param array<string, mixed> $server the request's server parameters ($_SERVER or a PSR-7 equivalent)
	 */
	protected static function shortNamedScript(
		array $server,
	): string
	{
		$root = $server['DOCUMENT_ROOT'] ?? null;
		$uri = $server['REQUEST_URI'] ?? null;
		if(DIRECTORY_SEPARATOR !== '\\' || is_string($root) === false || $root === '' || is_string($uri) === false)
		{
			return '';
		}
		$read = self::decodeUri($uri);
		$at = strpos($read, '?');
		$script = self::scriptOf(self::normalPath($at === false ? $read : substr($read, 0, $at)));
		// realpath() throws on a NUL byte, which `%00` decodes to
		if(preg_match(self::SHORT_NAME, $script) !== 1
			|| preg_match('~\.php$~i', $script) !== 1
			|| str_contains($script, "\0"))
		{
			return '';
		}
		$base = realpath($root);
		$real = realpath($root . strtr($script, '/', '\\'));
		// a file under the root alone: a link the resolution followed out of it is no file the host serves for this path
		if($base === false
			|| $real === false
			|| is_file($real) === false
			|| stripos($real, rtrim($base, '\\') . '\\') !== 0)
		{
			return '';
		}
		
		return self::longNamed($script, $real);
	}
	
	/** the script the server says runs (serverScriptOf()); '' where the host does not say */
	public function serverScript(): string
	{
		return $this->serverScript;
	}
	
	/** the request URI as the host handed it, never decoded; null where the caller handed only a decoded one */
	public function sentUri(): ?string
	{
		return $this->sentUri;
	}
	
	/**
	 * The raw input read once, whichever reader asks: what it returned, or
	 * what it threw, is every later read's answer. Of a body past both caps
	 * only the part a reader looks at is kept: it still reads as capped, and
	 * as JSON too large to decode
	 */
	protected static function readOnce(
		callable $input,
	): Closure
	{
		$read = false;
		$raw = null;
		$failure = null;
		// a byte past the largest cap: every reader still sees the body run past its own
		$keep = max(self::BODY_CAP, self::JSON_CAP, self::FORM_CAP, self::RAW_CAP) + 1;
		
		return static function() use ($input, $keep, &$read, &$raw, &$failure): mixed
		{
			if($read === false)
			{
				$read = true;
				try
				{
					$raw = $input();
					// held while the request is read: the rest of a large body would cost its size for nothing
					if(is_string($raw) && strlen($raw) > $keep)
					{
						$raw = substr($raw, 0, $keep);
					}
				}
				catch(Throwable $thrown)
				{
					$failure = $thrown;
				}
			}
			if($failure !== null)
			{
				throw $failure;
			}
			
			return $raw;
		};
	}
	
	/** the request headers by lowercase name, off the server's HTTP_* keys */
	public static function headersOf(
		array $server,
	): array
	{
		$headers = [];
		foreach($server as $key => $value)
		{
			if(is_string($value) && str_starts_with((string)$key, 'HTTP_'))
			{
				$headers[strtolower(str_replace('_', '-', substr((string)$key, 5)))] = $value;
			}
		}
		foreach(['CONTENT_TYPE' => 'content-type', 'CONTENT_LENGTH' => 'content-length'] as $key => $name)
		{
			if(is_string($server[$key] ?? null))
			{
				$headers[$name] = $server[$key];
			}
		}
		
		return $headers;
	}
	
	/** $_FILES as names: field => name, a multiple upload's names as a list — the bytes are never read */
	public static function fileNames(
		array $files,
	): array
	{
		$names = [];
		foreach($files as $field => $file)
		{
			if(is_array($file) && isset($file['name']))
			{
				$names[(string)$field] = $file['name'];
			}
		}
		
		return $names;
	}
	
	/** $_FILES as temp paths: field => tmp_name, a multiple upload's as a list — nested as fileNames() nests the names */
	public static function uploadPaths(
		array $files,
	): array
	{
		$paths = [];
		foreach($files as $field => $file)
		{
			if(is_array($file) && isset($file['tmp_name']))
			{
				$paths[(string)$field] = $file['tmp_name'];
			}
		}
		
		return $paths;
	}
	
	/** PHP's own temp files, read by fileBytes(): a path PHP did not write for this request's upload is never opened */
	public static function uploadReader(): Closure
	{
		return static fn(
			string $path,
			int $max = self::FILE_BUDGET,
			bool $head = false,
		): string|int|null => is_uploaded_file($path) ? self::fileBytes($path, $max, $head) : null;
	}
	
	/**
	 * a file's bytes when it is at most $max long, else its length, unread; with $head its first $max bytes, its head
	 * (fileHead()); null when it cannot be read
	 */
	public static function fileBytes(
		string $path,
		int $max = self::FILE_BUDGET,
		bool $head = false,
	): string|int|null
	{
		$handle = is_file($path) && is_readable($path) ? fopen($path, 'rb') : false;
		if($handle === false)
		{
			return null;
		}
		try
		{
			$stat = fstat($handle);
			$size = $stat === false ? 0 : (int)$stat['size'];
			// longer than the test may read: the length answers, the bytes stay on disk, but for a head
			if($size > $max && $head === false)
			{
				return $size;
			}
			// a byte more than asked: a file grown since the stat still reads as past
			$bytes = stream_get_contents($handle, $max < PHP_INT_MAX ? $max + 1 : null);
		}
		finally
		{
			fclose($handle);
		}
		if($bytes === false)
		{
			return null;
		}
		if($head)
		{
			return substr($bytes, 0, $max);
		}
		
		return strlen($bytes) > $max ? strlen($bytes) : $bytes;
	}
	
	/**
	 * Whether a JSON text is past what the kernel decodes: its bytes past
	 * $cap, or past JSON_UNCOUNTED_MAX with its `[`, `{` and `,` past
	 * JSON_VALUES_MAX
	 */
	public static function jsonTooLarge(
		string $text,
		int $cap = self::JSON_CAP,
	): bool
	{
		return strlen($text) > $cap
			|| (strlen($text) > self::JSON_UNCOUNTED_MAX && substr_count($text, '[') + substr_count($text, '{') + substr_count($text, ',') > self::JSON_VALUES_MAX);
	}
	
	/**
	 * A JSON body, decoded — read only when a json: target asks: a body of
	 * a JSON type, or of any other that is not multipart where it parses as
	 * JSON, whatever its Content-Type says (a handler decodes php://input as
	 * it likes, a urlencoded form's too: only multipart empties it); past
	 * the cap or the count (jsonTooLarge()) it throws, and json() says the body went unread — a JSON
	 * type's, and another type's that opens like a document (`{`, `[`) — as
	 * it does for a document nested past Facts::JSON_DEPTH, which an app
	 * decoding with a larger depth still reads
	 *
	 * @param list<Platform> $platforms the modules whose JSON types count too (jsonType())
	 */
	public static function jsonReader(
		string $contentType,
		?callable $input,
		int $cap = self::JSON_CAP,
		array $platforms = [],
	): ?Closure
	{
		// PHP's reading: a multipart body is $_POST's and leaves no input; a urlencoded one keeps php://input
		$type = self::mediaType($contentType);
		if($input === null || str_starts_with($type, 'multipart/'))
		{
			return null;
		}
		
		// the cap is the lower of $cap and the one the body is read with (limits())
		return static function(int $limit = self::JSON_CAP) use ($input, $cap, $contentType, $platforms): mixed
		{
			$raw = $input();
			$large = is_string($raw) && self::jsonTooLarge($raw, min($cap, $limit));
			// the app may still decode what the kernel will not: unread, never "no JSON"; the type is weighed for such a body alone
			if($large
				&& (in_array($raw[strspn($raw, " \t\n\r")] ?? '', ['{', '['], true)
					|| self::jsonType($contentType, $platforms)))
			{
				throw new LengthException('a JSON body past the cap');
			}
			
			// past the cap or the count and no document: none
			if(is_string($raw) === false || $large)
			{
				return null;
			}
			$json = Kernel::jsonOf($raw);
			// nested deeper than JSON_DEPTH: a document the kernel does not read, the visitor's doing
			if($json === null && json_last_error() === JSON_ERROR_DEPTH)
			{
				throw new LengthException('a JSON body nested past the depth');
			}
			
			return $json;
		};
	}
	
	/**
	 * A Content-Type's media type as PHP's SAPI reads it to decide whether it
	 * parses the body into $_POST (sapi_read_post_data()): cut at the first
	 * `;`, `,` or space, lower case, nothing trimmed — so a leading space, or
	 * a tab before the parameters, is a type PHP knows by no name: it fills
	 * no $_POST and keeps the input, which the app may still parse itself
	 */
	public static function mediaType(
		string $contentType,
	): string
	{
		return strtolower(substr($contentType, 0, strcspn($contentType, '; ,')));
	}
	
	/**
	 * A Content-Type's media type as WordPress's REST server reads it
	 * (WP_REST_Request::get_content_type()): cut at a `;` past the first
	 * byte (it tests strpos() for truth), lower case, trimmed; '' and one
	 * without a slash name no type
	 */
	public static function restType(
		string $contentType,
	): string
	{
		$at = strpos($contentType, ';');
		
		return trim(strtolower($at === false || $at === 0 ? $contentType : substr($contentType, 0, $at)));
	}
	
	/**
	 * Whether a body of this content type is JSON to a rule: `application/json`
	 * or a `+json` type as PHP's SAPI or WordPress's REST server reads it
	 * (mediaType(), restType()) — an app may read it either way — or one a
	 * platform module given reads as JSON (Platform::jsonType()), or one that
	 * throws answering
	 *
	 * @param list<Platform> $platforms
	 */
	public static function jsonType(
		string $contentType,
		array $platforms = [],
	): bool
	{
		foreach([self::mediaType($contentType), self::restType($contentType)] as $type)
		{
			if($type === 'application/json' || str_ends_with($type, '+json'))
			{
				return true;
			}
		}
		foreach($platforms as $platform)
		{
			try
			{
				if($platform instanceof Platform && $platform->jsonType($contentType))
				{
					return true;
				}
			}
			catch(Throwable)
			{
				// a module that fails answering takes the body for JSON: one past the cap is unread, never "no JSON"
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * The form a rule reads where PHP parsed none: PHP fills $_POST on POST
	 * alone, and WordPress's REST server parses the raw input itself on PUT,
	 * PATCH and DELETE (WP_REST_Request::parse_body_params()) when the
	 * Content-Type is application/x-www-form-urlencoded or names no type at
	 * all — none, or one without a slash — never multipart or any other
	 * type, and never a GET's body. The same here, with parse_str: the body
	 * up to $cap, cut at the last whole pair so no value is read in part, the
	 * host's fields over the parsed ones as WordPress merges them. The type
	 * is decided here, the method by form() — the one the app runs the
	 * request as (appMethod()), known once the modules read it — and the
	 * parse runs there, lazily: nothing until a rule asks
	 *
	 * @return ?Closure(): array{array<string, mixed>, bool} the form and whether the body ran past the cap; null = no form body to parse
	 */
	public static function formReader(
		string $contentType,
		array $post,
		?callable $input,
		int $cap = self::FORM_CAP,
	): ?Closure
	{
		$type = self::restType($contentType);
		if($input === null || ($type !== 'application/x-www-form-urlencoded' && str_contains($type, '/')))
		{
			return null;
		}
		
		return static function() use ($post, $input, $cap): array
		{
			$raw = $input();
			$raw = is_string($raw) ? $raw : '';
			$cut = strlen($raw) > $cap;
			if($cut)
			{
				// the pair the cap falls in goes whole: a value read in part would answer for one never sent
				$raw = substr($raw, 0, (int)strrpos(substr($raw, 0, $cap), '&'));
			}
			// past max_input_vars PHP keeps the first pairs and warns, for WordPress's parse_str as for this one: the same fields, the warning spared
			@parse_str($raw, $fields);
			
			return [array_merge($fields, $post), $cut];
		};
	}
	
	/** whether a form body on this method is the kernel's to parse (formReader()): PUT, PATCH and DELETE, where PHP fills no $_POST and WordPress parses the input itself */
	public static function formMethod(
		string $method,
	): bool
	{
		return in_array(strtoupper($method), ['PUT', 'PATCH', 'DELETE'], true);
	}
	
	/**
	 * Whether a body of this content type is a form to a rule: its fields
	 * flattened, never the raw bytes — where PHP's SAPI parses it
	 * (mediaType()); any other spelling keeps the input, and a rule reads
	 * that, as the app may parse it itself
	 */
	public static function formType(
		string $contentType,
	): bool
	{
		$type = self::mediaType($contentType);
		
		return $type === 'application/x-www-form-urlencoded' || $type === 'multipart/form-data';
	}
	
	/**
	 * What the body IS to a rule: for a form (urlencoded, multipart) the
	 * parsed fields flattened to `name=value` lines — PHP has parsed them and
	 * multipart's raw stream is gone by then; a form the kernel parses itself
	 * body() flattens off form() instead; for JSON, XML and anything else the
	 * raw input, capped at RAW_CAP, the bytes the kernel keeps of it, decoded
	 * once like the URI: a body rule past the cap holds unread
	 * (bodyWasCapped()). Read lazily: nothing is touched until a body rule
	 * asks
	 *
	 * @return ?Closure(): array{string, bool} the body and whether it was capped; null = no body to read
	 */
	public static function bodyReader(
		string $contentType,
		array $post,
		?callable $input,
		int $cap = self::RAW_CAP,
	): ?Closure
	{
		if(self::formType($contentType))
		{
			return static fn(): array => [self::flatten($post), false];
		}
		if($input === null)
		{
			return null;
		}
		
		// the cap is the lower of $cap and the one the body is read with (limits())
		return static function(int $limit = self::RAW_CAP) use ($input, $cap): array
		{
			$raw = $input();
			$raw = is_string($raw) ? $raw : '';
			$cap = min($cap, $limit);
			$capped = strlen($raw) > $cap;
			
			return [self::decodeOnce($capped ? substr($raw, 0, $cap) : $raw), $capped];
		};
	}
	
	/** the parsed fields as `name=value` lines, nested arrays as `a[b]=value` */
	public static function flatten(
		array $fields,
		string $prefix = '',
	): string
	{
		$lines = '';
		foreach($fields as $name => $value)
		{
			$key = $prefix === '' ? (string)$name : $prefix . '[' . $name . ']';
			if(is_array($value))
			{
				$lines.= self::flatten($value, $key);
				
				continue;
			}
			$lines.= $key . '=' . (is_string($value) ? $value : (string)json_encode($value)) . "\n";
		}
		
		return $lines;
	}
	
	/** URL-decoding, once — `%2e%2e/` reads as `../`, `%252e` as `%2e` */
	public static function decodeOnce(
		string $value,
	): string
	{
		return rawurldecode($value);
	}
	
	/**
	 * A request URI as the server reads it: the query starts at the first
	 * raw `?`; the path is decoded once, but an encoded `?` (`%3F`, `%3f`)
	 * stays `%3F` and an encoded `#` stays `%23` — a character of its
	 * segment, around which the server resolves the dot segments, never the
	 * query's start nor the path's end (path() ends it at a raw `#`); the
	 * query is decoded once. What follows a raw `#` stays for the rules that
	 * read the URI. An absolute-form target, which Apache hands on as
	 * REQUEST_URI as sent (`http://host/path`, `http:/path`), is read as its
	 * origin form (originForm()). The Node twin's Facts.decodeUri(), byte
	 * for byte
	 */
	public static function decodeUri(
		string $raw,
	): string
	{
		$raw = self::originForm($raw);
		$at = strpos($raw, '?');
		// escaped once more, an encoded `?` or `#` decodes back to `%3F` or `%23`
		$path = self::decodeOnce(str_ireplace(
			['%3F', '%23'],
			['%253F', '%2523'],
			$at === false ? $raw : substr($raw, 0, $at),
		));
		
		return $at === false ? $path : $path . '?' . self::decodeOnce(substr($raw, $at + 1));
	}
	
	/**
	 * A raw request target as its origin form, as Apache maps an absolute
	 * form: `http://host/path` and `http:/path` lose the scheme and the
	 * authority, an empty path is `/`; any other target as it is. The Node
	 * twin's Facts.originForm(), byte for byte
	 */
	public static function originForm(
		string $raw,
	): string
	{
		// a scheme then `/` is no origin form, which starts with `/` itself
		if(preg_match('~^[A-Za-z][A-Za-z0-9+.-]*:(?=/)~', $raw, $scheme) !== 1)
		{
			return $raw;
		}
		$rest = substr($raw, strlen($scheme[0]));
		// `//` opens the authority, which runs to the next `/`, `?` or `#`
		if(str_starts_with($rest, '//'))
		{
			$rest = substr($rest, 2 + strcspn($rest, '/?#', 2));
		}
		
		return str_starts_with($rest, '/') ? $rest : '/' . $rest;
	}
	
	/**
	 * A request URI's raw query as nginx hands it to PHP and node's URL
	 * parsers read it: from a `?` before any `#` to the next `#`; '' for none
	 */
	public static function rawQuery(
		string $raw,
	): string
	{
		$at = strcspn($raw, '?#');
		
		return $at < strlen($raw) && $raw[$at] === '?' ? explode('#', substr($raw, $at + 1), 2)[0] : '';
	}
	
	/** the body as a rule reads it; null when the request has none the kernel can read */
	public function body(): ?string
	{
		if($this->bodyRead === false)
		{
			$this->bodyRead = true;
			try
			{
				// a form the kernel may parse itself is the body too, flattened off the one parse, cut where that was
				if($this->formReader !== null && self::formType((string)($this->headers['content-type'] ?? '')))
				{
					[$this->body, $this->bodyCapped] = [self::flatten($this->form()), $this->formUnread()];
				}
				elseif($this->bodyReader !== null)
				{
					[$this->body, $this->bodyCapped] = ($this->bodyReader)($this->limits()['raw_cap']);
				}
			}
			catch(Throwable)
			{
				// a reader that throws read nothing of a body that is there: unread, as a body past the cap is, never "no body"
				[$this->body, $this->bodyCapped] = ['', true];
			}
		}
		
		return $this->body;
	}
	
	public function bodyWasRead(): bool
	{
		return $this->bodyRead;
	}
	
	/**
	 * The body as sent, whatever its type — what a platform module parses
	 * the way its app does (WordPress's XML-RPC server reads php://input
	 * whatever the Content-Type says) — read once when first asked, up to
	 * what the input keeps (fromServer(): a byte past the largest cap); null
	 * where the host hands none or it cannot be read
	 */
	public function raw(): ?string
	{
		return $this->kept('raw', function(): ?string
		{
			try
			{
				$raw = $this->rawReader === null ? null : ($this->rawReader)();
			}
			catch(Throwable)
			{
				$raw = null;
			}
			
			return is_string($raw) ? $raw : null;
		});
	}
	
	public function bodyWasCapped(): bool
	{
		return $this->bodyCapped;
	}
	
	/**
	 * The body's size in bytes, which a report on what was not read whole
	 * names (Kernel::reportOne()): the bytes of a body read whole as sent
	 * (bodyRaw(), read by a rule and not past RAW_CAP), else the
	 * Content-Length the request declares — a body past the cap, a form the
	 * host parsed, a body no rule read; null where neither is known. At most
	 * BODY_BYTES_MAX. Nothing is read for it that judging did not read
	 */
	public function bodyBytes(): ?int
	{
		$whole = $this->bodyRead
			&& $this->bodyCapped === false
			&& $this->bodyRaw();
		// the input is read once (readOnce()): raw() hands the bytes the body was read from
		$raw = $whole ? $this->raw() : null;
		if(is_string($raw))
		{
			return min(strlen($raw), self::BODY_BYTES_MAX);
		}
		$declared = $this->headers['content-length'] ?? null;
		// digits alone are a size
		$valid = is_string($declared) && preg_match('~^[0-9]+$~D', $declared) === 1;
		
		return $valid ? min((int)$declared, self::BODY_BYTES_MAX) : null;
	}
	
	/** whether the body a rule reads is the input as sent (JSON, XML, any type but a form's), whose floor is BODY_CAP (Kernel::matched()) */
	public function bodyRaw(): bool
	{
		return self::formType((string)($this->headers['content-type'] ?? '')) === false;
	}
	
	/**
	 * The method the app runs the request as: the one sent ($method) unless
	 * a platform module names another (Platform::appMethod() — WordPress's
	 * REST override), upper-cased; what the `method` target reads and a form
	 * body is parsed for (form()). Asked once per request; a copy read with
	 * other modules asks its own
	 */
	public function appMethod(): string
	{
		return $this->kept('appMethod', function(): string
		{
			foreach($this->platforms as $platform)
			{
				$named = $platform->appMethod($this);
				if(is_string($named) && $named !== '')
				{
					return strtoupper($named);
				}
			}
			
			return strtoupper($this->method);
		});
	}
	
	/**
	 * Every method the app may run the request as, upper-cased: appMethod()'s,
	 * and those a platform module names beside it where the server decides
	 * which runs (Platform's optional appMethods() — WordPress's override on
	 * a script that may run itself or reach index.php); what the `method`
	 * target reads, each value for itself
	 *
	 * @return list<string>
	 */
	public function appMethods(): array
	{
		return $this->kept('appMethods', function(): array
		{
			$methods = [$this->appMethod()];
			foreach($this->platforms as $platform)
			{
				foreach(method_exists($platform, 'appMethods') ? (array)$platform->appMethods($this) : [] as $named)
				{
					if(is_string($named) && $named !== '')
					{
						$methods[] = strtoupper($named);
					}
				}
			}
			
			return array_values(array_unique($methods));
		});
	}
	
	/**
	 * The form a rule reads: the host's parsed fields ($form), or where the
	 * host parsed none the body the kernel parses itself (formReader()) for
	 * a method the app may run the request as (formMethod(), appMethods()),
	 * once when first asked
	 */
	public function form(): array
	{
		if($this->formReader === null || array_filter($this->appMethods(), self::formMethod(...)) === [])
		{
			return $this->form;
		}
		if($this->formParsed === null)
		{
			try
			{
				[$this->formParsed, $this->formCut] = ($this->formReader)();
			}
			catch(Throwable)
			{
				// an input that cannot be read leaves the host's fields, and what the app parses beside them unread
				[$this->formParsed, $this->formCut, $this->formThrew] = [$this->form, true, true];
			}
		}
		
		return $this->formParsed;
	}
	
	/** whether the form the kernel parsed itself ran past FORM_CAP: what its body: conditions ask of the rest is not known */
	public function formUnread(): bool
	{
		$this->form();
		
		return $this->formCut;
	}
	
	/**
	 * whether the form went unread because the host's input threw: no cut
	 * the visitor's size made, so nothing pins it (Kernel::patchedNow())
	 */
	public function formThrew(): bool
	{
		$this->form();
		
		return $this->formThrew;
	}
	
	/** a JSON body, decoded; null when there is none, or none the kernel read (jsonUnread()) */
	public function json(): mixed
	{
		if($this->jsonRead === false)
		{
			$this->jsonRead = true;
			try
			{
				$this->json = $this->jsonReader === null ? null : ($this->jsonReader)($this->limits()['json_cap']);
			}
			catch(LengthException)
			{
				// past the cap or the depth: a document the app may still decode, unread, never "no JSON"
				$this->jsonUnread = true;
			}
			catch(Throwable)
			{
				// a reader that fails otherwise read no document
				$this->json = null;
			}
		}
		
		return $this->json;
	}
	
	/** whether the body is JSON too large to read (Facts::JSON_CAP): what its json: conditions ask is not known */
	public function jsonUnread(): bool
	{
		$this->json();
		
		return $this->jsonUnread;
	}
	
	/**
	 * Whether the signed-in user has a capability; null when the host
	 * cannot say. STAFF is the host's `staff` and never its `can`: a host
	 * that tells none would answer for a word it does not know, and say no
	 * for its administrators
	 */
	public function can(
		string $capability,
	): ?bool
	{
		if($capability === self::STAFF)
		{
			return $this->staff;
		}
		
		return $this->answer('can:' . $capability, $this->can, $capability);
	}
	
	/** a host's answer, asked once per request and question: only a boolean is one, a throw none */
	protected function answer(
		string $question,
		?Closure $host,
		string ...$arguments,
	): ?bool
	{
		if(array_key_exists($question, $this->answers) === false)
		{
			try
			{
				$answer = $host === null ? null : $host(...$arguments);
			}
			catch(Throwable)
			{
				$answer = null;
			}
			$this->answers[$question] = is_bool($answer) ? $answer : null;
		}
		
		return $this->answers[$question];
	}
	
	/**
	 * An upload's contents, read whole and once: its bytes, or the length of
	 * one longer than $max, read only when a test may read that much; null
	 * when the host cannot read it. A host's reader may hand more than it was
	 * asked for: the bytes are kept, and their length tells the caller
	 */
	public function fileContent(
		string $path,
		int $max = self::FILE_BUDGET,
	): string|int|null
	{
		$known = $this->fileContents[$path] ?? null;
		// not asked yet, or a length this test may read now: the bytes, the host's failure and a length still past stand
		if(array_key_exists($path, $this->fileContents) === false || (is_int($known) && $known <= $max))
		{
			try
			{
				$bytes = $this->fileReader === null ? null : ($this->fileReader)($path, $max);
			}
			catch(Throwable)
			{
				$bytes = null;
			}
			// a length is an upload left on disk; anything else is no answer
			$this->fileContents[$path] = is_string($bytes) || (is_int($bytes) && $bytes >= 0) ? $bytes : null;
		}
		
		return $this->fileContents[$path];
	}
	
	/**
	 * An upload's first $bytes, asked of the host's reader as its head: all of an upload no longer, the first $bytes
	 * of a longer one; null where the reader reads no head — one that takes no third argument answers a longer
	 * upload's length — or cannot read it. An upload read whole already answers from its bytes; a head is never kept
	 */
	public function fileHead(
		string $path,
		int $bytes,
	): ?string
	{
		$known = $this->fileContents[$path] ?? null;
		if(is_string($known))
		{
			return substr($known, 0, $bytes);
		}
		try
		{
			$read = $this->fileReader === null ? null : ($this->fileReader)($path, $bytes, true);
		}
		catch(Throwable)
		{
			$read = null;
		}
		
		return is_string($read) ? substr($read, 0, $bytes) : null;
	}
	
	/** whether the host's HTML filter would change a value; null when the host cannot say */
	public function htmlUnsafe(
		string $value,
	): ?bool
	{
		return $this->answer('kses:' . $value, $this->kses, $value);
	}
	
	/** whether a nonce is valid for an action; null when the host cannot say */
	public function nonceValid(
		string $action,
		string $value,
	): ?bool
	{
		// the action's length keeps `a` + `b:c` apart from `a:b` + `c`
		return $this->answer('nonce:' . strlen($action) . ':' . $action . ':' . $value, $this->nonce, $action, $value);
	}
	
	/**
	 * The path alone, as a server maps it to a file (normalPath()) — what a
	 * `path` condition and a report line read; the query may carry what the
	 * body may not
	 */
	public function path(): string
	{
		// read once per request: every path condition of every rule reads it, and a long URI costs its length each time
		return $this->kept('path', function(): string
		{
			// a raw `?` or `#` ends it, as nginx ends it: decodeUri() keeps an encoded one as `%3F` or `%23`, a character of its segment
			return self::normalPath(substr($this->uri, 0, strcspn($this->uri, '?#')));
		});
	}
	
	/**
	 * Every path a server may run for this request: path(), and where a raw
	 * `#` stands before the query, the path read with it as a character up
	 * to the first raw `?` — LiteSpeed's reading, under which
	 * /wp-login.php#/../xmlrpc.php runs xmlrpc.php — and Apache's, which
	 * resolves the path before it decodes it (pathResolvedFirst()); what a
	 * `path` condition reads, path() first
	 *
	 * @return list<string>
	 */
	public function paths(): array
	{
		return $this->kept('paths', function(): array
		{
			$first = $this->pathResolvedFirst();
			
			// the first `?` of the URI as read is the raw one: decodeUri() keeps an encoded one as `%3F`
			return array_values(array_unique(
				[$this->path(), self::normalPath(explode('?', $this->uri, 2)[0]), ...($first === '' ? [] : [$first])],
			));
		});
	}
	
	/**
	 * The path as Apache maps it: the dot segments resolved and slash runs
	 * merged on the path as sent ($sentUri), only its unreserved characters
	 * (RFC 3986) decoded, so an encoded `/` is still a character of its
	 * segment; then decoded once as decodeUri() decodes a path. Apache runs
	 * xmlrpc.php for /a.php/x%2Fy/../../xmlrpc.php, which a server that
	 * decodes first (nginx, Caddy, LiteSpeed) reads as /a.php/xmlrpc.php.
	 * '' where the caller handed no URI as sent
	 */
	public function pathResolvedFirst(): string
	{
		$sent = $this->sentUri;
		if($sent === null)
		{
			return '';
		}
		
		return $this->kept('pathResolvedFirst', static function() use ($sent): string
		{
			$raw = self::originForm($sent);
			// the path ends at the raw `?`; Apache refuses a raw `#`
			$path = substr($raw, 0, strcspn($raw, '?#'));
			// letters, digits, `-`, `.`, `_` and `~`: Apache decodes these alone before it resolves the dot segments
			$path = (string)preg_replace_callback(
				'~%(?:2[DEde]|3[0-9]|4[1-9A-Fa-f]|5[0-9Aa]|5[Ff]|6[1-9A-Fa-f]|7[0-9Aa]|7[Ee])~',
				static fn(array $match): string => rawurldecode($match[0]),
				$path,
			);
			
			// escaped once more, an encoded `?` or `#` decodes back to `%3F` or `%23`, as decodeUri() keeps it
			return self::decodeOnce(str_ireplace(['%3F', '%23'], ['%253F', '%2523'], self::normalPath($path)));
		});
	}
	
	/** whether a raw `#` stands in the path, before the query: an honest client never sends one, and servers read it apart */
	public function hashInPath(): bool
	{
		return str_contains(explode('?', $this->uri, 2)[0], '#');
	}
	
	/**
	 * The URI decoded whole, an encoded `?` or `#` in the path a `?` or `#`
	 * too — as an app that decodes REQUEST_URI reads it, and as PHP hands it
	 * PATH_INFO — what a payload rule reads beside the URI as read: the URI
	 * as sent ($sentUri) decoded once, scheme, authority and all. Where the
	 * caller handed no URI as sent, it is read back off $uri, whose first
	 * `?` is the raw one, which parts from it only where the path holds a
	 * `%25` that spells a `%3F` or `%23` (`%253F` reads `?` there) or the
	 * target is in absolute form. An honest URI reads the same every way
	 */
	public function wholeUri(): string
	{
		if($this->sentUri !== null)
		{
			return self::decodeOnce($this->sentUri);
		}
		$at = strpos($this->uri, '?');
		$path = $at === false ? $this->uri : substr($this->uri, 0, $at);
		
		// decodeUri() writes every encoded `?` or `#` of the path as `%3F` or `%23`; a lower-case `%3f` was `%253f` as sent
		return str_replace(['%3F', '%23'], ['?', '#'], $path) . ($at === false ? '' : substr($this->uri, $at));
	}
	
	/**
	 * The path in wholeUri()'s spelling, as a payload test on the path reads
	 * it beside paths(): cut at its first `?`, as a reader that decodes
	 * REQUEST_URI before cutting it finds the path, with that path's script,
	 * and up to the raw `?` (PHP's PATH_INFO holds what follows the script
	 * there: the origin form's path decoded once), each as normalPath() maps it
	 *
	 * @return list<string>
	 */
	public function wholePaths(): array
	{
		return $this->kept(
			'wholePaths',
			fn(): array => array_values(array_unique(
				[...$this->cutPaths(), self::normalPath($this->wholeReadings()[1])],
			)),
		);
	}
	
	/**
	 * The path as a reader that decodes REQUEST_URI whole before it cuts it
	 * finds it — cut at its first `?`, as normalPath() maps it — and its
	 * script: wholePaths()' first readings, which a regex test reads within
	 * the request's own budget (spendRegex())
	 *
	 * @return list<string>
	 */
	public function cutPaths(): array
	{
		return $this->kept('cutPaths', function(): array
		{
			$cut = self::normalPath(explode('?', $this->wholeReadings()[0], 2)[0]);
			
			return array_values(array_unique([$cut, self::scriptOf($cut)]));
		});
	}
	
	/**
	 * The URI decoded whole and its path up to the raw `?` so decoded (the
	 * origin form's, as PHP hands PATH_INFO), off the URI as sent; read back
	 * off $uri where the caller handed none
	 *
	 * @return array{string, string}
	 */
	protected function wholeReadings(): array
	{
		return $this->kept('wholeReadings', function(): array
		{
			if($this->sentUri !== null)
			{
				return [self::decodeOnce($this->sentUri), self::decodeOnce(explode('?', self::originForm($this->sentUri), 2)[0])];
			}
			// the path up to the raw `?`: the first `?` of the URI as read is the raw one
			$info = str_replace(['%3F', '%23'], ['?', '#'], explode('?', $this->uri, 2)[0]);
			
			return [$info, $info];
		});
	}
	
	/**
	 * The script a PHP server runs for this path: the path cut after its
	 * first `.php` segment — /wp-admin/admin-ajax.php/x runs admin-ajax.php
	 * with /x as PATH_INFO under mod_php and the usual fastcgi_split_path_info
	 * — the path itself when it names none
	 */
	public function scriptPath(): string
	{
		return self::scriptOf($this->path());
	}
	
	/** a path's script as scriptPath() cuts it: up to its first `.php` segment that a path follows, else the path */
	public static function scriptOf(
		string $path,
	): string
	{
		return preg_match('~^.*?\.php(?=/)~i', $path, $match) === 1 ? $match[0] : $path;
	}
	
	/**
	 * A path as a server maps it to a resource: a run of slashes as one, the
	 * dot segments resolved (RFC 3986 §5.2.4) — Apache and nginx serve
	 * /wp-admin//admin-ajax.php, /wp-admin/./admin-ajax.php and
	 * /wp-admin/../wp-admin/admin-ajax.php all as /wp-admin/admin-ajax.php,
	 * so a rule naming that path must read every one of them so. A `..` never
	 * climbs above the root; a trailing dot segment leaves a directory
	 */
	public static function normalPath(
		string $path,
	): string
	{
		$segments = explode('/', (string)preg_replace('~/{2,}~', '/', $path));
		$last = count($segments) - 1;
		$kept = [];
		foreach($segments as $index => $segment)
		{
			if($segment === '.' || $segment === '..')
			{
				// the leading '' is the root: a `..` stops there
				if($segment === '..' && count($kept) > 1)
				{
					array_pop($kept);
				}
				if($index === $last)
				{
					$kept[] = '';
				}
				
				continue;
			}
			$kept[] = $segment;
		}
		$normal = implode('/', $kept);
		
		return $normal === '' ? '/' : $normal;
	}
	
	/**
	 * The subjects a field reads: wholeSubjects() first, then for the uri
	 * the URI as read and its query as $_GET reads it, every `+` a space,
	 * each where it differs — a rule on `union select` meets `union+select`,
	 * one spelled with the `+` still meets it, one on `1=1#` meets the `%23`
	 * PHP hands an app decoded in PATH_INFO, and one on `%3F` the encoded
	 * `?` the server keeps in the path; none when the request has none
	 *
	 * @return list<string>
	 */
	public function subjects(
		string $field,
	): array
	{
		$subject = $this->field($field);
		if($subject === null || $field !== Ruleset::FIELD_URI)
		{
			return $subject === null ? [] : [$subject];
		}
		
		return array_values(array_unique([...$this->wholeSubjects($field), $subject, self::querySpaced($subject)]));
	}
	
	/**
	 * The subjects a reader that decodes the URI whole reads: for the uri the
	 * URI decoded whole (wholeUri()) and its query so read, every `+` a
	 * space, where it differs; field() for any other. A regex reads these
	 * first and within the request's own budget, the other spellings within
	 * a budget of their own (spendRegex())
	 *
	 * @return list<string>
	 */
	public function wholeSubjects(
		string $field,
	): array
	{
		$subject = $this->field($field);
		if($subject === null || $field !== Ruleset::FIELD_URI)
		{
			return $subject === null ? [] : [$subject];
		}
		$whole = $this->wholeUri();
		
		return array_values(array_unique([$whole, self::querySpaced($whole)]));
	}
	
	/**
	 * The paths a router or a Windows host runs for a path, the path first:
	 * without its trailing slash (WordPress's REST server, Express and
	 * koa-router route `/x/` as `/x`), and as Windows maps it — `\` a `/`,
	 * each segment's trailing dots, spaces and `::$DATA` gone, so
	 * /wp-admin\admin-ajax.php. runs admin-ajax.php there — itself without
	 * its trailing slash too. On another host such a spelling is a 404,
	 * which a rule may refuse
	 *
	 * @return list<string>
	 */
	public static function routedPaths(
		string $path,
	): array
	{
		$segments = array_map(self::windowsSegment(...), explode('/', str_replace('\\', '/', $path)));
		$windows = self::normalPath(implode('/', $segments));
		
		return array_values(array_unique([$path, self::untrailed($path), $windows, self::untrailed($windows)]));
	}
	
	/** a path without its trailing slashes; the root stays the root */
	public static function untrailed(
		string $path,
	): string
	{
		$cut = rtrim($path, '/');
		
		return $cut === '' && $path !== '' ? '/' : $cut;
	}
	
	/** a path segment as Windows names the file: `::$DATA`, the stream of the file's own contents, then trailing dots and spaces gone; a dot segment stays */
	protected static function windowsSegment(
		string $segment,
	): string
	{
		if($segment === '.' || $segment === '..')
		{
			return $segment;
		}
		$named = str_ends_with(strtolower($segment), '::$data') ? substr($segment, 0, -strlen('::$data')) : $segment;
		
		return rtrim($named, '. ');
	}
	
	/** a decoded URI with every `+` of its query read as a space, as PHP parses the query into $_GET */
	public static function querySpaced(
		string $uri,
	): string
	{
		$at = strpos($uri, '?');
		
		return $at === false ? $uri : substr($uri, 0, $at + 1) . str_replace('+', ' ', substr($uri, $at + 1));
	}
	
	/** the subject a field reads — null when this request has none */
	public function field(
		string $field,
	): ?string
	{
		return match($field)
		{
			Ruleset::FIELD_URI => $this->uri,
			Ruleset::FIELD_UA => $this->ua,
			Ruleset::FIELD_IP => $this->ip,
			Ruleset::FIELD_BODY => $this->body(),
			default => null,
		};
	}
}

/**
 * The three switches, read from the host's OWN config on every request and
 * never baked into the cached ruleset — unticking stops the next request,
 * not the next pull. detect = pull and observe; enforce = refuse on a
 * rule set to block (inert without detect); kill = nothing, and no network
 */
final class Consent
{
	public function __construct(
		public readonly bool $detect = false,
		public readonly bool $enforce = false,
		public readonly bool $kill = false,
	)
	{
	}
	
	public function active(): bool
	{
		return $this->kill === false && $this->detect;
	}
	
	public function blocks(): bool
	{
		return $this->active() && $this->enforce;
	}
}

/** pass | observe | block — and why, for the log; never a response (status() says which one the adapter sends) */
final class Verdict
{
	public const PASS = 'pass';
	
	public const OBSERVE = 'observe';
	
	public const BLOCK = 'block';
	
	public const KIND_OBSERVE = 'shield_observe';
	
	public const KIND_BLOCK = 'shield_block';
	
	/** a rate rule's verdict, observed or answered — `mode` in the report says which */
	public const KIND_RATE = 'shield_rate';
	
	/**
	 * A blocking vpatch held as an observe because the host could not answer
	 * its who or its nonce: a layer that judges before the host can (the
	 * WordPress prepend) leaves such a request to the one that can
	 */
	public const REASON_UNANSWERED = 'unanswered';
	
	/**
	 * A verdict decided on what the kernel did not read whole — a JSON body
	 * past Facts::JSON_CAP, a decode step's values past Facts::DECODED_BUDGET,
	 * a batch past the count it reads, a value a regex read only in part, an
	 * upload past Facts::FILE_BUDGET. A blocking rule refuses it on the
	 * handler a vpatch pins and where Kernel::REFUSE_UNREAD names the place:
	 * a padded exploit, or an honest heavy save, which codesafe must not read
	 * as an exploit (the report says so); elsewhere it only observes it
	 * (Kernel::decide()). Nothing it matched is shown
	 */
	public const REASON_UNREAD = 'unread';
	
	/**
	 * the tag of a report a kernel sends past its ceiling: it judged on rules
	 * it last pulled at the report's `pulled_at`, which codesafe can neither
	 * lift nor change while the site does not reach it
	 */
	public const TAG_STALE = 'stale';
	
	/** the tag beside `unread` of a report whose request ran past its work count (Facts::WORK_BUDGET) */
	public const TAG_WORK = 'work';
	
	/**
	 * A machine's block a signed-in user confirmed stepping back on this site
	 * (Kernel::stepBack()): the rule only observes here from then on; the
	 * report of the step back says it, with the tag of the same name
	 */
	public const REASON_STEPPED = 'stepped';
	
	/** the tag of the report a step back sends, the one row that proves who stepped it back */
	public const TAG_STEPPED = 'stepped';
	
	/** a machine's block that held only on the sign-in form's own fields, on a request that signs in: observed */
	public const REASON_SIGN_IN = 'sign_in';
	
	/** the reason of a refusal codesafe answered a held request with (Kernel::hold()): no rule stands behind it */
	public const REASON_HOLD = 'hold';
	
	/**
	 * @param ?array<string, mixed> $rule the rule that matched, as served
	 * @param string $matched the fragment that matched, capped by the kernel
	 * @param int $count a rate rule's count in its window (the sliding estimate, rounded up)
	 * @param int $retryAfter a rate rule's seconds to the window's end — the 429's Retry-After
	 * @param list<Verdict> $also the other rules the request matched in observe, in the order judged, an observed listed address last
	 * @param bool $rated whether the rate rules were judged for this request, and so counted it
	 */
	public function __construct(
		public readonly string $outcome,
		public readonly ?array $rule = null,
		public readonly string $matched = '',
		public readonly string $reason = '',
		public readonly int $count = 0,
		public readonly int $retryAfter = 0,
		public readonly array $also = [],
		public readonly bool $rated = false,
	)
	{
	}
	
	public static function pass(
		string $reason,
	): self
	{
		return new self(self::PASS, null, '', $reason);
	}
	
	/** this verdict with the other observations of its request beside it */
	public function with(
		array $also,
		bool $rated,
	): self
	{
		return new self(
			$this->outcome,
			$this->rule,
			$this->matched,
			$this->reason,
			$this->count,
			$this->retryAfter,
			$also,
			$rated,
		);
	}
	
	public function isPass(): bool
	{
		return $this->outcome === self::PASS;
	}
	
	public function isBlock(): bool
	{
		return $this->outcome === self::BLOCK;
	}
	
	public function isRate(): bool
	{
		return $this->rule !== null && Ruleset::isRate($this->rule);
	}
	
	/** the security kind the report carries */
	public function kind(): string
	{
		if($this->isRate())
		{
			return self::KIND_RATE;
		}
		
		return $this->outcome === self::BLOCK ? self::KIND_BLOCK : self::KIND_OBSERVE;
	}
	
	/** what the adapter answers: 403 for a match block, 429 (with Retry-After) for a rate block, 200 = carry on */
	public function status(): int
	{
		if($this->isBlock() === false)
		{
			return 200;
		}
		
		return $this->isRate() ? 429 : 403;
	}
}

/**
 * The published ruleset as the kernel holds it: the rules that passed the
 * shape check, the digest the next conditional GET sends back, when it was
 * fetched, and whether the contract is one this kernel knows. An unknown
 * contract or dialect is stored — so the kernel does not hammer the door —
 * and unusable: every request passes
 */
final class Ruleset
{
	public const CONTRACT = 1;
	
	public const DIALECT = 're2-2026';
	
	public const FIELD_URI = 'uri';
	
	public const FIELD_UA = 'ua';
	
	public const FIELD_IP = 'ip';
	
	public const FIELD_BODY = 'body';
	
	public const FIELDS = [self::FIELD_URI, self::FIELD_UA, self::FIELD_IP, self::FIELD_BODY];
	
	public const OP_EQUALS = 'equals';
	
	public const OP_PREFIX = 'prefix';
	
	public const OP_CONTAINS = 'contains';
	
	public const OP_CIDR = 'cidr';
	
	public const OP_REGEX = 'regex';
	
	public const OPS = [self::OP_EQUALS, self::OP_PREFIX, self::OP_CONTAINS, self::OP_CIDR, self::OP_REGEX];
	
	public const MODE_OBSERVE = 'observe';
	
	/** the blocking mode, served to a kernel that names KIND_MODE_BLOCK */
	public const MODE_BLOCK = 'block';
	
	/** the blocking mode as a codesafe before rule modes says it — read as MODE_BLOCK */
	public const MODE_PROVEN = 'proven';
	
	/** named in X-Shield-Kinds: this kernel reads MODE_BLOCK — never a rule's kind */
	public const KIND_MODE_BLOCK = 'mode-block';
	
	public const VALUE_MAX = 600;
	
	public const KIND_MATCH = 'match';
	
	public const KIND_RATE = 'rate';
	
	public const KIND_VPATCH = 'vpatch';
	
	public const KINDS = [self::KIND_MATCH, self::KIND_RATE, self::KIND_VPATCH];
	
	/** a vpatch's frame targets, without a name — a platform module names its own (Platform::targets()) — and the prefixes that take one (`query:file`) */
	public const TARGETS = ['method', 'path'];
	
	/** `request:` is $_REQUEST's reading: the query's values and the body's; `file:` an upload's name, `file-content:` its bytes */
	public const TARGET_PREFIXES = ['query', 'body', 'request', 'json', 'cookie', 'header', 'file', 'file-content', 'query-keys', 'body-keys'];
	
	/**
	 * the target that reads every value of a JSON body, at any depth, as
	 * `json:*` does, JSON_VALUES_READ of them at most — and reads only what
	 * the kernel holds: a body it did not read whole gives it nothing and
	 * leaves no condition unanswered, so a rule that blocks by it never
	 * refuses a body for its size
	 */
	public const TARGET_JSON_VALUES = 'json-values';
	
	/** the values of one body the json-values target reads at most, in the document's order */
	public const JSON_VALUES_READ = 4096;
	
	/** the decode steps; `json:<dot.path>` is json walked to a path, as the json: target walks a body; a platform module decodes its own (Platform::decodes()) */
	public const DECODES = ['url', 'base64', 'json'];
	
	/**
	 * the values one condition's decode steps yield that are built at most;
	 * the request's budget for every condition together is Facts::DECODED_BUDGET,
	 * twice this: a literal test costs about a microsecond per value
	 * whatever its bytes, a host's filter 2 to 33 µs, so the counts bound the
	 * CPU, and the largest page-builder save yields a fraction of them; past
	 * them the condition holds as a JSON body past Facts::JSON_CAP does
	 * (Kernel::patched())
	 */
	public const DECODED_MAX = 65536;
	
	public const TESTS = ['equals', 'in', 'not_in', 'prefix', 'suffix', 'contains', 'regex', 'not_prefix', 'not_suffix', 'not_contains',
		'not_regex', 'numeric', 'not_numeric', 'exists', 'longer_than', 'greater_than', 'less_than', 'offsite', 'has_quote', 'has_markup',
		'unsafe_html', 'nonce_invalid', 'inside', 'cloud_metadata'];
	
	/** the tests whose value is a list, and those that take none */
	public const LIST_TESTS = ['in', 'not_in'];
	
	public const BARE_TESTS = [
		'numeric',
		'not_numeric',
		'exists',
		'offsite',
		'has_quote',
		'has_markup',
		'unsafe_html',
		'inside',
		'cloud_metadata',
	];
	
	/** the tests the host answers: unanswered they only observe, and never sit in a group, where one branch would answer for the others */
	public const HOST_TESTS = ['nonce_invalid', 'unsafe_html'];
	
	/** the tests a condition names the handler a request reaches with, not what an exploit carries (selects()) */
	public const ENTRY_TESTS = ['equals', 'in', 'prefix', 'suffix'];
	
	/** the integer the number tests compare against at most, either way — fifteen digits, which every runtime holds exactly */
	public const NUMBER_MAX = 999999999999999;
	
	public const CONDITIONS_MAX = 6;
	
	public const LIST_MAX = 50;
	
	/** the decode steps one condition chains at most */
	public const DECODE_STEPS_MAX = 2;
	
	/** an entry `{"any": [...]}` holds when one of its GROUP_MIN to GROUP_MAX plain conditions does; it counts as one */
	public const GROUP_ANY = 'any';
	
	public const GROUP_MIN = 2;
	
	public const GROUP_MAX = 4;
	
	public const WHO_ANYONE = 'anyone';
	
	public const WHO_ANONYMOUS = 'anonymous';
	
	public const WHO_LACKS = 'lacks:';
	
	/** the threat-address section's kind, named in X-Shield-Kinds — never a rule's */
	public const KIND_THREAT = 'threat';
	
	/** the rule id a threat address's hits are counted under: a rule's id is never 0 */
	public const THREAT_RULE = 0;
	
	/** at most this many addresses, this many pass paths of at most PASS_MAX bytes */
	public const THREATS_MAX = 5000;
	
	/**
	 * A person's block has a number of its own, above every rule's id and
	 * of ten digits at most: the threat section's `ids` names it for the
	 * address, THREAT_IDS_MAX of them at most, and a request from that
	 * address is counted under it beside THREAT_RULE (Kernel::count()), so
	 * codesafe says of each block how often it refused. A pull that names
	 * `threat-ids` is sent them
	 */
	public const THREAT_ID_MIN = 4000000000;
	
	public const THREAT_ID_MAX = 9999999999;
	
	public const THREAT_IDS_MAX = 200;
	
	/**
	 * The most match and rate rules a kernel keeps, and the most virtual
	 * patches — the door's own caps per project; past them the rest of the
	 * door's order is dropped, so no door serves a kernel more work per
	 * request than codesafe's would. A match or rate rule costs a request
	 * 4 to 11 microseconds here, so 100 stay near a millisecond. A pull
	 * names the number (RULES_WORD in Kernel::KINDS); a door serves a
	 * kernel that names none 25
	 */
	public const RULES_MAX = 100;
	
	/** what the number follows in a pull's kinds: `rules-100` */
	public const RULES_WORD = 'rules-';
	
	public const VPATCHES_MAX = 100;
	
	/**
	 * The most match rules on one address (Pull::isAddress()) a kernel keeps
	 * beside them: each costs one comparison a request, and a pull that
	 * names `address-rules` is sent them apart from the RULES_MAX
	 */
	public const ADDRESS_RULES_MAX = 200;
	
	/** the ids of rules a pull left out (dropped) a ruleset keeps and the next pull names (Kernel::HEADER_DROPPED) at most */
	public const DROPPED_MAX = 100;
	
	/**
	 * An ordinary visitor's request as a match rule's field reads it: the
	 * home page, a current browser, no body. A match rule that holds on it
	 * would refuse everyone (reachesEverything())
	 */
	public const ORDINARY = ['uri' => '/', 'ua' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36', 'body' => ''];
	
	/** the widest address range a match rule may name: a /8 of IPv4, a /32 of IPv6 */
	public const CIDR_V4_MIN = 8;
	
	public const CIDR_V6_MIN = 32;
	
	public const PASSES_MAX = 20;
	
	public const PASS_MAX = 100;
	
	/** the step backs a record keeps at most: one per virtual patch a kernel keeps */
	public const STEPPED_MAX = 100;
	
	/** the sign-in form's field names a ruleset keeps at most, and the bytes of each */
	public const FIELDS_MAX = 20;
	
	public const FIELD_MAX = 100;
	
	/** the bytes of a capability a trial may name */
	public const CAN_MAX = 100;
	
	/**
	 * the offers a record keeps at most (Kernel::offered()): past it the
	 * oldest of the session holding the most leaves (withOffer())
	 */
	public const OFFERS_MAX = 20;
	
	/** the offers one browser session keeps at most, within OFFERS_MAX: past it its own oldest leaves */
	public const OFFERS_PER_SESSION = 3;
	
	/** the seconds after a session's offer in which it keeps no other: a person does not trip rules faster */
	public const OFFER_GAP = 10;
	
	/** the seconds an offer holds, on the kernel's clock */
	public const OFFER_LIFE = 3600;
	
	/** the seconds a step back lives from its `since`, on the kernel's clock: the first pull past them drops it */
	public const STEP_LIFE = 2592000;
	
	/**
	 * the limits a ruleset's `limits` section may lower (limitsOf()), as
	 * this kernel ships them: Kernel::REFUSE_UNREAD's UNREAD_MATCH and
	 * UNREAD_UPLOAD, Facts::WORK_BUDGET, Wordpress::BATCH_MAX,
	 * Facts::RAW_CAP and Facts::JSON_CAP
	 */
	public const LIMITS = ['unread_match' => true, 'unread_upload' => true, 'work_budget' => Facts::WORK_BUDGET,
		'batch_max' => 1000, 'raw_cap' => Facts::RAW_CAP, 'json_cap' => Facts::JSON_CAP,
		// hold and ask (Kernel::hold()): off, the milliseconds a question waits, the requests a minute a pool
		'hold' => false, 'hold_wait' => 1500, 'hold_minute' => 6];
	
	/**
	 * the least a section may set each to: past every honest request's
	 * work count under the production rules; WordPress's own batch limit
	 * (rest_get_max_batch_size()); Facts::FORM_CAP, which every parsed
	 * reading keeps whole; Facts::JSON_UNCOUNTED_MAX, within which any
	 * document is decoded
	 */
	public const LIMIT_FLOORS = ['work_budget' => 262144, 'batch_max' => 25, 'raw_cap' => Facts::FORM_CAP,
		'json_cap' => Facts::JSON_UNCOUNTED_MAX, 'hold_wait' => 100, 'hold_minute' => 1];
	
	/**
	 * the browser sessions a record keeps vouched for at most
	 * (Kernel::vouch()): past it the one vouched for longest ago leaves. Only
	 * a vouched session's refusal keeps an offer: the token of a browser
	 * session is the host's word, and a scan that forges one per request
	 * must never write the record
	 */
	public const VOUCHED_MAX = 50;
	
	/** the seconds a vouch holds, on the kernel's clock */
	public const VOUCH_LIFE = 43200;
	
	/** the seconds after a vouch in which the same session's vouch writes nothing */
	public const VOUCH_AGAIN = 3600;
	
	/** the bytes of a refused request's method and path an offer keeps, before each byte outside printable ASCII is written %XX */
	public const OFFER_METHOD_MAX = 16;
	
	public const OFFER_PATH_MAX = 200;
	
	/** the names of the fields a refusing rule read an offer keeps at most (Kernel::matchedOf()), and the bytes of each before it is escaped */
	public const OFFER_FIELDS = 3;
	
	public const OFFER_NAME_MAX = 100;
	
	/** the highest revision a record carries: JavaScript's largest exact integer, which both kernels read alike */
	public const REVISION_MAX = 9007199254740991;
	
	/** the largest `at` a trial names, either way: JavaScript's largest exact integer, which both kernels read alike */
	public const AT_MAX = 9007199254740991;
	
	/**
	 * The clock difference to the door a kernel corrects its expiries by at
	 * most, either way: a larger one is no clock that drifted but an answer
	 * that is not fresh, and reads as none
	 */
	public const SKEW_MAX = 86400;
	
	/** one address · one user (Facts::$user) · the route itself, whoever asks */
	public const RATE_KEY_IP = 'ip';
	
	public const RATE_KEY_USER = 'user';
	
	public const RATE_KEY_ROUTE = 'route';
	
	public const RATE_KEYS = [self::RATE_KEY_IP, self::RATE_KEY_USER, self::RATE_KEY_ROUTE];
	
	public const RATE_LIMIT_MAX = 1000000;
	
	public const RATE_WINDOW_MAX = 3600;
	
	/**
	 * @param list<array<string, mixed>> $rules
	 * @param list<string> $platforms the names of the platform modules the ruleset was pulled with: sealed into the record, and a
	 *   kernel reads back only a record pulled with its own (fromRecord())
	 * @param list<int> $dropped the ids of the rules the door served that this kernel left out: past RULES_MAX,
	 *   ADDRESS_RULES_MAX or VPATCHES_MAX, or refused by its own checks (wellFormed(), reachesEverything()) — at most
	 *   DROPPED_MAX, in the door's order
	 * @param ?array{pass: list<string>, pass_exact?: list<string>, fields: list<string>} $signIn the door's sign-in lists (signIn())
	 * @param list<array{rule: int, at: int, since: int}> $stepped the step backs this site wrote (steppedOf())
	 * @param int $skew this host's clock minus the door's at the last full pull (skewOf())
	 * @param ?int $soonest the soonest expiry of a rule this kernel can read, unix seconds; null for none
	 * @param list<array{rule: int, at: int, who: string, method: string, path: string, query: bool, body: bool, matched: list<string>, from: ?string, ts: int}> $offers the
	 *   refusals this site keeps for their browser session to confirm (offersOf(), Kernel::offered())
	 * @param int $revision the record's own count of writes: each write is the record it was built on plus one
	 *   (after()), what Store::shared() orders its tiers by
	 * @param list<array{who: string, ts: int}> $vouched the browser sessions the host vouched for (vouchedOf(), Kernel::vouch()):
	 *   only their refusals keep an offer
	 */
	public function __construct(
		public readonly array $rules,
		public readonly string $digest,
		public readonly int $fetchedAt,
		public readonly bool $usable,
		public readonly string $project = '',
		public readonly string $version = '',
		public readonly ?array $threats = null,
		public readonly array $platforms = [],
		public readonly array $dropped = [],
		public readonly ?array $signIn = null,
		public readonly array $stepped = [],
		public readonly int $skew = 0,
		public readonly ?int $soonest = null,
		public readonly array $offers = [],
		public readonly int $revision = 0,
		public readonly array $vouched = [],
		public readonly array $limits = self::LIMITS,
	)
	{
	}
	
	/** @var ?array{from: int, until: int, ruleset: self} the rules current() last judged by: the seconds on the door's clock they hold for */
	protected ?array $judged = null;
	
	/**
	 * What takes a refused record's place in the store (Kernel::pull()):
	 * unusable, without a digest, fetched now — so the interval and the lock
	 * apply until the door answers, and every request passes with
	 * `refused store` (isRefused())
	 *
	 * @param list<string> $platforms
	 */
	public static function refused(
		int $now,
		array $platforms,
	): self
	{
		return new self([], '', $now, false, '', '', null, $platforms);
	}
	
	/** the stand-in for a refused record: the one unusable ruleset without a digest, so no 304 is asked for it or renews it */
	public function isRefused(): bool
	{
		return $this->usable === false && $this->digest === '';
	}
	
	/** kept for its callers: Pull::fromPayload(), in the pull file */
	public static function fromPayload(
		array $payload,
		int $fetchedAt,
		string $digest = '',
		string $version = '',
		array $platforms = [],
	): self
	{
		return Pull::fromPayload($payload, $fetchedAt, $digest, $version, $platforms);
	}
	
	/**
	 * The stored record back into a ruleset; null when the record is not
	 * one, is not sealed under this key (seal()) — planted by another
	 * writer of the store, changed after the write, an earlier kernel's —
	 * or was pulled by another kernel: of another contract or dialect, or
	 * with other platform modules than $platforms names, whose rules this
	 * kernel would have kept differently. Null also for an empty key: a
	 * kernel without one reads no store. Read as no store, so the request
	 * passes and the next pull asks for the whole ruleset, never with the
	 * record's digest
	 *
	 * @param list<string> $platforms the names of the kernel's platform modules
	 */
	public static function fromRecord(
		mixed $record,
		string $key,
		array $platforms = [],
	): ?self
	{
		if(self::sealHolds($record, $key) === false)
		{
			return null;
		}
		// the writing kernel's own contract, dialect and modules, so a record it derived under other rules never comes back as this kernel's
		$pulledWith = $record['platforms'] ?? null;
		if(($record['contract'] ?? null) !== self::CONTRACT
			|| ($record['dialect'] ?? null) !== self::DIALECT
			|| is_array($pulledWith) === false)
		{
			return null;
		}
		sort($pulledWith);
		sort($platforms);
		if(array_values($pulledWith) !== array_values($platforms))
		{
			return null;
		}
		
		return new self(
			// weighed by another kernel's gate: held to this kernel's checks and weighed again where a kernel reads it (Kernel::rulesetOf())
			($record['weighing'] ?? null) === Kernel::WEIGHING ? $record['rules'] : array_map(self::unweighed(...), $record['rules']),
			is_string($record['sha256'] ?? null) ? $record['sha256'] : '',
			// a fetched_at ahead of the clock (the clock ran ahead at the write) reads as now: the pull would skip the record for as long as it lies ahead, and the ceiling would never lift it
			min($record['fetched_at'], time()),
			($record['usable'] ?? false) === true,
			is_string($record['project'] ?? null) ? $record['project'] : '',
			is_string($record['version'] ?? null) && self::isVersion($record['version']) ? $record['version'] : '',
			// stored as checked (a lookup map): read per request, never checked again
			is_array($record['threats']['addresses'] ?? null) ? $record['threats'] : null,
			$record['platforms'],
			// a record from before the field drops nothing
			array_values(array_filter(is_array($record['dropped'] ?? null) ? $record['dropped'] : [], is_int(...))),
			// a record from before the sign-in lists, the step backs, the skew and the soonest expiry has none of the first three, and its expiries read now
			self::signIn($record['sign_in'] ?? null),
			self::steppedOf($record['stepped'] ?? null),
			is_int($record['skew'] ?? null) && abs($record['skew']) <= self::SKEW_MAX ? $record['skew'] : 0,
			array_key_exists('soonest', $record) ? (is_int($record['soonest']) ? $record['soonest'] : null) : self::soonestOf($record['rules']),
			// a record from before the offers, the revision and the vouches has none of them
			self::offersOf($record['offers'] ?? null),
			self::revisionOf($record),
			self::vouchedOf($record['vouched'] ?? null),
			// read again as the pull read them; a record from before the section has the shipped ones
			self::limitsOf($record['limits'] ?? null),
		);
	}
	
	/** a stored rule without the weighing another kernel's gate put beside it (weighed()), its wildcard walk read again here */
	protected static function unweighed(
		mixed $rule,
	): mixed
	{
		if(is_array($rule) === false)
		{
			return $rule;
		}
		unset($rule['weighs'], $rule['walks']);
		foreach(is_array($rule['conditions'] ?? null) ? $rule['conditions'] : [] as $at => $entry)
		{
			if(is_array($entry) === false)
			{
				continue;
			}
			unset($rule['conditions'][$at]['weighs']);
			foreach(is_array($entry[self::GROUP_ANY] ?? null) ? $entry[self::GROUP_ANY] : [] as $member => $condition)
			{
				if(is_array($condition))
				{
					unset($rule['conditions'][$at][self::GROUP_ANY][$member]['weighs']);
				}
			}
		}
		
		return Kernel::walksWildcard($rule) ? $rule + ['walks' => true] : $rule;
	}
	
	/** kept for its callers: Pull::threats(), in the pull file */
	public static function threats(
		mixed $section,
	): ?array
	{
		return Pull::threats($section);
	}
	
	/**
	 * An address as its bytes (4 or 16), false for anything else. A NUL byte
	 * is asked for first: PHP 8.5 and later throw a ValueError on one, which
	 * @ does not stop, and a throw would pass the request unjudged
	 */
	public static function pack(
		string $address,
	): string|false
	{
		// @: inet_pton() warns on anything that is not an address
		return str_contains($address, "\0") ? false : @inet_pton($address);
	}
	
	/**
	 * An address in the one form every side compares: the `::ffff:` form
	 * unwrapped to its v4 address, then inet_ntop(inet_pton()) — RFC 5952 for
	 * v6, as the Node twin writes it; '' when it is none
	 */
	public static function canonical(
		string $address,
	): string
	{
		$address = trim($address);
		if(preg_match('~^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$~i', $address, $mapped) === 1)
		{
			$address = $mapped[1];
		}
		$packed = self::pack($address);
		
		return $packed === false ? '' : (string)inet_ntop($packed);
	}
	
	/** what the store keeps — JSON, never PHP — sealed under the project key (seal()) */
	public function toRecord(
		string $key,
	): array
	{
		$record = [
			'contract' => self::CONTRACT,
			'dialect' => self::DIALECT,
			'project' => $this->project,
			'fetched_at' => $this->fetchedAt,
			'sha256' => $this->digest,
			'version' => $this->version,
			'platforms' => $this->platforms,
			'threats' => $this->threats,
			'usable' => $this->usable,
			'dropped' => $this->dropped,
			'sign_in' => $this->signIn,
			'limits' => $this->limits,
			'stepped' => $this->stepped,
			'offers' => $this->offers,
			'vouched' => $this->vouched,
			'skew' => $this->skew,
			'soonest' => $this->soonest,
			'revision' => $this->revision,
			// whose gate weighed the rules' patterns (weighed())
			'weighing' => Kernel::WEIGHING,
			'rules' => $this->rules,
		];
		$record['seal'] = self::seal($record, $key);
		
		return $record;
	}
	
	/**
	 * A record's seal: an HMAC-SHA256 under the project key over every other
	 * field as the store's JSON. The store — a file, an APCu pool — can be
	 * written by more than this kernel, and the key is the one secret such
	 * a writer lacks: only a record a holder of the key wrote, and nobody
	 * changed since, is read back (fromRecord()). The bytes are this
	 * kernel's own encoding, so the check is exact wherever the record was
	 * kept
	 */
	public static function seal(
		array $record,
		string $key,
	): string
	{
		unset($record['seal']);
		
		return hash_hmac('sha256', (string)json_encode($record, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), $key);
	}
	
	/**
	 * Whether $record is a record a holder of $key wrote and nobody changed
	 * since: rules, an integer fetched_at and a seal (seal()) that holds —
	 * whatever contract, dialect and modules it names (fromRecord() asks
	 * those of this kernel). False for an empty key
	 */
	public static function sealHolds(
		mixed $record,
		string $key,
	): bool
	{
		return $key !== ''
			&& is_array($record)
			&& is_array($record['rules'] ?? null)
			&& is_int($record['fetched_at'] ?? null)
			&& is_string($record['seal'] ?? null)
			&& hash_equals(self::seal($record, $key), $record['seal']);
	}
	
	/**
	 * renewed by a 304 — with the version it said, when it said one. The skew
	 * stays the one its 200 measured: the Date header of a 304 is the one
	 * clock a proxy in front of the door changes without touching the body
	 */
	public function withFetchedAt(
		int $fetchedAt,
		string $version = '',
	): self
	{
		return new self(
			$this->rules,
			$this->digest,
			$fetchedAt,
			$this->usable,
			$this->project,
			self::isVersion($version) ? $version : $this->version,
			$this->threats,
			$this->platforms,
			$this->dropped,
			$this->signIn,
			$this->stepped,
			$this->skew,
			$this->soonest,
			$this->offers,
			$this->revision,
			$this->vouched,
			$this->limits,
		);
	}
	
	/**
	 * This ruleset with its rules held to this kernel's checks again, as a
	 * pull keeps them (fromPayload()): a record another kernel version wrote
	 * is read as this kernel would have pulled it, as that kernel's gate may
	 * have kept a pattern this one refuses (Kernel::rulesetOf()). Each rule
	 * left out joins dropped, which the next pull tells the door. Its digest
	 * is not offered, an unusable record's neither: the next pull asks for
	 * the whole ruleset, which this kernel's checks decide rule by rule,
	 * where a 304 would renew what the writer kept. Without the pull side
	 * (Kernel::paired()) the ruleset as it is
	 *
	 * @param list<Platform> $platforms the kernel's platform modules
	 */
	public function regated(
		array $platforms,
	): self
	{
		// without the pull side the rules stand as the record holds them, each weighed at its worst (Kernel::weighs())
		if(Kernel::paired() === false)
		{
			return $this;
		}
		$checked = Pull::fromPayload(
			['contract' => self::CONTRACT, 'dialect' => self::DIALECT, 'rules' => $this->rules],
			$this->fetchedAt,
			$this->digest,
			'',
			$platforms,
		);
		
		// no digest, so the next pull is answered whole (an unusable record has no rules to check)
		return new self(
			$checked->rules,
			'',
			$this->fetchedAt,
			$this->usable,
			$this->project,
			$this->version,
			$this->threats,
			$this->platforms,
			array_slice(array_values(array_unique([...$this->dropped, ...$checked->dropped])), 0, self::DROPPED_MAX),
			$this->signIn,
			$this->stepped,
			$this->skew,
			$checked->soonest,
			$this->offers,
			$this->revision,
			$this->vouched,
			$this->limits,
		);
	}
	
	/**
	 * The rules as judged at $now: this ruleset itself while no expiry this
	 * kernel reads has passed and no step back is stored — one comparison a
	 * request. Else without the rules past their expiry, read against the
	 * door's clock ($now - skew; one it cannot read stands), and with every
	 * rule this site stepped back (stepped) served to observe, `stepped`
	 * naming its trial's second: an entry holds only while the rule carries
	 * a trial of the same `at`, so a person's block and a new decision of
	 * the machine are never stepped back by it. Judged, never stored:
	 * toRecord() writes the rules as the door served them
	 */
	public function current(
		int $now,
	): self
	{
		// the second on the door's clock
		$at = $now - $this->skew;
		$expiring = $this->soonest !== null && $at >= $this->soonest;
		if($expiring === false && $this->stepped === [])
		{
			return $this;
		}
		// the rules as last judged, while no expiry lies between that second and this one
		if($this->judged !== null && $at >= $this->judged['from'] && $at < $this->judged['until'])
		{
			return $this->judged['ruleset'];
		}
		$steps = array_column($this->stepped, 'at', 'rule');
		$rules = [];
		$from = PHP_INT_MIN;
		// before the soonest expiry no rule's expiry is read: only the rules stepped back change, until then
		$until = $expiring ? PHP_INT_MAX : ($this->soonest ?? PHP_INT_MAX);
		foreach($this->rules as $rule)
		{
			$expiry = $expiring ? self::expiryOf($rule['expires_at'] ?? null) : null;
			if($expiry !== null && $at >= $expiry)
			{
				$from = max($from, $expiry);
				
				continue;
			}
			$until = $expiry === null ? $until : min($until, $expiry);
			$trial = isset($steps[$rule['id']]) ? (self::trialOf($rule)['at'] ?? null) : null;
			$rules[] = $trial !== null && $steps[$rule['id']] === $trial ? array_replace($rule, ['mode' => self::MODE_OBSERVE, 'stepped' => $trial]) : $rule;
		}
		$ruleset = new self(
			$rules,
			$this->digest,
			$this->fetchedAt,
			$this->usable,
			$this->project,
			$this->version,
			$this->threats,
			$this->platforms,
			$this->dropped,
			$this->signIn,
			$this->stepped,
			$this->skew,
			$this->soonest,
			$this->offers,
			$this->revision,
			$this->vouched,
			$this->limits,
		);
		$this->judged = ['from' => $from, 'until' => $until, 'ruleset' => $ruleset];
		
		return $ruleset;
	}
	
	/**
	 * This ruleset with a step back of each of these rules stored
	 * (Kernel::stepBack()) at $now: only of a rule it holds with a trial
	 * of the same `at`, one entry per rule, at most STEPPED_MAX; itself
	 * where nothing is added
	 *
	 * @param list<array<string, mixed>> $rules
	 */
	public function withSteps(
		array $rules,
		int $now,
	): self
	{
		$stepped = $this->stepped;
		$held = array_column($this->rules, null, 'id');
		foreach($rules as $rule)
		{
			$at = self::trialOf($rule)['at'] ?? null;
			if($at === null
				|| isset($held[$rule['id']]) === false
				|| (self::trialOf($held[$rule['id']])['at'] ?? null) !== $at
				|| array_filter(
					$stepped,
					static fn(array $entry): bool => $entry['rule'] === $rule['id'] && $entry['at'] === $at,
				) !== [])
			{
				continue;
			}
			// a new decision of the machine replaces the entry for the one before it
			$others = array_values(array_filter(
				$stepped,
				static fn(array $entry): bool => $entry['rule'] !== $rule['id'],
			));
			if(count($others) < self::STEPPED_MAX)
			{
				$stepped = [...$others, ['rule' => $rule['id'], 'at' => $at, 'since' => $now]];
			}
		}
		if($stepped === $this->stepped)
		{
			return $this;
		}
		
		return new self(
			$this->rules,
			$this->digest,
			$this->fetchedAt,
			$this->usable,
			$this->project,
			$this->version,
			$this->threats,
			$this->platforms,
			$this->dropped,
			$this->signIn,
			$stepped,
			$this->skew,
			$this->soonest,
			$this->offers,
			$this->revision,
			$this->vouched,
			$this->limits,
		);
	}
	
	/**
	 * A pulled ruleset with the step backs, the offers and the vouches of the
	 * record before it that still hold: a step back while the rule is served
	 * again to block, with a trial of the same `at` — a step back lives
	 * STEP_LIFE from its `since`, and one as far ahead of the clock ends
	 * too; an offer as offerHolds() reads it at $now on these rules; a vouch
	 * while it lives (vouchedHeld()), whatever the rules. A rule served to
	 * observe, no longer served, or under a new decision of the machine
	 * loses its step back and its offers
	 */
	public function carrying(
		?self $before,
		int $now,
	): self
	{
		$rules = array_column($this->rules, null, 'id');
		// a step back ends STEP_LIFE from its `since`: one confirmation does not switch a block off for good
		$held = array_values(array_filter(
			$before?->stepped ?? [],
			static fn(array $entry): bool => isset($rules[$entry['rule']])
				&& self::blocks($rules[$entry['rule']]['mode'] ?? '')
				&& (self::trialOf($rules[$entry['rule']])['at'] ?? null) === $entry['at']
				&& abs($now - $entry['since']) < self::STEP_LIFE,
		));
		// the offers read against the step backs carried: an offer of a rule stepped back holds nothing
		$carried = new self(
			$this->rules,
			$this->digest,
			$this->fetchedAt,
			$this->usable,
			$this->project,
			$this->version,
			$this->threats,
			$this->platforms,
			$this->dropped,
			$this->signIn,
			$held,
			$this->skew,
			$this->soonest,
			$before?->offers ?? [],
			$this->revision,
			$this->vouched,
		);
		
		return new self(
			$this->rules,
			$this->digest,
			$this->fetchedAt,
			$this->usable,
			$this->project,
			$this->version,
			$this->threats,
			$this->platforms,
			$this->dropped,
			$this->signIn,
			$held,
			$this->skew,
			$this->soonest,
			$carried->offersHeld($now),
			$this->revision,
			$before?->vouchedHeld($now) ?? [],
			$this->limits,
		);
	}
	
	/**
	 * Whether this record is an older one than $held, both sealed under the
	 * same key: fewer writes and pulled no later — a copy put back into the
	 * file or APCu, which never replaces what a kernel judges by. A record
	 * pulled later with fewer writes is a store begun again (its file and
	 * APCu wiped), and newer
	 */
	public function olderThan(
		self $held,
	): bool
	{
		return $this->revision < $held->revision && $this->fetchedAt <= $held->fetchedAt;
	}
	
	/** this ruleset as the write after a record of revision $revision: one past the higher of the two, at most REVISION_MAX */
	public function after(
		int $revision,
	): self
	{
		return new self(
			$this->rules,
			$this->digest,
			$this->fetchedAt,
			$this->usable,
			$this->project,
			$this->version,
			$this->threats,
			$this->platforms,
			$this->dropped,
			$this->signIn,
			$this->stepped,
			$this->skew,
			$this->soonest,
			$this->offers,
			min(self::REVISION_MAX, max($this->revision, $revision) + 1),
			$this->vouched,
			$this->limits,
		);
	}
	
	/** the rule of this id the ruleset holds as served; null for none */
	public function ruleOf(
		int $id,
	): ?array
	{
		foreach($this->rules as $rule)
		{
			if($rule['id'] === $id)
			{
				return $rule;
			}
		}
		
		return null;
	}
	
	/**
	 * Whether an offer holds at $now on the kernel's clock: written no later
	 * than $now and less than OFFER_LIFE before, of a rule this ruleset
	 * serves as a block under a trial of the same `at` that names a
	 * capability, not past its expiry (on the door's clock, as current()
	 * reads one) and not stepped back
	 *
	 * @param array{rule: int, at: int, who: string, method: string, path: string, query: bool, body: bool, matched: list<string>, from: ?string, ts: int} $offer
	 */
	public function offerHolds(
		array $offer,
		int $now,
	): bool
	{
		// an offer ahead of the clock is no offer: the clock was set back, or it was never this kernel's
		if($offer['ts'] > $now || $now - $offer['ts'] >= self::OFFER_LIFE)
		{
			return false;
		}
		$rule = $this->ruleOf($offer['rule']);
		$trial = self::trialOf($rule);
		$expiry = self::expiryOf($rule['expires_at'] ?? null);
		
		return $rule !== null
			&& self::blocks($rule['mode'] ?? '')
			&& ($trial['at'] ?? null) === $offer['at']
			&& isset($trial['can'])
			&& ($expiry === null || $now - $this->skew < $expiry)
			&& array_filter(
				$this->stepped,
				static fn(array $entry): bool => $entry['rule'] === $offer['rule'] && $entry['at'] === $offer['at'],
			) === [];
	}
	
	/**
	 * the offers that hold at $now (offerHolds()), in their order
	 *
	 * @return list<array{rule: int, at: int, who: string, method: string, path: string, query: bool, body: bool, matched: list<string>, from: ?string, ts: int}>
	 */
	public function offersHeld(
		int $now,
	): array
	{
		return array_values(array_filter($this->offers, fn(array $offer): bool => $this->offerHolds($offer, $now)));
	}
	
	/**
	 * This ruleset with $offer kept (Kernel::offered()): only one that
	 * holds, of a browser session vouched for (vouches()), never a second of
	 * its rule and session, nor a second of its session within OFFER_GAP;
	 * the offers that no longer hold are left out. Past OFFERS_PER_SESSION
	 * the session's own oldest leaves; past OFFERS_MAX the oldest of the
	 * session holding the most (the one whose oldest is oldest among equals),
	 * never another session's only offer — where every session holds one,
	 * nothing is added. One session never pushes out everyone else's.
	 * Itself where nothing is added
	 *
	 * @param array{rule: int, at: int, who: string, method: string, path: string, query: bool, body: bool, matched: list<string>, from: ?string, ts: int} $offer
	 */
	public function withOffer(
		array $offer,
		int $now,
	): self
	{
		$held = $this->offersHeld($now);
		if($this->offerHolds($offer, $now) === false || $this->vouches($offer['who'], $now) === false)
		{
			return $this;
		}
		// each session's held offers, in the order of its oldest
		$counts = [];
		foreach($held as $one)
		{
			// a repeat refreshes nothing, and a person does not trip rules faster than one a gap
			if($one['who'] === $offer['who']
				&& ($one['rule'] === $offer['rule'] || $now - $one['ts'] < self::OFFER_GAP))
			{
				return $this;
			}
			$counts[$one['who']] = ($counts[$one['who']] ?? 0) + 1;
		}
		$counts[$offer['who']] = ($counts[$offer['who']] ?? 0) + 1;
		$leaving = $counts[$offer['who']] > self::OFFERS_PER_SESSION ? $offer['who'] : null;
		if($leaving === null && count($held) >= self::OFFERS_MAX)
		{
			$most = max($counts);
			if($most < 2)
			{
				return $this;
			}
			$leaving = array_search($most, $counts, true);
		}
		foreach($held as $at => $one)
		{
			if($one['who'] === $leaving)
			{
				unset($held[$at]);
				break;
			}
		}
		
		return new self(
			$this->rules,
			$this->digest,
			$this->fetchedAt,
			$this->usable,
			$this->project,
			$this->version,
			$this->threats,
			$this->platforms,
			$this->dropped,
			$this->signIn,
			$this->stepped,
			$this->skew,
			$this->soonest,
			[...array_values($held), $offer],
			$this->revision,
			$this->vouched,
			$this->limits,
		);
	}
	
	/**
	 * This ruleset without the offers $drop picks; itself where it picks none
	 *
	 * @param Closure(array{rule: int, at: int, who: string, method: string, path: string, query: bool, body: bool, matched: list<string>, from: ?string, ts: int}): bool $drop
	 */
	public function withoutOffers(
		Closure $drop,
	): self
	{
		$offers = array_values(array_filter($this->offers, static fn(array $offer): bool => $drop($offer) === false));
		if(count($offers) === count($this->offers))
		{
			return $this;
		}
		
		return new self(
			$this->rules,
			$this->digest,
			$this->fetchedAt,
			$this->usable,
			$this->project,
			$this->version,
			$this->threats,
			$this->platforms,
			$this->dropped,
			$this->signIn,
			$this->stepped,
			$this->skew,
			$this->soonest,
			$offers,
			$this->revision,
			$this->vouched,
			$this->limits,
		);
	}
	
	/** whether browser session $who, its sha256 as an offer keeps it, is vouched for at $now (vouchedHeld()) */
	public function vouches(
		string $who,
		int $now,
	): bool
	{
		foreach($this->vouchedHeld($now) as $entry)
		{
			if($entry['who'] === $who)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * the vouches that hold at $now on the kernel's clock, in their order:
	 * written no later than $now and less than VOUCH_LIFE before
	 *
	 * @return list<array{who: string, ts: int}>
	 */
	public function vouchedHeld(
		int $now,
	): array
	{
		// a vouch ahead of the clock is none: the clock was set back, or it was never this kernel's
		return array_values(array_filter(
			$this->vouched,
			static fn(array $entry): bool => $entry['ts'] <= $now && $now - $entry['ts'] < self::VOUCH_LIFE,
		));
	}
	
	/**
	 * This ruleset with browser session $who, its sha256, vouched for at $now
	 * (Kernel::vouch()): its entry written anew and last, the vouches that no
	 * longer hold left out, and past VOUCHED_MAX the oldest. Itself while
	 * the session was vouched for less than VOUCH_AGAIN ago: a host vouches
	 * on every request it proves, and the record takes one write an hour per
	 * session
	 */
	public function withVouch(
		string $who,
		int $now,
	): self
	{
		$held = $this->vouchedHeld($now);
		foreach($held as $entry)
		{
			if($entry['who'] === $who && $now - $entry['ts'] < self::VOUCH_AGAIN)
			{
				return $this;
			}
		}
		$others = array_values(array_filter($held, static fn(array $entry): bool => $entry['who'] !== $who));
		
		return new self(
			$this->rules,
			$this->digest,
			$this->fetchedAt,
			$this->usable,
			$this->project,
			$this->version,
			$this->threats,
			$this->platforms,
			$this->dropped,
			$this->signIn,
			$this->stepped,
			$this->skew,
			$this->soonest,
			$this->offers,
			$this->revision,
			array_slice([...$others, ['who' => $who, 'ts' => $now]], -self::VOUCHED_MAX),
			$this->limits,
		);
	}
	
	/**
	 * This ruleset without browser session $who's vouch, its sha256, and
	 * without every offer kept for it (Kernel::unvouch()), held or lapsed;
	 * itself where it holds neither
	 */
	public function withoutVouch(
		string $who,
	): self
	{
		$vouched = array_values(array_filter($this->vouched, static fn(array $entry): bool => $entry['who'] !== $who));
		$offers = array_values(array_filter($this->offers, static fn(array $offer): bool => $offer['who'] !== $who));
		if(count($vouched) === count($this->vouched) && count($offers) === count($this->offers))
		{
			return $this;
		}
		
		return new self(
			$this->rules,
			$this->digest,
			$this->fetchedAt,
			$this->usable,
			$this->project,
			$this->version,
			$this->threats,
			$this->platforms,
			$this->dropped,
			$this->signIn,
			$this->stepped,
			$this->skew,
			$this->soonest,
			$offers,
			$this->revision,
			$vouched,
			$this->limits,
		);
	}
	
	/**
	 * A rule's trial as the door serves it on a block the machine set: `at`,
	 * the second that decision was made — an integer within AT_MAX either
	 * way — and `can`, the capability that may step it back on the site,
	 * where it names one; null for a rule without one this kernel reads,
	 * which is judged as a person's block
	 *
	 * @return ?array{at: int, can?: string}
	 */
	public static function trialOf(
		mixed $rule,
	): ?array
	{
		$trial = is_array($rule) ? ($rule['trial'] ?? null) : null;
		$at = is_array($trial) ? ($trial['at'] ?? null) : null;
		// a number JSON writes with a fraction or an exponent is a float here, and the Node twin reads it as text: no trial in either
		if(is_int($at) === false || $at < -self::AT_MAX || $at > self::AT_MAX)
		{
			return null;
		}
		$can = $trial['can'] ?? null;
		
		return ['at' => $at] + (is_string($can) && $can !== '' && strlen($can) <= self::CAN_MAX ? ['can' => $can] : []);
	}
	
	/**
	 * The door's `limits` section, read key by key: a JSON integer from its
	 * floor (LIMIT_FLOORS) to the shipped value (LIMITS) is taken, anything
	 * else gives the shipped value; `unread_match` and `unread_upload`
	 * false clear their place, anything else keeps it; `hold` is on for
	 * true alone; other keys are left out. A float JSON writes whole is its integer, as the Node twin reads it
	 *
	 * @return array<string, int|bool>
	 */
	public static function limitsOf(
		mixed $section,
	): array
	{
		$given = is_array($section) ? $section : [];
		$limits = self::LIMITS;
		foreach(self::LIMIT_FLOORS as $key => $floor)
		{
			$value = $given[$key] ?? null;
			$whole = is_int($value) || (is_float($value) && floor($value) === $value);
			$limits[$key] = $whole && $value >= $floor && $value <= $limits[$key] ? (int)$value : $limits[$key];
		}
		$limits['unread_match'] = ($given['unread_match'] ?? null) !== false;
		$limits['unread_upload'] = ($given['unread_upload'] ?? null) !== false;
		// on only by the word itself: anything else leaves the site asking nobody
		$limits['hold'] = ($given['hold'] ?? null) === true;
		
		return $limits;
	}
	
	/**
	 * The door's sign-in lists, checked: `pass` and `pass_exact` as the
	 * threat section's (threats()), `fields` at most FIELDS_MAX names of at
	 * most FIELD_MAX bytes; null when there is none
	 *
	 * @return ?array{pass: list<string>, pass_exact?: list<string>, fields: list<string>}
	 */
	public static function signIn(
		mixed $section,
	): ?array
	{
		if(is_array($section) === false)
		{
			return null;
		}
		$passes = ['pass' => [], 'pass_exact' => []];
		foreach($passes as $kind => $kept)
		{
			foreach(is_array($section[$kind] ?? null) ? $section[$kind] : [] as $path)
			{
				if(is_string($path)
					&& str_starts_with($path, '/')
					&& strlen($path) <= self::PASS_MAX
					&& count($kept) < self::PASSES_MAX)
				{
					$kept[] = $path;
				}
			}
			$passes[$kind] = $kept;
		}
		$fields = [];
		foreach(is_array($section['fields'] ?? null) ? $section['fields'] : [] as $name)
		{
			if(is_string($name)
				&& $name !== ''
				&& strlen($name) <= self::FIELD_MAX
				&& count($fields) < self::FIELDS_MAX)
			{
				$fields[] = $name;
			}
		}
		
		return ['pass' => $passes['pass']] + ($passes['pass_exact'] === [] ? [] : ['pass_exact' => $passes['pass_exact']]) + ['fields' => $fields];
	}
	
	/**
	 * A record's step backs, each {rule, at, since} with integers, at most
	 * STEPPED_MAX: anything else is left out
	 *
	 * @return list<array{rule: int, at: int, since: int}>
	 */
	public static function steppedOf(
		mixed $list,
	): array
	{
		$kept = [];
		foreach(is_array($list) ? $list : [] as $entry)
		{
			if(is_array($entry)
				&& is_int($entry['rule'] ?? null)
				&& is_int($entry['at'] ?? null)
				&& is_int($entry['since'] ?? null)
				&& count($kept) < self::STEPPED_MAX)
			{
				$kept[] = ['rule' => $entry['rule'], 'at' => $entry['at'], 'since' => $entry['since']];
			}
		}
		
		return $kept;
	}
	
	/**
	 * A record's offers, each {rule, at, who, method, path, query, body,
	 * matched, from, ts} as Kernel::offered() writes one — integers, `who` a
	 * sha256 in hex, the method, the path and `from` (or null) text within
	 * their caps, `query` and `body` booleans, `matched` a list of names
	 * (namesWellFormed()) — at most OFFERS_MAX: anything else is left out
	 *
	 * @return list<array{rule: int, at: int, who: string, method: string, path: string, query: bool, body: bool, matched: list<string>, from: ?string, ts: int}>
	 */
	public static function offersOf(
		mixed $list,
	): array
	{
		$kept = [];
		foreach(is_array($list) ? $list : [] as $offer)
		{
			// an escaped byte takes three
			if(is_array($offer)
				&& is_int($offer['rule'] ?? null)
				&& is_int($offer['at'] ?? null)
				&& is_int($offer['ts'] ?? null)
				&& is_string($offer['who'] ?? null)
				&& preg_match('~^[0-9a-f]{64}$~D', $offer['who']) === 1
				&& is_string($offer['method'] ?? null)
				&& strlen($offer['method']) <= 3 * self::OFFER_METHOD_MAX
				&& is_string($offer['path'] ?? null)
				&& strlen($offer['path']) <= 3 * self::OFFER_PATH_MAX
				&& is_bool($offer['query'] ?? null)
				&& is_bool($offer['body'] ?? null)
				&& self::namesWellFormed($offer['matched'] ?? null)
				&& array_key_exists('from', $offer)
				&& ($offer['from'] === null
					|| (is_string($offer['from']) && strlen($offer['from']) <= 3 * self::OFFER_PATH_MAX))
				&& count($kept) < self::OFFERS_MAX)
			{
				$kept[] = ['rule' => $offer['rule'], 'at' => $offer['at'], 'who' => $offer['who'], 'method' => $offer['method'], 'path' => $offer['path'],
					'query' => $offer['query'], 'body' => $offer['body'], 'matched' => $offer['matched'], 'from' => $offer['from'], 'ts' => $offer['ts']];
			}
		}
		
		return $kept;
	}
	
	/** whether an offer's `matched` is a list of at most OFFER_FIELDS names as Kernel::matchedOf() writes them: text within OFFER_NAME_MAX escaped */
	protected static function namesWellFormed(
		mixed $names,
	): bool
	{
		if(is_array($names) === false || array_is_list($names) === false || count($names) > self::OFFER_FIELDS)
		{
			return false;
		}
		foreach($names as $name)
		{
			// an escaped byte takes three
			if(is_string($name) === false || strlen($name) > 3 * self::OFFER_NAME_MAX)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * A record's vouches, each {who, ts} as Kernel::vouch() writes one — `who`
	 * a sha256 in hex, `ts` an integer — at most VOUCHED_MAX: anything else
	 * is left out
	 *
	 * @return list<array{who: string, ts: int}>
	 */
	public static function vouchedOf(
		mixed $list,
	): array
	{
		$kept = [];
		foreach(is_array($list) ? $list : [] as $entry)
		{
			if(is_array($entry)
				&& is_string($entry['who'] ?? null)
				&& preg_match('~^[0-9a-f]{64}$~D', $entry['who']) === 1
				&& is_int($entry['ts'] ?? null)
				&& count($kept) < self::VOUCHED_MAX)
			{
				$kept[] = ['who' => $entry['who'], 'ts' => $entry['ts']];
			}
		}
		
		return $kept;
	}
	
	/** a record's revision: an integer from 0 to REVISION_MAX, else 0 — a record from before the field too */
	public static function revisionOf(
		array $record,
	): int
	{
		$revision = $record['revision'] ?? null;
		
		return is_int($revision) && $revision >= 0 && $revision <= self::REVISION_MAX ? $revision : 0;
	}
	
	/** a rule's expires_at as unix seconds: the door's UTC `Y-m-d H:i:s`; null for none and for one this kernel cannot read (before 1970 too) */
	public static function expiryOf(
		mixed $expires,
	): ?int
	{
		if(is_string($expires) === false
			|| preg_match('~^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})$~D', $expires, $at) !== 1)
		{
			return null;
		}
		
		return self::epochOf((int)$at[1], (int)$at[2], (int)$at[3], (int)$at[4], (int)$at[5], (int)$at[6]);
	}
	
	/**
	 * A UTC date and time as unix seconds; null before 1970, which PHP and
	 * JavaScript read apart (a year below 100 is 19xx or 20xx to gmmktime()
	 * and 19xx to Date.UTC()), so both kernels read it as no date
	 */
	protected static function epochOf(
		int $year,
		int $month,
		int $day,
		int $hour,
		int $minute,
		int $second,
	): ?int
	{
		if($year < 1970)
		{
			return null;
		}
		
		return gmmktime($hour, $minute, $second, $month, $day, $year);
	}
	
	/**
	 * the soonest expiry among these rules that this kernel can read; null when none has one
	 *
	 * @param array<mixed> $rules
	 */
	public static function soonestOf(
		array $rules,
	): ?int
	{
		$soonest = null;
		foreach($rules as $rule)
		{
			$expiry = self::expiryOf(is_array($rule) ? ($rule['expires_at'] ?? null) : null);
			if($expiry !== null && ($soonest === null || $expiry < $soonest))
			{
				$soonest = $expiry;
			}
		}
		
		return $soonest;
	}
	
	/**
	 * This host's clock minus the door's when it answered (`generated_at`,
	 * ISO 8601 with its offset), at the second the answer was fetched: what
	 * every expiry is read against (current()). 0 for an answer without a
	 * time this kernel reads, and for one past SKEW_MAX either way
	 */
	public static function skewOf(
		mixed $generated,
		int $fetchedAt,
	): int
	{
		if(is_string($generated) === false
			|| preg_match(
				'~^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|([+-])(\d{2}):(\d{2}))$~D',
				$generated,
				$at,
			) !== 1)
		{
			return 0;
		}
		$generatedAt = self::epochOf((int)$at[1], (int)$at[2], (int)$at[3], (int)$at[4], (int)$at[5], (int)$at[6]);
		if($generatedAt === null)
		{
			return 0;
		}
		$offset = $at[7] === 'Z' ? 0 : ($at[8] === '-' ? -1 : 1) * ((int)$at[9] * 3600 + (int)$at[10] * 60);
		$skew = $fetchedAt - ($generatedAt - $offset);
		
		return abs($skew) > self::SKEW_MAX ? 0 : $skew;
	}
	
	/** a version is the door's sha256, lowercase hex */
	public static function isVersion(
		string $version,
	): bool
	{
		return preg_match('~^[0-9a-f]{64}$~', $version) === 1;
	}
	
	/** past the ceiling: codesafe gone silent, or the site kept from it, for longer than it */
	public function isStale(
		int $now,
		int $ceiling,
	): bool
	{
		return $this->fetchedAt + $ceiling <= $now;
	}
	
	/**
	 * What a kernel holds past its ceiling: the rules whose mode blocks —
	 * match, rate and vpatch alike — each until its own expires_at, the
	 * door's UTC `Y-m-d H:i:s`, none for good. A rule that only observes
	 * lapses, so does one past its expiry or with an expiry this kernel
	 * cannot read, and the threat section with them: its addresses are a
	 * score that decays over days, and a dynamic address changes hands
	 */
	public function pastCeiling(
		int $now,
	): self
	{
		// against the door's clock, as current() reads an expiry
		$held = array_values(array_filter($this->rules, fn(array $rule): bool => self::blocks($rule['mode'] ?? '')
			&& self::holdsAt($rule['expires_at'] ?? null, $now - $this->skew)));
		
		return new self(
			$held,
			$this->digest,
			$this->fetchedAt,
			$this->usable,
			$this->project,
			$this->version,
			null,
			$this->platforms,
			$this->dropped,
			$this->signIn,
			$this->stepped,
			$this->skew,
			$this->soonest,
			$this->offers,
			$this->revision,
			$this->vouched,
			$this->limits,
		);
	}
	
	/** whether a rule's expires_at lies ahead of $now: null never expires; anything but the door's UTC `Y-m-d H:i:s` from 1970 has */
	protected static function holdsAt(
		mixed $expires,
		int $now,
	): bool
	{
		if($expires === null)
		{
			return true;
		}
		$expiry = self::expiryOf($expires);
		
		return $expiry !== null && $now < $expiry;
	}
	
	/** kept for its callers: Pull::wellFormed(), in the pull file */
	public static function wellFormed(
		mixed $rule,
		array $platforms = [],
	): bool
	{
		return Pull::wellFormed($rule, $platforms);
	}
	
	public static function isVpatch(
		array $rule,
	): bool
	{
		return ($rule['kind'] ?? self::KIND_MATCH) === self::KIND_VPATCH;
	}
	
	/**
	 * Whether a rule is a vpatch on a handler a platform module names: one of
	 * its conditions, plain or in a group, reads a module's frame target
	 * (WordPress's `rest`). Such a rule reads the method that handler runs as
	 * (Kernel::values()), and a host that hands the kernel the handler its
	 * app matched judges it there again (Kernel::routed())
	 *
	 * @param list<Platform> $platforms
	 */
	public static function framed(
		array $rule,
		array $platforms = [],
	): bool
	{
		if(self::isVpatch($rule) === false)
		{
			return false;
		}
		foreach((array)($rule['conditions'] ?? []) as $entry)
		{
			$entry = (array)$entry;
			foreach(isset($entry[self::GROUP_ANY]) ? (array)$entry[self::GROUP_ANY] : [$entry] as $member)
			{
				if(self::frameOf((string)(((array)$member)['target'] ?? ''), $platforms) !== null)
				{
					return true;
				}
			}
		}
		
		return false;
	}
	
	/**
	 * Whether a vpatch entry selects the handler a request reaches — its
	 * entry point: a platform module's frame target (a route), or an
	 * ENTRY_TESTS test on a value as sent (no decode steps) of any target but
	 * an upload's contents, a module's named one (`xmlrpc:0`) as a core
	 * parameter; a group when every member does. A negation, a payload
	 * test, a nonce or exists says what the exploit carries
	 *
	 * @param list<Platform> $platforms
	 */
	public static function selects(
		array $entry,
		array $platforms = [],
	): bool
	{
		if(isset($entry[self::GROUP_ANY]))
		{
			foreach((array)$entry[self::GROUP_ANY] as $member)
			{
				if(self::selects((array)$member, $platforms) === false)
				{
					return false;
				}
			}
			
			return true;
		}
		$target = (string)($entry['target'] ?? '');
		
		return self::frameOf($target, $platforms) !== null
			|| (in_array($entry['test'] ?? null, self::ENTRY_TESTS, true) && ($entry['decode'] ?? []) === []
				&& str_starts_with($target, 'file-content:') === false);
	}
	
	/**
	 * The module among $platforms that reads a target: one whose targets()
	 * names it, or whose optional prefixes() names its prefix and a name
	 * follows (`xmlrpc:0`); null when none does — a target no module given
	 * names is never read
	 *
	 * @param list<Platform> $platforms
	 */
	public static function targetOf(
		string $target,
		array $platforms,
	): ?Platform
	{
		$frame = self::frameOf($target, $platforms);
		if($frame !== null)
		{
			return $frame;
		}
		$at = strpos($target, ':');
		if($at === false || $at === strlen($target) - 1)
		{
			return null;
		}
		foreach($platforms as $platform)
		{
			if($platform instanceof Platform
				&& method_exists($platform, 'prefixes')
				&& in_array(substr($target, 0, $at), (array)$platform->prefixes(), true))
			{
				return $platform;
			}
		}
		
		return null;
	}
	
	/**
	 * The module among $platforms whose targets() names a target, a frame
	 * target of its own; null when none does
	 *
	 * @param list<Platform> $platforms
	 */
	public static function frameOf(
		string $target,
		array $platforms,
	): ?Platform
	{
		foreach($platforms as $platform)
		{
			if($platform instanceof Platform && in_array($target, $platform->targets(), true))
			{
				return $platform;
			}
		}
		
		return null;
	}
	
	/**
	 * The module among $platforms whose decodes() takes a step; null when
	 * none does — a step no module given decodes yields nothing
	 *
	 * @param list<Platform> $platforms
	 */
	public static function decoderOf(
		mixed $step,
		array $platforms,
	): ?Platform
	{
		foreach($platforms as $platform)
		{
			if($platform instanceof Platform && $platform->decodes($step))
			{
				return $platform;
			}
		}
		
		return null;
	}
	
	/**
	 * Whether a target is a frame target — one of TARGETS or a module's:
	 * it names no parameter, so its value stands in only when no parameter's matched
	 *
	 * @param list<Platform> $platforms
	 */
	public static function isFrame(
		string $target,
		array $platforms,
	): bool
	{
		return in_array($target, self::TARGETS, true) || self::frameOf($target, $platforms) !== null;
	}
	
	/**
	 * Whether a rule's (or the threat section's) mode blocks under enforce:
	 * `block`, or `proven` from a codesafe before rule modes. Anything else —
	 * observe, a word this kernel does not know — only observes
	 */
	public static function blocks(
		mixed $mode,
	): bool
	{
		return $mode === self::MODE_BLOCK || $mode === self::MODE_PROVEN;
	}
	
	/** kept for its callers: Pull::whoWellFormed(), in the pull file */
	public static function whoWellFormed(
		mixed $who,
	): bool
	{
		return Pull::whoWellFormed($who);
	}
	
	/** kept for its callers: Pull::targetWellFormed(), in the pull file */
	public static function targetWellFormed(
		mixed $target,
		array $platforms = [],
	): bool
	{
		return Pull::targetWellFormed($target, $platforms);
	}
	
	/** no `kind` key is a match rule — every rule a kernel older than rate rules ever saw */
	public static function isRate(
		array $rule,
	): bool
	{
		return ($rule['kind'] ?? self::KIND_MATCH) === self::KIND_RATE;
	}
	
}

/**
 * Two tiers. Fast: APCu under a per-install prefix ('' = no APCu tier). Durable:
 * a JSON file the pull writes in place, a second copy beside it first
 * (write()), into a writable, non-web-served directory the adapter names
 * ('' = none): a request renames or removes a file only to make a name
 * not there yet (named()) or to replace one that holds no file this user
 * may write (replaced()), once each, as both empty PHP's realpath cache
 * for every path the next page resolves. Each
 * file the store makes is this process's user's alone (0600, one link,
 * its owner: writeInPlace()) unless other users of the site read it
 * (settled()), and only the lock file is ever locked
 * (hold()): another local user can neither read the rules nor hold a
 * write off by locking a file they may open. A
 * read that misses APCu reads the file and re-primes APCu, so a cleared
 * APCu costs an attacker nothing; a host without APCu runs on the file
 * alone. Positive
 * empty: an empty rules array is knowledge and is cached like anything
 * else; a MISSING store is ignorance — read() answers null, the kernel
 * passes the request and forces the next pull. The lock and the counters
 * are APCu-only; losing them costs one duplicate pull or a minute's counts
 */
final class Store
{
	public const LOCK_TTL = 30;
	
	/** the milliseconds hold() waits at most for the record's lock, asking again every LOCK_STEP_MS */
	public const LOCK_WAIT_MS = 50;
	
	public const LOCK_STEP_MS = 5;
	
	/** a lock file with two names made within these seconds may be one whose name is being made: hold() asks again */
	public const LOCK_MAKING = 2;
	
	/**
	 * the second copy of the record beside the file, `<file>` this suffix:
	 * written whole before the file is written in place (write()), and read
	 * where the file reads as no record — a write in progress, one a crash
	 * cut short, a directory planted at the file's name (fromFile())
	 */
	public const SECOND = '.second';
	
	/** counters live three minutes: the flush that folds them runs every one */
	public const HITS_TTL = 180;
	
	/**
	 * the share of APCu's memory the rate counters leave free (rate()): with
	 * less free, a key new to its window is counted on its own only while
	 * its network (Kernel::rateFold()) has brought no more than
	 * RATE_NETWORK_KEYS such keys in the bucket, the rest on the network's
	 * one fold counter, so a flood rotating addresses or names inside one
	 * network stops taking memory before APCu runs out — a full cache with
	 * apc.ttl=0 is wiped, every count with it. Until then every key is
	 * counted apart. A counter takes some 232 bytes a window, 464 with two
	 * windows alive; a sixteenth of the default 32 MB is 2 MB
	 */
	public const RATE_RESERVE = 0.0625;
	
	/**
	 * the keys new to their window a network counts on their own in a bucket
	 * under memory pressure (RATE_RESERVE) before the rest share its fold, one
	 * count judged against the rule's limit as a key's: an honest /24 or NAT
	 * address seldom brings more to one rule in one window, and a flood
	 * inside one network takes at most this many counters a bucket, some 7 KB.
	 * 0 counts no key new to its window under pressure at all, on its own or
	 * on a fold: such a key passes, and a flood takes no more memory
	 */
	public const RATE_NETWORK_KEYS = 32;
	
	protected bool $apcu;
	
	protected bool $forced = false;
	
	/** @var ?resource the lock file this store holds the record's lock on (hold()); null for none */
	protected mixed $held = null;
	
	/** whether this store looked for a temp left as the lock file's second name (detached()): once a request */
	protected bool $detached = false;
	
	/** this instance's word on the last failed pull (pullFailed()); null until it read or wrote one */
	protected ?int $failedAt = null;
	
	/** @var array<string, int> this instance's word on the vouches the store did not take (vouchFailed()): session key => when */
	protected array $vouchFailed = [];
	
	/** @var array<string, array{0: string, 1: ?int}> each record file's revision as this request last read it, under the file's stat then (fileRevision()) */
	protected static array $fileRevisions = [];
	
	/** whether the last write() found the file refusing the record (fileRefused()) */
	protected bool $fileRefused = false;
	
	/** this process's user id once asked (uid()) */
	protected static ?int $uid = null;
	
	/**
	 * How long after its last write (its mtime) a record file's stat is
	 * taken as settled, in seconds (stands()): stat() tells the second, so
	 * a write within the second of an earlier one can leave the stat as it
	 * was, and any write after this long sets another mtime
	 */
	public const STAT_SETTLED = 2;
	
	public function __construct(
		public readonly string $file = '',
		public readonly string $prefix = '',
		?bool $apcu = null,
	)
	{
		$this->apcu = $apcu ?? ($prefix !== '' && function_exists('apcu_enabled') && apcu_enabled());
	}
	
	public function hasApcu(): bool
	{
		return $this->apcu;
	}
	
	/**
	 * The record as stored, from APCu, else from the file (re-priming
	 * APCu); null = no store. APCu's copy stands only where its revision is
	 * at least the file's (stands()): a copy written back into the pool
	 * never stands in for the newer file. Ruleset::fromRecord() holds it to
	 * its seal
	 */
	public function read(
		?Closure $holds = null,
	): ?array
	{
		if($this->apcu)
		{
			$hit = apcu_fetch($this->key('rules'));
			if(is_array($hit) && ($this->file === '' || $this->stands($hit, $holds)))
			{
				return $hit;
			}
		}
		$record = $this->fromFile();
		if($record !== null && $this->apcu)
		{
			apcu_store($this->key('rules'), $record);
		}
		
		return $record;
	}
	
	/**
	 * The record every pool shares, read afresh: the file's, never this
	 * pool's APCu copy that another pool's write left behind; APCu's only
	 * where its revision is higher (a write the file did not take) or there
	 * is no file. Ordered by the record's own count of writes
	 * (Ruleset::revisionOf()), never by a clock that may be set back. What a
	 * pull, an offer and a step back are written onto (Kernel::rewrite(),
	 * Kernel::pull()) and what a host's screen lists (Kernel::offersFor())
	 */
	public function shared(
		?Closure $holds = null,
	): ?array
	{
		$file = $this->fromFile();
		$own = $this->apcu ? apcu_fetch($this->key('rules')) : null;
		// a copy the kernel refuses (another app's array under the key) never stands in for a file it reads
		if(is_array($own) && $holds !== null && $holds($own) === false && is_array($file) && $holds($file))
		{
			return $file;
		}
		if(is_array($own)
			&& ($file === null
				|| Ruleset::revisionOf($own) > Ruleset::revisionOf($file)
				|| ($holds !== null && $holds($file) === false && $holds($own))))
		{
			return $own;
		}
		
		return $file;
	}
	
	/**
	 * The file's record, never APCu's: the file's, else the second copy's
	 * (SECOND) where the file reads as none or as one $holds refuses — a
	 * write in place in progress or cut short, a link planted at its name;
	 * caught midway, two records of one length read as one object of both
	 * halves, which only the seal tells apart —, else the file again: a
	 * writer writes the copy whole before the file, and writers take turns
	 * (hold()), so one of the two is written at a time. A record $holds
	 * refuses stands where nothing else reads; asked once more after
	 * LOCK_STEP_MS where all three read as none and the file is there, as a
	 * write in progress is soon done; null for no file, a link at both
	 * names, or anything but a JSON object
	 */
	public function fromFile(
		?Closure $holds = null,
	): ?array
	{
		if($this->file === '')
		{
			return null;
		}
		$refused = null;
		for($asked = 0; $asked < 2 && $refused === null; $asked++)
		{
			foreach([$this->file, $this->file . self::SECOND, $this->file] as $path)
			{
				$record = self::recordAt($path);
				if($record !== null && ($holds === null || $holds($record)))
				{
					return $record;
				}
				$refused??= $record;
			}
			if($asked === 0 && $refused === null && is_file($this->file))
			{
				usleep(self::LOCK_STEP_MS * 1000);
			}
		}
		
		return $refused;
	}
	
	/** a JSON object a file holds; null for no file, a link planted at the path, a read that fails (a lock held on Windows) or a record cut short */
	protected static function recordAt(
		string $path,
	): ?array
	{
		if(is_link($path) || is_file($path) === false)
		{
			return null;
		}
		try
		{
			$record = json_decode((string)@file_get_contents($path), true);
		}
		catch(Throwable)
		{
			return null;
		}
		
		return is_array($record) ? $record : null;
	}
	
	/**
	 * Whether the copy $hit this pool holds stands against the file: its
	 * revision at least the file's (fileRevision()), or a file that reads
	 * as no record (a write in progress) or as one $holds refuses. Asked of
	 * the file once per state of it: the answer is kept in APCu beside the
	 * copy, under the file's stat — its size, mtime, ctime, inode — and the
	 * copy's revision, so a request whose file did not change asks one stat
	 * and reads nothing. Kept only for a file written STAT_SETTLED seconds
	 * ago or more: a later write then gives it another stat. A
	 * copy another writer of the pool put back is held to the file, and that
	 * writer cannot change the stat of a file it may not write
	 */
	protected function stands(
		array $hit,
		?Closure $holds,
	): bool
	{
		$stat = @stat($this->file);
		if($stat === false)
		{
			return true;
		}
		$print = $stat['size'] . ':' . $stat['mtime'] . ':' . $stat['ctime'] . ':' . $stat['ino'];
		$settled = [$print, Ruleset::revisionOf($hit), $holds !== null];
		if(apcu_fetch($this->key('rules:stands')) === $settled)
		{
			return true;
		}
		$file = $this->fileRevision($print, $holds);
		$stands = $file === null || $settled[1] >= $file;
		if($stands && time() - $stat['mtime'] >= self::STAT_SETTLED)
		{
			apcu_store($this->key('rules:stands'), $settled);
		}
		
		return $stands;
	}
	
	/**
	 * The file's record's revision, read again only where the file's stat
	 * $print changed since this request last read it. Null where the file
	 * reads as no record, or as one $holds refuses (a damaged file, another
	 * kernel version's)
	 */
	protected function fileRevision(
		string $print,
		?Closure $holds = null,
	): ?int
	{
		// a revision read with the seal check apart from one read without it
		$at = $this->file . ($holds === null ? '' : ':sealed');
		$known = self::$fileRevisions[$at] ?? null;
		if($known !== null && $known[0] === $print)
		{
			return $known[1];
		}
		$record = $this->fromFile();
		if($record === null)
		{
			return null;
		}
		self::$fileRevisions[$at] = [$print, $holds === null || $holds($record) ? Ruleset::revisionOf($record) : null];
		
		return self::$fileRevisions[$at][1];
	}
	
	/**
	 * Both tiers; true when at least one took it. $pulled false for a
	 * record this site changed between pulls (an offer, a vouch, a step
	 * back): a pull a request forced is still owed, and where there is a
	 * file the file is the truth — the write counts only when the file took
	 * it, and APCu is given it only then, so its copy never runs ahead of the
	 * file with a revision the file never had (shared()). Whether the file
	 * refused it is kept for the caller to tell (fileRefused())
	 */
	public function write(
		array $record,
		bool $pulled = true,
	): bool
	{
		$written = false;
		$this->fileRefused = false;
		if($this->file !== '')
		{
			try
			{
				// a whole float stays one (1.0, not 1): read back, the record holds what the door served, as the APCu copy does
				$json = (string)json_encode(
					$record,
					JSON_PRESERVE_ZERO_FRACTION | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE,
				);
				// the second copy whole first, then the file: a crash or a short write in either leaves the other whole (fromFile()); the
				// file is written whatever the copy did, so nothing planted at the copy's name holds an update off
				$second = $this->written($this->file . self::SECOND, $json, true);
				// taken where a reader reads it: the file, or the copy where the file reads as none (a directory planted at its name)
				$written = $this->written($this->file, $json, true)
					|| ($second && self::recordAt($this->file) === null);
			}
			catch(Throwable)
			{
				// not written: the file and its copy hold what they held
			}
			$this->fileRefused = $written === false;
		}
		// a change between pulls the file did not take is made nowhere
		if($this->apcu && ($pulled || $this->file === '' || $written))
		{
			// apcu_store() first, so it runs even when the file took the record
			$written = apcu_store($this->key('rules'), $record) || $written;
		}
		if($written && $pulled)
		{
			// knowledge again: a pending forced pull is satisfied
			$this->forcePull(false);
		}
		
		return $written;
	}
	
	/**
	 * $bytes over the file at $path, in place, never renamed or removed:
	 * opened without being cut (opened()), then written over from
	 * its start, cut to their length and flushed: a file cut to nothing
	 * before the write costs Windows milliseconds a write where this costs a
	 * fraction of one. Never locked: the caller's lock (hold()) keeps
	 * writers apart, and a lock on a file another local user may open is one
	 * they can take first and hold for good. A write cut short leaves the
	 * new bytes over the old ones, which reads as no record or as one the
	 * seal refuses (fromFile()).
	 * Never through a link planted at the path, before or after the open —
	 * a symbolic one, nor a hard one, a second name of any file of the
	 * site's — nor into a file another local user owns (ours()). A file
	 * others may read is made 0600 before the write, unless other users of
	 * the site read it ($shared: settled()); one it makes ($made) is settled
	 * once written. True once all of it is written
	 */
	protected function writeInPlace(
		string $path,
		string $bytes,
		bool $shared = false,
		?bool &$made = null,
	): bool
	{
		$handle = $this->opened($path, $made);
		if($handle === false)
		{
			return false;
		}
		try
		{
			$opened = fstat($handle);
			$named = @lstat($path);
			// the name swapped for a link or another file since the open, a file with a second name, or one another local user made (a shared /tmp)
			if($opened === false
				|| $named === false
				|| is_link($path)
				|| $opened['ino'] !== $named['ino']
				|| $opened['dev'] !== $named['dev']
				|| self::ours($opened) === false)
			{
				return false;
			}
			// one an earlier kernel left readable by others: theirs to read no longer, unless the site's other users read it
			if(($opened['mode'] & 0077) !== 0 && ($shared === false || self::alone($path)))
			{
				@chmod($path, 0600);
			}
			
			// @: a write Windows refuses (a lock a reader holds there) warns and returns false
			return @fwrite($handle, $bytes) === strlen($bytes)
				&& @ftruncate($handle, strlen($bytes))
				&& fflush($handle);
		}
		finally
		{
			fclose($handle);
			// written or not: the site's own processes write it next
			if($made)
			{
				self::settled($path, $shared);
			}
		}
	}
	
	/**
	 * $bytes as the whole of the store's file at $path: written in place
	 * (writeInPlace()), else, where the name holds what this user may not
	 * write so — a link, another user's file (one the site's command line
	 * run as root made), a second name of a file, a file made read-only —
	 * replaced (replaced()); nothing where the name holds a directory, or
	 * nothing at all and the folder takes no file. $shared as
	 * writeInPlace() takes it
	 */
	protected function written(
		string $path,
		string $bytes,
		bool $shared = false,
	): bool
	{
		if($this->writeInPlace($path, $bytes, $shared))
		{
			return true;
		}
		$named = @lstat($path);
		
		return $named !== false && ($named['mode'] & 0170000) !== 0040000 && $this->replaced($path, $bytes, $shared);
	}
	
	/**
	 * $bytes in a new file beside the record (fresh()), written and settled
	 * as the name's own file would be (writeInPlace(), settled()), then
	 * renamed over $path — a rename replaces a link and follows none: what
	 * takes the place of a name the store cannot write in place (written()).
	 * The rename, and the new file's removal where it fails, empty PHP's
	 * realpath cache, once: the name holds this user's file afterwards
	 */
	protected function replaced(
		string $path,
		string $bytes,
		bool $shared,
	): bool
	{
		$temp = $this->fresh();
		if($temp === null)
		{
			return false;
		}
		if($this->writeInPlace($temp, $bytes, $shared))
		{
			self::settled($temp, $shared);
			if(@rename($temp, $path))
			{
				return true;
			}
		}
		@unlink($temp);
		
		return false;
	}
	
	/**
	 * The store's file at $path opened to be written, never through a link:
	 * one that is there opened with `r+`, which makes nothing; one that is
	 * not there made first (named(), $made true) and then opened so. Never
	 * `x` nor `c` at the name: PHP resolves a dangling link before it opens
	 * a path, so either makes the file the link names. False for a link at
	 * the name, or a name that opens neither way (a directory, a file this
	 * user may not write); the caller holds what it opened to the name, as a
	 * link swapped in after the check opens its target (writeInPlace(),
	 * hold())
	 *
	 * @return resource|false
	 */
	protected function opened(
		string $path,
		?bool &$made = null,
	): mixed
	{
		$made = false;
		if(is_link($path))
		{
			return false;
		}
		$handle = @fopen($path, 'r+b');
		if($handle !== false)
		{
			return $handle;
		}
		$made = $this->named($path);
		
		// made now, or by another process meanwhile: opened as it is there
		return is_link($path) ? false : @fopen($path, 'r+b');
	}
	
	/**
	 * A name nothing is at made this user's file, empty: a new file beside
	 * the record (fresh()) given the name as a second one, then its first
	 * removed. A second name is made only where nothing is at it, a link
	 * planted after the check too, and follows no link: of two processes
	 * making one name at once one makes it and the other opens that file, so
	 * both lock the same one (hold()). Until the first name is removed the
	 * file has two, which hold() waits out. Where the file system gives a
	 * file no second name the new file is renamed into the name while
	 * nothing is there: a rename follows no link either, but of two at once
	 * the later one's file stands. The first name's removal, or the rename,
	 * empties PHP's realpath cache once, a name being made once. True where
	 * this call made it
	 */
	protected function named(
		string $path,
	): bool
	{
		// a directory or another user's file at the name: no new file made, so no write empties the cache for it
		if(file_exists($path) || is_link($path))
		{
			return false;
		}
		$temp = $this->fresh();
		if($temp === null)
		{
			return false;
		}
		if(@link($temp, $path))
		{
			@unlink($temp);
			
			return true;
		}
		// refused with nothing at the name: a file system without second names
		if(file_exists($path) === false && is_link($path) === false && @rename($temp, $path))
		{
			return true;
		}
		@unlink($temp);
		
		return false;
	}
	
	/**
	 * A new empty file beside the record under a name nobody can have
	 * planted anything at — `<file>.<24 hex>.tmp`, as 1.0.3 named its temp
	 * files, which the plugin's uninstall removes — 0600 from its first
	 * byte, so no other local user opens it in between to lock it or read
	 * what it will hold: made under a umask of 0077 where PHP runs one thread
	 * a process (a threaded PHP shares the umask with its other threads and
	 * keeps it: there chmod() follows the open). Its name; null where none
	 * could be made
	 */
	protected function fresh(): ?string
	{
		$temp = $this->file . '.' . bin2hex(random_bytes(12)) . '.tmp';
		$mask = PHP_ZTS ? null : umask(0077);
		try
		{
			$handle = @fopen($temp, 'xb');
		}
		finally
		{
			if($mask !== null)
			{
				umask($mask);
			}
		}
		if($handle === false)
		{
			return null;
		}
		fclose($handle);
		if(PHP_ZTS)
		{
			@chmod($temp, 0600);
		}
		
		return $temp;
	}
	
	/**
	 * Whether a file of the store's at $path is this user's alone (0600): a
	 * user other than root writing in its own folder, or in one root owns
	 * that every user shares (a temp dir). What root's run makes, and what
	 * a user makes in another user's folder, the site's other users read
	 * (settled())
	 */
	protected static function alone(
		string $path,
	): bool
	{
		$folder = @stat(dirname($path));
		$owner = $folder === false ? self::uid() : (int)$folder['uid'];
		
		return self::uid() !== 0 && ($owner === self::uid() || $owner === 0);
	}
	
	/**
	 * A file this process made at $path (0600, its own) left where the
	 * site's processes reach it: as it is where it is this user's alone
	 * (alone()); else handed to the folder's owner where root's run made it
	 * in a site user's folder (the site's command line run as root), so the
	 * site's processes read and write it as their own; else, where other
	 * users of the site read it ($shared: the record and its copy, never the
	 * lock or the mark), made readable as 1.0.3 made every file, by the
	 * umask — root's own folder, another user's folder its group may write
	 * — so the site reads what that run pulled. Nothing on Windows, which
	 * keeps no owner or mode
	 */
	protected static function settled(
		string $path,
		bool $shared,
	): void
	{
		if(DIRECTORY_SEPARATOR !== '/' || self::alone($path))
		{
			return;
		}
		$folder = @stat(dirname($path));
		$owner = $folder === false ? 0 : (int)$folder['uid'];
		if(self::uid() === 0 && $owner !== 0 && @chown($path, $owner))
		{
			return;
		}
		if($shared)
		{
			@chmod($path, 0666 & ~umask());
		}
	}
	
	/**
	 * Whether a file, by its stat, is this process's own as the store keeps
	 * it: one name (a hard link planted at a store name gives the file it
	 * names a second one) and this process's user as its owner (uid())
	 *
	 * @param array<int|string, int> $stat
	 */
	protected static function ours(
		array $stat,
	): bool
	{
		return ($stat['nlink'] ?? 0) === 1 && ($stat['uid'] ?? -1) === self::uid();
	}
	
	/**
	 * This process's user id, the owner of each file it makes: posix_geteuid(),
	 * else, without the posix extension, Linux's /proc/self/status, else the
	 * owner of a temp file it makes (tmpfile()), else the script's owner
	 * (getmyuid()) — Windows gives every file 0, as its stat does. Asked
	 * once a process
	 */
	protected static function uid(): int
	{
		if(self::$uid !== null)
		{
			return self::$uid;
		}
		if(function_exists('posix_geteuid'))
		{
			return self::$uid = posix_geteuid();
		}
		// the effective id, the second of the line's four
		if(preg_match('~^Uid:\s+\d+\s+(\d+)~m', (string)@file_get_contents('/proc/self/status'), $match) === 1)
		{
			return self::$uid = (int)$match[1];
		}
		$made = @tmpfile();
		$owner = $made === false ? false : fstat($made);
		if($made !== false)
		{
			fclose($made);
		}
		
		return self::$uid = $owner === false ? (int)getmyuid() : (int)$owner['uid'];
	}
	
	/**
	 * Whether the last write() found the file refusing the record: a link or
	 * another user's file at a store name, a full disk, a folder out of
	 * reach, a lock Windows holds for a reader. False where it took it or
	 * there is no file
	 */
	public function fileRefused(): bool
	{
		return $this->fileRefused;
	}
	
	/**
	 * Whether a record written now outlives this request: APCu holds it, a
	 * store without a file keeps it in this object, or the file can be
	 * written — the lock file hold() makes there anyway there and this
	 * user's or made now, the file open for writing, or, beside another
	 * user's files, a folder this user may write, where the write replaces
	 * them (written()). Where neither, a pull's answer is lost with the
	 * request (Kernel::pull() asks nothing)
	 */
	public function keeps(): bool
	{
		if($this->apcu || $this->file === '')
		{
			return true;
		}
		// opened, never written: is_writable() on Windows slows every path lookup the page makes after it
		$handle = $this->opened($this->file . '.lock', $made);
		if($handle === false && is_file($this->file))
		{
			$handle = @fopen($this->file, 'r+b');
		}
		if($handle !== false)
		{
			fclose($handle);
			if($made)
			{
				self::settled($this->file . '.lock', false);
			}
			
			return true;
		}
		
		return DIRECTORY_SEPARATOR === '/' && is_writable(dirname($this->file));
	}
	
	/** the file's record put back into this pool's APCu, in place of a copy there the kernel refused (Kernel::storedRecord()) */
	public function prime(
		array $record,
	): void
	{
		if($this->apcu)
		{
			apcu_store($this->key('rules'), $record);
		}
	}
	
	/**
	 * A pulled record kept in this pool's APCu alone, the file left as it
	 * is: what a pull whose write the record's lock held off judges by, as a
	 * failed file write leaves it (write()); its revision is past the
	 * file's, so shared() hands it on to the next write while the file holds
	 * no newer one. Nothing where there is no APCu
	 */
	public function keep(
		array $record,
	): void
	{
		if($this->apcu && apcu_store($this->key('rules'), $record))
		{
			$this->forcePull(false);
		}
	}
	
	/**
	 * The record's lock across processes and pools: an exclusive flock() on
	 * `<file>.lock` (0600), asked again every LOCK_STEP_MS until
	 * LOCK_WAIT_MS have passed while another holds it — what a write onto
	 * the record (Kernel::rewrite()) and a pull's write hold from their read
	 * of the record to its write, so neither replaces what the other wrote.
	 * True once held; false where another holds it past the wait. Asked
	 * again within the same wait, too, while the file it opened is not the
	 * lock yet: another process is giving it its name this instant (named():
	 * a file made within LOCK_MAKING seconds that has two names), or the
	 * name holds another file by now. A store without a file holds nothing,
	 * nor one whose lock file cannot be opened (its directory out of reach,
	 * where the record's file cannot be written either) or whose file system
	 * takes no lock (flock() fails without would-block), or where a link is
	 * planted at the lock's name, the lock file is another local user's or
	 * has a second name that is not one being made (ours()): true, the write
	 * goes on unlocked — no other user can hold a write off. The lock file
	 * is made 0600 (opened()), the only file the store locks. The operating
	 * system lets go of the lock of a process that died
	 */
	public function hold(): bool
	{
		if($this->file === '' || $this->held !== null)
		{
			return true;
		}
		$path = $this->file . '.lock';
		$until = hrtime(true) + self::LOCK_WAIT_MS * 1000000;
		while(true)
		{
			// what PHP remembers of the name is from an earlier ask
			clearstatcache();
			// a link planted at the name is never what the lock opens (opened()): it could name anyone's file, and
			// removing it would empty the realpath cache
			$handle = $this->opened($path, $made);
			if($handle === false)
			{
				return true;
			}
			$opened = fstat($handle);
			$named = @lstat($path);
			// a lock file another local user made (a shared /tmp), or a link swapped in after the check: none of this
			// user's processes' lock
			if($opened === false || is_link($path) || $opened['uid'] !== self::uid())
			{
				fclose($handle);
				
				return true;
			}
			$busy = 0;
			$atName = $named !== false && $opened['ino'] === $named['ino'];
			if($atName && self::ours($opened))
			{
				// one root's run made in a site user's folder is that user's (settled())
				if($made)
				{
					self::settled($path, false);
				}
				// flock() needs no write access: a lock file another local user may read is one they can hold for good
				if(($opened['mode'] & 0077) !== 0)
				{
					@chmod($path, 0600);
				}
				$locked = flock($handle, LOCK_EX | LOCK_NB, $busy);
				// any failure but another's hold is a file system without locks
				if($locked === false && $busy !== 1)
				{
					fclose($handle);
					
					return true;
				}
				// held, and on the file the name still holds: where a rename made the name, another's may have taken
				// its place
				if($locked && self::single($handle, $path))
				{
					$this->held = $handle;
					
					return true;
				}
			}
			fclose($handle);
			// a second name that stood before this instant is no name being made: a planted one, a backup's, or the
			// temp of a process that died making the lock, which is removed so that the next ask finds the lock
			$twoNames = $atName && $opened['nlink'] !== 1;
			$making = time() - $opened['ctime'] <= self::LOCK_MAKING;
			if($twoNames && ($making === false || hrtime(true) >= $until))
			{
				$this->detached($path, $opened);
				
				return true;
			}
			if(hrtime(true) >= $until)
			{
				return $busy !== 1;
			}
			// held by another, a name being made, or a file the name no longer holds: asked again
			usleep(self::LOCK_STEP_MS * 1000);
		}
	}
	
	/**
	 * Whether an open file is this user's, is the one $path names and has
	 * that name alone: the lock, held on the file every other process opens
	 *
	 * @param resource $handle
	 */
	protected static function single(
		mixed $handle,
		string $path,
	): bool
	{
		$opened = fstat($handle);
		// the name as it is now, not as PHP remembers it from before the file was opened
		clearstatcache();
		$named = @lstat($path);
		
		return $opened !== false
			&& $named !== false
			&& $opened['ino'] === $named['ino']
			&& self::ours($opened);
	}
	
	/**
	 * The lock file at $path left with its name alone, once a request: a
	 * temp file of this store's that is its second name is removed, which a
	 * process that died between giving the lock its name and removing the
	 * temp's left there (named()). While it stands no hold() takes the file
	 * for this user's lock and every write goes on unlocked. A second name
	 * elsewhere is not looked for, and nothing is removed but such a temp;
	 * nothing where the platform numbers no files (an inode of 0)
	 *
	 * @param array<int|string, int> $opened the lock file's stat
	 */
	protected function detached(
		string $path,
		array $opened,
	): void
	{
		if($this->detached || $opened['ino'] === 0 || $opened['nlink'] < 2)
		{
			return;
		}
		$this->detached = true;
		$folder = dirname($this->file);
		$prefix = basename($this->file) . '.';
		foreach((array)@scandir($folder) as $name)
		{
			$ownTemp = is_string($name) && str_starts_with($name, $prefix) && str_ends_with($name, '.tmp');
			if($ownTemp === false)
			{
				continue;
			}
			$temp = @lstat($folder . DIRECTORY_SEPARATOR . $name);
			$same = $temp !== false
				&& $temp['ino'] === $opened['ino']
				&& $temp['dev'] === $opened['dev']
				&& ($temp['mode'] & 0170000) === 0100000;
			if($same)
			{
				@unlink($folder . DIRECTORY_SEPARATOR . $name);
			}
		}
	}
	
	/** the record's lock let go (hold()); nothing where none is held */
	public function release(): void
	{
		if($this->held !== null)
		{
			flock($this->held, LOCK_UN);
			fclose($this->held);
			$this->held = null;
		}
	}
	
	/** one puller per pool: apcu_add wins once; without APCu everyone may pull (a duplicate GET is harmless) */
	public function lock(
		string $name,
		int $ttl = self::LOCK_TTL,
	): bool
	{
		if($this->apcu === false)
		{
			return true;
		}
		
		return apcu_add($this->key('lock:' . $name), 1, $ttl);
	}
	
	public function unlock(
		string $name,
	): void
	{
		if($this->apcu)
		{
			apcu_delete($this->key('lock:' . $name));
		}
	}
	
	/** ignorance seen: the very next tick pulls regardless of the interval (APCu, and this instance for a host without) */
	public function forcePull(
		bool $on = true,
	): void
	{
		$this->forced = $on;
		if($this->apcu)
		{
			if($on)
			{
				apcu_store($this->key('force'), 1, 3600);
			}
			else
			{
				apcu_delete($this->key('force'));
			}
		}
	}
	
	public function pullForced(): bool
	{
		if($this->forced)
		{
			return true;
		}
		
		return $this->apcu && apcu_fetch($this->key('force')) === 1;
	}
	
	/**
	 * A pull that failed at $at (Kernel::RETRY holds the next off), 0 for one
	 * that did not: in APCu, and beside the file (`<file>.failed`, written
	 * as the record is: written()), so a host without APCu does not pull on
	 * every request either — where that name holds a directory, in the lock
	 * file's bytes, which no lock reads (markAt()); an eviction costs one
	 * more attempt
	 */
	public function pullFailed(
		int $at,
	): void
	{
		if($at === 0 && $this->pullFailedAt() === 0)
		{
			return;
		}
		$this->failedAt = $at;
		if($this->apcu)
		{
			if($at === 0)
			{
				apcu_delete($this->key('failed'));
			}
			else
			{
				apcu_store($this->key('failed'), $at, 3600);
			}
		}
		if($this->file !== '')
		{
			// `0` for none: removing the file would empty the realpath cache; never locked, never through a link
			$this->written($this->markAt(), (string)$at);
		}
	}
	
	/**
	 * When the last pull failed, 0 when it did not: this instance's word,
	 * else APCu's, else the file's (markAt()) — only one this process's user
	 * wrote (ours(), no link): a mark another local user planted would hold
	 * every pull off
	 */
	public function pullFailedAt(): int
	{
		if($this->failedAt !== null)
		{
			return $this->failedAt;
		}
		$at = $this->apcu ? apcu_fetch($this->key('failed')) : false;
		if(is_int($at))
		{
			return $at;
		}
		$path = $this->file === '' ? '' : $this->markAt();
		if($path === '' || is_link($path) || is_file($path) === false)
		{
			return 0;
		}
		$handle = @fopen($path, 'rb');
		if($handle === false)
		{
			return 0;
		}
		try
		{
			$opened = fstat($handle);
			
			return $opened !== false && self::ours($opened) ? (int)stream_get_contents($handle) : 0;
		}
		finally
		{
			fclose($handle);
		}
	}
	
	/**
	 * Where the failed pull's mark is kept: `<file>.failed`, or the lock
	 * file where a directory stands at that name, which no write replaces —
	 * a plant there holds no pull off, nor leaves a host without APCu
	 * asking the door on every request
	 */
	protected function markAt(): string
	{
		$failed = $this->file . '.failed';
		
		return is_dir($failed) && is_link($failed) === false ? $this->file . '.lock' : $failed;
	}
	
	/**
	 * Browser session $key's vouch (its sha256) that the store did not take
	 * at $at: Kernel::vouch() asks no write of it again for
	 * Ruleset::VOUCH_AGAIN — in APCu for the pool, else in this instance,
	 * the request alone
	 */
	public function vouchFailed(
		string $key,
		int $at,
	): void
	{
		$this->vouchFailed[$key] = $at;
		if($this->apcu)
		{
			apcu_store($this->key('vouch-failed:' . $key), $at, Ruleset::VOUCH_AGAIN);
		}
	}
	
	/** when session $key's vouch was last not taken (vouchFailed()), 0 for never: this instance's word, else APCu's */
	public function vouchFailedAt(
		string $key,
	): int
	{
		if(isset($this->vouchFailed[$key]))
		{
			return $this->vouchFailed[$key];
		}
		$at = $this->apcu ? apcu_fetch($this->key('vouch-failed:' . $key)) : false;
		
		return is_int($at) ? $at : 0;
	}
	
	/** one more hit for a rule in this minute — uncapped, the truth the events cannot carry */
	public function hit(
		int $minute,
		int $ruleId,
		string $outcome,
	): void
	{
		if($this->apcu === false)
		{
			return;
		}
		$key = $this->key('hits:' . $minute . ':' . $ruleId . ':' . $outcome);
		// apcu_inc creates a missing key itself, so two first hits of a minute both count; the add is for an increment that failed
		if(apcu_inc($key, 1, $success, self::HITS_TTL) === false || $success === false)
		{
			apcu_add($key, 1, self::HITS_TTL);
		}
	}
	
	/**
	 * One more request for a rate rule's key, and the count in its window: fixed
	 * windows, two adjacent buckets — the current bucket's count plus the
	 * previous one's weighted by how much of it the sliding window still
	 * covers. Every key is counted apart. Only with less than RATE_RESERVE of
	 * APCu free does a key new to the window past its $network's
	 * (Kernel::rateFold()) first RATE_NETWORK_KEYS in the bucket (counts())
	 * count on the network's fold instead: one count for all of them, over
	 * the same two buckets, shared among the keys the network had while APCu
	 * kept its reserve free (had()) — judged against the rule's limit for
	 * each of them, as one key's for a network that had none; with
	 * RATE_NETWORK_KEYS 0 it is not counted at all, 0.0. Null without APCu:
	 * the file tier cannot count, and the rule is skipped
	 */
	public function rate(
		int $ruleId,
		string $key,
		int $window,
		int $now,
		string $network = '',
	): ?float
	{
		if($this->apcu === false || $window < 1)
		{
			return null;
		}
		$bucket = intdiv($now, $window);
		// the key as the first 128 bits of its sha256, a fixed-width name no other key is given: two keys never share a
		// count, and a counter takes 32 bytes less than under the whole hash, room for the networks' counts of counts()
		$hash = substr(hash('sha256', $key), 0, 32);
		$head = 'rate:' . $ruleId . ':' . $hash . ':';
		$name = $this->key($head . $bucket);
		$previous = apcu_fetch($this->key($head . ($bucket - 1)));
		// a key with a count in the window is counted on; one new to it as counts() says: on its own, on its network's
		// fold — `rate-fold:` is no `rate:` name, so no key's counter is ever a fold — or not at all
		$own = (is_int($previous) || apcu_exists($name)) ? true : $this->counts($ruleId, $network, $bucket, ($bucket + 1) * $window - $now);
		if($own === null)
		{
			return 0.0;
		}
		// the keys a fold's count is shared among; a key's own count is its own
		$share = 1;
		if($own === false)
		{
			$head = 'rate-fold:' . $ruleId . ':' . substr(hash('sha256', $network), 0, 32) . ':';
			$name = $this->key($head . $bucket);
			$previous = apcu_fetch($this->key($head . ($bucket - 1)));
			$share = $this->had($ruleId, $network, $bucket, ($bucket + 2) * $window - $now);
		}
		// a bucket outlives the next window, which reads it as the previous one
		$current = $this->increment($name, 2 * $window + 1);
		// a key's first request of the bucket while APCu keeps its reserve free: one more key its network had, read as
		// the bucket before by the next one
		if($own === true && $current === 1 && $network !== '' && $this->roomy())
		{
			$had = $this->counted('rate-had:', $ruleId, $network, $bucket);
			// the count starts at the network's first key in the sample (a hash opening with 0, one key in 16) or at its
			// first key where it was counted the bucket before: a network of one key takes an entry one time in 16, and
			// a busy one misses only the few keys before its first in the sample
			if(str_starts_with($hash, '0')
				|| apcu_exists($had)
				|| apcu_exists($this->counted('rate-had:', $ruleId, $network, $bucket - 1)))
			{
				$this->increment($had, ($bucket + 2) * $window - $now);
			}
		}
		// the share of the previous bucket the sliding window still covers
		$covered = 1 - ($now - $bucket * $window) / $window;
		
		return ((float)$current + (is_int($previous) ? $previous * $covered : 0.0)) / $share;
	}
	
	/**
	 * Whether a rate key new to its window is counted on its own (true), on
	 * its network's fold (false) or not at all (null): on its own always while
	 * APCu keeps RATE_RESERVE of its memory free; with less, while its network
	 * has brought no more than RATE_NETWORK_KEYS such keys in the bucket, a
	 * count that lives the $ttl seconds left of it; with RATE_NETWORK_KEYS 0
	 * not at all
	 */
	protected function counts(
		int $ruleId,
		string $network,
		int $bucket,
		int $ttl,
	): ?bool
	{
		if($this->roomy())
		{
			return true;
		}
		// none on their own: no network's count is kept either, so a new key takes no memory at all
		if(self::RATE_NETWORK_KEYS === 0)
		{
			return null;
		}
		
		return $this->increment(
			$this->counted('rate-net:', $ruleId, $network, $bucket),
			$ttl,
		) <= self::RATE_NETWORK_KEYS;
	}
	
	/**
	 * The keys a folded network had while APCu kept its reserve free (rate()),
	 * counted from its first key in the sample, in this bucket or the one
	 * before, at least 1: its fold's count is shared among them. The bucket before's count is carried into this one,
	 * so a network folded through a long flood keeps it; nothing under
	 * pressure adds to it, so a network that brought its keys only then has
	 * 1. $ttl: the seconds a count lives, read as the bucket before by the
	 * next one
	 */
	protected function had(
		int $ruleId,
		string $network,
		int $bucket,
		int $ttl,
	): int
	{
		$name = $this->counted('rate-had:', $ruleId, $network, $bucket);
		$had = apcu_fetch($name);
		$before = apcu_fetch($this->counted('rate-had:', $ruleId, $network, $bucket - 1));
		if(is_int($before) && $before > (int)$had)
		{
			// carried once: of two folds at once only one adds the missing count or swaps the lower one
			if(is_int($had))
			{
				apcu_cas($name, $had, $before);
			}
			else
			{
				apcu_add($name, $before, $ttl);
			}
			$had = $before;
		}
		
		return max(1, (int)$had);
	}
	
	/** whether APCu keeps RATE_RESERVE of its memory free, or says nothing of it */
	protected function roomy(): bool
	{
		// the limited read: the segments' size and what is free in them, without the block lists
		$memory = apcu_sma_info(true);
		
		return $memory === false
			|| $memory['avail_mem'] >= $memory['num_seg'] * $memory['seg_size'] * self::RATE_RESERVE;
	}
	
	/**
	 * The APCu name of a network's count of $kind for a rule's bucket:
	 * `rate-net:` its keys new under pressure (counts()), `rate-had:` its keys
	 * above the reserve (had()) — no `rate:` name, so never a key's counter
	 */
	protected function counted(
		string $kind,
		int $ruleId,
		string $network,
		int $bucket,
	): string
	{
		return $this->key($kind . $ruleId . ':' . substr(hash('sha256', $network), 0, 32) . ':' . $bucket);
	}
	
	/** one more on an APCu counter, created with its ttl where missing: the count it holds now */
	protected function increment(
		string $name,
		int $ttl,
	): int
	{
		$current = apcu_inc($name, 1, $success, $ttl);
		if($current === false || $success === false)
		{
			// apcu_inc creates a missing bucket itself; an increment that failed gets one add, else one more increment
			$current = apcu_add($name, 1, $ttl) ? 1 : (int)apcu_inc($name, 1, $success, $ttl);
		}
		
		return $current;
	}
	
	/** true the first time a name is claimed within its ttl — the report-once gate; false without APCu */
	public function once(
		string $name,
		int $ttl,
	): bool
	{
		// at least 1: an APCu ttl of 0 never expires
		return $this->apcu && apcu_add($this->key('once:' . $name), 1, max(1, $ttl));
	}
	
	/** whether a name claimed by once() is still held; false without APCu */
	public function claimed(
		string $name,
	): bool
	{
		return $this->apcu && apcu_exists($this->key('once:' . $name));
	}
	
	/** a name claimed by once() given back before its ttl */
	public function unclaim(
		string $name,
	): void
	{
		if($this->apcu)
		{
			apcu_delete($this->key('once:' . $name));
		}
	}
	
	/**
	 * Keeps the addresses a host name was reached at for $ttl seconds, under
	 * one name whatever the host: a later request connects to them without
	 * resolving. Nothing without APCu
	 *
	 * @param list<string> $addresses
	 */
	public function resolved(
		string $host,
		array $addresses,
		int $ttl,
	): void
	{
		if($this->apcu)
		{
			apcu_store($this->key('hold:addresses'), ['host' => $host, 'addresses' => $addresses], max(1, $ttl));
		}
	}
	
	/**
	 * @return list<string> the addresses resolved() keeps for this host
	 *     name: none without APCu, past their ttl or for another name
	 */
	public function addresses(
		string $host,
	): array
	{
		$kept = $this->apcu ? apcu_fetch($this->key('hold:addresses')) : false;
		$known = is_array($kept) && ($kept['host'] ?? null) === $host && is_array($kept['addresses'] ?? null);
		
		return $known ? $kept['addresses'] : [];
	}
	
	/**
	 * Whether one more claim under a name stays within $limit for its ttl,
	 * counted from the first: the cap of a report sent a few times a window.
	 * A claim past the limit counts on; false without APCu
	 */
	public function within(
		string $name,
		int $limit,
		int $ttl,
	): bool
	{
		return $this->apcu && $this->increment($this->key('within:' . $name), max(1, $ttl)) <= $limit;
	}
	
	/**
	 * A minute's counters, taken (fetched and deleted) for the fragment that
	 * ships them: [rule id => [outcome => n]], the verdicts (observe, block)
	 * and a vpatch's evidence (entry, match, authed, spared, unread —
	 * Kernel::tallied()); the heartbeat's `spared` is its `entry`, so a
	 * kernel that counts `spared` says so with the count its zeros are
	 * weighed against
	 *
	 * @return array<int, array{observe: int, block: int, entry: int, match: int, authed: int, spared: int,
	 *     unread: int}>
	 */
	public function takeHits(
		int $minute,
	): array
	{
		if($this->apcu === false || class_exists(APCUIterator::class) === false)
		{
			return [];
		}
		$hits = [];
		$head = $this->key('hits:' . $minute . ':');
		foreach(new APCUIterator('~^' . preg_quote($head, '~') . '~') as $entry)
		{
			$key = (string)$entry['key'];
			// the key's tail is `<rule id>:<outcome>`
			[$ruleId, $outcome] = explode(':', substr($key, strlen($head)), 2) + [1 => ''];
			$id = (int)$ruleId;
			$hits[$id]??= ['observe' => 0, 'block' => 0, 'entry' => 0, 'match' => 0, 'authed' => 0, 'spared' => 0,
				'unread' => 0];
			if(isset($hits[$id][$outcome]))
			{
				$hits[$id][$outcome]+= (int)$entry['value'];
			}
			apcu_delete($key);
		}
		// copied here, not counted per request: one more field a minute, no work a request
		if(isset($hits[Kernel::HEARTBEAT]))
		{
			$hits[Kernel::HEARTBEAT]['spared'] = $hits[Kernel::HEARTBEAT]['entry'];
		}
		
		return $hits;
	}
	
	protected function key(
		string $name,
	): string
	{
		return $this->prefix . ':' . $name;
	}
}

/**
 * pull() · judge() · report(). See the file header
 */
final class Kernel
{
	/**
	 * The most one start of a pattern may cost (RegexGate::cost()): a near-miss pays it
	 * at every byte. At 1024, the weights calibrated on each engine timed
	 * alone, a MiB costs PCRE's JIT about 0.47 s (up to 0.8 s in a worker
	 * where the compiled code lands badly) and V8 3.6 s, PCRE's
	 * interpreter 21 ms over its 2 KiB read; the live rules reach 716 (rule
	 * 109, its `=src=` prefix credited). 512 would refuse two of them
	 */
	public const RUN_COST_MAX = 1024;
	
	/** the pull interval — resolution latency: a resolved finding lifts its rule within this */
	public const INTERVAL = 300;
	
	/**
	 * the ceiling — a ruleset not renewed this long keeps only its blocking
	 * rules (Ruleset::pastCeiling()): a site kept from codesafe stays
	 * protected, and a codesafe incident neither disarms the fleet nor leaves
	 * it observing what codesafe would have dropped
	 */
	public const CEILING = 86400;
	
	/** a pull that failed holds the next off this long, forced or not: a door that is down is asked once a minute, never on every request */
	public const RETRY = 60;
	
	public const TIMEOUT_MS = 2000;
	
	/** the most bytes of a pull's answer the kernel decodes */
	public const BODY_MAX = 2097152;
	
	/** `matched` is attacker-controlled: bounded here, scrubbed by the sender */
	public const MATCHED_MAX = 200;
	
	/**
	 * The names whose value a report never carries (shown()): a password, a
	 * token, a session, a CSRF or one-time code, a reset, API or private key,
	 * a card's security code — the senders' secret names, restated because
	 * the kernel loads nothing else. The short words a query parameter uses
	 * for a credential (`key`, `code`, `auth`, `sig`, `otp`, `pin`, `hash`)
	 * only as the whole name
	 */
	public const SECRET_NAME = '~pass(?:word|wd|phrase)?|pwd|token|secret|authori[sz]ation|cookie|session|sessid|csrf|xsrf|nonce|jwt|bearer'
		. '|signature|credential|api[-_]?key|(?:private|access|consumer|licen[cs]e|encryption|signing|rp)[-_]?key|auth[-_]?(?:code|key)'
		. '|backup[-_]?code|(?<![a-z0-9])(?:otp|totp|mfa|2fa)(?![a-z0-9])|card[-_]?(?:num|no|code|cvc|cvv|exp)|cc[-_]?(?:num|no)'
		. '|(?<![a-z])(?:cvv2?|cvc2?|csc|ccv|iban)(?![a-z])|security[-_]?code|^(?:key|auth|code|sig|otp|pin|hash)$~i';
	
	/** how deep shown() looks for a secret-named field in a parsed body before it assumes one */
	public const SECRET_DEPTH = 8;
	
	public const DOOR = '/api/v1/shield';
	
	public const USER_AGENT = 'ovos-codesafe-shield/1';
	
	/**
	 * what this kernel reads — the door serves rate rules only to a pull that
	 * names them, and says a blocking rule `block` only to one naming `mode-block`;
	 * `observe-all` tells the door that a match which only observes never ends
	 * this kernel's judgement (judge()); `trial` that it reads a machine
	 * block's `trial` and the payload's `sign_in`
	 */
	public const HEADER_KINDS = 'X-Shield-Kinds';
	
	/** the machine that pulls (serverName()), so codesafe can say which of a project's services still asks */
	public const HEADER_SERVER = 'X-Shield-Server';
	
	/** what standing() says of the rules a kernel holds */
	public const HOLDS = 'held';
	
	public const HOLDS_BLOCKING = 'blocking-only';
	
	public const HOLDS_NONE = 'none';
	
	public const HOLDS_UNREADABLE = 'unreadable';
	
	/** the response header a host hands the decoy's path in (bait()), in the style of a framework's debug link */
	public const HEADER_BAIT = 'X-Debug-Link';
	
	/** what the decoy's word is keyed over (decoyWord()), and how many characters of the digest it is */
	public const DECOY_WORD = 'codesafe-decoy-word-v1';
	
	public const DECOY_WORD_LENGTH = 16;
	
	/** what a bait's suffix is keyed over, before the address and the hour (decoySuffix()) */
	public const DECOY_SUFFIX = 'codesafe-decoy-suffix-v1';
	
	/**
	 * The suffix's length: with the word 23 hex digits. A path segment of 24
	 * or more reads as a token to the senders and to codesafe, which store
	 * `[redacted]` in its place, and the touch could not be told
	 */
	public const DECOY_SUFFIX_LENGTH = 7;
	
	/** what stands before the decoy's word in a path a host shows, under the host's own folder */
	public const DECOY_FOLDER = '/_debug/';
	
	/** the methods whose answer a page cache may keep and hand to another caller: no bait below status 400 */
	public const BAIT_KEPT_METHODS = ['GET', 'HEAD'];
	
	/**
	 * what this kernel can judge, named at every pull; inside: it reads the
	 * tests `inside` and `cloud_metadata`; json-values: it reads the target
	 * of that name; address-rules: it keeps Ruleset::ADDRESS_RULES_MAX match
	 * rules on one address beside its match and rate rules; threat-ids: it
	 * counts a request from an address a person blocked under the block's
	 * number too; rules-N: it keeps N match and rate rules
	 * (Ruleset::RULES_MAX), and a door sends it no more
	 */
	public const KINDS = 'match,rate,threat,vpatch,mode-block,observe-all,trial,limits,hold,inside,json-values,address-rules,threat-ids,'
		. Ruleset::RULES_WORD . Ruleset::RULES_MAX;
	
	/**
	 * the Sec-Fetch-Site of a request a page of this site sent: the only one
	 * a refusal keeps an offer for (offered()). Never `none` — a link opened
	 * from a mail app or typed — and never a request without the header
	 */
	public const OFFER_SITE = 'same-origin';
	
	/**
	 * the Sec-Fetch-Mode of a request a person can have sent on purpose — a
	 * page opened, a form, a script's call — the only ones a refusal keeps an
	 * offer for (offered()). Never `no-cors` — an image or a script a page
	 * loads by itself — nor `websocket`, nor a request without the header
	 */
	public const OFFER_MODES = ['navigate', 'cors', 'same-origin'];
	
	/**
	 * the Sec-Fetch-Dest of such a request, exact: a page in the tab
	 * (`document`) or a script's call (`empty`) — the only ones a refusal
	 * keeps an offer for (offered()). Never a page an `<object>`, an
	 * `<embed>` or an `<iframe>` loads by itself, nor a request without the
	 * header
	 */
	public const OFFER_DESTS = ['document', 'empty'];
	
	/** how often a write onto the record (rewrite()) reads it again when another writer replaced it between the read and the write */
	public const STEP_TRIES = 3;
	
	/** the methods a sign-in form is sent with: only such a request is judged again without the form's own fields */
	public const SIGN_IN_METHODS = ['GET', 'POST'];
	
	/**
	 * named after KINDS by a kernel whose host tells who is signed in (an
	 * `authed` answer for every caller): the door serves its threat section
	 * as the project's mode says
	 */
	public const KIND_CALLER = 'caller';
	
	/**
	 * …and by one whose host cannot tell: the door serves it the threat
	 * section to observe, so a signed-in visitor behind a listed address is
	 * never refused. A kernel naming neither is served the section as the
	 * project's mode says
	 */
	public const KIND_CALLER_UNKNOWN = 'caller-unknown';
	
	/**
	 * named behind KIND_CALLER by a kernel whose host learns who is signed
	 * in at a request's second look alone: it refuses a listed address
	 * where that look comes, and counts a request no second look comes for.
	 * A door that does not know the word reads KIND_CALLER as before
	 */
	public const KIND_CALLER_LATER = 'caller-later';
	
	/**
	 * named behind KIND_CALLER_LATER by a kernel whose host says at a
	 * request's first look whether it carries anything a caller could be
	 * signed in by: a request that carries nothing is judged there as a
	 * visitor's, so a listed address is refused before any second look. A
	 * door that does not know the word ignores it
	 */
	public const KIND_CREDENTIAL = 'credential';
	
	/**
	 * …and by one whose host does not say it: there a listed address is
	 * refused at the second look alone. A kernel naming neither says nothing
	 * of it
	 */
	public const KIND_CREDENTIAL_UNKNOWN = 'credential-unknown';
	
	/**
	 * named by a kernel whose host tells which signed-in callers run the
	 * site (staffTold()): the door serves it its own guards for every caller
	 * who is no staff, a member as a visitor (`lacks:staff`); any other
	 * kernel is served them for callers who are not signed in
	 */
	public const KIND_STAFF = 'staff';
	
	/**
	 * the reports of match rules and vpatches one request sends at most
	 * (reported()): the counters count every rule, and a sender's minute
	 * budget for the Shield is shared with the blocks the alarm reads
	 */
	public const REPORTS_MAX = 4;
	
	/**
	 * the platform modules this kernel reads — the door serves a rule in a
	 * module's words only to a pull that names the module; `core` always
	 * comes first, since a header with an empty value is dropped by libcurl
	 */
	public const HEADER_PLATFORMS = 'X-Shield-Platforms';
	
	/**
	 * the ids of the rules the last pull left out (Ruleset::$dropped), a
	 * comma list each pull sends while the stored ruleset names any: a door
	 * that knows it keeps what the site holds, any other ignores it
	 */
	public const HEADER_DROPPED = 'X-Shield-Dropped';
	
	/**
	 * the ids of the stored rules whose pattern this host runs cut
	 * (cutRules()), a comma list each pull sends while the stored ruleset
	 * holds any, at most Ruleset::DROPPED_MAX: codesafe says so on the rule
	 */
	public const HEADER_CUT = 'X-Shield-Cut';
	
	public const PLATFORM_CORE = 'core';
	
	/** the rule the counting's heartbeat is an `entry` of, once per request it ran on: rule 0, the threat addresses', whose evidence nothing else counts */
	public const HEARTBEAT = Ruleset::THREAT_RULE;
	
	/** the schemes whose slashes a browser reads loosely and whose authority names a host (`offsite`) */
	public const SPECIAL_SCHEMES = ['http', 'https', 'ftp', 'ws', 'wss'];
	
	/**
	 * a blocking vpatch whose condition a cap or a budget cut — a JSON body
	 * past Facts::JSON_CAP, a form past Facts::FORM_CAP, the decode budget, a
	 * module's bound, a regex's floor — at a handler none of its entries pins
	 * (REFUSE_UNREAD)
	 */
	public const UNREAD_UNPINNED = 1;
	
	/** a form whose host input threw (Facts::formThrew()), at the handler a vpatch pins; anywhere beside UNREAD_UNPINNED */
	public const UNREAD_THROWN = 2;
	
	/** a value PCRE gave up on: a blocking match rule, and a blocking vpatch at a handler none of its entries pins */
	public const UNREAD_GIVE_UP = 4;
	
	/** a pattern the gate keeps at the floor alone (RegexGate::floorOnly()), past what the floor read: as UNREAD_GIVE_UP */
	public const UNREAD_FLOOR = 8;
	
	/** a blocking match rule over a value its floor cut, or a body past Facts::RAW_CAP */
	public const UNREAD_MATCH = 16;
	
	/** an upload past what Facts::FILE_BUDGET left, at a handler none of a vpatch's entries pins */
	public const UNREAD_UPLOAD = 32;
	
	/** a kernel judging without its pull file (unpaired), past what its worst-case weighing reads */
	public const UNREAD_UNPAIRED = 64;
	
	/**
	 * the places, as UNREAD_* bits, where what the kernel could not read
	 * refuses the request; anywhere else it is observed `unread` or
	 * `unanswered` and a later blocking rule still blocks. A cut where
	 * nothing pins the handler, a thrown input, PCRE's give-up, a match
	 * rule's cut, an upload past the budget and a kernel without its pull
	 * file refuse: an attacker reaches each on any host, and an honest
	 * request refused there is reported `unread`, never as an exploit. The
	 * floor's cut alone observes (docs/shield.md weighs each)
	 */
	public const REFUSE_UNREAD = self::UNREAD_UNPINNED | self::UNREAD_THROWN | self::UNREAD_GIVE_UP | self::UNREAD_MATCH
		| self::UNREAD_UPLOAD | self::UNREAD_UNPAIRED;
	
	/** the bytes JavaScript's trim() takes off a byte string, as the Node twin reads an address: never `\0`, which PHP's trim() takes */
	protected const TRIM_BYTES = " \t\n\x0B\f\r\xA0";
	
	/** the 12 bytes a v4 address written as a v6 one starts with (`::ffff:`) */
	protected const V4_MAPPED = "\0\0\0\0\0\0\0\0\0\0\xFF\xFF";
	
	/** an IPv4 part as Node's net.isIPv4() reads one: 0 to 255, no leading zero */
	protected const IPV4_PART = '(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])';
	
	protected const IPV4 = '(?:' . self::IPV4_PART . '\.){3}' . self::IPV4_PART;
	
	protected const IPV6_PART = '(?:[0-9a-fA-F]{1,4})';
	
	/** Node's net.isIPv6() pattern, ported so that no platform's inet_pton() decides: eight parts, `::`, a v4 tail, a zone id */
	protected const IPV6 = '~^(?:'
		. '(?:' . self::IPV6_PART . ':){7}(?:' . self::IPV6_PART . '|:)|'
		. '(?:' . self::IPV6_PART . ':){6}(?:' . self::IPV4 . '|:' . self::IPV6_PART . '|:)|'
		. '(?:' . self::IPV6_PART . ':){5}(?::' . self::IPV4 . '|(?::' . self::IPV6_PART . '){1,2}|:)|'
		. '(?:' . self::IPV6_PART . ':){4}(?:(?::' . self::IPV6_PART . '){0,1}:' . self::IPV4 . '|(?::' . self::IPV6_PART . '){1,3}|:)|'
		. '(?:' . self::IPV6_PART . ':){3}(?:(?::' . self::IPV6_PART . '){0,2}:' . self::IPV4 . '|(?::' . self::IPV6_PART . '){1,4}|:)|'
		. '(?:' . self::IPV6_PART . ':){2}(?:(?::' . self::IPV6_PART . '){0,3}:' . self::IPV4 . '|(?::' . self::IPV6_PART . '){1,5}|:)|'
		. '(?:' . self::IPV6_PART . ':){1}(?:(?::' . self::IPV6_PART . '){0,4}:' . self::IPV4 . '|(?::' . self::IPV6_PART . '){1,6}|:)|'
		. '(?::(?:(?::' . self::IPV6_PART . '){0,5}:' . self::IPV4 . '|(?::' . self::IPV6_PART . '){1,7}|:))'
		. ')(?:%[0-9a-zA-Z.:\-]+)?$~D';
	
	/** the project's ruleset version, one value whatever kinds a kernel reads — what nudge() compares */
	public const HEADER_VERSION = 'X-Shield-Version';
	
	public const PULL_OFF = 'off';
	
	public const PULL_SKIPPED = 'skipped';
	
	public const PULL_LOCKED = 'locked';
	
	public const PULL_FRESH = 'fresh';
	
	public const PULL_UNCHANGED = 'unchanged';
	
	public const PULL_REFUSED = 'refused';
	
	public const PULL_FAILED = 'failed';
	
	protected ?Closure $http;
	
	protected ?Closure $report;
	
	protected ?Closure $log;
	
	/** the host's transport for a held request's question (hold()); null = curl */
	protected ?Closure $ask;
	
	/** the site's own patterns for a question, as the host's sender holds them when asked (Hold::own()); null = none */
	protected ?Closure $own;
	
	/** the address the last pull's transport says it connected to (learn()); null where it said none */
	protected ?string $connected = null;
	
	protected ?Ruleset $ruleset = null;
	
	protected bool $rulesetRead = false;
	
	/** whether the last rewrite() failed to store its change: the record's lock held past the wait, the store refusing it, the record changing under each try, an error */
	protected bool $notStored = false;
	
	/** whether the host's log was told of a request read with more modules than its Facts named (readable()): once per kernel */
	protected bool $misread = false;
	
	/** the key the stored record is sealed under (Ruleset::seal()): given, or derived from the API key (sealKey()) */
	protected string $sealKey;
	
	/** whether the host tells who is signed in (callerTold()); null = nothing said */
	protected ?bool $callerTold = null;
	
	/** whether the host tells it at a request's second look alone (callerTold()) */
	protected bool $callerLater = false;
	
	/** whether a second-look host says at the first look what a request carries to sign in by (callerTold()) */
	protected bool $callerCredential = false;
	
	/** whether the host tells which signed-in callers run the site (staffTold()) */
	protected bool $staffTold = false;
	
	/** @var array<string, int> when this process last said a store could keep no answer, by its file (pull()) */
	protected static array $unkeptSaid = [];
	
	/** why the pull side is not this kernel's (pairFault()): null before loadPull() was asked, '' once it loaded */
	protected static ?string $pairFault = null;
	
	/** when this process last said the pull side was missing, for a store that keeps no mark (pull()) */
	protected static ?int $unpairedSaid = null;
	
	/** @var array<string, array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>, floor: bool}> what each pattern weighs (weighs()), by its `ci` and value */
	protected static array $weights = [];
	
	/** @var array<string, array<string, mixed>> what a stored weighing (packed()) reads as (unpacked()), by its encoding */
	protected static array $unpacked = [];
	
	/**
	 * Whose gate kept and weighed a stored record's patterns
	 * (Pull::weighed()): change it with any change to what RegexGate's
	 * refusal(), floorOnly(), width(), tried(), reach(), cost(), loops(),
	 * lean(), firstBytes(), needs(), literals(), opening() or gap() answer, or to what the pull stores
	 * beside a rule (packed(), `walks`), so a record an earlier kernel wrote
	 * is held to this kernel's checks and weighed again (rulesetOf();
	 * Tests\Shield\Dialect pins it)
	 */
	public const WEIGHING = 're2-2026.8';
	
	/**
	 * The build of the pull file beside this one (pullFile()): the sha256 of
	 * that file with this stamp zeroed, which it names in its first lines and
	 * as Pull::PAIR. Tests\Shield\KernelSync pins it; a pull file that names
	 * another is never loaded (loadPull())
	 */
	public const PAIR = 'c8748803dc647754d770aa7c96b2c91a36867830b098abb8e54f7eaafa100c82';
	
	/** how far into the pull file its stamp is looked for (pairChecked()) */
	protected const PAIR_HEAD = 256;
	
	/**
	 * What a pattern weighs while the pull side is missing (weighs()): as the
	 * gate weighs one it cannot read, every bound at its worst, so no read
	 * runs past what the heaviest pattern may. `unpaired` marks it: what such
	 * a pattern could not read refuses nothing (matched(), conditionNow()),
	 * unless REFUSE_UNREAD names UNREAD_UNPAIRED
	 */
	protected const WEIGHS_UNPAIRED = ['width' => null, 'tried' => null, 'reach' => null, 'cost' => self::RUN_COST_MAX, 'linear' => self::RUN_COST_MAX,
		'loops' => true, 'lean' => false, 'first' => null, 'needs' => [], 'literals' => [], 'floor' => false, 'opening' => null,
		'back' => null, 'gap' => null, 'unpaired' => true];
	
	/** the fields of a weighing (weighs()) in the order a stored one lists them (packed()) */
	public const WEIGHS_FIELDS = ['width', 'tried', 'reach', 'cost', 'linear', 'loops', 'lean', 'first', 'needs', 'literals', 'floor', 'opening', 'back', 'gap'];
	
	/** the most patterns weighs() keeps: more than a ruleset holds (Ruleset::RULES_MAX, VPATCHES_MAX) */
	protected const WEIGHTS_KEPT = 4096;
	
	/**
	 * @param string $url codesafe instance base URL
	 * @param string $key the project api_key
	 * @param ?callable(string $url, array<string> $headers, int $timeoutMs): array{status: int, headers: array<string, string>, body: string, address?: string} $http the transport; null = curl or
	 *     streams. `address` is the address its connection was made to, said only where that is the console's own and no proxy's:
	 *     the hold's questions go there (learn()), and a transport that says none leaves the site asking nothing
	 * @param ?callable(string $kind, string $message, array<string, mixed> $extra): mixed $report the host's sender
	 * @param ?callable(string $line): mixed $log the host's log
	 * @param list<Platform> $platforms the platform modules loaded: the rules in their words are kept at the pull; anything else is
	 *     ignored, and the host's log names it
	 * @param ?string $sealKey the key the stored record is sealed under, for a layer that holds it without the API key (the
	 *     plugin's prepend, from its consent file); null derives it from the API key (sealKey()), which gives '' for none —
	 *     and a kernel with '' reads no store
	 * @param ?bool $callerTold whether the host tells who is signed in (callerTold()), for a kernel no host adapter is built
	 *     around that pulls for one — a host's own tick; null says nothing
	 * @param ?callable(string, array<string>, string, int): array{status: int, body: string} $ask the transport of a
	 *     held request's question (hold()), which must give up after $timeoutMs; null = curl
	 * @param ?callable(): array{names?: list<string>, texts?: list<string>} $own the patterns a site added to its
	 *     sender, read when a question is written: `names` are asked of a parameter's name, every match of `texts`
	 *     goes (Hold::own()); null = none
	 */
	public function __construct(
		protected string $url,
		protected string $key,
		protected Store $store,
		?callable $http = null,
		?callable $report = null,
		?callable $log = null,
		protected int $interval = self::INTERVAL,
		protected int $ceiling = self::CEILING,
		protected int $timeoutMs = self::TIMEOUT_MS,
		protected array $platforms = [],
		?string $sealKey = null,
		?bool $callerTold = null,
		?callable $ask = null,
		?callable $own = null,
	)
	{
		$this->callerTold = $callerTold;
		$this->ask = $ask === null ? null : Closure::fromCallable($ask);
		$this->own = $own === null ? null : Closure::fromCallable($own);
		$this->sealKey = $sealKey ?? self::sealKey($key);
		$this->url = rtrim($url, '/');
		$this->http = $http === null ? null : Closure::fromCallable($http);
		$this->report = $report === null ? null : Closure::fromCallable($report);
		$this->log = $log === null ? null : Closure::fromCallable($log);
		foreach($platforms as $platform)
		{
			// a module named but not given (its word, say): its rules would be left out at the pull, and nothing else would tell
			if($platform instanceof Platform === false)
			{
				$this->log('platforms: ' . (is_string($platform) ? '"' . substr($platform, 0, 64) . '"' : get_debug_type($platform)) . ' is no platform module, ignored');
			}
		}
		$this->platforms = array_values(array_filter(
			$platforms,
			static fn(mixed $platform): bool => $platform instanceof Platform,
		));
	}
	
	public function store(): Store
	{
		return $this->store;
	}
	
	/**
	 * What the host says it can tell of the caller, named at every pull after
	 * KINDS: true — it answers `authed` for every request (a site where
	 * nobody signs in answers false for all) — names KIND_CALLER, false — it
	 * cannot tell — names KIND_CALLER_UNKNOWN, and codesafe then serves the
	 * threat section to observe; null names nothing (a kernel driven
	 * directly). $later says that a host that tells does so at a request's
	 * second look alone, and the pull names KIND_CALLER_LATER behind
	 * KIND_CALLER; $credential that such a host says at the first look
	 * whether a request carries anything to sign in by, and the pull names
	 * KIND_CREDENTIAL behind that, KIND_CREDENTIAL_UNKNOWN where it does
	 * not. A host adapter sets it when it is built
	 */
	public function callerTold(
		?bool $told,
		bool $later = false,
		bool $credential = false,
	): self
	{
		$this->callerTold = $told;
		$this->callerLater = $told === true && $later;
		$this->callerCredential = $credential;
		
		return $this;
	}
	
	/**
	 * Whether the host tells which signed-in callers run the site
	 * (Facts::$staff), named at every pull as KIND_STAFF. A host adapter sets
	 * it when it is built
	 */
	public function staffTold(
		bool $told,
	): self
	{
		$this->staffTold = $told;
		
		return $this;
	}
	
	/**
	 * What the pull names in X-Shield-Kinds: KINDS, the caller word when the
	 * host said one (callerTold()), KIND_CALLER_LATER behind it where the
	 * host tells at a second look alone, with KIND_CREDENTIAL or
	 * KIND_CREDENTIAL_UNKNOWN, and KIND_STAFF where it tells its staff
	 * (staffTold())
	 */
	public function kinds(): string
	{
		$kinds = match($this->callerTold)
		{
			true => self::KINDS . ',' . self::KIND_CALLER,
			false => self::KINDS . ',' . self::KIND_CALLER_UNKNOWN,
			null => self::KINDS,
		};
		
		// a second-look host names one of the pair: a pull without it comes from a kernel that knows neither word
		$credential = $this->callerCredential ? self::KIND_CREDENTIAL : self::KIND_CREDENTIAL_UNKNOWN;
		$kinds.= $this->callerLater ? ',' . self::KIND_CALLER_LATER . ',' . $credential : '';
		
		return $this->staffTold ? $kinds . ',' . self::KIND_STAFF : $kinds;
	}
	
	/**
	 * The platform modules this kernel reads — what the adapter hands Facts
	 * too, so that a request is read in the words its rules were kept in
	 *
	 * @return list<Platform>
	 */
	public function platforms(): array
	{
		return $this->platforms;
	}
	
	/**
	 * The seal key of an API key: an HMAC under the key over a fixed word,
	 * so a layer that holds it alone (the plugin's prepend, from its
	 * consent file) reads and verifies the store without the key that
	 * opens the door; '' for no key, which seals nothing a kernel reads
	 */
	public static function sealKey(
		string $apiKey,
	): string
	{
		return $apiKey === '' ? '' : hash_hmac('sha256', 'codesafe-shield-seal', $apiKey);
	}
	
	/**
	 * The project's decoy word: the head of an HMAC under the project's key
	 * over a fixed word, in lowercase hex. A path that holds it is one the
	 * site does not serve, and codesafe's rule for the project watches for
	 * it; '' for no key
	 */
	public static function decoyWord(
		string $apiKey,
	): string
	{
		$digest = $apiKey === '' ? '' : hash_hmac('sha256', self::DECOY_WORD, $apiKey);
		
		return substr($digest, 0, self::DECOY_WORD_LENGTH);
	}
	
	/**
	 * The decoy's path as a robots answer disallows it, under the host's own
	 * folder: the same for every reader; '' for no key
	 */
	public static function decoyPath(
		string $apiKey,
	): string
	{
		$word = self::decoyWord($apiKey);
		
		return $word === '' ? '' : self::DECOY_FOLDER . $word;
	}
	
	/**
	 * What follows the decoy's word in the path handed to the caller at $ip
	 * in the hour of $now: the head of an HMAC under the project's key over
	 * the address (decoyAddress()) and the hour, so codesafe can tell which
	 * caller a path was handed to and nobody without the key can; '' for no
	 * key or what is no address
	 */
	public static function decoySuffix(
		string $apiKey,
		string $ip,
		int $now,
	): string
	{
		$address = self::decoyAddress($ip);
		if($apiKey === '' || $address === '')
		{
			return '';
		}
		$hour = intdiv($now, 3600);
		$digest = hash_hmac('sha256', self::DECOY_SUFFIX . "\n" . $address . "\n" . $hour, $apiKey);
		
		return substr($digest, 0, self::DECOY_SUFFIX_LENGTH);
	}
	
	/**
	 * An address as the decoy's suffix reads it, in lowercase hex: the 4
	 * bytes of a v4 one, also where it is written as a v6 one (`::ffff:`),
	 * the first 8 of any other v6 one, its /64; '' for what is no address
	 */
	public static function decoyAddress(
		string $ip,
	): string
	{
		$ip = trim($ip, self::TRIM_BYTES);
		$v4 = preg_match('~^' . self::IPV4 . '$~D', $ip) === 1;
		if($v4 === false && preg_match(self::IPV6, $ip) !== 1)
		{
			return '';
		}
		// a zone id names an interface of this host, no address of a caller
		$packed = str_contains($ip, '%') ? false : Ruleset::pack($ip);
		if($packed === false || strlen($packed) !== ($v4 ? 4 : 16))
		{
			return '';
		}
		if($v4 === false && str_starts_with($packed, self::V4_MAPPED))
		{
			return bin2hex(substr($packed, 12));
		}
		
		return bin2hex(substr($packed, 0, $v4 ? 4 : 8));
	}
	
	/**
	 * The decoy's path to hand the caller of $facts in a response header
	 * (HEADER_BAIT), under the host's own folder; null where none is handed:
	 * the consent is not active, the kernel holds no key, the caller is
	 * signed in or the host cannot tell, the address is none, the answer is
	 * a redirect, or it is a GET's or a HEAD's below status 400. A cache
	 * between the site and its visitors may keep a GET's or a HEAD's answer
	 * and hand it to another caller, so from 400 on such an answer carries
	 * the path every reader gets (decoyPath()), which says nothing of this
	 * caller; any other method's carries this caller's suffix after it, this
	 * hour's alone. $status is the answer's, null while the host does not
	 * know it
	 */
	public function bait(
		Facts $facts,
		Consent $consent,
		?int $status = null,
		?int $now = null,
	): ?string
	{
		if($consent->active() === false || $facts->callerKnown === false || $facts->authed)
		{
			return null;
		}
		$redirect = $status !== null && $status >= 300 && $status < 400;
		// '' for no key or what is no address: no caller to hand a path to
		$suffix = $redirect ? '' : self::decoySuffix($this->key, $facts->ip, $now ?? time());
		if($suffix === '')
		{
			return null;
		}
		if(in_array(strtoupper($facts->method), self::BAIT_KEPT_METHODS, true))
		{
			return $status === null || $status < 400 ? null : self::decoyPath($this->key);
		}
		
		return self::decoyPath($this->key) . $suffix;
	}
	
	/**
	 * what inside() calls an address: the machine itself, the network around it, or a cloud's own service for its
	 * machines
	 */
	public const INSIDE_LOOPBACK = 'loopback';
	
	public const INSIDE_NETWORK = 'network';
	
	public const INSIDE_METADATA = 'metadata';
	
	/** the names a cloud's metadata service answers by */
	public const METADATA_NAMES = [
		'metadata',
		'metadata.google.internal',
		'metadata.goog',
		'instance-data',
		'instance-data.ec2.internal',
		'metadata.tencentyun.com',
	];
	
	/** the addresses outside 169.254.0.0/16 a cloud's own service answers at: Alibaba's, Oracle's, Azure's */
	public const METADATA_ADDRESSES = [1684301000, 3221225664, 2822734096];
	
	/** the longest host inside() reads: no name is longer */
	public const INSIDE_HOST_MAX = 255;
	
	/** the names that answer the machine's own address, with every name below them */
	public const LOOPBACK_NAMES = ['localhost', 'localtest.me', 'lvh.me', 'vcap.me'];
	
	/** the names that answer the address written into the name below them (10.0.0.1.nip.io, app-10-0-0-1.sslip.io) */
	public const WRITTEN_NAMES = ['.nip.io', '.sslip.io', '.xip.io'];
	
	/** the endings of the names only an inside network answers */
	public const INSIDE_ENDINGS = [
		'.local',
		'.internal',
		'.localdomain',
		'.lan',
		'.home',
		'.corp',
		'.intranet',
		'.svc',
		'.home.arpa',
	];
	
	/**
	 * the schemes beside the web's own that a fetch on a server follows to a host (insideUrl()): an app's own
	 * scheme names none
	 */
	public const FETCH_SCHEMES = ['gopher', 'dict', 'ldap', 'ldaps', 'tftp', 'sftp', 'smb', 'telnet'];
	
	/** the tests that read the whole of a value whatever their condition names (passesOnce()) */
	public const WHOLE_TESTS = ['has_markup', 'offsite', 'inside', 'cloud_metadata'];
	
	/** the tests that read the request's own host beside the value */
	public const OWN_HOST_TESTS = ['offsite', 'inside', 'cloud_metadata'];
	
	/**
	 * What kind of inside address a host is, as Facts::hostOf() reads one,
	 * by its spelling alone: INSIDE_METADATA for a cloud's own service for
	 * its machines (169.254.0.0/16, METADATA_ADDRESSES, fd00:ec2::/32,
	 * METADATA_NAMES), INSIDE_LOOPBACK for the machine itself (127.0.0.0/8,
	 * 0.0.0.0/8, ::1, ::, localhost and the names that answer it),
	 * INSIDE_NETWORK for the network around it (10/8, 172.16/12,
	 * 192.168/16, 100.64/10, fe80::/10, fc00::/7, a name of one label, a
	 * name with one of INSIDE_ENDINGS), '' for any other. An IPv4 address is
	 * read in every spelling a client takes (address4()), an IPv6 one that
	 * holds an IPv4 address by that address, a host written with percent
	 * signs decoded once. No resolver is asked: a public name that answers
	 * an inside address is none
	 */
	public static function inside(
		string $host,
	): string
	{
		$plain = self::plainHost($host);
		if($plain === '' || strlen($plain) > self::INSIDE_HOST_MAX)
		{
			return '';
		}
		if($plain[0] === '[')
		{
			$groups = str_ends_with($plain, ']') ? self::address6(substr($plain, 1, -1)) : null;
			
			return $groups === null ? '' : self::inside6($groups);
		}
		$address = self::address4($plain);
		if($address !== null)
		{
			return self::inside4($address);
		}
		// a name: letters, digits, dashes and underscores between single dots, and no number last, which a client
		// reads as an address
		$labels = explode('.', $plain);
		$last = $labels[count($labels) - 1];
		if(preg_match('~^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$~D', $plain) !== 1
			|| preg_match('~^(?:[0-9]+|0x[0-9a-f]*)$~D', $last) === 1)
		{
			return '';
		}
		if(in_array($plain, self::METADATA_NAMES, true))
		{
			return self::INSIDE_METADATA;
		}
		foreach(self::LOOPBACK_NAMES as $name)
		{
			if($plain === $name || str_ends_with($plain, '.' . $name))
			{
				return self::INSIDE_LOOPBACK;
			}
		}
		foreach(self::WRITTEN_NAMES as $ending)
		{
			if(str_ends_with($plain, $ending))
			{
				$named = self::writtenAddress(substr($plain, 0, -strlen($ending)));
				
				return $named === null ? '' : self::inside4($named);
			}
		}
		if(count($labels) === 1)
		{
			return self::INSIDE_NETWORK;
		}
		foreach(self::INSIDE_ENDINGS as $ending)
		{
			if(str_ends_with($plain, $ending))
			{
				return self::INSIDE_NETWORK;
			}
		}
		
		return '';
	}
	
	/**
	 * inside() for an address as a server hands a caller's, an IPv6 one without its brackets; a text that is no
	 * address is none
	 */
	public static function insideAddress(
		?string $ip,
	): string
	{
		$text = strtolower((string)$ip);
		if(str_contains($text, ':'))
		{
			$groups = self::address6($text);
			
			return $groups === null ? '' : self::inside6($groups);
		}
		$address = strlen($text) > self::INSIDE_HOST_MAX ? null : self::address4($text);
		
		return $address === null ? '' : self::inside4($address);
	}
	
	/**
	 * a host as a client reads it before it resolves the name: one written with percent signs decoded once,
	 * lower case
	 */
	protected static function plainHost(
		string $host,
	): string
	{
		return strtolower(str_contains($host, '%') ? rawurldecode($host) : $host);
	}
	
	/**
	 * An IPv4 address in lower case in any spelling a client takes, as a
	 * number; null for none: one to four parts between dots, each decimal,
	 * octal behind a 0 or hexadecimal behind 0x, the last filling the bytes
	 * the others leave (127.1, 0x7f000001, 017700000001, 2130706433)
	 */
	public static function address4(
		string $text,
	): ?int
	{
		$parts = explode('.', $text);
		if(count($parts) > 4)
		{
			return null;
		}
		$numbers = [];
		foreach($parts as $part)
		{
			$number = match(true)
			{
				preg_match('~^0x[0-9a-f]{0,8}$~D', $part) === 1 => (int)hexdec(substr($part, 2)),
				preg_match('~^0[0-7]{0,11}$~D', $part) === 1 => (int)octdec($part),
				preg_match('~^[1-9][0-9]{0,9}$~D', $part) === 1 => (int)$part,
				default => null,
			};
			if($number === null)
			{
				return null;
			}
			$numbers[] = $number;
		}
		$last = array_pop($numbers);
		// every part but the last is one byte, and the last fills the bytes left
		if(($numbers !== [] && max($numbers) > 255) || $last >= 256 ** (4 - count($numbers)))
		{
			return null;
		}
		$address = $last;
		foreach($numbers as $at => $number)
		{
			$address+= $number * 256 ** (3 - $at);
		}
		
		return $address;
	}
	
	/**
	 * An IPv6 address in lower case as its eight groups, a zone behind `%`
	 * left out; null for none. `::` stands for one group or more, and an
	 * IPv4 address in four decimal parts may end it (::ffff:10.0.0.1)
	 *
	 * @return ?list<int>
	 */
	public static function address6(
		string $text,
	): ?array
	{
		$zone = strpos($text, '%');
		$bare = $zone === false ? $text : substr($text, 0, $zone);
		if(strlen($bare) < 2 || strlen($bare) > 45 || preg_match('~^[0-9a-f:.]+$~D', $bare) !== 1)
		{
			return null;
		}
		$halves = explode('::', $bare);
		if(count($halves) > 2)
		{
			return null;
		}
		$head = self::groups6($halves[0], count($halves) === 1);
		$tail = count($halves) === 2 ? self::groups6($halves[1], true) : [];
		if($head === null || $tail === null)
		{
			return null;
		}
		if(count($halves) === 1)
		{
			return count($head) === 8 ? $head : null;
		}
		$gap = 8 - count($head) - count($tail);
		
		return $gap < 1 ? null : [...$head, ...array_fill(0, $gap, 0), ...$tail];
	}
	
	/**
	 * the groups one side of an IPv6 address's `::` holds; $last: the
	 * address ends here, so an IPv4 address may end it. Null for none
	 *
	 * @return ?list<int>
	 */
	protected static function groups6(
		string $half,
		bool $last,
	): ?array
	{
		if($half === '')
		{
			return [];
		}
		$pieces = explode(':', $half);
		$groups = [];
		foreach($pieces as $at => $piece)
		{
			if(preg_match('~^[0-9a-f]{1,4}$~D', $piece) === 1)
			{
				$groups[] = (int)hexdec($piece);
				
				continue;
			}
			$ends = $last && $at === count($pieces) - 1;
			if($ends === false
				|| preg_match('~^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$~D', $piece, $four) !== 1)
			{
				return null;
			}
			$bytes = array_map(intval(...), array_slice($four, 1));
			if(max($bytes) > 255)
			{
				return null;
			}
			$groups[] = $bytes[0] * 256 + $bytes[1];
			$groups[] = $bytes[2] * 256 + $bytes[3];
		}
		
		return $groups;
	}
	
	/** inside() for an IPv4 address as a number */
	protected static function inside4(
		int $address,
	): string
	{
		$first = $address >> 24;
		$second = ($address >> 16) & 255;
		if(($first === 169 && $second === 254) || in_array($address, self::METADATA_ADDRESSES, true))
		{
			return self::INSIDE_METADATA;
		}
		if($first === 127 || $first === 0)
		{
			return self::INSIDE_LOOPBACK;
		}
		$network = $first === 10
			|| ($first === 172 && $second >= 16 && $second <= 31)
			|| ($first === 192 && $second === 168)
			|| ($first === 100 && $second >= 64 && $second <= 127);
		
		return $network ? self::INSIDE_NETWORK : '';
	}
	
	/**
	 * inside() for an IPv6 address as its groups: by the IPv4 address it
	 * holds where it is one written as IPv6 (::a.b.c.d, which :: and ::1
	 * are, ::ffff:a.b.c.d, 64:ff9b::a.b.c.d), else by its own range
	 *
	 * @param list<int> $groups
	 */
	protected static function inside6(
		array $groups,
	): string
	{
		$zeros = array_sum(array_slice($groups, 0, 5)) === 0;
		$written = $zeros && ($groups[5] === 0 || $groups[5] === 0xffff);
		$translated = $groups[0] === 0x64 && $groups[1] === 0xff9b && array_sum(array_slice($groups, 2, 4)) === 0;
		if($written || $translated)
		{
			return self::inside4($groups[6] * 65536 + $groups[7]);
		}
		// the address range one cloud keeps for its own services
		if($groups[0] === 0xfd00 && $groups[1] === 0xec2)
		{
			return self::INSIDE_METADATA;
		}
		// fe80::/10 a link's own, fc00::/7 a site's own
		$network = ($groups[0] >= 0xfe80 && $groups[0] <= 0xfebf) || ($groups[0] >= 0xfc00 && $groups[0] <= 0xfdff);
		
		return $network ? self::INSIDE_NETWORK : '';
	}
	
	/**
	 * The IPv4 address a name holds before one of WRITTEN_NAMES, as a
	 * number; null for none: its last four parts between dots or dashes, or
	 * eight hexadecimal digits
	 */
	protected static function writtenAddress(
		string $head,
	): ?int
	{
		// four numbers at the end, between dots or between dashes
		$dotted = '~(?:^|[.-])([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$~D';
		$dashed = '~(?:^|[.-])([0-9]{1,3})-([0-9]{1,3})-([0-9]{1,3})-([0-9]{1,3})$~D';
		$parted = preg_match($dotted, $head, $found) === 1 || preg_match($dashed, $head, $found) === 1;
		if($parted)
		{
			$bytes = array_map(intval(...), array_slice($found, 1));
			
			return max($bytes) > 255 ? null : $bytes[0] * 16777216 + $bytes[1] * 65536 + $bytes[2] * 256 + $bytes[3];
		}
		
		return preg_match('~(?:^|[.-])([0-9a-f]{8})$~D', $head, $hex) === 1 ? (int)hexdec($hex[1]) : null;
	}
	
	/**
	 * A host as two spellings of one address compare: an IPv4 address by
	 * its number, an IPv6 one by its groups, a name as it is, a host
	 * written with percent signs decoded once
	 */
	public static function hostKey(
		string $host,
	): string
	{
		$plain = self::plainHost($host);
		if(($plain[0] ?? '') === '[')
		{
			$groups = str_ends_with($plain, ']') ? self::address6(substr($plain, 1, -1)) : null;
			
			return $groups === null ? $plain : '[' . implode(':', array_map(dechex(...), $groups)) . ']';
		}
		$address = strlen($plain) > self::INSIDE_HOST_MAX ? null : self::address4($plain);
		
		return $address === null ? $plain : '4:' . $address;
	}
	
	/**
	 * What kind of inside address (inside()) a value is a URL to, '' for
	 * none, read as offsite() reads one: a web scheme with or without its
	 * slashes, one of FETCH_SCHEMES with them, or two slashes alone. The
	 * request's own host is none
	 */
	public static function insideUrl(
		string $url,
		string $host,
	): string
	{
		$url = trim(str_replace(["\t", "\n", "\r"], '', $url), "\x00..\x20");
		$authority = null;
		if(preg_match('~^([a-zA-Z][a-zA-Z0-9+.\-]*):(.*)$~sD', $url, $scheme) === 1)
		{
			$name = strtolower($scheme[1]);
			$slashed = preg_match('~^[/\\\\]{2}~', $scheme[2]) === 1;
			$authority = match(true)
			{
				in_array($name, self::SPECIAL_SCHEMES, true) => ltrim($scheme[2], '/\\'),
				// two slashes open the authority and no more: a third begins the path
				in_array($name, self::FETCH_SCHEMES, true) && $slashed => substr($scheme[2], 2),
				default => null,
			};
		}
		elseif(preg_match('~^[/\\\\]{2}~', $url) === 1)
		{
			$authority = ltrim($url, '/\\');
		}
		$found = $authority === null ? '' : self::authorityHost($authority);
		
		return $found === '' || $found === $host ? '' : self::inside($found);
	}
	
	/**
	 * Whether a host a request named is one the inside witness speaks for
	 * once the site's call to it went out (Armed::reached()): an inside
	 * address, unless the caller's own address is one too — a caller in the
	 * network names its neighbours honestly
	 */
	public static function insideNamed(
		string $host,
		?string $ip,
	): bool
	{
		return self::inside($host) !== '' && self::insideAddress($ip) === '';
	}
	
	/**
	 * The host a URL names, as authorityHost() reads one: a URL with a web
	 * scheme, or one that begins with two slashes; '' for anything else
	 */
	public static function urlHost(
		string $url,
	): string
	{
		$url = trim(str_replace(["\t", "\n", "\r"], '', $url), "\x00..\x20");
		if(preg_match('~^(?:(?:https?|ftp|wss?):[/\\\\]*|[/\\\\]{2,})([^/\\\\?#]+)~i', $url, $found) !== 1)
		{
			return '';
		}
		
		return self::authorityHost($found[1]);
	}
	
	/**
	 * The marks one value carries, or null for none: `kinds` in Armed's
	 * words, the value itself, the host it names and the seconds it asks a
	 * database to sleep. Only the first Armed::VALUE_BYTES bytes are read
	 *
	 * @param ?array{names: list<string>, longest: int, claim: string} $roles the roles the host told (Facts::rolesOf())
	 * @param ?int $documents the bytes the request's pass may still read as GraphQL (Graphql::opens())
	 * @return ?array{kinds: list<string>, value: string, host: string, asked: int, role?: string}
	 */
	public static function markOf(
		string $value,
		string $host,
		?int &$references = null,
		?array $roles = null,
		?int &$documents = null,
	): ?array
	{
		$text = strlen($value) > Armed::VALUE_BYTES ? substr($value, 0, Armed::VALUE_BYTES) : $value;
		$role = $roles === null ? '' : self::roleClaimed($text, $roles);
		// most values hold none of the bytes a mark is written with
		if(strcspn($text, Armed::MARK_BYTES) === strlen($text))
		{
			$named = ['kinds' => [Armed::MARK_ROLE], 'value' => $value, 'host' => '', 'asked' => 0, 'role' => $role];
			
			return $role === '' ? null : $named;
		}
		$kinds = [];
		$quoted = strpbrk($text, '\'"') !== false && preg_match(Armed::SQL_WORD, $text) === 1;
		$marked = self::markup($text, $references);
		// a GraphQL document with plain strings, read only for a mark it can answer: where its arguments open
		$opens = $quoted || $marked ? Graphql::opens($value, $documents) : null;
		// its quotes are the document's own
		if($quoted && $opens === null)
		{
			$kinds[] = Armed::MARK_SQL;
		}
		$asked = 0;
		if(preg_match(Armed::SLEEP, $text, $found) === 1)
		{
			$seconds = (int)(($found[1] ?? '') !== '' ? $found[1] : ($found[2] ?? ''));
			$asked = $seconds >= 1 && $seconds <= Armed::SLEEP_MAX ? $seconds : 0;
		}
		if($asked > 0)
		{
			$kinds[] = Armed::MARK_SLEEP;
		}
		if(preg_match(Armed::CLIMB, $text) === 1)
		{
			$kinds[] = Armed::MARK_PATH;
		}
		// a wrapper is named with `://`: without one there is none to find
		if(str_contains($text, '://') && preg_match(Armed::WRAPPER, $text) === 1)
		{
			$kinds[] = Armed::MARK_WRAPPER;
		}
		if(preg_match(Armed::OBJECT, $text) === 1)
		{
			$kinds[] = Armed::MARK_OBJECT;
		}
		// the name where its arguments open is an argument's and begins no link; a reference may write markup
		$own = $opens !== null
			&& str_contains($text, '&') === false
			&& self::markup(Graphql::closed($text, $opens)) === false;
		if($marked && $own === false)
		{
			$kinds[] = Armed::MARK_MARKUP;
		}
		$named = self::urlHost($text);
		$named = $named === $host ? '' : $named;
		if($named !== '')
		{
			$kinds[] = Armed::MARK_HOST;
		}
		if($role !== '')
		{
			$kinds[] = Armed::MARK_ROLE;
		}
		if($kinds === [])
		{
			return null;
		}
		$mark = ['kinds' => $kinds, 'value' => $value, 'host' => $named, 'asked' => $asked];
		
		return $role === '' ? $mark : $mark + ['role' => $role];
	}
	
	/**
	 * The role a value claims, of the roles a host told (Facts::rolesOf()):
	 * the name the value is, blanks around it passed over, or the one a
	 * `role… :` or `role… =` inside it is followed by; '' for none. Names
	 * are read without case, ASCII only
	 *
	 * @param array{names: list<string>, longest: int, claim: string} $roles
	 */
	public static function roleClaimed(
		string $text,
		array $roles,
	): string
	{
		if(strlen($text) <= $roles['longest'] + Armed::ROLE_BLANKS)
		{
			$alone = strtolower(trim($text, Facts::HOST_BLANKS));
			if(in_array($alone, $roles['names'], true))
			{
				return $alone;
			}
		}
		// a claim is written with one of the two
		if(strpbrk($text, ':=') === false || preg_match($roles['claim'], $text, $found) !== 1)
		{
			return '';
		}
		
		return strtolower($found[1]);
	}
	
	/**
	 * The marks a request's values carry: the string values of the query,
	 * the form and a JSON body, the body's only where the request declares
	 * at most Armed::BODY_MAX bytes; Armed::VALUES_MAX values and
	 * Armed::MARKS_MAX marks at most, Armed::VISITS_MAX elements looked at
	 * in all, whatever they are, Armed::REFERENCES_MAX character
	 * references decoded and Armed::DOCUMENT_BYTES bytes read as GraphQL in
	 * all: a request without a mark costs what the caps let the pass visit,
	 * never what it sends. Where the host told its
	 * administrators' roles (Facts::$roles), a value or a key that names one
	 * is a mark too. Refuses and changes nothing
	 *
	 * @return list<array{param: string, kinds: list<string>, value: string, host: string, asked: int, role?: string}>
	 */
	public static function marksOf(
		Facts $facts,
	): array
	{
		$declared = $facts->bodyBytes();
		$small = $declared !== null && $declared <= Armed::BODY_MAX;
		$json = $small ? $facts->json() : null;
		$bags = [
			'query' => $facts->query,
			'form' => $small ? $facts->form() : $facts->form,
			// a document that is one string is a value without a name
			'json' => is_array($json) ? $json : (is_string($json) ? ['' => $json] : []),
		];
		$host = $facts->host();
		$marks = [];
		$seen = 0;
		$visits = 0;
		$references = Armed::REFERENCES_MAX;
		$documents = Armed::DOCUMENT_BYTES;
		foreach($bags as $bag => $fields)
		{
			self::marksIn($bag, $fields, '', 1, $host, $marks, $seen, $visits, $references, $documents, $facts->roles);
		}
		
		return $marks;
	}
	
	/**
	 * marksOf() for one bag or a list nested in it: every string value of at
	 * least Armed::NEEDLE_MIN bytes, named `bag:key.key`, the name kept only
	 * in the shape a report may carry (Armed::PARAM), else `?`. $visits
	 * counts every element looked at, in every bag of the request, and
	 * $references is how many character references the pass may still
	 * decode (markup()). A key that is one of $roles claims the role
	 * whatever its value, a short one too: `capabilities[administrator]=1`
	 *
	 * @param array<int|string, mixed> $fields
	 * @param list<array<string, mixed>> $marks
	 * @param ?array{names: list<string>, longest: int, claim: string} $roles
	 */
	protected static function marksIn(
		string $bag,
		array $fields,
		string $name,
		int $depth,
		string $host,
		array &$marks,
		int &$seen,
		int &$visits,
		int &$references,
		int &$documents,
		?array $roles = null,
	): void
	{
		foreach($fields as $key => $value)
		{
			// a number, an empty list or a short string is a visit as a value read is: a body that holds no string
			// ends the pass at the cap too
			$visits++;
			if($visits > Armed::VISITS_MAX || $seen >= Armed::VALUES_MAX || count($marks) >= Armed::MARKS_MAX)
			{
				return;
			}
			if(is_array($value))
			{
				// an empty list holds nothing to enter: a call each would be the cost of a body made of them
				if($depth < Armed::DEPTH && $value !== [])
				{
					$inner = $name === '' ? (string)$key : $name . '.' . $key;
					self::marksIn(
						$bag,
						$value,
						$inner,
						$depth + 1,
						$host,
						$marks,
						$seen,
						$visits,
						$references,
						$documents,
						$roles,
					);
				}
				
				continue;
			}
			$keyed = '';
			if($roles !== null && strlen((string)$key) <= $roles['longest'])
			{
				$lower = strtolower((string)$key);
				$keyed = in_array($lower, $roles['names'], true) ? $lower : '';
			}
			$text = is_string($value) ? $value : '';
			if(strlen($text) < Armed::NEEDLE_MIN && $keyed === '')
			{
				continue;
			}
			$seen++;
			$mark = strlen($text) < Armed::NEEDLE_MIN
				? null
				: self::markOf($text, $host, $references, $roles, $documents);
			// the key's claim beside what the value carries, or alone
			if($keyed !== '' && isset($mark['role']) === false)
			{
				$mark = [
					'kinds' => [...($mark['kinds'] ?? []), Armed::MARK_ROLE],
					'value' => $text,
					'host' => $mark['host'] ?? '',
					'asked' => $mark['asked'] ?? 0,
					'role' => $keyed,
				];
			}
			if($mark !== null)
			{
				// the name is built for a marked value alone
				$path = $name === '' ? (string)$key : $name . '.' . $key;
				$marks[] = ['param' => $bag . ':' . (preg_match(Armed::PARAM, $path) === 1 ? $path : '?')] + $mark;
			}
		}
	}
	
	/**
	 * The ids of the watching rules a verdict holds: the rules that observed
	 * the request, a listed address and a rate rule left out,
	 * Armed::RULES_MAX at most
	 *
	 * @return list<int>
	 */
	protected static function watching(
		Verdict $verdict,
	): array
	{
		$ids = [];
		foreach([$verdict, ...$verdict->also] as $one)
		{
			$kind = $one->rule['kind'] ?? '';
			$counted = $one->isPass() || $one->isBlock() || $one->isRate();
			if($counted || $one->rule === null || $kind === Ruleset::KIND_THREAT)
			{
				continue;
			}
			$ids[] = (int)$one->rule['id'];
		}
		$ids = array_unique($ids);
		
		return array_slice(array_values($ids), 0, Armed::RULES_MAX);
	}
	
	/**
	 * The request armed, after it was judged: an Armed for the host's
	 * witnesses to speak to, or null. Armed is a request that was not
	 * refused, from a caller the host knows is not signed in, or is signed
	 * in and no staff (a member: Facts::$staff false), that matched a
	 * watching rule or carries a mark (marksOf()). Null too where nothing
	 * could be reported: no active consent, no reporter, a store that does
	 * not count. Judges and refuses nothing; never throws
	 *
	 * @param ?float $started when the request began, in seconds; null takes now
	 */
	public function arm(
		Facts $facts,
		Consent $consent,
		Verdict $verdict,
		?float $started = null,
	): ?Armed
	{
		try
		{
			$silent = $consent->active() === false || $this->report === null || $this->store->hasApcu() === false;
			// a signed-in caller the host does not call a member is trusted, as before it told any
			$trusted = $facts->authed && $facts->staff !== false;
			if($silent || $facts->callerKnown === false || $trusted || $verdict->isBlock())
			{
				return null;
			}
			$rules = self::watching($verdict);
			$marks = self::marksOf($facts);
			if($rules === [] && $marks === [])
			{
				return null;
			}
			
			return new Armed($marks, $rules, $started ?? microtime(true), $facts->authed, $facts->ip);
		}
		catch(Throwable $e)
		{
			$this->log('arm failed: ' . $e->getMessage());
			
			return null;
		}
	}
	
	/**
	 * What the witnesses of an armed request saw, reported once through the
	 * host's sender as Armed::KIND. A witness goes out once an hour for the
	 * same parameters and address and Armed::PER_HOUR times an hour in all,
	 * and Armed::PER_MINUTE reports a minute leave the pool; a witness past
	 * its cap is left out, and a request none is left of is not reported.
	 * Whether a report went out; never throws
	 */
	public function landed(
		Armed $armed,
		Facts $facts,
		?int $now = null,
	): bool
	{
		if($this->report === null || $armed->spoke() === false)
		{
			return false;
		}
		try
		{
			$now ??= time();
			foreach($armed->witnesses() as $witness)
			{
				$same = 'landed:' . substr(hash('sha256', $facts->ip . '|' . $armed->keyed($witness)), 0, 24);
				$hour = 'landed:' . $witness . ':' . intdiv($now, Armed::HOUR);
				// the same sight first, read alone: a repeat spends none of the hour's reports. A sight is kept only
				// once it has one of them, so the hour holds no more sights than reports, whatever a caller sends
				$room = $this->store->claimed($same) === false
					&& $this->store->within($hour, Armed::PER_HOUR, Armed::HOUR)
					&& $this->store->once($same, Armed::HOUR);
				if($room === false)
				{
					$armed->drop($witness);
				}
			}
			$minute = 'landed:' . intdiv($now, 60);
			if($armed->spoke() === false || $this->store->within($minute, Armed::PER_MINUTE, 60) === false)
			{
				return false;
			}
			($this->report)(Armed::KIND, Armed::MESSAGE, $armed->extra());
			
			return true;
		}
		catch(Throwable $e)
		{
			$this->log('landed failed: ' . $e->getMessage());
			
			return false;
		}
	}
	
	/**
	 * Why an armed request would be held before the site runs it: it
	 * changes state (Hold::METHODS), and/or its path names a PHP script
	 * other than the front controller. An empty list: not held
	 *
	 * @return list<string>
	 */
	public static function holds(
		Facts $facts,
	): array
	{
		$why = in_array(strtoupper($facts->method), Hold::METHODS, true) ? [Hold::WHY_METHOD] : [];
		$script = $facts->scriptPath();
		$slash = strrpos($script, '/');
		$name = $slash === false ? $script : substr($script, $slash + 1);
		$named = preg_match('~\.php$~Di', $name) === 1 && strcasecmp($name, Hold::FRONT) !== 0;
		
		return $named ? [...$why, Hold::WHY_SCRIPT] : $why;
	}
	
	/**
	 * An armed request held before the site runs it: a refusal, or null to
	 * let it run. Where the ruleset's `hold` is not on, the site does not
	 * enforce, $refuses is false or the kernel cannot keep the wait within
	 * its limit, the request is only reported as one that would be held.
	 * Else codesafe is asked and waited for, `hold_wait` milliseconds at
	 * most, and only a signed refusal of this very question refuses
	 * (Hold::verdictOf()); anything else lets the request run, and after a
	 * question without a valid answer the pool asks nothing for Hold::OFF
	 * seconds. A request whose marked values may none be sent, or for which
	 * a pattern of the site's own failed, is not asked about and reported as
	 * one that would be held. `hold_minute` requests a minute a pool are
	 * reported or asked about, as many again are reported for not being
	 * asked about, one question waits at a time; past these the request
	 * runs and nothing is said. Never throws
	 *
	 * @param bool $refuses whether the host can still refuse the request
	 */
	public function hold(
		Armed $armed,
		Facts $facts,
		Consent $consent,
		?int $now = null,
		bool $refuses = true,
	): ?Verdict
	{
		try
		{
			$why = self::holds($facts);
			// a request that only names another site's address is armed for the fetch witness and runs
			if($why === []
				|| $armed->holdable() === false
				|| $this->report === null
				|| $consent->active() === false)
			{
				return null;
			}
			$limits = $facts->limits();
			$now ??= time();
			$asks = $limits['hold'] === true && $consent->blocks() && $refuses && $this->key !== '' && $this->canAsk();
			// after a question nobody answered the pool keeps quiet; a request that is only reported is not asked about
			if($asks && $this->store->claimed('hold:off'))
			{
				return null;
			}
			// what may be sent is settled before the minute is counted: a request not asked
			// about takes no question's place
			$own = null;
			$fault = null;
			if($asks)
			{
				// the site's own patterns have Hold::OWN_MS from here, for this request
				Hold::ownTimed(true);
				try
				{
					$own = $this->ownFor($armed);
				}
				catch(Throwable $failed)
				{
					$fault = $failed->getMessage();
				}
			}
			$unasked = $asks && $own === null;
			$counted = ($unasked ? 'hold:unasked:' : 'hold:') . intdiv($now, 60);
			if($this->store->within($counted, (int)$limits['hold_minute'], 60) === false)
			{
				return null;
			}
			// said within the minute's count: a pattern that fails on every request fills no log
			if($fault !== null)
			{
				$this->log('hold: a pattern of the site\'s own failed, nothing is asked: ' . $fault);
			}
			// who sent it, as a landed report says it: a caller not signed in, or a member
			$extra = ['why' => $why, 'armed' => $armed->extra()['armed'], 'authed' => $armed->member()]
				+ ($armed->member() ? ['member' => true] : []);
			$rules = $extra['armed']['rules'];
			$question = $own === null ? null : $this->questionOf($armed, $facts, $why, $rules, $now, $own);
			// not asked: the hold is off here, no marked value may be sent, or a pattern of the site's own failed
			if($question === null)
			{
				($this->report)(Hold::KIND, Hold::MESSAGE_WOULD, ['state' => Hold::WOULD] + $extra);
				
				return null;
			}
			$wait = (int)$limits['hold_wait'];
			// one question at a time: the mark stays until the question is back, whatever the wait; Hold::OFF
			// seconds should this process die with it
			$alone = strlen($question) <= Hold::QUESTION_MAX
				&& $this->store->once('hold:asking', Hold::OFF);
			if($alone === false)
			{
				return null;
			}
			$began = hrtime(true);
			try
			{
				$verdict = $this->ask($question, $wait);
			}
			finally
			{
				$this->store->unclaim('hold:asking');
			}
			$waited = intdiv(hrtime(true) - $began, 1000000);
			// the wait is not the site's own time: the time witness reads the request without it
			$armed->waited($waited);
			$state = match($verdict)
			{
				Hold::REFUSE => Hold::REFUSED,
				Hold::PASS => Hold::PASSED,
				default => Hold::FAILED,
			};
			if($state === Hold::FAILED)
			{
				$this->store->once('hold:off', Hold::OFF);
			}
			($this->report)(Hold::KIND, Hold::MESSAGE_HELD, ['state' => $state] + $extra + ['waited_ms' => $waited]);
			
			return $state === Hold::REFUSED ? new Verdict(Verdict::BLOCK, null, '', Verdict::REASON_HOLD) : null;
		}
		catch(Throwable $e)
		{
			$this->log('hold failed: ' . $e->getMessage());
			
			return null;
		}
		finally
		{
			Hold::ownTimed(false);
		}
	}
	
	/**
	 * The site's own patterns as its host holds them now (Hold::own()), for
	 * a request that may be asked about. Null where it may not: it has marks
	 * and none of their values may be sent (Armed::askable()). Throws where
	 * what the host handed over is no list of patterns, or one of them
	 * failed: nothing is asked then either
	 *
	 * @return ?array{names: list<string>, texts: list<string>}
	 */
	protected function ownFor(
		Armed $armed,
	): ?array
	{
		$own = Hold::own($this->own === null ? [] : ($this->own)());
		
		return $armed->askable($own['names']) ? $own : null;
	}
	
	/**
	 * The question about an armed request, written before the wait begins.
	 * Null where it cannot be written or one of the site's own patterns
	 * failed on it: it is then not asked. Never throws
	 *
	 * @param list<string> $why
	 * @param list<int> $rules
	 * @param array{names: list<string>, texts: list<string>} $own
	 */
	protected function questionOf(
		Armed $armed,
		Facts $facts,
		array $why,
		array $rules,
		int $now,
		array $own,
	): ?string
	{
		try
		{
			$asked = ['rules' => $rules, 'marks' => $armed->asked($own)];
			$nonce = bin2hex(random_bytes(16));
			
			return Hold::question($facts, $why, $asked, $nonce, $now, $own, $armed->member());
		}
		catch(Throwable $e)
		{
			$this->log('hold: a pattern of the site\'s own failed, nothing is asked: ' . $e->getMessage());
			
			return null;
		}
	}
	
	/**
	 * Whether this kernel can put a question and stop waiting at its limit:
	 * the host's own transport, or curl where it connects without resolving
	 * a name — a resolver that does not answer is waited for past any limit
	 * curl is given. So no proxy named by the environment, and the console
	 * named by an address or by a name whose address a pull kept (learn());
	 * and where the console's URL names no TLS, only for this machine's own
	 * address (route())
	 */
	protected function canAsk(): bool
	{
		return $this->ask !== null
			|| (function_exists('curl_init') && self::proxied() === false && $this->route() !== null);
	}
	
	/** whether the environment names a proxy, which curl would resolve and go through */
	protected static function proxied(): bool
	{
		foreach(Hold::PROXY_NAMES as $name)
		{
			if((string)getenv($name) !== '')
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * @return ?array{host: string, port: int, clear: bool} the console's
	 *     host, an IPv6 address without its brackets, its port, and whether
	 *     its URL names no TLS; null for a URL that names no host
	 */
	protected function console(): ?array
	{
		$parts = parse_url($this->url);
		$host = is_array($parts) ? trim((string)($parts['host'] ?? ''), '[]') : '';
		if($host === '')
		{
			return null;
		}
		$scheme = strtolower((string)($parts['scheme'] ?? ''));
		
		$clear = $scheme === 'http';
		
		return ['host' => $host, 'port' => (int)($parts['port'] ?? ($clear ? 80 : 443)), 'clear' => $clear];
	}
	
	/**
	 * Whether every address is this machine's own (127.0.0.0/8, ::1)
	 *
	 * @param list<string> $addresses
	 */
	protected static function local(
		array $addresses,
	): bool
	{
		foreach($addresses as $address)
		{
			$packed = Ruleset::pack($address);
			$four = is_string($packed) && strlen($packed) === 4 && $packed[0] === "\x7f";
			$six = is_string($packed) && $packed === Ruleset::pack('::1');
			if($four === false && $six === false)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * What curl is told so that a question connects without resolving
	 * (CURLOPT_RESOLVE's line): '' where the console is named by an address,
	 * null where no address of its name is kept. Null too where the URL
	 * names no TLS and the address is not this machine's own: the question
	 * carries the project's key and a visitor's value, and in the clear it
	 * leaves for no other machine
	 */
	protected function route(): ?string
	{
		$console = $this->console();
		if($console === null)
		{
			return null;
		}
		$numbered = filter_var($console['host'], FILTER_VALIDATE_IP) !== false;
		$addresses = $numbered ? [$console['host']] : $this->store->addresses($console['host']);
		if($addresses === [] || ($console['clear'] && self::local($addresses) === false))
		{
			return null;
		}
		if($numbered)
		{
			return '';
		}
		$listed = array_map(
			static fn(string $address): string => str_contains($address, ':') ? '[' . $address . ']' : $address,
			$addresses,
		);
		
		return $console['host'] . ':' . $console['port'] . ':' . implode(',', $listed);
	}
	
	/**
	 * After a pull the door answered, where the ruleset has the hold on: the
	 * address the pull's connection was made to, as its transport says it,
	 * is kept for the questions of the requests to come, past the next pull.
	 * No name is resolved here: a resolver that does not answer would hold
	 * the request the pull runs in. Not where the host asks by its own
	 * transport, a proxy is named or the console is named by an address; a
	 * transport that says no address leaves what is kept. Never throws
	 */
	protected function learn(): void
	{
		try
		{
			$console = $this->console();
			$named = $console !== null && filter_var($console['host'], FILTER_VALIDATE_IP) === false;
			$address = $this->connected;
			$said = $address !== null && filter_var($address, FILTER_VALIDATE_IP) !== false;
			if($named === false || $said === false || $this->ask !== null || self::proxied())
			{
				return;
			}
			$ruleset = $this->storedRecord()[1];
			if($ruleset === null || ($ruleset->limits['hold'] ?? null) !== true)
			{
				return;
			}
			$this->store->resolved($console['host'], [$address], max(Hold::ADDRESSES, 2 * $this->interval));
		}
		catch(Throwable $e)
		{
			$this->log('hold: the console\'s address was not kept: ' . $e->getMessage());
		}
	}
	
	/**
	 * A question put to codesafe and its verdict (Hold::verdictOf()): one
	 * POST with the project's key, given up after $waitMs; null for no valid
	 * answer. Never throws
	 */
	protected function ask(
		string $question,
		int $waitMs,
	): ?string
	{
		try
		{
			$headers = [
				'X-Codesafe-Key: ' . $this->key, 'X-Console-Key: ' . $this->key,
				'Content-Type: application/json',
				'Accept: application/json',
			];
			$post = $this->ask ?? Closure::fromCallable([$this, 'post']);
			$response = $post($this->url . Hold::DOOR, $headers, $question, $waitMs);
			$status = (int)($response['status'] ?? 0);
			$answer = is_string($response['body'] ?? null) ? $response['body'] : '';
			
			return Hold::verdictOf(Hold::key($this->key), $question, $status, $answer);
		}
		catch(Throwable)
		{
			return null;
		}
	}
	
	/**
	 * The default transport of a question: curl, one limit over connecting
	 * and reading, no name resolved (route()), no redirect followed, the
	 * answer read no further than a byte past its cap; never throws
	 */
	protected function post(
		string $url,
		array $headers,
		string $body,
		int $timeoutMs,
	): array
	{
		try
		{
			$read = '';
			$route = $this->route();
			// no address kept for the console's name: resolving here could outlast the limit
			if($route === null)
			{
				return ['status' => 0, 'headers' => [], 'body' => ''];
			}
			$curl = curl_init();
			curl_setopt_array($curl, [
				CURLOPT_URL => $url,
				CURLOPT_RESOLVE => $route === '' ? [] : [$route],
				CURLOPT_POST => true,
				CURLOPT_POSTFIELDS => $body,
				CURLOPT_HTTPHEADER => $headers,
				CURLOPT_USERAGENT => self::USER_AGENT,
				CURLOPT_CONNECTTIMEOUT_MS => $timeoutMs,
				CURLOPT_TIMEOUT_MS => $timeoutMs,
				CURLOPT_NOSIGNAL => true,
				// an answer is read no further than a byte past its cap: taking less than a piece ends the transfer
				CURLOPT_WRITEFUNCTION => static function(mixed $handle, string $piece) use (&$read): int
				{
					$read.= $piece;
					
					return strlen($read) > Hold::ANSWER_MAX ? 0 : strlen($piece);
				},
			]);
			$done = curl_exec($curl) === true;
			$status = (int)curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
			
			return ['status' => $done ? $status : 0, 'headers' => [], 'body' => $done ? $read : ''];
		}
		catch(Throwable)
		{
			return ['status' => 0, 'headers' => [], 'body' => ''];
		}
	}
	
	/** @return list<string> the names of the platform modules this kernel pulls with, in their order */
	protected function platformNames(): array
	{
		return array_values(array_map(static fn(Platform $platform): string => $platform->name(), $this->platforms));
	}
	
	/**
	 * What X-Shield-Platforms names beside the core: each module's name, then
	 * the words it reads beyond its first release (a module's optional
	 * words(): WordPress's XML-RPC), so a door serves a rule in those words
	 * only to a kernel that reads them
	 *
	 * @return list<string>
	 */
	protected function platformWords(): array
	{
		$words = [];
		foreach($this->platforms as $platform)
		{
			$words[] = $platform->name();
			foreach(method_exists($platform, 'words') ? (array)$platform->words() : [] as $word)
			{
				if(is_string($word) && $word !== '')
				{
					$words[] = $word;
				}
			}
		}
		
		return $words;
	}
	
	/**
	 * The request as this kernel reads it: never with fewer platform modules
	 * than it pulled for. Facts an adapter built without some of the
	 * kernel's — none given, or a module's word where the module was meant —
	 * are read with them too, else a rule kept for a module reads as
	 * unreadable and passes the request unreported; the host's log says so
	 * once per kernel
	 */
	protected function readable(
		Facts $facts,
	): Facts
	{
		$given = array_map(static fn(Platform $platform): string => $platform->name(), $facts->platforms);
		$missing = array_values(array_filter(
			$this->platforms,
			static fn(Platform $platform): bool => in_array($platform->name(), $given, true) === false,
		));
		if($missing === [])
		{
			return $facts;
		}
		if($this->misread === false)
		{
			$this->misread = true;
			$this->log('a request came without the platform modules ' . implode(',', array_map(static fn(Platform $platform): string => $platform->name(), $missing))
				. ', read with the kernel\'s: hand Facts Kernel::platforms()');
		}
		
		return $facts->withPlatforms([...$facts->platforms, ...$missing]);
	}
	
	/** the cached ruleset, read once per request; null = no store (ignorance) */
	public function ruleset(): ?Ruleset
	{
		if($this->rulesetRead === false)
		{
			$this->rulesetRead = true;
			try
			{
				$read = $this->storedRecord()[1];
				// a sealed record older than the one this kernel judged by (a copy put back into the file or APCu) never replaces it
				$this->ruleset = $read !== null && $this->ruleset !== null && $read->olderThan($this->ruleset) ? $this->ruleset : $read;
			}
			catch(Throwable)
			{
				$this->ruleset = null;
			}
		}
		
		return $this->ruleset;
	}
	
	/** the machine's name as its rollups send it: 64 characters at most, a foreign one as `-`; '' for none */
	public static function serverName(
		?string $name = null,
	): string
	{
		$name??= (string)gethostname();
		
		return substr((string)preg_replace('~[^A-Za-z0-9._-]~', '-', $name), 0, 64);
	}
	
	/**
	 * Whether this kernel holds rules, and since when, for a host that asks:
	 * its health check, its own watch. `state` is HOLDS; HOLDS_BLOCKING past
	 * the ceiling, when only what blocks still holds; HOLDS_NONE before the
	 * first pull and without a store, HOLDS_UNREADABLE for a refused record,
	 * a refused key or a contract this kernel does not know: under these two
	 * every request passes. `rules` are the ones judged by now, `blocking`
	 * how many of them block, `addresses` the listed ones, `pulled_at` the
	 * second codesafe last confirmed the ruleset, 0 for never. Read as a
	 * request reads it, no pull is asked for; the host's switches are its
	 * own to add. Never throws — the Node twin's standing()
	 *
	 * @return array{state: string, rules: int, blocking: int, addresses: int, pulled_at: int}
	 */
	public function standing(
		?int $now = null,
	): array
	{
		$now??= time();
		$none = ['state' => self::HOLDS_NONE, 'rules' => 0, 'blocking' => 0, 'addresses' => 0, 'pulled_at' => 0];
		try
		{
			$ruleset = $this->ruleset();
			if($ruleset === null)
			{
				return $none;
			}
			if($ruleset->usable === false)
			{
				return ['state' => self::HOLDS_UNREADABLE] + $none;
			}
			$stale = $ruleset->isStale($now, $this->ceiling);
			$judged = $ruleset->current($now);
			if($stale)
			{
				$judged = $judged->pastCeiling($now);
			}
			$blocking = array_filter(
				$judged->rules,
				static fn(array $rule): bool => Ruleset::blocks($rule['mode'] ?? ''),
			);
			
			return [
				'state' => $stale ? self::HOLDS_BLOCKING : self::HOLDS,
				'rules' => count($judged->rules),
				'blocking' => count($blocking),
				'addresses' => count($judged->threats['addresses'] ?? []),
				'pulled_at' => $ruleset->fetchedAt,
			];
		}
		catch(Throwable)
		{
			return $none;
		}
	}
	
	/**
	 * Over the cached ruleset. pass when consent says so, when there is no
	 * store (and the next tick will pull), when the contract is unknown, when
	 * the ruleset is past the ceiling; a listed threat address the section
	 * blocks is refused before any rule (held, as an unanswered vpatch is,
	 * when the host cannot tell the caller). Then every MATCH and VPATCH rule,
	 * in the door's order, blocking first: the first that blocks on a match
	 * (set to block AND enforce, a vpatch's who and nonce answered) is the
	 * verdict at once; the first that refuses what it could not read whole is
	 * kept and judgement goes on, so a later rule's match is the verdict and
	 * the refusal only when none matched; one that would block but could not
	 * be answered is held, an observe unless a later rule blocks; one that
	 * observes is kept, and judgement goes on. Then, unless a rule refused,
	 * every RATE rule whose predicate matches counts the request, a held one
	 * too, so a hold never lets a flood through
	 * uncounted: the first past its limit that blocks is the verdict, a 429
	 * that drops what observed before it — a refused request is one report;
	 * one that only observes is kept. A held verdict is the word when nothing
	 * refused, what observed beside it (Verdict::$also); else the verdict is
	 * the first rule kept, the others beside it, a listed address the section
	 * only observes last: the rules judge it first, so a blocking rule still
	 * blocks it and a rule's match is the rule's. A value the kernel did not
	 * read whole: a vpatch's condition holds `unread` (patched()); a match
	 * rule, which nothing pins, refuses it `unread` where it would block and
	 * REFUSE_UNREAD names every place that left it unread, else observes
	 * `unread`, held where it would block; a rate
	 * rule's counts nothing. The one side effect: a rate rule's predicate that
	 * matches counts the request
	 */
	public function judge(
		Facts $facts,
		Consent $consent,
		?int $now = null,
	): Verdict
	{
		return $this->decide($facts, $consent, $now, null);
	}
	
	/**
	 * The request judged again, for a caller the host could tell only after
	 * $first (the WordPress adapter's held request): as judge(), except that
	 * the rate rules are not counted again where $first counted them — their
	 * word is $first's
	 */
	public function rejudge(
		Verdict $first,
		Facts $facts,
		Consent $consent,
		?int $now = null,
	): Verdict
	{
		return $this->decide($facts, $consent, $now, $first->rated ? $first : null);
	}
	
	/**
	 * REFUSE_UNREAD as the ruleset the request is judged under lowers it
	 * (Facts::limits()): its section clears UNREAD_MATCH or UNREAD_UPLOAD,
	 * never another place
	 */
	protected static function refusing(
		Facts $facts,
	): int
	{
		$limits = $facts->limits();
		$cleared = ($limits['unread_match'] ? 0 : self::UNREAD_MATCH)
			| ($limits['unread_upload'] ? 0 : self::UNREAD_UPLOAD);
		
		return self::REFUSE_UNREAD & ~$cleared;
	}
	
	/**
	 * judge()'s work; $counted is an earlier verdict on this request whose
	 * judgement counted the rate rules already, whose rate verdicts stand in
	 * for counting them again
	 */
	protected function decide(
		Facts $facts,
		Consent $consent,
		?int $now,
		?Verdict $counted,
	): Verdict
	{
		try
		{
			if($consent->kill)
			{
				return Verdict::pass('kill');
			}
			if($consent->detect === false)
			{
				return Verdict::pass('detect off');
			}
			$ruleset = $this->ruleset();
			// no store: pass, and the next tick pulls regardless of the interval
			if($ruleset === null)
			{
				$this->store->forcePull();
				
				return Verdict::pass('no ruleset');
			}
			if($ruleset->usable === false)
			{
				return Verdict::pass($ruleset->isRefused() ? 'refused store' : 'unknown contract');
			}
			$now??= time();
			// a rule past its expiry is not judged, and one this site stepped back only observes
			$ruleset = $ruleset->current($now);
			// past the ceiling the blocking rules hold, each until its expiry, and every request asks for a pull until one renews them
			if($ruleset->isStale($now, $this->ceiling))
			{
				$this->store->forcePull();
				$ruleset = $ruleset->pastCeiling($now);
				if($ruleset->rules === [])
				{
					return Verdict::pass('ceiling');
				}
			}
			$facts = $this->readable($facts);
			// what the ruleset lowers holds for every rule read from here on
			$facts->limitWith($ruleset->limits);
			// a vpatch that would block but could not be answered: observed unless a later rule blocks
			$held = null;
			// a listed address the section only observes: beside the rules' word, the verdict when no rule matched
			$observed = null;
			// the rules that matched in observe, in the order judged: the first is the verdict when nothing blocks or is held
			$seen = [];
			// the first refusal of what a rule could not read whole: judgement goes on, so a later rule's match is
			// the verdict and names what the padding hid; it stands when no rule matched
			$refusal = null;
			// a listed address the section blocks is refused before any rule
			$threat = $this->threatened($ruleset, $facts);
			if($threat !== null)
			{
				$blocks = Ruleset::blocks($threat['mode']) && $consent->blocks();
				if($blocks && $facts->known()->callerKnown)
				{
					return new Verdict(Verdict::BLOCK, $threat, $facts->ip);
				}
				// observed only: the rules judge it first, or a blocking vpatch would never block the address most likely to attack
				if($blocks === false)
				{
					$observed = new Verdict(Verdict::OBSERVE, $threat, $facts->ip);
				}
				else
				{
					// a caller the host cannot tell may be signed in: held, and a rule after it may still block
					$held = new Verdict(Verdict::OBSERVE, $threat, $facts->ip, Verdict::REASON_UNANSWERED);
				}
			}
			// the rate rules count every request no rule refused, a held one too: judged after this loop
			$rates = [];
			[$subs, $unread, $failed] = self::subRequests($facts);
			// the blocking rules first, whatever order they were served in: their tests read an upload before an observing one spends the budget
			foreach(self::blockingFirst($ruleset->rules) as $rule)
			{
				if(Ruleset::isRate($rule))
				{
					$rates[] = $rule;
					
					continue;
				}
				if(Ruleset::isVpatch($rule))
				{
					$block = self::vpatchJudged(
						$rule,
						$facts,
						$consent,
						$subs,
						$unread,
						$failed,
						$held,
						$seen,
						$ruleset->signIn,
					);
					// a refusal of what it could not read whole is kept, and judgement goes on
					if($block?->reason === Verdict::REASON_UNREAD)
					{
						$refusal??= $block;
						
						continue;
					}
					if($block !== null)
					{
						return $this->offered($block, $facts, $now);
					}
					
					continue;
				}
				// its own name: $unread holds the modules whose sub-requests went unread, which every vpatch after it asks
				$gaveUp = false;
				// what left it unread, as UNREAD_* bits
				$cut = 0;
				$matched = $this->matched($rule, $facts, $gaveUp, $cut);
				if($matched === null && $gaveUp === false)
				{
					continue;
				}
				$blocks = Ruleset::blocks($rule['mode'] ?? '') && $consent->blocks();
				// a pattern the engine cannot read whole here (a cut, a body past Facts::RAW_CAP): no entry point pins
				// a match rule, so it refuses where REFUSE_UNREAD names every place that left it unread, and says it
				// read nothing whole; elsewhere (the floor's cut) it observes as an unpinned vpatch does, held where it
				// would block, and a later blocking rule still blocks
				if($matched === null)
				{
					$refuses = $blocks && ($cut & ~self::refusing($facts)) === 0;
					$unreadVerdict = new Verdict(
						$refuses ? Verdict::BLOCK : Verdict::OBSERVE,
						$rule,
						'',
						Verdict::REASON_UNREAD,
					);
					// kept as a vpatch's is, and judgement goes on
					if($refuses)
					{
						$refusal??= $unreadVerdict;
						
						continue;
					}
					if($blocks)
					{
						$held??= $unreadVerdict;
						
						continue;
					}
					$seen[] = $unreadVerdict;
					
					continue;
				}
				$verdict = new Verdict(
					$blocks ? Verdict::BLOCK : Verdict::OBSERVE,
					$rule,
					substr($matched, 0, self::MATCHED_MAX),
				);
				if($verdict->isBlock())
				{
					return $this->offered($verdict, $facts, $now);
				}
				$seen[] = $verdict;
			}
			// no rule matched: the first refusal of what was not read whole is the verdict, and no rate rule counts
			// a refused request
			if($refusal !== null)
			{
				return $this->offered($refusal, $facts, $now);
			}
			// a verdict held or not, the rate rules count the request and a blocking one refuses it: a hold never lets a flood pass
			// uncounted, and the counts go with the verdict, so a request judged again is not counted twice
			if($counted !== null)
			{
				// judged again: the rate rules counted this request already, their word is the earlier verdict's
				foreach([$counted, ...$counted->also] as $earlier)
				{
					if($earlier->isRate() && $earlier->isBlock())
					{
						return $earlier->with([], true);
					}
					if($earlier->isRate())
					{
						$seen[] = $earlier->with([], true);
					}
				}
			}
			else
			{
				$now??= time();
				foreach($rates as $rule)
				{
					$verdict = $this->rated($rule, $facts, $consent, $now);
					if($verdict === null)
					{
						continue;
					}
					// a refusal is the request's only report: what it matched in observe before is dropped
					if($verdict->isBlock())
					{
						return $verdict->with([], true);
					}
					$seen[] = $verdict;
				}
			}
			if($observed !== null)
			{
				$seen[] = $observed;
			}
			// what would block but could not be answered: observed, with every rule that matched in observe beside it
			if($held !== null)
			{
				return $held->with($seen, true);
			}
			if($seen === [])
			{
				return Verdict::pass('no match')->with([], true);
			}
			
			return $seen[0]->with(array_slice($seen, 1), true);
		}
		catch(Throwable $e)
		{
			$this->log('judge failed open: ' . $e->getMessage());
			
			return Verdict::pass('exception');
		}
	}
	
	/**
	 * One vpatch judged over the request and its sub-requests (decide(),
	 * routed()): a block it decides is returned; one that would block but
	 * could not be answered is kept in $held, unless a verdict is held
	 * already; an observe joins $seen. Null unless it blocks
	 *
	 * @param list<Facts> $subs
	 * @param list<Platform> $unread
	 * @param list<Platform> $failed
	 * @param list<Verdict> $seen
	 * @param ?array{pass: list<string>, pass_exact?: list<string>, fields: list<string>} $signIn the ruleset's sign-in lists (asideFor())
	 */
	protected static function vpatchJudged(
		array $rule,
		Facts $facts,
		Consent $consent,
		array $subs,
		array $unread,
		array $failed,
		?Verdict &$held,
		array &$seen,
		?array $signIn = null,
	): ?Verdict
	{
		$hit = self::patched($rule, $facts);
		// whether the request itself, not one inside it, decided the hit: only it is judged again without the sign-in fields
		$own = $hit !== null;
		foreach($subs as $sub)
		{
			// a sub-request (a batch's) reaches its route's handler as a request of its own; an answered hit wins,
			// and one read whole wins over one that was not, so a payload in a sub-request is named though the batch
			// was padded past a cut
			$settled = $hit !== null
				&& $hit['resolved']
				&& ($hit['unread'] ?? false) === false;
			$subHit = $settled ? null : self::patched($rule, $sub);
			// it replaces no hit; answered, an unanswered one; answered and read whole, an unread one
			$readWhole = ($subHit['unread'] ?? false) === false;
			$replaces = $subHit !== null
				&& ($hit === null || ($subHit['resolved'] && ($hit['resolved'] === false || $readWhole)));
			if($replaces)
			{
				$hit = $subHit;
				$own = false;
			}
		}
		// sub-requests the kernel could not read may have reached the handler the rule names (Platform::reaches()): past the
		// count the platform itself refuses (overflows()) the rule fails closed for this caller, the padded exploit refused
		// and not only logged; a body the kernel could not read refuses where REFUSE_UNREAD names its place
		if($hit === null && self::reaches($rule, $facts, $unread))
		{
			// past that count, or wherever REFUSE_UNREAD refuses a cut no entry pins
			$overflow = self::overflows($facts, $unread, $failed)
				|| (self::REFUSE_UNREAD & self::UNREAD_UNPINNED) !== 0;
			// whom the rule is for, as the caller the rule itself is judged as
			$who = $overflow ? self::patchedNow(['who' => $rule['who'] ?? '', 'conditions' => []], self::callerOf($rule, $facts)) : null;
			$hit = ['matched' => '', 'resolved' => $who !== null && $who['resolved'], 'unread' => $overflow];
		}
		if($hit === null)
		{
			return null;
		}
		$blocks = Ruleset::blocks($rule['mode'] ?? '') && $consent->blocks();
		// decided on what was not read whole: the verdict says so, and the report after it
		$verdict = new Verdict($blocks && $hit['resolved'] ? Verdict::BLOCK : Verdict::OBSERVE, $rule,
			substr($hit['matched'], 0, self::MATCHED_MAX), ($hit['unread'] ?? false) ? Verdict::REASON_UNREAD : '');
		// what the host could not answer (who, a nonce) only observes — and a blocking rule after it may still block
		if($blocks && $hit['resolved'] === false)
		{
			$held??= new Verdict(
				Verdict::OBSERVE,
				$rule,
				$verdict->matched,
				($hit['threw'] ?? false) ? Verdict::REASON_UNREAD : Verdict::REASON_UNANSWERED,
			);
			
			return null;
		}
		// a machine's block steps aside for the sign-in form's own fields alone
		$aside = $verdict->isBlock() ? self::asideFor($rule, $facts, $own, $signIn) : '';
		if($verdict->isBlock() && $aside === '')
		{
			return $verdict;
		}
		// an observe never ends judgement: every rule after it is heard too
		$seen[] = $aside === '' ? $verdict : new Verdict(Verdict::OBSERVE, $rule, $verdict->matched, $aside);
		
		return null;
	}
	
	/**
	 * Why a machine's block that would refuse this request lets it pass,
	 * observed — '' where it refuses. Only a rule carrying a trial
	 * (Ruleset::trialOf()) steps aside; a person's block never does.
	 * Verdict::REASON_SIGN_IN: the request signs in by the door's lists
	 * (signsIn()), was sent as GET or POST, and the rule, judged again
	 * without the sign-in form's own fields (Facts::without()), no longer
	 * holds — $own says the request itself decided the hit, never a request
	 * inside it. Nothing else spares a request: a block a capable user may
	 * step back refuses until they confirm it (stepBack())
	 *
	 * @param ?array{pass: list<string>, pass_exact?: list<string>, fields: list<string>} $signIn
	 */
	protected static function asideFor(
		array $rule,
		Facts $facts,
		bool $own,
		?array $signIn,
	): string
	{
		if(Ruleset::trialOf($rule) === null)
		{
			return '';
		}
		if($own
			&& $signIn !== null
			&& $signIn['fields'] !== []
			&& in_array(strtoupper($facts->method), self::SIGN_IN_METHODS, true)
			&& self::signsIn($signIn, $facts)
			&& self::patched($rule, $facts->without($signIn['fields'])) === null)
		{
			return Verdict::REASON_SIGN_IN;
		}
		
		return '';
	}
	
	/**
	 * A refusal's offer, kept in the sealed record for the host to show and
	 * a person it allows to confirm on its own screen (offers(),
	 * offersFor(), stepBack()): only for a rule whose trial names a
	 * capability, a request that says, as the browser sent it
	 * (Facts::sent(): never a batch item's own headers), Sec-Fetch-Site
	 * same-origin (OFFER_SITE), a Sec-Fetch-Mode of OFFER_MODES and a
	 * Sec-Fetch-Dest of OFFER_DESTS, from a browser session the host names
	 * (Facts::$who) and vouched for (vouch()) — a link opened from a mail app
	 * or another site, an image or an `<object>` a page loads by itself and a
	 * session the host never proved make none. Its method
	 * (the one sent) and path are cut and escaped (offerText()), whether it
	 * carried a query and a body kept as two booleans, never what, the names
	 * of the fields the rule read (matchedOf()), the page it was sent from
	 * (fromOf()), the session as its sha256 (whoKey()). An unvouched
	 * session's refusal, and
	 * an offer the ruleset this request was judged by holds already, take no
	 * lock and read no body and no file (Ruleset::vouches(),
	 * Ruleset::withOffer()); else it is written as a step back is
	 * (rewrite()). The refusal as it came, whatever the store does; never
	 * throws
	 */
	protected function offered(
		Verdict $verdict,
		Facts $facts,
		int $now,
	): Verdict
	{
		try
		{
			$trial = Ruleset::trialOf($verdict->rule);
			$sent = $facts->sent();
			$key = $sent->who === null ? null : self::whoKey($sent->who);
			$stored = $this->ruleset();
			if(isset($trial['can']) === false
				|| $key === null
				|| ($sent->headers['sec-fetch-site'] ?? null) !== self::OFFER_SITE
				|| in_array($sent->headers['sec-fetch-mode'] ?? null, self::OFFER_MODES, true) === false
				|| in_array($sent->headers['sec-fetch-dest'] ?? null, self::OFFER_DESTS, true) === false
				|| $stored === null
				|| $stored->vouches($key, $now) === false)
			{
				return $verdict;
			}
			$offer = ['rule' => (int)$verdict->rule['id'], 'at' => $trial['at'], 'who' => $key, 'method' => self::offerText($sent->method, Ruleset::OFFER_METHOD_MAX),
				'path' => self::offerText($sent->path(), Ruleset::OFFER_PATH_MAX), 'query' => Facts::rawQuery($sent->sentUri() ?? $sent->uri) !== '',
				// form fields, an upload, or body bytes the kernel reads
				'body' => $sent->form !== [] || $sent->files !== [] || (string)$sent->body() !== '', 'matched' => self::matchedOf((array)$verdict->rule),
				'from' => self::fromOf($sent), 'ts' => $now];
			if($stored->withOffer($offer, $now) !== $stored)
			{
				$this->rewrite(static fn(Ruleset $fresh): Ruleset => $fresh->withOffer($offer, $now), 'offer');
			}
		}
		catch(Throwable $e)
		{
			$this->log('offer not stored: ' . $e->getMessage());
		}
		
		return $verdict;
	}
	
	/** the record every pool shares (Store::shared()): a copy whose seal fails never stands in for a tier whose seal holds */
	protected function sharedSeen(): ?array
	{
		return $this->store->shared(fn(array $record): bool => Ruleset::sealHolds($record, $this->sealKey));
	}
	
	/**
	 * The record every pool shares as seen (Store::shared()), the record a
	 * write goes onto, and its ruleset: the shared one, or — where that one
	 * fails its seal (a damaged file: Ruleset::sealHolds()) — the copy this
	 * pool judges by (Store::read()), where that one reads: a write onto the
	 * record goes onto it and puts a sealed file back, and a host's screen
	 * lists its offers. A file whose seal fails is no record to any kernel,
	 * so nothing a file holds is written over. One sealed under this key
	 * that names another contract, dialect or modules is another kernel
	 * version's, read by the pools that run it: never written over from
	 * here (only a pull replaces it). The ruleset null where neither reads
	 *
	 * @return array{0: ?array, 1: ?array, 2: ?Ruleset}
	 */
	protected function sharedRecord(): array
	{
		$seen = $this->sharedSeen();
		$ruleset = $this->rulesetOf($seen);
		// another kernel version's valid record: two such pools would otherwise put their own copy back over each other's on every write
		if($ruleset !== null || $seen === null || Ruleset::sealHolds($seen, $this->sealKey))
		{
			return [$seen, $seen, $ruleset];
		}
		$own = $this->store->read($this->sealed(...));
		$judging = $this->rulesetOf($own);
		
		return $judging === null ? [$seen, $seen, null] : [$seen, $own, $judging];
	}
	
	/**
	 * One change written onto the sealed record — an offer, a vouch, a step
	 * back, a dismissal: the record every pool shares (sharedRecord()) is
	 * read under the pull's lock and the record's (Store::hold()), $change
	 * made on it, and written without the pull it may owe, one revision past
	 * it (Ruleset::after()), only while the store still holds the record of
	 * the seal it was read with — compared by that seal, never by a clock: a
	 * record another writer replaced meanwhile is read again, STEP_TRIES
	 * times, and the change goes onto it. False where nothing changed, the
	 * pull's lock is held, the record's is held past Store::LOCK_WAIT_MS,
	 * the record does not read back, it changed under each try or the store
	 * did not take it (the file, where there is one: Store::write()) — the
	 * log names $what for the record's lock, the last two and an error, and
	 * those four leave $notStored true; never throws
	 *
	 * @param Closure(Ruleset): Ruleset $change the record changed, or the one given where nothing changes
	 */
	protected function rewrite(
		Closure $change,
		string $what,
	): bool
	{
		$this->notStored = false;
		try
		{
			if($this->store->lock('pull') === false)
			{
				return false;
			}
			try
			{
				// held by another process past the wait: nothing is written, and the request goes on
				if($this->store->hold() === false)
				{
					$this->log($what . ' not stored: the record is locked');
					$this->notStored = true;
					
					return false;
				}
				for($try = 1; $try <= self::STEP_TRIES; $try++)
				{
					// the record every pool shares, never this pool's older copy
					[$seen, $onto, $fresh] = $this->sharedRecord();
					$changed = $fresh === null ? null : $change($fresh);
					if($changed === null || $changed === $fresh)
					{
						return false;
					}
					// just before the write: a record another worker wrote since the read is kept, and the change goes onto it
					if(($this->sharedSeen()['seal'] ?? null) === ($seen['seal'] ?? null))
					{
						$written = $this->store->write(
							$this->weighedAs($changed->after($fresh->revision)->toRecord($this->sealKey), $onto),
							false,
						);
						$this->rulesetRead = false;
						if($written === false)
						{
							$this->log($what . ' not stored: the store did not take the record');
							$this->notStored = true;
						}
						
						return $written;
					}
				}
				$this->log($what . ' not stored: the record changed under each of ' . self::STEP_TRIES . ' tries');
				$this->notStored = true;
				
				return false;
			}
			finally
			{
				$this->store->release();
				$this->store->unlock('pull');
			}
		}
		catch(Throwable $e)
		{
			$this->log($what . ' not stored: ' . $e->getMessage());
			$this->notStored = true;
			
			return false;
		}
	}
	
	/**
	 * Browser session $who — the host's token as Facts::$who takes it —
	 * vouched for at $now: the host proved it (WordPress: a login cookie it
	 * verified, of a user who may edit posts), and only a vouched session's
	 * refusal keeps an offer (offered()). Kept in the sealed record as its
	 * sha256 for VOUCH_LIFE, at most VOUCHED_MAX sessions, the one vouched
	 * for longest ago leaving first (Ruleset::withVouch()). A session
	 * vouched for less than VOUCH_AGAIN ago, on the ruleset this request was
	 * judged by or on the record every pool shares, writes nothing. A vouch
	 * the store did not take (rewrite()'s $notStored: the record's lock held
	 * past the wait, the store refusing the write, the record changing under
	 * each try, an error) is not asked again for VOUCH_AGAIN
	 * (Store::vouchFailed(): the pool, else the request) — no lock, no file,
	 * one log line. True where the session is vouched for once the call
	 * returns; false for a token that is none, no record, a held lock, a
	 * store that does not take the write, a vouch not taken within the hour
	 * and any error — no offer then. Never throws
	 */
	public function vouch(
		string $who,
		?int $now = null,
	): bool
	{
		try
		{
			$key = self::whoKey($who);
			if($key === null)
			{
				return false;
			}
			$now??= time();
			$stored = $this->ruleset();
			// vouched for within the hour already: no lock, no file
			if($stored !== null && $stored->withVouch($key, $now) === $stored)
			{
				return true;
			}
			// a write the store did not take within the hour: not asked again (one ahead of the clock holds nothing)
			$failedAt = $this->store->vouchFailedAt($key);
			if($failedAt !== 0 && $failedAt <= $now && $now < $failedAt + Ruleset::VOUCH_AGAIN)
			{
				return false;
			}
			$held = false;
			$written = $this->rewrite(static function(Ruleset $fresh) use ($key, $now, &$held): Ruleset
			{
				$vouched = $fresh->withVouch($key, $now);
				// another pool vouched for the session within the hour
				$held = $vouched === $fresh;
				
				return $vouched;
			}, 'vouch');
			// never the pull's lock held for a moment, nor a store without a record: those are asked again on the next request
			if($written === false && $held === false && $this->notStored)
			{
				$this->store->vouchFailed($key, $now);
			}
			
			return $written || $held;
		}
		catch(Throwable $e)
		{
			$this->log('vouch failed: ' . $e->getMessage());
			
			return false;
		}
	}
	
	/**
	 * Browser session $key no longer vouched for, and every offer kept for
	 * it dropped, in one write (rewrite()): for a host whose session ended
	 * (a logout) or that it no longer holds. $key as offers() lists it: the
	 * sha256, in lowercase hex, of the session's token as Facts::$who takes
	 * it. True where the record held a vouch or an offer of it and the store
	 * took the record without them; false where it held neither, for a $key
	 * of any other shape (nothing read, no lock taken), and where it could
	 * not be written — no record, the pull's or the record's lock held, the
	 * store refusing it, an error (logged). Never throws
	 */
	public function unvouch(
		string $key,
	): bool
	{
		try
		{
			$key = self::sessionKeyOf($key);
			
			return $key !== null
				&& $this->rewrite(static fn(Ruleset $fresh): Ruleset => $fresh->withoutVouch($key), 'unvouch');
		}
		catch(Throwable $e)
		{
			$this->log('unvouch failed: ' . $e->getMessage());
			
			return false;
		}
	}
	
	/**
	 * Every offer that holds at $now (Ruleset::offerHolds()), whichever
	 * browser session it was kept for, oldest first: for a host that lets
	 * only a person who could switch the Shield off anyway confirm, and shows
	 * them every refusal of the site still open. Each row as offersFor()'s;
	 * its `key` names the session as the record keeps it, for stepBack() and
	 * dismiss() to take back. [] for none and on any error; never throws
	 *
	 * @return list<array{rule: int, at: int, key: string, method: string, path: string, query: bool, body: bool, matched: list<string>, from: ?string, ts: int, can: string, cve: string, finding: string}>
	 */
	public function offers(
		?int $now = null,
	): array
	{
		return $this->listed(null, $now);
	}
	
	/**
	 * The offers kept for one browser session — $who, the host's token as
	 * Facts::$who takes it — that hold at $now (Ruleset::offerHolds()),
	 * oldest first: for the host to show what was refused (method and path as
	 * the offer keeps them, whether it carried a query and a body, the names
	 * of the fields the rule read, the page it was sent from, when), the
	 * session's `key` as the record keeps it (a sha256 in hex: never the
	 * token), the capability the rule's trial asks for (`can`), and what the
	 * door names the rule by (`cve`, `finding`, as served: text to escape).
	 * [] for none, a token that is none, and on any error; never throws
	 *
	 * @return list<array{rule: int, at: int, key: string, method: string, path: string, query: bool, body: bool, matched: list<string>, from: ?string, ts: int, can: string, cve: string, finding: string}>
	 */
	public function offersFor(
		string $who,
		?int $now = null,
	): array
	{
		$key = self::whoKey($who);
		
		return $key === null ? [] : $this->listed($key, $now);
	}
	
	/**
	 * The offers that hold at $now as offers() and offersFor() list them:
	 * of the session $key alone, or of every session for null
	 *
	 * @return list<array{rule: int, at: int, key: string, method: string, path: string, query: bool, body: bool, matched: list<string>, from: ?string, ts: int, can: string, cve: string, finding: string}>
	 */
	protected function listed(
		?string $key,
		?int $now,
	): array
	{
		try
		{
			// the record every pool shares: the refusal may have been kept by another pool than the one the screen runs in
			$ruleset = $this->sharedRecord()[2];
			if($ruleset === null)
			{
				return [];
			}
			$now??= time();
			$listed = [];
			foreach($ruleset->offersHeld($now) as $offer)
			{
				if($key !== null && $offer['who'] !== $key)
				{
					continue;
				}
				$rule = (array)$ruleset->ruleOf($offer['rule']);
				$listed[] = ['rule' => $offer['rule'], 'at' => $offer['at'], 'key' => $offer['who'], 'method' => $offer['method'], 'path' => $offer['path'],
					'query' => $offer['query'], 'body' => $offer['body'], 'matched' => $offer['matched'], 'from' => $offer['from'], 'ts' => $offer['ts'],
					'can' => (string)(Ruleset::trialOf($rule)['can'] ?? ''), 'cve' => is_string($rule['cve'] ?? null) ? $rule['cve'] : '',
					'finding' => is_string($rule['finding'] ?? null) ? $rule['finding'] : ''];
			}
			
			return $listed;
		}
		catch(Throwable $e)
		{
			$this->log('offers not read: ' . $e->getMessage());
			
			return [];
		}
	}
	
	/**
	 * A machine's block stepped back on this site because a person the host
	 * allows confirmed an offer of it on the host's own screen — the only way
	 * a block steps back. True only where $caller, the confirming request as
	 * the host proved it, is a caller the host told, signed in by a browser
	 * session the host checked (Facts::$session true: a token or an
	 * application password confirms nothing) and holding the capability the
	 * rule's trial names (the host answers Facts::can(), and may answer by a
	 * stricter right of its own); and where an offer for rule $rule under
	 * decision $at holds in the record every pool shares
	 * (Ruleset::offerHolds(): the rule still served as a block under that
	 * decision, not past its expiry, not stepped back) — the offer of the
	 * session $key names, as offers() lists it, or without $key the one of
	 * the caller's own session (Facts::$who). The step back is then written
	 * into the sealed record and every offer of the rule dropped
	 * (rewrite()), and reported as `stepped` (reportStep()). False for
	 * anything else, a $key of any other shape, a store that does not take
	 * it, and on any error; never throws
	 */
	public function stepBack(
		int $rule,
		int $at,
		Facts $caller,
		?int $now = null,
		?string $key = null,
	): bool
	{
		try
		{
			// the offer's own key as the host hands it back, or the caller's own session's
			$key = $key === null ? ($caller->who === null ? null : self::whoKey($caller->who)) : self::sessionKeyOf($key);
			$can = Ruleset::trialOf($this->ruleset()?->ruleOf($rule))['can'] ?? null;
			if($key === null
				|| is_string($can) === false
				|| $caller->callerKnown === false
				|| $caller->authed === false
				|| $caller->session !== true
				|| $caller->can($can) !== true)
			{
				return false;
			}
			$now??= time();
			$taken = null;
			$written = $this->rewrite(
				static function(Ruleset $fresh) use ($rule, $at, $key, $can, $now, &$taken): Ruleset
				{
					$held = $fresh->ruleOf($rule);
					// the capability asked of the caller is the one the record serves under that decision
					if((Ruleset::trialOf($held)['can'] ?? null) !== $can)
					{
						return $fresh;
					}
					$steps = $fresh->withSteps([$held], $now);
					foreach($fresh->offersHeld($now) as $offer)
					{
						// a record holding STEPPED_MAX step backs takes no other
						if($offer['rule'] === $rule
							&& $offer['at'] === $at
							&& $offer['who'] === $key
							&& $steps !== $fresh)
						{
							$taken = [(array)$held, $offer];
							
							return $steps->withoutOffers(static fn(array $one): bool => $one['rule'] === $rule);
						}
					}
					
					return $fresh;
				},
				'step back',
			);
			if($written === false || $taken === null)
			{
				return false;
			}
			$this->reportStep($taken[0], $taken[1], $caller, $now);
			
			return true;
		}
		catch(Throwable $e)
		{
			$this->log('step back failed: ' . $e->getMessage());
			
			return false;
		}
	}
	
	/**
	 * The offer for rule $rule of one browser session dropped — a person
	 * dismissed it on the host's screen: the session $key names, as offers()
	 * lists it, or without $key the one whose token is $who; true where one
	 * was. Never throws
	 */
	public function dismiss(
		int $rule,
		?string $who = null,
		?string $key = null,
	): bool
	{
		try
		{
			$key = $key === null ? self::whoKey($who ?? '') : self::sessionKeyOf($key);
			
			return $key !== null
				&& $this->rewrite(
					static fn(Ruleset $fresh): Ruleset => $fresh->withoutOffers(
						static fn(array $offer): bool => $offer['rule'] === $rule
							&& $offer['who'] === $key,
					),
					'dismissal',
				);
		}
		catch(Throwable $e)
		{
			$this->log('dismissal failed: ' . $e->getMessage());
			
			return false;
		}
	}
	
	/**
	 * What an offer keeps of a browser session's token: its sha256, so the
	 * record holds no token a session could be taken over by and every one
	 * is JSON; null for a token that is none (Facts::WHO_MAX)
	 */
	protected static function whoKey(
		string $who,
	): ?string
	{
		return $who === '' || strlen($who) > Facts::WHO_MAX ? null : hash('sha256', $who);
	}
	
	/** an offer's key as offers() lists it — a sha256 in lowercase hex — or null for any other text */
	protected static function sessionKeyOf(
		string $key,
	): ?string
	{
		return preg_match('~^[0-9a-f]{64}$~D', $key) === 1 ? $key : null;
	}
	
	/**
	 * The fields a refusing rule read, as an offer keeps them — names, never
	 * a value: a match rule's `field`; a virtual patch's condition targets in
	 * their order, an `any` group's only where each of its conditions names
	 * the same one (which of them held is not known); each once, the first
	 * Ruleset::OFFER_FIELDS, cut and escaped as the offer's path
	 * (offerText())
	 *
	 * @return list<string>
	 */
	protected static function matchedOf(
		array $rule,
	): array
	{
		$names = Ruleset::isVpatch($rule) === false && is_string($rule['field'] ?? null) ? [$rule['field']] : [];
		foreach(Ruleset::isVpatch($rule) && is_array($rule['conditions'] ?? null) ? $rule['conditions'] : [] as $condition)
		{
			$group = is_array($condition) && is_array($condition[Ruleset::GROUP_ANY] ?? null) ? $condition[Ruleset::GROUP_ANY] : [$condition];
			$target = null;
			foreach($group as $at => $one)
			{
				$named = is_array($one) && is_string($one['target'] ?? null) ? $one['target'] : null;
				// a group whose conditions name different fields, or one that names none, names nothing
				if($named === null || ($at !== 0 && $named !== $target))
				{
					$target = null;
					break;
				}
				$target = $named;
			}
			if($target !== null && in_array($target, $names, true) === false)
			{
				$names[] = $target;
			}
		}
		
		return array_map(
			static fn(string $name): string => self::offerText($name, Ruleset::OFFER_NAME_MAX),
			array_slice($names, 0, Ruleset::OFFER_FIELDS),
		);
	}
	
	/**
	 * The page a refused request was sent from, as an offer keeps it: the
	 * path of its Referer — no query, no fragment, `/` for none — where the
	 * Referer is an http or https URL whose authority is the request's own
	 * Host header, ASCII case folded (no user part, the same port), cut and
	 * escaped as the offer's path (offerText()); null for no Referer,
	 * another origin's and a request that names no host. A page of the site
	 * may name any of its own paths as its Referer: what this says is the
	 * page's word, shown, never checked
	 */
	protected static function fromOf(
		Facts $sent,
	): ?string
	{
		$host = $sent->headers['host'] ?? null;
		$referer = $sent->headers['referer'] ?? null;
		if(is_string($host) === false
			|| $host === ''
			|| is_string($referer) === false
			|| preg_match('~^https?://([^/?#]*)([^?#]*)~i', $referer, $parts) !== 1
			|| strtolower($parts[1]) !== strtolower($host))
		{
			return null;
		}
		
		return self::offerText($parts[2] === '' ? '/' : $parts[2], Ruleset::OFFER_PATH_MAX);
	}
	
	/**
	 * A refused request's method or path as an offer keeps it: its first
	 * $max bytes, each byte outside printable ASCII written %XX, so every
	 * offer is JSON and shows no control or look-alike character, and `&`
	 * as %26, so no host's HTML escaping that keeps entities (`&rlm;`) shows
	 * one as the character it names
	 */
	protected static function offerText(
		string $text,
		int $max,
	): string
	{
		return (string)preg_replace_callback(
			'~[^\x20-\x7E]|&~',
			static fn(array $byte): string => sprintf('%%%02X', ord($byte[0])),
			substr($text, 0, $max),
		);
	}
	
	/**
	 * The step back stepBack() wrote, through the host's sender as the one
	 * report that says who stepped it back: `shield_observe`, the message
	 * naming the refused request's method and path as the offer keeps them,
	 * the reason and the tag `stepped`, `stepped` the decision's second,
	 * `authed` the confirming caller's, and the refused request's own method
	 * and path again in `stepped_method` and `stepped_uri` (escaped ASCII,
	 * bounded as the offer keeps them): the request the report rides on is
	 * the confirmation, whose URI is the host's own screen. Never throws
	 *
	 * @param array{rule: int, at: int, who: string, method: string, path: string, query: bool, body: bool, matched: list<string>, from: ?string, ts: int} $offer
	 */
	protected function reportStep(
		array $rule,
		array $offer,
		Facts $caller,
		int $now,
	): void
	{
		if($this->report === null)
		{
			return;
		}
		try
		{
			$stale = $this->staleness($now);
			// codesafe's Shield\Alarm reads the rule id off the message's `shield rule N ` start
			($this->report)(
				Verdict::KIND_OBSERVE,
				sprintf('shield rule %d stepped back %s %s', (int)$rule['id'], $offer['method'], $offer['path']),
				self::extraOf($rule, '', Verdict::REASON_STEPPED, $caller->authed, false, $offer['at'],
					[...($stale === [] ? [] : [Verdict::TAG_STALE]), Verdict::TAG_STEPPED], $stale)
				+ ['stepped_method' => $offer['method'], 'stepped_uri' => $offer['path']],
			);
		}
		catch(Throwable $e)
		{
			$this->log('report failed: ' . $e->getMessage());
		}
	}
	
	/**
	 * A handler the host's app matched, judged by the vpatches that name a
	 * module's handler (Ruleset::framed()) alone, its sub-requests included:
	 * a WordPress adapter hands the route its REST server matched, at the
	 * dispatch (Facts::derived() with the module's options), which no reading
	 * of the URI can miss. judge()'s vpatch rules over those rules, blocking
	 * first; no threat section, no match rule and no rate rule: they read
	 * nothing a route changes and judge() judged them on the request as sent,
	 * whose rate rules count it once. The verdict says it counted no rate
	 * rule. Fails open as judge() does
	 */
	public function routed(
		Facts $facts,
		Consent $consent,
		?int $now = null,
	): Verdict
	{
		try
		{
			if($consent->kill)
			{
				return Verdict::pass('kill');
			}
			if($consent->detect === false)
			{
				return Verdict::pass('detect off');
			}
			$ruleset = $this->ruleset();
			if($ruleset === null)
			{
				return Verdict::pass('no ruleset');
			}
			if($ruleset->usable === false)
			{
				return Verdict::pass($ruleset->isRefused() ? 'refused store' : 'unknown contract');
			}
			$now??= time();
			// a rule past its expiry is not judged, and one this site stepped back only observes
			$ruleset = $ruleset->current($now);
			// past the ceiling the blocking rules hold, each until its expiry
			if($ruleset->isStale($now, $this->ceiling))
			{
				$ruleset = $ruleset->pastCeiling($now);
			}
			$facts = $this->readable($facts);
			// what the ruleset lowers holds for every rule read from here on
			$facts->limitWith($ruleset->limits);
			$rules = array_filter(
				$ruleset->rules,
				static fn(array $rule): bool => Ruleset::framed($rule, $facts->platforms),
			);
			$held = null;
			$seen = [];
			// the first refusal of what a vpatch could not read whole: the verdict when no later vpatch matched, as
			// in decide()
			$refusal = null;
			[$subs, $unread, $failed] = self::subRequests($facts);
			foreach(self::blockingFirst($rules) as $rule)
			{
				$block = self::vpatchJudged(
					$rule,
					$facts,
					$consent,
					$subs,
					$unread,
					$failed,
					$held,
					$seen,
					$ruleset->signIn,
				);
				if($block?->reason === Verdict::REASON_UNREAD)
				{
					$refusal??= $block;
					
					continue;
				}
				if($block !== null)
				{
					return $this->offered($block, $facts, $now);
				}
			}
			if($refusal !== null)
			{
				return $this->offered($refusal, $facts, $now);
			}
			if($held !== null)
			{
				return $held->with($seen, false);
			}
			
			return $seen === [] ? Verdict::pass('no match') : $seen[0]->with(array_slice($seen, 1), false);
		}
		catch(Throwable $e)
		{
			$this->log('routed failed open: ' . $e->getMessage());
			
			return Verdict::pass('exception');
		}
	}
	
	/**
	 * The threat section's word on this request: the pseudo-rule it is judged
	 * by (id THREAT_RULE, the section's mode) when the address is listed, the
	 * request is not signed in — as the caller the host tells, else the one it
	 * stands as (Facts::known()) — and it is on no way to sign in (signsIn()),
	 * with `block`, the number of a person's block of that address, where the
	 * section names one; null otherwise
	 *
	 * @return ?array{id: int, kind: string, mode: string, block?: int}
	 */
	protected function threatened(
		Ruleset $ruleset,
		Facts $facts,
	): ?array
	{
		$threats = $ruleset->threats;
		// a caller the host cannot tell, with none it stands as, is not known to be signed in
		$caller = $facts->known();
		$address = Ruleset::canonical($facts->ip);
		if($threats === null
			|| ($caller->authed && $caller->callerKnown)
			|| isset($threats['addresses'][$address]) === false)
		{
			return null;
		}
		if(self::signsIn($threats, $facts))
		{
			return null;
		}
		$rule = ['id' => Ruleset::THREAT_RULE, 'kind' => Ruleset::KIND_THREAT, 'mode' => (string)$threats['mode']];
		
		return isset($threats['ids'][$address]) ? $rule + ['block' => $threats['ids'][$address]] : $rule;
	}
	
	/**
	 * Whether a project's own sign-in entry covers a path as sent: the entry
	 * is the path, or it is written `/folder/*` and the path lies below that
	 * folder in every reading a router or a Windows host has of it
	 * (Facts::routedPaths(): a `\` a slash there, a segment's trailing dots
	 * and blanks gone) and holds no `%` once decoded, which a server that
	 * decodes again would read anew. The folder itself is not below it, with
	 * its slash or without; `/*` names no folder and is read as a path. The
	 * Node twin's covers()
	 */
	public static function covers(
		string $entry,
		string $sent,
	): bool
	{
		// `/a/*` at least: a folder with a name
		if(strlen($entry) < 4 || str_ends_with($entry, '/*') === false)
		{
			return $entry === $sent;
		}
		if(str_contains($sent, '%'))
		{
			return false;
		}
		$folder = substr($entry, 0, -1);
		foreach(Facts::routedPaths($sent) as $path)
		{
			// the folder itself is read without its slash too, which lies outside it
			if(str_starts_with($path, $folder) === false)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * Whether a request is on its way to sign in, which a listed address may
	 * still reach: the script it runs ends in a `pass` path, or a `pass_exact`
	 * entry covers its whole path (covers()), as the server maps it (path())
	 * and as sent — an
	 * app's router reads the URI as sent, so //login and /a/../login reach
	 * another route — never with PATH_INFO behind the
	 * script, a raw `#` in the path, or a platform module routing it to a
	 * handler of its own (Platform's optional routesElsewhere(), else its
	 * frame targets: framed()); and for a
	 * `pass` naming a `.php`, the script the server says runs
	 * (Facts::serverScript()), where it says one, ends in it too. The
	 * server's word only takes a pass away: a path the URI alone does not
	 * pass never passes. Public: codesafe's vpatch drafting asks it of a
	 * stored request, so its sign-in paths are exactly the ones passed here
	 *
	 * @param array{pass?: list<string>, pass_exact?: list<string>} $threats
	 */
	public static function signsIn(
		array $threats,
		Facts $facts,
	): bool
	{
		// the script that runs: /xmlrpc.php/wp-login.php is xmlrpc.php, its PATH_INFO no pass
		$path = $facts->scriptPath();
		// PATH_INFO behind a script passes nothing: nginx without fastcgi_split_path_info runs index.php for /wp-login.php/x, and an honest sign-in
		// carries none; nor does a raw `#`, which LiteSpeed reads as part of the path and nginx as its end
		if($path !== $facts->path() || $facts->hashInPath())
		{
			return false;
		}
		$ran = $facts->serverScript();
		$passed = false;
		foreach((array)($threats['pass'] ?? []) as $pass)
		{
			$pass = (string)$pass;
			// a sign-in script the site lacks runs index.php; a pass naming no script is a route, which the front controller runs
			$passed = $passed
				|| (str_ends_with($path, $pass)
					&& ($ran === '' || preg_match('~\.php$~i', $pass) !== 1 || str_ends_with($ran, $pass)));
		}
		// a project's own sign-in route, the whole path: an app's router runs another action for /a/b/login or /login/x, and
		// routes the path as sent, decoded once with its dot segments and slash runs as they came
		$exact = (array)($threats['pass_exact'] ?? []);
		$sent = substr($facts->uri, 0, strcspn($facts->uri, '?#'));
		$whole = $sent === $facts->path();
		foreach($exact as $entry)
		{
			$passed = $passed || ($whole && is_string($entry) && self::covers($entry, $sent));
		}
		if($passed === false)
		{
			return false;
		}
		foreach($facts->platforms as $platform)
		{
			// a module written before the member says it by its frame targets
			if(method_exists($platform, 'routesElsewhere') ? $platform->routesElsewhere($facts) === true : self::framed($platform, $facts))
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * Whether a request reaches a handler of a module's own by its frame
	 * targets (Platform::targets(): each selects the handler a request
	 * reaches), any of them holding a value: how a module written before
	 * routesElsewhere() says it routes the request elsewhere
	 */
	protected static function framed(
		Platform $platform,
		Facts $facts,
	): bool
	{
		foreach($platform->targets() as $target)
		{
			if($platform->values((string)$target, $facts) !== [])
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * A rule's predicate over the request: the fragment of the first of the
	 * field's subjects (Facts::subjects()) it matches, or null; $unread says
	 * whether a subject that matched nothing was not read whole — PCRE gave
	 * up (its JIT stack, its backtrack or recursion limit), the subject was
	 * cut where the request's budget stopped (regexFind()) or the body ran
	 * past Facts::RAW_CAP: observed, never "no match", so a payload past
	 * what is read is never passed unseen, and refused for its size only
	 * where REFUSE_UNREAD names every place that cut it, the UNREAD_* bits
	 * $cut gives.
	 * A raw body's floor is its first Facts::BODY_CAP bytes (bodyRaw()). A
	 * pattern weighed at its worst, the pull side missing (weighs()), finds
	 * nothing where it could not read, unless REFUSE_UNREAD names
	 * UNREAD_UNPAIRED
	 */
	protected function matched(
		array $rule,
		Facts $facts,
		bool &$unread = false,
		int &$cut = 0,
	): ?string
	{
		$unread = false;
		$cut = 0;
		$field = (string)$rule['field'];
		$regex = ($rule['op'] ?? '') === Ruleset::OP_REGEX;
		// the subjects read whole, which a regex reads within the request's own budget: no other op tells them apart
		$whole = $regex ? $facts->wholeSubjects($field) : [];
		$floor = $field === Ruleset::FIELD_BODY && $facts->bodyRaw() ? Facts::BODY_CAP : PHP_INT_MAX;
		foreach($facts->subjects($field) as $subject)
		{
			if($regex)
			{
				// the request's budget lets a long subject be read whole; a spelling beyond the URI decoded whole spends its own
				$found = self::regexFind(
					(string)($rule['value'] ?? ''),
					($rule['ci'] ?? true) === true,
					$subject,
					false,
					$facts,
					in_array($subject, $whole, true) === false,
					$rule['weighs'] ?? null,
					null,
					null,
					$floor,
				);
				if($found['found'] !== null)
				{
					return $found['found'];
				}
				$weighs = self::unpacked(
					$rule['weighs'] ?? null,
					(string)($rule['value'] ?? ''),
					($rule['ci'] ?? true) === true,
				);
				// weighed at its worst, the pull side missing (weighs()): what such a pattern could not read is no match, unless
				// REFUSE_UNREAD names UNREAD_UNPAIRED
				$reduced = $found['unread']
					&& isset($weighs['unpaired'])
					&& (self::REFUSE_UNREAD & self::UNREAD_UNPAIRED) === 0;
				// what left it unread (REFUSE_UNREAD): PCRE's give-up, a pattern kept at the floor alone, else the floor's cut; past
				// a worst-case weighing, UNREAD_UNPAIRED beside it
				$cut|= $found['unread'] === false || $reduced ? 0 : (($found['error'] ? self::UNREAD_GIVE_UP : ($weighs['floor'] ? self::UNREAD_FLOOR : self::UNREAD_MATCH))
					| (isset($weighs['unpaired']) ? self::UNREAD_UNPAIRED : 0));
				
				continue;
			}
			$matched = self::match($rule, $subject);
			if($matched !== null)
			{
				return $matched;
			}
		}
		$cut|= $rule['field'] === Ruleset::FIELD_BODY && $facts->bodyWasCapped() ? self::UNREAD_MATCH : 0;
		// unread exactly where a place left it so
		$unread = $cut !== 0;
		
		return null;
	}
	
	/**
	 * A rate rule: its predicate, its key, one more in its window — a verdict
	 * past the limit, else null. A `user` rule on a request with no user and a
	 * store without APCu count nothing
	 */
	protected function rated(
		array $rule,
		Facts $facts,
		Consent $consent,
		int $now,
	): ?Verdict
	{
		$matched = $this->matched($rule, $facts);
		if($matched === null)
		{
			return null;
		}
		$rate = (array)$rule['rate'];
		$key = self::rateKey($rule, $facts);
		// no address or no user to count by
		if($key === '')
		{
			return null;
		}
		$window = (int)$rate['window'];
		// every key counted apart; under memory pressure its network's fold counts a key new to the window past the network's first
		$count = $this->store->rate((int)$rule['id'], $key, $window, $now, self::rateFold($rule, $facts));
		if($count === null || $count <= (int)$rate['limit'])
		{
			return null;
		}
		$blocks = Ruleset::blocks($rule['mode'] ?? '') && $consent->blocks();
		
		return new Verdict($blocks ? Verdict::BLOCK : Verdict::OBSERVE, $rule, substr($matched, 0, self::MATCHED_MAX),
			'over limit', (int)ceil($count), $window - ($now % $window));
	}
	
	/** the counter a request falls under; `route` is one counter for every request the rule matches, '' none */
	protected static function rateKey(
		array $rule,
		Facts $facts,
	): string
	{
		return match(((array)$rule['rate'])['key'])
		{
			Ruleset::RATE_KEY_IP => self::rateAddress($facts->ip),
			Ruleset::RATE_KEY_USER => $facts->user,
			default => '*',
		};
	}
	
	/**
	 * The address an ip-keyed rate rule counts, byte for byte the Node twin's
	 * (Facts.address(), then Kernel.rateAddress()): a v4 address as it is, a
	 * v6 one as its /64 — the block one subscriber is handed, where every one
	 * of 2^64 addresses is free to use, so counting them one by one counts
	 * nothing; '' for what is no address, so the rule skips the request
	 */
	public static function rateAddress(
		string $ip,
	): string
	{
		$ip = trim($ip, self::TRIM_BYTES);
		// the dual-stack `::ffff:` form is its v4 address
		if(preg_match('~^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$~iD', $ip, $mapped) === 1)
		{
			$ip = $mapped[1];
		}
		if(preg_match('~^' . self::IPV4 . '$~D', $ip) === 1)
		{
			return $ip;
		}
		if(preg_match(self::IPV6, $ip) !== 1)
		{
			return '';
		}
		// a zone id is kept whole, as Node keeps it
		$packed = str_contains($ip, '%') ? false : Ruleset::pack($ip);
		if($packed === false || strlen($packed) !== 16)
		{
			return $ip;
		}
		$words = [];
		for($at = 0; $at < 8; $at+= 2)
		{
			$words[] = sprintf('%x', ord($packed[$at]) << 8 | ord($packed[$at + 1]));
		}
		
		return implode(':', $words) . '::/64';
	}
	
	/**
	 * The network a rate key belongs to, byte for byte the Node twin's: under
	 * memory pressure a key new to its window past the network's first
	 * Store::RATE_NETWORK_KEYS in the bucket is counted on the network's fold
	 * (Store::rate()). A name's is its sender's address (rateAddress()), so
	 * names rotated from one address share one count and stop taking memory
	 * while another sender's names are counted apart; an address's is its
	 * block (foldAddress()), so the /64s rotated inside one /48 do; '' for
	 * the route's one counter and a request without an address or block,
	 * which share it
	 */
	public static function rateFold(
		array $rule,
		Facts $facts,
	): string
	{
		$address = self::rateAddress($facts->ip);
		
		return match(((array)$rule['rate'])['key'] ?? '')
		{
			Ruleset::RATE_KEY_USER => $address,
			Ruleset::RATE_KEY_IP => self::foldAddress($address),
			default => '',
		};
	}
	
	/**
	 * The block an ip-keyed rate rule's key (rateAddress()) belongs to
	 * (rateFold()), byte for byte the Node twin's: a v4 address's /24, a v6
	 * /64's /48; '' for any other key (a zone id kept whole)
	 */
	public static function foldAddress(
		string $address,
	): string
	{
		if(preg_match('~^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$~D', $address, $v4) === 1)
		{
			return $v4[1] . '.0/24';
		}
		
		return preg_match('~^([0-9a-f]{1,4}:[0-9a-f]{1,4}:[0-9a-f]{1,4}):[0-9a-f]{1,4}::/64$~D', $address, $v6) === 1 ? $v6[1] . '::/48' : '';
	}
	
	/** judge, count, report — the adapter turns block into its own 403, or a rate block into its 429 */
	public function handle(
		Facts $facts,
		Consent $consent,
		?int $now = null,
	): Verdict
	{
		return $this->settle($this->judge($facts, $consent, $now), $facts, $consent, $now);
	}
	
	/**
	 * A verdict counted and reported and the request's evidence tallied: what
	 * handle() does once judge() has spoken. For an adapter that judges a
	 * request twice (rejudge()) and settles it once, with the verdict that
	 * stands
	 */
	public function settle(
		Verdict $verdict,
		Facts $facts,
		Consent $consent,
		?int $now = null,
	): Verdict
	{
		if($verdict->isPass() === false)
		{
			$this->count($verdict, $now);
			$this->report($verdict, $facts, $now);
		}
		$this->tally($facts, $consent, $now);
		
		return $verdict;
	}
	
	/**
	 * The evidence counters of every vpatch the request reached (tallied()),
	 * under the rules judge() reads by; nothing without a store that counts.
	 * With $counted — what an earlier reading of the same request counted,
	 * rule id => outcomes — only the vpatches naming a module's handler
	 * (Ruleset::framed()) are tallied, for a handler the host's app matched
	 * (routed()), each outcome not counted already, `spared` and `unread`
	 * not for a rule it matched, and the heartbeat is not counted again: one
	 * request is one count. What was counted, by rule id; never fails the
	 * request
	 *
	 * @param ?array<int, list<string>> $counted
	 * @return array<int, list<string>>
	 */
	public function tally(
		Facts $facts,
		Consent $consent,
		?int $now = null,
		?array $counted = null,
	): array
	{
		$done = [];
		try
		{
			$now??= time();
			$ruleset = $consent->kill || $consent->detect === false || $this->store->hasApcu() === false ? null : $this->ruleset();
			if($ruleset === null || $ruleset->usable === false)
			{
				return $done;
			}
			// on the rules judge() reads: none past its expiry
			$ruleset = $ruleset->current($now);
			// past the ceiling the counting runs on what judge() holds and stops with the last rule held: the heartbeat says
			// the kernel still judges; under it a ruleset without a rule counts as any other
			if($ruleset->isStale($now, $this->ceiling))
			{
				$ruleset = $ruleset->pastCeiling($now);
				if($ruleset->rules === [])
				{
					return $done;
				}
			}
			$facts = $this->readable($facts);
			// what the ruleset lowers holds for every rule read from here on
			$facts->limitWith($ruleset->limits);
			$rules = $ruleset->rules;
			if($counted === null)
			{
				// the counting ran on this request: what codesafe weighs a vpatch's zero against
				$this->store->hit(intdiv($now, 60), self::HEARTBEAT, 'entry');
				$done[self::HEARTBEAT] = ['entry'];
			}
			else
			{
				$rules = array_values(array_filter(
					$rules,
					static fn(array $rule): bool => Ruleset::framed($rule, $facts->platforms),
				));
			}
			foreach(self::tallied($rules, $facts) as $id => $counts)
			{
				// a request an earlier reading matched is no request its rule let pass
				$counts['spared'] = $counts['spared'] && in_array('match', $counted[$id] ?? [], true) === false;
				// nor one held only on what was not read whole: the earlier match counted it
				$counts['unread'] = $counts['unread'] && in_array('match', $counted[$id] ?? [], true) === false;
				foreach($counts as $outcome => $on)
				{
					if($on && in_array($outcome, $counted[$id] ?? [], true) === false)
					{
						$this->store->hit(intdiv($now, 60), $id, $outcome);
						$done[$id][] = $outcome;
					}
				}
			}
		}
		catch(Throwable)
		{
			// a lost count never fails the request
		}
		
		return $done;
	}
	
	/**
	 * What a request did to each vpatch, whether or not it decided the
	 * verdict: rule id => entry (every selecting entry held, Ruleset::selects();
	 * never for a rule with none), match (the rule held on what it read
	 * whole, who included, answered or not), authed (a match by a caller
	 * signed in or one the host cannot tell, who may be: the caller the rule
	 * was judged as, callerOf()), spared (no match, no hold on what was not
	 * read whole, and the request or a sub-request met the entry point read
	 * whole and passed with what the rule tests in it: spared()) and unread
	 * (held only on what was not read whole, matched on nothing read) — for
	 * the rules it reached, matched, spared or held unread. A request counts
	 * once with its sub-requests (a batch's); sub-requests the kernel could
	 * not read hold what they may have reached unread (reaches()), never as
	 * an entry or a match
	 *
	 * @return array<int, array{entry: bool, match: bool, authed: bool, spared: bool, unread: bool}>
	 */
	public static function tallied(
		array $rules,
		Facts $facts,
	): array
	{
		$tally = [];
		[$subs, $unread] = self::subRequests($facts);
		$requests = [$facts, ...$subs];
		foreach($rules as $rule)
		{
			if(Ruleset::isVpatch($rule) === false)
			{
				continue;
			}
			$conditions = (array)($rule['conditions'] ?? []);
			$selecting = array_filter(
				$conditions,
				static fn(mixed $entry): bool => Ruleset::selects((array)$entry, $facts->platforms),
			);
			// what the rule tests beyond its entry point: a rule without any is never spared
			$tested = array_values(array_diff_key($conditions, $selecting));
			// a method condition reads as patched() reads it for this rule
			$handled = self::handles($rule, $facts);
			$entry = false;
			$matched = null;
			$spared = false;
			// whether the rule held a request on what was not read whole: a verdict, so nothing it let pass
			$heldUnread = false;
			foreach($requests as $request)
			{
				// the entry point first: a request that misses it cannot match
				$whole = true;
				foreach($selecting as $condition)
				{
					$met = self::held((array)$condition, $request, $handled);
					if($met === null)
					{
						continue 2;
					}
					// met only by what the kernel did not read: no request the rule is known to have passed at its entry point
					$whole = $whole && ($met['unread'] ?? false) === false;
				}
				$hit = self::patched($rule, $request);
				// held on what was not read whole: neither honest traffic at the entry point nor a match as far as anyone knows
				if($hit !== null && ($hit['unread'] ?? false))
				{
					$heldUnread = true;
					
					continue;
				}
				$entry = $entry || $selecting !== [];
				// the caller the rule was judged as says whether it was signed in
				$matched??= $hit === null ? null : self::callerOf($rule, $request);
				// asked once a request passed: one spared request or sub-request is the HTTP request's one count
				$spared = $spared
					|| ($hit === null && $whole && $tested !== [] && self::spared($rule, $tested, $request, $handled));
			}
			// held as judge() holds it, on sub-requests the kernel could not read: no match as far as anyone knows
			if($matched === null && self::reaches($rule, $facts, $unread))
			{
				$heldUnread = true;
			}
			// a request the rule matched or held anywhere in it is no request it let pass
			$spared = $spared && $matched === null && $heldUnread === false;
			// held on what was not read whole and matched on nothing read: counted apart, neither a match nor spared
			$unreadOnly = $heldUnread && $matched === null;
			$counted = $entry
				|| $matched !== null
				|| $spared
				|| $unreadOnly;
			if($counted)
			{
				$tally[(int)$rule['id']] = [
					'entry' => $entry,
					'match' => $matched !== null,
					'authed' => $matched !== null
						&& ($matched->authed || $matched->callerKnown === false),
					'spared' => $spared,
					'unread' => $unreadOnly,
				];
			}
		}
		
		return $tally;
	}
	
	/**
	 * Whether a request a vpatch let pass speaks for what it tests (tallied()):
	 * the rule is for the caller it was judged as (callerOf()) — a caller its
	 * `who` lets pass says nothing of what it does to those it is for — and
	 * every entry it tests beyond its entry point ($tested) was given a value
	 * to judge (given()). It runs no test and no host check (its who is the
	 * answer patched() had), spends none of the budgets judging reads and
	 * reads no upload's bytes, so no verdict judged after it can differ
	 *
	 * @param list<mixed> $tested
	 */
	protected static function spared(
		array $rule,
		array $tested,
		Facts $facts,
		bool $handled,
	): bool
	{
		$caller = self::callerOf($rule, $facts);
		if(self::whoAnswer((string)($rule['who'] ?? ''), $caller) === null)
		{
			return false;
		}
		$stepped = [];
		foreach($tested as $entry)
		{
			$entry = (array)$entry;
			// an entry that decodes is asked last: one not given before it ends the count without decoding
			if(self::stepped($entry))
			{
				$stepped[] = $entry;
			}
			else if(self::given($entry, $caller, $handled) === false)
			{
				return false;
			}
		}
		foreach($stepped as $entry)
		{
			if(self::given($entry, $caller, $handled) === false)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/** whether an entry has decode steps: a plain condition its own, a group any member's */
	protected static function stepped(
		array $entry,
	): bool
	{
		foreach(isset($entry[Ruleset::GROUP_ANY]) ? (array)$entry[Ruleset::GROUP_ANY] : [$entry] as $member)
		{
			if((((array)$member)['decode'] ?? []) !== [])
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether a tested entry was given something to judge (spared()): a plain
	 * condition a value that is not '', after its decode steps — the values
	 * patched() decoded, else decoded within the count's own bound
	 * (decodedCounted()) — an upload test a file that is there (uploaded()),
	 * its bytes never read; a group one member that does not select, as it
	 * names one payload in two places. A target the kernel did not read
	 * whole — a JSON body past Facts::JSON_CAP, a form past Facts::FORM_CAP,
	 * a module's target past its bounds, a value a decode step cut or the
	 * count could not decode — gives nothing
	 */
	protected static function given(
		array $entry,
		Facts $facts,
		bool $handled,
	): bool
	{
		if(isset($entry[Ruleset::GROUP_ANY]))
		{
			foreach((array)$entry[Ruleset::GROUP_ANY] as $member)
			{
				// a member that selects names where a request goes, not what it carries
				if(Ruleset::selects((array)$member, $facts->platforms) === false
					&& self::given((array)$member, $facts, $handled))
				{
					return true;
				}
			}
			
			return false;
		}
		$target = (string)($entry['target'] ?? '');
		if(str_starts_with($target, 'file-content:'))
		{
			return self::uploaded($facts, substr($target, strlen('file-content:')));
		}
		try
		{
			if((str_starts_with($target, 'json:') && $facts->jsonUnread())
				|| (self::readsForm($target) && $facts->formUnread())
				|| self::moduleUnread($target, $facts))
			{
				return false;
			}
			$steps = (array)($entry['decode'] ?? []);
			if($steps === [])
			{
				// answered once per request and target, as the Node twin does: several rules may test one field
				return $facts->kept(
					'filled:' . ($handled ? 1 : 0) . "\0" . $target,
					static fn(): bool => self::filled($target, $facts, $handled),
				);
			}
			$given = false;
			// read once per request for the count, as the Node twin does: several rules may test one field
			foreach($facts->kept(
				'given:' . ($handled ? 1 : 0) . "\0" . $target,
				static fn(): array => self::values($target, $facts, $handled),
			) as $value)
			{
				[$decoded, $cut] = self::decodedCounted($value, $steps, $facts);
				// a value a step read only part of may hold what the rest would have been judged by
				if($cut)
				{
					return false;
				}
				foreach($given ? [] : $decoded as $one)
				{
					$given = $one !== '';
					if($given)
					{
						break;
					}
				}
			}
			
			return $given;
		}
		catch(Throwable)
		{
			// a module that throws reading a target gives nothing, and costs the request none of its other counts
			return false;
		}
	}
	
	/**
	 * Whether a target holds a value that is not '' (given(), for an entry
	 * with no decode step): values() read no further than the first such
	 * value. A bag or a JSON body is walked until one, so a wildcard over a
	 * hundred thousand values costs the count one; a module's target, the
	 * path, the method and a header are read as values() hands them over
	 */
	protected static function filled(
		string $target,
		Facts $facts,
		bool $handled,
	): bool
	{
		[$prefix, $name] = explode(':', $target, 2) + [1 => ''];
		// a name with brackets a parser may have kept whole (`a[b]` one key, reached()): a miss of the nested
		// walk is read as values() reads it
		$flat = str_contains($name, '[') ? null : false;
		// a keys target's keys a parser kept whole (`a[k]` beside `a`, keys()): likewise
		$flatKeys = $name !== '' ? null : false;
		// a module reads its own targets first, as values() asks it first
		$own = match(Ruleset::targetOf($target, $facts->platforms) === null ? $prefix : '')
		{
			'query' => self::walksTo($facts->query, self::segments($name), self::filledLeaf(...)) ?: $flat,
			// the query's and the form's, then the request bag's: a value the bag shares with them is one of theirs already
			'request' => self::walksTo($facts->query, self::segments($name), self::filledLeaf(...))
				|| self::walksTo($facts->form(), self::segments($name), self::filledLeaf(...))
				|| ($facts->request !== null
					&& self::walksTo($facts->request, self::segments($name), self::filledLeaf(...)))
				?: $flat,
			'body' => self::walksTo($facts->form(), self::segments($name), self::filledLeaf(...)) ?: $flat,
			'json' => $name !== ''
				&& is_array($json = $facts->json())
				&& self::walksTo($json, explode('.', $name), self::filledLeaf(...)),
			'cookie' => self::walksTo($facts->cookies, self::segments($name), self::filledLeaf(...)) ?: $flat,
			'file' => self::walksTo($facts->files, self::segments($name), self::filledLeaf(...)) ?: $flat,
			'query-keys' => self::walksTo($facts->query, self::segments($name), self::keyed(...)) ?: $flatKeys,
			'body-keys' => self::walksTo($facts->form(), self::segments($name), self::keyed(...)) ?: $flatKeys,
			default => null,
		};
		if($own === null)
		{
			foreach(self::values($target, $facts, $handled) as $value)
			{
				if($value !== '')
				{
					return true;
				}
			}
			
			return false;
		}
		$outer = $facts->outer();
		
		// a sub-request's handler reads its batch's bags too, never the batch's JSON
		return $own || ($outer !== null && $prefix !== 'json' && self::filled($target, $outer, $handled));
	}
	
	/**
	 * Whether a node the segments reach from $node answers $found (walk()),
	 * walked until the first that does: a segment ending in `*`, or empty,
	 * takes every key with that prefix
	 *
	 * @param list<string> $segments
	 * @param Closure(mixed): bool $found
	 */
	protected static function walksTo(
		mixed $node,
		array $segments,
		Closure $found,
		int $at = 0,
	): bool
	{
		if($at === count($segments))
		{
			return $found($node);
		}
		if(is_array($node) === false)
		{
			return false;
		}
		$segment = (string)$segments[$at];
		if($segment !== '' && str_ends_with($segment, '*') === false)
		{
			return array_key_exists($segment, $node) && self::walksTo($node[$segment], $segments, $found, $at + 1);
		}
		$prefix = rtrim($segment, '*');
		foreach($node as $key => $child)
		{
			if(str_starts_with((string)$key, $prefix) && self::walksTo($child, $segments, $found, $at + 1))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** whether a node holds a scalar that reads as a value that is not '' (leaves(): true reads '1', false and null ''), looked for until the first */
	protected static function filledLeaf(
		mixed $node,
	): bool
	{
		if(is_array($node) === false)
		{
			return is_scalar($node) && (string)$node !== '';
		}
		foreach($node as $child)
		{
			if(self::filledLeaf($child))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** whether a node is an array with a key that is not '' (keys()), looked for until the first */
	protected static function keyed(
		mixed $node,
	): bool
	{
		if(is_array($node) === false)
		{
			return false;
		}
		foreach($node as $key => $child)
		{
			if((string)$key !== '')
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * The requests inside this one that reach handlers of their own, as
	 * every platform module given reads them (a WordPress batch's), the
	 * modules that could not read all of theirs, and those that threw
	 * reading them: a module's fault costs the vpatches its sub-requests may
	 * reach, which fail closed (overflows()), never the request
	 *
	 * @return array{list<Facts>, list<Platform>, list<Platform>}
	 */
	public static function subRequests(
		Facts $facts,
	): array
	{
		// read once per request: judge() and tally() share the sub-requests, and so what each of them read
		return $facts->kept('subs', static function() use ($facts): array
		{
			$subs = [];
			$unread = [];
			$failed = [];
			foreach($facts->platforms as $platform)
			{
				try
				{
					[$found, $cut] = $platform->subRequests($facts);
				}
				catch(Throwable)
				{
					[$found, $cut] = [[], true];
					$failed[] = $platform;
				}
				$subs = [...$subs, ...$found];
				if($cut)
				{
					$unread[] = $platform;
				}
			}
			// each sub-request costs the work count its fixed part, judged by every rule whatever its conditions read
			$facts->spendWork(count($subs) * Facts::WORK_SUB);
			
			return [$subs, $unread, $failed];
		});
	}
	
	/**
	 * Whether the sub-requests a module could not read run past the count the
	 * module's platform itself refuses (Platform::overflows()), so a vpatch
	 * they may reach fails closed — as it does where a module threw reading
	 * them ($failed) or asked how many there were
	 *
	 * @param list<Platform> $unread
	 * @param list<Platform> $failed
	 */
	public static function overflows(
		Facts $facts,
		array $unread,
		array $failed = [],
	): bool
	{
		if($failed !== [])
		{
			return true;
		}
		foreach($unread as $platform)
		{
			try
			{
				if($platform->overflows($facts))
				{
					return true;
				}
			}
			catch(Throwable)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether sub-requests a module could not read (subRequests()) may have
	 * reached a vpatch — its own word, the one module that knows its
	 * handlers; one that throws answering may have
	 *
	 * @param list<Platform> $unread
	 */
	public static function reaches(
		array $rule,
		Facts $facts,
		array $unread,
	): bool
	{
		foreach($unread as $platform)
		{
			try
			{
				if($platform->reaches($rule, $facts))
				{
					return true;
				}
			}
			catch(Throwable)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** each match of the request the sender is told of (reported()) through the adapter's sender as a security event; never throws */
	public function report(
		Verdict $verdict,
		Facts $facts,
		?int $now = null,
	): void
	{
		foreach(self::reported($verdict) as $one)
		{
			$this->reportOne($one, $facts, $now);
		}
	}
	
	/**
	 * The verdicts of one request that are reported: the verdict, then the
	 * other vpatches, then the other match rules, REPORTS_MAX in all — the
	 * vpatches' rows are what codesafe's promotion reads, the counters say
	 * the rest; every rate verdict after them, each behind its own once-a-
	 * window gate (reportRate()). A listed address is never reported
	 *
	 * @return list<Verdict>
	 */
	protected static function reported(
		Verdict $verdict,
	): array
	{
		$first = [];
		$vpatches = [];
		$matches = [];
		$rates = [];
		foreach([$verdict, ...$verdict->also] as $at => $one)
		{
			// a listed address is counted, never reported, wherever it stands
			if($one->isPass() || $one->rule === null || ($one->rule['kind'] ?? '') === Ruleset::KIND_THREAT)
			{
				continue;
			}
			if($one->isRate())
			{
				$rates[] = $one;
				
				continue;
			}
			// the verdict itself first, whatever its kind
			if($at === 0)
			{
				$first[] = $one;
				
				continue;
			}
			if(Ruleset::isVpatch($one->rule))
			{
				$vpatches[] = $one;
				
				continue;
			}
			$matches[] = $one;
		}
		
		return [...array_slice([...$first, ...$vpatches, ...$matches], 0, self::REPORTS_MAX), ...$rates];
	}
	
	/** one match through the adapter's sender as a security event; never throws */
	protected function reportOne(
		Verdict $verdict,
		Facts $facts,
		?int $now = null,
	): void
	{
		// a threat address is counted, never reported: the event would feed the
		// score that listed it, and the block would renew itself
		if($this->report === null || $verdict->isPass() || $verdict->rule === null
			|| ($verdict->rule['kind'] ?? '') === Ruleset::KIND_THREAT)
		{
			return;
		}
		try
		{
			$rule = $verdict->rule;
			$stale = $this->staleness($now ?? time());
			if($verdict->isRate())
			{
				$this->reportRate($verdict, $facts, $stale);
				
				return;
			}
			// a verdict on what was not read whole says so — `reason`, the tag codesafe's grid filters by — and names no match: the
			// value that pinned the handler is no payload, and an honest heavy save refused there must not read as an exploit
			$unread = $verdict->reason === Verdict::REASON_UNREAD;
			// what left it unread where the request ran past its work count: `work` beside it
			$tags = [
				...($unread ? [Verdict::REASON_UNREAD] : []),
				...($unread && $facts->workLeft() < 0 ? [Verdict::TAG_WORK] : []),
				...($stale === [] ? [] : [Verdict::TAG_STALE]),
			];
			// a verdict on what was not read whole names the body's size, which says whether it was too large to read
			$bytes = $unread ? $facts->bodyBytes() : null;
			// codesafe's Shield\Alarm reads the rule id off the message's `shield rule N ` start
			($this->report)(
				$verdict->kind(),
				sprintf('shield rule %d %s %s %s', (int)$rule['id'], $verdict->isBlock() ? 'refused' : 'observed',
					$facts->method, substr($facts->path(), 0, 200)),
				self::extraOf($rule, $unread ? '' : self::shown($rule, $verdict->matched, $facts),
				$verdict->reason, self::reportedCaller($rule, $facts)->authed, $facts->bodyWasCapped(),
				// the trial's second a rule this site stepped back observes under
				is_int($rule['stepped'] ?? null) ? $rule['stepped'] : null, $tags, $stale)
				+ ($bytes === null ? [] : ['body_bytes' => $bytes]),
			);
		}
		catch(Throwable $e)
		{
			$this->log('report failed: ' . $e->getMessage());
		}
	}
	
	/**
	 * What a report of one rule says beside its message (reportOne(),
	 * reportStep()): the rule, what it reads, its mode, what matched, why,
	 * whether its caller was signed in and the body cut, the decision a step
	 * back holds under, the tags, the staleness, a vpatch's `who`
	 *
	 * @param list<string> $tags
	 * @param array{pulled_at?: int} $stale
	 */
	protected static function extraOf(
		array $rule,
		string $matched,
		string $reason,
		bool $authed,
		bool $capped,
		?int $stepped,
		array $tags,
		array $stale,
	): array
	{
		return [
			'rule' => (int)$rule['id'],
			'finding' => is_string($rule['finding'] ?? null) ? $rule['finding'] : '',
			'cve' => is_string($rule['cve'] ?? null) ? $rule['cve'] : '',
			'origin' => is_string($rule['origin'] ?? null) ? $rule['origin'] : '',
			// a vpatch has no field or op: its conditions name what it reads, `who` whom
			'field' => Ruleset::isVpatch($rule) ? Ruleset::KIND_VPATCH : (string)$rule['field'],
			'op' => Ruleset::isVpatch($rule) ? 'conditions' : (string)$rule['op'],
			'mode' => (string)$rule['mode'],
			'matched' => $matched,
			'reason' => $reason,
			'authed' => $authed,
			'body_capped' => $capped,
		] + ($stepped === null ? [] : ['stepped' => $stepped]) + ($tags === [] ? [] : ['tags' => $tags]) + $stale
			+ (Ruleset::isVpatch($rule) ? ['who' => (string)($rule['who'] ?? '')] : []);
	}
	
	/**
	 * The caller a report says matched: whom a vpatch was judged as
	 * (callerOf()), for any other rule — and a vpatch only a sub-request
	 * matched — the caller known for the request (Facts::known())
	 */
	protected static function reportedCaller(
		array $rule,
		Facts $facts,
	): Facts
	{
		return Ruleset::isVpatch($rule) && self::patched($rule, $facts) !== null ? self::callerOf($rule, $facts) : $facts->known();
	}
	
	/**
	 * A rate verdict, ONCE per rule, key and window — the hits count every
	 * request past the limit, the event says it started. Never "refused":
	 * codesafe's alarm reads `shield rule N refused` as a match rule turning
	 * people away, and a route ceiling doing its job is not that
	 */
	protected function reportRate(
		Verdict $verdict,
		Facts $facts,
		array $stale = [],
	): void
	{
		$rule = (array)$verdict->rule;
		$rate = (array)$rule['rate'];
		$window = (int)$rate['window'];
		$key = self::rateKey($rule, $facts);
		// claimed until the window ends: the next window's first request past the limit reports again
		if($this->store->once(
			'rate:' . (int)$rule['id'] . ':' . hash('sha256', $key),
			max(1, $verdict->retryAfter),
		) === false)
		{
			return;
		}
		($this->report)(Verdict::KIND_RATE, sprintf('shield rule %d %s %s %s (%d/%d per %ds)', (int)$rule['id'],
			$verdict->isBlock() ? 'limited' : 'over-limit', $facts->method, substr($facts->path(), 0, 200),
			$verdict->count, (int)$rate['limit'], $window), [
			'rule' => (int)$rule['id'],
			'finding' => is_string($rule['finding'] ?? null) ? $rule['finding'] : '',
			'cve' => is_string($rule['cve'] ?? null) ? $rule['cve'] : '',
			'origin' => is_string($rule['origin'] ?? null) ? $rule['origin'] : '',
			'field' => (string)$rule['field'],
			'op' => (string)$rule['op'],
			'mode' => (string)$rule['mode'],
			'matched' => self::shown($rule, $verdict->matched, $facts),
			'key' => (string)$rate['key'],
			'limit' => (int)$rate['limit'],
			'window' => $window,
			'count' => $verdict->count,
			'authed' => $facts->known()->authed,
		] + ($stale === [] ? [] : ['tags' => [Verdict::TAG_STALE]] + $stale));
	}
	
	/**
	 * What a report says of a ruleset past its ceiling: `pulled_at`, the
	 * second of its last good pull — the report is tagged `stale` beside it;
	 * nothing under the ceiling
	 *
	 * @return array{pulled_at?: int}
	 */
	protected function staleness(
		int $now,
	): array
	{
		$ruleset = $this->ruleset();
		
		return $ruleset !== null && $ruleset->usable && $ruleset->isStale($now, $this->ceiling) ? ['pulled_at' => $ruleset->fetchedAt] : [];
	}
	
	/**
	 * What a report says matched: the fragment, unless a secret could be
	 * it. Whoever serves the rules chooses what a rule reads, so a report is
	 * never how a request's secrets leave the site: a vpatch reading any
	 * cookie, a header or a parameter named like a secret, or a parameter by
	 * a wildcard name shows nothing; nor does a uri rule on a request whose
	 * query holds a secret-named parameter, nor a body rule on a body that
	 * holds one or that is read only raw. A name test alone would not do:
	 * a pattern cut to `wd=` reads the password behind `pwd=` all the same.
	 * The rule matched either way — only the report says less
	 */
	public static function shown(
		array $rule,
		string $matched,
		Facts $facts,
	): string
	{
		if($matched === '')
		{
			return '';
		}
		if(Ruleset::isVpatch($rule))
		{
			foreach((array)($rule['conditions'] ?? []) as $entry)
			{
				$members = is_array($entry) && isset($entry[Ruleset::GROUP_ANY]) ? (array)$entry[Ruleset::GROUP_ANY] : [$entry];
				foreach($members as $member)
				{
					if(is_array($member) && self::secretTarget((string)($member['target'] ?? '')))
					{
						return '';
					}
				}
			}
			
			return $matched;
		}
		
		return match((string)($rule['field'] ?? ''))
		{
			Ruleset::FIELD_URI => self::holdsSecret($facts->query) ? '' : $matched,
			Ruleset::FIELD_BODY => self::bodyShown($facts) ? $matched : '',
			default => $matched,
		};
	}
	
	/** whether a target reads a secret's value: any cookie, a header or a parameter named like a secret, a parameter by a wildcard name, any module's named one */
	public static function secretTarget(
		string $target,
	): bool
	{
		$at = strpos($target, ':');
		if($at === false)
		{
			// every value of a body, a password's among them
			return $target === Ruleset::TARGET_JSON_VALUES;
		}
		$name = substr($target, $at + 1);
		
		$prefix = substr($target, 0, $at);
		
		return match($prefix)
		{
			'cookie' => true,
			'header' => self::secretName($name),
			'query', 'body', 'request', 'json', 'file' => str_contains($name, '*') || self::secretName($name),
			// a module's named target (`xmlrpc:2`) may be a password by its place alone
			default => in_array($prefix, Ruleset::TARGET_PREFIXES, true) === false,
		};
	}
	
	/** whether a name, or one segment of it (`opts[api_key]`, `account.password`), is a secret's */
	public static function secretName(
		string $name,
	): bool
	{
		foreach([$name, ...preg_split('~[\[\].]+~', $name)] as $segment)
		{
			if(preg_match(self::SECRET_NAME, trim($segment)) === 1)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** whether a parsed bag holds a secret-named field at any depth; past SECRET_DEPTH a nested array is assumed to */
	protected static function holdsSecret(
		mixed $bag,
		int $depth = 0,
	): bool
	{
		if(is_array($bag) === false)
		{
			return false;
		}
		if($depth > self::SECRET_DEPTH)
		{
			return true;
		}
		foreach($bag as $name => $value)
		{
			if((is_string($name) && self::secretName($name)) || self::holdsSecret($value, $depth + 1))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** whether a body rule's fragment may be shown: a form or a JSON document without a secret-named field, never a body read only raw */
	protected static function bodyShown(
		Facts $facts,
	): bool
	{
		$form = $facts->form();
		if($form !== [])
		{
			return self::holdsSecret($form) === false;
		}
		$json = $facts->json();
		
		return is_array($json) && self::holdsSecret($json) === false;
	}
	
	/**
	 * the uncapped per-rule counter for this minute, of the verdict's rule
	 * and of every rule beside it; a listed address a person blocked is
	 * counted under its block's number too (Ruleset::THREAT_ID_MIN), with
	 * the same outcome
	 */
	public function count(
		Verdict $verdict,
		?int $now = null,
	): void
	{
		if($verdict->isPass() || $verdict->rule === null)
		{
			return;
		}
		try
		{
			$minute = intdiv($now ?? time(), 60);
			foreach([$verdict, ...$verdict->also] as $one)
			{
				$this->store->hit($minute, (int)$one->rule['id'], $one->outcome);
				if(($one->rule['kind'] ?? null) === Ruleset::KIND_THREAT && isset($one->rule['block']))
				{
					$this->store->hit($minute, (int)$one->rule['block'], $one->outcome);
				}
			}
		}
		catch(Throwable)
		{
			// a lost count never fails the request
		}
	}
	
	/**
	 * A codesafe answer said the project's ruleset version (the ingest
	 * answers' `shield`): when the stored ruleset's version is known and
	 * differs, the next pull is forced — no network here, the host's tick
	 * pulls. Nothing stored, a version never said, or a malformed one compare
	 * nothing. True when it forced
	 */
	public function nudge(
		string $version,
	): bool
	{
		try
		{
			$current = $this->ruleset();
			if(Ruleset::isVersion($version) === false || $current === null
				|| $current->version === '' || $current->version === $version)
			{
				return false;
			}
			$this->store->forcePull();
			
			return true;
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/**
	 * The conditional GET, on the host's tick: off under kill or without
	 * detect (no network); skipped inside the interval unless forced — never
	 * while no usable ruleset is held since a pull failed: that one waits
	 * RETRY alone — and within RETRY of a pull that failed unless forced by
	 * the caller ($force); locked when another request of the pool is
	 * pulling, or when the record's lock was held past the wait or its file
	 * refused the answer, kept in this pool's APCu alone (the next pull waits
	 * RETRY, as after a failure); fresh (200, stored),
	 * unchanged (304, the ceiling renewed), refused (a contract this kernel
	 * does not know, or the door's 401 for this key — stored unusable, so
	 * every rule lifts and the door is not hammered), failed (anything else,
	 * a store that took the answer nowhere among it, and a store that could
	 * keep none, which is never asked to — the cache is left alone, the next
	 * pull waits RETRY), and failed without the pull side (paired()), the
	 * door not asked and no later pull held off
	 */
	public function pull(
		Consent $consent,
		?int $now = null,
		bool $force = false,
	): string
	{
		if($consent->active() === false)
		{
			return self::PULL_OFF;
		}
		$now??= time();
		try
		{
			[$record, $current] = $this->storedRecord();
			// a record that is not this kernel's: the door is asked for the whole ruleset now (no If-None-Match), and a sealed
			// unusable record fetched now takes its place, so while the door is down RETRY and the lock apply as to no record at
			// all — one request a minute and one log line, not one per tick
			$refused = $current === null && is_array($record);
			if($refused)
			{
				$this->log('stored ruleset refused (seal, contract or modules not this kernel\'s): pulling whole');
				$standIn = Ruleset::refused($now, $this->platformNames());
				$current = $standIn;
				// held elsewhere: the pull goes on, and its own write takes the stand-in's place
				$this->stored(static fn(?Ruleset $latest, int $revision): Ruleset => $standIn->after($revision), null);
			}
			// a record another kernel version wrote, held to this kernel's checks on every read (rulesetOf()): written back as this kernel
			// keeps it, once, whatever the door answers, so no later request checks it again; what the checks left out is said, and the
			// next pull tells the door (HEADER_DROPPED). Never without the pull side, whose checks it did not pass (paired())
			if($refused === false
				&& $current !== null
				&& $current->usable
				&& ($record['weighing'] ?? null) !== self::WEIGHING
				&& $this->store->keeps()
				&& self::paired())
			{
				$left = array_values(array_diff(
					$current->dropped,
					is_array($record['dropped'] ?? null) ? $record['dropped'] : [],
				));
				if($left !== [])
				{
					$this->log('stored ruleset of another kernel version: rule ' . implode(', ', $left) . ' left out by this kernel\'s checks');
				}
				// no answer of the door's: a pull the host forced (Store::forcePull()) stays owed past the write, which satisfies it
				$forced = $this->store->pullForced();
				$this->stored(
					static fn(?Ruleset $latest, int $revision): Ruleset => ($latest ?? $current)->after($revision),
					$current,
				);
				if($forced)
				{
					$this->store->forcePull();
				}
			}
			$inInterval = $force === false
				&& $refused === false
				&& $current !== null
				&& $this->store->pullForced() === false
				&& $current->fetchedAt + $this->interval > $now;
			// every page's case, decided before the failed pull's mark is read: a usable record is never waiting
			if($inInterval && $current->usable)
			{
				return self::PULL_SKIPPED;
			}
			$failedAt = $this->store->pullFailedAt();
			// no usable ruleset since a pull failed (the stand-in for a refused record, fetched now): asked again after RETRY, as with no record
			// at all, never only after the interval
			$waiting = $current !== null && $current->usable === false && $failedAt !== 0 && $failedAt <= $now;
			if($inInterval && $waiting === false)
			{
				return self::PULL_SKIPPED;
			}
			// a pull that failed less than RETRY ago holds this one off, forced by a request or not; a failure that lies ahead (the clock
			// set back) holds nothing
			if($force === false && $failedAt !== 0 && $failedAt <= $now && $now < $failedAt + self::RETRY)
			{
				return self::PULL_SKIPPED;
			}
			// the pull side missing, unreadable or of another build (paired()): the door is not asked, as nothing here could check its
			// answer, and the ruleset kept judges. Said once per RETRY, by the mark a failed pull leaves — its second negated, so no pull
			// waits on it — else by this process: the next request after both files are in place pulls
			if(self::paired() === false)
			{
				$mark = $this->store->pullFailedAt();
				$said = $mark < 0 ? -$mark : self::$unpairedSaid;
				if($said === null || $now < $said || $now >= $said + self::RETRY)
				{
					self::$unpairedSaid = $now;
					$this->store->pullFailed(-$now);
					$this->unpaired($record, $current);
				}
				
				return self::PULL_FAILED;
			}
			// an answer no later request could read (no APCu, a file that cannot be written): the door is not asked for it, on any request
			if($this->store->keeps() === false)
			{
				$this->store->pullFailed($now);
				// where not even the hold-off is kept (no APCu, no folder to write in) nothing tells a later request it was said: this
				// process says it once per RETRY, so a long-lived worker is quiet, and under PHP-FPM, whose statics end with each request, each
				// request says it
				$said = self::$unkeptSaid[$this->store->file] ?? null;
				if($said === null || $now < $said || $now >= $said + self::RETRY)
				{
					self::$unkeptSaid[$this->store->file] = $now;
					$this->log('pull not asked: the store cannot keep its answer (no APCu, and its file or folder cannot be written)');
				}
				
				return self::PULL_FAILED;
			}
			if($this->store->lock('pull') === false)
			{
				return self::PULL_LOCKED;
			}
			try
			{
				$pulled = $this->fetch($current, $now);
			}
			finally
			{
				$this->store->unlock('pull');
			}
			// a pull whose write the record's lock held off is asked again after RETRY too, never on the next request's tick
			$this->store->pullFailed($pulled === self::PULL_FAILED || $pulled === self::PULL_LOCKED ? $now : 0);
			// the door answered: where it connected is where a held request's question goes, which must never wait for a resolver
			if($pulled === self::PULL_FRESH || $pulled === self::PULL_UNCHANGED)
			{
				$this->learn();
			}
			
			return $pulled;
		}
		catch(Throwable $e)
		{
			$this->log('pull failed: ' . $e->getMessage());
			$this->store->pullFailed($now);
			
			return self::PULL_FAILED;
		}
	}
	
	/**
	 * The ids of the rules whose pattern this host runs cut, past what a
	 * request reads of a long value: a regex PCRE does not run in a line
	 * here (linearHere(): one with a quantifier that is not lean and, under
	 * the JIT, one the JIT runs as slowly as its interpreter) — a match
	 * rule's value, or a vpatch's regex or not_regex condition's, in a group
	 * too, weighed as the pull stored it (unpacked()). A pattern that cannot
	 * be weighed names nothing
	 *
	 * @param list<array<string, mixed>> $rules
	 * @return list<int>
	 */
	public static function cutRules(
		array $rules,
		?bool $jit = null,
	): array
	{
		$cut = static function(mixed $entry) use ($jit): bool
		{
			try
			{
				return is_array($entry)
					&& is_string($entry['value'] ?? null)
					&& self::linearHere(
						self::unpacked($entry['weighs'] ?? null, $entry['value'], ($entry['ci'] ?? true) === true),
						$jit,
					) === false;
			}
			catch(Throwable)
			{
				return false;
			}
		};
		$ids = [];
		foreach($rules as $rule)
		{
			$entries = ($rule['op'] ?? null) === Ruleset::OP_REGEX ? [$rule] : [];
			foreach(is_array($rule['conditions'] ?? null) ? $rule['conditions'] : [] as $entry)
			{
				// a group's members, or the condition itself
				foreach(is_array($entry[Ruleset::GROUP_ANY] ?? null) ? $entry[Ruleset::GROUP_ANY] : [$entry] as $condition)
				{
					if(in_array($condition['test'] ?? null, ['regex', 'not_regex'], true))
					{
						$entries[] = $condition;
					}
				}
			}
			if(array_filter($entries, $cut) !== [])
			{
				$ids[] = (int)$rule['id'];
			}
		}
		
		return $ids;
	}
	
	protected function fetch(
		?Ruleset $current,
		int $now,
	): string
	{
		// both names of the key header: an instance older than the rename to
		// codesafe reads only X-Console-Key
		$platforms = implode(',', [self::PLATFORM_CORE, ...$this->platformWords()]);
		$headers = ['X-Codesafe-Key: ' . $this->key, 'X-Console-Key: ' . $this->key, 'Accept: application/json',
			self::HEADER_KINDS . ': ' . $this->kinds(), self::HEADER_PLATFORMS . ': ' . $platforms];
		// what the last pull left out, so the door knows the site does not hold it
		if($current !== null && $current->dropped !== [])
		{
			$headers[] = self::HEADER_DROPPED . ': ' . implode(',', $current->dropped);
		}
		// the rules this host runs cut, so codesafe says so on each
		$cut = $current === null ? [] : self::cutRules($current->rules);
		if($cut !== [])
		{
			$headers[] = self::HEADER_CUT . ': ' . implode(',', array_slice($cut, 0, Ruleset::DROPPED_MAX));
		}
		$server = self::serverName();
		if($server !== '')
		{
			$headers[] = self::HEADER_SERVER . ': ' . $server;
		}
		// the digest as the ETag: an unchanged ruleset answers 304
		if($current !== null && $current->digest !== '')
		{
			$headers[] = 'If-None-Match: "' . $current->digest . '"';
		}
		$response = ($this->http ?? Closure::fromCallable([$this, 'transport']))(
			$this->url . self::DOOR,
			$headers,
			$this->timeoutMs,
		);
		$address = $response['address'] ?? null;
		$this->connected = is_string($address) ? $address : null;
		$status = (int)($response['status'] ?? 0);
		// never the stand-in for a refused record: no If-None-Match went out for it, so a 304 is no answer to this pull
		if($status === 304 && $current !== null && $current->isRefused() === false)
		{
			// only a record that read back sealed is renewed, and it is sealed again
			$renewed = $current->withFetchedAt($now, self::header($response, self::HEADER_VERSION));
			
			return $this->stored(
				static fn(?Ruleset $latest, int $revision): Ruleset => $renewed->carrying($latest, $now)->after(
					$revision,
				),
				$current,
			)
				?? self::PULL_UNCHANGED;
		}
		// codesafe refusing this key (rotated, its project switched off or deleted) over the connection the site trusts, not a
		// site cut off: every rule lifts, as on a contract this kernel does not know, and the interval applies
		if($status === 401 && self::refusesKey($response))
		{
			$this->log('pull answered 401: the door refuses this key, every rule lifted until it answers');
			$refused = Ruleset::refused($now, $this->platformNames());
			
			return $this->stored(
				static fn(?Ruleset $latest, int $revision): Ruleset => $refused->after($revision),
				$current,
			) ?? self::PULL_REFUSED;
		}
		if($status !== 200)
		{
			$this->log('pull answered ' . $status);
			
			return self::PULL_FAILED;
		}
		// far past what RULES_MAX, VPATCHES_MAX and THREATS_MAX hold: a larger answer is no door's, and is never decoded
		if(strlen((string)($response['body'] ?? '')) > self::BODY_MAX)
		{
			$this->log('pull answered more than ' . self::BODY_MAX . ' bytes');
			
			return self::PULL_FAILED;
		}
		$payload = json_decode((string)($response['body'] ?? ''), true);
		if(is_array($payload) === false)
		{
			$this->log('pull answered no JSON');
			
			return self::PULL_FAILED;
		}
		$ruleset = Pull::fromPayload($payload, $now, self::header($response, 'X-Shield-Sha256'),
			self::header($response, self::HEADER_VERSION), $this->platforms);
		// stored even when unusable, so an unknown contract is not fetched again on every tick; with the step backs, offers and vouches of
		// the record before it that still hold: the same machine decision served again to block
		$unstored = $this->stored(
			static fn(?Ruleset $latest, int $revision): Ruleset => $ruleset->carrying($latest, $now)->after($revision),
			$current,
		);
		if($unstored !== null)
		{
			return $unstored;
		}
		if($ruleset->dropped !== [])
		{
			$this->log('pull kept ' . count($ruleset->rules) . ' rules and left out rule ' . implode(', ', $ruleset->dropped) . ': past the '
				. Ruleset::RULES_MAX . ' match and rate rules, the ' . Ruleset::ADDRESS_RULES_MAX
				. ' rules on one address or the '
				. Ruleset::VPATCHES_MAX . ' vpatches a kernel keeps, or refused by its own checks');
		}
		if($ruleset->usable === false)
		{
			$this->log('pull refused: contract ' . json_encode($payload['contract'] ?? null) . ' dialect ' . json_encode($payload['dialect'] ?? null));
			
			return self::PULL_REFUSED;
		}
		
		return self::PULL_FRESH;
	}
	
	/**
	 * A pull's record written under the record's lock (Store::hold()):
	 * $build makes it from the record every pool shares as it stands now —
	 * a step back, an offer or a vouch written since $current was read is in
	 * it, $current where it does not read back — and the revision that
	 * record carries, which the write goes one past. Null once stored; else
	 * what the pull answers, logged, and the next pull waits RETRY:
	 * PULL_LOCKED where another process holds the lock past the wait, or the
	 * file refused the record (Store::fileRefused()) and this pool's APCu
	 * holds it alone — the file's write owed past RETRY; PULL_FAILED where
	 * the store took it nowhere
	 *
	 * @param Closure(?Ruleset, int): Ruleset $build
	 */
	protected function stored(
		Closure $build,
		?Ruleset $current,
	): ?string
	{
		if($this->store->hold() === false)
		{
			$this->log('pull not stored: the record is locked');
			$this->kept($build, $current);
			
			return self::PULL_LOCKED;
		}
		try
		{
			[, $shared, $latest] = $this->sharedRecord();
			$written = $this->store->write($build($latest ?? $current, Ruleset::revisionOf($shared ?? []))->toRecord(
				$this->sealKey,
			));
			// the next ruleset() call reads the new record
			$this->rulesetRead = false;
			if($this->store->fileRefused() === false)
			{
				return null;
			}
			if($written)
			{
				// the pool judges by its APCu copy; the file is written past RETRY, as where the lock held the write off
				$this->log('pull kept in this pool\'s APCu alone: the store\'s file did not take it');
				$this->store->forcePull(true);
				
				return self::PULL_LOCKED;
			}
			$this->log('pull not stored: the store did not take the record');
			
			return self::PULL_FAILED;
		}
		finally
		{
			$this->store->release();
		}
	}
	
	/**
	 * A pull's record kept in this pool's APCu alone (Store::keep()), built
	 * as stored() builds it from the record read without the lock, where
	 * another process holds the lock past the wait: the rules pulled judge
	 * in this pool until a pull stores them, as after a failed file write,
	 * and the next pull past RETRY is owed (Store::forcePull()). Never
	 * throws: the record as stored stands then
	 *
	 * @param Closure(?Ruleset, int): Ruleset $build
	 */
	protected function kept(
		Closure $build,
		?Ruleset $current,
	): void
	{
		try
		{
			[, $shared, $latest] = $this->sharedRecord();
			$this->store->keep($build($latest ?? $current, Ruleset::revisionOf($shared ?? []))->toRecord(
				$this->sealKey,
			));
			// the write is still owed: the next pull past RETRY runs, however fresh the kept record
			$this->store->forcePull(true);
			$this->rulesetRead = false;
		}
		catch(Throwable)
		{
			// nothing kept
		}
	}
	
	/**
	 * $record as written onto $onto: where $onto is another kernel
	 * version's and the pull side is missing (paired()), under $onto's
	 * weighing still — its rules were neither held to this kernel's checks
	 * nor weighed by it, which the next pull with both files in place does
	 * (rulesetOf(), pull())
	 */
	protected function weighedAs(
		array $record,
		mixed $onto,
	): array
	{
		$weighing = is_array($onto) ? ($onto['weighing'] ?? null) : null;
		if($weighing === self::WEIGHING || self::paired())
		{
			return $record;
		}
		// a record from before the field names none
		unset($record['weighing'], $record['seal']);
		if($weighing !== null)
		{
			$record['weighing'] = $weighing;
		}
		$record['seal'] = Ruleset::seal($record, $this->sealKey);
		
		return $record;
	}
	
	/**
	 * Whether a record is one this kernel reads (Ruleset::fromRecord()):
	 * sealed under its key, of its contract, dialect and modules — what a
	 * file must be to take the place of the copy APCu holds (Store::read()),
	 * so a damaged file or another kernel version's never displaces it
	 */
	protected function sealed(
		array $record,
	): bool
	{
		return Ruleset::fromRecord($record, $this->sealKey, $this->platformNames()) !== null;
	}
	
	/**
	 * The ruleset a stored record holds as this kernel reads it
	 * (Ruleset::fromRecord()); one another kernel version wrote — its gate
	 * and weighing named otherwise (WEIGHING) — held to this kernel's checks
	 * again (Ruleset::regated()), so a pattern this kernel's gate refuses
	 * never runs from a record it did not pull; written back as this kernel
	 * keeps it at the next tick (pull())
	 */
	protected function rulesetOf(
		mixed $record,
	): ?Ruleset
	{
		$ruleset = Ruleset::fromRecord($record, $this->sealKey, $this->platformNames());
		
		return $ruleset !== null && ($record['weighing'] ?? null) !== self::WEIGHING ? $ruleset->regated($this->platforms) : $ruleset;
	}
	
	/**
	 * The record this pool judges by and its ruleset: the store's copy
	 * (Store::read()), else, where it is a copy this kernel refuses (another
	 * app's array under the APCu key, a damaged entry, a file read midway
	 * through a write), the file's that the seal holds, put back into APCu
	 * — a refused copy never turns the Shield off, nor has a pull write a
	 * stand-in over a sealed file. The seal is asked of each read only here,
	 * where the first was refused
	 *
	 * @return array{?array, ?Ruleset}
	 */
	protected function storedRecord(): array
	{
		$record = $this->store->read($this->sealed(...));
		$ruleset = $this->rulesetOf($record);
		if($ruleset === null && is_array($record))
		{
			$file = $this->store->fromFile($this->sealed(...));
			$read = $this->rulesetOf($file);
			if($read !== null)
			{
				$this->store->prime($file);
				
				return [$file, $read];
			}
		}
		
		return [$record, $ruleset];
	}
	
	/**
	 * Whether a 401 is the door's own refusal of the key — its JSON, `success`
	 * false — and no page a proxy or an HTTP login in front of the instance
	 * answers, which is a failed pull
	 */
	protected static function refusesKey(
		array $response,
	): bool
	{
		$body = (string)($response['body'] ?? '');
		// a door's refusal is a few bytes; anything longer is no door's, and is never decoded
		$payload = strlen($body) > 4096 ? null : json_decode($body, true);
		
		return is_array($payload) && ($payload['success'] ?? null) === false;
	}
	
	/** one header of the transport's answer, any case; '' when absent */
	protected static function header(
		array $response,
		string $name,
	): string
	{
		foreach((array)($response['headers'] ?? []) as $key => $value)
		{
			if(strtolower((string)$key) === strtolower($name) && is_string($value))
			{
				return trim($value);
			}
		}
		
		return '';
	}
	
	/**
	 * A ruleset's rules with those whose mode blocks first, each part in its
	 * own order
	 *
	 * @param list<array<string, mixed>> $rules
	 * @return list<array<string, mixed>>
	 */
	protected static function blockingFirst(
		array $rules,
	): array
	{
		// within each, a vpatch that walks a wildcard (a `*` target or decode path, an empty `[]`) after those that name their
		// values: its walk never spends what a named value is read with. The pull marked it (`walks`, Pull::weighed()), so no
		// request reads a rule's conditions to order it
		$ranked = [[], [], [], []];
		foreach($rules as $rule)
		{
			$ranked[(Ruleset::blocks($rule['mode'] ?? '') ? 0 : 2) + (($rule['walks'] ?? false) === true ? 1 : 0)][] = $rule;
		}
		
		return array_merge(...$ranked);
	}
	
	/**
	 * whether a vpatch reads a wildcard: a target or a decode step naming `*`, a bracket left empty (`a[]`), or
	 * every value of a JSON body
	 */
	public static function walksWildcard(
		array $rule,
	): bool
	{
		foreach(is_array($rule['conditions'] ?? null) ? $rule['conditions'] : [] as $entry)
		{
			foreach(is_array($entry[Ruleset::GROUP_ANY] ?? null) ? $entry[Ruleset::GROUP_ANY] : [$entry] as $member)
			{
				$steps = is_array($member['decode'] ?? null) ? $member['decode'] : [];
				foreach([$member['target'] ?? '', ...$steps] as $name)
				{
					$every = $name === Ruleset::TARGET_JSON_VALUES;
					if(is_string($name) && (str_contains($name, '*') || str_contains($name, '[]') || $every))
					{
						return true;
					}
				}
			}
		}
		
		return false;
	}
	
	/**
	 * A vpatch over the request: the value that passed (a parameter's, else
	 * the frame's) and whether all of it was answered — `who` and any nonce
	 * test — or null when it does not hold. A request that is not signed in
	 * lacks every capability; a signed-in one asks Facts::can(). A condition
	 * over what the kernel did not read whole — a JSON body past
	 * Facts::JSON_CAP, a form it parsed itself past Facts::FORM_CAP, an
	 * upload past what Facts::FILE_BUDGET left, a value a regex could not
	 * run over, a decode step's values past Ruleset::DECODED_MAX or a
	 * module's own bound — is answered as holding once an entry that held
	 * answered pins the handler (pins()), or a module's frame entry the
	 * kernel could not read does — an XML-RPC call past Facts::RAW_CAP is
	 * still xmlrpc.php's: the app reads it whole, and padding must not turn
	 * a block into an observe; `unread` says the answer rests on that. An
	 * entry that throws is unread and pins nothing, so a module's fault costs
	 * the rule judged, never the request; a form whose input threw on the
	 * host holds unread whatever pins the handler (`threw`): no cut the
	 * visitor's size made, it is observed `unread`, never refused. Where
	 * REFUSE_UNREAD names every place that left a condition unread (the
	 * UNREAD_* bits condition() gives as `cut`), it refuses wherever, and
	 * UNREAD_THROWN refuses a thrown form at the pinned handler. It is
	 * judged as the caller its code runs as (callerOf()). A rule's answer is
	 * kept for the request: tally() reads what judge() read
	 *
	 * @return ?array{matched: string, resolved: bool, unread: bool, threw: bool}
	 */
	public static function patched(
		array $rule,
		Facts $facts,
	): ?array
	{
		return self::keptFor(
			'patched',
			$rule,
			$facts,
			static fn(): ?array => self::patchedNow($rule, self::callerOf($rule, $facts)),
		);
	}
	
	/**
	 * What $compute answers for a vpatch, kept for the request under its id
	 * beside what the rule reads (its `who` and conditions): asked again of
	 * the same rule, compared as it stands — the same arrays at once, no
	 * rule encoded — it answers what was kept; a rule served again under the
	 * id with other conditions is another rule, computed again; one without
	 * an id is computed every time
	 */
	protected static function keptFor(
		string $kind,
		array $rule,
		Facts $facts,
		Closure $compute,
	): mixed
	{
		$id = $rule['id'] ?? null;
		if(is_int($id) === false)
		{
			return $compute();
		}
		return $facts->keptAs($kind . ':' . $id, [$rule['who'] ?? '', $rule['conditions'] ?? []], $compute);
	}
	
	/**
	 * The request as the caller a vpatch is judged as. The caller the host
	 * tells (Facts' authed, can, nonce) where the request stands as no other
	 * (Facts::stood()) or the rule's code waits for the app to sign its
	 * caller in (behindSignIn()). Else the caller the request stands as where
	 * the host cannot tell one; else whichever of the two the rule is for,
	 * the told one first and an answer before none: the rule holds when it
	 * holds for either, since code outside a handler runs as the standing
	 * caller and the handler as the told one, and a request the told caller
	 * matched keeps that answer. Kept for the request, as patched() is: its
	 * tally and its report ask again
	 */
	public static function callerOf(
		array $rule,
		Facts $facts,
	): Facts
	{
		$stood = $facts->stood();
		if($stood === $facts)
		{
			return $facts;
		}
		
		return self::keptFor('caller', $rule, $facts, static fn(): Facts => self::callerNow($rule, $facts, $stood));
	}
	
	/** callerOf(), computed for a request that stands as another caller ($stood) */
	protected static function callerNow(
		array $rule,
		Facts $facts,
		Facts $stood,
	): Facts
	{
		$who = (string)($rule['who'] ?? '');
		$told = $facts->callerKnown ? self::whoAnswer($who, $facts) : null;
		$standing = self::whoAnswer($who, $stood);
		// two known callers the rule answers alike leave the told one, whatever the rule's code: no group is read for it
		if(($facts->callerKnown && $told === $standing) || self::behindSignIn($rule, $facts))
		{
			return $facts;
		}
		if($facts->callerKnown === false)
		{
			return $stood;
		}
		
		return match(true)
		{
			$told === true => $facts,
			$standing === true => $stood,
			$standing === false && $told === null => $stood,
			default => $facts,
		};
	}
	
	/**
	 * Whether a vpatch's code waits for the app to sign its caller in: a
	 * handler the app runs as the caller it settles, which a module names
	 * (Platform's optional behindSignIn(): WordPress's REST and XML-RPC
	 * handlers). No module saying so is a no; one that throws answering is a
	 * yes: the caller the host tells, who waits where it cannot tell one
	 */
	public static function behindSignIn(
		array $rule,
		Facts $facts,
	): bool
	{
		foreach($facts->platforms as $platform)
		{
			try
			{
				if(method_exists($platform, 'behindSignIn') && $platform->behindSignIn($rule, $facts) === true)
				{
					return true;
				}
			}
			catch(Throwable)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * What a vpatch's `who` answers for this caller: true for one it is for,
	 * false where the host cannot say (a caller it cannot tell, a capability
	 * it cannot answer), null for one it is not for
	 */
	protected static function whoAnswer(
		string $who,
		Facts $facts,
	): ?bool
	{
		// whom the patch is for waits on the host: the match holds unanswered
		if($facts->callerKnown === false)
		{
			return $who === Ruleset::WHO_ANYONE;
		}
		if($who === Ruleset::WHO_ANONYMOUS && $facts->authed)
		{
			return null;
		}
		if(str_starts_with($who, Ruleset::WHO_LACKS) && $facts->authed)
		{
			$can = $facts->can(substr($who, strlen(Ruleset::WHO_LACKS)));
			
			// the user has the capability: the patch is not for them; null: the host cannot say, so the match stays unanswered
			return $can === true ? null : $can === false;
		}
		
		return true;
	}
	
	/**
	 * Whether a vpatch names a handler whose method its app decides — a
	 * module's frame target (Ruleset::framed()), or the URL that reaches one
	 * as a module reads it (Platform's optional namesHandler(): WordPress's
	 * REST route by a path under its prefix or a rest_route parameter). Its
	 * `method` then reads the methods the app runs the request as alone; a
	 * rule naming none patches code that runs with the method sent too, an
	 * init hook whatever the REST override says (values()). A module without
	 * the member, or one that throws, is taken to name one
	 */
	public static function namesHandler(
		array $rule,
		Facts $facts,
	): bool
	{
		if(Ruleset::framed($rule, $facts->platforms))
		{
			return true;
		}
		foreach($facts->platforms as $platform)
		{
			try
			{
				if(method_exists($platform, 'namesHandler') === false
					|| $platform->namesHandler($rule, $facts) === true)
				{
					return true;
				}
			}
			catch(Throwable)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * namesHandler(), asked only of a rule with a method condition: the one
	 * target whose values it changes (values()), so any other rule reads
	 * alike either way and no request asks the modules for it
	 */
	protected static function handles(
		array $rule,
		Facts $facts,
	): bool
	{
		foreach((array)($rule['conditions'] ?? []) as $entry)
		{
			if(self::readsMethod((array)$entry))
			{
				return self::namesHandler($rule, $facts);
			}
		}
		
		return true;
	}
	
	/** whether an entry, a plain condition or a group, has a condition on the method */
	protected static function readsMethod(
		array $entry,
	): bool
	{
		foreach(isset($entry[Ruleset::GROUP_ANY]) ? (array)$entry[Ruleset::GROUP_ANY] : [$entry] as $member)
		{
			if((((array)$member)['target'] ?? '') === 'method')
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * patched(), computed
	 *
	 * @return ?array{matched: string, resolved: bool, unread: bool, threw: bool}
	 */
	protected static function patchedNow(
		array $rule,
		Facts $facts,
	): ?array
	{
		$resolved = self::whoAnswer((string)($rule['who'] ?? ''), $facts);
		if($resolved === null)
		{
			return null;
		}
		$matched = '';
		$framed = '';
		// whether an entry the kernel read pins the handler, and whether a condition it could not read whole waits on that
		$pinned = false;
		$unread = false;
		// an entry the host's input threw on: unread, and no pin answers it
		$threw = false;
		// the UNREAD_* bits the unread entries need to refuse where nothing pins the handler (REFUSE_UNREAD)
		$needs = 0;
		// an upload's contents are read last, once every cheaper condition held
		$entries = [];
		$uploads = [];
		foreach((array)($rule['conditions'] ?? []) as $entry)
		{
			if(self::readsUpload($entry))
			{
				$uploads[] = $entry;
				
				continue;
			}
			$entries[] = $entry;
		}
		// whether the rule names a handler whose method the app decides, which says what its method condition reads (values()):
		// the modules are asked once an entry on the method is judged, so a request that misses an entry before it asks none
		$handled = null;
		foreach($uploads === [] ? $entries : [...$entries, ...$uploads] as $entry)
		{
			if($handled === null && self::readsMethod((array)$entry))
			{
				$handled = self::namesHandler($rule, $facts);
			}
			try
			{
				$hit = self::held((array)$entry, $facts, $handled ?? true);
			}
			catch(Throwable)
			{
				// a module or a test that throws costs this entry alone: unread, and it pins nothing
				$hit = ['matched' => '', 'resolved' => false, 'unread' => true, 'frame' => false, 'cut' => self::UNREAD_UNPINNED | self::UNREAD_THROWN];
			}
			if($hit === null)
			{
				return null;
			}
			if($hit['unread'] ?? false)
			{
				$unread = true;
				$threw = $threw || ($hit['threw'] ?? false);
				$needs|= $hit['cut'] ?? self::UNREAD_UNPINNED;
			}
			else
			{
				$resolved = $resolved && $hit['resolved'];
			}
			// a module's frame it could not read still names the handler family (an XML-RPC call is xmlrpc.php's whatever it holds)
			$pinned = $pinned
				|| (($hit['resolved'] || (($hit['unread'] ?? false) && $hit['frame']))
					&& self::pins((array)$entry, $facts->platforms));
			// a method, path or route value only stands in when no parameter's value matched
			if($hit['frame'])
			{
				$framed = $framed === '' ? $hit['matched'] : $framed;
			}
			else if($matched === '')
			{
				$matched = $hit['matched'];
			}
		}
		
		// what was not read refuses on the handler an entry pins, a form whose input threw only where REFUSE_UNREAD says so, and
		// anywhere where REFUSE_UNREAD names every place that left it unread
		$pinnedRefuses = $pinned && ($threw === false || (self::REFUSE_UNREAD & self::UNREAD_THROWN) !== 0);
		$answered = $unread === false || $pinnedRefuses || ($needs & ~self::refusing($facts)) === 0;
		
		return ['matched' => $matched !== '' ? $matched : $framed, 'resolved' => $resolved && $answered, 'unread' => $unread, 'threw' => $threw];
	}
	
	/**
	 * Whether an entry pins the handler a request reaches: it selects
	 * (Ruleset::selects()) and none of its members reads the method, which
	 * every handler shares. A json: member pins only where the body was
	 * read, as patched() asks of an entry that held answered
	 *
	 * @param list<Platform> $platforms
	 */
	protected static function pins(
		array $entry,
		array $platforms,
	): bool
	{
		if(Ruleset::selects($entry, $platforms) === false)
		{
			return false;
		}
		foreach(isset($entry[Ruleset::GROUP_ANY]) ? (array)$entry[Ruleset::GROUP_ANY] : [$entry] as $member)
		{
			if((((array)$member)['target'] ?? '') === 'method')
			{
				return false;
			}
		}
		
		return true;
	}
	
	/** whether a platform module names the handler a request reached and every method it runs as (its optional decidesMethods(): a dispatch) */
	protected static function decidesMethods(
		Facts $facts,
	): bool
	{
		foreach($facts->platforms as $platform)
		{
			if(method_exists($platform, 'decidesMethods') && $platform->decidesMethods($facts) === true)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** whether an entry reads an upload's contents — a plain condition: a group never holds one (Pull::entryWellFormed) */
	protected static function readsUpload(
		mixed $entry,
	): bool
	{
		return str_starts_with((string)(((array)$entry)['target'] ?? ''), 'file-content:');
	}
	
	/**
	 * One entry: a plain condition, or a group — its first member that holds
	 * answered, else its first that holds unanswered (a body or a decode step
	 * the kernel could not read; no member waits on the host, a nonce test
	 * never being in one), a frame member's before any other, as an unread
	 * frame still names the handler — with `frame` saying whether the
	 * holding target is a frame target. $handled: whether the entry's rule
	 * names a handler whose method the app decides (namesHandler())
	 *
	 * @return ?array{matched: string, resolved: bool, frame: bool}
	 */
	public static function held(
		array $entry,
		Facts $facts,
		bool $handled = true,
	): ?array
	{
		$members = isset($entry[Ruleset::GROUP_ANY]) ? (array)$entry[Ruleset::GROUP_ANY] : [$entry];
		$pending = null;
		foreach($members as $member)
		{
			$hit = self::condition((array)$member, $facts, $handled);
			if($hit !== null)
			{
				$hit['frame'] = Ruleset::isFrame((string)($member['target'] ?? ''), $facts->platforms);
				// an unread branch never answers for one that holds answered; of the unread, a frame names the handler (patchedNow())
				if($hit['resolved'])
				{
					return $hit;
				}
				if($pending === null || ($hit['frame'] && $pending['frame'] === false))
				{
					$pending = $hit;
				}
			}
		}
		
		return $pending;
	}
	
	/**
	 * One condition: the value that passed it and whether it was answered, or
	 * null when none passes. Any value of a target with several (an array, a
	 * wildcard, the keys) is enough; an absent one never holds — but a nonce
	 * that is not there is an invalid one, and a present one needs the host,
	 * and an upload the host cannot read holds unanswered where no value
	 * passes; what the kernel did not read whole — a JSON body past the cap,
	 * a form it parsed itself past Facts::FORM_CAP, an upload past what
	 * Facts::FILE_BUDGET left, any value a regex could not run over, a decode
	 * step's values past DECODED_MAX or a module's own bound — holds the
	 * condition unanswered where no value read passes and says so
	 * (`unread`), for patched() to answer. One over the request's uploads is
	 * answered once, whichever rule asks it. $handled: whether the
	 * condition's rule names a handler whose method the app decides
	 * (namesHandler())
	 *
	 * @return ?array{matched: string, resolved: bool, unread?: true, threw?: true, cut?: int}
	 */
	public static function condition(
		array $condition,
		Facts $facts,
		bool $handled = true,
	): ?array
	{
		if(str_starts_with((string)$condition['target'], 'file-content:') === false)
		{
			return self::conditionNow($condition, $facts, $handled);
		}
		$names = implode(',', array_map(static fn(Platform $platform): string => $platform->name(), $facts->platforms));
		
		// read and paid for once: three vpatches asking it at one handler spend the upload budget once
		return $facts->keptShared(
			'upload:' . hash('xxh3', $names . "\0" . serialize($condition)),
			static fn(): ?array => self::conditionNow($condition, $facts),
		);
	}
	
	/**
	 * condition(), computed
	 *
	 * @return ?array{matched: string, resolved: bool, unread?: true, threw?: true, cut?: int}
	 */
	protected static function conditionNow(
		array $condition,
		Facts $facts,
		bool $handled = true,
	): ?array
	{
		$target = (string)$condition['target'];
		// a host that routes a path without case reaches the handler a path condition names in any case
		if($target === 'path' && $facts->caseless)
		{
			$condition['ci'] = true;
		}
		// what the kernel did not read — a JSON body past Facts::JSON_CAP, a module's target past its bounds (WordPress's
		// XML-RPC call), the decode steps' values past the request's budget (Facts::DECODED_BUDGET) or a step's own bound, a
		// form's pairs past Facts::FORM_CAP — may hold what no value read did: the condition holds unanswered and says so, for
		// patched() to answer on the handler an entry pins
		// `cut`: the UNREAD_* bits it needs to refuse where nothing pins the handler
		$cut = ['matched' => '', 'resolved' => false, 'unread' => true, 'cut' => self::UNREAD_UNPINNED];
		// before exists and nonce_invalid: an unread body is neither absent nor missing its nonce
		if((str_starts_with($target, 'json:') && $facts->jsonUnread()) || self::moduleUnread($target, $facts))
		{
			return $cut;
		}
		$formCut = self::readsForm($target) && $facts->formUnread();
		// an input that threw is no cut the visitor's size made: it holds unread whatever entry pins the handler (patchedNow())
		$formHeld = $formCut && $facts->formThrew() ? [...$cut, 'cut' => self::UNREAD_UNPINNED | self::UNREAD_THROWN, 'threw' => true] : $cut;
		$test = (string)$condition['test'];
		$upload = str_starts_with($target, 'file-content:') ? substr($target, strlen('file-content:')) : null;
		if($upload !== null && $test === 'exists')
		{
			// an upload is there whether or not it is read: its bytes are never needed
			return self::uploaded($facts, $upload) ? ['matched' => '', 'resolved' => true] : null;
		}
		// unreadable: an upload the host could not read — the host's failure, never a cap; $fileCut: one past the upload budget;
		// $over: a regex test's uploads past what its weight reads whose bytes it may hold on, read on below
		$over = $upload !== null && $test === 'regex' ? [] : null;
		[$values, $unreadable, $fileCut] = match(true)
		{
			$upload !== null => self::contents(
				$facts,
				$upload,
				Facts::fileWeight($test, self::patternOf($condition), ($condition['ci'] ?? true) === true,
					$condition['weighs'] ?? null),
				self::holdsOn($test, $condition),
				$over,
			),
			// the folder's index the server runs is no reading a `not_` test turns: GET / stays the home page to `not_in ["/"]`
			$target === 'path' => [self::pathValues($facts, str_starts_with($test, 'not_') === false), false, false],
			default => [self::values($target, $facts, $handled), false, false],
		};
		// past the work count (Facts::WORK_BUDGET) this and every later condition hold unread, as a cut leaves them
		if($facts->spendWork(self::workOf($test, $values, $upload !== null, $target, $facts)) === false)
		{
			return $cut;
		}
		if($test === 'exists')
		{
			return $values === [] ? ($formCut ? $formHeld : null) : ['matched' => $values[0], 'resolved' => true];
		}
		if($test === 'nonce_invalid')
		{
			// no nonce sent is an invalid one, unless the form or the upload it would be in was cut
			if($values === [])
			{
				return $formCut ? $formHeld : ($fileCut ? [...$cut, 'cut' => self::UNREAD_UPLOAD] : ['matched' => '', 'resolved' => true]);
			}
			$resolved = true;
			foreach($values as $value)
			{
				$valid = $facts->nonceValid((string)$condition['value'], $value);
				// one valid nonce and the condition fails
				if($valid === true)
				{
					return null;
				}
				// null: the host cannot say
				$resolved = $resolved && $valid === false;
			}
			
			return ['matched' => $values[0], 'resolved' => $resolved];
		}
		$steps = (array)($condition['decode'] ?? []);
		// an upload past what Facts::FILE_BUDGET left may hold what no value read did; the UNREAD_* bits of what left it unread
		$short = $fileCut ? self::UNREAD_UPLOAD : 0;
		if($test === 'unsafe_html')
		{
			// the first value the filter changes; a value it cannot judge keeps the match unanswered
			$pending = null;
			foreach($values as $value)
			{
				[$decodedValues, $partly] = $steps === [] ? [[$value], false] : self::decodedOnce($value, $steps, $facts);
				$short|= $partly ? self::UNREAD_UNPINNED : 0;
				// with the budget spent no value after a cut one is judged: the condition ends as its walk would
				if($partly && $facts->remaining() === 0)
				{
					return [...$cut, 'cut' => $short];
				}
				foreach($decodedValues as $decoded)
				{
					// the host's filter costs a decoded value the budget its weight: what a step built is the request's to bound
					if($steps !== [] && $facts->spend(Facts::HOST_TEST_WEIGHT) === false)
					{
						return [...$cut, 'cut' => $short | self::UNREAD_UNPINNED];
					}
					$unsafe = $facts->htmlUnsafe($decoded);
					if($unsafe === true)
					{
						return ['matched' => $decoded, 'resolved' => true];
					}
					$pending??= $unsafe === null ? $decoded : null;
				}
			}
			// what a step left unread, or an upload past the budget, may hold
			if($short !== 0)
			{
				return [...$cut, 'cut' => $short];
			}
			
			// an upload the host could not read is a value the filter could not judge
			return $pending === null && $unreadable === false ? ($formCut ? $formHeld : null) : ['matched' => $pending ?? '', 'resolved' => false];
		}
		// asked once a condition, never once a value: a regex test's pattern, what the pull weighed it at and the engine here; the
		// host only `offsite` reads
		$regex = $test === 'regex' || $test === 'not_regex';
		$pattern = $regex && is_string($condition['value'] ?? null) ? $condition['value'] : '';
		$ci = ($condition['ci'] ?? true) === true;
		$weighs = $regex ? self::unpacked($condition['weighs'] ?? null, $pattern, $ci) : null;
		// weighed at its worst, the pull side missing (weighs()): what such a pattern could not read refuses nothing, the condition
		// does not hold, unless REFUSE_UNREAD names UNREAD_UNPAIRED; then it holds unread, UNREAD_UNPAIRED beside its other bits
		$unpaired = isset($weighs['unpaired']) ? self::UNREAD_UNPAIRED : 0;
		$reduced = $unpaired !== 0 && (self::REFUSE_UNREAD & self::UNREAD_UNPAIRED) === 0;
		$jit = $regex ? Facts::jit() : null;
		// a path reading beyond the URI decoded whole reads a long value within a regex budget of its own (Facts::spendRegex()):
		// a regex test alone reads it
		$first = $regex && $target === 'path' ? $facts->cutPaths() : null;
		$host = in_array($test, self::OWN_HOST_TESTS, true) ? $facts->host() : '';
		foreach($values as $value)
		{
			if($steps === [])
			{
				$decodedValues = [$value];
			}
			else
			{
				[$decodedValues, $partly] = self::decodedOnce($value, $steps, $facts);
				$short|= $partly ? self::UNREAD_UNPINNED : 0;
				// with the budget spent no value after a cut one is tested (Facts::spend()) and the rest add no bit
				// the cut lacks: it ends as its walk would, and a later rule with these steps reads one value, not all
				if($partly && $facts->remaining() === 0)
				{
					return $reduced ? null : [...$cut, 'cut' => $short | $unpaired];
				}
				// a literal test reads the values a step built at once: the first that passes, false for none, null to read them one by one
				$at = $regex ? null : self::joinedRead($test, $decodedValues, $condition, $facts);
				if($at !== null)
				{
					if($at !== false)
					{
						return ['matched' => $decodedValues[$at], 'resolved' => true];
					}
					continue;
				}
			}
			foreach($decodedValues as $decoded)
			{
				// a decoded value tested costs the budget one: what a step built is the request's to bound
				if($steps !== [] && $facts->spend() === false)
				{
					return $reduced ? null : [...$cut, 'cut' => $short | self::UNREAD_UNPINNED | $unpaired];
				}
				if($regex)
				{
					// an upload's regex runs over all of it, which its weight keeps short; a value the pattern could not answer for
					// leaves the condition unread
					$found = self::regexFind(
						$pattern,
						$ci,
						$decoded,
						$upload !== null,
						$facts,
						$first !== null && in_array($value, $first, true) === false,
						null,
						$weighs,
						$jit,
					);
					$passed = $found['unread'] ? null : ($test === 'regex' ? $found['found'] !== null : $found['found'] === null);
					// what left it unread: PCRE's give-up, a pattern kept at the floor alone, else the floor's cut
					$short|= $found['unread'] === false ? 0 : ($found['error'] ? self::UNREAD_GIVE_UP : ($weighs['floor'] ? self::UNREAD_FLOOR : self::UNREAD_UNPINNED));
				}
				else
				{
					$passed = self::passesOnce($test, $decoded, $condition, $host, $facts);
				}
				if($passed === true)
				{
					return ['matched' => $decoded, 'resolved' => true];
				}
				// a pattern PCRE gave up on (its JIT stack, its backtrack or recursion limit) answered neither yes nor no, whatever it read:
				// `(ab)+c` does on 16 KiB of `ab` under the JIT; so did one that read only the first KiB of a value without the JIT
				$short|= $passed === null && $regex === false ? self::UNREAD_UNPINNED : 0;
			}
		}
		// an upload past what its weight reads is read as a long value is, from a pool of its own (Facts::readUpload()), once a
		// request under one pattern, kept by its path: what that pool cannot read, or PCRE gives up on, stays cut
		foreach($over ?? [] as [$uploaded, $bytes])
		{
			$found = $facts->keptShared(
				'readUpload:' . ($ci ? 'i' : 'c') . ':' . strlen($uploaded) . ':' . $uploaded . ':' . $pattern,
				static fn(): array => $facts->readUpload(
					static fn(): array => self::regexRead(
						$pattern,
						$ci,
						$bytes,
						false,
						$facts,
						false,
						null,
						$weighs,
						$jit,
						Facts::REGEX_SUBJECT_CAP,
					),
				),
			);
			if($found['unread'])
			{
				$short|= self::UNREAD_UPLOAD;
			}
			elseif($found['found'] !== null)
			{
				return ['matched' => $bytes, 'resolved' => true];
			}
		}
		// what a step left unread, an upload past the budget or a value past a pattern's reach may hold
		if($short !== 0)
		{
			return $reduced ? null : [...$cut, 'cut' => $short | $unpaired];
		}
		
		// an upload the host could not read may hold what no value read did
		return $unreadable ? ['matched' => '', 'resolved' => false] : ($formCut ? $formHeld : null);
	}
	
	/**
	 * What a condition handed its values costs the work count
	 * (Facts::WORK_BUDGET): one, and each value one more; a test other than a
	 * regex's or `exists` one more for every Facts::WORK_BYTES of a value it
	 * reads. A regex's bytes are the regex budgets'. An upload's condition
	 * costs one: its bytes are the upload budgets', and which of its files
	 * a test's weight hands it differs between PHP and Node. The bytes of
	 * Facts::WORK_KEPT_MIN values or more are summed once a request for a
	 * target's values, whichever rule reads them, and charged to each; fewer
	 * are summed where they are asked
	 *
	 * @param list<string> $values
	 */
	protected static function workOf(
		string $test,
		array $values,
		bool $upload,
		string $target,
		Facts $facts,
	): int
	{
		if($upload)
		{
			return 1;
		}
		$count = count($values);
		$work = 1 + $count;
		if(in_array($test, ['regex', 'not_regex', 'exists'], true))
		{
			return $work;
		}
		if($count < Facts::WORK_KEPT_MIN)
		{
			return $work + self::workBytes($values);
		}
		
		// kept beside the very list summed: another list under the target (a `not_` path test's) is summed again
		return $work + $facts->keptAs('work:' . $target, $values, static fn(): int => self::workBytes($values));
	}
	
	/**
	 * The work count's bytes of a list of values (workOf()): one for every
	 * Facts::WORK_BYTES of each
	 *
	 * @param list<string> $values
	 */
	protected static function workBytes(
		array $values,
	): int
	{
		$bytes = 0;
		foreach($values as $value)
		{
			$bytes+= intdiv(strlen($value) + Facts::WORK_BYTES - 1, Facts::WORK_BYTES);
		}
		
		return $bytes;
	}
	
	/** whether a target reads the form: `body:`, `body-keys:`, and `request:`, which reads it beside the query */
	protected static function readsForm(
		string $target,
	): bool
	{
		return str_starts_with($target, 'body:')
			|| str_starts_with($target, 'body-keys:')
			|| str_starts_with($target, 'request:');
	}
	
	/**
	 * Whether the module that reads a target did not read it whole for this
	 * request: its optional unread(), which a module without bounds of its
	 * own does not have
	 */
	protected static function moduleUnread(
		string $target,
		Facts $facts,
	): bool
	{
		$platform = Ruleset::targetOf($target, $facts->platforms);
		
		return $platform !== null && method_exists($platform, 'unread') && $platform->unread($target, $facts) === true;
	}
	
	/** a regex test's pattern, what Facts::fileWeight() weighs it by; null for any other test */
	protected static function patternOf(
		array $condition,
	): ?string
	{
		$test = (string)($condition['test'] ?? '');
		
		return ($test === 'regex' || $test === 'not_regex') && is_string($condition['value'] ?? null) ? $condition['value'] : null;
	}
	
	/**
	 * A target's values over the request; over a sub-request (a batch's) its
	 * own, then its batch's: the handler reads the superglobals too, which
	 * stay the batch's — never the batch's JSON, which is the batch itself,
	 * and an upload's bytes contents() reads both of. A module's target is
	 * the module's to read, and none for a target no module given names.
	 * The path's are every reading a server may run (Facts::paths()) with
	 * its script, the folder's index the server says runs for a folder
	 * (ranScript()), then the path decoded whole as an app reads it
	 * (Facts::wholePaths()). The method's are the methods the app may run
	 * the request as (Facts::appMethods()) and, for a rule that names no
	 * handler whose method the app decides ($handled false:
	 * namesHandler()), the method sent too; GET beside a HEAD, whose GET
	 * handler the app runs (Express, Laravel, Symfony, WordPress's REST
	 * server, a plain script)
	 *
	 * @return list<string>
	 */
	public static function values(
		string $target,
		Facts $facts,
		bool $handled = true,
	): array
	{
		if($target === 'method')
		{
			// the methods the app may run the request as: WordPress's REST override, where a module reads one, and the method sent where either may run
			$methods = $facts->appMethods();
			// code outside such a handler (an init hook) runs before the override is read, with the method sent
			$methods = $handled ? $methods : array_values(array_unique([...$methods, strtoupper($facts->method)]));
			
			// a HEAD request runs the GET handler where the app has no HEAD one, so a rule naming GET reaches it; at a dispatch the module
			// names the methods the handler runs as
			return in_array('HEAD', $methods, true) && self::decidesMethods($facts) === false ? array_values(array_unique([...$methods, 'GET'])) : $methods;
		}
		if($target === 'path')
		{
			return self::pathValues($facts, true);
		}
		if($target === Ruleset::TARGET_JSON_VALUES)
		{
			// walked once a request, whichever rules name it
			return $facts->kept('jsonValues', static fn(): array => self::jsonValues($facts));
		}
		$platform = Ruleset::targetOf($target, $facts->platforms);
		if($platform !== null)
		{
			// read once per request: WordPress's routes are read off every spelling of the URI, for each rule that names one
			return $facts->kept(
				'values:' . $platform->name() . "\0" . $target,
				static fn(): array => $platform->values($target, $facts),
			);
		}
		[$prefix, $name] = explode(':', $target, 2) + [1 => ''];
		// Facts::$headers is keyed by lowercase name
		$header = strtolower($name);
		
		$values = match($prefix)
		{
			// read once per request: every rule over a form of thousands of fields asks for the same values
			'query', 'request', 'body' => $facts->kept('own:' . $target, static fn(): array => match($prefix)
			{
				'query' => self::pick($facts->query, $name),
				'request' => self::requested($facts, $name),
				default => self::pick($facts->form(), $name),
			}),
			'json' => self::jsonPicked($facts, $name),
			'cookie' => self::pick($facts->cookies, $name),
			'header' => isset($facts->headers[$header]) ? [(string)$facts->headers[$header]] : [],
			'file' => self::pick($facts->files, $name),
			'file-content' => self::contents($facts, $name)[0],
			'query-keys' => self::keys($facts->query, $name),
			'body-keys' => self::keys($facts->form(), $name),
			default => [],
		};
		$outer = $facts->outer();
		if($outer === null || in_array($prefix, ['json', 'file-content'], true))
		{
			return $values;
		}
		
		return [...$values, ...self::values($target, $outer)];
	}
	
	/**
	 * The path target's values (values()): every reading a server may run
	 * (Facts::paths()) with its script, then the path decoded whole as an app
	 * reads it (Facts::wholePaths()). For a test that is no `not_` one
	 * ($server) also the folder's index the server says runs (ranScript())
	 * and each reading as a router or a Windows host runs it
	 * (Facts::routedPaths()): none of those turns a `not_` test, so `/x/`
	 * stays `/x/` to `not_suffix /`, while the request's own readings still
	 * turn it; and where a reading holds a Windows short name (`WP-CON~1`)
	 * the script the server says runs, by its long names
	 * (Facts::serverScriptOf())
	 *
	 * @return list<string>
	 */
	protected static function pathValues(
		Facts $facts,
		bool $server,
	): array
	{
		// read once per request: each path condition of each rule asks again
		return $facts->kept($server ? 'pathValues:server' : 'pathValues', static function() use ($facts, $server): array
		{
			// a script reached with PATH_INFO behind it is that script too; every reading a server may run counts, path() first, each
			// as a router or a Windows host runs it too (Facts::routedPaths())
			$paths = [];
			foreach($facts->paths() as $read)
			{
				foreach($server ? Facts::routedPaths($read) : [$read] as $path)
				{
					$paths[] = $path;
					$paths[] = Facts::scriptOf($path);
				}
			}
			$ran = $server ? self::ranScript($facts) : '';
			// IIS runs /wp-content/x.php for /WP-CON~1/x.php: the file the server names, resolved to its long names
			$long = $server && preg_grep(Facts::SHORT_NAME, $facts->paths()) !== [] ? $facts->serverScript() : '';
			
			// a payload in the path is read in the spelling PHP hands the app too
			return array_values(array_unique(
				[...$paths, ...($ran === '' ? [] : [$ran]), ...($long === '' ? [] : [$long]), ...$facts->wholePaths()],
			));
		});
	}
	
	/**
	 * The script the server says runs (Facts::serverScript()) where no
	 * reading of the path names it, else '': a folder's own index, where a
	 * reading is the script's folder, or ends in it behind a prefix the
	 * server strips (a multisite's /site2); and a script the server found
	 * by its name without the `.php`, where a reading is that name or lies
	 * below it (Apache's MultiViews runs /xmlrpc.php for /xmlrpc and for
	 * /xmlrpc/x). A reading below the folder is a
	 * route its front controller runs, as is a `.php` the site lacks, which
	 * the rewrite hands to index.php: a pretty URL — /hello-world/, a REST
	 * route ending in `.php`, /blog/x/blog/ under a /blog/ install — names
	 * no file, and a rule on the front controller's path never meets every
	 * route
	 */
	protected static function ranScript(
		Facts $facts,
	): string
	{
		$ran = $facts->serverScript();
		// the folder the script sits in, with its trailing slash
		$folder = substr($ran, 0, (int)strrpos($ran, '/') + 1);
		// the script without its `.php`: serverScriptOf() names none without one
		$name = substr($ran, 0, -strlen('.php'));
		foreach($ran === '' ? [] : $facts->paths() as $path)
		{
			if($path === $folder
				|| (str_ends_with($path, $folder) && str_starts_with($path, $folder) === false)
				|| $path === $name
				|| str_starts_with($path, $name . '/'))
			{
				return $ran;
			}
		}
		
		return '';
	}
	
	/**
	 * A request: target's own values: the query's and the form's, then what
	 * the host's request bag (Facts::$request) holds beside them — PHP's
	 * $_REQUEST takes the cookies in where request_order leaves them in, a
	 * cookie overriding the query's value there. A union, never the bag
	 * alone: WordPress rebuilds $_REQUEST from the query and the form after
	 * plugins_loaded, and its handlers read that one
	 *
	 * @return list<string>
	 */
	protected static function requested(
		Facts $facts,
		string $name,
	): array
	{
		$sent = [...self::pick($facts->query, $name), ...self::pick($facts->form(), $name)];
		if($facts->request === null)
		{
			return $sent;
		}
		
		return [...$sent, ...array_values(array_diff(self::pick($facts->request, $name), $sent))];
	}
	
	/**
	 * An upload field's contents (Facts::fileContent()) as a test of this
	 * weight reads them within Facts::FILE_BUDGET, each costing its size
	 * times the weight, Facts::FILE_TEST_MIN at least; whether the host
	 * could not read one; and whether one was past what the budget left —
	 * unless $holds, read over it once as a literal test costs, finds
	 * nothing the test could hold on (scanned()). Where $over is given, an
	 * upload whose bytes that read found the test could hold on is added to
	 * it with its path instead of cut, for the value machinery to read from
	 * a pool of its own (Facts::readUpload()). A failed upload, with no temp
	 * path, never reached the app and is not there. A batch's sub-request
	 * has none of its own: its handler reads its batch's, through the
	 * batch's own reads
	 *
	 * @param ?Closure(string): bool $holds
	 * @param ?list<array{string, string}> $over
	 * @return array{list<string>, bool, bool}
	 */
	public static function contents(
		Facts $facts,
		string $name,
		int $weight = 1,
		?Closure $holds = null,
		?array &$over = null,
	): array
	{
		$contents = [];
		$unread = false;
		$cut = false;
		foreach(self::pick($facts->uploads, $name) as $path)
		{
			if($path === '')
			{
				continue;
			}
			// past what the budget left for the least test: not even opened
			if(Facts::FILE_TEST_MIN > $facts->fileRemaining($path))
			{
				$cut = true;
				
				continue;
			}
			// asked for no more than this test may still read: a longer upload answers its length and stays on disk
			$content = $facts->fileContent($path, intdiv($facts->fileRemaining($path), $weight));
			$unread = $unread || $content === null;
			// checked before it is spent: an upload cut leaves the budget to a smaller one after it
			if(is_string($content) && $facts->spendFile(max(strlen($content) * $weight, Facts::FILE_TEST_MIN), $path))
			{
				$contents[] = $content;
			}
			// past what its weight reads: cut, unless its bytes tell the test cannot hold on it, or they are read on ($over)
			elseif($content !== null)
			{
				$whole = self::scanned($facts, $path, $content, $holds, $over === null);
				if($over !== null && is_string($whole))
				{
					$over[] = [$path, $whole];
				}
				elseif($whole !== false)
				{
					$cut = true;
				}
			}
		}
		$outer = $facts->outer();
		if($outer === null)
		{
			return [$contents, $unread, $cut];
		}
		// read once per request, however many sub-requests reach the rule
		[$outers, $outerUnread, $outerCut] = self::contents($outer, $name, $weight, $holds, $over);
		
		return [[...$contents, ...$outers], $unread || $outerUnread, $cut || $outerCut];
	}
	
	/**
	 * An upload past what its test's weight reads, read whole within what
	 * the budget left and charged as a literal test reads it: false where it
	 * holds nothing the test could hold on ($holds false) — it has no match
	 * then; its bytes where it may; null where they were not read — a test
	 * that cannot tell from the bytes ($holds null), an upload past what the
	 * budget left — and it stays cut. Where its bytes are not read on
	 * ($cutOnly), its head is read first (Facts::fileHead(), FILE_TEST_MIN
	 * bytes, charged as the least test): one the test could hold on keeps
	 * it cut, the rest never read
	 *
	 * @param ?Closure(string): bool $holds
	 */
	protected static function scanned(
		Facts $facts,
		string $path,
		string|int $content,
		?Closure $holds,
		bool $cutOnly = false,
	): string|false|null
	{
		if($holds === null)
		{
			return null;
		}
		if($cutOnly && is_int($content))
		{
			$head = $facts->fileHead($path, Facts::FILE_TEST_MIN);
			// a head shorter than asked is all of the upload: read whole below, as one no reader read a head of
			if(is_string($head) && strlen($head) === Facts::FILE_TEST_MIN && $holds($head))
			{
				$facts->spendFile(Facts::FILE_TEST_MIN, $path);
				
				return null;
			}
		}
		// the length a heavier test was refused: asked again for all the budget left
		$whole = is_int($content) ? $facts->fileContent($path, $facts->fileRemaining($path)) : $content;
		if(is_string($whole) === false || $facts->spendFile(max(strlen($whole), Facts::FILE_TEST_MIN), $path) === false)
		{
			return null;
		}
		
		return $holds($whole) ? $whole : false;
	}
	
	/**
	 * What tells from an upload's bytes whether a test could hold on it
	 * (scanned()): `has_markup` needs one of `<`, `=`, `:` or `&` (a
	 * character reference decodes to the others), a regex a byte of every
	 * set it needs (RegexGate::needs()) and one of its runs whole
	 * (RegexGate::literals()); null where the bytes cannot tell — any other
	 * test, a not_regex, a condition that decodes the upload first
	 *
	 * @return ?Closure(string): bool
	 */
	protected static function holdsOn(
		string $test,
		array $condition,
	): ?Closure
	{
		$value = $condition['value'] ?? null;
		if((array)($condition['decode'] ?? []) !== [] || ($test === 'regex' && is_string($value) === false))
		{
			return null;
		}
		if($test === 'has_markup')
		{
			return static fn(string $bytes): bool => strcspn($bytes, '<=:&') < strlen($bytes);
		}
		if($test !== 'regex')
		{
			return null;
		}
		$stored = $condition['weighs'] ?? null;
		$ci = ($condition['ci'] ?? true) === true;
		
		return static function(string $bytes) use ($stored, $value, $ci): bool
		{
			$weighs = self::unpacked($stored, $value, $ci);
			$scanned = 0;
			
			return ($weighs['needs'] === [] || self::lacks($bytes, $weighs['needs'], $scanned) === false)
				&& (($weighs['literals'] ?? []) === []
					|| self::lacksLiterals($bytes, $weighs['literals'], $scanned) === false);
		};
	}
	
	/** whether an upload field holds an upload with a temp path, its own or the batch's a sub-request came in */
	protected static function uploaded(
		Facts $facts,
		string $name,
	): bool
	{
		foreach(self::pick($facts->uploads, $name) as $path)
		{
			if($path !== '')
			{
				return true;
			}
		}
		$outer = $facts->outer();
		
		return $outer !== null && self::uploaded($outer, $name);
	}
	
	/**
	 * A bag's values at a name: `a[b][c]` walks nested arrays, a segment
	 * ending in `*` (or empty, `a[]`) takes every key with that prefix; an
	 * array reached gives every leaf. The name is read in every shape a
	 * parser holds it in (reached())
	 *
	 * @return list<string>
	 */
	public static function pick(
		array $bag,
		string $name,
	): array
	{
		$values = [];
		// the nodes reached as one list: a scalar among them is read in the loop, never by a call of its own
		self::leavesUpTo(self::reached($bag, $name), $values);
		
		return $values;
	}
	
	/**
	 * every scalar under a list of nodes, in order, as the string a test reads (leaves()), until $values holds $limit of
	 * them: where no walk's budget is charged — a bag the request handed over, a document a decode step reads whole; a
	 * scalar is read in its parent's loop, never by a call of its own
	 */
	protected static function leavesUpTo(
		array $nodes,
		array &$values,
		int $limit = PHP_INT_MAX,
	): void
	{
		foreach($nodes as $node)
		{
			if(count($values) >= $limit)
			{
				return;
			}
			if(is_array($node))
			{
				self::leavesUpTo($node, $values, $limit);
				
				continue;
			}
			$values[] = match(true)
			{
				is_string($node) => $node,
				$node === true => '1',
				$node === false, $node === null => '',
				is_float($node) => self::numberText($node),
				is_scalar($node) => (string)$node,
				default => '',
			};
		}
	}
	
	/**
	 * The nodes a name reaches in a bag, in each shape a parser holds it in:
	 * nested (PHP, qs); `a[b]` as its own key (the Node twin's querystring
	 * and urlencoded with extended:false, `a[]` too); the brackets past qs's
	 * depth kept as one key (`a[b][c][d][e][f][g]` is f's `[g]`); `a.b`
	 * nested as qs's allowDots nests it, beside its own key. A name with a
	 * wildcard or a list in the brackets a parser kept whole takes every own
	 * key spelled so (flatKeys(): `a[b*]` takes `a[bc]`, `a[]` takes
	 * `a[0]`) — the Node twin's, so a bag handed over by a framework reads
	 * alike in both
	 *
	 * @return list<mixed>
	 */
	protected static function reached(
		array $bag,
		string $name,
	): array
	{
		$segments = self::segments($name);
		$nodes = self::walk([$bag], $segments);
		if(str_contains($name, '['))
		{
			for($at = 0; $at < count($segments); $at++)
			{
				$rest = array_slice($segments, $at);
				$wild = array_filter(
					$rest,
					static fn(string $segment): bool => $segment === '' || str_ends_with($segment, '*'),
				) !== [];
				$key = $at === 0 ? $name : '[' . implode('][', $rest) . ']';
				foreach(self::walk([$bag], array_slice($segments, 0, $at)) as $node)
				{
					if(is_array($node) === false)
					{
						continue;
					}
					if($wild)
					{
						// the brackets kept whole past the walk have no name before them
						foreach(self::flatKeys($node, $at === 0 ? $rest : ['', ...$rest]) as [$flat])
						{
							$nodes[] = $node[$flat];
						}
					}
					elseif(array_key_exists($key, $node))
					{
						$nodes[] = $node[$key];
					}
				}
			}
		}
		elseif(str_contains($name, '.') && in_array('', explode('.', $name), true) === false)
		{
			$nodes = [...$nodes, ...self::walk([$bag], explode('.', $name))];
		}
		
		return $nodes;
	}
	
	/**
	 * The keys of the arrays at a name ('' = the bag's own) — a key is input
	 * too; beside them, for a name, the keys under it a parser kept whole in
	 * the bag (`a[k]…` for `a`, flatKeys()): the segment right after the
	 * name's, each once — the Node twin's
	 *
	 * @return list<string>
	 */
	public static function keys(
		array $bag,
		string $name,
	): array
	{
		$keys = [];
		$segments = self::segments($name);
		foreach(self::walk([$bag], $segments) as $node)
		{
			if(is_array($node))
			{
				foreach(array_keys($node) as $key)
				{
					$keys[] = (string)$key;
				}
			}
		}
		if($segments !== [])
		{
			$under = [];
			foreach(self::flatKeys($bag, $segments, true) as [, $parts])
			{
				$under[$parts[count($segments)]] = true;
			}
			foreach(array_keys($under) as $key)
			{
				$keys[] = (string)$key;
			}
		}
		
		return $keys;
	}
	
	/**
	 * The own keys of $node a parser kept whole — `a[b]…`, or `[g]…` past
	 * qs's depth — whose segments read as $pattern reads keys (readsKeys()),
	 * each with its segments: as many segments as the pattern's, or with
	 * $more at least one past them (keys()). A key with anything outside its
	 * brackets (`a[b]c`) is another name — the Node twin's
	 *
	 * @param list<string> $pattern
	 * @return list<array{string, list<string>}>
	 */
	protected static function flatKeys(
		array $node,
		array $pattern,
		bool $more = false,
	): array
	{
		$head = $pattern[0];
		// a first look at the head alone: a bag's other keys cost one compare each
		$lead = str_ends_with($head, '*') ? rtrim($head, '*') : $head . '[';
		$found = [];
		foreach($node as $key => $child)
		{
			$key = (string)$key;
			if(str_starts_with($key, $lead) === false || str_contains($key, '[') === false)
			{
				continue;
			}
			$segments = self::segments($key);
			$spelled = $segments[0] . '[' . implode('][', array_slice($segments, 1)) . ']';
			$counted = $more ? count($segments) > count($pattern) : count($segments) === count($pattern);
			if($spelled === $key && $counted && self::readsKeys($segments, $pattern))
			{
				$found[] = [$key, $segments];
			}
		}
		
		return $found;
	}
	
	/**
	 * Whether a flat key's first segments are ones $pattern reads, one by
	 * one, as walk() reads keys: a segment ending in `*` takes those with its
	 * prefix, an empty one (`[]`) any; the head, the name before the brackets
	 * ('' for none), only as spelled unless it ends in `*` — the Node twin's
	 *
	 * @param list<string> $segments
	 * @param list<string> $pattern
	 */
	protected static function readsKeys(
		array $segments,
		array $pattern,
	): bool
	{
		foreach($pattern as $at => $wanted)
		{
			$prefix = rtrim($wanted, '*');
			$reads = match(true)
			{
				$prefix !== $wanted => str_starts_with($segments[$at], $prefix),
				$wanted === '' && $at > 0 => true,
				default => $segments[$at] === $wanted,
			};
			if($reads === false)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * A JSON body's values at a dot path, `*` for any key or element; at most
	 * $limit of them
	 *
	 * @return list<string>
	 */
	public static function pickJson(
		mixed $json,
		string $path,
		int $limit = PHP_INT_MAX,
	): array
	{
		if(is_array($json) === false || $path === '')
		{
			return [];
		}
		$values = [];
		foreach(self::walk([$json], explode('.', $path)) as $node)
		{
			self::leavesUpTo([$node], $values, $limit);
			if(count($values) >= $limit)
			{
				break;
			}
		}
		
		return $values;
	}
	
	/**
	 * The json-values target's values (Ruleset::TARGET_JSON_VALUES): every
	 * scalar of the JSON body as the json: target reads one, in the
	 * document's order; a document that is one string is that string. A
	 * body the kernel did not read whole has no document (Facts::json()),
	 * so it gives none. Behind them the strings of the GraphQL documents
	 * the request carries (documents()), each as its server hands it to the
	 * application (Graphql::strings()): written into a document, a value is
	 * no JSON value, and an escape of GraphQL's hides it from whoever reads
	 * the document as one text. Ruleset::JSON_VALUES_READ values in all, so
	 * the strings fill what the body's values leave, and
	 * Graphql::STRINGS_BYTES of documents at most: behind either a string
	 * is unread
	 *
	 * @return list<string>
	 */
	public static function jsonValues(
		Facts $facts,
	): array
	{
		$json = $facts->json();
		$values = [];
		if(is_string($json))
		{
			$values[] = $json;
		}
		elseif(is_array($json))
		{
			self::leavesUpTo($json, $values, Ruleset::JSON_VALUES_READ);
		}
		$read = [];
		$bytes = Graphql::STRINGS_BYTES;
		foreach(self::documents($facts) as $text)
		{
			$room = Ruleset::JSON_VALUES_READ - count($values);
			if($room <= 0 || $bytes <= 0)
			{
				break;
			}
			// a batch that sends one document twenty times has it read once
			if(isset($read[$text]))
			{
				continue;
			}
			$read[$text] = true;
			$part = strlen($text) > $bytes ? substr($text, 0, $bytes) : $text;
			$bytes-= strlen($part);
			array_push($values, ...Graphql::strings($part, $room));
		}
		
		return $values;
	}
	
	/**
	 * The texts a request may carry a GraphQL document in: the JSON body's
	 * own `query`, the `query` of each member one level down (a list of
	 * requests sent as one), then the request's own `query` parameter: in
	 * the address, in a form, or in the host's request bag (requested()).
	 * A batch's document is the batch's to read, once: a sub-request reads
	 * its own alone. Whether one is a document, Graphql::strings() says
	 *
	 * @return list<string>
	 */
	protected static function documents(
		Facts $facts,
	): array
	{
		$texts = [];
		$json = $facts->json();
		foreach(is_array($json) ? [$json, ...array_values($json)] : [] as $node)
		{
			if(is_array($node) && is_string($node['query'] ?? null))
			{
				$texts[] = $node['query'];
			}
		}
		
		// the request's own: with the batch's, a batch of a thousand would read one document a thousand times
		$own = $facts->kept('own:request:query', static fn(): array => self::requested($facts, 'query'));
		
		return [...$texts, ...$own];
	}
	
	/**
	 * A json: target's values, walked once a request whichever rules name
	 * it: a document within Facts::JSON_CAP is walked whole
	 *
	 * @return list<string>
	 */
	protected static function jsonPicked(
		Facts $facts,
		string $name,
	): array
	{
		return $facts->kept('jsonPicked:' . $name, static fn(): array => self::pickJson($facts->json(), $name));
	}
	
	/** `a[b][c]` as [a, b, c]; '' as none */
	public static function segments(
		string $name,
	): array
	{
		if($name === '')
		{
			return [];
		}
		$at = strpos($name, '[');
		if($at === false)
		{
			return [$name];
		}
		preg_match_all('~\[([^\]]*)\]~', substr($name, $at), $brackets);
		
		return [substr($name, 0, $at), ...$brackets[1]];
	}
	
	/** the nodes the segments reach from the given ones; a segment ending in `*`, or empty, takes every key with that prefix */
	protected static function walk(
		array $nodes,
		array $segments,
	): array
	{
		foreach($segments as $segment)
		{
			$segment = (string)$segment;
			$next = [];
			foreach($nodes as $node)
			{
				if(is_array($node) === false)
				{
					continue;
				}
				if($segment === '' || str_ends_with($segment, '*'))
				{
					$prefix = rtrim($segment, '*');
					foreach($node as $key => $child)
					{
						if(str_starts_with((string)$key, $prefix))
						{
							$next[] = $child;
						}
					}
				}
				else if(array_key_exists($segment, $node))
				{
					$next[] = $node[$segment];
				}
			}
			$nodes = $next;
		}
		
		return $nodes;
	}
	
	/**
	 * decoded() once per request for a value and its steps, whichever rule
	 * reads them — a batch's thousand sub-requests carrying one value decode
	 * it once — built no further than the budget left, and no more of it
	 * handed over than the condition may test: the one value built past the
	 * limit is the sign of the cut, never a value read. A decode kept marks
	 * its value's length too (decodedLength()), which the count asks before
	 * it hashes a long value. $meter is decoded()'s, the count's
	 *
	 * @param ?Closure(string): void $meter
	 * @return array{list<string>, bool}
	 */
	protected static function decodedOnce(
		string $value,
		array $steps,
		Facts $facts,
		?Closure $meter = null,
	): array
	{
		$key = 'decoded:' . hash('xxh3', self::decodedBy($steps, $facts) . "\0" . $value);
		
		return $facts->keptShared($key, static function() use ($value, $steps, $facts, $meter): array
		{
			$limit = min(Ruleset::DECODED_MAX, $facts->remaining());
			$jsonCap = $facts->limits()['json_cap'];
			[$values, $cut] = self::decoded($value, $steps, $facts->platforms, $limit, $meter, $jsonCap);
			// once a decode of this length is kept, the count looks for this one by its hash
			$facts->keptShared(self::decodedLength($value, $steps, $facts), static fn(): bool => true);
			
			return [array_slice($values, 0, $limit), $cut];
		});
	}
	
	/**
	 * decodedOnce() for the count (given()): what judging kept costs nothing,
	 * anything else is decoded within what the count may still decode
	 * (Facts::spendSpared()), each value a step reads costing its length and
	 * Facts::SPARED_STEP_COST. A decode past that keeps nothing and reads as
	 * cut, as a value not read whole; a value too long for what is left is
	 * hashed only where a decode of its length was kept, so a long field
	 * judging never decoded costs the count nothing
	 *
	 * @return array{list<string>, bool}
	 */
	protected static function decodedCounted(
		string $value,
		array $steps,
		Facts $facts,
	): array
	{
		if(strlen($value) + Facts::SPARED_STEP_COST > $facts->sparedRemaining()
			&& $facts->hasShared(self::decodedLength($value, $steps, $facts)) === false)
		{
			return [[], true];
		}
		try
		{
			return self::decodedOnce($value, $steps, $facts, static function(string $one) use ($facts): void
			{
				if($facts->spendSpared(strlen($one) + Facts::SPARED_STEP_COST) === false)
				{
					throw new LengthException('past what the count may decode');
				}
			});
		}
		catch(LengthException)
		{
			return [[], true];
		}
	}
	
	/** the modules and the steps a decode is kept under (decodedOnce()) */
	protected static function decodedBy(
		array $steps,
		Facts $facts,
	): string
	{
		return implode(',', array_map(static fn(Platform $platform): string => $platform->name(), $facts->platforms)) . "\0" . implode("\0", $steps);
	}
	
	/** the key that says a decode of a value this long was kept, with these steps and modules: asked without hashing the value */
	protected static function decodedLength(
		string $value,
		array $steps,
		Facts $facts,
	): string
	{
		return 'decodedLength:' . strlen($value) . "\0" . self::decodedBy($steps, $facts);
	}
	
	/**
	 * A value through the decode steps: every value the last step yields,
	 * and whether a step read only part of what it was given. url and
	 * base64 yield one or none; a step's values past $limit are not built
	 * — one past it is, so the condition still sees there were more.
	 * $meter is told each value before a step reads it, and throws to stop
	 * the decode (Kernel::decodedCounted())
	 *
	 * @param list<Platform> $platforms the modules whose steps are read
	 * @param ?Closure(string): void $meter
	 * @return array{list<string>, bool}
	 */
	public static function decoded(
		string $value,
		array $steps,
		array $platforms = [],
		int $limit = Ruleset::DECODED_MAX,
		?Closure $meter = null,
		int $jsonCap = Facts::JSON_CAP,
	): array
	{
		$values = [$value];
		$cut = false;
		foreach($steps as $step)
		{
			$step = (string)$step;
			// the module that reads the step, found once for every value
			$platform = Ruleset::decoderOf($step, $platforms);
			$next = [];
			foreach($values as $one)
			{
				if($meter !== null)
				{
					$meter($one);
				}
				$room = $limit + 1 - count($next);
				[$out, $short] = self::step($step, $one, $platform, $room, $jsonCap);
				$cut = $cut || $short || count($out) > $room;
				foreach(array_slice($out, 0, $room) as $decoded)
				{
					$next[] = $decoded;
				}
				// the one past the limit is built, nothing beyond it
				if(count($next) > $limit)
				{
					$cut = true;
					
					break;
				}
			}
			$values = $next;
		}
		
		return [$values, $cut];
	}
	
	/**
	 * One decode step over one value: the values it yields — none when it
	 * cannot read the value, at most $room of a JSON document's — and whether
	 * it read only part of it (a module's step past its own bounds, a json
	 * step over a value past Facts::JSON_CAP or Facts::JSON_VALUES_MAX). A step none of the core's is
	 * the module's that decodes it; one no module given reads yields nothing
	 *
	 * @return array{list<string>, bool}
	 */
	protected static function step(
		string $step,
		string $value,
		?Platform $platform = null,
		int $room = PHP_INT_MAX,
		int $jsonCap = Facts::JSON_CAP,
	): array
	{
		if($step === 'url')
		{
			// rawurldecode() keeps a `+`, urldecode() reads it as a space: an app decodes either way, so both are read where they differ
			return [array_values(array_unique([rawurldecode($value), urldecode($value)])), false];
		}
		if($step === 'base64')
		{
			// as an app's base64_decode() reads it: whatever the value holds, its letters of the alphabet are decoded
			return [[(string)base64_decode($value)], false];
		}
		if($step === 'json' || str_starts_with($step, 'json:'))
		{
			// not decoded past the cap or the count (Facts::jsonTooLarge()), as a JSON body is not: a value costs the request its
			// decoding up to them, never a 9 MB value's; a text that opens with neither `{` nor `[` after JSON's whitespace is no
			// object or array at any length, so it yields nothing read whole (a non-strict base64 step turns honest text into such bytes)
			if(Facts::jsonTooLarge($value, $jsonCap))
			{
				return [[], strspn($value, '{[', strspn($value, " \t\n\r"), 1) === 1];
			}
			// an object or an array read as the json: target reads a body: a scalar or invalid JSON yields nothing
			$json = self::jsonOf($value);
			// a scalar or invalid JSON yields nothing; a document nested past Facts::JSON_DEPTH is read only in part
			if(is_array($json) === false)
			{
				return [[], $json === null && json_last_error() === JSON_ERROR_DEPTH];
			}
			$values = [];
			if($step === 'json')
			{
				self::leavesUpTo($json, $values, $room);
				
				return [$values, false];
			}
			
			return [self::pickJson($json, substr($step, strlen('json:')), $room), false];
		}
		
		return $platform === null ? [[], false] : $platform->decode($step, $value);
	}
	
	/**
	 * A text as JSON the way every reading of the kernel decodes it: nested
	 * at most Facts::JSON_DEPTH deep, an integer past PHP_INT_MAX kept as its
	 * digits (the Node twin keeps every integer past 2^53 so), null for
	 * invalid JSON
	 */
	public static function jsonOf(
		string $text,
	): mixed
	{
		return json_decode($text, true, Facts::JSON_DEPTH, JSON_BIGINT_AS_STRING);
	}
	
	/**
	 * A double's text as a test reads it, the same in both kernels: the
	 * fewest significant digits that read back as this double, written out
	 * up to 21 integer digits and down to 10^-6, past either as `1e+21` —
	 * JavaScript's String() of a number, never PHP's (string), whose digits
	 * the precision setting decides; 0 for either zero, Infinity for an
	 * infinite one
	 */
	public static function numberText(
		float $value,
	): string
	{
		if(is_infinite($value))
		{
			return $value > 0 ? 'Infinity' : '-Infinity';
		}
		if(is_nan($value))
		{
			return 'NaN';
		}
		if($value === 0.0)
		{
			return '0';
		}
		// the fewest significant digits that read back as this double: seventeen always do
		$digits = 1;
		while((float)sprintf('%.' . ($digits - 1) . 'e', $value) !== $value)
		{
			$digits++;
		}
		preg_match('/^(-?)([0-9])(?:\.([0-9]+))?e([+-][0-9]+)$/', sprintf('%.' . ($digits - 1) . 'e', $value), $parts);
		$mantissa = rtrim($parts[2] . ($parts[3] ?? ''), '0');
		$length = strlen($mantissa);
		// how many of the digits stand before the decimal point
		$point = (int)$parts[4] + 1;
		
		return $parts[1] . match(true)
		{
			$point >= $length && $point <= 21 => $mantissa . str_repeat('0', $point - $length),
			$point > 0 && $point <= 21 => substr($mantissa, 0, $point) . '.' . substr($mantissa, $point),
			$point > -6 && $point <= 0 => '0.' . str_repeat('0', -$point) . $mantissa,
			default => $mantissa[0] . ($length > 1 ? '.' . substr($mantissa, 1) : '') . 'e' . ($point > 0 ? '+' : '-') . abs($point - 1),
		};
	}
	
	/**
	 * A literal test (contains, equals, prefix, suffix) over the values a
	 * decode step built, read at once over them joined by NUL: the index of
	 * the first value that passes, false for none, null where they are read
	 * one by one — fewer than two, another test, a NUL in the expected text,
	 * for equals, prefix and suffix a NUL in a value too, values whose bytes
	 * cost no less joined, or a budget left short of the read. It costs
	 * Facts::spend() one for every Facts::JOINED_BYTES it reads up to the
	 * end of the value that passed, never more than the values up to it:
	 * read one by one they cost that
	 */
	protected static function joinedRead(
		string $test,
		array $values,
		array $condition,
		Facts $facts,
	): int|false|null
	{
		$count = count($values);
		$expected = $condition['value'] ?? '';
		$text = is_string($expected) ? $expected : '';
		if($count < 2
			|| in_array($test, ['contains', 'equals', 'prefix', 'suffix'], true) === false
			|| str_contains($text, "\0"))
		{
			return null;
		}
		$joined = implode("\0", $values);
		// a NUL inside a value would end it early for a test that reads its ends
		if($test !== 'contains' && substr_count($joined, "\0") !== $count - 1)
		{
			return null;
		}
		$cost = 1 + intdiv(strlen($joined), Facts::JOINED_BYTES);
		// values of a KiB or more cost no less joined, and the join copies them; past the budget left they are read until it ends
		if($cost >= $count || $facts->remaining() < $cost)
		{
			return null;
		}
		// a test that reads a value's ends finds them marked by the NUL beside them
		[$haystack, $needle] = match($test)
		{
			'contains' => [$joined, $text],
			'equals' => ["\0" . $joined . "\0", "\0" . $text . "\0"],
			'prefix' => ["\0" . $joined, "\0" . $text],
			default => [$joined . "\0", $text . "\0"],
		};
		$at = ($condition['ci'] ?? true) === true ? stripos($haystack, $needle) : strpos($haystack, $needle);
		if($at === false)
		{
			$facts->spend($cost);
			
			return false;
		}
		// the value the hit lies in, or begins after the NUL before it: the first whose end is not before the hit
		$index = 0;
		$end = strlen($values[0]);
		while($end < $at)
		{
			$index++;
			$end+= 1 + strlen($values[$index]);
		}
		$facts->spend(min($index + 1, 1 + intdiv($end, Facts::JOINED_BYTES)));
		
		return $index;
	}
	
	/**
	 * passes(), where a test reads the whole of a long value whatever its
	 * condition names (WHOLE_TESTS): answered once per request for a value
	 * past Facts::REGEX_SUBJECT_CAP, however many rules ask
	 */
	protected static function passesOnce(
		string $test,
		string $value,
		array $condition,
		string $host,
		Facts $facts,
	): bool
	{
		if(in_array($test, self::WHOLE_TESTS, true) === false || strlen($value) <= Facts::REGEX_SUBJECT_CAP)
		{
			return self::passes($test, $value, $condition, $host);
		}
		$key = $test . ':' . ($test === 'has_markup' ? '' : $host) . ':' . strlen($value) . ':' . hash('xxh3', $value);
		
		return $facts->keptShared($key, static fn(): bool => self::passes($test, $value, $condition, $host));
	}
	
	/**
	 * one value under one test — the literal ops fold ASCII, as a match
	 * rule's do; `in` and `not_in` read a list, and hold on nothing where
	 * the value is none
	 */
	public static function passes(
		string $test,
		string $value,
		array $condition,
		string $host = '',
	): bool
	{
		$ci = ($condition['ci'] ?? true) === true;
		$expected = $condition['value'] ?? '';
		$text = is_string($expected) ? $expected : '';
		
		return match($test)
		{
			'equals' => $ci ? strcasecmp($text, $value) === 0 : $text === $value,
			'in' => is_array($expected) && self::among($value, $expected, $ci),
			'not_in' => is_array($expected) && self::among($value, $expected, $ci) === false,
			'prefix' => self::match(['op' => Ruleset::OP_PREFIX, 'value' => $text, 'ci' => $ci], $value) !== null,
			'suffix' => self::endsWith($value, $text, $ci),
			'contains' => self::match(['op' => Ruleset::OP_CONTAINS, 'value' => $text, 'ci' => $ci], $value) !== null,
			'regex' => self::match(['op' => Ruleset::OP_REGEX, 'value' => $text, 'ci' => $ci], $value) !== null,
			'not_prefix' => self::match(['op' => Ruleset::OP_PREFIX, 'value' => $text, 'ci' => $ci], $value) === null,
			'not_suffix' => self::endsWith($value, $text, $ci) === false,
			'not_contains' => self::match(
				['op' => Ruleset::OP_CONTAINS, 'value' => $text, 'ci' => $ci],
				$value,
			) === null,
			// only a pattern that ran and did not match: one the engine refuses holds on nothing
			'not_regex' => self::regexes($text, $value, $ci) === false,
			'numeric' => preg_match('~^[+-]?[0-9]+$~D', $value) === 1,
			'not_numeric' => preg_match('~^[+-]?[0-9]+$~D', $value) !== 1,
			'longer_than' => is_int($expected) && strlen($value) > $expected,
			'greater_than' => is_int($expected) && ($number = self::integer($value)) !== null && $number > $expected,
			'less_than' => is_int($expected) && ($number = self::integer($value)) !== null && $number < $expected,
			'has_quote' => strpbrk($value, "'\"`") !== false,
			'has_markup' => self::markup($value),
			// the value as given, or once percent-decoded, as an app that decodes it again would follow it
			'offsite' => self::offsite($value, $host) || self::offsite(rawurldecode($value), $host),
			// any inside address for a rule aimed at one parameter; a cloud's own service alone for a rule that
			// reads them all, as a sign-in's return address or the page a visitor came from honestly names the
			// machine itself or a network's own host
			'inside' => self::insideUrl($value, $host) !== '' || self::insideUrl(rawurldecode($value), $host) !== '',
			'cloud_metadata' => self::insideUrl($value, $host) === self::INSIDE_METADATA
				|| self::insideUrl(rawurldecode($value), $host) === self::INSIDE_METADATA,
			default => false,
		};
	}
	
	/** a value written as an integer of at most fifteen digits, signed or not, leading zeros allowed; null for anything else */
	protected static function integer(
		string $value,
	): ?int
	{
		return preg_match('~^[+-]?0*[0-9]{1,15}$~D', $value) === 1 ? (int)$value : null;
	}
	
	/**
	 * Whether a value carries markup, as written or with its character
	 * references decoded (numeric ones to ASCII, the named ones markup is
	 * written with): a tag opener, an on…= handler after a space, a quote or
	 * a slash, or a javascript:, vbscript: or data: scheme at the start or
	 * after a quote, `=` or `(` whatever control characters and spaces
	 * stand between, as a browser reads a URL. A rule's test reads the value
	 * whole ($references null). The sensor's pass hands how many references
	 * it may still decode, and those past it stay as written
	 */
	public static function markup(
		string $value,
		?int &$references = null,
	): bool
	{
		if(self::marked($value))
		{
			return true;
		}
		$decoded = self::referencesDecoded($value, $references, $wrote);
		
		// markup is written with few characters: where none of them was decoded, the text holds what it held
		return $wrote && self::marked($decoded);
	}
	
	/** markup() for a text as it stands */
	protected static function marked(
		string $text,
	): bool
	{
		if(preg_match('~<[a-zA-Z!/?]~', $text) === 1
			|| preg_match('~[\x09-\x0d\x20"\'`/]on[a-zA-Z]+[\x09-\x0d\x20]*=~i', $text) === 1)
		{
			return true;
		}
		
		// a scheme ends in a colon: without one there is none to find
		return str_contains($text, ':') && preg_match(Armed::SCHEME, $text) === 1;
	}
	
	/**
	 * A value with its numeric character references to ASCII decoded, and
	 * the named ones markup is written with. $references null decodes every
	 * one; else as many numeric ones as it counts, the rest left as written,
	 * and the named ones of the value while it counts one more. $wrote says
	 * whether a character markup is written with was decoded
	 */
	protected static function referencesDecoded(
		string $value,
		?int &$references = null,
		?bool &$wrote = null,
	): string
	{
		$wrote = false;
		if(str_contains($value, '&') === false || ($references !== null && $references < 1))
		{
			return $value;
		}
		$value = (string)preg_replace_callback(
			Armed::NUMERIC_REFERENCE,
			static function(array $reference) use (&$wrote): string
			{
				$character = chr(($reference[1] ?? '') !== '' ? (int)hexdec($reference[1]) : (int)$reference[2]);
				$wrote = $wrote || str_contains(Armed::MARKUP_BYTES, $character);
				
				return $character;
			},
			$value,
			$references ?? -1,
			$decoded,
		);
		if($references !== null)
		{
			$references-= $decoded;
		}
		if($references !== null && $references < 1)
		{
			return $value;
		}
		$writes = false;
		// one pass over the value, which stops only where a reference could stand
		$named = preg_replace_callback(
			Armed::NAMED_REFERENCE,
			static function(array $reference) use (&$writes): string
			{
				$character = Armed::NAMED[strtolower($reference[0])];
				$writes = $writes || str_contains(Armed::MARKUP_BYTES, $character);
				
				return $character;
			},
			$value,
			Armed::NAMED_FEW + 1,
			$found,
		);
		if($named === null || $found > Armed::NAMED_FEW)
		{
			// a value dense in them: ten plain searches cost less than a call for each reference
			$named = str_ireplace(
				['&lt;', '&quot;', '&apos;', '&colon;', '&lpar;', '&tab;', '&newline;'],
				['<', '"', "'", ':', '(', "\t", "\n"],
				$value,
				$writing,
			);
			// these three write no markup; `&amp;` last, so that what it leaves is not read as a reference again
			$named = str_ireplace(['&gt;', '&rpar;', '&amp;'], ['>', ')', '&'], $named, $silent);
			$writes = $writing > 0;
			$found = $writing + $silent;
		}
		$wrote = $wrote || $writes;
		if($references !== null)
		{
			$references-= $found;
		}
		
		return $named;
	}
	
	/** a value ending in a text, ASCII case folded or not */
	protected static function endsWith(
		string $value,
		string $text,
		bool $ci,
	): bool
	{
		return strlen($value) >= strlen($text)
			&& ($ci ? strcasecmp(substr($value, strlen($value) - strlen($text)), $text) === 0 : str_ends_with($value, $text));
	}
	
	/**
	 * A rule's regex as PCRE runs it: `~…~D[i]`, never `u`; every `~` the
	 * value has not escaped itself (after an even run of backslashes) gets
	 * one, so it cannot close the delimiter. Without the JIT (Facts::jit())
	 * it starts with `(*NO_JIT)`: PHP keeps a compiled pattern by its text
	 * with the JIT setting of its first compile, so one text a setting keeps
	 * a pattern on the engine its budget was weighed for
	 */
	public static function regexPattern(
		string $value,
		bool $ci,
		?bool $jit = null,
	): string
	{
		// built for every regex read: kept by pattern, the cache dropped past WEIGHTS_KEPT
		static $built = [];
		$jit??= Facts::jit();
		$name = ($jit ? 'j' : '') . ($ci ? 'i:' : ':') . $value;
		if(isset($built[$name]) === false && count($built) >= self::WEIGHTS_KEPT)
		{
			$built = [];
		}
		
		return $built[$name]??= '~' . ($jit ? '' : '(*NO_JIT)') . (string)preg_replace('#(?<!\\\\)((?:\\\\\\\\)*)~#', '$1\\~', $value) . '~D'
			. ($ci ? 'i' : '');
	}
	
	/**
	 * Whether a regex matches, as match() runs it: null when the engine
	 * refuses the pattern or gives up, or when no match in a subject cut at
	 * Facts::REGEX_SUBJECT_CAP says nothing of the rest
	 */
	protected static function regexes(
		string $pattern,
		string $subject,
		bool $ci,
	): ?bool
	{
		$found = self::regexFind($pattern, $ci, $subject, false);
		
		return $found['unread'] ? null : $found['found'] !== null;
	}
	
	/**
	 * A regex over a subject: `found`, the fragment it matched, null for
	 * none; `unread`, whether that answer is not known; `error`, whether
	 * PCRE refused the pattern or gave up on it. The floor is read whatever
	 * any budget above it left: a pattern without a quantifier, and under the
	 * JIT one whose early exit it keeps (RegexGate::loops()), reads the first
	 * $floor bytes (all of a subject but a raw body's, Kernel::matched()),
	 * under the JIT those its own pool still pays for (Facts::floorCut()); any other
	 * quantified pattern a subject up to Facts::REGEX_SUBJECT_CAP whole, a
	 * longer one whole within Facts::spendRegex() up to
	 * Facts::REGEX_WHOLE_MAX_INTERPRETED weighted bytes and
	 * Facts::REGEX_WHOLE_BYTES_INTERPRETED bytes, else its first KiB. Above
	 * the floor, with the request's $facts, a pattern that runs in a line
	 * here (linearHere(): none with a quantifier, under the JIT one whose
	 * early exit it keeps, anywhere a lean one) reads all of a subject within
	 * what the request may still spend (Facts::spendLinear(), its own budget
	 * for a spelling or path reading beyond the URI decoded whole: $extra),
	 * its bytes weighted by the pattern's cost (linearWeighted(),
	 * widthWeighted()), a lean one whose words name where its starts stand
	 * a start at a time around them where that does not fit (wordsRead()),
	 * and any other whose every match opens with one word
	 * (RegexGate::opening()) a start at a time (wordRead()), unless the gate
	 * keeps it only at the floor (RegexGate::floorOnly()); where these end
	 * short, two words with one counted class between them (RegexGate::gap())
	 * are read whole by their places from a pool of their own (gapRead()); a
	 * read that weighs more than a share of what is left takes these two
	 * first (sideRead(), Facts::HEAVY_READ_SHARE). The floor's own
	 * read comes first where it reads more than the first KiB, so a request
	 * costs the floor and what the budgets allow, never more. Where the
	 * floor read a cut, no match leaves the value
	 * unread, as does a match the cut ended for a pattern that reads the
	 * subject's end. Before any of it, a subject without a byte of a set
	 * every match holds one of (RegexGate::needs()), or without any run every
	 * match holds one of whole (RegexGate::literals()), has no match, which a
	 * scan of it tells, charged to the linear budget as it reads
	 * (needsWeighted()) unless the linear read that follows weighs its bytes
	 * more. `whole` reads all of it, as an upload is read within its weight;
	 * $stored, what the pull weighed the pattern at (Pull::weighed(),
	 * unpacked()), or $weighs, that weighing unpacked, and $jit, the engine
	 * here, where a condition asked them once for all its values
	 *
	 * @param ?array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>, floor: bool} $weighs
	 * @return array{found: ?string, unread: bool, error: bool}
	 */
	protected static function regexFind(
		string $value,
		bool $ci,
		string $subject,
		bool $whole,
		?Facts $facts = null,
		bool $extra = false,
		mixed $stored = null,
		?array $weighs = null,
		?bool $jit = null,
		int $floor = PHP_INT_MAX,
	): array
	{
		// a value of a KiB is read as asked, without a closure built for it
		if($facts === null || strlen($subject) <= Facts::REGEX_SUBJECT_CAP)
		{
			return self::regexRead($value, $ci, $subject, $whole, $facts, $extra, $stored, $weighs, $jit, $floor);
		}
		$read = static fn(): array => self::regexRead(
			$value,
			$ci,
			$subject,
			$whole,
			$facts,
			$extra,
			$stored,
			$weighs,
			$jit,
			$floor,
		);
		// a long value is read once a request under one pattern: a thousand copies of one value cost one read
		$key = 'regexFind:' . ($ci ? 'i' : 'c') . ($whole ? 'w' : '') . ($extra ? 'x' : '') . ':' . $floor . ':' . hash('xxh3', $value) . ':'
			. strlen($subject) . ':' . hash('xxh3', $subject);
		
		return $facts->keptShared($key, $read);
	}
	
	/**
	 * regexFind() itself, every time it is asked
	 *
	 * @param ?array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>, floor: bool} $weighs
	 * @return array{found: ?string, unread: bool, error: bool}
	 */
	protected static function regexRead(
		string $value,
		bool $ci,
		string $subject,
		bool $whole,
		?Facts $facts,
		bool $extra,
		mixed $stored,
		?array $weighs,
		?bool $jit,
		int $floor,
	): array
	{
		$weighs??= self::unpacked($stored, $value, $ci);
		// asked once a read: the setting picks the engine, its budget and the pattern's text
		$jit??= Facts::jit();
		// a pattern whose every branch opens with `^` reads its reach and the byte after (a `\b` there) alone: the rest is
		// neither scanned nor charged, as the engine starts it once
		$reach = $weighs['reach'] ?? null;
		$length = $reach !== null ? min(strlen($subject), $reach + 1) : strlen($subject);
		$scanned = 0;
		$lacks = $weighs['needs'] !== [] && self::lacks($subject, $weighs['needs'], $scanned, $length);
		// cut only where it is read on: a value that lacks a set is never copied
		if($lacks === false && $length < strlen($subject))
		{
			$subject = substr($subject, 0, $length);
		}
		// a run every match holds whole, searched where every set was found; a weighing without one searches nothing
		if($lacks === false && ($weighs['literals'] ?? []) !== [])
		{
			$lacks = self::lacksLiterals($subject, $weighs['literals'], $scanned);
		}
		$linear = $lacks === false && self::linearHere($weighs, $jit);
		// the scan is a read, charged unless a whole read charged below weighs each of its bytes more; what it found missing
		// answers whatever the budget left
		if($whole === false && $facts !== null && $scanned > 0 && ($lacks || $linear === false))
		{
			$facts->spendLinear(self::needsWeighted($scanned, $jit), $extra, $jit);
		}
		if($lacks)
		{
			return ['found' => null, 'unread' => false, 'error' => false];
		}
		// the floor reads these whole, to $floor: a pattern without a quantifier, and under the JIT one whose early exit it keeps
		$runs = $weighs['width'] !== null || ($jit && $weighs['loops'] === false);
		$pattern = self::regexPattern($value, $ci, $jit);
		// a value cut BEFORE the engine sees it: the interpreter's backtracking runs within pcre.backtrack_limit at every
		// start, and the JIT's too where it has no early exit (RegexGate::loops())
		if($whole === false && $facts === null)
		{
			return self::regexRun(
				$pattern,
				$value,
				$subject,
				$length > Facts::REGEX_SUBJECT_CAP && $runs === false ? Facts::REGEX_SUBJECT_CAP : null,
			);
		}
		// an upload is read whole within its weight, a value of a KiB whole: PCRE's own limit stands
		if($whole || $length <= Facts::REGEX_SUBJECT_CAP)
		{
			return self::regexRun($pattern, $value, $subject);
		}
		// the floor's own read where it reads more than the first KiB, alone: a pattern that runs whole here reads its first
		// $floor bytes under the host's limit where the request cannot pay for the read past it; any other all of a value up
		// to REGEX_WHOLE_BYTES_INTERPRETED within the request's interpreted budget. A first KiB run before either would read
		// its bytes twice
		$weighted = $runs ? ($weighs['width'] === null ? self::linearWeighted($subject, $weighs, $value, $jit) : self::widthWeighted($subject, $weighs, $jit)) : null;
		if($runs && $facts->spendLinear($weighted, $extra, $jit, false) === false)
		{
			// past the floor's cut, or under the JIT past what the floor's own pool still pays for (Facts::floorCut()), a
			// lean pattern whose words name where its starts stand reads them alone, within what is left (wordsRead())
			$bytes = min($length, $floor);
			$read = $length > $floor || $facts->floorCut($bytes, $length, $weighted, $jit, false) < $bytes
				? self::wordsRead($pattern, $value, $subject, $weighs, $facts, $jit)
				: null;
			if($read === null)
			{
				// the floor's own read: under the JIT the bytes its pool still pays for, so many rules over one long value
				// read for a bounded time; no match in a cut leaves the value unread
				$cut = $facts->floorCut($bytes, $length, $weighted, $jit);
				$read = self::regexRun($pattern, $value, $subject, $cut < $length ? $cut : null);
			}
			
			// past the floor's cut, two words with one class between them are read whole by their places (gapRead())
			return $read['unread'] && $read['error'] === false && ($weighs['gap'] ?? null) !== null
				? self::gapRead($pattern, $value, $subject, $weighs['gap'], $facts, $jit) ?? $read : $read;
		}
		$heavy = $runs ? null : self::weighted($length, $value, $ci, $weighs);
		if($heavy !== null
			&& $length <= Facts::REGEX_WHOLE_BYTES_INTERPRETED
			&& $heavy <= Facts::REGEX_WHOLE_MAX_INTERPRETED
			&& $facts->spendRegex($heavy, $extra))
		{
			return self::regexRun($pattern, $value, $subject);
		}
		// a match in the first KiB answers at the floor's cost, whatever the rest would weigh
		$first = self::regexRun($pattern, $value, $subject, Facts::REGEX_SUBJECT_CAP);
		if($first['found'] !== null)
		{
			return $first;
		}
		// above the floor a pattern that runs in a line here reads all of it within the request's budget, PCRE's match limit
		// raised to that weight: the limit counts every start, so a long value the engine reads in a line passes a host's
		// default (a million) while the weight still bounds the run. A pattern that runs whole here was paid for above
		$sideFirst = false;
		if($linear)
		{
			$weighted??= $weighs['width'] === null ? self::linearWeighted($subject, $weighs, $value, $jit) : self::widthWeighted($subject, $weighs, $jit);
			// a read weighing more than a share of what is left takes its cheaper ways first, from their own pools, and
			// reads in a line only where they end short: one heavy rule leaves the rules after it their reads. An
			// upload's read past its weight has one pool for all three, so there the read in a line comes first
			$sideFirst = $facts->readsUpload() === false
				&& $weighted > intdiv($facts->linearLeft($extra, $jit), Facts::HEAVY_READ_SHARE);
			// its words' starts only while they cost less than its read in a line, where that fits
			$cap = $weighted <= $facts->linearLeft($extra, $jit) ? $weighted : null;
			$sided = $sideFirst
				? self::sideRead($pattern, $value, $subject, $weighs, $facts, $jit, $first, $cap)
				: null;
			if($sided !== null)
			{
				return $sided;
			}
			if($facts->spendLinear($weighted, $extra, $jit))
			{
				return self::regexRun(
					$pattern,
					$value,
					$subject,
					null,
					min(max($weighted, Facts::MATCH_LIMIT_MIN), Facts::MATCH_LIMIT_MAX),
				);
			}
			// a lean pattern whose words name where its starts stand reads them alone, within what is left
			// (wordsRead()), unless a heavy read asked them above
			$worded = $sideFirst ? null : self::wordsRead($pattern, $value, $subject, $weighs, $facts, $jit);
			if($worded !== null)
			{
				return $worded;
			}
		}
		// any other whose every match opens with one word reads all of it a start at a time within the same budget, as the
		// weighing holds it: none for one kept at the floor (RegexGate::floorOnly())
		$opening = $weighs['opening'];
		
		$worded = $opening === null ? null : self::wordRead($pattern, $value, $subject, $opening, $facts, $extra, $jit);
		
		// where the first KiB alone was read, two words with one class between them are read whole by their places
		// (gapRead()), unless a heavy read asked them above
		return $worded ?? (($weighs['gap'] ?? null) !== null && $first['error'] === false && $sideFirst === false
			? self::gapRead($pattern, $value, $subject, $weighs['gap'], $facts, $jit) : null) ?? $first;
	}
	
	/**
	 * A heavy read's cheaper ways (regexRead(), Facts::HEAVY_READ_SHARE):
	 * its words' starts (wordsRead()) while they cost less than $cap, else
	 * its two words' places (gapRead()) where its first KiB was read without
	 * an error, each from a pool of its own and each answering as the read
	 * in a line would; null where it has neither or both end short
	 *
	 * @param array<string, mixed> $weighs the pattern's weighing (unpacked())
	 * @param array{found: ?string, unread: bool, error: bool} $first the read of its first KiB
	 * @param ?int $cap what its read in a line weighs where that fits, else null
	 * @return ?array{found: ?string, unread: bool, error: bool}
	 */
	protected static function sideRead(
		string $pattern,
		string $value,
		string $subject,
		array $weighs,
		Facts $facts,
		bool $jit,
		array $first,
		?int $cap,
	): ?array
	{
		$worded = self::wordsRead($pattern, $value, $subject, $weighs, $facts, $jit, $cap);
		if($worded !== null)
		{
			return $worded;
		}
		
		return ($weighs['gap'] ?? null) !== null && $first['error'] === false
			? self::gapRead($pattern, $value, $subject, $weighs['gap'], $facts, $jit) : null;
	}
	
	/**
	 * One PCRE run over a subject's first $cut bytes (all where null):
	 * `found`, `unread` (PCRE gave up, or a cut found nothing, or a match
	 * the cut ended for a pattern that reads the subject's end: `\.php$`
	 * must not match a value whose first KiB ends in .php) and `error`
	 * (PCRE refused the pattern or gave up). $limit, a match limit the run
	 * may spend past the host's pcre.backtrack_limit, which is put back;
	 * $offset, where the run starts: an anchored pattern's one start
	 * (wordRead())
	 *
	 * @return array{found: ?string, unread: bool, error: bool}
	 */
	protected static function regexRun(
		string $pattern,
		string $value,
		string $subject,
		?int $cut = null,
		?int $limit = null,
		int $offset = 0,
	): array
	{
		$cut = $cut !== null && $cut < strlen($subject) ? $cut : null;
		$host = $limit === null ? false : ini_get('pcre.backtrack_limit');
		// raised for this run alone, never lowered: a host that allows more keeps it
		$raised = is_string($host) && $limit > (int)$host && ini_set('pcre.backtrack_limit', (string)$limit) !== false;
		try
		{
			// @: a pattern PCRE refuses warns and returns false, as does one it gives up on
			$found = @preg_match(
				$pattern,
				$cut === null ? $subject : substr($subject, 0, $cut),
				$match,
				PREG_OFFSET_CAPTURE,
				$offset,
			);
		}
		finally
		{
			if($raised)
			{
				ini_set('pcre.backtrack_limit', (string)$host);
			}
		}
		if($found === false)
		{
			return ['found' => null, 'unread' => true, 'error' => true];
		}
		// a cut that found nothing in a subject holding every set the pattern needs may hide a match past it
		if($found !== 1)
		{
			return ['found' => null, 'unread' => $cut !== null, 'error' => false];
		}
		if($cut !== null && $match[0][1] + strlen($match[0][0]) >= $cut && self::readsTheEnd($value))
		{
			return ['found' => null, 'unread' => true, 'error' => false];
		}
		
		return ['found' => $match[0][0], 'unread' => false, 'error' => false];
	}
	
	/**
	 * A pattern every match of which opens with one word
	 * (RegexGate::opening()) read whole a start at a time: each place the
	 * word stands, ASCII case folded, is one start, run anchored there; no
	 * other byte starts a match. A start is charged before it runs what it
	 * costs reading as far as it can, to the free byte past `bounded` of them
	 * or the subject's end (`under` at the power of two that reach rounds up
	 * to, or `cost` and `slope` a byte past Kernel::RUN_COST_MAX), and
	 * Facts::WORD_START_WEIGHT for it and for each search for a free byte,
	 * its match limit
	 * that weight; one the budget pays for in part runs on what is left, its
	 * match limit that, so PCRE stops it there (a match it reaches early
	 * still answers: `select` at the start of 4 MiB with `from` near its
	 * end). Under the JIT, which reaches here only for a pattern it
	 * runs as slowly as the interpreter (RegexGate::loops()), the charge is
	 * Facts::INTERPRETED_WEIGHT_JIT times as much. The first start that matches
	 * answers, as an unanchored run's leftmost match would. The fold and the
	 * search are a scan, charged as one. Null where the request's linear
	 * budget ends first or PCRE gives up: the floor's answer stands
	 *
	 * @param array{word: string, cost: int, slope: int, under: list<int>, free: string, bounded: int} $opening
	 * @return ?array{found: ?string, unread: bool, error: bool}
	 */
	protected static function wordRead(
		string $pattern,
		string $value,
		string $subject,
		array $opening,
		Facts $facts,
		bool $extra,
		bool $jit,
	): ?array
	{
		$length = strlen($subject);
		if($facts->spendLinear(self::needsWeighted($length, $jit), $extra, $jit) === false)
		{
			return null;
		}
		$scale = $jit ? Facts::INTERPRETED_WEIGHT_JIT : 1;
		// ASCII alone folds, as the word is named and as the engine folds a pattern's ASCII letters
		$folded = strtolower($subject);
		$word = $opening['word'];
		// the free bytes found so far, from the first at or past the start on, and where the search for them goes on
		$stops = [];
		$next = 0;
		$scanned = 0;
		for($at = strpos($folded, $word); $at !== false; $at = strpos($folded, $word, $at + 1))
		{
			while($next < count($stops) && $stops[$next] < $at)
			{
				$next++;
			}
			// the list keeps what starts to come may still need
			if($next > 4096)
			{
				[$stops, $next] = [array_slice($stops, $next), 0];
			}
			$scanned = max($scanned, $at);
			$searches = 0;
			while($opening['free'] !== '' && count($stops) - $next <= $opening['bounded'] && $scanned < $length)
			{
				$stop = $scanned + strcspn($subject, $opening['free'], $scanned);
				$scanned = $stop + 1;
				$searches++;
				if($stop < $length)
				{
					$stops[] = $stop;
				}
			}
			$end = count($stops) - $next > $opening['bounded'] ? $stops[$next + $opening['bounded']] + 1 : $length;
			// one start reads to that end at most: below RUN_COST_MAX it costs what a start reading the power of two that reach
			// rounds up to does, past it `slope` a byte more; or it reads as far as what is left lets it
			$reach = $end - $at;
			$cost = $reach < self::RUN_COST_MAX ? $opening['under'][$reach <= 1 ? 0 : strlen(decbin($reach - 1))] ?? $opening['cost']
				: $opening['cost'] + $opening['slope'] * ($reach - self::RUN_COST_MAX);
			$steps = min(
				$cost + (1 + $searches) * Facts::WORD_START_WEIGHT,
				intdiv($facts->linearLeft($extra, $jit), $scale),
			);
			if($steps < $opening['under'][0] + Facts::WORD_START_WEIGHT
				|| $facts->spendLinear($steps * $scale, $extra, $jit) === false)
			{
				return null;
			}
			$run = self::regexRun(
				$pattern . 'A',
				$value,
				$subject,
				null,
				min(max($steps, Facts::MATCH_LIMIT_MIN), Facts::MATCH_LIMIT_MAX),
				$at,
			);
			if($run['error'])
			{
				return null;
			}
			if($run['found'] !== null)
			{
				return $run;
			}
		}
		
		return ['found' => null, 'unread' => false, 'error' => false];
	}
	
	/**
	 * A lean pattern whose every match holds one of a few words
	 * (RegexGate::literals()) at most `back` bytes past its start
	 * (RegexGate::literalsBack()), read whole a start at a time where its
	 * whole run weighs more than the request may still spend, or more than a
	 * share of it (Facts::HEAVY_READ_SHARE) where this read costs less than
	 * the read in a line ($cap), from a pool of its own: each place a
	 * word stands, ASCII case folded, and each byte up to `back` before it
	 * that a match can start on (RegexGate::firstBytes()) is a start, each
	 * once and in order, run anchored there; no other byte starts a match.
	 * The first start that matches answers, as the unanchored run's leftmost
	 * match would. The fold, the count of its bytes, each word's search and the
	 * first bytes' count the whole run's weighing made are scans, each stop of
	 * a search at a byte its word opens with Facts::WORD_HIT_BYTES more,
	 * charged with the subject. Then the bytes as the whole run reads them
	 * (linearWeighted()), the places and the starts are counted, each place
	 * Facts::WORD_START_WEIGHT and each start what one of the whole run weighs
	 * and Facts::WORD_START_WEIGHT for its call, the call and the place
	 * Facts::INTERPRETED_WEIGHT_JIT times as much under the JIT (wordRead()), and paid for before any
	 * start runs, as a whole run is: a count stops where it passes what the
	 * pool may still spend, the places it went through paid for and no start
	 * run. Every charge is the pool's (Facts::spendWords()), never the budget
	 * a whole read spends, so each rule after reads as it would without this
	 * read. Null for any other pattern, where the pool cannot pay or the
	 * count passes $cap (that count paid for as one past the pool), or where
	 * PCRE gives up: the floor's answer stands
	 *
	 * @param array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>, floor: bool, back: ?int} $weighs
	 * @return ?array{found: ?string, unread: bool, error: bool}
	 */
	protected static function wordsRead(
		string $pattern,
		string $value,
		string $subject,
		array $weighs,
		Facts $facts,
		bool $jit,
		?int $cap = null,
	): ?array
	{
		$words = $weighs['literals'] ?? [];
		$back = $weighs['back'] ?? null;
		if($words === [] || $back === null || $weighs['lean'] === false || $weighs['width'] !== null)
		{
			return null;
		}
		$length = strlen($subject);
		$first = $weighs['first'];
		// the fold, the count of its bytes, a search a word and the count of the first bytes: scans, done whatever follows
		$scanned = $length * (2 + count($words) + strlen((string)$first));
		$paid = self::needsWeighted($scanned, $jit);
		// where its read in a line fits, the way is taken only while it costs less than that read
		$cap??= PHP_INT_MAX;
		if($paid > $cap || $facts->spendWords($paid, $jit) === false)
		{
			return null;
		}
		// ASCII alone folds, as the gate names the words and as the engine folds a pattern's ASCII letters
		$folded = strtolower($subject);
		// each search stops at every byte its word opens with: those stops are paid for too, before it runs
		$bytes = count_chars($folded, 1);
		foreach($words as $word)
		{
			$scanned+= ($bytes[ord($word[0])] ?? 0) * Facts::WORD_HIT_BYTES;
		}
		// the scans and their stops past what the scans paid above
		$scans = self::needsWeighted($scanned, $jit);
		if($scans > $cap || $facts->spendWords($scans - $paid, $jit) === false)
		{
			return null;
		}
		$scale = $jit ? Facts::INTERPRETED_WEIGHT_JIT : 1;
		$call = Facts::WORD_START_WEIGHT * $scale;
		// a start of the whole run (linearWeighted()), and its call
		$start = $weighs['linear'] + ($jit ? Facts::LINEAR_BASE_JIT : Facts::LINEAR_BASE_INTERPRETED)
			+ intdiv(
				strlen($value) * ($jit ? Facts::WIDTH_QUARTERS_JIT : Facts::LEAN_QUARTERS_INTERPRETED) + 3,
				4,
			) + $call;
		// a start reads no more than the subject at its weight a byte: the match limit of each
		$limit = min(max($length * $start, Facts::MATCH_LIMIT_MIN), Facts::MATCH_LIMIT_MAX);
		$places = [];
		foreach($words as $word)
		{
			$places[] = strpos($folded, $word);
		}
		// the bytes as the whole run reads them; the starts in order, and what they and the places cost, counted no further
		// than the pool can pay
		$starts = [];
		// the places the count went through, what counting them cost: paid even where no start runs
		$counted = 0;
		$cost = intdiv($length * ($jit ? Facts::LINEAR_SCAN_HALVES_JIT : Facts::LINEAR_SCAN_HALVES_INTERPRETED) + 1, 2);
		// the count stops past the pool's rest, or past the cap beyond the scans
		$left = min($facts->wordsLeft($jit), $cap - $scans);
		$next = 0;
		while(true)
		{
			// the nearest place a word stands; every word standing there moves on past it
			$place = null;
			foreach($places as $at)
			{
				$place = $at !== false && ($place === null || $at < $place) ? $at : $place;
			}
			if($place === null)
			{
				break;
			}
			foreach($places as $index => $at)
			{
				if($at === $place)
				{
					$places[$index] = strpos($folded, $words[$index], $place + 1);
				}
			}
			$cost+= $call;
			$counted+= $call;
			for($at = max($next, $place - $back); $at <= $place; $at++)
			{
				if($first === null || strpos($first, $subject[$at]) !== false)
				{
					$starts[] = $at;
					$cost+= $start;
				}
			}
			$next = $place + 1;
			if($cost > $left)
			{
				$facts->spendWords(min($counted, $left), $jit);
				
				return null;
			}
		}
		if($facts->spendWords($cost, $jit) === false)
		{
			return null;
		}
		foreach($starts as $at)
		{
			$run = self::regexRun($pattern . 'A', $value, $subject, null, $limit, $at);
			if($run['error'])
			{
				return null;
			}
			if($run['found'] !== null)
			{
				return $run;
			}
		}
		
		return ['found' => null, 'unread' => false, 'error' => false];
	}
	
	/**
	 * A pattern of two words with one counted class between them
	 * (RegexGate::gap(): `select.+from`) read whole where the read it has
	 * here ended short or weighs more than a share of what is left
	 * (Facts::HEAVY_READ_SHARE), from a pool of its own (Facts::spendGap()),
	 * so every other read, the reads by words' starts among them, reads as
	 * it would without it: each place the first word stands, ASCII case
	 * folded, in order, beside the second word's first place at least the
	 * class's `min` past it and the first byte past it the class leaves out.
	 * Where that place stands no further than that byte and within `max`, a
	 * match may start at the first word's place, and the pattern runs
	 * anchored there; nowhere else can one start. So the first run that
	 * matches answers, as the unanchored run's leftmost match would, and no
	 * such place left is no match. The fold, the count of its bytes, the
	 * words' searches and the search for the bytes the class leaves out are
	 * scans, each stop of a word's search at a byte it opens with
	 * Facts::WORD_HIT_BYTES more, charged to each read in full; each place of
	 * either word and each search for that byte Facts::GAP_PLACE_WEIGHT and
	 * one more for every 8 bytes of the longer word, and a run the bytes it
	 * reads to that byte or `max`, each once more for every byte of the
	 * second word it tries there, and its call (Facts::WORD_START_WEIGHT),
	 * both Facts::INTERPRETED_WEIGHT_JIT times as much under the JIT (wordsRead()). A walk that
	 * passes what the pool may still spend stops, the rest of the pool paid:
	 * null, as where PCRE gives up, and the value stays as the read before
	 * it left it
	 *
	 * @param array{one: string, two: string, stops: string, min: int, max: ?int} $gap
	 * @return ?array{found: ?string, unread: bool, error: bool}
	 */
	protected static function gapRead(
		string $pattern,
		string $value,
		string $subject,
		array $gap,
		Facts $facts,
		bool $jit,
	): ?array
	{
		['one' => $one, 'two' => $two, 'stops' => $stops, 'min' => $min, 'max' => $max] = $gap;
		$length = strlen($subject);
		// the fold, the count of its bytes, the two words' searches and the stops' search: scans, done whatever follows
		if($facts->spendGap(self::needsWeighted($length * 5, $jit), $jit) === false)
		{
			return null;
		}
		// ASCII alone folds, as the gate names the words and as the engine folds a pattern's ASCII letters
		$folded = strtolower($subject);
		// each search stops at every byte its word opens with: those stops are paid for too, before it runs
		$bytes = count_chars($folded, 1);
		$hits = (($bytes[ord($one[0])] ?? 0) + ($bytes[ord($two[0])] ?? 0)) * Facts::WORD_HIT_BYTES;
		if($facts->spendGap(self::needsWeighted($hits, $jit), $jit) === false)
		{
			return null;
		}
		$scale = $jit ? Facts::INTERPRETED_WEIGHT_JIT : 1;
		$call = Facts::WORD_START_WEIGHT * $scale;
		// a place costs its search's call and step, and the compare of its word at it
		$place = (Facts::GAP_PLACE_WEIGHT + intdiv(max(strlen($one), strlen($two)), 8)) * $scale;
		$left = $facts->gapLeft($jit);
		// what the walk counted since it last paid
		$cost = 0;
		$second = strpos($folded, $two);
		$stop = -1;
		for($at = strpos($folded, $one); $at !== false && $second !== false; $at = strpos($folded, $one, $at + 1))
		{
			$cost+= $place;
			$from = $at + strlen($one);
			// the second word's first place the class can reach from here: one before it serves no later start either
			while($second !== false && $second < $from + $min)
			{
				$second = strpos($folded, $two, $second + 1);
				$cost+= $place;
			}
			// the first byte past the first word the class leaves out, which holds for every start before it
			if($stop < $from)
			{
				$stop = $from + strcspn($subject, $stops, $from);
				// that search's call and step cost what a place's do
				$cost+= $place;
			}
			$fits = $second !== false && $second <= $stop && ($max === null || $second <= $from + $max);
			// one run reads the class to that byte or its max, and tries the second word at each byte on its way back
			$steps = $fits ? (min($stop, $max === null ? $length : $from + $max) - $at + strlen($two)) * (1 + strlen($two)) + $call : 0;
			if($cost + $steps > $left)
			{
				$facts->spendGap($left, $jit);
				
				return null;
			}
			if($fits === false)
			{
				continue;
			}
			if($facts->spendGap($cost + $steps, $jit) === false)
			{
				return null;
			}
			$cost = 0;
			$left = $facts->gapLeft($jit);
			$run = self::regexRun(
				$pattern . 'A',
				$value,
				$subject,
				null,
				min(max($steps, Facts::MATCH_LIMIT_MIN), Facts::MATCH_LIMIT_MAX),
				$at,
			);
			if($run['error'])
			{
				return null;
			}
			if($run['found'] !== null)
			{
				return $run;
			}
		}
		if($facts->spendGap($cost, $jit) === false)
		{
			return null;
		}
		
		return ['found' => null, 'unread' => false, 'error' => false];
	}
	
	/**
	 * Whether a pattern runs in a line on the engine here, so it reads a
	 * value whole within Facts::spendLinear(): one without a quantifier
	 * (RegexGate::width()), under the JIT one whose early exit it keeps
	 * (RegexGate::loops() false), and anywhere a lean one (RegexGate::lean())
	 *
	 * @param array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>, floor: bool} $weighs
	 */
	protected static function linearHere(
		array $weighs,
		?bool $jit = null,
	): bool
	{
		return $weighs['width'] !== null || (($jit ?? Facts::jit()) && $weighs['loops'] === false) || $weighs['lean'];
	}
	
	/**
	 * A subject weighted for Facts::spendLinear() under a quantified
	 * pattern: each byte its pattern's cost with every unbounded quantifier
	 * read once, plus what a start costs a byte here (Facts::LINEAR_BASE_JIT,
	 * Facts::LINEAR_BASE_INTERPRETED). A lean pattern that names its few
	 * first bytes (RegexGate::firstBytes()) starts only on them, and the
	 * gate lets a few starts at most read any byte (RegexGate::lean()): its
	 * starts are counted, each that cost and its pattern's bytes as atoms
	 * (Facts::WIDTH_QUARTERS_JIT, Facts::LEAN_QUARTERS_INTERPRETED), every
	 * other byte from the first start on its scan and read
	 * (Facts::LINEAR_SCAN_HALVES_JIT, Facts::LINEAR_SCAN_HALVES_INTERPRETED),
	 * a byte before it a scan (needsWeighted()) — so an honest body is
	 * weighed by the starts it holds, while one of starts weighs no less
	 *
	 * @param array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>, floor: bool} $weighs
	 */
	public static function linearWeighted(
		string $subject,
		array $weighs,
		string $value,
		?bool $jit = null,
	): int
	{
		$bytes = strlen($subject);
		$jit??= Facts::jit();
		$start = $weighs['linear'] + ($jit ? Facts::LINEAR_BASE_JIT : Facts::LINEAR_BASE_INTERPRETED);
		if($weighs['lean'] === false || $weighs['first'] === null)
		{
			return $bytes * ($jit ? $start : max($start, Facts::LINEAR_COST_MIN_INTERPRETED));
		}
		$starts = 0;
		$first = $weighs['first'];
		for($at = strlen($first) - 1; $at >= 0; $at--)
		{
			$starts+= substr_count($subject, $first[$at]);
		}
		// no start reads a byte before the first one: the engine only scans for it
		$before = strcspn($subject, $first);
		$halves = $jit ? Facts::LINEAR_SCAN_HALVES_JIT : Facts::LINEAR_SCAN_HALVES_INTERPRETED;
		$quarters = $jit ? Facts::WIDTH_QUARTERS_JIT : Facts::LEAN_QUARTERS_INTERPRETED;
		
		return self::needsWeighted($before, $jit) + intdiv(
			($bytes - $before) * $halves + 1,
			2,
		) + $starts * ($start + intdiv(
			strlen($value) * $quarters + 3,
			4,
		));
	}
	
	/**
	 * A subject weighted for Facts::spendLinear() under a pattern without a
	 * quantifier: its bytes scanned (one each under the JIT,
	 * Facts::WIDTH_SCAN_INTERPRETED to one without it), and each start one
	 * more and its atoms, every branch's (RegexGate::tried()), a few quarters each
	 * (Facts::WIDTH_QUARTERS_JIT, Facts::WIDTH_QUARTERS_INTERPRETED). A
	 * start is a byte the pattern can start on: where it names a few
	 * (RegexGate::firstBytes()) they are counted, else every byte is one —
	 * the visitor chooses the subject, so `.` 299 times reads every byte 300
	 * times, while `<\?php` over a page of HTML reads its `<`
	 *
	 * @param array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>, floor: bool} $weighs
	 */
	public static function widthWeighted(
		string $subject,
		array $weighs,
		?bool $jit = null,
	): int
	{
		$bytes = strlen($subject);
		$starts = $bytes;
		if($weighs['first'] !== null)
		{
			$starts = 0;
			foreach(str_split($weighs['first']) as $byte)
			{
				$starts+= substr_count($subject, $byte);
			}
		}
		$jit??= Facts::jit();
		$scan = $jit ? $bytes : intdiv($bytes + Facts::WIDTH_SCAN_INTERPRETED - 1, Facts::WIDTH_SCAN_INTERPRETED);
		$quarters = $jit ? Facts::WIDTH_QUARTERS_JIT : Facts::WIDTH_QUARTERS_INTERPRETED;
		
		// every branch a start tries: an alternation's atoms add up (RegexGate::tried())
		return $scan + $starts * (1 + intdiv((int)($weighs['tried'] ?? $weighs['width']) * $quarters + 3, 4));
	}
	
	/**
	 * Whether a subject lacks every byte of one of the sets a pattern needs
	 * (RegexGate::needs()), $scanned the bytes the scans read to tell: each
	 * set's scan stops at its first byte found; $length, the bytes of it a
	 * pattern reads (all of it where null)
	 *
	 * @param list<string> $needs
	 */
	protected static function lacks(
		string $subject,
		array $needs,
		int &$scanned = 0,
		?int $length = null,
	): bool
	{
		$length??= strlen($subject);
		$scanned = 0;
		foreach($needs as $set)
		{
			$at = strcspn($subject, $set, 0, $length);
			if($at === $length)
			{
				$scanned+= $length;
				
				return true;
			}
			$scanned+= $at + 1;
		}
		
		return false;
	}
	
	/**
	 * Whether a subject holds none of the runs a pattern's every match holds
	 * one of (RegexGate::literals()), ASCII case folded, the bytes the
	 * searches read added to $scanned: each search stops where its run is
	 * found
	 *
	 * @param list<string> $literals
	 */
	protected static function lacksLiterals(
		string $subject,
		array $literals,
		int &$scanned,
	): bool
	{
		$length = strlen($subject);
		foreach($literals as $literal)
		{
			// a run with a letter is searched case folded, ASCII alone as PCRE's `i` folds it; the gate names it lowercase
			$at = strcspn($literal, 'abcdefghijklmnopqrstuvwxyz') < strlen($literal) ? stripos($subject, $literal) : strpos($subject, $literal);
			if($at !== false)
			{
				$scanned+= $at + strlen($literal);
				
				return false;
			}
			$scanned+= $length;
		}
		
		return true;
	}
	
	/**
	 * Bytes a needs() scan read (lacks()), weighted for Facts::spendLinear():
	 * Facts::NEEDS_SCAN_BYTES_JIT or Facts::NEEDS_SCAN_BYTES_INTERPRETED of
	 * them to a weighted byte, rounded up
	 */
	public static function needsWeighted(
		int $scanned,
		?bool $jit = null,
	): int
	{
		$bytes = ($jit ?? Facts::jit()) ? Facts::NEEDS_SCAN_BYTES_JIT : Facts::NEEDS_SCAN_BYTES_INTERPRETED;
		
		return intdiv($scanned + $bytes - 1, $bytes);
	}
	
	/**
	 * Whether a pattern reads the subject's end — an unescaped `$`, or `\b`
	 * or `\B`, outside a class (the dialect has no lookarounds): only such a
	 * pattern can match at the cut where it would not on the whole subject
	 */
	protected static function readsTheEnd(
		string $pattern,
	): bool
	{
		$inClass = false;
		$n = strlen($pattern);
		for($i = 0; $i < $n; $i++)
		{
			$char = $pattern[$i];
			if($char === '\\')
			{
				$next = $pattern[$i + 1] ?? '';
				if($inClass === false && ($next === 'b' || $next === 'B'))
				{
					return true;
				}
				$i++;
			}
			elseif($inClass)
			{
				$inClass = $char !== ']';
			}
			elseif($char === '[')
			{
				$inClass = true;
			}
			elseif($char === '$')
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether the pull side beside this file (pullFile()) is loaded and of
	 * this build (PAIR): what a pull, the gate and a record another kernel
	 * version wrote need. Loads it the first time it is asked (loadPull())
	 */
	public static function paired(): bool
	{
		return self::loadPull();
	}
	
	/**
	 * Why the pull side is not this kernel's — its file missing, unreadable,
	 * of another build or failing to load — '' where it is: what a host tells
	 * its administrator, as the kernel pulls nothing meanwhile. Loads
	 * nothing: loadPull()'s answer once asked, else the file's first bytes'
	 */
	public static function pairFault(): string
	{
		return self::$pairFault ?? self::pairChecked();
	}
	
	/**
	 * The pull side loaded, once a process: only a file that names this
	 * build in its first bytes (pairChecked()) is compiled — one of another
	 * build never declares its classes here — and its classes are asked the
	 * same after, as opcache may hold another copy than the file. Never
	 * throws: a file that does not compile (a half-copied one) is a fault
	 * too, kept for pairFault()
	 */
	public static function loadPull(): bool
	{
		if(self::$pairFault !== null)
		{
			return self::$pairFault === '';
		}
		$fault = self::pairChecked();
		if($fault === '')
		{
			try
			{
				include_once self::pullFile();
				// opcache may answer for the file with a copy it compiled before the file was replaced
				$fault = class_exists(Pull::class, false) && class_exists(RegexGate::class, false) && Pull::PAIR === self::PAIR ? ''
					: basename(self::pullFile()) . ' is of another build';
			}
			catch(Throwable $e)
			{
				$fault = basename(self::pullFile()) . ' does not load: ' . $e->getMessage();
			}
		}
		self::$pairFault = $fault;
		
		return $fault === '';
	}
	
	/** the pull side's file: beside this one, its name with `-pull` (Shield-pull.php, Kernel-pull.php) */
	public static function pullFile(): string
	{
		return __DIR__ . '/' . basename(__FILE__, '.php') . '-pull.php';
	}
	
	/** what the pull file's first bytes say of PAIR: '' where they name it, else why not */
	protected static function pairChecked(): string
	{
		$file = self::pullFile();
		if(is_file($file) === false)
		{
			return basename($file) . ' is missing';
		}
		// @: a file this process may not read warns; one another process holds locked reads as nothing (Windows)
		$head = is_readable($file) ? @file_get_contents($file, false, null, 0, self::PAIR_HEAD) : false;
		if($head === false || $head === '')
		{
			return basename($file) . ($head === '' && filesize($file) === 0 ? ' is empty' : ' cannot be read');
		}
		
		return str_contains($head, self::PAIR) ? '' : basename($file) . ' is of another build';
	}
	
	/**
	 * What a pattern weighs, asked once per pattern: `width`, its atoms where
	 * it holds no quantifier (RegexGate::width()); `cost`, what one start of
	 * it costs with an unbounded quantifier as Kernel::RUN_COST_MAX, as a
	 * byte budget weighs it (RegexGate::cost()); `linear`, the same with an
	 * unbounded quantifier read once, what a byte of it costs an engine that
	 * runs it in a line (linearWeighted()); `loops`, whether PCRE's JIT
	 * runs it as slowly as its interpreter does (RegexGate::loops());
	 * `lean`, whether a backtracking engine runs it in a line
	 * (RegexGate::lean()); `first`, the few bytes a match can start on
	 * (RegexGate::firstBytes()); `needs`, the byte sets every match holds a
	 * byte of (RegexGate::needs()); `literals`, the byte runs every match
	 * holds one of whole (RegexGate::literals()); `floor`, whether the gate
	 * keeps it only at the floor (RegexGate::floorOnly()), which reads it by
	 * its width, cost and loops alone: no reach, needs, literals or opening,
	 * never lean; `opening`, the word every match opens with and what reading
	 * it a start at a time costs (RegexGate::opening()), which the judge
	 * reads from here alone; `back`, how far into a match the word of
	 * `literals` it holds starts at most (RegexGate::literalsBack()); `gap`,
	 * two words with one counted class between them (RegexGate::gap()),
	 * kept for a pattern the gate keeps at the floor where its class is
	 * every byte or every byte but the newline, as V8 reads both alike
	 * there: such a pattern judges as the 1.0.3 kernel did unless the read
	 * by its words' places (gapRead()) reads it whole within its pool. A
	 * pattern the gate cannot read costs RUN_COST_MAX and is not lean; the
	 * cache is dropped past WEIGHTS_KEPT. Without the pull side (paired())
	 * any pattern weighs WEIGHS_UNPAIRED
	 *
	 * @return array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>, floor: bool}
	 */
	public static function weighs(
		string $value,
		bool $ci,
	): array
	{
		$name = ($ci ? 'i:' : ':') . $value;
		if(isset(self::$weights[$name]) === false)
		{
			// the gate is the pull side's: without it every pattern weighs at its worst, never kept
			if(self::paired() === false)
			{
				return self::WEIGHS_UNPAIRED;
			}
			if(count(self::$weights) >= self::WEIGHTS_KEPT)
			{
				self::$weights = [];
			}
			$weighs = [
				'width' => RegexGate::width($value, $ci),
				'tried' => RegexGate::tried($value, $ci),
				'reach' => RegexGate::reach($value, $ci),
				'cost' => RegexGate::cost($value, $ci, self::RUN_COST_MAX) ?? self::RUN_COST_MAX,
				'linear' => RegexGate::cost($value, $ci, 1) ?? self::RUN_COST_MAX,
				'loops' => RegexGate::loops($value, $ci),
				'lean' => RegexGate::lean($value, $ci),
				'first' => RegexGate::firstBytes($value, $ci),
				'needs' => RegexGate::needs($value, $ci),
				'literals' => RegexGate::literals($value, $ci),
				'floor' => false,
				'opening' => RegexGate::opening($value, $ci),
				'back' => RegexGate::literalsBack($value, $ci),
				'gap' => RegexGate::gap($value, $ci),
			];
			// the walks' finer answers prove nothing of a pattern the gate refused: it reads as the floor reads, each byte at its cost
			self::$weights[$name] = RegexGate::floorOnly($value, $ci)
				? array_replace($weighs, ['reach' => null, 'linear' => $weighs['cost'], 'lean' => false, 'first' => null, 'needs' => [], 'literals' => [], 'floor' => true,
					'opening' => null, 'back' => null, 'gap' => in_array($weighs['gap']['stops'] ?? null, ['', "\n"], true) ? $weighs['gap'] : null])
				: $weighs;
		}
		
		return self::$weights[$name];
	}
	
	/**
	 * A weighing (weighs()) as a stored record keeps it: its fields listed
	 * in WEIGHS_FIELDS' order and encoded, one string a request reads past
	 * at the cost of its bytes alone, decoded only for a pattern it runs
	 * (unpacked()). JSON holds UTF-8 alone and a pattern's bytes need not be
	 * it: its byte strings are written as hex, the opening's and the gap's
	 * byte sets as their runs of consecutive bytes (byteRanges())
	 */
	public static function packed(
		array $weighs,
	): string
	{
		$fields = [];
		foreach(self::WEIGHS_FIELDS as $field)
		{
			$value = $weighs[$field] ?? null;
			$fields[] = match($field)
			{
				'first' => $value === null ? null : bin2hex($value),
				'needs', 'literals' => array_map(bin2hex(...), $value),
				'opening' => $value === null ? null : array_replace($value, ['word' => bin2hex($value['word']), 'free' => self::byteRanges($value['free'])]),
				'gap' => $value === null ? null : array_replace($value, ['one' => bin2hex($value['one']), 'two' => bin2hex($value['two']), 'stops' => self::byteRanges($value['stops'])]),
				default => $value,
			};
		}
		
		return (string)json_encode($fields, JSON_UNESCAPED_SLASHES);
	}
	
	/**
	 * A byte set as its runs of consecutive bytes, each its first and last
	 * byte in hex (packed()): four characters a run, 512 at most, for a set
	 * of every other byte
	 */
	protected static function byteRanges(
		string $set,
	): string
	{
		// the set's bytes in order, each once
		$bytes = count_chars($set, 3);
		$length = strlen($bytes);
		$ranges = '';
		for($at = 0; $at < $length; $at++)
		{
			$from = $at;
			// a run goes on while the next byte is one past its last
			while($at + 1 < $length && ord($bytes[$at + 1]) === ord($bytes[$at]) + 1)
			{
				$at++;
			}
			$ranges.= bin2hex($bytes[$from] . $bytes[$at]);
		}
		
		return $ranges;
	}
	
	/** the byte set its runs hold (byteRanges()), its bytes in order */
	protected static function rangedSet(
		string $ranges,
	): string
	{
		// every byte, in order: a run is a slice of it
		$every = count_chars('', 4);
		$set = '';
		for($at = 0; $at + 4 <= strlen($ranges); $at+= 4)
		{
			$from = (int)hexdec(substr($ranges, $at, 2));
			$set.= substr($every, $from, (int)hexdec(substr($ranges, $at + 2, 2)) - $from + 1);
		}
		
		return $set;
	}
	
	/**
	 * What a pattern weighs by what the pull stored beside it (packed()),
	 * decoded once a process per encoding; anything else stored, or nothing,
	 * is weighed here (weighs())
	 *
	 * @return array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>, floor: bool, opening: ?array{word: string, cost: int, slope: int, under: list<int>, free: string, bounded: int}}
	 */
	public static function unpacked(
		mixed $stored,
		string $value,
		bool $ci,
	): array
	{
		if(is_string($stored) === false)
		{
			return self::weighs($value, $ci);
		}
		if(isset(self::$unpacked[$stored]) === false)
		{
			$fields = json_decode($stored, true);
			if(is_array($fields) === false || count($fields) !== count(self::WEIGHS_FIELDS))
			{
				return self::weighs($value, $ci);
			}
			if(count(self::$unpacked) >= self::WEIGHTS_KEPT)
			{
				self::$unpacked = [];
			}
			$weighs = array_combine(self::WEIGHS_FIELDS, $fields);
			// the bytes packed() wrote as hex, the opening's byte set as its runs
			$weighs['first'] = $weighs['first'] === null ? null : (string)hex2bin($weighs['first']);
			$weighs['needs'] = array_map(static fn(string $set): string => (string)hex2bin($set), $weighs['needs']);
			$weighs['literals'] = array_map(
				static fn(string $run): string => (string)hex2bin($run),
				$weighs['literals'],
			);
			$opening = $weighs['opening'];
			$weighs['opening'] = $opening === null ? null : array_replace($opening, ['word' => (string)hex2bin($opening['word']), 'free' => self::rangedSet($opening['free'])]);
			$gap = $weighs['gap'];
			$weighs['gap'] = $gap === null ? null : array_replace($gap, ['one' => (string)hex2bin($gap['one']), 'two' => (string)hex2bin($gap['two']), 'stops' => self::rangedSet($gap['stops'])]);
			self::$unpacked[$stored] = $weighs;
		}
		
		return self::$unpacked[$stored];
	}
	
	/**
	 * Bytes a pattern reads weighted by what one start of it costs, over
	 * Kernel::RUN_COST_MAX and rounded up: one with `+` weighs them at
	 * least once (`\w+x` 1, `\w{1,4}\w+x` 4), one of counts alone by its cost
	 * (`\w{1,4}\w{1,4}x` 1/64). A start in a value shorter than
	 * RUN_COST_MAX reads no further than its end, so there an unbounded
	 * quantifier weighs the value's length: the cost is taken between the
	 * one that reads an unbounded quantifier once and the one that reads it
	 * RUN_COST_MAX times, in step with the length — never less than either
	 * would charge, as the cost grows at least that fast with the reach;
	 * $weighs, what the pull weighed the pattern at
	 *
	 * @param ?array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>, floor: bool} $weighs
	 */
	public static function weighted(
		int $bytes,
		string $value,
		bool $ci,
		?array $weighs = null,
	): int
	{
		$weighs??= self::weighs($value, $ci);
		$cost = $bytes >= self::RUN_COST_MAX ? $weighs['cost']
			: $weighs['linear'] + intdiv(max($weighs['cost'] - $weighs['linear'], 0) * $bytes + self::RUN_COST_MAX - 1, self::RUN_COST_MAX);
		
		return intdiv($bytes * $cost + self::RUN_COST_MAX - 1, self::RUN_COST_MAX);
	}
	
	/**
	 * Whether a URL takes a browser to another host than $host, read as a
	 * browser reads it: every tab and newline dropped, control characters
	 * and spaces at either end too; two slashes or backslashes in any mix
	 * open an authority, so does a special scheme (http, https, ftp, ws, wss)
	 * with or without its slashes; any other scheme (javascript:, data:)
	 * leaves the site too. A relative path stays; an unknown $host makes
	 * every authority another host's
	 */
	public static function offsite(
		string $url,
		string $host,
	): bool
	{
		$url = trim(str_replace(["\t", "\n", "\r"], '', $url), "\x00..\x20");
		if(preg_match('~^([a-zA-Z][a-zA-Z0-9+.\-]*):(.*)$~sD', $url, $scheme) === 1)
		{
			if(in_array(strtolower($scheme[1]), self::SPECIAL_SCHEMES, true) === false)
			{
				return true;
			}
			
			return self::otherHost(self::authorityHost(ltrim($scheme[2], '/\\')), $host);
		}
		if(preg_match('~^[/\\\\]{2}~', $url) === 1)
		{
			return self::otherHost(self::authorityHost(ltrim($url, '/\\')), $host);
		}
		
		return false;
	}
	
	/** the host an authority names: up to its path, query or fragment, after any user part, without its port, lower case, no trailing dot */
	protected static function authorityHost(
		string $authority,
	): string
	{
		$authority = (string)(preg_split('~[/\\\\?#]~', $authority, 2)[0] ?? '');
		$at = strrpos($authority, '@');
		$hostPort = $at === false ? $authority : substr($authority, $at + 1);
		
		return Facts::hostOf($hostPort);
	}
	
	/** whether an authority's host is not the request's: an empty one counts as another, and so does every one when the request named none */
	protected static function otherHost(
		string $found,
		string $host,
	): bool
	{
		return $found === '' || $found !== $host;
	}
	
	/** a value in a list, ASCII case folded or not */
	protected static function among(
		string $value,
		array $list,
		bool $ci,
	): bool
	{
		foreach($list as $item)
		{
			if(is_string($item) && ($ci ? strcasecmp($item, $value) === 0 : $item === $value))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * One rule over one subject: the fragment that matched, or null. The
	 * literal ops fold ASCII only; regex runs as `~…~D[i]`, never `u`; a
	 * pattern the engine refuses matches nothing
	 */
	public static function match(
		array $rule,
		string $subject,
	): ?string
	{
		$value = (string)($rule['value'] ?? '');
		$ci = ($rule['ci'] ?? true) === true;
		switch($rule['op'] ?? '')
		{
			case Ruleset::OP_EQUALS:
				return ($ci ? strcasecmp($value, $subject) === 0 : $value === $subject) ? $subject : null;
			case Ruleset::OP_PREFIX:
				$hit = $ci ? strlen($subject) >= strlen($value) && strncasecmp($value, $subject, strlen($value)) === 0 : str_starts_with($subject, $value);
				
				return $hit ? substr($subject, 0, strlen($value)) : null;
			case Ruleset::OP_CONTAINS:
				$at = $ci ? stripos($subject, $value) : strpos($subject, $value);
				
				return $at === false ? null : substr($subject, $at, strlen($value));
			case Ruleset::OP_CIDR:
				return self::inCidr($value, $subject) ? $subject : null;
			case Ruleset::OP_REGEX:
				// a pattern PCRE refuses matches nothing, as does one past the cut without the JIT
				return self::regexFind($value, $ci, $subject, false)['found'];
			default:
				return null;
		}
	}
	
	/** an address in a prefix (`10.0.0.0/8`, `2001:db8::/32`) or equal to a bare one — v4 and v6, never a name */
	public static function inCidr(
		string $cidr,
		string $address,
	): bool
	{
		$cidr = trim($cidr);
		$slash = strpos($cidr, '/');
		$prefix = Ruleset::pack($slash === false ? $cidr : substr($cidr, 0, $slash));
		$packed = Ruleset::pack(trim($address));
		// different lengths: a v4 address never sits in a v6 prefix, nor the reverse
		if($prefix === false || $packed === false || strlen($packed) !== strlen($prefix))
		{
			return false;
		}
		$max = strlen($prefix) * 8;
		// a bare address compares every bit
		$bits = $max;
		if($slash !== false)
		{
			$given = substr($cidr, $slash + 1);
			// a prefix length past 32 (v4) or 128 (v6) matches nothing
			if(preg_match('~^\d{1,3}$~', $given) !== 1 || (int)$given > $max)
			{
				return false;
			}
			$bits = (int)$given;
		}
		// byte by byte under the mask; the last byte the prefix reaches is masked in part
		for($i = 0, $n = strlen($packed); $i < $n && $bits > 0; $i++, $bits-= 8)
		{
			$mask = $bits >= 8 ? 0xFF : (0xFF << (8 - $bits)) & 0xFF;
			if((ord($packed[$i]) & $mask) !== (ord($prefix[$i]) & $mask))
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * The default transport: curl when it is there, streams otherwise. curl's
	 * answer names the address it connected to; never throws
	 */
	protected function transport(
		string $url,
		array $headers,
		int $timeoutMs,
	): array
	{
		try
		{
			if(function_exists('curl_init'))
			{
				$curl = curl_init();
				curl_setopt_array($curl, [
					CURLOPT_URL => $url,
					CURLOPT_RETURNTRANSFER => true,
					CURLOPT_HEADER => true,
					CURLOPT_HTTPHEADER => $headers,
					CURLOPT_USERAGENT => self::USER_AGENT,
					CURLOPT_CONNECTTIMEOUT_MS => $timeoutMs,
					CURLOPT_TIMEOUT_MS => $timeoutMs,
					CURLOPT_NOSIGNAL => true,
				]);
				$raw = curl_exec($curl);
				// no curl_close(): a no-op since PHP 8.0 and deprecated from 8.5, so a
				// host that throws on deprecations would turn every pull into status 0
				$status = (int)curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
				if(is_string($raw) === false)
				{
					return ['status' => 0, 'headers' => [], 'body' => ''];
				}
				
				$answer = ['status' => $status] + self::split($raw);
				// where curl connected: a proxy's address where the environment names one, which learn() keeps none of
				$address = (string)curl_getinfo($curl, CURLINFO_PRIMARY_IP);
				
				return $address === '' ? $answer : $answer + ['address' => $address];
			}
			$context = stream_context_create(['http' => [
				'method' => 'GET',
				'header' => implode("\r\n", $headers) . "\r\nUser-Agent: " . self::USER_AGENT,
				'timeout' => $timeoutMs / 1000,
				// a non-2xx answer (a 304 too) is still read, its status taken from the headers
				'ignore_errors' => true,
				// a redirect is answered, never followed: the key header would go to wherever it points
				'follow_location' => 0,
			]]);
			$body = @file_get_contents($url, false, $context);
			$status = 0;
			$parsed = [];
			// http_get_last_response_headers() from 8.4; the predefined
			// $http_response_header, deprecated from 8.5 and gone in 9, before it
			$lines = function_exists('http_get_last_response_headers')
				? (http_get_last_response_headers() ?? [])
				: ($http_response_header ?? []);
			foreach($lines as $line)
			{
				if(preg_match('~^HTTP/\S+\s+(\d{3})~', $line, $m) === 1)
				{
					$status = (int)$m[1];
				}
				elseif(str_contains($line, ':'))
				{
					[$name, $value] = explode(':', $line, 2);
					$parsed[strtolower(trim($name))] = trim($value);
				}
			}
			
			return ['status' => $status, 'headers' => $parsed, 'body' => is_string($body) ? $body : ''];
		}
		catch(Throwable)
		{
			return ['status' => 0, 'headers' => [], 'body' => ''];
		}
	}
	
	/** a raw HTTP response (with CURLOPT_HEADER) into headers (lowercase names) and body, past any 1xx block */
	public static function split(
		string $raw,
	): array
	{
		$headers = [];
		while(true)
		{
			$at = strpos($raw, "\r\n\r\n");
			if($at === false)
			{
				return ['headers' => $headers, 'body' => $raw];
			}
			$block = substr($raw, 0, $at);
			$raw = substr($raw, $at + 4);
			$lines = explode("\r\n", $block);
			$statusLine = $lines[0] ?? '';
			foreach($lines as $line)
			{
				if(str_contains($line, ':'))
				{
					[$name, $value] = explode(':', $line, 2);
					$headers[strtolower(trim($name))] = trim($value);
				}
			}
			// a 1xx block (100 Continue) is followed by the real one
			if(preg_match('~^HTTP/\S+\s+1\d\d~', $statusLine) !== 1)
			{
				return ['headers' => $headers, 'body' => $raw];
			}
		}
	}
	
	/**
	 * The line a pull held for the pair says (pull()): what is missing and
	 * how the kept ruleset judges until both files are in place — in the
	 * host's log, else in PHP's, as nothing else tells the site's owner
	 */
	protected function unpaired(
		mixed $record,
		?Ruleset $current,
	): void
	{
		$judged = match(true)
		{
			$current === null || $current->usable === false => 'no rules judge',
			($record['weighing'] ?? null) !== self::WEIGHING => 'the kept rules, another kernel version\'s, judge in a reduced way',
			default => 'the kept rules judge, none renewed',
		};
		$line = 'pull not asked: ' . self::pairFault() . '; ' . $judged . ' until ' . basename(__FILE__) . ' and ' . basename(self::pullFile())
			. ' are both in place';
		if($this->log === null)
		{
			error_log('[shield] ' . $line);
			
			return;
		}
		$this->log($line);
	}
	
	protected function log(
		string $line,
	): void
	{
		if($this->log !== null)
		{
			try
			{
				($this->log)('[shield] ' . $line);
			}
			catch(Throwable)
			{
				// the host's log never fails the request
			}
		}
	}
}

/**
 * A GraphQL document, read as far as a mark needs one (Kernel::markOf()):
 * whether a value is a document whose strings are plain, and where its
 * arguments open. The quotes in such a value are the document's own and the
 * words around them its fields' names, so a quote beside a word of SQL says
 * nothing of its caller. And the name behind the `(` of its arguments is an
 * argument's, so `(data:` there begins no link.
 *
 * The grammar is read, not the tokens alone, so that what passes is a
 * statement nowhere a value is put into SQL. In no quotes it is none: each
 * string stands behind a name and a colon, in parentheses. In a statement's
 * single quotes it ends nothing, for it holds none. In double quotes what a
 * statement would run is the strings, and a plain one holds no quote, no
 * backslash, no control byte, nothing that opens a comment in SQL and no
 * word of SQL. A comment holds no quote and no backslash. A page reads a
 * link at a value's beginning or behind the `=` of an attribute: a document
 * begins with `{` or a word of its own, and no `=` stands before its
 * arguments
 */
final class Graphql
{
	/** the words an operation begins with where it does not begin with `{`, and the one a fragment does */
	public const OPERATIONS = ['query', 'mutation', 'subscription'];
	
	public const FRAGMENT = 'fragment';
	
	/** the word before the type a fragment is of */
	public const ON = 'on';
	
	/** how deep selections, lists and objects may nest */
	public const DEPTH = 32;
	
	/** the bytes of one request's documents that are read for their strings (strings()), over all of them */
	public const STRINGS_BYTES = 32768;
	
	/** what a backslash and one letter stand for in a string */
	protected const ESCAPES = [
		'\\"' => '"',
		'\\\\' => '\\',
		'\\/' => '/',
		'\\b' => "\x08",
		'\\f' => "\x0c",
		'\\n' => "\n",
		'\\r' => "\r",
		'\\t' => "\t",
	];
	
	/** the digits a character's number is written with */
	protected const HEX = '0123456789abcdefABCDEF';
	
	/** a name, read at a place, and the bytes one is written with */
	protected const NAME = '~[A-Za-z_][A-Za-z0-9_]*+~A';
	
	protected const NAME_BYTES = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789';
	
	/** a number as a document writes one, read at a place, the bytes one begins with and the ones it is written with */
	protected const NUMBER = '~-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?~A';
	
	protected const NUMBER_START = '-0123456789';
	
	protected const NUMBER_BYTES = '-+.0123456789eE';
	
	/** what a document's parts are set apart by */
	protected const BLANKS = " \t\n\r,";
	
	/** what a plain string holds: no quote, no backslash, no `#` and no control byte */
	protected const STRING = '~[^"\'`\\\\#\x00-\x1f]*+~A';
	
	/** where the look at a comment stops: at a quote or a backslash, which spoil it, and at its line's end */
	protected const COMMENT_STOPS = "\"'`\\\n\r";
	
	protected int $at = 0;
	
	protected int $end;
	
	/** the cut text ended amid a document: what was read is one's beginning */
	protected bool $over = false;
	
	/** a comment held a quote or a backslash */
	protected bool $spoilt = false;
	
	protected int $depth = 0;
	
	/** what the strings hold, a line each */
	protected string $strings = '';
	
	/** @var list<int> where arguments open: the place of each `(` */
	protected array $opens = [];
	
	/** where peek() found a byte last: a second look at that place scans nothing */
	protected int $looked = -1;
	
	/**
	 * @param bool $cut the text is the beginning of a longer one
	 */
	protected function __construct(
		protected string $text,
		protected bool $cut,
	)
	{
		$this->end = strlen($text);
	}
	
	/**
	 * Where the arguments of a GraphQL document open, the place of each
	 * `(`, when the value is a document whose strings are plain; null for
	 * any other value. Only the first Armed::VALUE_BYTES bytes are read: a
	 * longer value may end anywhere, a shorter one is a whole document
	 *
	 * @param ?int $left the bytes a request's pass may still read as GraphQL: a value that no longer fits is not read
	 * @return ?list<int>
	 */
	public static function opens(
		string $value,
		?int &$left = null,
	): ?array
	{
		$cut = strlen($value) > Armed::VALUE_BYTES;
		$text = $cut ? substr($value, 0, Armed::VALUE_BYTES) : $value;
		if($left !== null && strlen($text) > $left)
		{
			return null;
		}
		$reader = new self($text, $cut);
		$read = $reader->document();
		if($left !== null)
		{
			// what was read counts, a document or not
			$left-= $reader->at;
		}
		$plain = $read
			&& $reader->spoilt === false
			&& preg_match(Armed::SQL_WORD, $reader->strings) !== 1;
		
		return $plain ? $reader->opens : null;
	}
	
	/** whether a value is a GraphQL document whose strings are plain */
	public static function plain(
		string $value,
	): bool
	{
		return self::opens($value) !== null;
	}
	
	/**
	 * A text with a blank where each of a document's arguments opens: what
	 * it holds beside their first names
	 *
	 * @param list<int> $opens
	 */
	public static function closed(
		string $text,
		array $opens,
	): string
	{
		foreach($opens as $at)
		{
			$text[$at] = ' ';
		}
		
		return $text;
	}
	
	/**
	 * The strings a GraphQL document holds, in its order, each as its
	 * server hands it to the application: every escape decoded, a block
	 * string without the indent its lines share and without its blank first
	 * and last lines. Read by tokens, not by the grammar: `"`, `"""` and `#`
	 * alone say where a string stands, so whatever a server's lexer reads
	 * as a string is one here, and what stands between them is passed over
	 * unread. [] for a text with no `{` outside its strings and comments:
	 * every operation and every fragment has one, so such a text is no
	 * document (a search field named `query`). $limit strings at most; one
	 * the text ends in is none
	 *
	 * @return list<string>
	 */
	public static function strings(
		string $text,
		int $limit = PHP_INT_MAX,
	): array
	{
		// no string without a quote, and no document without a `{`
		if(str_contains($text, '"') === false || str_contains($text, '{') === false)
		{
			return [];
		}
		$found = [];
		$end = strlen($text);
		$braced = false;
		$at = 0;
		// to the limit, and on to a `{` where none stood yet: that alone says whether what was found counts
		while(count($found) < $limit || $braced === false)
		{
			$at+= strcspn($text, $braced ? '"#' : '"#{', $at);
			if($at >= $end)
			{
				break;
			}
			if($text[$at] === '{')
			{
				$braced = true;
				$at++;
				
				continue;
			}
			if($text[$at] === '#')
			{
				// a comment runs to its line's end, its quotes with it
				$at+= strcspn($text, "\r\n", $at);
				
				continue;
			}
			$block = substr_compare($text, '"""', $at, 3) === 0;
			$close = $block ? self::blockEnd($text, $at + 3) : self::stringEnd($text, $at + 1);
			if($close === null)
			{
				break;
			}
			if(count($found) < $limit)
			{
				$found[] = $block
					? self::block(substr($text, $at + 3, $close - $at - 3))
					: self::unescaped(substr($text, $at + 1, $close - $at - 1));
			}
			$at = $close + ($block ? 3 : 1);
		}
		
		return $braced ? $found : [];
	}
	
	/**
	 * Where the string that opened before $from closes, null where the text
	 * ends first; a backslash takes the byte behind it along
	 */
	protected static function stringEnd(
		string $text,
		int $from,
	): ?int
	{
		$end = strlen($text);
		for($at = $from; $at < $end; $at+= 2)
		{
			$at+= strcspn($text, '"\\', $at);
			if($at < $end && $text[$at] === '"')
			{
				return $at;
			}
		}
		
		return null;
	}
	
	/** where the block string that opened before $from closes, null where the text ends first; `\"""` closes none */
	protected static function blockEnd(
		string $text,
		int $from,
	): ?int
	{
		$close = strpos($text, '"""', $from);
		while($close !== false && $text[$close - 1] === '\\')
		{
			$close = strpos($text, '"""', $close + 3);
		}
		
		return $close === false ? null : $close;
	}
	
	/**
	 * A block string's value: `\"""` is `"""`, the indent its lines share
	 * is taken off each but the first, which stands behind the quotes, and
	 * the blank lines at both ends go. Taking the indent off can make a
	 * pattern match that the text as written does not, so it is taken off
	 * as a server takes it off
	 */
	protected static function block(
		string $raw,
	): string
	{
		$raw = str_replace(['\\"""', "\r\n", "\r"], ['"""', "\n", "\n"], $raw);
		$lines = explode("\n", $raw);
		$common = null;
		$first = null;
		$last = 0;
		foreach($lines as $at => $line)
		{
			$indent = strspn($line, " \t");
			if($indent === strlen($line))
			{
				continue;
			}
			$first??= $at;
			$last = $at;
			if($at > 0 && ($common === null || $indent < $common))
			{
				$common = $indent;
			}
		}
		if($first === null)
		{
			return '';
		}
		$kept = [];
		for($at = $first; $at <= $last; $at++)
		{
			$kept[] = $at === 0 ? $lines[$at] : substr($lines[$at], $common ?? 0);
		}
		
		return implode("\n", $kept);
	}
	
	/**
	 * A string's value, each escape decoded; a backslash that begins none
	 * stays, and what stands behind it is read on
	 */
	protected static function unescaped(
		string $raw,
	): string
	{
		if(str_contains($raw, '\\') === false)
		{
			return $raw;
		}
		if(str_contains($raw, '\\u') === false)
		{
			// one pass over the escapes of one letter
			return strtr($raw, self::ESCAPES);
		}
		$value = '';
		$at = 0;
		for($slash = strpos($raw, '\\'); $slash !== false; $slash = strpos($raw, '\\', $at))
		{
			$value.= substr($raw, $at, $slash - $at);
			$pair = substr($raw, $slash, 2);
			if(isset(self::ESCAPES[$pair]))
			{
				$value.= self::ESCAPES[$pair];
				$at = $slash + 2;
				
				continue;
			}
			[$bytes, $length] = $pair === '\\u' ? self::unicode($raw, $slash) : ['', 0];
			$value.= $length > 0 ? $bytes : '\\';
			$at = $slash + ($length > 0 ? $length : 1);
		}
		
		return $value . substr($raw, $at);
	}
	
	/**
	 * The bytes of the escape that stands at $slash — `\uXXXX`, two of
	 * them that are one character's pair, or `\u{…}` with any number of
	 * digits — and how long it is written; ['', 0] where none stands there.
	 * Half a pair is no character: the replacement character stands for it
	 *
	 * @return array{0: string, 1: int}
	 */
	protected static function unicode(
		string $raw,
		int $slash,
	): array
	{
		if(substr($raw, $slash + 2, 1) === '{')
		{
			$digits = strspn($raw, self::HEX, $slash + 3);
			$counted = ltrim(substr($raw, $slash + 3, $digits), '0');
			// no character's number is written with more than six digits that count
			$written = $digits > 0
				&& substr($raw, $slash + 3 + $digits, 1) === '}'
				&& strlen($counted) <= 6;
			$point = intval($counted, 16);
			if($written === false || $point > 0x10FFFF)
			{
				return ['', 0];
			}
			$length = $digits + 4;
		}
		else
		{
			$point = self::hex4($raw, $slash + 2);
			if($point === -1)
			{
				return ['', 0];
			}
			$length = 6;
			$paired = $point >= 0xD800
				&& $point <= 0xDBFF
				&& substr($raw, $slash + 6, 2) === '\\u';
			$low = $paired ? self::hex4($raw, $slash + 8) : -1;
			if($low >= 0xDC00 && $low <= 0xDFFF)
			{
				$point = 0x10000 + (($point - 0xD800) << 10) + ($low - 0xDC00);
				$length = 12;
			}
		}
		
		return [self::utf8($point >= 0xD800 && $point <= 0xDFFF ? 0xFFFD : $point), $length];
	}
	
	/** the number four hex digits write at a place, -1 where they do not stand there */
	protected static function hex4(
		string $raw,
		int $at,
	): int
	{
		$digits = substr($raw, $at, 4);
		
		return strlen($digits) === 4 && strspn($digits, self::HEX) === 4 ? intval($digits, 16) : -1;
	}
	
	/** a character as UTF-8 */
	protected static function utf8(
		int $point,
	): string
	{
		if($point < 0x80)
		{
			return chr($point);
		}
		if($point < 0x800)
		{
			return chr(0xC0 | ($point >> 6)) . chr(0x80 | ($point & 0x3F));
		}
		if($point < 0x10000)
		{
			return chr(0xE0 | ($point >> 12)) . chr(0x80 | (($point >> 6) & 0x3F)) . chr(0x80 | ($point & 0x3F));
		}
		
		return chr(0xF0 | ($point >> 18))
			. chr(0x80 | (($point >> 12) & 0x3F))
			. chr(0x80 | (($point >> 6) & 0x3F))
			. chr(0x80 | ($point & 0x3F));
	}
	
	/** one definition at least, and nothing else. Every reader below answers $over where it fails: true past a cut */
	protected function document(): bool
	{
		$definitions = 0;
		while(true)
		{
			if($this->peek() === '')
			{
				return $definitions > 0;
			}
			if($this->definition() === false)
			{
				return false;
			}
			if($this->over)
			{
				return true;
			}
			$definitions++;
		}
	}
	
	/** a selection alone, an operation or a fragment */
	protected function definition(): bool
	{
		if($this->peek() === '{')
		{
			return $this->selections();
		}
		$word = $this->name();
		if($word === self::FRAGMENT)
		{
			$name = $this->name();
			$typed = $name !== ''
				&& $name !== self::ON
				&& $this->name() === self::ON
				&& $this->name() !== '';
			if($typed === false)
			{
				return $this->over;
			}
			
			return $this->directives(false) && $this->selections();
		}
		if(in_array($word, self::OPERATIONS, true) === false)
		{
			return $this->over;
		}
		// an operation may carry a name
		$this->name();
		if($this->peek() === '(' && $this->variables() === false)
		{
			return false;
		}
		
		return $this->directives(false) && $this->selections();
	}
	
	/** `{`, one selection at least, `}` */
	protected function selections(): bool
	{
		if($this->take('{') === false)
		{
			return $this->over;
		}
		$this->depth++;
		if($this->depth > self::DEPTH)
		{
			return false;
		}
		$count = 0;
		while(true)
		{
			if($this->take('}'))
			{
				$this->depth--;
				
				return $count > 0;
			}
			if($this->over || $this->selection() === false)
			{
				return $this->over;
			}
			$count++;
		}
	}
	
	/** a field, with or without another name before it, or a spread */
	protected function selection(): bool
	{
		if($this->peek() === '.')
		{
			return $this->spread();
		}
		if($this->name() === '' || ($this->take(':') && $this->name() === ''))
		{
			return $this->over;
		}
		if($this->peek() === '(' && $this->arguments(false) === false)
		{
			return false;
		}
		
		return $this->directives(false) && ($this->peek() !== '{' || $this->selections());
	}
	
	/** `...` and a fragment's name, or a selection of a type's own */
	protected function spread(): bool
	{
		$dots = substr($this->text, $this->at, 3);
		if($dots !== '...')
		{
			// a cut may fall amid the dots
			$this->over = $this->cut && ($dots === '.' || $dots === '..');
			
			return $this->over;
		}
		$this->at+= 3;
		$name = $this->name();
		if($name !== '' && $name !== self::ON)
		{
			return $this->directives(false);
		}
		if($name === self::ON && $this->name() === '')
		{
			return $this->over;
		}
		
		return $this->directives(false) && $this->selections();
	}
	
	/** `(`, one `name: value` at least, `)`; a constant one holds no variable */
	protected function arguments(
		bool $constant,
	): bool
	{
		$this->opens[] = $this->at;
		$this->at++;
		$count = 0;
		while(true)
		{
			if($this->take(')'))
			{
				return $count > 0;
			}
			$valued = $this->over === false
				&& $this->name() !== ''
				&& $this->take(':')
				&& $this->value($constant);
			if($valued === false)
			{
				return $this->over;
			}
			$count++;
		}
	}
	
	/** `(`, one `$name: type` at least, each with or without `= value` and directives, `)` */
	protected function variables(): bool
	{
		$this->at++;
		$count = 0;
		while(true)
		{
			if($this->take(')'))
			{
				return $count > 0;
			}
			$typed = $this->over === false
				&& $this->take('$')
				&& $this->name() !== ''
				&& $this->take(':')
				&& $this->type();
			$whole = $typed
				&& ($this->take('=') === false || $this->value(true))
				&& $this->directives(true);
			if($whole === false)
			{
				return $this->over;
			}
			$count++;
		}
	}
	
	/** a type's name or a list of a type, each with or without `!` */
	protected function type(): bool
	{
		if($this->take('['))
		{
			$this->depth++;
			if($this->depth > self::DEPTH || $this->type() === false || $this->take(']') === false)
			{
				return $this->over;
			}
			$this->depth--;
		}
		elseif($this->name() === '')
		{
			return $this->over;
		}
		$this->take('!');
		
		return true;
	}
	
	/** any number of `@name`, each with or without arguments */
	protected function directives(
		bool $constant,
	): bool
	{
		while($this->take('@'))
		{
			if($this->name() === '')
			{
				return $this->over;
			}
			if($this->peek() === '(' && $this->arguments($constant) === false)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * A string, a number, a list, an object, a name (an enum's value, true,
	 * false, null) or, in no constant, a variable
	 */
	protected function value(
		bool $constant,
	): bool
	{
		$byte = $this->peek();
		if($byte === '"')
		{
			return $this->string();
		}
		if($byte !== '' && str_contains(self::NUMBER_START, $byte))
		{
			return $this->number();
		}
		if($byte === '[' || $byte === '{')
		{
			return $this->nested($byte, $constant);
		}
		if($byte === '$')
		{
			if($constant)
			{
				return false;
			}
			$this->at++;
		}
		
		return $this->name() !== '' || $this->over;
	}
	
	/** a list's values or an object's `name: value`, to the bracket that closes the one it opened with */
	protected function nested(
		string $open,
		bool $constant,
	): bool
	{
		$this->at++;
		$this->depth++;
		if($this->depth > self::DEPTH)
		{
			return false;
		}
		$close = $open === '[' ? ']' : '}';
		while(true)
		{
			if($this->take($close))
			{
				$this->depth--;
				
				return true;
			}
			$named = $open === '[' || ($this->name() !== '' && $this->take(':'));
			if($this->over || $named === false || $this->value($constant) === false)
			{
				return $this->over;
			}
		}
	}
	
	/** a plain string, kept for the look at its words; a block string is none, it holds what it likes */
	protected function string(): bool
	{
		if(substr($this->text, $this->at, 3) === '"""')
		{
			return false;
		}
		$from = $this->at + 1;
		preg_match(self::STRING, $this->text, $found, 0, $from);
		$held = $found[0] ?? '';
		$stop = $from + strlen($held);
		// a quote, a backslash, a control byte or `#`
		if($stop < $this->end && $this->text[$stop] !== '"')
		{
			return false;
		}
		if(str_contains($held, '--') || str_contains($held, '/*'))
		{
			return false;
		}
		$this->strings.= "\n" . $held;
		// one the cut text ends in is read as far as it goes
		$this->over = $stop === $this->end && $this->cut;
		$this->at = min($stop + 1, $this->end);
		
		return $stop < $this->end || $this->over;
	}
	
	/** a number, with no letter and no digit right behind it */
	protected function number(): bool
	{
		// a cut may fall amid a number
		if($this->cut && $this->at + strspn($this->text, self::NUMBER_BYTES, $this->at) === $this->end)
		{
			$this->at = $this->end;
			$this->over = true;
			
			return true;
		}
		if(preg_match(self::NUMBER, $this->text, $found, 0, $this->at) !== 1)
		{
			return false;
		}
		$this->at+= strlen($found[0]);
		$next = $this->at < $this->end ? $this->text[$this->at] : '';
		
		return $next === '' || str_contains(self::NAME_BYTES, $next) === false;
	}
	
	/** the name that stands next, '' for none; one the cut text ends in may be the beginning of any */
	protected function name(): string
	{
		if($this->peek() === '' || preg_match(self::NAME, $this->text, $found, 0, $this->at) !== 1)
		{
			return '';
		}
		$this->at+= strlen($found[0]);
		$this->over = $this->at === $this->end && $this->cut;
		
		return $found[0];
	}
	
	/** whether the byte stands next, which is then passed */
	protected function take(
		string $byte,
	): bool
	{
		if($this->peek() !== $byte)
		{
			return false;
		}
		$this->at++;
		
		return true;
	}
	
	/**
	 * The byte that stands next, blanks, commas and comments passed over;
	 * '' at the end and at a comment that is spoilt
	 */
	protected function peek(): string
	{
		if($this->at === $this->looked)
		{
			return $this->text[$this->at];
		}
		$at = $this->at;
		while($at < $this->end)
		{
			$at+= strspn($this->text, self::BLANKS, $at);
			if($at >= $this->end)
			{
				break;
			}
			if($this->text[$at] !== '#')
			{
				$this->at = $at;
				$this->looked = $at;
				
				return $this->text[$at];
			}
			// a comment runs to its line's end
			$stop = $at + 1 + strcspn($this->text, self::COMMENT_STOPS, $at + 1);
			if($stop < $this->end && $this->text[$stop] !== "\n" && $this->text[$stop] !== "\r")
			{
				$this->spoilt = true;
				$this->at = $at;
				
				return '';
			}
			$at = $stop;
		}
		$this->at = $this->end;
		$this->over = $this->cut;
		
		return '';
	}
}

/**
 * A request the kernel let pass and armed (Kernel::arm()): the marks its
 * values carried and the watching rules it matched, and what the host then
 * saw the site do with it. A witness only watches: nothing here changes a
 * statement, a fetch or an answer. The values are kept to compare with,
 * never reported (extra())
 */
final class Armed
{
	/** the kind a landed request is reported under */
	public const KIND = 'shield_landed';
	
	public const MESSAGE = 'shield saw an armed request land';
	
	public const DATABASE = 'database';
	
	public const FETCH = 'fetch';
	
	public const USERS = 'users';
	
	public const CONTENT = 'content';
	
	public const TIME = 'time';
	
	/** the site's call to an address inside its own network, which the request named, went out (reached()) */
	public const INSIDE = 'inside';
	
	/** the witnesses, in the order a report names them */
	public const WITNESSES = [self::DATABASE, self::FETCH, self::USERS, self::CONTENT, self::TIME, self::INSIDE];
	
	public const MARK_SQL = 'sql';
	
	public const MARK_SLEEP = 'sleep';
	
	public const MARK_PATH = 'path';
	
	public const MARK_WRAPPER = 'wrapper';
	
	public const MARK_OBJECT = 'object';
	
	public const MARK_MARKUP = 'markup';
	
	public const MARK_HOST = 'host';
	
	/**
	 * a role with an administrator's rights, named by a value or a key (Kernel::roleClaimed()); the mark carries
	 * the name as `role`
	 */
	public const MARK_ROLE = 'role';
	
	/** the blanks around a role's name that a value which is the name alone may hold */
	public const ROLE_BLANKS = 8;
	
	/** what the users witness may say */
	public const ADMIN_CREATED = 'admin_created';
	
	public const ROLE_RAISED = 'role_raised';
	
	public const REGISTRATION_OPENED = 'registration_opened';
	
	public const DEFAULT_ROLE_RAISED = 'default_role_raised';
	
	public const USER_WORDS = [
		self::ADMIN_CREATED,
		self::ROLE_RAISED,
		self::REGISTRATION_OPENED,
		self::DEFAULT_ROLE_RAISED,
	];
	
	public const SAW_PASSWD = 'passwd';
	
	public const SAW_SQL_ERROR = 'sql_error';
	
	public const SAW_SECRETS = 'secrets';
	
	public const SAW_ECHO = 'echo';
	
	/** the string values of one request that are looked at for marks */
	public const VALUES_MAX = 64;
	
	/** the elements of one request's bags that are looked at in all, a string or not */
	public const VISITS_MAX = 512;
	
	/** the bytes of one value that are looked at */
	public const VALUE_BYTES = 2048;
	
	/**
	 * The character references one request's pass decodes, over all its
	 * values: past them a value is read as written, so the pass costs no
	 * more for a body made of references
	 */
	public const REFERENCES_MAX = 1024;
	
	/**
	 * The bytes one request's pass reads as GraphQL, over all its values:
	 * a value that no longer fits in them keeps the marks it is written
	 * with, so the pass costs no more for a request made of documents. A
	 * JSON body that is looked at holds no more (BODY_MAX)
	 */
	public const DOCUMENT_BYTES = 4096;
	
	/** a numeric character reference to an ASCII character, decimal or hexadecimal; one to any other character is none */
	public const NUMERIC_REFERENCE = '~&#(?:[xX]0*([0-7]?[0-9a-fA-F])(?![0-9a-fA-F])|0*(1[01][0-9]|12[0-7]|[0-9]{1,2})(?![0-9]));?~';
	
	/** every character the patterns of markup can match: a text that gained none of them holds what it held */
	public const MARKUP_BYTES = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f !\"'(/:<=?`ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
	
	/**
	 * A javascript:, vbscript: or data: scheme at the start or after a
	 * quote, `=` or `(`, control characters and spaces between its letters
	 * passed over as a browser does
	 */
	public const SCHEME = '~(?:^|["\'`=(])[\x00-\x20]*(?:j[\x00-\x20]*a[\x00-\x20]*v[\x00-\x20]*a[\x00-\x20]*s[\x00-\x20]*c[\x00-\x20]*r[\x00-\x20]*i[\x00-\x20]*p[\x00-\x20]*t|v[\x00-\x20]*b[\x00-\x20]*s[\x00-\x20]*c[\x00-\x20]*r[\x00-\x20]*i[\x00-\x20]*p[\x00-\x20]*t|d[\x00-\x20]*a[\x00-\x20]*t[\x00-\x20]*a)[\x00-\x20]*:~i';
	
	/**
	 * A named character reference markup is written with. The look ahead
	 * (two to seven letters, then `;`) and the names by their first letter
	 * end a try early where an `&` begins none of them
	 */
	public const NAMED_REFERENCE = '~&(?=[a-z]{2,7};)(?:a(?:mp|pos)|colon|gt|l(?:t|par)|newline|quot|rpar|tab);~i';
	
	/** what each of them stands for, by its name in lower case */
	public const NAMED = [
		'&lt;' => '<', '&gt;' => '>', '&quot;' => '"', '&apos;' => "'", '&colon;' => ':', '&lpar;' => '(',
		'&rpar;' => ')', '&tab;' => "\t", '&newline;' => "\n", '&amp;' => '&',
	];
	
	/** the named references of one value decoded one by one; a value with more is searched for each name */
	public const NAMED_FEW = 64;
	
	/** how deep a nested bag is walked */
	public const DEPTH = 4;
	
	public const MARKS_MAX = 8;
	
	public const SIGNS_MAX = 4;
	
	public const RULES_MAX = 4;
	
	/**
	 * The declared body size up to which the form and a JSON body are looked
	 * at: the pass decodes such a body where no rule did, and a decode costs
	 * by the byte whatever the body holds
	 */
	public const BODY_MAX = 4096;
	
	/** the shortest and the longest value looked for in a statement */
	public const NEEDLE_MIN = 3;
	
	public const NEEDLE_MAX = 512;
	
	/** the bytes of one statement that are looked at */
	public const STATEMENT_MAX = 65536;
	
	/** the places of one value in one statement that are read */
	public const PLACES_MAX = 8;
	
	/** the bytes of an answer that are kept to look at */
	public const ANSWER_MAX = 262144;
	
	/** the marks the content witness can speak for */
	public const CONTENT_MARKS = [
		self::MARK_PATH,
		self::MARK_WRAPPER,
		self::MARK_SQL,
		self::MARK_SLEEP,
		self::MARK_MARKUP,
	];
	
	/** the shortest markup whose return in the answer counts */
	public const ECHO_MIN = 8;
	
	/** the longest sleep a payload may ask for and still be a mark */
	public const SLEEP_MAX = 30;
	
	/** the hour a witness is reported once in for the same parameters and address, and five times in all */
	public const HOUR = 3600;
	
	public const PER_HOUR = 5;
	
	public const PER_MINUTE = 20;
	
	/** a parameter's name as a report may carry it */
	public const PARAM = '~^[A-Za-z0-9_.\[\]-]{1,64}$~D';
	
	/** a value that can carry no mark holds none of these bytes */
	public const MARK_BYTES = '\'"<:(=&/\\';
	
	/**
	 * A word a statement is written with, standing alone. No two branches
	 * begin with the same letter, so a word that fails after its first
	 * letter is given up at once
	 */
	public const SQL_WORD = '~(?<![A-Za-z0-9_])(?:s(*PRUNE)(?:elect|leep)|u(*PRUNE)(?:nion|pdate)|i(*PRUNE)n(?:sert|to)|d(*PRUNE)(?:elete|rop)|o(*PRUNE)r(?:der)?|a(*PRUNE)nd|h(*PRUNE)aving|w(*PRUNE)(?:here|aitfor)|f(*PRUNE)rom|g(*PRUNE)roup|l(*PRUNE)ike|b(*PRUNE)enchmark|e(*PRUNE)xec)(?![A-Za-z0-9_])~i';
		
	/** a database asked to wait: the word is found first, what may stand before it is looked at after */
	public const SLEEP = '~sleep(?<=(?<![A-Za-z0-9_])sleep|(?<![A-Za-z0-9_])pg_sleep)[\x09-\x0d\x20]*\([\x09-\x0d\x20]*([0-9]{1,2})[\x09-\x0d\x20]*\)|waitfor[\x09-\x0d\x20]+delay[\x09-\x0d\x20]+[\'"]0{1,2}:0{1,2}:([0-9]{1,2})[\'"]~i';
		
	/** two dots at the start or after a slash, and a slash behind them */
	public const CLIMB = '~(?<![^/\\\\])\.\.[/\\\\]~';
	
	/**
	 * A stream wrapper's name and `://`. A name is 3 to 14 letters, digits
	 * and dots, so a run of them that `://` does not end is passed in one
	 * step
	 */
	public const WRAPPER = '~(?<![A-Za-z0-9])(?=[a-z0-9.]{3,14}+://)(?:p(?:hp|har)|expect|z(?:ip|lib)|glob|file|data|compress\.(?:zlib|bzip2)|ogg|rar|ssh2\.[a-z]{2,8})://~i';
		
	public const OBJECT = '~(?:^|[;{|])[OC]:\+?[0-9]{1,9}:"~';
	
	public const PASSWD = '~root:[^:\n]{0,64}:0:0:~';
	
	public const SQL_ERROR = '~You have an error in your SQL syntax|SQLSTATE\[[0-9A-Z]{5}\]|WordPress database error|mysqli?_[a-z_]{3,32}\(\)|PG::[A-Z][A-Za-z]{2,40}Error|ORA-[0-9]{5}|unterminated quoted string|Unclosed quotation mark|SQLITE_ERROR|near "[^"\n]{1,40}": syntax error~';
		
	public const SECRET_NAMES = '~DB_(?:USER|HOST)~';
	
	/** @var array<string, list<string>|array{asked: int, took_ms: int}> what each witness that spoke saw */
	protected array $signs = [];
	
	/** the answer's first bytes as the host handed them (heard()) */
	protected string $answer = '';
	
	/**
	 * @param list<array{param: string, kinds: list<string>, value: string, host: string, asked: int}> $marks
	 *     Kernel::marksOf()
	 * @param list<int> $rules the watching rules the request matched
	 * @param float $started when the request began, in seconds
	 * @param bool $member true for a signed-in caller who is no staff
	 */
	public function __construct(
		protected array $marks,
		protected array $rules,
		protected float $started,
		protected bool $member = false,
		protected string $ip = '',
	)
	{
	}
	
	/** whether a signed-in member sent the request, no visitor */
	public function member(): bool
	{
		return $this->member;
	}
	
	/** whether a mark of one of these kinds was carried */
	protected function carries(
		string ...$kinds,
	): bool
	{
		foreach($this->marks as $mark)
		{
			if(array_intersect($kinds, $mark['kinds']) !== [])
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether what armed the request is a reason to hold it before the site
	 * runs it (Kernel::hold()): a watching rule it matched, a mark of any
	 * kind but MARK_HOST, or a host it named that is inside the site's own
	 * network (Kernel::inside()), whoever the caller is. Any other host it
	 * named arms the fetch witness and holds nothing: a link to another
	 * site is what a referrer, a profile and a webhook's address carry
	 */
	public function holdable(): bool
	{
		if($this->rules !== [])
		{
			return true;
		}
		foreach($this->marks as $mark)
		{
			$other = array_diff($mark['kinds'], [self::MARK_HOST]) !== [];
			if($other || Kernel::inside($mark['host']) !== '')
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether a witness can speak for this request at all: a host watches
	 * only what is wanted, so a request that carried no quote costs no look
	 * at any statement
	 */
	public function wants(
		string $witness,
	): bool
	{
		return match($witness)
		{
			self::DATABASE => $this->carries(self::MARK_SQL),
			self::FETCH, self::INSIDE => $this->carries(self::MARK_HOST),
			self::USERS => true,
			self::CONTENT => $this->carries(...self::CONTENT_MARKS),
			self::TIME => $this->carries(self::MARK_SLEEP),
			default => false,
		};
	}
	
	/** one more word for a witness, each once, SIGNS_MAX at most */
	protected function say(
		string $witness,
		string $word,
	): void
	{
		$said = $this->signs[$witness] ?? [];
		if(in_array($word, $said, true) === false && count($said) < self::SIGNS_MAX)
		{
			$this->signs[$witness] = [...$said, $word];
		}
	}
	
	/**
	 * The database witness: a statement the site runs. It speaks where a
	 * value that carried a quote stands in the statement as it was sent and
	 * that quote opens or closes a string there (quoted()): an escaped value
	 * does not, whatever it holds
	 */
	public function statement(
		string $sql,
	): void
	{
		$sql = strlen($sql) > self::STATEMENT_MAX ? substr($sql, 0, self::STATEMENT_MAX) : $sql;
		foreach($this->marks as $mark)
		{
			$value = $mark['value'];
			$length = strlen($value);
			$sized = $length >= self::NEEDLE_MIN && $length <= self::NEEDLE_MAX;
			if($sized === false || in_array(self::MARK_SQL, $mark['kinds'], true) === false)
			{
				continue;
			}
			$quote = strcspn($value, '\'"');
			$from = 0;
			for($place = 0; $place < self::PLACES_MAX; $place++)
			{
				$at = strpos($sql, $value, $from);
				if($at === false)
				{
					break;
				}
				if(self::quoted($sql, $at + $quote))
				{
					$this->say(self::DATABASE, $mark['param']);
					break;
				}
				$from = $at + 1;
			}
		}
	}
	
	/**
	 * Whether the quote at $at of a statement is the statement's own: it
	 * opens a string, or closes the one it stands in. A quote after a
	 * backslash, one of a doubled pair and one inside a string of another
	 * quote are the string's content. Backticks open and close a name and
	 * take no backslash; comments are not read
	 */
	public static function quoted(
		string $sql,
		int $at,
	): bool
	{
		if($at < 0 || $at >= strlen($sql))
		{
			return false;
		}
		$in = '';
		$i = 0;
		while($i < $at)
		{
			$byte = $sql[$i];
			if($in === '')
			{
				$in = $byte === '\'' || $byte === '"' || $byte === '`' ? $byte : '';
				$i++;
				
				continue;
			}
			// the byte after a backslash, and the second quote of a doubled pair, are content
			$pair = ($byte === '\\' && $in !== '`') || ($byte === $in && ($sql[$i + 1] ?? '') === $in);
			if($pair === false && $byte === $in)
			{
				$in = '';
			}
			$i+= $pair ? 2 : 1;
		}
		// stepped over: the quote was escaped or doubled
		if($i !== $at)
		{
			return false;
		}
		
		return $in === '' || ($in === $sql[$at] && ($sql[$at + 1] ?? '') !== $in);
	}
	
	/**
	 * The fetch witness: a URL the site asks for. It speaks where its host
	 * is one the request itself named, in any spelling of the same address
	 * (Kernel::hostKey()). Whether it spoke
	 */
	public function fetched(
		string $url,
	): bool
	{
		return $this->called($url, self::FETCH);
	}
	
	/**
	 * The inside witness: a URL the site asked for and its call went out —
	 * an answer came, or the request was sent on a connection. It speaks
	 * where the URL's host is one the request itself named and an address
	 * inside the site's own network (Kernel::insideNamed()); a call the
	 * site, its client or its own check refused never went out, so a host
	 * says this only where it knows. Whether it spoke
	 */
	public function reached(
		string $url,
	): bool
	{
		return Kernel::insideNamed(Kernel::urlHost($url), $this->ip) && $this->called($url, self::INSIDE);
	}
	
	/** $witness speaks for every mark whose host a URL names, in any spelling of the same address; whether one did */
	protected function called(
		string $url,
		string $witness,
	): bool
	{
		$host = Kernel::urlHost($url);
		$key = $host === '' ? '' : Kernel::hostKey($host);
		$spoke = false;
		foreach($this->marks as $mark)
		{
			$named = (string)($mark['host'] ?? '');
			if($host === '' || $named === '' || ($named !== $host && Kernel::hostKey($named) !== $key))
			{
				continue;
			}
			$this->say($witness, $mark['param']);
			$spoke = true;
		}
		
		return $spoke;
	}
	
	/** the users witness: what the site changed of its users or its sign-up while it served this request */
	public function user(
		string $word,
	): void
	{
		if(in_array($word, self::USER_WORDS, true))
		{
			$this->say(self::USERS, $word);
		}
	}
	
	/** a piece of the answer as it goes out, kept up to ANSWER_MAX bytes for answered() */
	public function heard(
		string $bytes,
	): void
	{
		$room = self::ANSWER_MAX - strlen($this->answer);
		if($room > 0 && $bytes !== '')
		{
			$this->answer.= strlen($bytes) > $room ? substr($bytes, 0, $room) : $bytes;
		}
	}
	
	/**
	 * The content witness, over what heard() kept and $bytes after it: the
	 * lines of a password file or the configuration's secret names on a
	 * request that carried a path climb or a stream wrapper, a database
	 * error's text on one that carried SQL, and on an HTML answer the
	 * request's own markup come back as it was sent
	 */
	public function answered(
		bool $html,
		string $bytes = '',
	): void
	{
		$this->heard($bytes);
		$answer = $this->answer;
		if($answer === '')
		{
			return;
		}
		if($this->carries(self::MARK_PATH, self::MARK_WRAPPER))
		{
			if(preg_match(self::PASSWD, $answer) === 1)
			{
				$this->say(self::CONTENT, self::SAW_PASSWD);
			}
			if(str_contains($answer, 'DB_PASSWORD') && preg_match(self::SECRET_NAMES, $answer) === 1)
			{
				$this->say(self::CONTENT, self::SAW_SECRETS);
			}
		}
		if($this->carries(self::MARK_SQL, self::MARK_SLEEP) && preg_match(self::SQL_ERROR, $answer) === 1)
		{
			$this->say(self::CONTENT, self::SAW_SQL_ERROR);
		}
		foreach($html ? $this->marks : [] as $mark)
		{
			$length = strlen($mark['value']);
			$whole = $length >= self::ECHO_MIN && $length <= self::VALUE_BYTES;
			if($whole && in_array(self::MARK_MARKUP, $mark['kinds'], true) && str_contains($answer, $mark['value']))
			{
				$this->say(self::CONTENT, self::SAW_ECHO);
			}
		}
	}
	
	/**
	 * The time witness: the request took $ms milliseconds, or what passed
	 * since it began. It speaks where a value asked the database to sleep
	 * and the request took at least that long
	 */
	public function took(
		?int $ms = null,
	): void
	{
		$asked = 0;
		foreach($this->marks as $mark)
		{
			$asked = $mark['asked'] > 0 && ($asked === 0 || $mark['asked'] < $asked) ? $mark['asked'] : $asked;
		}
		$ms ??= (int)((microtime(true) - $this->started) * 1000);
		if($asked > 0 && $ms >= $asked * 1000)
		{
			$this->signs[self::TIME] = ['asked' => $asked, 'took_ms' => $ms];
		}
	}
	
	/** a wait that was not the site's own work (Kernel::hold()), taken off the time the request took */
	public function waited(
		int $ms,
	): void
	{
		$this->started+= max(0, $ms) / 1000;
	}
	
	/**
	 * The marks as a held request's question names them: the parameter,
	 * the kinds and the value as a question carries it (Hold::valued()) —
	 * no value for a parameter whose name is not a plain one or is a
	 * credential's (Hold::withheld())
	 *
	 * @param array{names: list<string>, texts: list<string>} $own the site's own patterns (Hold::own())
	 * @return list<array{param: string, kinds: list<string>, role?: string, value?: string}>
	 */
	public function asked(
		array $own = Hold::OWN_NONE,
	): array
	{
		$marks = [];
		foreach($this->marks as $mark)
		{
			$name = substr($mark['param'], (int)strpos($mark['param'], ':') + 1);
			$shown = $name !== '?' && Hold::withheld($name, $own['names']) === false;
			$marks[] = ['param' => $mark['param'], 'kinds' => $mark['kinds']]
				+ (isset($mark['role']) ? ['role' => $mark['role']] : [])
				+ ($shown ? ['value' => Hold::valued($mark['value'], $own['texts'])] : []);
		}
		
		return $marks;
	}
	
	/**
	 * Whether a question about this request has something to judge: it has
	 * no mark, or a mark whose value may be sent (asked())
	 *
	 * @param list<string> $names the site's own patterns for a name (Hold::own())
	 */
	public function askable(
		array $names = [],
	): bool
	{
		foreach($this->marks as $mark)
		{
			$name = substr($mark['param'], (int)strpos($mark['param'], ':') + 1);
			if($name !== '?' && Hold::withheld($name, $names) === false)
			{
				return true;
			}
		}
		
		return $this->marks === [];
	}
	
	public function spoke(): bool
	{
		return $this->signs !== [];
	}
	
	/** @return list<string> the witnesses that spoke, in WITNESSES' order */
	public function witnesses(): array
	{
		return array_values(array_filter(self::WITNESSES, fn(string $witness): bool => isset($this->signs[$witness])));
	}
	
	/** a witness taken back: the caps let its report through no more (Kernel::landed()) */
	public function drop(
		string $witness,
	): void
	{
		unset($this->signs[$witness]);
	}
	
	/**
	 * What a witness's hourly gate is keyed by beside the address: the
	 * parameters it named, or every marked parameter and the words it said
	 */
	public function keyed(
		string $witness,
	): string
	{
		$said = $this->signs[$witness] ?? [];
		$names = in_array($witness, [self::DATABASE, self::FETCH, self::INSIDE], true);
		$params = $names ? [] : array_column($this->marks, 'param');
		$words = $witness === self::TIME ? [] : $said;
		
		return $witness . '|' . implode(',', [...$params, ...$words]);
	}
	
	/**
	 * What the report says beside its message: the witnesses and their
	 * signs, the rules and the marks that armed the request, and who sent
	 * it: a caller not signed in, or a signed-in member (`member`). A
	 * parameter's name and closed words only — a role's name is the host's
	 * own word — no value, no statement, no answer
	 *
	 * @return array{witnesses: list<string>, signs: array<string, mixed>, armed: array<string, list>, authed: bool,
	 *     member?: true}
	 */
	public function extra(): array
	{
		$signs = [];
		foreach($this->witnesses() as $witness)
		{
			$signs[$witness] = $this->signs[$witness];
		}
		$marks = [];
		foreach($this->marks as $mark)
		{
			// a role's name is the host's own word (Facts::$roles), never the request's
			$marks[] = ['param' => $mark['param'], 'kinds' => $mark['kinds']]
				+ (isset($mark['role']) ? ['role' => $mark['role']] : []);
		}
		
		// an older codesafe takes no report of a signed-in caller: a member's is none to it
		return [
			'witnesses' => $this->witnesses(),
			'signs' => $signs,
			'armed' => ['rules' => $this->rules, 'marks' => $marks],
			'authed' => $this->member,
		] + ($this->member ? ['member' => true] : []);
	}
}

// the pull side's classes come from the file beside this one (Kernel::loadPull()): asked ahead of any other autoloader,
// which knows no such file
/**
 * Hold and ask: the words, the caps and the signature of the question a
 * kernel puts to codesafe about an armed request before the site runs it
 * (Kernel::hold()). The answer holds for the bytes of one question alone
 */
final class Hold
{
	/** the report's kind */
	public const KIND = 'shield_hold';
	
	/** the report's message where nothing was asked, and where a question went out */
	public const MESSAGE_WOULD = 'shield would hold a request';
	
	public const MESSAGE_HELD = 'shield held a request';
	
	/** the states a report names: not asked, asked and refused, asked and passed, asked without a valid answer */
	public const WOULD = 'would';
	
	public const REFUSED = 'refused';
	
	public const PASSED = 'passed';
	
	public const FAILED = 'failed';
	
	/** why a request would be held: it changes state, its path names a script of its own */
	public const WHY_METHOD = 'method';
	
	public const WHY_SCRIPT = 'script';
	
	/** the methods that change state */
	public const METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];
	
	/** the script every route of a site runs through: a request to it names no script of its own */
	public const FRONT = 'index.php';
	
	/** the door's path for the question, under the instance's URL */
	public const DOOR = '/api/v1/shield/hold';
	
	/** what the answer's key is derived from the project's key with */
	public const KEY_LABEL = 'codesafe-shield-hold-v1';
	
	/** the question's format */
	public const VERSION = 1;
	
	/** the two verdicts an answer may hold */
	public const REFUSE = 'refuse';
	
	public const PASS = 'pass';
	
	/** the seconds a pool asks nothing after a question that got no valid answer */
	public const OFF = 60;
	
	/** the seconds the console's address is kept at least */
	public const ADDRESSES = 3600;
	
	/** the environment's names for a proxy, as curl reads them */
	public const PROXY_NAMES = ['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY'];
	
	/** the bytes of a question at most; of its URI, user agent, method and each value */
	public const QUESTION_MAX = 16384;
	
	public const URI_MAX = 2048;
	
	public const UA_MAX = 512;
	
	public const METHOD_MAX = 16;
	
	public const VALUE_MAX = 200;
	
	/** the bytes of an answer at most: a longer one is no answer */
	public const ANSWER_MAX = 4096;
	
	/** the bytes of a request's URI the question's reduction reads: what lies past them is not sent */
	public const URI_READ = 8192;
	
	/** what stands where a part of the URI is not sent */
	public const REDACTED = '[redacted]';
	
	/** how often an escaped name or value is decoded, and how deep a URL inside a value is read */
	public const NESTED_MAX = 3;
	
	/**
	 * The names a sender takes out of a report's URL beside Kernel::SECRET_NAME,
	 * in a path's segment and a query's parameter alike: `auth` as a word, a
	 * session's id, an account's number, a one-time code's name in one word
	 * (`otpcodes`)
	 */
	public const NAME_MORE = '~(?<![a-z])auth(?![a-z])|sess[-_]id|(?:account|acct)[-_]?(?:num|no)|(?<![a-z0-9])(?:otp|totp|mfa|2fa)codes?(?![a-z0-9])~i';
	
	/** and in a query's parameter alone: a name that holds `key`, and `auth` at a word's end (`oauth`) */
	public const QUERY_MORE = '~key|auth(?![a-z])~i';
	
	/**
	 * The names under which a marked value is a credential's to a sender
	 * beside Kernel::SECRET_NAME: `auth` at a word's end, a session's id, an
	 * account's number, a one-time code's name in one word, and a name that
	 * holds `key` — the search word `keyword` apart, whose value is judged
	 */
	public const VALUE_NAME = '~auth(?![a-z])|sess[-_]id|(?:account|acct)[-_]?(?:num|no)|(?<![a-z0-9])(?:otp|totp|mfa|2fa)codes?(?![a-z0-9])|key(?!words?(?![a-z]))~i';
	
	/**
	 * What stands in a text between a credential's name and its value: the
	 * name's end, a quote, `:`, `=` or `=>`, an auth scheme
	 */
	public const PAIR_BETWEEN = '[A-Za-z0-9_.\-\[\]]{0,24}["\']?[ \t\r\n]*(?:=>|[:=])[ \t\r\n]*["\']?(?:(?:bearer|basic|token|digest)[ \t\r\n]+)?';
	
	/** and that value: up to the punctuation or the white space that ends it */
	public const PAIR_VALUE = '[^"\' \t\r\n,;)&}>\\\\]{1,512}';
	
	/** a run of a marked value that may be a URL or a query: it holds `=` and no white space, quote, `<` or `>` */
	public const VALUE_RUN = '~[^\x00-\x20"\'<>=]*=[^\x00-\x20"\'<>]*~';
	
	/** no pattern of a site's own */
	public const OWN_NONE = ['names' => [], 'texts' => []];
	
	/** the patterns of a site's own a question reads at most, of each kind: more is taken for a fault */
	public const OWN_MAX = 64;
	
	/** the match limit one run of a site's pattern may spend, where the host allows more */
	public const OWN_LIMIT = 100000;
	
	/**
	 * The backtracks one run of a site's pattern may take over all the
	 * places of its text, and the least a place gets
	 */
	public const OWN_STEPS = 4000000;
	
	public const OWN_LEAST = 1000;
	
	/** the time all runs of a site's patterns have for one request, in ms */
	public const OWN_MS = 50;
	
	/** the time the runs for this request took so far, in ns; null while no request's patterns are timed */
	protected static ?int $ownSpent = null;
	
	/** the short words that name a credential as a parameter and are a route's own words as a segment */
	public const PATH_PLAIN = '~^(?:key|code|sig|pin|hash)$~i';
	
	/** a path's segment that may be a generated token (looksSecret()) */
	public const TOKEN_SEGMENT = '~^[A-Za-z0-9_.-]{20,}\z~';
	
	/** a segment ending so names a built asset or a media file, which is fetched without a credential */
	public const ASSET = '~\.(?:js|mjs|cjs|jsx|ts|tsx|css|scss|less|map|wasm|woff2?|ttf|otf|eot|svg|png|jpe?g|gif|webp|avif|ico|bmp|mp3|mp4|webm|ogg|wav)$~i';
	
	/** how the question is written: slashes, characters and line ends as they are */
	public const JSON = JSON_UNESCAPED_SLASHES
		| JSON_UNESCAPED_UNICODE
		| JSON_UNESCAPED_LINE_TERMINATORS
		| JSON_INVALID_UTF8_SUBSTITUTE;
	
	/** one well-formed UTF-8 character, as a pattern's alternatives */
	public const UTF8 = '[\x00-\x7f]|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2}';
	
	/** the key an answer is signed under, from the project's key; '' for none */
	public static function key(
		string $apiKey,
	): string
	{
		return $apiKey === '' ? '' : hash_hmac('sha256', self::KEY_LABEL, $apiKey);
	}
	
	/** the signature of a verdict for one question: over the hash of the question's bytes and the verdict */
	public static function sign(
		string $holdKey,
		string $question,
		string $verdict,
	): string
	{
		return hash_hmac('sha256', hash('sha256', $question) . "\n" . $verdict, $holdKey);
	}
	
	/**
	 * The verdict an answer holds for this question, REFUSE or PASS: status
	 * 200, a JSON object of at most ANSWER_MAX bytes, one of the two words
	 * and a signature that verifies, compared in constant time. Null for
	 * anything else
	 */
	public static function verdictOf(
		string $holdKey,
		string $question,
		int $status,
		string $answer,
	): ?string
	{
		if($holdKey === '' || $status !== 200 || strlen($answer) > self::ANSWER_MAX)
		{
			return null;
		}
		$said = json_decode($answer, true);
		$verdict = is_array($said) ? ($said['verdict'] ?? null) : null;
		$sig = is_array($said) ? ($said['sig'] ?? null) : null;
		if(($verdict !== self::REFUSE && $verdict !== self::PASS) || is_string($sig) === false)
		{
			return null;
		}
		
		return hash_equals(self::sign($holdKey, $question, $verdict), $sig) ? $verdict : null;
	}
	
	/**
	 * Bytes as the UTF-8 text a question carries: every byte that is part of
	 * no well-formed character reads U+FFFD, one for each such byte. The
	 * Node twin's Hold.text(), byte for byte
	 */
	public static function text(
		string $bytes,
	): string
	{
		if(preg_match('//u', $bytes) === 1)
		{
			return $bytes;
		}
		$text = preg_replace('~\G((?:' . self::UTF8 . ')*+)[\x80-\xff]~', "$1\u{FFFD}", $bytes);
		
		return is_string($text) ? $text : '';
	}
	
	/**
	 * The URI a question carries: the request's as sent, in origin form, its
	 * first URI_READ bytes, without what a sender takes out of a report's
	 * URL (taken()). Nothing is decoded and written back: a part stays byte
	 * for byte or reads REDACTED. An e-mail address and a user's name stay.
	 * Then every byte that is no printable ASCII is written as its escape,
	 * and the whole is cut to URI_MAX bytes. The Node twin's Hold.reduced(),
	 * byte for byte
	 */
	public static function reduced(
		string $uri,
		array $own = self::OWN_NONE,
	): string
	{
		$uri = Facts::originForm(substr($uri === '' ? '/' : $uri, 0, self::URI_READ));
		$taken = self::taken($uri, 0);
		// asked of the URI as sent: a name the kernel's own rule takes out is still a name to the site's
		$taken = $own['names'] === [] ? $taken : [...$taken, ...self::ownTaken($uri, $own['names'])];
		$kept = self::ownCut(self::without($uri, $taken), $own['texts']);
		$escaped = preg_replace_callback(
			'~[^\x21-\x7e]~',
			static fn(array $byte): string => sprintf('%%%02X', ord($byte[0])),
			$kept,
		);
		
		return substr((string)$escaped, 0, self::URI_MAX);
	}
	
	/**
	 * A text without the parts taken out of it: each reads REDACTED
	 *
	 * @param list<array{int, int}> $taken
	 */
	protected static function without(
		string $text,
		array $taken,
	): string
	{
		sort($taken);
		$kept = '';
		$at = 0;
		foreach($taken as [$start, $end])
		{
			// a part that begins inside the one before it, or where that one ends, is the same gap
			if($start > $at)
			{
				$kept.= substr($text, $at, $start - $at) . self::REDACTED;
			}
			$at = max($at, $end);
		}
		
		return $kept . substr($text, $at);
	}
	
	/**
	 * Whether a marked value under this name is not sent: a secret's name to
	 * the kernel (Kernel::SECRET_NAME), a credential's to a sender
	 * (VALUE_NAME) or one of the site's own, asked of the whole name and of
	 * each part of it between `[`, `]` and `.`
	 *
	 * @param list<string> $names the site's own patterns for a name (own())
	 */
	public static function withheld(
		string $name,
		array $names = [],
	): bool
	{
		foreach([$name, ...preg_split('~[\[\].]+~', $name)] as $part)
		{
			// the bytes around a name that are no printable ASCII hide it from neither kernel
			$read = (string)preg_replace('~^[^\x21-\x7e]+|[^\x21-\x7e]+$~D', '', $part);
			if(preg_match(Kernel::SECRET_NAME, $read) === 1
				|| preg_match(self::VALUE_NAME, $read) === 1
				|| self::ownNamed($read, $names))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * A marked value as a question carries it, read from its first
	 * Armed::VALUE_BYTES bytes. Each run of it without white space, a quote,
	 * `<` or `>` that holds `=` is read as a URL (it holds a `?`) or as a
	 * query, and what a reduction takes out of one (taken()) reads REDACTED;
	 * so does the value of a pair written otherwise under a credential's
	 * name (PAIR_BETWEEN) and every match of the site's own patterns. Every
	 * other byte stays. Then its first VALUE_MAX bytes, as text() reads
	 * them. Throws where a pattern does not run. The Node twin's
	 * Hold.valued(), byte for byte
	 *
	 * @param list<string> $texts the site's own patterns for a text (own())
	 */
	public static function valued(
		string $value,
		array $texts = [],
	): string
	{
		$value = substr($value, 0, Armed::VALUE_BYTES);
		$value = preg_replace_callback(self::VALUE_RUN, self::runReduced(...), $value);
		$names = substr(Kernel::SECRET_NAME, 1, -2) . '|' . substr(self::VALUE_NAME, 1, -2);
		$pair = '~((?:' . $names . ')' . self::PAIR_BETWEEN . ')' . self::PAIR_VALUE . '~i';
		$value = $value === null ? null : preg_replace($pair, '$1' . self::REDACTED, $value);
		if($value === null)
		{
			throw new RuntimeException('a marked value was not read: ' . preg_last_error_msg());
		}
		$value = self::ownCut($value, $texts);
		
		return self::text(substr($value, 0, self::VALUE_MAX));
	}
	
	/**
	 * One run of a marked value that holds `=` (VALUE_RUN), without what a
	 * reduction takes out of a URL
	 *
	 * @param array{string} $run
	 */
	protected static function runReduced(
		array $run,
	): string
	{
		// a query is read as a URL's: behind a `?` of its own, which is taken off again
		$query = str_contains($run[0], '?') === false;
		$read = $query ? '?' . $run[0] : $run[0];
		$kept = self::without($read, self::taken($read, 0));
		
		return $query ? substr($kept, 1) : $kept;
	}
	
	/**
	 * A site's own patterns as a question reads them, from what its host
	 * handed over: `names`, asked of a parameter's name, and `texts`, whose
	 * every match goes. Throws where that is anything but two lists of at
	 * most OWN_MAX patterns: the question is then not asked
	 *
	 * @return array{names: list<string>, texts: list<string>}
	 */
	public static function own(
		mixed $given,
	): array
	{
		if(is_array($given) === false)
		{
			throw new InvalidArgumentException('no list of patterns');
		}
		$own = self::OWN_NONE;
		foreach(array_keys($own) as $kind)
		{
			$patterns = $given[$kind] ?? [];
			$strings = is_array($patterns) ? array_filter($patterns, is_string(...)) : [];
			if(is_array($patterns) === false
				|| count($patterns) > self::OWN_MAX
				|| count($strings) !== count($patterns))
			{
				throw new InvalidArgumentException($kind . ' is no list of at most ' . self::OWN_MAX . ' patterns');
			}
			$own[$kind] = array_values($patterns);
		}
		
		return $own;
	}
	
	/**
	 * Starts the time a request's own patterns have (OWN_MS), or ends it.
	 * Only their runs count: what the host's function or the store takes
	 * is not theirs
	 */
	public static function ownTimed(
		bool $on,
	): void
	{
		self::$ownSpent = $on ? 0 : null;
	}
	
	/**
	 * One of the site's own patterns run over a text within its bounds: the
	 * text with every match reading REDACTED where $cut, else '1' or '' for
	 * whether it matched. The bounds: the request's time for all runs
	 * (ownTimed()), asked before each, and this run's backtracks, which are
	 * PCRE's for each place of the text a match is tried from, so the longer
	 * the text the fewer (OWN_STEPS over its length, OWN_LEAST to OWN_LIMIT).
	 * A name that is no UTF-8 under a pattern that asks for it matches
	 * nothing, as in the host's own reports. Throws where PCRE refuses the
	 * pattern or gives up, where a text to cut is no UTF-8 under such a
	 * pattern, and where the time is over
	 */
	protected static function ownRun(
		string $pattern,
		string $text,
		bool $cut,
	): string
	{
		if(self::$ownSpent !== null && self::$ownSpent > self::OWN_MS * 1000000)
		{
			throw new RuntimeException('the site\'s own patterns ran past ' . self::OWN_MS . ' ms');
		}
		$limit = intdiv(self::OWN_STEPS, max(1, strlen($text)));
		$limit = min(self::OWN_LIMIT, max(self::OWN_LEAST, $limit));
		$host = ini_get('pcre.backtrack_limit');
		// lowered for this run alone, never raised: a host that allows less keeps it
		$lowered = is_string($host)
			&& (int)$host > $limit
			&& ini_set('pcre.backtrack_limit', (string)$limit) !== false;
		$began = hrtime(true);
		try
		{
			// @: a pattern PCRE refuses warns
			$said = $cut ? @preg_replace($pattern, self::REDACTED, $text) : @preg_match($pattern, $text);
		}
		finally
		{
			if($lowered)
			{
				ini_set('pcre.backtrack_limit', (string)$host);
			}
			if(self::$ownSpent !== null)
			{
				self::$ownSpent+= hrtime(true) - $began;
			}
		}
		$failed = $said === null || $said === false;
		// a name that is no UTF-8 is none the pattern means; a text is not let through unread
		$unread = in_array(preg_last_error(), [PREG_BAD_UTF8_ERROR, PREG_BAD_UTF8_OFFSET_ERROR], true);
		if($failed && $cut === false && $unread)
		{
			return '';
		}
		if($failed)
		{
			throw new RuntimeException('a pattern did not run: ' . preg_last_error_msg());
		}
		
		return $cut ? (string)$said : ($said === 1 ? '1' : '');
	}
	
	/**
	 * Whether one of the site's own patterns for a name matches this one,
	 * as it stands or without the bytes around it that are no printable
	 * ASCII
	 */
	protected static function ownNamed(
		string $name,
		array $names,
	): bool
	{
		$bare = (string)preg_replace('~^[^\x21-\x7e]+|[^\x21-\x7e]+$~D', '', $name);
		foreach($names as $pattern)
		{
			if(self::ownRun($pattern, $name, false) === '1'
				|| ($bare !== $name && self::ownRun($pattern, $bare, false) === '1'))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** a text with every match of the site's own patterns for a text reading REDACTED */
	protected static function ownCut(
		string $text,
		array $texts,
	): string
	{
		foreach($texts as $pattern)
		{
			$text = self::ownRun($pattern, $text, true);
		}
		
		return $text;
	}
	
	/**
	 * The parts of a URL that the site's own patterns for a name take
	 * out: the value of a pair behind `?`, `&` or `#` under such a
	 * name, as sent or decoded once, and the path's segment after a segment
	 * under such a name
	 *
	 * @param list<string> $names
	 * @return list<array{int, int}>
	 */
	protected static function ownTaken(
		string $url,
		array $names,
	): array
	{
		$taken = [];
		$start = 0;
		$before = '';
		$path = substr($url, 0, strcspn($url, '?'));
		foreach(explode('/', $path) as $segment)
		{
			if($segment !== '' && $before !== '' && self::ownNamed(Facts::decodeOnce($before), $names))
			{
				$taken[] = [$start, $start + strlen($segment)];
			}
			$before = $segment;
			$start+= strlen($segment) + 1;
		}
		// a name runs from a `?`, `&` or `#`, and from the last `?` in it too: `&a?name=` names both
		preg_match_all('~[?&#]([^=&#]*)=([^&#]+)~', $url, $pairs, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
		preg_match_all('~\?([^=&#?]*)=([^&#]+)~', $url, $last, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
		foreach([...$pairs, ...$last] as $pair)
		{
			if(self::ownNamed($pair[1][0], $names) || self::ownNamed(Facts::decodeOnce($pair[1][0]), $names))
			{
				$taken[] = [$pair[2][1], $pair[2][1] + strlen($pair[2][0])];
			}
		}
		
		return $taken;
	}
	
	/**
	 * The parts of a URL a reduction takes out, each from an offset up to
	 * another, as any sender's reading finds them. In the path, which a
	 * sender ends at the first `?`: the segment after one that names a
	 * secret, and a segment but the first shaped like a token, up to a `#`
	 * in it. From the first `?`, `#` or `&` on, what stands between two `&`
	 * as one pair: the value under a secret's name, and a value or a name
	 * that holds such a part as a URL of its own, with what follows it up
	 * to the next `&`. And what stands between two `&` or `#` as one pair:
	 * the value under a secret's name
	 *
	 * @return list<array{int, int}>
	 */
	protected static function taken(
		string $url,
		int $depth,
	): array
	{
		$taken = [];
		$start = 0;
		$before = '';
		$path = substr($url, 0, strcspn($url, '?'));
		foreach(explode('/', $path) as $at => $segment)
		{
			$token = strcspn($segment, '#');
			if($segment !== '' && $before !== '' && self::named($before, false))
			{
				$taken[] = [$start, $start + strlen($segment)];
			}
			elseif($at > 0 && self::tokenLike(substr($segment, 0, $token)))
			{
				$taken[] = [$start, $start + $token];
			}
			$before = $segment;
			$start+= strlen($segment) + 1;
		}
		$start = strcspn($url, '?#&') + 1;
		$groups = $start > strlen($url) ? [] : explode('&', substr($url, $start));
		$whole = substr($url, 1);
		foreach($groups as $group)
		{
			$end = $start + strlen($group);
			$from = self::pairTaken($group, $depth, $whole);
			if($from !== null && $start + $from < $end)
			{
				$taken[] = [$start + $from, $end];
			}
			$start = $end + 1;
		}
		preg_match_all('~[?&#]([^=&#]*)=([^&#]+)~', $url, $pairs, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
		foreach($pairs as $pair)
		{
			if(self::named($pair[1][0], true))
			{
				$taken[] = [$pair[2][1], $pair[2][1] + strlen($pair[2][0])];
			}
		}
		
		return $taken;
	}
	
	/**
	 * From where one pair is taken out: 0 where its name holds what a
	 * reduction takes out (an encoded `=`, a path), behind its `=` where the
	 * name is a secret's or the value holds such a thing; null for a pair
	 * that stays. A name that is $whole, the text this reading began with
	 * behind its first character, is being read as a URL already
	 */
	protected static function pairTaken(
		string $pair,
		int $depth,
		string $whole,
	): ?int
	{
		$at = strpos($pair, '=');
		$name = $at === false ? $pair : substr($pair, 0, $at);
		if($name !== $whole && self::holds($name, $depth))
		{
			return 0;
		}
		if($at === false)
		{
			return null;
		}
		
		return self::named($name, true) || self::holds(substr($pair, $at + 1), $depth) ? $at + 1 : null;
	}
	
	/**
	 * Whether a name or a value holds what a reduction takes out, read as
	 * decoded and as a query without its `?`. Past NESTED_MAX levels
	 * whatever could hold a pair or a path is taken to
	 */
	protected static function holds(
		string $text,
		int $depth,
	): bool
	{
		$stages = self::stages($text);
		$read = $stages[count($stages) - 1];
		if(strpbrk($read, '/=') === false)
		{
			return false;
		}
		
		return $depth >= self::NESTED_MAX || self::taken('&' . $read, $depth + 1) !== [];
	}
	
	/**
	 * A text as sent and after each decoding that still changes it,
	 * NESTED_MAX of them at most
	 *
	 * @return list<string>
	 */
	protected static function stages(
		string $text,
	): array
	{
		$stages = [$text];
		for($round = 0; $round < self::NESTED_MAX; $round++)
		{
			$next = Facts::decodeOnce($text);
			if($next === $text)
			{
				break;
			}
			$stages[] = $next;
			$text = $next;
		}
		
		return $stages;
	}
	
	/**
	 * Whether a name is a secret's to a sender, as sent or at any decoding.
	 * It is read without the bytes that are no printable ASCII: none at its
	 * ends, a `_` for a run of them inside. A parameter's name by
	 * Kernel::secretName(), NAME_MORE and QUERY_MORE, whole and from its
	 * last `?` on; a path's segment by Kernel::SECRET_NAME and NAME_MORE,
	 * unless it is a word of PATH_PLAIN
	 */
	protected static function named(
		string $name,
		bool $query,
	): bool
	{
		foreach(self::stages($name) as $stage)
		{
			$read = trim((string)preg_replace('~[^\x21-\x7e]+~', '_', $stage), '_');
			if(preg_match(self::NAME_MORE, $read) === 1)
			{
				return true;
			}
			$asked = (int)strrpos($read, '?');
			$last = trim(substr($read, $asked), '?_');
			$parameter = Kernel::secretName($read)
				|| Kernel::secretName($last)
				|| preg_match(self::QUERY_MORE, $read) === 1;
			$segment = preg_match(Kernel::SECRET_NAME, $read) === 1 && preg_match(self::PATH_PLAIN, $read) !== 1;
			if($query ? $parameter : $segment)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** whether a segment as sent is shaped like a generated token; one line end after it hides none */
	protected static function tokenLike(
		string $segment,
	): bool
	{
		$token = str_ends_with($segment, "\n") ? substr($segment, 0, -1) : $segment;
		
		return preg_match(self::TOKEN_SEGMENT, $token) === 1 && self::looksSecret($token);
	}
	
	/**
	 * Whether a segment of TOKEN_SEGMENT's characters is a generated token
	 * and no slug, by the senders' rule: a JWT, a UUID, 24 hex digits or
	 * more; else, unless it names an asset, 24 characters or more with a
	 * digit and one run between `-`, `_` and `.` of 16 with a capital or of 32
	 */
	public static function looksSecret(
		string $segment,
	): bool
	{
		if(preg_match('~^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$~', $segment) === 1
			|| preg_match('~^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$~i', $segment) === 1
			|| preg_match('~^[0-9a-f]{24,}$~i', $segment) === 1)
		{
			return true;
		}
		if(preg_match(self::ASSET, $segment) === 1 || strlen($segment) < 24)
		{
			return false;
		}
		$longest = 0;
		foreach(preg_split('~[-_.]+~', $segment) ?: [] as $run)
		{
			$longest = max($longest, strlen($run));
		}
		if(preg_match('~[0-9]~', $segment) !== 1)
		{
			return false;
		}
		
		return $longest >= 32 || ($longest >= 16 && preg_match('~[A-Z]~', $segment) === 1);
	}
	
	/**
	 * The question's body: the request's method, its URI as reduced()
	 * leaves it, the address and the user agent, why it is held and what
	 * armed it, each marked value as Armed::asked() gives it, every text as
	 * text() reads it, the URI without what the site's own patterns take
	 * out ($own, own()), and `member` where a signed-in caller who is no
	 * staff sent it (Armed::member()). Null where it cannot be written;
	 * throws where one of those patterns does not run
	 *
	 * @param list<string> $why
	 * @param array{rules: list<int>, marks: list<array{param: string, kinds: list<string>, role?: string,
	 *     value?: string}>} $armed
	 */
	public static function question(
		Facts $facts,
		array $why,
		array $armed,
		string $nonce,
		int $now,
		array $own = self::OWN_NONE,
		bool $member = false,
	): ?string
	{
		$body = json_encode([
			'v' => self::VERSION,
			'nonce' => $nonce,
			'at' => $now,
			'method' => self::text(substr($facts->method, 0, self::METHOD_MAX)),
			'uri' => self::reduced($facts->sentUri() ?? $facts->uri, $own),
			'ip' => $facts->ip,
			'ua' => self::text(substr($facts->ua, 0, self::UA_MAX)),
			'why' => $why,
			'armed' => $armed,
		] + ($member ? ['member' => true] : []), self::JSON);
		
		return is_string($body) ? $body : null;
	}
}

spl_autoload_register(static function(string $class): void
{
	if($class === Pull::class || $class === RegexGate::class)
	{
		Kernel::loadPull();
	}
}, true, true);

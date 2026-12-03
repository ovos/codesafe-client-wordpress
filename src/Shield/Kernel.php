<?php
declare(strict_types=1);

/**
 * ovos/codesafe Shield kernel — zero dependencies, vendor this file.
 *
 *   require_once __DIR__ . '/Shield.php';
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
 * reads what the kernel could not (an upload the host cannot read; an
 * upload past Facts::FILE_BUDGET, a JSON body past Facts::JSON_CAP or a
 * decode step's values past Facts::DECODED_BUDGET on a handler none of its
 * other entries pins; a WordPress batch whose body it could not read), is
 * held with the reason `unanswered`
 * (Verdict::REASON_UNANSWERED), never blocked. On the handler its other
 * entries pin, what the kernel did not read whole is taken to carry what the
 * condition looks for, and the verdict says `unread` (Verdict::REASON_UNREAD):
 * the app reads it whole, padding must never turn a block into an observe,
 * and an honest heavy save refused there is reported as not read, never as
 * an exploit. A WordPress batch of more requests than the kernel reads
 * (Wordpress::BATCH_MAX) is taken to reach the REST handler a vpatch's `rest`
 * entry names, for the caller `who` names: WordPress refuses a batch past
 * its own count regardless.
 * Every vpatch a request reaches is counted per minute beside the hits,
 * whether or not it decided the verdict: `entry` (its selecting entries
 * held, Ruleset::selects()), `match` (it held, who included), `authed`
 * (a match by a caller signed in or one the host cannot tell) and `spared`
 * (it let the request pass, the request read whole, from a caller it is
 * for, every condition it tests beyond its entry point given a value that
 * is not empty: Kernel::tallied()) — the evidence codesafe reads an
 * observing rule by. Every request the counting ran on is also an `entry`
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
 * mapped and as sent, is a `pass_exact` one, no PATH_INFO follows the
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
 * PHP 8.3 floor. codesafe's own suite tests this file (Tests\Shield\KernelSync
 * holds the vendored copies to it); consumers keep it byte-identical
 * (sha1-compare after sync) and load
 * it with require_once — like any PHP class file, a second include is a
 * fatal error (the classes bind at compile time, so no guard can help). A
 * module is loaded the same way and after this file: it implements the
 * Platform interface declared here, which is no file a PSR-4 autoloader finds.
 *
 * @author Marcin Gil <mg@ovos.at>
 */

namespace Ovos\Codesafe\Shield;

use APCUIterator;
use Closure;
use LengthException;
use OverflowException;
use RuntimeException;
use Throwable;

use function abs;
use function apcu_add;
use function apcu_delete;
use function apcu_enabled;
use function apcu_exists;
use function apcu_fetch;
use function apcu_inc;
use function apcu_store;
use function array_column;
use function array_combine;
use function array_diff;
use function array_diff_key;
use function array_fill;
use function array_filter;
use function array_is_list;
use function array_key_exists;
use function array_keys;
use function array_map;
use function array_merge;
use function array_pop;
use function array_reduce;
use function array_replace;
use function array_search;
use function array_slice;
use function array_unique;
use function array_values;
use function base64_decode;
use function ceil;
use function chmod;
use function chr;
use function class_exists;
use function count;
use function ctype_digit;
use function dirname;
use function curl_exec;
use function curl_getinfo;
use function curl_init;
use function curl_setopt_array;
use function explode;
use function fclose;
use function fflush;
use function file_get_contents;
use function filter_var;
use function flock;
use function gmmktime;
use function ini_get;
use function fopen;
use function fstat;
use function ftruncate;
use function function_exists;
use function fwrite;
use function get_debug_type;
use function getmyuid;
use function hash;
use function hash_equals;
use function hash_hmac;
use function hexdec;
use function hrtime;
use function http_get_last_response_headers;
use function implode;
use function in_array;
use function inet_ntop;
use function inet_pton;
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
use function json_decode;
use function json_encode;
use function json_last_error;
use function lstat;
use function ltrim;
use function max;
use function method_exists;
use function min;
use function ord;
use function parse_str;
use function posix_geteuid;
use function preg_grep;
use function preg_match;
use function preg_match_all;
use function preg_quote;
use function preg_replace;
use function preg_replace_callback;
use function preg_split;
use function rawurldecode;
use function realpath;
use function rtrim;
use function serialize;
use function sort;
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
use function substr_count;
use function time;
use function tmpfile;
use function trim;
use function umask;
use function urldecode;
use function usleep;

use const CURLINFO_RESPONSE_CODE;
use const CURLOPT_CONNECTTIMEOUT_MS;
use const CURLOPT_HEADER;
use const CURLOPT_HTTPHEADER;
use const CURLOPT_NOSIGNAL;
use const CURLOPT_RETURNTRANSFER;
use const CURLOPT_TIMEOUT_MS;
use const CURLOPT_URL;
use const CURLOPT_USERAGENT;
use const DIRECTORY_SEPARATOR;
use const FILTER_VALIDATE_BOOLEAN;
use const FILTER_VALIDATE_IP;
use const JSON_BIGINT_AS_STRING;
use const JSON_ERROR_DEPTH;
use const JSON_PRESERVE_ZERO_FRACTION;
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
use const PREG_OFFSET_CAPTURE;

/**
 * A platform's kernel module: the vocabulary only its app gives a request a
 * meaning in — frame targets, decode steps, the requests a request carries
 * inside it, the JSON types it reads. Given to Kernel and Facts (their
 * `platforms`), it is asked where the core's own reading ends; a kernel
 * without it drops its rules at the pull and reads none of its words.
 *
 * Seven members are optional, asked only of a module that has them, so a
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
 * stands as (Kernel::callerOf()) — a module without it says no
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
	 * closed, where a body the kernel could not read only holds unanswered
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
	 * hold as answered where the rule's other entries pin the handler, else
	 * unanswered (Kernel::patched()) — padding never hides one
	 */
	public const JSON_CAP = 1048576;
	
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
	 * it the module's targets are unread, held on the handler the rule's
	 * other entries pin, observed elsewhere
	 */
	public const RAW_CAP = 8388608;
	
	/** a path segment shaped as a Windows short name (8.3: `WP-CON~1`, `UPLOAD~1.PHP`): a `~` and a digit in it (longNamed()) */
	public const SHORT_NAME = '~/[^/]*\~[0-9]~';
	
	/**
	 * the upload bytes a request's file-content tests read in all, every
	 * condition of every rule together, judge and tally alike
	 * (Kernel::contents()): an upload is read whole, once, by the first test
	 * that can afford it, and each test spends its size times its weight
	 * (FILE_WEIGHTS), so a request holds at most this much of its uploads and
	 * stays under 200 ms whatever the rule count (a literal test 3.3 ms a MiB
	 * at worst); past it a condition is cut (Kernel::patched())
	 */
	public const FILE_BUDGET = 16777216;
	
	/** the least one test over one upload spends, as opening a small file costs more than its bytes: a request reads 256 small uploads at most */
	public const FILE_TEST_MIN = 65536;
	
	/**
	 * what a test over an upload's bytes weighs against a literal one where
	 * PCRE runs with its JIT, as PHP does by default: the markup and URL tests
	 * run up to 46 ms a MiB and copy the value twice, the host's HTML filter
	 * (wp_kses_post()) up to 6 s; every other test weighs 1, a regex too: the
	 * JIT runs `+` in a line, and a pattern at the gate's ceiling
	 * (`\w{0,1023}x`) costs 0.57 s a MiB, so one such test over a 16 MiB
	 * upload takes 9 s. A regex the JIT runs without its early exit
	 * (RegexGate::loops()) weighs as without the JIT (fileWeight())
	 */
	public const FILE_WEIGHTS = ['has_markup' => 4, 'offsite' => 4, 'unsafe_html' => 512];
	
	/**
	 * the weights where PCRE runs without its JIT (pcre.jit off, or a PHP
	 * built without it): the interpreter backtracks the shapes the gate
	 * admits quadratically — `[a-z]+[0-9]*x` over 16 KiB of `a` takes 3.9 s,
	 * over 1 KiB 15 ms — so a regex with `+` reads 2 KiB of a request's
	 * uploads, one of counts alone weighs this times its cost over
	 * RegexGate::RUN_COST_MAX (Kernel::weighted()); has_markup's own
	 * patterns run 340 ms over 4 MiB there
	 */
	public const FILE_WEIGHTS_INTERPRETED = ['regex' => 8192, 'not_regex' => 8192, 'has_markup' => 8];
	
	/**
	 * without PCRE's JIT, a quantified regex reads at most this many bytes
	 * of a longer value that is no upload and that it may not read whole
	 * (REGEX_WHOLE_MAX_INTERPRETED, REGEX_WHOLE_BYTES_INTERPRETED,
	 * REGEX_WHOLE_BUDGET_INTERPRETED), as the
	 * Node twin does: the interpreter backtracks the shapes the gate admits
	 * quadratically and pcre.backtrack_limit counts a start at a time, so it
	 * never stops them (`\w+x` over 64 KiB: 27 s). Past the cut a vpatch's
	 * condition that matched nothing is unread (the pinned handler refuses,
	 * any other observes), a match rule matches nothing; a pattern without a
	 * quantifier reads any value whole, and with the JIT every pattern does
	 * but one it runs without its early exit (RegexGate::loops())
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
	 * the weighted bytes (Kernel::weighted()) a request's quantified regexes
	 * read of values up to REGEX_SUBJECT_CAP and of the KiB a cut reads,
	 * every condition and match rule together, JIT or not — each value
	 * tested is charged, a small one by its few bytes; past it a test is a
	 * give-up, held as unread (never "no match"). An honest request reads a
	 * few KiB of it: a URI, a user agent and a form's fields under the rules
	 * that name them. A save of thousands of values under a quantified regex
	 * at the handler a vpatch pins is refused unread there, as a body past
	 * DECODED_BUDGET is. Only a pattern PCRE runs as its interpreter does
	 * reads against it (a quantified one that is not lean without the JIT,
	 * one without the JIT's early exit with it): a quarter of the Node
	 * twin's REGEX_READ_BUDGET, as a KiB the interpreter backtracks costs it
	 * up to 7 ms — values of a KiB under `\w+x` stop at 52 ms
	 */
	public const REGEX_READ_BUDGET = 8192;
	
	/**
	 * the least a read is charged against REGEX_READ_BUDGET, in weighted
	 * bytes a KiB: a pattern the cost model weighs light (chained small
	 * counts, `\w{1,2}\w{1,2}\w{1,2}\w{1,2}x` at 16) runs up to 2.5 times
	 * its weight in the interpreter
	 */
	public const READ_COST_MIN = 64;
	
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
	 * the weighted bytes (LINEAR_BASE_JIT) a request's quantified regexes
	 * read whole under the JIT, every condition and match rule together:
	 * 160 weighted MiB, about 150 ms at worst — an 8 MiB body under one
	 * pattern of cost 1 and 5 MiB more, 160 KiB at the gate's ceiling. Past
	 * it the value is unread because the visitor sent more than the request
	 * may read: a blocking match rule refuses it (Kernel::decide()), as a
	 * vpatch's pinned handler does. The spellings and path readings beyond
	 * the URI decoded whole spend as much again of their own
	 */
	public const REGEX_LINEAR_BUDGET_JIT = 167772160;
	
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
	 * REGEX_LINEAR_BUDGET_JIT without the JIT: 9 weighted MiB, about 150 ms
	 * at worst — an 8 MiB body under one pattern without a quantifier that
	 * starts on `<`, 4 MiB under one of cost 1, 9 KiB at the gate's ceiling
	 */
	public const REGEX_LINEAR_BUDGET_INTERPRETED = 9437184;
	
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
	
	/** whether the JSON went unread because of what the visitor sent (jsonPadded()) */
	protected bool $jsonPadded = false;
	
	/** @var ?array<string, mixed> the form the kernel parsed itself (form()), once a rule asked */
	protected ?array $formParsed = null;
	
	/** whether the form the kernel parsed itself ran past FORM_CAP: what lies past is unread */
	protected bool $formCut = false;
	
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
	 * the keys and nodes the json: targets of a request walk at most, every
	 * target together (Kernel::jsonPicked()): a wildcard spelled a hundred
	 * ways over one document walks it once within this, past it the walk is
	 * cut as the visitor's padding; a value it reaches is charged
	 * DECODED_BUDGET again where a test reads it
	 */
	public const WALK_BUDGET = 131072;
	
	/** what a value the host's filter judges (unsafe_html) costs the budget: wp_kses_post() takes 2 to 33 µs where a literal test takes one */
	public const HOST_TEST_WEIGHT = 32;
	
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
	
	/** the keys and nodes json: walks visited so far (spendWalk()); a sub-request's and a copy's is its request's */
	protected int $walked = 0;
	
	/** the upload bytes spent so far (spendFile()); a sub-request's and a copy's is its request's */
	protected int $fileSpent = 0;
	
	/** the weighted bytes quantified regexes read whole so far without the JIT (spendRegex()); a sub-request's and a copy's is its request's */
	protected int $regexSpent = 0;
	
	/** the same, spent by the spellings and path readings beyond the URI decoded whole (spendRegex()'s $extra) */
	protected int $regexExtraSpent = 0;
	
	/** the weighted bytes quantified regexes that run in a line read whole so far (spendLinear()), and the same by the spellings beyond the URI decoded whole */
	protected array $regexLinearSpent = [0, 0];
	
	/** the weighted bytes quantified regexes read of values up to the cap so far (spendRead()); a sub-request's and a copy's is its request's */
	protected int $regexReadSpent = 0;
	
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
	 * @param ?Closure(string, int): (string|int|null) $fileReader an upload's bytes by its temp path when it is at most the int long,
	 *     else its length, unread; null when the host cannot read it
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
	 * @param ?array{authed: bool, can?: ?Closure(string): ?bool, nonce?: ?Closure(string, string): ?bool, session?: ?bool} $standing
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
	)
	{
		$this->platforms = array_values(array_filter($platforms, static fn(mixed $platform): bool => $platform instanceof Platform));
		$this->standing = self::standingOf($standing);
		$this->who = $who !== null && $who !== '' && strlen($who) <= self::WHO_MAX ? $who : null;
	}
	
	/**
	 * A standing caller as stood() reads it: signed in only when `authed` is
	 * true, each answer a closure or none, `session` as the host said it;
	 * null for none given
	 *
	 * @return ?array{authed: bool, can: ?Closure, nonce: ?Closure, session: ?bool}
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
		
		return ['authed' => ($standing['authed'] ?? false) === true, 'can' => is_callable($can) ? Closure::fromCallable($can) : null,
			'nonce' => is_callable($nonce) ? Closure::fromCallable($nonce) : null, 'session' => is_bool($standing['session'] ?? null) ? $standing['session'] : null];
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
			$copy = new self($this->method, $this->uri, $this->ua, $this->ip, $standing['authed'], fn(): array => [$this->body(), $this->bodyWasCapped()], $this->user,
				$this->query, $this->form, $this->cookies, $this->headers, $this->files, $this->jsonThrough(...), $standing['can'], $standing['nonce'], true,
				fn(string $value): ?bool => $this->htmlUnsafe($value), $this->uploads, fn(string $path, int $max): string|int|null => $this->fileContent($path, $max),
				$this->platforms, $this->options, $this->request, $this->formReader === null ? null : fn(): array => [$this->form(), $this->formUnread()],
				$this->rawReader === null ? null : fn(): ?string => $this->raw(), $this->serverScript, $this->sentUri, session: $standing['session'], who: $this->who, caseless: $this->caseless);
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
		$sub = new self($method, $uri, $this->ua, $this->ip, $this->authed, null, $this->user, $query, $form, [], $headers, [], static fn(): mixed => $json,
			$this->can, $this->nonce, $this->callerKnown, $this->kses, platforms: $this->platforms, options: $options + $this->options, sentUri: $sentUri,
			standing: $this->standing, session: $this->session, who: $this->who, caseless: $this->caseless);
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
		$names = implode(',', array_map(static fn(mixed $platform): string => $platform instanceof Platform ? $platform->name() : '', $platforms));
		
		return $this->kept('with:' . $names, function() use ($platforms): self
		{
			$copy = new self($this->method, $this->uri, $this->ua, $this->ip, $this->authed, fn(): array => [$this->body(), $this->bodyWasCapped()], $this->user,
				$this->query, $this->form, $this->cookies, $this->headers, $this->files, $this->jsonFor === null ? $this->jsonThrough(...) : ($this->jsonFor)($platforms),
				fn(string $capability): ?bool => $this->can($capability), fn(string $action, string $value): ?bool => $this->nonceValid($action, $value),
				$this->callerKnown, fn(string $value): ?bool => $this->htmlUnsafe($value), $this->uploads, fn(string $path, int $max): string|int|null => $this->fileContent($path, $max),
				$platforms, $this->options, $this->request, $this->formReader === null ? null : fn(): array => [$this->form(), $this->formUnread()],
				$this->rawReader === null ? null : fn(): ?string => $this->raw(), $this->serverScript, $this->sentUri, $this->standing, $this->session, $this->who, $this->caseless);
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
			$drop = static fn(array $bag): array => array_filter($bag, static fn(int|string $name): bool => in_array((string)$name, $names, true) === false,
				ARRAY_FILTER_USE_KEY);
			$copy = new self($this->method, $this->uri, $this->ua, $this->ip, $this->authed, fn(): array => [$this->body(), $this->bodyWasCapped()], $this->user,
				$drop($this->query), $drop($this->form), $this->cookies, $this->headers, $this->files, function() use ($drop): mixed
				{
					// past the cap it is unread here too (jsonThrough()); a list has no names
					$json = $this->jsonThrough();
					
					return is_array($json) && array_is_list($json) === false ? $drop($json) : $json;
				},
				fn(string $capability): ?bool => $this->can($capability), fn(string $action, string $value): ?bool => $this->nonceValid($action, $value),
				$this->callerKnown, fn(string $value): ?bool => $this->htmlUnsafe($value), $this->uploads, fn(string $path, int $max): string|int|null => $this->fileContent($path, $max),
				$this->platforms, $this->options, $this->request === null ? null : $drop($this->request),
				$this->formReader === null ? null : fn(): array => [$drop($this->form()), $this->formUnread()],
				$this->rawReader === null ? null : fn(): ?string => $this->raw(), $this->serverScript, $this->sentUri, $this->standing, $this->session, $this->who, $this->caseless);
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
	
	/** what json: walks may still visit of WALK_BUDGET, every target of the request together */
	public function walkRemaining(): int
	{
		return max(0, self::WALK_BUDGET - ($this->root ?? $this)->walked);
	}
	
	/** spends the keys and nodes a json: walk visited */
	public function spendWalk(
		int $cost,
	): void
	{
		$root = $this->root ?? $this;
		$root->walked+= $cost;
	}
	
	/** whether the request's upload budget still covers a test of this cost, which is spent only then: an upload cut leaves the rest to the next */
	public function spendFile(
		int $cost,
	): bool
	{
		$root = $this->root ?? $this;
		if($cost > self::FILE_BUDGET - $root->fileSpent)
		{
			return false;
		}
		$root->fileSpent+= $cost;
		
		return true;
	}
	
	/** the upload budget left: the most a test of weight 1 may still read */
	public function fileRemaining(): int
	{
		return self::FILE_BUDGET - ($this->root ?? $this)->fileSpent;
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
	 * Whether a quantified regex may read a value of at most
	 * REGEX_SUBJECT_CAP bytes, or the KiB a cut reads, of these weighted
	 * bytes, which are spent only then: against REGEX_READ_BUDGET, every
	 * condition and match rule of the request together
	 */
	public function spendRead(
		int $bytes,
	): bool
	{
		$root = $this->root ?? $this;
		if($bytes > self::REGEX_READ_BUDGET - $root->regexReadSpent)
		{
			return false;
		}
		$root->regexReadSpent+= $bytes;
		
		return true;
	}
	
	/**
	 * Whether a quantified regex that runs in a line here may read a value
	 * of these weighted bytes (Kernel::linearWeighted()) whole, which are
	 * spent only then: against REGEX_LINEAR_BUDGET_JIT under the JIT,
	 * REGEX_LINEAR_BUDGET_INTERPRETED without it, a spelling or path
	 * reading beyond the URI decoded whole ($extra) against a budget of its
	 * own
	 */
	public function spendLinear(
		int $bytes,
		bool $extra = false,
		?bool $jit = null,
	): bool
	{
		$root = $this->root ?? $this;
		$kind = $extra ? 1 : 0;
		if($bytes > (($jit ?? self::jit()) ? self::REGEX_LINEAR_BUDGET_JIT : self::REGEX_LINEAR_BUDGET_INTERPRETED) - $root->regexLinearSpent[$kind])
		{
			return false;
		}
		$root->regexLinearSpent[$kind]+= $bytes;
		
		return true;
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
		
		return $known[$setting] ??= PCRE_JIT_SUPPORT && filter_var($setting, FILTER_VALIDATE_BOOLEAN);
	}
	
	/**
	 * What a test over an upload's bytes weighs on the engine that runs it:
	 * PCRE's interpreter where its JIT is off or not built in, a regex there
	 * by its $pattern (Kernel::weighs()) — its atoms when it holds no
	 * quantifier, else FILE_WEIGHTS_INTERPRETED weighted by its cost; a
	 * regex test without a pattern weighs as one with `+`
	 */
	public static function fileWeight(
		string $test,
		?string $pattern = null,
		bool $ci = true,
	): int
	{
		// the JIT runs a pattern without its early exit as slowly as the interpreter does (RegexGate::loops())
		$loops = $pattern !== null && ($test === 'regex' || $test === 'not_regex') && Kernel::weighs($pattern, $ci)['loops'];
		if((self::jit() === false || $loops) && isset(self::FILE_WEIGHTS_INTERPRETED[$test]))
		{
			if(($test !== 'regex' && $test !== 'not_regex') || $pattern === null)
			{
				return self::FILE_WEIGHTS_INTERPRETED[$test];
			}
			$width = Kernel::weighs($pattern, $ci)['width'];
			
			// a pattern without a quantifier reads each start once over: its atoms set its cost, never past a quantified one's
			return $width !== null
				? min(self::FILE_WEIGHTS_INTERPRETED[$test], max(1, self::LINEAR_ATOM_WEIGHT * $width))
				: Kernel::weighted(self::FILE_WEIGHTS_INTERPRETED[$test], $pattern, $ci);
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
	
	/** this request's JSON body as a copy's reader hands it over (withPlatforms()): unread there too, padded as here */
	protected function jsonThrough(): mixed
	{
		$json = $this->json();
		if($this->jsonUnread())
		{
			throw $this->jsonPadded() ? new LengthException('a JSON body past what the kernel reads') : new RuntimeException('a JSON body not read');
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
	
	/** a host and port as a host: the port gone (an IPv6 address keeps its brackets), lower case, no trailing dot */
	public static function hostOf(
		string $hostPort,
	): string
	{
		$host = (string)preg_replace('~:[0-9]*$~D', '', trim($hostPort));
		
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
	 * @param ?callable(string, int): (string|int|null) $fileReader an upload's bytes by its temp path, its length past the int;
	 *     null reads PHP's own (uploadReader())
	 * @param list<Platform> $platforms the platform modules the kernel was given (Kernel::platforms())
	 * @param array<string, scalar> $options what a platform module reads of the host (Facts::$options)
	 * @param ?array<string, mixed> $request the host's request bag ($_REQUEST), read by a request: target beside the query and the form
	 * @param ?array{authed: bool, can?: ?callable(string): ?bool, nonce?: ?callable(string, string): ?bool, session?: ?bool} $standing
	 *     the caller the request stands as until its handler signs one in (the constructor's); null where the host tells one caller
	 * @param ?bool $session whether the host proved the caller by a browser session it checked (Facts::$session)
	 * @param ?string $who the host's token for the browser session that sent the request (Facts::$who)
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
		);
		$facts->jsonFor = static fn(array $platforms): ?Closure => self::jsonReader($contentType, $input, platforms: $platforms);
		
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
		if(is_string($name) === false || is_string($file) === false || str_starts_with($name, '/') === false || preg_match('~\.php$~i', $name) !== 1)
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
		if(preg_match(self::SHORT_NAME, $script) !== 1 || preg_match('~\.php$~i', $script) !== 1 || str_contains($script, "\0"))
		{
			return '';
		}
		$base = realpath($root);
		$real = realpath($root . strtr($script, '/', '\\'));
		// a file under the root alone: a link the resolution followed out of it is no file the host serves for this path
		if($base === false || $real === false || is_file($real) === false || stripos($real, rtrim($base, '\\') . '\\') !== 0)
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
		return static fn(string $path, int $max = self::FILE_BUDGET): string|int|null => is_uploaded_file($path) ? self::fileBytes($path, $max) : null;
	}
	
	/** a file's bytes when it is at most $max long, else its length, unread; null when it cannot be read */
	public static function fileBytes(
		string $path,
		int $max = self::FILE_BUDGET,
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
			// longer than the test may read: the length answers, the bytes stay on disk
			if($size > $max)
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
		
		return strlen($bytes) > $max ? strlen($bytes) : $bytes;
	}
	
	/**
	 * A JSON body, decoded — read only when a json: target asks: a body of
	 * a JSON type, or of any other that is not multipart where it parses as
	 * JSON, whatever its Content-Type says (a handler decodes php://input as
	 * it likes, a urlencoded form's too: only multipart empties it); past
	 * the cap it throws, and json() says the body went unread — a JSON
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
		$typed = self::jsonType($contentType, $platforms);
		
		return static function() use ($input, $cap, $typed): mixed
		{
			$raw = $input();
			// the app may still decode what the kernel will not: unread, never "no JSON"
			if(is_string($raw) && strlen($raw) > $cap && ($typed || in_array($raw[strspn($raw, " \t\n\r")] ?? '', ['{', '['], true)))
			{
				throw new LengthException('a JSON body past the cap');
			}
			
			// past the cap and no document: none
			if(is_string($raw) === false || strlen($raw) > $cap)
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
	 * platform module given reads as JSON (Platform::jsonType())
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
			if($platform instanceof Platform && $platform->jsonType($contentType))
			{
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
		
		return static function() use ($input, $cap): array
		{
			$raw = $input();
			$raw = is_string($raw) ? $raw : '';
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
				$lines .= self::flatten($value, $key);
				
				continue;
			}
			$lines .= $key . '=' . (is_string($value) ? $value : (string)json_encode($value)) . "\n";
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
		$path = self::decodeOnce(str_ireplace(['%3F', '%23'], ['%253F', '%2523'], $at === false ? $raw : substr($raw, 0, $at)));
		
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
					[$this->body, $this->bodyCapped] = ($this->bodyReader)();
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
				[$this->formParsed, $this->formCut] = [$this->form, true];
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
	
	/** a JSON body, decoded; null when there is none, or none the kernel read (jsonUnread()) */
	public function json(): mixed
	{
		if($this->jsonRead === false)
		{
			$this->jsonRead = true;
			try
			{
				$this->json = $this->jsonReader === null ? null : ($this->jsonReader)();
			}
			catch(LengthException)
			{
				// past the cap or the depth: a document the app may still decode, unread, never "no JSON", and the visitor's doing
				$this->jsonUnread = true;
				$this->jsonPadded = true;
			}
			catch(Throwable)
			{
				// a reader that throws: unread, the host's failure
				$this->jsonUnread = true;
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
	 * Whether the JSON went unread because of what the visitor sent — past
	 * Facts::JSON_CAP, or nested past Facts::JSON_DEPTH — so a blocking
	 * vpatch's json: condition refuses it wherever the rule runs; a reader
	 * that throws for any other reason is not
	 */
	public function jsonPadded(): bool
	{
		$this->json();
		
		return $this->jsonPadded;
	}
	
	/** whether the signed-in user has a capability; null when the host cannot say */
	public function can(
		string $capability,
	): ?bool
	{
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
			return array_values(array_unique([$this->path(), self::normalPath(explode('?', $this->uri, 2)[0]), ...($first === '' ? [] : [$first])]));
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
			$path = (string)preg_replace_callback('~%(?:2[DEde]|3[0-9]|4[1-9A-Fa-f]|5[0-9Aa]|5[Ff]|6[1-9A-Fa-f]|7[0-9Aa]|7[Ee])~',
				static fn(array $match): string => rawurldecode($match[0]), $path);
			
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
		return $this->kept('wholePaths', fn(): array => array_values(array_unique([...$this->cutPaths(), self::normalPath($this->wholeReadings()[1])])));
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
	 * a batch past the count it reads — on the handler the rule pins: a padded
	 * exploit, or an honest heavy save at a patched handler, which codesafe
	 * must not read as an exploit (the report says so)
	 */
	public const REASON_UNREAD = 'unread';
	
	/**
	 * the tag of a report a kernel sends past its ceiling: it judged on rules
	 * it last pulled at the report's `pulled_at`, which codesafe can neither
	 * lift nor change while the site does not reach it
	 */
	public const TAG_STALE = 'stale';
	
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
		return new self($this->outcome, $this->rule, $this->matched, $this->reason, $this->count, $this->retryAfter, $also, $rated);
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
		'unsafe_html', 'nonce_invalid'];
	
	/** the tests whose value is a list, and those that take none */
	public const LIST_TESTS = ['in', 'not_in'];
	
	public const BARE_TESTS = ['numeric', 'not_numeric', 'exists', 'offsite', 'has_quote', 'has_markup', 'unsafe_html'];
	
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
	 * The most match and rate rules a kernel keeps, and the most virtual
	 * patches — the door's own caps per project; past them the rest of the
	 * door's order is dropped, so no door serves a kernel more work per
	 * request than codesafe's would
	 */
	public const RULES_MAX = 25;
	
	public const VPATCHES_MAX = 100;
	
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
	 * @param list<int> $dropped the ids of the rules the door served that this kernel left out: past RULES_MAX or VPATCHES_MAX,
	 *   or refused by its own checks (wellFormed(), reachesEverything()) — at most DROPPED_MAX, in the door's order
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
	
	/**
	 * The door's payload, checked: contract and dialect this kernel knows,
	 * every rule with an int id, a field and an op off the lists, a
	 * non-empty value under VALUE_MAX, a mode — anything else is left out.
	 * The digest is the door's (X-Shield-Sha256) or, absent, the sha256 of
	 * the rules as received — the same bytes the door hashes. The version is
	 * the door's X-Shield-Version, '' when it said none. The threat section is
	 * kept only whole — a mode, pass paths, addresses PHP can read (threats()).
	 * A rule in the words of a platform module not given is left out too, and
	 * every rule left out is named by its id (dropped)
	 *
	 * @param list<Platform> $platforms the modules whose words a rule may use
	 */
	public static function fromPayload(
		array $payload,
		int $fetchedAt,
		string $digest = '',
		string $version = '',
		array $platforms = [],
	): self
	{
		$usable = ($payload['contract'] ?? null) === self::CONTRACT
			&& ($payload['dialect'] ?? null) === self::DIALECT
			&& is_array($payload['rules'] ?? null);
		// the store keeps only these: fromRecord() checks the seal, not the rules, and a malformed rate rule would throw in judge() on every request (the Node twin checks on read)
		$rules = [];
		$dropped = [];
		if($usable)
		{
			// the gate's work over every pattern within one budget (RegexGate::pulling()): a rule past it is dropped
			[$rules, $dropped] = RegexGate::pulling(static function() use ($payload, $platforms): array
			{
				[$rules, $dropped] = [[], []];
				// the door's caps, in the door's order: what is past them is dropped
				$kept = ['match' => 0, 'vpatch' => 0];
				foreach($payload['rules'] as $rule)
				{
					// a match rule that would refuse every visitor is no door's to serve
					$left = self::wellFormed($rule, $platforms) === false
						|| (self::isVpatch($rule) === false && self::isRate($rule) === false && self::reachesEverything($rule));
					$slot = $left === false && self::isVpatch($rule) ? 'vpatch' : 'match';
					if($left || $kept[$slot] >= ($slot === 'vpatch' ? self::VPATCHES_MAX : self::RULES_MAX))
					{
						// said at the next pull, so the door's count of what a site holds is the site's
						if(is_array($rule) && is_int($rule['id'] ?? null) && count($dropped) < self::DROPPED_MAX)
						{
							$dropped[] = $rule['id'];
						}
						
						continue;
					}
					$kept[$slot]++;
					$rules[] = self::weighed($rule);
				}
				
				return [$rules, $dropped];
			});
		}
		if(preg_match('~^[0-9a-f]{64}$~', $digest) !== 1)
		{
			// the rules, the threats and the sign-in lists as they came
			$digest = hash('sha256', (string)json_encode(is_array($payload['rules'] ?? null) ? $payload['rules'] : [], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)
				. (isset($payload['threats']) ? (string)json_encode($payload['threats'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) : '')
				. (isset($payload['sign_in']) ? (string)json_encode($payload['sign_in'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) : ''));
		}
		
		return new self($rules, $digest, $fetchedAt, $usable, is_string($payload['project'] ?? null) ? $payload['project'] : '',
			self::isVersion($version) ? $version : '', $usable ? self::threats($payload['threats'] ?? null) : null,
			// an entry that is no module names nothing, as it keeps no rule (targetOf())
			array_values(array_map(static fn(Platform $platform): string => $platform->name(),
				array_filter($platforms, static fn(mixed $platform): bool => $platform instanceof Platform))), $dropped,
			$usable ? self::signIn($payload['sign_in'] ?? null) : null, [], self::skewOf($payload['generated_at'] ?? null, $fetchedAt), self::soonestOf($rules));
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
		if(($record['contract'] ?? null) !== self::CONTRACT || ($record['dialect'] ?? null) !== self::DIALECT || is_array($pulledWith) === false)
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
			// weighed by another kernel's gate: weighed again here, lazily (Kernel::weighs())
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
		);
	}
	
	/**
	 * A kept rule with what each of its patterns weighs (Kernel::weighs())
	 * beside it, `weighs` on the regex match rule or condition, encoded
	 * (Kernel::packed()) so a request decodes only the patterns it runs; and
	 * `walks` on a vpatch that reads a wildcard (Kernel::walksWildcard()),
	 * which a request orders by: weighed once at the pull, so no request
	 * weighs it again. A `weighs` or `walks` the door sent is never taken, on
	 * a rule or condition of any test
	 */
	protected static function weighed(
		array $rule,
	): array
	{
		unset($rule['weighs'], $rule['walks']);
		if(isset($rule['conditions']) === false)
		{
			return ($rule['op'] ?? null) === self::OP_REGEX
				? $rule + ['weighs' => Kernel::packed(Kernel::weighs($rule['value'], ($rule['ci'] ?? true) === true))]
				: $rule;
		}
		foreach($rule['conditions'] as $at => $entry)
		{
			if(isset($entry[self::GROUP_ANY]))
			{
				$rule['conditions'][$at][self::GROUP_ANY] = array_map(self::conditionWeighed(...), $entry[self::GROUP_ANY]);
				
				continue;
			}
			$rule['conditions'][$at] = self::conditionWeighed($entry);
		}
		
		return Kernel::walksWildcard($rule) ? $rule + ['walks' => true] : $rule;
	}
	
	/** a condition with what its pattern weighs beside it, a regex or not_regex test's (weighed()) */
	protected static function conditionWeighed(
		array $condition,
	): array
	{
		unset($condition['weighs']);
		$regex = ($condition['test'] ?? null) === 'regex' || ($condition['test'] ?? null) === 'not_regex';
		
		return $regex ? $condition + ['weighs' => Kernel::packed(Kernel::weighs($condition['value'], ($condition['ci'] ?? true) === true))] : $condition;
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
	
	/**
	 * The door's threat section, checked: a mode off the list, at most
	 * PASSES_MAX pass paths (each `/…`, under PASS_MAX bytes) of each kind —
	 * `pass` (the end of the script's path) and `pass_exact` (the whole
	 * path), the second kept only when one is left — at most THREATS_MAX
	 * addresses in their canonical
	 * form as a lookup map — an address PHP cannot read is left out. Null
	 * when there is none
	 *
	 * @return ?array{mode: string, pass: list<string>, pass_exact?: list<string>, addresses: array<string, int>}
	 */
	public static function threats(
		mixed $section,
	): ?array
	{
		if(is_array($section) === false || in_array($section['mode'] ?? null, [self::MODE_OBSERVE, self::MODE_BLOCK, self::MODE_PROVEN], true) === false
			|| is_array($section['addresses'] ?? null) === false)
		{
			return null;
		}
		$passes = ['pass' => [], 'pass_exact' => []];
		foreach($passes as $kind => $kept)
		{
			foreach(is_array($section[$kind] ?? null) ? $section[$kind] : [] as $path)
			{
				if(is_string($path) && str_starts_with($path, '/') && strlen($path) <= self::PASS_MAX && count($kept) < self::PASSES_MAX)
				{
					$kept[] = $path;
				}
			}
			$passes[$kind] = $kept;
		}
		$addresses = [];
		foreach($section['addresses'] as $address)
		{
			$canonical = is_string($address) ? self::canonical($address) : '';
			if($canonical !== '')
			{
				$addresses[$canonical] = 1;
			}
			if(count($addresses) >= self::THREATS_MAX)
			{
				break;
			}
		}
		
		// `pass_exact` only where an exact path is kept: a section without one holds its `pass` paths alone
		return ['mode' => $section['mode'], 'pass' => $passes['pass']]
			+ ($passes['pass_exact'] === [] ? [] : ['pass_exact' => $passes['pass_exact']]) + ['addresses' => $addresses];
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
		// @: inet_pton() warns on anything that is not an address
		$packed = @inet_pton($address);
		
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
		return $key !== '' && is_array($record) && is_array($record['rules'] ?? null) && is_int($record['fetched_at'] ?? null)
			&& is_string($record['seal'] ?? null) && hash_equals(self::seal($record, $key), $record['seal']);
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
		return new self($this->rules, $this->digest, $fetchedAt, $this->usable, $this->project,
			self::isVersion($version) ? $version : $this->version, $this->threats, $this->platforms, $this->dropped, $this->signIn, $this->stepped,
			$this->skew, $this->soonest, $this->offers, $this->revision, $this->vouched);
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
		$ruleset = new self($rules, $this->digest, $this->fetchedAt, $this->usable, $this->project, $this->version, $this->threats, $this->platforms,
			$this->dropped, $this->signIn, $this->stepped, $this->skew, $this->soonest, $this->offers, $this->revision, $this->vouched);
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
			if($at === null || isset($held[$rule['id']]) === false || (self::trialOf($held[$rule['id']])['at'] ?? null) !== $at
				|| array_filter($stepped, static fn(array $entry): bool => $entry['rule'] === $rule['id'] && $entry['at'] === $at) !== [])
			{
				continue;
			}
			// a new decision of the machine replaces the entry for the one before it
			$others = array_values(array_filter($stepped, static fn(array $entry): bool => $entry['rule'] !== $rule['id']));
			if(count($others) < self::STEPPED_MAX)
			{
				$stepped = [...$others, ['rule' => $rule['id'], 'at' => $at, 'since' => $now]];
			}
		}
		if($stepped === $this->stepped)
		{
			return $this;
		}
		
		return new self($this->rules, $this->digest, $this->fetchedAt, $this->usable, $this->project, $this->version, $this->threats, $this->platforms,
			$this->dropped, $this->signIn, $stepped, $this->skew, $this->soonest, $this->offers, $this->revision, $this->vouched);
	}
	
	/**
	 * A pulled ruleset with the step backs, the offers and the vouches of the
	 * record before it that still hold: a step back while the rule is served
	 * again to block, with a trial of the same `at`; an offer as offerHolds()
	 * reads it at $now on these rules; a vouch while it lives
	 * (vouchedHeld()), whatever the rules. A rule served to observe, no
	 * longer served, or under a new decision of the machine loses its step
	 * back and its offers
	 */
	public function carrying(
		?self $before,
		int $now,
	): self
	{
		$rules = array_column($this->rules, null, 'id');
		$held = array_values(array_filter($before?->stepped ?? [], static fn(array $entry): bool => isset($rules[$entry['rule']])
			&& self::blocks($rules[$entry['rule']]['mode'] ?? '') && (self::trialOf($rules[$entry['rule']])['at'] ?? null) === $entry['at']));
		// the offers read against the step backs carried: an offer of a rule stepped back holds nothing
		$carried = new self($this->rules, $this->digest, $this->fetchedAt, $this->usable, $this->project, $this->version, $this->threats, $this->platforms,
			$this->dropped, $this->signIn, $held, $this->skew, $this->soonest, $before?->offers ?? [], $this->revision, $this->vouched);
		
		return new self($this->rules, $this->digest, $this->fetchedAt, $this->usable, $this->project, $this->version, $this->threats, $this->platforms,
			$this->dropped, $this->signIn, $held, $this->skew, $this->soonest, $carried->offersHeld($now), $this->revision, $before?->vouchedHeld($now) ?? []);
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
		return new self($this->rules, $this->digest, $this->fetchedAt, $this->usable, $this->project, $this->version, $this->threats, $this->platforms,
			$this->dropped, $this->signIn, $this->stepped, $this->skew, $this->soonest, $this->offers,
			min(self::REVISION_MAX, max($this->revision, $revision) + 1), $this->vouched);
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
		
		return $rule !== null && self::blocks($rule['mode'] ?? '') && ($trial['at'] ?? null) === $offer['at'] && isset($trial['can'])
			&& ($expiry === null || $now - $this->skew < $expiry)
			&& array_filter($this->stepped, static fn(array $entry): bool => $entry['rule'] === $offer['rule'] && $entry['at'] === $offer['at']) === [];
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
			if($one['who'] === $offer['who'] && ($one['rule'] === $offer['rule'] || $now - $one['ts'] < self::OFFER_GAP))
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
		
		return new self($this->rules, $this->digest, $this->fetchedAt, $this->usable, $this->project, $this->version, $this->threats, $this->platforms,
			$this->dropped, $this->signIn, $this->stepped, $this->skew, $this->soonest, [...array_values($held), $offer], $this->revision, $this->vouched);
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
		
		return new self($this->rules, $this->digest, $this->fetchedAt, $this->usable, $this->project, $this->version, $this->threats, $this->platforms,
			$this->dropped, $this->signIn, $this->stepped, $this->skew, $this->soonest, $offers, $this->revision, $this->vouched);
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
		return array_values(array_filter($this->vouched, static fn(array $entry): bool => $entry['ts'] <= $now && $now - $entry['ts'] < self::VOUCH_LIFE));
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
		
		return new self($this->rules, $this->digest, $this->fetchedAt, $this->usable, $this->project, $this->version, $this->threats, $this->platforms,
			$this->dropped, $this->signIn, $this->stepped, $this->skew, $this->soonest, $this->offers, $this->revision,
			array_slice([...$others, ['who' => $who, 'ts' => $now]], -self::VOUCHED_MAX));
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
		
		return new self($this->rules, $this->digest, $this->fetchedAt, $this->usable, $this->project, $this->version, $this->threats, $this->platforms,
			$this->dropped, $this->signIn, $this->stepped, $this->skew, $this->soonest, $offers, $this->revision, $vouched);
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
				if(is_string($path) && str_starts_with($path, '/') && strlen($path) <= self::PASS_MAX && count($kept) < self::PASSES_MAX)
				{
					$kept[] = $path;
				}
			}
			$passes[$kind] = $kept;
		}
		$fields = [];
		foreach(is_array($section['fields'] ?? null) ? $section['fields'] : [] as $name)
		{
			if(is_string($name) && $name !== '' && strlen($name) <= self::FIELD_MAX && count($fields) < self::FIELDS_MAX)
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
			if(is_array($entry) && is_int($entry['rule'] ?? null) && is_int($entry['at'] ?? null) && is_int($entry['since'] ?? null)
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
			if(is_array($offer) && is_int($offer['rule'] ?? null) && is_int($offer['at'] ?? null) && is_int($offer['ts'] ?? null)
				&& is_string($offer['who'] ?? null) && preg_match('~^[0-9a-f]{64}$~D', $offer['who']) === 1
				&& is_string($offer['method'] ?? null) && strlen($offer['method']) <= 3 * self::OFFER_METHOD_MAX
				&& is_string($offer['path'] ?? null) && strlen($offer['path']) <= 3 * self::OFFER_PATH_MAX && is_bool($offer['query'] ?? null)
				&& is_bool($offer['body'] ?? null) && self::namesWellFormed($offer['matched'] ?? null) && array_key_exists('from', $offer)
				&& ($offer['from'] === null || (is_string($offer['from']) && strlen($offer['from']) <= 3 * self::OFFER_PATH_MAX)) && count($kept) < self::OFFERS_MAX)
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
			if(is_array($entry) && is_string($entry['who'] ?? null) && preg_match('~^[0-9a-f]{64}$~D', $entry['who']) === 1 && is_int($entry['ts'] ?? null)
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
		if(is_string($expires) === false || preg_match('~^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})$~D', $expires, $at) !== 1)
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
			|| preg_match('~^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|([+-])(\d{2}):(\d{2}))$~D', $generated, $at) !== 1)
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
		
		return new self($held, $this->digest, $this->fetchedAt, $this->usable, $this->project, $this->version, null, $this->platforms, $this->dropped,
			$this->signIn, $this->stepped, $this->skew, $this->soonest, $this->offers, $this->revision, $this->vouched);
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
	
	/** @param list<Platform> $platforms the modules whose words a vpatch may use */
	public static function wellFormed(
		mixed $rule,
		array $platforms = [],
	): bool
	{
		if(is_array($rule) && self::isVpatch($rule))
		{
			return self::vpatchWellFormed($rule, $platforms);
		}
		
		return is_array($rule)
			&& is_int($rule['id'] ?? null)
			&& in_array($rule['field'] ?? null, self::FIELDS, true)
			&& in_array($rule['op'] ?? null, self::OPS, true)
			&& is_string($rule['value'] ?? null) && trim($rule['value']) !== '' && strlen($rule['value']) <= self::VALUE_MAX
			&& (isset($rule['ci']) === false || is_bool($rule['ci']))
			&& is_string($rule['mode'] ?? null)
			&& (isset($rule['kind']) === false || in_array($rule['kind'], self::KINDS, true))
			&& (self::isRate($rule) === false || self::rateWellFormed($rule['rate'] ?? null))
			// a pattern the dialect's gate refuses never reaches the engine, whoever served it
			&& ($rule['op'] !== self::OP_REGEX || RegexGate::refusal($rule['value'], ($rule['ci'] ?? true) === true) === null);
	}
	
	/**
	 * Whether a match rule would refuse every visitor: it holds on an
	 * ordinary request (ORDINARY) or names an address range wider than a /8
	 * (a /32 of IPv6). Such a rule is no patch but the site down, whoever set
	 * it or served it, and a kernel keeps none. A rate rule over every
	 * request is a site's ceiling and is not asked
	 */
	public static function reachesEverything(
		array $rule,
	): bool
	{
		$value = trim((string)$rule['value']);
		if($rule['op'] === self::OP_CIDR)
		{
			[$address, $bits] = explode('/', $value, 2) + [1 => null];
			$packed = filter_var($address, FILTER_VALIDATE_IP) === false ? false : inet_pton($address);
			
			// a bare address, or no address at all, is no range
			return $packed !== false && is_string($bits) && ctype_digit($bits)
				&& (int)$bits < (strlen($packed) === 4 ? self::CIDR_V4_MIN : self::CIDR_V6_MIN);
		}
		$ordinary = self::ORDINARY[$rule['field']] ?? null;
		
		return $ordinary !== null && Kernel::match($rule, $ordinary) !== null;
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
		
		return self::frameOf($target, $platforms) !== null || (in_array($entry['test'] ?? null, self::ENTRY_TESTS, true) && ($entry['decode'] ?? []) === []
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
			if($platform instanceof Platform && method_exists($platform, 'prefixes') && in_array(substr($target, 0, $at), (array)$platform->prefixes(), true))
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
	
	/**
	 * A vpatch: an int id, a mode, a `who` off the vocabulary, 1 to
	 * CONDITIONS_MAX entries each well formed
	 *
	 * @param list<Platform> $platforms the modules whose words it may use
	 */
	public static function vpatchWellFormed(
		array $rule,
		array $platforms = [],
	): bool
	{
		$conditions = $rule['conditions'] ?? null;
		if(is_int($rule['id'] ?? null) === false || is_string($rule['mode'] ?? null) === false
			|| self::whoWellFormed($rule['who'] ?? null) === false
			|| is_array($conditions) === false || array_is_list($conditions) === false
			|| count($conditions) < 1 || count($conditions) > self::CONDITIONS_MAX)
		{
			return false;
		}
		foreach($conditions as $condition)
		{
			if(self::entryWellFormed($condition, $platforms) === false)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * A vpatch's entry: a plain condition, or a group of GROUP_MIN to
	 * GROUP_MAX plain conditions under `any` and nothing else
	 *
	 * @param list<Platform> $platforms
	 */
	public static function entryWellFormed(
		mixed $entry,
		array $platforms = [],
	): bool
	{
		if(is_array($entry) && array_key_exists(self::GROUP_ANY, $entry))
		{
			$members = $entry[self::GROUP_ANY];
			if(count($entry) !== 1 || is_array($members) === false || array_is_list($members) === false
				|| count($members) < self::GROUP_MIN || count($members) > self::GROUP_MAX)
			{
				return false;
			}
			foreach($members as $member)
			{
				// no group in a group, nothing the host answers or reads: one unanswered branch would answer for the others
				if(is_array($member) === false || array_key_exists(self::GROUP_ANY, $member)
					|| in_array($member['test'] ?? null, self::HOST_TESTS, true)
					|| (is_string($member['target'] ?? null) && str_starts_with($member['target'], 'file-content:'))
					|| self::conditionWellFormed($member, $platforms) === false)
				{
					return false;
				}
			}
			
			return true;
		}
		
		return self::conditionWellFormed($entry, $platforms);
	}
	
	public static function whoWellFormed(
		mixed $who,
	): bool
	{
		return $who === self::WHO_ANYONE || $who === self::WHO_ANONYMOUS
			|| (is_string($who) && preg_match('~^lacks:[a-z0-9_]{1,64}$~D', $who) === 1);
	}
	
	/**
	 * A target off the vocabulary; a decode list off its own; a value the
	 * test can read — a list, a count, or a bounded string
	 *
	 * @param list<Platform> $platforms the modules whose targets and steps count too
	 */
	public static function conditionWellFormed(
		mixed $condition,
		array $platforms = [],
	): bool
	{
		if(is_array($condition) === false || self::targetWellFormed($condition['target'] ?? null, $platforms) === false
			|| in_array($condition['test'] ?? null, self::TESTS, true) === false
			|| (isset($condition['ci']) && is_bool($condition['ci']) === false))
		{
			return false;
		}
		$decode = $condition['decode'] ?? [];
		if(is_array($decode) === false || array_is_list($decode) === false || count($decode) > self::DECODE_STEPS_MAX)
		{
			return false;
		}
		foreach($decode as $step)
		{
			if(self::decodeWellFormed($step, $platforms) === false)
			{
				return false;
			}
		}
		$test = $condition['test'];
		$value = $condition['value'] ?? null;
		if(in_array($test, self::BARE_TESTS, true))
		{
			return true;
		}
		if(in_array($test, self::LIST_TESTS, true))
		{
			if(is_array($value) === false || array_is_list($value) === false || $value === [] || count($value) > self::LIST_MAX)
			{
				return false;
			}
			foreach($value as $item)
			{
				if(is_string($item) === false || strlen($item) > self::VALUE_MAX)
				{
					return false;
				}
			}
			
			return true;
		}
		if($test === 'longer_than')
		{
			return is_int($value) && $value >= 0 && $value <= Facts::BODY_CAP;
		}
		if($test === 'greater_than' || $test === 'less_than')
		{
			return is_int($value) && abs($value) <= self::NUMBER_MAX;
		}
		
		if(is_string($value) === false || trim($value) === '' || strlen($value) > self::VALUE_MAX)
		{
			return false;
		}
		
		// a pattern the dialect's gate refuses never reaches the engine, whoever served it
		return ($test !== 'regex' && $test !== 'not_regex') || RegexGate::refusal($value, ($condition['ci'] ?? true) === true) === null;
	}
	
	/**
	 * A decode step: one of DECODES, `json:` and a path the json: target
	 * would take, or one of a module's own (Platform::decodes())
	 *
	 * @param list<Platform> $platforms
	 */
	public static function decodeWellFormed(
		mixed $step,
		array $platforms = [],
	): bool
	{
		return in_array($step, self::DECODES, true)
			|| (is_string($step) && str_starts_with($step, 'json:') && $step !== 'json:' && self::targetWellFormed($step))
			|| self::decoderOf($step, $platforms) !== null;
	}
	
	/**
	 * `method`, `path`, a module's own (`rest`, `xmlrpc:0`), or a prefix and
	 * a name (`query:file`); the keys targets may name the top level ('')
	 *
	 * @param list<Platform> $platforms
	 */
	public static function targetWellFormed(
		mixed $target,
		array $platforms = [],
	): bool
	{
		if(is_string($target) === false || strlen($target) > 200)
		{
			return false;
		}
		if(self::isFrame($target, $platforms) || self::targetOf($target, $platforms) !== null)
		{
			return true;
		}
		// a target without ':' has no name (null)
		[$prefix, $name] = explode(':', $target, 2) + [1 => null];
		
		return in_array($prefix, self::TARGET_PREFIXES, true) && is_string($name)
			&& ($name !== '' || $prefix === 'query-keys' || $prefix === 'body-keys');
	}
	
	/** no `kind` key is a match rule — every rule a kernel older than rate rules ever saw */
	public static function isRate(
		array $rule,
	): bool
	{
		return ($rule['kind'] ?? self::KIND_MATCH) === self::KIND_RATE;
	}
	
	public static function rateWellFormed(
		mixed $rate,
	): bool
	{
		return is_array($rate)
			&& in_array($rate['key'] ?? null, self::RATE_KEYS, true)
			&& is_int($rate['limit'] ?? null) && $rate['limit'] >= 1 && $rate['limit'] <= self::RATE_LIMIT_MAX
			&& is_int($rate['window'] ?? null) && $rate['window'] >= 1 && $rate['window'] <= self::RATE_WINDOW_MAX;
	}
}

/**
 * The regex gate of the rule dialect: the RE2-safe subset both engines read
 * alike, and nothing a backtracking engine runs in more than polynomial
 * time: no nested quantifier, no alternation inside a repeated group, at
 * most UNBOUNDED_MAX unbounded quantifiers, none that overlap, none of
 * the shapes the cost cannot weigh (shape()) or PCRE's JIT runs without
 * its early exit behind a group of varying count (behindVarying()), and
 * no start that costs more than RUN_COST_MAX (cost()). codesafe's
 * gate (Codesafe\Shield\Dialect::checkRegex()) answers with this class, and
 * a kernel holds every pulled regex to it (Ruleset::wellFormed(),
 * Ruleset::conditionWellFormed()), so a pattern an outdated, mistaken or
 * hostile codesafe serves never runs here: in PHP it fails open at
 * pcre.backtrack_limit, and in the Node twin (client-node/shield.mjs) it
 * would hold the event loop. Pure; the gate is asked at a pull, width()
 * and cost() by the byte budgets too, once per pattern (Kernel::weighs())
 */
final class RegexGate
{
	/**
	 * Unbounded quantifiers (`*`, `+`, `{n,}`) one regex may carry. Each
	 * one beside another that can match the same text multiplies the work a
	 * backtracking engine does on a near-miss: `.*.*.*.*.*.*.*.*z` is
	 * O(n^8), and V8 has no backtracking limit to stop it. Two keep the
	 * shapes the catalog uses (`\bon\w+\s*=`, a `\s*` either side of an
	 * optional slash) at O(n^2) at worst
	 */
	public const UNBOUNDED_MAX = 2;
	
	/**
	 * A count `{n,m}` (lazy or not) with m at least this many is unbounded to
	 * the gate — in the UNBOUNDED_MAX count and in the overlap check alike:
	 * `\w{0,300}\w{0,300}\w{0,300}x` carries no `*` or `+` and backtracks as
	 * badly in V8. An exact `{n}` has no choice to backtrack over and is
	 * never unbounded here, whatever its n; cost() weighs both by what they
	 * read: `\w{1,8}\w{0,500}x` and `\w{1,8}\w{500}x` read 4000 ways a start
	 */
	public const LARGE_COUNT = 16;
	
	/**
	 * The most choices a run of overlapping items may multiply to, an
	 * alternation's branches and an unbounded item's LARGE_COUNT among them:
	 * `\w+(?:a|b)(?:a|b)(?:a|b)(?:a|b)` (256) passes, `\w{1,8}` three times
	 * over (512) does not
	 */
	public const BOUNDED_CHOICES_MAX = 256;
	
	/**
	 * The most choices the counts in an overlapping run may multiply to on
	 * their own — a small count's m-n+1, an optional item or group 2, an
	 * alternation's branches and an unbounded item none: a near-miss tries
	 * every split of the run at every byte, so `\w{1,4}\w{1,4}` (16) costs
	 * 18 ms a MiB under PCRE's JIT, `\w{1,15}\w{1,15}` (225) 220 ms and V8
	 * the same. A large count is RUN_COST_MAX's to weigh
	 */
	public const COUNT_CHOICES_MAX = 16;
	
	/**
	 * The most one start of a pattern may cost (cost()): a near-miss pays it
	 * at every byte. At 1024, the weights calibrated on each engine timed
	 * alone, a MiB costs PCRE's JIT about 0.47 s (up to 0.8 s in a worker
	 * where the compiled code lands badly) and V8 3.6 s, PCRE's
	 * interpreter 21 ms over its 2 KiB read; the live rules reach 716 (rule
	 * 109, its `=src=` prefix credited). 512 would refuse two of them
	 */
	public const RUN_COST_MAX = 1024;
	
	/**
	 * the most bytes firstBytes() names: three letters in both cases, as a
	 * handler pattern's `on…=`, `formaction` and `javascript:` start
	 */
	public const FIRST_BYTES_MAX = 6;
	
	/** the most byte sets needs() names, each a scan of the subject at worst */
	public const NEEDS_MAX = 3;
	
	/** the most bytes a set needs() names holds: a letter in both cases, or two of them */
	public const NEEDS_BYTES_MAX = 4;
	
	/** the longest run literals() names: a tag, a function's name, a handler attribute */
	public const LITERAL_MAX = 32;
	
	/** the most branches literals() names a run for, each a search of the subject at worst */
	public const LITERALS_MAX = 4;
	
	/** the longest group name PCRE compiles before 10.44 (MAX_NAME_SIZE): the Node twin's gate refuses a longer one too */
	public const GROUP_NAME_MAX = 32;
	
	/** the largest count PCRE compiles (`{65535}`); V8 takes any */
	public const COUNT_MAX = 65535;
	
	/** the deepest PCRE nests groups (PCRE2's parens_nest_limit); V8 nests deeper */
	public const NESTING_MAX = 250;
	
	/**
	 * What an unbounded quantifier (`*`, `+`, `{n,}`) weighs in the gate's
	 * cost: four ways may share its run (`\w+\d{0,3}=`), five may not
	 * (`\w{1,5}\w+x`). The byte budgets weigh it RUN_COST_MAX, as it reads
	 * the rest of the subject
	 */
	public const UNBOUNDED_REACH = 256;
	
	/**
	 * What a count right behind a separator its set cannot match multiplies
	 * its run by, whatever the count: the separator fixes where it starts,
	 * so `[\w.]{0,200}\.\w{1,8}x` costs about four times `[\w.]{0,200}`
	 * (3.6 under PCRE's JIT, the worst measured), not eight
	 */
	public const SEPARATED_WAYS = 4;
	
	/**
	 * The most atoms the body of a repeated group (`(…){n}`, `{n,m}`, `*`,
	 * `+`) may hold: each repetition reads them all again, so the body
	 * multiplies what one start reads. The live rules repeat three
	 * (`(\.\.[/\\]){3}`), the drafts none
	 */
	public const REPEATED_GROUP_ATOMS_MAX = 4;
	
	/**
	 * What one unit of a count's reach weighs in cost(), in eighths: a
	 * multiple of the unit, a count over a shorthand, `.` or a negated byte
	 * whose backtrack compares one byte or nothing it holds (`\w{0,1023}x`,
	 * `[^/]{0,1023}=`; per unit and MiB of a near-miss PCRE's JIT 0.45 ms,
	 * V8 3.5, the interpreter 11.7). Each is the slowest engine's multiple
	 * behind seven count sets at 255 and 1023, every engine timed alone —
	 * PCRE's JIT throughout: V8 stays under 2.3, the interpreter under 7
	 */
	protected const WEIGHTS = [
		'unit' => 8,
		// the count's set is a class of two or more members (`[a-z]`, `[\w.]`): 1.1-1.6
		'class' => 14,
		// a repeated group (`(?:\w)*`): the interpreter 1.3-1.7 a count's time
		'repeat' => 14,
		// a lazy count: 1.5-2.7, whatever it tests
		'lazy' => 23,
		// each step of the backtrack tests `$`: 1.0-3.0
		'end' => 25,
		// a class, a shorthand or a negated byte it holds (`[xy]`, `\d`, `[^a]`): 2.1-3.6; behind a count, a byte it holds
		// with more of the pattern behind, which each step passes where a near-miss repeats it: 2.5-3.4 a way, whatever the
		// row's length (`a#`, `ax`, `aax`, `abcx`), so shared over the compares the row counts
		'test' => 28,
		// `\b`: 4.9-6.1
		'boundary' => 52,
		// an optional byte, then what follows it (`x?=`, `-?x`): 2.7-3.6, half of it the row's second way
		'optional' => 20,
		// a count it holds, exact or not (`x{2}`, `[a-z]{1,2}`): 2.3-3.5 a way it makes
		'count' => 32,
		// an alternation of 2, 4, 8 branches: 3.3-4.6, 4.3-5.2, 6.8-8.9, so 4 and 0.75 a way into it
		'group' => 32,
		'way' => 6,
	];
	
	/**
	 * What one start of a branch anchored at `^` is spread over in cost(): a
	 * kernel runs a rule's regex once from the subject's start, without the
	 * `m` flag (Kernel::regexPattern()), so the branch starts there alone. Its
	 * unbounded quantifiers read this many bytes, and its cost grows with
	 * them at most once over (two multiplied pass COST_SATURATION), so a
	 * longer subject costs no more a byte
	 */
	protected const ANCHORED_BYTES = 1024;
	
	/**
	 * The most atoms and texts of a branch's literal prefix period() reads:
	 * the first atoms of a prefix are one too, and no period passes the
	 * shortest text. The live rules open with up to 10 texts
	 * (`=["']?(?:href|src|action|extsrc|asyncsrc)=`)
	 */
	protected const PREFIX_ATOMS_MAX = 16;
	
	protected const PREFIX_TEXTS_MAX = 16;
	
	/** a class of one member, `^` captured: its byte, or every byte but it */
	protected const ONE_MEMBER = '~\G\[(\^?)(?:\\\\x[0-9a-fA-F]{2}|\\\\[^dDwWsS]|[^\\\\\]])\]~';
	
	/** where a cost stops growing: far past RUN_COST_MAX, and an integer in both twins */
	protected const COST_SATURATION = 1048576;
	
	/** the overlap walk's conflicts: two unbounded quantifiers meeting, or a run past BOUNDED_CHOICES_MAX; a run of counts past COUNT_CHOICES_MAX */
	protected const CONFLICT_OVERLAP = 'overlap';
	
	protected const CONFLICT_COUNTS = 'counts';
	
	/** the walk ran past STEPS_MAX (step()) */
	protected const CONFLICT_STEPS = 'steps';
	
	/**
	 * The steps one walk of a pattern may take, the overlap walk and each
	 * cost() alike (step()): an item, a branch, a pair of branches or texts
	 * compared, an item a count's backtrack is tested against. Past them the
	 * gate refuses the pattern and a kernel weighs it as the costliest, so
	 * no pattern holds a pull or a request in the gate's own work
	 */
	public const STEPS_MAX = 40000;
	
	/** what a branch weighs in steps: its 256 first bytes added up, its exit merged */
	protected const STEP_BRANCH = 32;
	
	/** what an item of a sequence weighs in steps: its runs carried on, its row read */
	protected const STEP_ITEM = 16;
	
	/** the steps left to the walk under way, null while none runs (step()) */
	protected static ?int $stepsLeft = null;
	
	/**
	 * The gate's work one pull may do, in steps (refusal()): a pattern's
	 * bytes at STEP_BYTE each, its overlap walk, and its cost walk three
	 * times over. Past it the pull's other patterns are refused and their
	 * rules left out (Ruleset::fromPayload()), so the gate's work in a pull
	 * stays bounded however many patterns the ruleset holds: at most about
	 * 2 s in PHP and 0.5 s in Node, where 125 live-style patterns charge
	 * some 130,000
	 */
	public const PULL_STEPS_MAX = 4000000;
	
	/** what a pattern's byte weighs in a pull's steps: its parse, and the checks that read it once */
	protected const STEP_BYTE = 16;
	
	/** the steps left to the pull under way, null while none runs (pulling()) */
	protected static ?int $pullLeft = null;
	
	/** the steps the last overlap walk took, and the cost walks since refusal() began */
	protected static int $overlapSteps = 0;
	
	protected static int $costSteps = 0;
	
	/** @var array<string, array{0: ?string, 1: int}> refusal()'s verdicts by case and pattern, each with the steps its first ask charged */
	protected static array $refusals = [];
	
	/** @var array<string, bool> the patterns the pull under way charged (pulling()): true where the pattern fit its budget */
	protected static array $charged = [];
	
	/** the most verdicts kept: more than a ruleset's patterns (Ruleset::RULES_MAX, VPATCHES_MAX) */
	protected const REFUSALS_KEPT = 4096;
	
	/** parsed patterns by case and pattern (tree()): the walks of one pattern share one parse */
	protected static array $trees = [];
	
	/** the most parsed patterns kept: one pattern is weighed at a time, and a parse of 600 bytes holds a few hundred KiB */
	protected const TREES_KEPT = 4;
	
	/**
	 * a POSIX class's opening, or a `[` that PCRE reads as one (`[=a=]`, `[.a.]`, `[:a:]`, inside a class or not), which
	 * it refuses to compile and JavaScript takes as plain members: read where the classes still stand, as it is a class's own spelling
	 */
	protected const POSIX_CLASS = '~\[\[:|\[([:.=])[^\]]*?\1\]~';
	
	/** a character class, read as one atom by the construct checks: `[*+]` and `[(?]` are sets of characters, no quantifier and no group */
	protected const CLASS_ATOM = '~\[\^?\]?[^\]]*\]~';
	
	/**
	 * What the regex gate refuses — on the pattern with every escaped pair
	 * replaced by a plain atom, so `\(?=` (a literal) is not read as a
	 * lookahead and `\s*` keeps its quantifier on something, and every class
	 * one atom more (CLASS_ATOM), the POSIX class aside — each with the
	 * words a log line and a redraft carry
	 */
	protected const REFUSED_CONSTRUCTS = [
		'~\(\?[=!]~' => 'lookahead',
		'~\(\?<[=!]~' => 'lookbehind',
		'~\(\?>~' => 'atomic group',
		'~\(\?[imsxUXJn^-]+[:)]~' => 'inline flag',
		'~\(\?P[<=>]~' => 'Python-style named group',
		'~\(\?\'~' => 'quoted named group',
		'~\(\?\|~' => 'branch reset',
		'~\(\?[R0-9&+-]~' => 'recursion or subroutine call',
		'~\(\?\(~' => 'conditional',
		'~\(\?#~' => 'comment',
		'~\(\*~' => 'verb',
		self::POSIX_CLASS => 'POSIX class',
		'~[*+?}]\+~' => 'possessive quantifier',
	];
	
	/**
	 * What the regex gate refuses among the escapes — on the pattern with its
	 * escaped BACKSLASHES removed, so `\\A` (a backslash then an A) passes.
	 * `\g` and `\k` go whole: any spelling PCRE takes is a backreference
	 * (`\g-1` too), and to V8 a plain letter
	 */
	protected const REFUSED_ESCAPES = [
		// both engines read `\0` and the digits after it as one octal byte, the walk NUL and digits: `\w+\061+!` hides `\w+1+!`
		'~\\\\0[0-9]~' => 'an octal escape (`\0` and a digit)',
		'~\\\\[1-9]~' => 'backreference',
		'~\\\\[gk]~' => 'backreference',
		'~\\\\[AzZGKhHRXCNaeEQpPo]~' => 'PCRE-only escape',
		'~\\\\[uU]~' => 'JavaScript-only escape',
		'~\\\\x\{~' => 'PCRE-only \x{…} escape',
		// PCRE reads `\x` before fewer than two hex digits as a byte, V8 as the letter x
		'~\\\\x(?![0-9a-fA-F]{2})~' => '\x without two hex digits',
		'~\\\\x[89a-fA-F][0-9a-fA-F]~' => 'non-ASCII byte escape',
		'~\\\\[vV]~' => '\v or \V escape (a class in PCRE, one byte or a letter in JavaScript)',
		'~\\\\c~' => 'control escape',
		// PCRE refuses to compile a letter it gives no meaning to, which JavaScript reads as the letter
		'~\\\\(?![bBdDfnrsStwWx])[A-Za-z]~' => 'an unknown letter escape (`\y`, `\i`, `\F`)',
		// inside a class PCRE refuses `\B`, which JavaScript reads as the letter
		'~(?<!\\\\)\[(?:\\\\[^B]|[^\\\\\]])*\\\\B~' => '`\B` inside a class',
		// the Node twin writes `\S` as a negated class of six bytes (Kernel.pcreSpaces()), which no class can hold
		'~(?<!\\\\)\[(?:\\\\[^S]|[^\\\\\]])*\\\\S~' => '`\S` inside a class',
	];
	
	/**
	 * Null when a rule's regex is in the dialect, else the reason, in the words
	 * a log line and a redraft carry: the RE2-safe subset, nested quantifiers
	 * refused, it compiles here and the overlap walk reads it whole. Worked
	 * out once per pattern and case (REFUSALS_KEPT); inside a pull
	 * (pulling()) each distinct pattern is charged to the pull's budget once,
	 * at the steps its first ask took whether or not an earlier pull asked
	 * it, so both kernels keep the same rules however long their process
	 * lives. A pattern past the budget, and every one after it, is refused
	 * for the rest of the pull, a verdict never kept
	 */
	public static function refusal(
		string $value,
		bool $ci = true,
	): ?string
	{
		$name = ($ci ? 'i:' : ':') . $value;
		$charge = self::$pullLeft !== null && isset(self::$charged[$name]) === false;
		if(($charge && self::$pullLeft <= 0) || (self::$charged[$name] ?? true) === false)
		{
			return self::pullReason();
		}
		$known = self::$refusals[$name] ?? null;
		if($known === null)
		{
			[self::$overlapSteps, self::$costSteps] = [0, 0];
			$refusal = self::refusalOf($value, $ci);
			if(count(self::$refusals) >= self::REFUSALS_KEPT)
			{
				self::$refusals = [];
			}
			// the cost walk three times: the gate's own, and the two a kernel weighs the pattern by (Kernel::weighs())
			$known = self::$refusals[$name] = [$refusal, strlen($value) * self::STEP_BYTE + self::$overlapSteps + 3 * self::$costSteps];
		}
		if($charge)
		{
			self::$pullLeft-= $known[1];
			self::$charged[$name] = self::$pullLeft >= 0;
			if(self::$charged[$name] === false)
			{
				return self::pullReason();
			}
		}
		
		return $known[0];
	}
	
	/**
	 * Runs $gate — a ruleset's patterns asked one after another — with
	 * PULL_STEPS_MAX steps of the gate's work for all of them (refusal()),
	 * each distinct pattern charged once
	 *
	 * @template T
	 * @param Closure(): T $gate
	 * @return T
	 */
	public static function pulling(
		Closure $gate,
	): mixed
	{
		[self::$pullLeft, self::$charged] = [self::PULL_STEPS_MAX, []];
		try
		{
			return $gate();
		}
		finally
		{
			// a pattern past this pull's budget is refused by this pull only
			[self::$pullLeft, self::$charged] = [null, []];
		}
	}
	
	/** why a pattern past the pull's budget is refused */
	protected static function pullReason(): string
	{
		return 'the ruleset\'s patterns take the gate past ' . self::PULL_STEPS_MAX . ' steps in one pull — this one and those after it are left out until the ruleset holds fewer or simpler patterns';
	}
	
	/** refusal() of a pattern not asked before */
	protected static function refusalOf(
		string $value,
		bool $ci,
	): ?string
	{
		if($value === '' || strlen($value) > Ruleset::VALUE_MAX)
		{
			return $value === '' ? 'the pattern is empty' : 'the pattern is longer than ' . Ruleset::VALUE_MAX . ' bytes';
		}
		if(self::isAscii($value) === false)
		{
			return 'the pattern is not ASCII';
		}
		// every escaped pair as a plain atom: `\(` opens no group, `\*` is no quantifier
		$bare = (string)preg_replace('~\\\\.~s', 'a', $value);
		// and every class one more: `[*+]` holds no possessive quantifier, `[(?=]` no lookahead
		$atoms = (string)preg_replace(self::CLASS_ATOM, 'a', $bare);
		foreach(self::REFUSED_CONSTRUCTS as $pattern => $reason)
		{
			if(preg_match($pattern, $pattern === self::POSIX_CLASS ? $bare : $atoms) === 1)
			{
				return $reason . ' is not in the ' . Ruleset::DIALECT . ' dialect';
			}
		}
		// escaped backslashes dropped: `\\A` is a backslash and an A, not `\A`
		$escapes = strtr($value, ['\\\\' => '']);
		foreach(self::REFUSED_ESCAPES as $pattern => $reason)
		{
			if(preg_match($pattern, $escapes) === 1)
			{
				return $reason . ' is not in the ' . Ruleset::DIALECT . ' dialect';
			}
		}
		if(self::hasRepeatedName($bare))
		{
			return 'a group name used twice compiles in JavaScript and not in PCRE — name each group once';
		}
		if(self::hasLongName($bare))
		{
			return 'a group name longer than ' . self::GROUP_NAME_MAX . ' characters compiles in JavaScript and not in PCRE before 10.44 — shorten it';
		}
		if(self::hasBracketLedClass($bare))
		{
			return 'a class that opens with `]` (`[]a]`, `[^]a]`) is a literal `]` to PCRE and an empty or any-byte class to JavaScript — write `\]`';
		}
		if(self::hasShorthandRange($value))
		{
			return 'a class range from a shorthand (`[\w-z]`) does not compile in PCRE and is three members to JavaScript — escape the `-` (`[\w\-z]`)';
		}
		if(self::hasLooseCount($bare))
		{
			return 'a count only PCRE reads as one (`{,n}`, a blank inside the braces) is text to JavaScript — write `{0,n}`';
		}
		if(self::hasNestedQuantifier($bare))
		{
			return 'a nested quantifier is valid RE2 and catastrophic in a backtracking engine';
		}
		if(self::hasQuantifiedAlternation($bare))
		{
			return 'an alternation inside a repeated group (`(a|aa)+`) is valid RE2 and catastrophic in a backtracking engine — repeat a class instead';
		}
		if(self::unboundedQuantifiers($bare) > self::UNBOUNDED_MAX)
		{
			return 'more than ' . self::UNBOUNDED_MAX . ' unbounded quantifiers (`* + {n,}`, and a `{n,m}` with m of ' . self::LARGE_COUNT . ' or more) backtrack polynomially in a backtracking engine';
		}
		if(self::hasHugeCount($bare))
		{
			return 'a count above ' . self::COUNT_MAX . ' compiles in JavaScript and not in PCRE — bound it lower';
		}
		if(self::nesting($bare) > self::NESTING_MAX)
		{
			return 'groups nested deeper than ' . self::NESTING_MAX . ' compile in JavaScript and not in PCRE — nest fewer';
		}
		$shape = self::shape($value, $ci);
		if($shape !== null)
		{
			return $shape;
		}
		// on the value itself: the parser reads each escape as its byte set; null when it cannot read the pattern
		$overlapping = self::hasOverlappingQuantifiers($value, $ci);
		// unread by the walk, compiled or not, one reason in both twins: a group PCRE alone knows (`(?C)`, `(?*…)`, `(?a)`), a SyntaxError or another meaning in V8
		if($overlapping === null)
		{
			return 'the pattern does not compile, or holds a construct the gate cannot read: neither is in the ' . Ruleset::DIALECT . ' dialect — a group opens with `(`, `(?:` or `(?<name>`';
		}
		if(self::hasEmptyBranchRepeated($value, $ci))
		{
			return 'a branch that matches nothing inside a repeated or optional group (`(?:|x)?`) is taken by PCRE and skipped by JavaScript — drop the branch and make the group optional (`(?:x)?`)';
		}
		if($overlapping === self::CONFLICT_STEPS)
		{
			return self::stepsReason();
		}
		if($overlapping === self::CONFLICT_OVERLAP)
		{
			return 'quantifiers that can match the same character back to back (`.*.*`, `\w+\w+`, a run of `\w{1,8}` past ' . self::BOUNDED_CHOICES_MAX . ' choices) backtrack polynomially in a backtracking engine — make their sets disjoint or bound them';
		}
		if($overlapping === self::CONFLICT_COUNTS)
		{
			return 'counts that can match the same character back to back (`\w{1,8}\w{1,8}`, three `\w{1,4}`) multiply past ' . self::COUNT_CHOICES_MAX . ' choices, every one of them tried at every byte of a near-miss — fewer choices, or sets that do not overlap';
		}
		if(self::behindVarying($value, $ci))
		{
			return 'an unbounded quantifier behind or inside a group of varying count (`(?:a)?\w+`, `(?:\w+=)?`) is quadratic under PCRE\'s JIT — anchor the pattern with `^`, give the group one count, or bound the quantifier';
		}
		// readable by now: a cost of null is a walk past STEPS_MAX
		$cost = self::cost($value, $ci);
		if($cost === null)
		{
			return self::stepsReason();
		}
		if($cost > self::RUN_COST_MAX)
		{
			return 'one start can read more than ' . self::RUN_COST_MAX . ' bytes of work: a count beside another that can match the same character multiplies (`\w{1,8}\w{0,200}`, `\w+\w{16}`), and one over a class or before `\b`, `$` or an alternation weighs more — shorten a count, put a character between them the next one cannot match, or open the pattern with fixed text (`src=`) or `^`';
		}
		// what PCRE's JIT runs without its early exit is cut to its first KiB (Kernel::regexFind()): refused, so every twin reads a value whole
		if(self::loops($value, $ci))
		{
			return 'a group repeated without a bound (`(?:ab)+`) or a count of two or more without a max (`a{2,}`) runs without PCRE\'s early exit, so a long value is never read whole — bound it (`(?:ab){1,15}`, `a{2,64}`)';
		}
		// run on an empty subject: a pattern that does not compile is no rule
		if(self::compiles($value, $ci) === false)
		{
			return 'the pattern does not compile';
		}
		
		return null;
	}
	
	/** why a pattern whose walk ran past STEPS_MAX is refused */
	protected static function stepsReason(): string
	{
		return 'the gate cannot weigh the pattern within ' . self::STEPS_MAX . ' steps: many branches that start alike (`q?r?aa|q?r?ab|…`) are compared pair by pair — split it into several rules, or give the branches a common prefix';
	}
	
	/** printable ASCII and the tab: no other control byte, nothing past 0x7E */
	public static function isAscii(
		string $value,
	): bool
	{
		return preg_match('~^[\x20-\x7e\t]*$~D', $value) === 1;
	}
	
	/**
	 * Whether PCRE compiles a rule's pattern as Kernel::match() runs it, on an
	 * empty subject: one it refuses warns (a host's error handler may throw
	 * that) and answers false
	 */
	protected static function compiles(
		string $value,
		bool $ci,
	): bool
	{
		try
		{
			return @preg_match(Kernel::regexPattern($value, $ci), '') !== false;
		}
		catch(Throwable)
		{
			return false;
		}
	}
	
	/**
	 * A quantified group whose body carries a quantifier of its own — on the
	 * pattern with escapes removed and character classes skipped. `(a+)+`,
	 * `(\w*)*`, `(?:x{0,5})+`, `(a?)+` are all refused: RE2 runs them in
	 * linear time, PCRE and JavaScript may not
	 */
	protected static function hasNestedQuantifier(
		string $bare,
	): bool
	{
		$stack = [];
		$n = strlen($bare);
		for($i = 0; $i < $n; $i++)
		{
			$char = $bare[$i];
			if($char === '[')
			{
				// a class is a literal set: skip to its close, honouring a
				// leading `]` or `^]`
				$j = $i + 1;
				if($j < $n && $bare[$j] === '^')
				{
					$j++;
				}
				if($j < $n && $bare[$j] === ']')
				{
					$j++;
				}
				while($j < $n && $bare[$j] !== ']')
				{
					$j++;
				}
				$i = $j;
				
				continue;
			}
			if($char === '(')
			{
				$stack[] = false;
				// the `?` of `(?:` and `(?<name>` is syntax, not a quantifier
				if(($bare[$i + 1] ?? '') === '?')
				{
					$i++;
				}
				
				continue;
			}
			if($char === ')')
			{
				// the group closes: quantified itself while carrying a quantifier is the nesting
				$quantifiedInside = array_pop($stack) ?? false;
				$next = $bare[$i + 1] ?? '';
				if($quantifiedInside && ($next === '*' || $next === '+' || $next === '{'))
				{
					return true;
				}
				// either way the enclosing group now carries a quantifier
				if($stack !== [] && ($quantifiedInside || $next === '*' || $next === '+' || $next === '{' || $next === '?'))
				{
					$stack[count($stack) - 1] = true;
				}
				
				continue;
			}
			if(($char === '*' || $char === '+' || $char === '?' || $char === '{') && $stack !== [])
			{
				$stack[count($stack) - 1] = true;
			}
		}
		
		return false;
	}
	
	/**
	 * A group holding an alternation — at its own depth or in a group inside
	 * it — repeated by `*`, `+` or `{…}`: `(a|a)*b`, `(a|aa)+$`, `(\w|\d)*x`,
	 * `((a|b)c)+`. Branches that can match the same text give a backtracking
	 * engine two ways through every repetition, 2^n on a near-miss. The rule
	 * is the simple safe one — it refuses the harmless `(?:a|b)+` too, which
	 * is `[ab]+`. `?` stays allowed here: one optional group cannot
	 * multiply, and a run of them is the overlap walk's (counted()). On the
	 * pattern with escapes removed and character classes skipped — a `|`
	 * inside `[…]` is a literal
	 */
	protected static function hasQuantifiedAlternation(
		string $bare,
	): bool
	{
		$stack = [];
		$n = strlen($bare);
		for($i = 0; $i < $n; $i++)
		{
			$char = $bare[$i];
			if($char === '[')
			{
				$i = self::classEnd($bare, $i);
				
				continue;
			}
			if($char === '(')
			{
				$stack[] = false;
				
				continue;
			}
			if($char === '|' && $stack !== [])
			{
				$stack[count($stack) - 1] = true;
				
				continue;
			}
			if($char === ')')
			{
				// a group holding an alternation trips when repeated, else passes it up to the group around it
				$alternates = array_pop($stack) ?? false;
				$next = $bare[$i + 1] ?? '';
				if($alternates && ($next === '*' || $next === '+' || $next === '{'))
				{
					return true;
				}
				if($alternates && $stack !== [])
				{
					$stack[count($stack) - 1] = true;
				}
			}
		}
		
		return false;
	}
	
	/**
	 * How many `*`, `+`, `{n,}` and large counts (`{n,m}` with m at least
	 * LARGE_COUNT) the pattern carries — on the pattern with escapes removed
	 * and character classes skipped. A lazy `*?` is one quantifier; the `?`
	 * of `(?:` is syntax; a small count or a `{` that opens no count is not
	 * counted
	 */
	protected static function unboundedQuantifiers(
		string $bare,
	): int
	{
		$count = 0;
		$n = strlen($bare);
		for($i = 0; $i < $n; $i++)
		{
			$char = $bare[$i];
			if($char === '[')
			{
				$i = self::classEnd($bare, $i);
				
				continue;
			}
			if($char === '*' || $char === '+')
			{
				$count++;
				
				continue;
			}
			// `{n,}` or `{n,m}` with a large m; an exact `{n}` (no comma) never counts
			if($char === '{' && preg_match('~\G\{\d+(,(\d*))?\}~', $bare, $match, 0, $i) === 1
				&& isset($match[1]) && self::isUnboundedMax(($match[2] ?? '') === '' ? null : (int)$match[2]))
			{
				$count++;
			}
		}
		
		return $count;
	}
	
	/**
	 * A `{…}` of digits, commas and blanks that PCRE reads as a count and
	 * JavaScript as the text it is: `{,5}`, `{ 2}`, `{2, 5}` — on the pattern
	 * with escapes removed and character classes skipped. The strict `{n}`,
	 * `{n,}` and `{n,m}` mean the same in both, braces without a digit
	 * (`{,}`) are text in both
	 */
	protected static function hasLooseCount(
		string $bare,
	): bool
	{
		$n = strlen($bare);
		for($i = 0; $i < $n; $i++)
		{
			if($bare[$i] === '[')
			{
				$i = self::classEnd($bare, $i);
				
				continue;
			}
			if($bare[$i] === '{' && preg_match('~\G\{[\d, \t]*\}~', $bare, $match, 0, $i) === 1
				&& preg_match('~\d~', $match[0]) === 1 && preg_match('~^\{\d+(,\d*)?\}$~D', $match[0]) !== 1)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether two groups carry one name: PCRE refuses to compile it, and V8
	 * takes it across alternatives (`(?<n>a)|(?<n>b)`)
	 */
	protected static function hasRepeatedName(
		string $bare,
	): bool
	{
		preg_match_all('~\(\?<([A-Za-z_]\w*)>~', $bare, $names);
		
		return count($names[1]) !== count(array_unique($names[1]));
	}
	
	/** Whether a count's min or max runs past COUNT_MAX, which PCRE refuses to compile — on the pattern with escapes removed, classes skipped */
	protected static function hasHugeCount(
		string $bare,
	): bool
	{
		$n = strlen($bare);
		for($i = 0; $i < $n; $i++)
		{
			if($bare[$i] === '[')
			{
				$i = self::classEnd($bare, $i);
				
				continue;
			}
			if($bare[$i] === '{' && preg_match('~\G\{(\d+)(?:,(\d*))?\}~', $bare, $match, 0, $i) === 1
				&& (self::exceeds($match[1], self::COUNT_MAX) || self::exceeds($match[2] ?? '', self::COUNT_MAX)))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** whether a run of digits names a number past $max, read without overflow: '' is none */
	protected static function exceeds(
		string $digits,
		int $max,
	): bool
	{
		$digits = ltrim($digits, '0');
		
		return strlen($digits) > strlen((string)$max) || (strlen($digits) === strlen((string)$max) && strcmp($digits, (string)$max) > 0);
	}
	
	/** how deep the pattern's groups nest — on the pattern with escapes removed, classes skipped */
	protected static function nesting(
		string $bare,
	): int
	{
		[$depth, $deepest] = [0, 0];
		$n = strlen($bare);
		for($i = 0; $i < $n; $i++)
		{
			if($bare[$i] === '[')
			{
				$i = self::classEnd($bare, $i);
				
				continue;
			}
			if($bare[$i] === '(')
			{
				$deepest = max($deepest, ++$depth);
			}
			elseif($bare[$i] === ')')
			{
				$depth = max(0, $depth - 1);
			}
		}
		
		return $deepest;
	}
	
	/**
	 * Whether a repeated or optional group holds a branch that matches
	 * nothing (`(?:|x)?`, `(?:^|x)*`): PCRE takes it, as one pass of the
	 * group, while V8 skips a pass that matched nothing and tries the next
	 * branch — the same match found, its text apart. False where the walk
	 * cannot read the pattern (refused before this)
	 */
	protected static function hasEmptyBranchRepeated(
		string $value,
		bool $ci,
	): bool
	{
		$branches = self::tree($value, $ci);
		if($branches === null)
		{
			return false;
		}
		$open = [$branches];
		while($open !== [])
		{
			foreach(array_pop($open) as $sequence)
			{
				foreach($sequence as $item)
				{
					if($item['type'] !== 'group')
					{
						continue;
					}
					if(($item['min'] !== 1 || $item['max'] !== 1) && self::nullableOf($item['branches']))
					{
						return true;
					}
					$open[] = $item['branches'];
				}
			}
		}
		
		return false;
	}
	
	/** Whether a group's name runs past GROUP_NAME_MAX: PCRE before 10.44, which PHP 8.3 and older bundle, refuses to compile it */
	protected static function hasLongName(
		string $bare,
	): bool
	{
		return preg_match('~\(\?<[A-Za-z_]\w{' . self::GROUP_NAME_MAX . '}~', $bare) === 1;
	}
	
	/**
	 * A class whose first member (after a `^`) is a bare `]`: `[]a]` is the
	 * class of `]` and `a` to PCRE, an empty class and the text `a]` to
	 * JavaScript, and `[^]a]` any byte there — on the pattern with escapes
	 * removed, so `[\]a]` passes, and with classes skipped, so the `[` of
	 * `[[]` opens nothing
	 */
	protected static function hasBracketLedClass(
		string $bare,
	): bool
	{
		$n = strlen($bare);
		for($i = 0; $i < $n; $i++)
		{
			if($bare[$i] !== '[')
			{
				continue;
			}
			$first = ($bare[$i + 1] ?? '') === '^' ? $i + 2 : $i + 1;
			if(($bare[$first] ?? '') === ']')
			{
				return true;
			}
			$i = self::classEnd($bare, $i);
		}
		
		return false;
	}
	
	/**
	 * A class range with a shorthand (`\d \D \w \W \s \S`) at either end:
	 * `[\w-z]`, `[a-\d]` — PCRE refuses to compile it, JavaScript reads the
	 * shorthand, a `-` and the other end. On the value itself, an escape
	 * read whole; a `-` first or last in the class is a literal
	 */
	protected static function hasShorthandRange(
		string $value,
	): bool
	{
		$n = strlen($value);
		for($i = 0; $i < $n; $i++)
		{
			if($value[$i] === '\\')
			{
				$i++;
				
				continue;
			}
			if($value[$i] !== '[')
			{
				continue;
			}
			$j = $i + 1;
			if(($value[$j] ?? '') === '^')
			{
				$j++;
			}
			// whether the member before is a shorthand; null where no member may start a range
			$previous = null;
			$first = true;
			while($j < $n && ($value[$j] !== ']' || $first))
			{
				$first = false;
				if($value[$j] === '-' && $previous !== null && ($value[$j + 1] ?? ']') !== ']')
				{
					if($previous || ($value[$j + 1] === '\\' && self::isShorthand($value[$j + 2] ?? '')))
					{
						return true;
					}
					// past the range's other end, which starts no range itself
					$j+= $value[$j + 1] !== '\\' ? 2 : (($value[$j + 2] ?? '') === 'x' ? 5 : 3);
					$previous = null;
					
					continue;
				}
				if($value[$j] === '\\')
				{
					$previous = self::isShorthand($value[$j + 1] ?? '');
					$j+= ($value[$j + 1] ?? '') === 'x' ? 4 : 2;
					
					continue;
				}
				$previous = false;
				$j++;
			}
			$i = $j;
		}
		
		return false;
	}
	
	/** whether the letter after a backslash names a shorthand class */
	protected static function isShorthand(
		string $letter,
	): bool
	{
		return $letter !== '' && str_contains('dDwWsS', $letter);
	}
	
	/**
	 * The shapes the gate refuses on the parsed pattern, each with its
	 * reason: two branches of one alternation that read the same text, an
	 * empty group, a `{0}` count, a group that can match nothing yet is not
	 * optional itself, a group repeated a varying number of times up to
	 * LARGE_COUNT or more, a repeated group of more than
	 * REPEATED_GROUP_ATOMS_MAX atoms. Null when none is there, or when the
	 * parser cannot read the pattern (refusal() names that later)
	 */
	protected static function shape(
		string $value,
		bool $ci,
	): ?string
	{
		$tree = self::tree($value, $ci);
		if($tree === null)
		{
			return null;
		}
		
		return self::shapeOf($tree);
	}
	
	/**
	 * Whether a branch not anchored at the subject's start holds an
	 * unbounded quantifier behind a group of varying count (varied()); one
	 * anchored is tried at one position only. False when the parser cannot
	 * read the pattern
	 */
	protected static function behindVarying(
		string $value,
		bool $ci,
	): bool
	{
		$tree = self::tree($value, $ci);
		if($tree === null)
		{
			return false;
		}
		foreach($tree as $sequence)
		{
			$anchored = ($sequence[0]['type'] ?? '') === 'zero' && $sequence[0]['anchor'] === '^';
			if($anchored === false && self::varied($sequence, false)[0])
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether an unbounded quantifier (`*`, `+`, `{n,}`) follows a group
	 * whose count varies (`?`, `{1,2}`) in a sequence, or stands inside one,
	 * $varying saying one stood before it already: PCRE's JIT gives up its
	 * early exit from a failed start past such a group, so the quantifier
	 * reads to the end of its run from every start (`(?:a)?\S+=` over
	 * 256 KiB of `a`: 15 s; `(?:[a-z]*?\t|\s)??\s` over 64 KiB 1 s). Also
	 * whether the sequence holds such a group, for what follows it
	 *
	 * @param list<array> $sequence
	 * @return array{bool, bool}
	 */
	protected static function varied(
		array $sequence,
		bool $varying,
	): array
	{
		foreach($sequence as $item)
		{
			if($item['type'] === 'zero')
			{
				continue;
			}
			if($item['type'] === 'set')
			{
				if($varying && $item['reach'] === null)
				{
					return [true, true];
				}
				
				continue;
			}
			$inside = false;
			foreach($item['branches'] as $branch)
			{
				[$found, $holds] = self::varied($branch, $varying || $item['min'] !== $item['max']);
				if($found)
				{
					return [true, true];
				}
				$inside = $inside || $holds;
			}
			$varying = $varying || $inside || $item['min'] !== $item['max'];
		}
		
		return [false, $varying];
	}
	
	/**
	 * shape() over a parsed alternation, the groups inside it included
	 *
	 * @param list<list<array>> $branches
	 */
	protected static function shapeOf(
		array $branches,
	): ?string
	{
		if(self::repeats($branches))
		{
			return 'two branches that can read the same text (`(?:a|a)`, `(?:ab|a[bc])`) are tried at every way into them — drop the one the other covers';
		}
		foreach($branches as $sequence)
		{
			foreach($sequence as $item)
			{
				if($item['type'] === 'zero')
				{
					continue;
				}
				if($item['type'] === 'group' && array_filter($item['branches']) === [])
				{
					return 'an empty group (`()`, `(?:)`) matches nothing — drop it';
				}
				if($item['max'] === 0)
				{
					return 'a `{0}` count matches nothing — drop the item it counts';
				}
				if($item['type'] !== 'group')
				{
					continue;
				}
				// its skip is then plain to see: the cost model weighs every way past an optional item
				if($item['min'] > 0 && self::matchesNothing($item['branches']))
				{
					return 'a group that can match nothing (`(a|)`, `(a?)`) must be optional itself — write `(a)?`';
				}
				if($item['reach'] !== null && $item['reach'] >= self::LARGE_COUNT && $item['min'] !== $item['reach'])
				{
					return 'a group repeated up to ' . self::LARGE_COUNT . ' times or more (`(?:ab){0,100}`) is tried again at every repetition by PCRE — repeat a class, or count to ' . (self::LARGE_COUNT - 1) . ' at most';
				}
				if(($item['max'] === null || $item['max'] > 1) && self::atomsOf($item['branches']) > self::REPEATED_GROUP_ATOMS_MAX)
				{
					return 'a repeated group (`(…){n}`, `(…)+`) of more than ' . self::REPEATED_GROUP_ATOMS_MAX . ' atoms reads them all again at every repetition — repeat a class, or write the atoms out';
				}
				$inner = self::shapeOf($item['branches']);
				if($inner !== null)
				{
					return $inner;
				}
			}
		}
		
		return null;
	}
	
	/**
	 * Whether two branches of an alternation can read the same text
	 * (texts()): each is a way into what follows, so `(?:,|,|,)` makes every
	 * way that reaches it three. Branches with a count or a group inside are
	 * left to the cost model
	 *
	 * @param list<list<array>> $branches
	 */
	protected static function repeats(
		array $branches,
	): bool
	{
		$texts = array_values(array_filter(array_map(self::texts(...), $branches), static fn(?array $text): bool => $text !== null));
		foreach($texts as $i => $text)
		{
			foreach(array_slice($texts, $i + 1) as $other)
			{
				if(self::alike($text, $other))
				{
					return true;
				}
			}
		}
		
		return false;
	}
	
	/**
	 * Whether a branch of a group matches the empty string with no anchor
	 * in it: every item optional, `\b` or a group that does. A branch
	 * holding `^` or `$` (`(?:^|/)`, `(?:[:/]|$)`) only matches where the
	 * subject starts or ends, which the drafts use and the cost model weighs
	 *
	 * @param list<list<array>> $branches
	 */
	protected static function matchesNothing(
		array $branches,
	): bool
	{
		foreach($branches as $sequence)
		{
			$nothing = true;
			foreach($sequence as $item)
			{
				// an anchor, or an item that must read a byte, keeps the branch from matching nothing anywhere
				$holds = $item['type'] === 'zero'
					? $item['anchor'] !== ''
					: $item['min'] > 0 && ($item['type'] !== 'group' || self::matchesNothing($item['branches']) === false);
				if($holds)
				{
					$nothing = false;
					
					break;
				}
			}
			if($nothing)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * The atoms of a group's widest branch: an item its count's own max, 1
	 * when it has none or no count, a group inside its own widest branch, a
	 * zero-width item none
	 *
	 * @param list<list<array>> $branches
	 */
	protected static function atomsOf(
		array $branches,
	): int
	{
		$widest = 0;
		foreach($branches as $sequence)
		{
			$atoms = 0;
			foreach($sequence as $item)
			{
				// a count past the saturation stops there, so the product stays an integer
				$count = min(max(1, $item['reach'] ?? 1), self::COST_SATURATION);
				$atoms = min($atoms + match($item['type'])
				{
					'zero' => 0,
					'group' => self::atomsOf($item['branches']) * $count,
					default => $count,
				}, self::COST_SATURATION);
			}
			$widest = max($widest, $atoms);
		}
		
		return $widest;
	}
	
	/**
	 * The index of the `]` closing the class opened at $i, honouring a
	 * leading `]` or `^]` — the last index when the class never closes
	 */
	protected static function classEnd(
		string $bare,
		int $i,
	): int
	{
		$n = strlen($bare);
		$j = $i + 1;
		if($j < $n && $bare[$j] === '^')
		{
			$j++;
		}
		if($j < $n && $bare[$j] === ']')
		{
			$j++;
		}
		while($j < $n && $bare[$j] !== ']')
		{
			$j++;
		}
		
		return $j;
	}
	
	/**
	 * Two unbounded quantifiers (`*`, `+`, `{n,}`, or a count of LARGE_COUNT
	 * and more) that can match the same byte back to back — adjacent
	 * (`\w+\w+`, `.*.*`, `\d+\w*`), with only optional or zero-width parts
	 * between them (`\s*\/?\s*`, `\w+\b\w+`), or with a required part between
	 * them that the first can swallow too (`.*a.*`). Each is a second way to
	 * split the same run, and an unanchored exec in V8 pays for it
	 * cubically on a near-miss (`\w+\w+=` over a few KiB of word bytes).
	 * Disjoint neighbours (`\d+[a-z]+`, `[a-z]+=\d+`) cost nothing extra.
	 *
	 * Small counts chain the same way and multiply: the choices of the
	 * overlapping ones in a row (`\w{1,8}\w{1,8}` is 8 × 8) may not pass
	 * BOUNDED_CHOICES_MAX, or forty `\w{1,15}` in 600 bytes would be the
	 * same hang without a single large count; and the counts' own choices
	 * in such a run, an alternation's branches and an unbounded item aside,
	 * may not pass COUNT_CHOICES_MAX. One start's cost (cost()) is asked
	 * only where these found nothing, so each keeps its own reason.
	 *
	 * Conservative: a set the parser cannot read exactly is every byte, a
	 * repeated group is the union of everything inside it, `ci` folds the
	 * letters. A pattern the parser cannot follow at all answers null, never
	 * "no conflict": checkRegex() lets the compile check name a broken one
	 * and refuses one that compiles. '' is no conflict, else the first one
	 * met (CONFLICT_OVERLAP, CONFLICT_COUNTS)
	 */
	protected static function hasOverlappingQuantifiers(
		string $value,
		bool $ci,
	): ?string
	{
		$tree = self::tree($value, $ci);
		if($tree === null)
		{
			return null;
		}
		
		// the conflicts ask nothing of what an alternation fans out (fanned()), only the cost does
		$seen = ['conflict' => '', 'cost' => 1, 'total' => 1, 'unbounded' => self::UNBOUNDED_REACH, 'fanned' => false];
		self::$stepsLeft = self::STEPS_MAX;
		try
		{
			self::walkAlternation($tree, self::emptyChain(), $seen);
		}
		catch(OverflowException)
		{
			return self::CONFLICT_STEPS;
		}
		finally
		{
			self::$overlapSteps = self::STEPS_MAX - self::$stepsLeft;
			self::$stepsLeft = null;
		}
		
		return $seen['conflict'];
	}
	
	/**
	 * A pattern's parse once per case and pattern, kept for the walks that
	 * follow it: null for the empty pattern or one the parser cannot follow
	 * to its end
	 *
	 * @return list<list<array>>|null
	 */
	protected static function tree(
		string $value,
		bool $ci,
	): ?array
	{
		$name = ($ci ? 'i:' : ':') . $value;
		if(array_key_exists($name, self::$trees) === false)
		{
			if(count(self::$trees) >= self::TREES_KEPT)
			{
				self::$trees = [];
			}
			$at = 0;
			$tree = $value === '' ? null : self::parseAlternation($value, $at, $ci);
			self::$trees[$name] = $tree === null || $at !== strlen($value) ? null : $tree;
		}
		
		return self::$trees[$name];
	}
	
	/** $count steps of the walk under way, none while no walk runs: past STEPS_MAX the walk stops (OverflowException) */
	protected static function step(
		int $count = 1,
	): void
	{
		if(self::$stepsLeft !== null)
		{
			self::$stepsLeft-= $count;
			if(self::$stepsLeft < 0)
			{
				throw new OverflowException('the gate walk ran past ' . self::STEPS_MAX . ' steps');
			}
		}
	}
	
	/** the items after $index in $sequence, then $after: what a count's backtrack tests (weight()), a step for every four */
	protected static function follows(
		array $sequence,
		int $index,
		array $after,
	): array
	{
		$follows = [...array_slice($sequence, $index + 1), ...$after];
		// a copy of each, a quarter of what an item weighs to the walk
		self::step(intdiv(count($follows) + 3, 4));
		
		return $follows;
	}
	
	/**
	 * What a near-miss costs a byte of the subject: the most one start of a
	 * pattern can be made to read, the runs it reads one after another added
	 * up (`\w{0,15}-` sixty times: 961). A run is items that can match the
	 * same byte (the overlap walk's run), and costs the product of what each
	 * reads — a count its max, one more when it may read nothing (`?` 2,
	 * `{0,200}` 201, `{1,8}` 8, an exact `{32}` 32), an unbounded one
	 * $unbounded, a group run once its inside walked, a repeated group its
	 * count times its widest branch's atoms — times the row the run's ways
	 * read after it (row()): its single atoms, and every optional byte or
	 * group they pass over. A count's reach is weighed (weight()): a class
	 * reads slower than a shorthand, and each step of its backtrack tests
	 * what follows it. Past a byte the run cannot swallow only the ways that
	 * stood at one position go on (`\w{1,4}\w{1,4}-` leaves four); an
	 * optional count the run cannot swallow adds its ways for the way at the
	 * run's end, every way there comparing it (`a{0,15}b{0,15}…z{0,15}!`
	 * 5291). An alternation pays what every branch adds (walkAlternation()),
	 * its ways out those of the branches that can match from one start
	 * (fanned()). A count right behind a required, exactly counted byte set
	 * it cannot match (`\.`, `=`) takes its run times SEPARATED_WAYS, or its
	 * own reach where that is more. Conservative: two exact counts in a row
	 * multiply (`\w{40}\w{40}` 1600) though they only add.
	 *
	 * Two credits, both sound on a subject an attacker writes: a top-level
	 * branch anchored at `^` starts once (ANCHORED_BYTES), so it costs its
	 * one start over a KiB; a branch that must open with a literal prefix
	 * (`src=`, `(?:href|src)=`) starts past it at most once every period()
	 * bytes, every other start failing inside it, so it costs its start over
	 * the period plus the prefix's atoms (rule 109: 2818 a start, 716 a
	 * byte). The branches neither applies to are walked together and added.
	 * Null for a pattern the parser cannot follow
	 */
	public static function cost(
		string $value,
		bool $ci = true,
		int $unbounded = self::UNBOUNDED_REACH,
	): ?int
	{
		$tree = self::tree($value, $ci);
		if($tree === null)
		{
			return null;
		}
		// one budget of steps for every walk below: past it the pattern is weighed as one the parser cannot follow
		self::$stepsLeft = self::STEPS_MAX;
		try
		{
			// the branches no credit applies to, walked as one alternation: what those that start on one byte add adds up
			$plain = [];
			$total = 0;
			foreach($tree as $sequence)
			{
				if(($sequence[0]['type'] ?? '') === 'zero' && $sequence[0]['anchor'] === '^')
				{
					$cost = self::walked([$sequence], self::ANCHORED_BYTES);
					$total+= $cost >= self::COST_SATURATION ? self::COST_SATURATION : intdiv($cost + self::ANCHORED_BYTES - 1, self::ANCHORED_BYTES);
					
					continue;
				}
				// weighed as the budgets weigh it, an unbounded quantifier reads to the subject's end from every start past the prefix
				[$period, $width] = $unbounded >= self::RUN_COST_MAX && self::holdsUnbounded($sequence) ? [1, 0] : self::period($sequence);
				if($period > 1)
				{
					$cost = self::walked([$sequence], $unbounded);
					$total+= $cost >= self::COST_SATURATION ? self::COST_SATURATION : min($cost, intdiv($cost + $period - 1, $period) + $width);
					
					continue;
				}
				$plain[] = $sequence;
			}
			
			return min($total + ($plain === [] ? 0 : self::walked($plain, $unbounded)), self::COST_SATURATION);
		}
		catch(OverflowException)
		{
			return null;
		}
		finally
		{
			self::$costSteps+= self::STEPS_MAX - self::$stepsLeft;
			self::$stepsLeft = null;
		}
	}
	
	/**
	 * What one start of an alternation reads, the runs one after another
	 * added up, an unbounded quantifier weighing $unbounded (cost())
	 *
	 * @param list<list<array>> $branches
	 */
	protected static function walked(
		array $branches,
		int $unbounded,
	): int
	{
		$seen = ['conflict' => '', 'cost' => 1, 'total' => 1, 'unbounded' => $unbounded, 'fanned' => true];
		self::walkAlternation($branches, self::emptyChain(), $seen);
		
		return $seen['total'];
	}
	
	/**
	 * How far apart two starts of a branch that pass its required literal
	 * prefix must be, and the most atoms of it a start compares, as
	 * [period, width]. The prefix is the branch's opening atoms, a byte set
	 * each (`\b` reads none): one text per way an optional atom or a group of
	 * literal branches (texts()) makes, cut at PREFIX_ATOMS_MAX atoms and
	 * PREFIX_TEXTS_MAX texts. Two starts d bytes apart both pass only where a
	 * text shifted by d agrees with one at every byte they share, `ci`
	 * folding the sets: `src=` never does (4), `aa` does at 1. [1, 0] for a
	 * branch that may open with no atom
	 *
	 * @param list<array> $sequence
	 * @return array{int, int}
	 */
	protected static function period(
		array $sequence,
	): array
	{
		$texts = [[]];
		foreach($sequence as $item)
		{
			if($item['type'] === 'zero')
			{
				// an anchor ends the prefix
				if($item['anchor'] !== '')
				{
					break;
				}
				
				continue;
			}
			$ways = match(true)
			{
				$item['type'] === 'set' && $item['max'] === 1 => $item['min'] === 0 ? [[], [$item['set']]] : [[$item['set']]],
				$item['type'] === 'group' && $item['min'] === 1 && $item['max'] === 1 => self::branchTexts($item['branches']),
				default => null,
			};
			if($ways === null || count($texts) * count($ways) > self::PREFIX_TEXTS_MAX)
			{
				break;
			}
			$longer = [];
			foreach($texts as $text)
			{
				foreach($ways as $way)
				{
					$longer[] = array_slice([...$text, ...$way], 0, self::PREFIX_ATOMS_MAX);
				}
			}
			$texts = $longer;
		}
		$lengths = array_map(count(...), $texts);
		$period = min($lengths);
		foreach($texts as $text)
		{
			foreach($texts as $other)
			{
				// the nearest $other can start behind $text with both passing; past $text's end it always can
				for($shift = 1; $shift < $period && $shift < count($text); $shift++)
				{
					self::step();
					if(self::shifted($text, $other, $shift))
					{
						$period = $shift;
						
						break;
					}
				}
			}
		}
		
		return $period === 0 ? [1, 0] : [$period, max($lengths)];
	}
	
	/**
	 * Every text the branches of a group of literal branches can read
	 * (texts()); null when one branch is no such branch
	 *
	 * @param list<list<array>> $branches
	 * @return list<list<string>>|null
	 */
	protected static function branchTexts(
		array $branches,
	): ?array
	{
		$all = [];
		foreach($branches as $sequence)
		{
			$texts = self::texts($sequence);
			if($texts === null)
			{
				return null;
			}
			$all = [...$all, ...$texts];
		}
		
		return $all;
	}
	
	/**
	 * Whether $other can be read $shift bytes after $text begins: every byte
	 * set of it that overlaps $text shares a byte with $text's there
	 *
	 * @param list<string> $text
	 * @param list<string> $other
	 */
	protected static function shifted(
		array $text,
		array $other,
		int $shift,
	): bool
	{
		for($at = 0; $at + $shift < count($text) && $at < count($other); $at++)
		{
			if(self::intersects($text[$at + $shift], $other[$at]) === false)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * Whether PCRE's JIT runs a pattern without its early exit from a
	 * failed start, so a quantifier reads to the end of its run from every
	 * start: a group repeated without a bound (`(?:ab)+`; `(?:aaa)*y` over
	 * 64 KiB of `a`: 1.1 s, past that its stack gives out) or a count of two
	 * or more without a max (`[a-f0-9]{3,}!` over 64 KiB: 0.9 s). A kernel
	 * reads such a pattern as without the JIT (Kernel::weighs()). False for a
	 * pattern the parser cannot follow
	 */
	public static function loops(
		string $value,
		bool $ci = true,
	): bool
	{
		$tree = self::tree($value, $ci);
		
		return $tree !== null && self::loopsIn($tree);
	}
	
	/**
	 * loops() over a parsed alternation, the groups inside it included
	 *
	 * @param list<list<array>> $branches
	 */
	protected static function loopsIn(
		array $branches,
	): bool
	{
		foreach($branches as $sequence)
		{
			foreach($sequence as $item)
			{
				$unbounded = $item['type'] !== 'zero' && $item['reach'] === null;
				if($unbounded && ($item['type'] === 'group' || $item['min'] >= 2))
				{
					return true;
				}
				if($item['type'] === 'group' && self::loopsIn($item['branches']))
				{
					return true;
				}
			}
		}
		
		return false;
	}
	
	/**
	 * The atoms one attempt of a pattern without a quantifier reads at one
	 * start: an escape, a class or a byte is one, a zero-width assertion
	 * none, a group its widest branch. Null for a pattern with any quantifier
	 * — `* + ?` or a count, `{n}` too, which multiplies what one start reads
	 * (`\w{2000}`) — and for one the parser cannot follow. Such a pattern
	 * runs in a line on every engine, each start costing its atoms
	 */
	public static function width(
		string $value,
		bool $ci = true,
	): ?int
	{
		$tree = self::tree($value, $ci);
		
		return $tree === null ? null : self::widthOf($tree);
	}
	
	/**
	 * The bytes a match of a pattern can start on, where they are
	 * FIRST_BYTES_MAX at most (a few letters and their case, a byte or
	 * two): only there does a start read past its first atom, so a
	 * subject's starts are counted by its occurrences of them
	 * (Kernel::widthWeighted(), Kernel::linearWeighted()) — PCRE and V8
	 * scan for them alike. Null where it starts on more, can start on
	 * nothing (an empty branch), or the parser cannot follow it
	 */
	public static function firstBytes(
		string $value,
		bool $ci = true,
	): ?string
	{
		$tree = self::tree($value, $ci);
		if($tree === null)
		{
			return null;
		}
		$first = str_repeat("\0", 256);
		foreach($tree as $sequence)
		{
			$first |= self::startsOf($sequence);
		}
		$bytes = '';
		for($byte = 0; $byte < 256; $byte++)
		{
			if($first[$byte] === "\1")
			{
				$bytes.= chr($byte);
				if(strlen($bytes) > self::FIRST_BYTES_MAX)
				{
					return null;
				}
			}
		}
		
		return $bytes;
	}
	
	/**
	 * Byte sets every match of a pattern holds a byte of: a subject without
	 * a byte of one of them cannot match, which a scan tells
	 * (Kernel::regexFind()). An item a branch cannot skip holds its set (a
	 * group its whole set and what its branches hold); several branches hold
	 * the union of the smallest set each holds. Kept: sets of
	 * NEEDS_BYTES_MAX ASCII bytes at most, NEEDS_MAX of them, those without
	 * a letter or digit first (honest text lacks them more often), then the
	 * smallest. Empty where a match may hold no byte, or the parser cannot
	 * follow the pattern
	 *
	 * @return list<string>
	 */
	public static function needs(
		string $value,
		bool $ci = true,
	): array
	{
		$tree = self::tree($value, $ci);
		if($tree === null)
		{
			return [];
		}
		$kept = [];
		foreach(self::needsOf($tree) as $set)
		{
			$bytes = self::bytesOf($set);
			// past ASCII the engines need not fold case alike, and a record keeps the sets as JSON
			if($bytes !== '' && strlen($bytes) <= self::NEEDS_BYTES_MAX && preg_match('~[\x80-\xff]~', $bytes) === 0)
			{
				$kept[$bytes] = [preg_match('~[A-Za-z0-9]~', $bytes), strlen($bytes), $bytes];
			}
		}
		usort($kept, static fn(array $a, array $b): int => [$a[0], $a[1]] <=> [$b[0], $b[1]] ?: strcmp($a[2], $b[2]));
		
		return array_slice(array_column($kept, 2), 0, self::NEEDS_MAX);
	}
	
	/**
	 * needs() over a parsed alternation, as sets: a single branch's every
	 * one, several branches' the union of each one's smallest; none once a
	 * branch holds none
	 *
	 * @param list<list<array>> $branches
	 * @return list<string>
	 */
	protected static function needsOf(
		array $branches,
	): array
	{
		$union = null;
		foreach($branches as $sequence)
		{
			$held = [];
			foreach($sequence as $item)
			{
				if($item['type'] === 'zero' || $item['nullable'])
				{
					continue;
				}
				$held[] = $item['set'];
				if($item['type'] === 'group')
				{
					array_push($held, ...self::needsOf($item['branches']));
				}
			}
			if(count($branches) === 1 || $held === [])
			{
				return $held;
			}
			// the smallest, the first of equals
			usort($held, static fn(string $a, string $b): int => substr_count($a, "\1") <=> substr_count($b, "\1"));
			$union = $union === null ? $held[0] : $union | $held[0];
		}
		
		return $union === null ? [] : [$union];
	}
	
	/**
	 * Byte runs every match of a pattern holds whole, one a branch: items
	 * that each read one ASCII byte (a letter's other case beside it, under
	 * `ci` or in a class), each an exact count, with nothing but zero-width
	 * assertions between them — a branch's longest, LITERAL_MAX bytes at
	 * most, lowercase. A subject that holds none of them, ASCII case folded,
	 * cannot match, which a search tells (Kernel::regexFind()): a page of
	 * `<p>` under `<script[^>]*>`, which holds a byte of every set needs()
	 * names. Empty where a branch holds no run of two bytes, past
	 * LITERALS_MAX branches, or where the parser cannot follow the pattern
	 *
	 * @return list<string>
	 */
	public static function literals(
		string $value,
		bool $ci = true,
	): array
	{
		$tree = self::tree($value, $ci);
		if($tree === null || count($tree) > self::LITERALS_MAX)
		{
			return [];
		}
		$literals = [];
		foreach($tree as $sequence)
		{
			$longest = '';
			$run = '';
			foreach($sequence as $item)
			{
				// a zero-width assertion reads no byte: the bytes either side of it stay adjacent
				if($item['type'] === 'zero')
				{
					continue;
				}
				// a group or a count that varies ends the run: what follows need not stand right behind it
				$byte = $item['type'] === 'set' && $item['min'] === $item['max'] ? self::literalOf($item['set']) : null;
				if($byte === null)
				{
					$run = '';
					
					continue;
				}
				$run = substr($run . str_repeat($byte, min($item['min'], self::LITERAL_MAX)), 0, self::LITERAL_MAX);
				if(strlen($run) > strlen($longest))
				{
					$longest = $run;
				}
			}
			if(strlen($longest) < 2)
			{
				return [];
			}
			$literals[$longest] = $longest;
		}
		
		return array_values($literals);
	}
	
	/**
	 * The one ASCII byte a set reads, lowercase: a byte alone, or a letter
	 * in both cases. Null for any other set — past ASCII the engines need
	 * not fold case alike
	 */
	protected static function literalOf(
		string $set,
	): ?string
	{
		$bytes = self::bytesOf($set);
		$first = ord($bytes[0] ?? "\x80");
		$capital = $first >= 65 && $first <= 90;
		if(strlen($bytes) === 1 && $first < 128)
		{
			return chr($capital ? $first | 32 : $first);
		}
		if(strlen($bytes) === 2 && $capital && ord($bytes[1]) === ($first | 32))
		{
			return chr($first | 32);
		}
		
		return null;
	}
	
	/** the bytes a set holds, in order, cut one past NEEDS_BYTES_MAX */
	protected static function bytesOf(
		string $set,
	): string
	{
		$bytes = '';
		for($at = strpos($set, "\1"); $at !== false && strlen($bytes) <= self::NEEDS_BYTES_MAX; $at = strpos($set, "\1", $at + 1))
		{
			$bytes.= chr($at);
		}
		
		return $bytes;
	}
	
	/**
	 * width() over a parsed alternation: its widest branch, null once an item is quantified; $every, the atoms of all its
	 * branches added (tried())
	 *
	 * @param list<list<array>> $branches
	 */
	protected static function widthOf(
		array $branches,
		bool $every = false,
	): ?int
	{
		$widest = 0;
		foreach($branches as $sequence)
		{
			$width = 0;
			foreach($sequence as $item)
			{
				if($item['type'] === 'zero')
				{
					continue;
				}
				if($item['min'] !== 1 || $item['max'] !== 1)
				{
					return null;
				}
				$inner = $item['type'] === 'group' ? self::widthOf($item['branches'], $every) : 1;
				if($inner === null)
				{
					return null;
				}
				$width+= $inner;
			}
			$widest = $every ? $widest + $width : max($widest, $width);
		}
		
		return $widest;
	}
	
	/**
	 * The atoms one start of a pattern without a quantifier may compare:
	 * every branch of every alternation, as a start tries each in turn (95
	 * branches `..X` compare 285 atoms where width() says 3). Null where
	 * width() is
	 */
	public static function tried(
		string $value,
		bool $ci = true,
	): ?int
	{
		$tree = self::tree($value, $ci);
		
		return $tree === null ? null : self::widthOf($tree, true);
	}
	
	/**
	 * The most bytes a match of a pattern reads where every branch opens
	 * with `^`: a kernel runs it from the subject's start alone (no `m`
	 * flag), so it reads nothing past them, and their one byte after (a
	 * `\b` there). Null where a branch does not open with `^`, holds an
	 * unbounded quantifier (`*`, `+`, `{n,}`) or a `$`, which reads the
	 * subject's end, or the parser cannot follow the pattern
	 */
	public static function reach(
		string $value,
		bool $ci = true,
	): ?int
	{
		$tree = self::tree($value, $ci);
		if($tree === null)
		{
			return null;
		}
		foreach($tree as $sequence)
		{
			if((($sequence[0]['type'] ?? '') === 'zero' && $sequence[0]['anchor'] === '^') === false)
			{
				return null;
			}
		}
		
		return self::reachOf($tree);
	}
	
	/**
	 * reach() over a parsed alternation: its farthest branch, each item its count's reach over what one round reads;
	 * null once one is unbounded or a `$`
	 *
	 * @param list<list<array>> $branches
	 */
	protected static function reachOf(
		array $branches,
	): ?int
	{
		$farthest = 0;
		foreach($branches as $sequence)
		{
			$reach = 0;
			foreach($sequence as $item)
			{
				if($item['type'] === 'zero')
				{
					if($item['anchor'] === '$')
					{
						return null;
					}
					continue;
				}
				$inner = $item['type'] === 'group' ? self::reachOf($item['branches']) : 1;
				if($item['reach'] === null || $inner === null)
				{
					return null;
				}
				$reach+= $item['reach'] * $inner;
			}
			$farthest = max($farthest, $reach);
		}
		
		return $farthest;
	}
	
	/**
	 * What flows along a sequence: `open`, every byte an unbounded
	 * quantifier still in reach could swallow; `chain`, the bytes of the
	 * small counts in the current overlapping run, and `choices`, the
	 * product of their choices; `countSet` and `counts`, the same run read
	 * for its counts' own choices alone; `costSet` and `cost`, the same run
	 * read for what one start of it reads (cost()), `spent`, what the runs
	 * it ended read, and `sep`, the bytes of the separator right before,
	 * null when none is. The row the cost run reads since its ways last
	 * changed (row()): `atoms`, its required single atoms, `first` the first
	 * one's bytes, `like` how many of them share a byte with it, `extra` the
	 * items every way passed over without a choice, and `base` the ways.
	 * `ways`, the ways the cost run's choices make, and `dup`, the most of
	 * them that can end at one position: past a byte the run cannot swallow
	 * only those go on, each reading all that follows; `start`, the cost the
	 * run had when it began, which it has read only once it grows past
	 *
	 * @return array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int}
	 */
	protected static function emptyChain(): array
	{
		return ['open' => str_repeat("\0", 256), 'chain' => str_repeat("\0", 256), 'choices' => 1, 'countSet' => str_repeat("\0", 256), 'counts' => 1,
			'costSet' => str_repeat("\0", 256), 'cost' => 1, 'spent' => 0, 'sep' => null, 'atoms' => 0, 'first' => null, 'like' => 0, 'extra' => 0, 'base' => 1, 'ways' => 1, 'dup' => 1, 'start' => 1];
	}
	
	/**
	 * Each branch from the same entry; the exit is the union of the
	 * branches' sets and the worst of their choices. $seen carries the
	 * first conflict met, the highest cost of one run (`cost`) and of the
	 * runs one after another (`total`), and what an unbounded item weighs.
	 * A start tries every branch, so what the branches that can start on the
	 * same byte add to the entry's cost adds up (`\w{1000}!|\w{1000}#` 1999),
	 * and so do their ways out; branches that cannot (`\.\./|%2e%2e`) never
	 * both go past their first byte at one position. A row (row()) goes on
	 * past the alternation where any branch ends on one, read by the ways
	 * out of all of them: `(?:a|b)` or `(?:a|-)` 250 times behind
	 * `\w{0,1023}` is a row of 250. $after, the items that follow the
	 * alternation, for what a count's backtrack tests (weight())
	 *
	 * @param list<list<array>> $branches
	 * @param array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int} $state
	 * @param array{conflict: string, cost: int, total: int, unbounded: int, fanned: bool} $seen
	 * @param list<array> $after
	 * @return array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int}
	 */
	protected static function walkAlternation(
		array $branches,
		array $state,
		array &$seen,
		array $after = [],
	): array
	{
		$out = self::emptyChain();
		[$peak, $peakTotal] = [$seen['cost'], $seen['total']];
		$entry = self::total($state);
		// by each byte a branch can start on: what the branches add to the entry's cost and to its total
		$grown = array_fill(0, 256, 0);
		$grownTotal = array_fill(0, 256, 0);
		// per branch its first bytes, the texts it can read, its ways out, the ways a row after it is read by, the ways its
		// runs make and the most of them it leaves at one position
		$exits = [];
		// what every branch's runs ended read, and whether each left its ways where its last run began
		[$spent, $fresh] = [null, true];
		foreach($branches as $sequence)
		{
			self::step(self::STEP_BRANCH);
			// each branch's own highest cost and total, counted from the entry's
			[$seen['cost'], $seen['total']] = [$state['cost'], $entry];
			$exit = self::walkSequence($sequence, $state, $seen, $after);
			$first = self::firstOf($sequence);
			$rowed = $exit['atoms'] + $exit['extra'] > 0;
			$spent = min($spent ?? $exit['spent'], $exit['spent']);
			$fresh = $fresh && $exit['cost'] === $exit['start'];
			for($byte = 0; $byte < 256; $byte++)
			{
				if($first[$byte] === "\1")
				{
					$grown[$byte]+= $seen['cost'] - $state['cost'];
					$grownTotal[$byte]+= $seen['total'] - $entry;
				}
			}
			$exits[] = [$first, $seen['fanned'] ? self::texts($sequence) : null, $exit['cost'], $rowed ? $exit['base'] : $exit['cost'], $exit['ways'], $exit['dup']];
			$out['open'] |= $exit['open'];
			$out['chain'] |= $exit['chain'];
			$out['choices'] = max($out['choices'], $exit['choices']);
			$out['countSet'] |= $exit['countSet'];
			$out['counts'] = max($out['counts'], $exit['counts']);
			$out['costSet'] |= $exit['costSet'];
			// a separator holds only where every way ends on it: one branch
			$out['sep'] = count($branches) === 1 ? $exit['sep'] : null;
			if($rowed)
			{
				[$out['atoms'], $out['like'], $out['extra']] = [max($out['atoms'], $exit['atoms']), max($out['like'], $exit['like']), max($out['extra'], $exit['extra'])];
				$out['first'] = self::union($out['first'], $exit['first']);
			}
		}
		$seen['cost'] = max($peak, min($state['cost'] + max($grown), self::COST_SATURATION));
		$seen['total'] = max($peakTotal, min($entry + max($grownTotal), self::COST_SATURATION));
		[$out['cost'], $bases, $paths, $out['dup']] = $seen['fanned'] ? self::fanned($exits) : [1, 1, 1, 1];
		// what the branches read stays spent, but for the ways out that go on reading, and never less than every branch ended
		$out['start'] = $fresh ? $out['cost'] : 1;
		$out['spent'] = min(max($spent, $entry + max($grownTotal) - ($out['cost'] > $out['start'] ? $out['cost'] : 0)), self::COST_SATURATION);
		$out['base'] = $out['atoms'] + $out['extra'] > 0 ? $bases : 1;
		$out['ways'] = $paths;
		
		return $out;
	}
	
	/**
	 * What an alternation's branches hand on, as [its ways out, the ways a
	 * row after it is read by, the ways its runs make, the most of them at
	 * one position]: a branch's own and those of every branch that can
	 * match from the same start — for the ways the same text (`,|,` twice as
	 * many), else a text the one begins the other with (`aa|aaa`). Branches
	 * of single atoms read only their texts, so `action|asyncsrc` never
	 * both match at one start; any other branch goes with every branch that
	 * starts on a byte it starts on
	 *
	 * @param list<array{string, ?list<list<string>>, int, int, int, int}> $exits
	 * @return array{int, int, int, int}
	 */
	protected static function fanned(
		array $exits,
	): array
	{
		$most = [1, 1, 1, 1];
		foreach($exits as [$first, $texts])
		{
			$sums = [0, 0, 0, 0];
			foreach($exits as [$otherFirst, $otherTexts, $cost, $base, $ways, $dup])
			{
				self::step();
				if(self::intersects($first, $otherFirst) === false)
				{
					continue;
				}
				$either = $texts === null || $otherTexts === null;
				if($either || self::alike($texts, $otherTexts, true))
				{
					$sums = [$sums[0] + $cost, $sums[1] + $base, $sums[2] + $ways, $sums[3]];
				}
				if($either || self::alike($texts, $otherTexts))
				{
					$sums[3]+= $dup;
				}
			}
			$most = array_map(static fn(int $a, int $b): int => max($a, min($b, self::COST_SATURATION)), $most, $sums);
		}
		
		return $most;
	}
	
	/**
	 * The texts a branch of single atoms can read, each a list of byte
	 * sets: one per way its optional atoms (`?`, at most three) are taken
	 * or skipped. Null for any other branch
	 *
	 * @param list<array> $sequence
	 * @return list<list<string>>|null
	 */
	protected static function texts(
		array $sequence,
	): ?array
	{
		$texts = [[]];
		foreach($sequence as $item)
		{
			self::step();
			if($item['type'] === 'zero')
			{
				continue;
			}
			if($item['type'] !== 'set' || $item['max'] !== 1 || count($texts) > 4)
			{
				return null;
			}
			$taken = array_map(static fn(array $text): array => [...$text, $item['set']], $texts);
			$texts = $item['min'] === 0 ? [...$texts, ...$taken] : $taken;
		}
		
		return $texts;
	}
	
	/**
	 * Whether two branches can read the same text: a text of each as long
	 * as the other whose sets share a byte at every place — or, with
	 * $begins, a text of one the other's begins with
	 *
	 * @param list<list<string>> $a
	 * @param list<list<string>> $b
	 */
	protected static function alike(
		array $a,
		array $b,
		bool $begins = false,
	): bool
	{
		foreach($a as $text)
		{
			foreach($b as $other)
			{
				self::step();
				if(count($text) !== count($other) && $begins === false)
				{
					continue;
				}
				[$shorter, $longer] = count($text) <= count($other) ? [$text, $other] : [$other, $text];
				$same = true;
				foreach($shorter as $at => $set)
				{
					$same = $same && self::intersects($set, $longer[$at]);
				}
				if($same)
				{
					return true;
				}
			}
		}
		
		return false;
	}
	
	/**
	 * The bytes a sequence can start on: its items' up to the first that
	 * cannot be skipped, every byte where all of them can (a group's whole
	 * set stands for its first bytes)
	 *
	 * @param list<array> $sequence
	 */
	protected static function firstOf(
		array $sequence,
	): string
	{
		$first = str_repeat("\0", 256);
		foreach($sequence as $item)
		{
			self::step();
			if($item['type'] === 'zero')
			{
				continue;
			}
			$first |= $item['set'];
			if($item['nullable'] === false)
			{
				return $first;
			}
		}
		
		return str_repeat("\1", 256);
	}
	
	/**
	 * The bytes a sequence can start on as firstBytes() names them:
	 * firstOf()'s, but a group's where one of its branches starts. A
	 * group's branch ($branch) that all of them can skip names only its
	 * items' bytes: what follows the group is its own sequence's to name
	 *
	 * @param list<array> $sequence
	 */
	protected static function startsOf(
		array $sequence,
		bool $branch = false,
	): string
	{
		$first = str_repeat("\0", 256);
		foreach($sequence as $item)
		{
			self::step();
			if($item['type'] === 'zero')
			{
				continue;
			}
			if($item['type'] === 'group')
			{
				foreach($item['branches'] as $each)
				{
					$first |= self::startsOf($each, true);
				}
			}
			else
			{
				$first |= $item['set'];
			}
			if($item['nullable'] === false)
			{
				return $first;
			}
		}
		
		return $branch ? $first : str_repeat("\1", 256);
	}
	
	/**
	 * An unbounded item meeting `open` is the conflict, and so is a run of
	 * overlapping small counts past BOUNDED_CHOICES_MAX, or its counts past
	 * COUNT_CHOICES_MAX. An optional or zero-width item leaves the runs
	 * open; a required item ends a run only when that run cannot swallow
	 * the item's bytes. $after, the items that follow the sequence
	 *
	 * @param list<array> $sequence
	 * @param array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int} $state
	 * @param array{conflict: string, cost: int, total: int, unbounded: int, fanned: bool} $seen
	 * @param list<array> $after
	 * @return array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int}
	 */
	protected static function walkSequence(
		array $sequence,
		array $state,
		array &$seen,
		array $after = [],
	): array
	{
		foreach($sequence as $index => $item)
		{
			if($item['type'] === 'zero')
			{
				continue;
			}
			self::step(self::STEP_ITEM);
			
			// a group that runs once (or not at all) is followed inside
			if($item['type'] === 'group' && $item['max'] !== null && $item['max'] <= 1)
			{
				$inner = self::walkAlternation($item['branches'], $state, $seen, self::follows($sequence, $index, $after));
				if($item['min'] === 0 || $item['nullable'])
				{
					$inner = self::skipped($inner, $state, $item['min'] === 0, $seen);
				}
				// and is a choice itself: one way per branch, one more when it may
				// be skipped — forty `(?:x)?` before a `y` are 2^40 ways on a near-miss;
				// to the counts' run only the skip is a choice, and the cost's ways out are the walk's above
				$ways = count($item['branches']) + ($item['min'] === 0 ? 1 : 0);
				if($ways > 1)
				{
					// the group's own work is its alternation's peak; the ways out only weigh with what follows,
					// as `%2f|%5c` both start on `%` but never both end
					[$peak, $total] = [$seen['cost'], $seen['total']];
					$inner = self::counted($inner, $item['set'], $ways, $item['min'] === 0 ? 2 : 1, $item['min'] > 0 && $item['nullable'] === false, $seen);
					[$seen['cost'], $seen['total']] = [$peak, $total];
				}
				$state = $inner;
				
				continue;
			}
			
			$set = $item['set'];
			$required = $item['min'] > 0 && $item['nullable'] === false;
			$overlapsOpen = self::intersects($state['open'], $set);
			
			if($item['max'] === null)
			{
				if($overlapsOpen)
				{
					$seen['conflict'] = $seen['conflict'] === '' ? self::CONFLICT_OVERLAP : $seen['conflict'];
				}
				// an optional one keeps the earlier runs in reach; a required one is the only run left
				$state['open'] = $item['min'] === 0 ? $state['open'] | $set : $set;
			}
			elseif($required && $overlapsOpen === false)
			{
				// a required byte the open run cannot swallow ends it
				$state['open'] = str_repeat("\0", 256);
			}
			
			// an unbounded one weighs LARGE_COUNT in the run, so `\w{1,15}\w{1,15}\w+`
			// (225 × 16) is a conflict while `\w+\d{0,3}` (16 × 4) is not — the two
			// unbounded ones meeting each other are `open`'s business — and nothing
			// among the counts' own choices
			$choices = $item['max'] === null ? 1 : $item['max'] - $item['min'] + 1;
			// what one start reads through it: a count its max, a repeated group that many times its widest branch's
			// atoms, one more when it may read nothing; an unbounded one what $seen weighs it
			$width = $item['type'] === 'group' ? max(1, self::atomsOf($item['branches'])) : 1;
			$reach = $item['reach'] === null
				? $seen['unbounded']
				: min(min($item['reach'], self::COST_SATURATION) * $width + ($item['min'] === 0 ? 1 : 0), self::COST_SATURATION);
			// as one start pays it: its set, its laziness or what each step of its backtrack tests (weight()); a reach of two
			// (`?`, `{1,2}`) gives back one byte at most, which the count before it pays for
			$reach = $reach > 2 ? min(intdiv($reach * self::weight($item, self::follows($sequence, $index, $after)) + 7, 8), self::COST_SATURATION) : $reach;
			// right behind a separator it cannot match, a count only moves where its run goes on
			$separated = $state['sep'] !== null && self::intersects($state['sep'], $set) === false;
			// a required single atom the cost run can swallow is compared by every way of the run (row())
			$atom = $item['type'] === 'set' && $item['min'] === 1 && $item['reach'] === 1 && self::intersects($state['costSet'], $set);
			[$before, $ways] = [$state['cost'], $state['ways']];
			// with no run going on there is no row, and nothing to end
			$open = str_contains($state['costSet'], "\1");
			$ends = $required && $open && self::intersects($state['costSet'], $set) === false;
			$beside = $open && $required === false && $reach > 1 && self::intersects($state['costSet'], $set) === false;
			// the ways it makes: a count's choices, a large one's too; an unbounded one what $seen weighs it
			$spread = $item['reach'] === null ? $seen['unbounded'] : max(1, min($item['reach'], self::COST_SATURATION) - $item['min'] + 1);
			$state = self::counted($state, $set, $item['max'] === null ? self::LARGE_COUNT : $choices, $choices, $required, $seen, $reach, $separated, $spread);
			if($atom)
			{
				$state = self::row($state, $set, $seen);
			}
			elseif($open && $ends === false && $state['cost'] === $before)
			{
				// every way of the run compares it and goes on as it was: one more item of the row
				$state = self::row($state, null, $seen);
			}
			elseif($beside)
			{
				// an optional count beside the run adds ways where it ended, and every way there compared it:
				// `a{0,15}b{0,15}c{0,15}…` reads each count with every way the ones before it made
				$state['spent'] = min($state['spent'] + $ways, self::COST_SATURATION);
				$seen['total'] = max($seen['total'], self::total($state));
			}
			// a required byte set counted exactly (`\.`, `=`, `-{2}`) is the next count's separator
			$state['sep'] = $item['type'] === 'set' && $item['min'] >= 1 && $item['reach'] === $item['min'] ? $set : null;
		}
		
		return $state;
	}
	
	/**
	 * What one unit of a count's reach weighs, in eighths (WEIGHTS): the
	 * most of its own set's, its laziness's and what each step of its
	 * backtrack tests on the byte it gave back — the items that follow it
	 * ($after) up to the first that must read a byte, the costliest of them;
	 * each test's weight holds behind a class's count too. Where none of
	 * those items can start on a byte its set holds, it gives back nothing
	 * they could take and weighs its set alone. A count behind it is entered
	 * at every step, which a small one's few ways do not dwarf
	 * (`\w{0,255}[a-z]{1,2}x` 5 to 7 times the unit, `\w{1,4}\w{0,255}x`
	 * once). Behind an unbounded quantifier, whose run PCRE's JIT leaves
	 * early, a count weighs its ways alone, as UNBOUNDED_REACH allows four
	 * (`\w+\d{0,3}=`), and so does a byte (`.*\.phar` 1 ms a MiB)
	 *
	 * @param list<array> $after
	 */
	protected static function weight(
		array $item,
		array $after,
	): int
	{
		$tests = self::WEIGHTS['unit'];
		$first = str_repeat("\0", 256);
		foreach($after as $index => $next)
		{
			if($next['type'] === 'zero')
			{
				// `\b` and `$` fail at every step of a near-miss, whatever follows them
				$tests = max($tests, $next['anchor'] === '' ? self::WEIGHTS['boundary'] : self::WEIGHTS['end']);
				$first = str_repeat("\1", 256);
				
				break;
			}
			// the bytes it can start on: a group's are its branches' first ones
			$first |= $next['type'] === 'group' ? array_reduce($next['branches'], static fn(string $bytes, array $branch): string => $bytes | self::firstOf($branch), str_repeat("\0", 256)) : $next['set'];
			$tests = max($tests, match(true)
			{
				// each way into an alternation
				$next['type'] === 'group' && $next['max'] !== null && $next['max'] <= 1
					=> self::WEIGHTS['group'] + self::WEIGHTS['way'] * (count($next['branches']) + ($next['min'] === 0 ? 1 : 0)),
				// a small count it enters at every step; a large one, or one behind `+`, weighs its own reach
				$next['reach'] === null || $next['reach'] > 1
					=> $item['reach'] !== null && $next['reach'] !== null && $next['reach'] < self::LARGE_COUNT ? self::WEIGHTS['count'] : self::WEIGHTS['unit'],
				$next['min'] === 0 && $next['kind'] === 'byte' => self::WEIGHTS['optional'],
				// a byte the pattern ends on is only scanned for, matching it being a match
				$next['kind'] === 'byte' => $item['reach'] !== null && self::reads(array_slice($after, $index + 1))
					? self::shared(self::WEIGHTS['test'], self::rowLength($item['set'], array_slice($after, $index))) : self::WEIGHTS['unit'],
				default => self::WEIGHTS['test'],
			});
			if($next['nullable'] === false)
			{
				break;
			}
		}
		$own = match($item['kind'])
		{
			'class' => self::WEIGHTS['class'],
			'group' => self::WEIGHTS['repeat'],
			default => self::WEIGHTS['unit'],
		};
		$weight = self::intersects($item['set'], $first) ? max($own, $tests) : $own;
		
		return max($weight, $item['lazy'] ? self::WEIGHTS['lazy'] : 0);
	}
	
	/**
	 * The compares a row of single atoms at the head of $items costs a way of
	 * a count over $set, as row() counts them: the atoms the count holds, at
	 * most one more than those that share a byte with the first
	 *
	 * @param list<array> $items
	 */
	protected static function rowLength(
		string $set,
		array $items,
	): int
	{
		[$atoms, $like, $first] = [0, 0, null];
		foreach($items as $item)
		{
			if($item['type'] !== 'set' || $item['min'] !== 1 || $item['reach'] !== 1 || self::intersects($set, $item['set']) === false)
			{
				break;
			}
			$first ??= $item['set'];
			$atoms++;
			$like+= self::intersects($first, $item['set']) ? 1 : 0;
		}
		
		return max(1, min($atoms, $like + 1));
	}
	
	/** a weight shared over $compares, rounded up and never under the unit */
	protected static function shared(
		int $weight,
		int $compares,
	): int
	{
		return max(self::WEIGHTS['unit'], intdiv($weight + $compares - 1, $compares));
	}
	
	/**
	 * Whether items must still match something: a zero-width assertion, or
	 * an item that must read a byte
	 *
	 * @param list<array> $items
	 */
	protected static function reads(
		array $items,
	): bool
	{
		foreach($items as $item)
		{
			if($item['type'] === 'zero' || $item['nullable'] === false)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether a sequence holds an unbounded quantifier (`*`, `+`, `{n,}`), in
	 * a group inside it too
	 *
	 * @param list<array> $sequence
	 */
	protected static function holdsUnbounded(
		array $sequence,
	): bool
	{
		foreach($sequence as $item)
		{
			if($item['type'] === 'zero')
			{
				continue;
			}
			if($item['reach'] === null)
			{
				return true;
			}
			foreach($item['type'] === 'group' ? $item['branches'] : [] as $branch)
			{
				if(self::holdsUnbounded($branch))
				{
					return true;
				}
			}
		}
		
		return false;
	}
	
	/**
	 * Whether a backtracking engine (PCRE without its JIT or without its
	 * early exit, V8) runs a pattern in time linear in the subject: each
	 * byte is read by a few starts at most. Every branch must hold no
	 * unbounded quantifier (`*`, `+`, `{n,}`), open with `^` (one start),
	 * or keep its starts apart by how it opens (leanBranch()). `\w+x` is
	 * not lean: every start of a run of word bytes reads the run to its end
	 * (V8: 128 KiB in 20 s). `union\s+select` and `\bon\w+\s*=` are (V8:
	 * about 15 ms a MiB). False for a pattern the parser cannot follow
	 */
	public static function lean(
		string $value,
		bool $ci = true,
	): bool
	{
		$tree = self::tree($value, $ci);
		if($tree === null)
		{
			return false;
		}
		foreach($tree as $sequence)
		{
			if(self::leanBranch($sequence) === false)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * lean() for one branch. Its opening is the single bytes it must read
	 * before its first quantified item or group. Two openings keep a second
	 * start from reading what a first one's quantified items read, but at
	 * the few bytes no item quantifies: a byte of the opening that no
	 * quantified item or group can read (`union\s+select`: a start inside
	 * the run of `\s` would need its `u` there), or `\b` before a word byte
	 * where every quantified item or group reads word bytes alone or none
	 * (`\bon\w+\s*=`: a start is a word's first byte, and none lies inside
	 * a run of word bytes)
	 *
	 * @param list<array> $sequence
	 */
	protected static function leanBranch(
		array $sequence,
	): bool
	{
		if(self::holdsUnbounded($sequence) === false || (($sequence[0]['type'] ?? '') === 'zero' && $sequence[0]['anchor'] === '^'))
		{
			return true;
		}
		$opening = [];
		$word = false;
		$quantified = str_repeat("\0", 256);
		$sets = [];
		$opened = true;
		foreach($sequence as $item)
		{
			if($item['type'] === 'zero')
			{
				// `\b` before the first byte the branch reads: every start is at a word's edge
				$word = $word || ($sets === [] && ($item['word'] ?? false));
				
				continue;
			}
			$sets[] = $item['set'];
			$single = $item['type'] === 'set' && $item['min'] === 1 && $item['max'] === 1;
			$opened = $opened && $single;
			if($opened)
			{
				$opening[] = $item['set'];
			}
			elseif($single === false)
			{
				$quantified |= $item['set'];
			}
		}
		foreach($opening as $set)
		{
			if(self::intersects($set, $quantified) === false)
			{
				return true;
			}
		}
		if($word === false || $sets === [])
		{
			return false;
		}
		$wordBytes = self::parseEscapeSet('w');
		// the first byte a start reads is a word byte, so a start is a word's first byte
		if(str_contains($sets[0] & ($wordBytes ^ str_repeat("\1", 256)), "\1"))
		{
			return false;
		}
		foreach($sequence as $item)
		{
			$single = $item['type'] === 'set' && $item['min'] === 1 && $item['max'] === 1;
			if($item['type'] === 'zero' || $single)
			{
				continue;
			}
			// a quantified item reads word bytes alone or none: a word's first byte lies only where one of its runs begins
			$inside = $item['set'] & $wordBytes;
			if($inside !== $item['set'] && str_contains($inside, "\1"))
			{
				return false;
			}
		}
		
		return true;
	}
	
	/** a shorthand escape's byte set (parseEscape()), `w` for `\w` */
	protected static function parseEscapeSet(
		string $escape,
	): string
	{
		$at = 0;
		
		return self::parseEscape('\\' . $escape, $at);
	}
	
	/**
	 * The ways out of a group that may match nothing: the ones through it
	 * ($inner) and, past a group marked optional, the one that skips it
	 * ($state); a branch that matches nothing is already one of the ways
	 * through. Each set keeps both ways' bytes. Both ways read what follows:
	 * a row goes on, read by the ways of both, every one of which compared
	 * the group — one more item of it. What the two have read is the larger,
	 * and what the runs they ended read no less than either keeps
	 *
	 * @param array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int} $inner
	 * @param array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int} $state
	 * @param array{conflict: string, cost: int, total: int, unbounded: int, fanned: bool} $seen
	 * @return array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int}
	 */
	protected static function skipped(
		array $inner,
		array $state,
		bool $optional,
		array &$seen,
	): array
	{
		$through = $inner['atoms'] + $inner['extra'] > 0 ? $inner['base'] : $inner['cost'];
		$skip = $state['atoms'] + $state['extra'] > 0 ? $state['base'] : $state['cost'];
		$read = max(self::total($inner), self::total($state));
		$spent = min($inner['spent'], $state['spent']);
		$inner['open'] |= $state['open'];
		$inner['chain'] |= $state['chain'];
		$inner['choices'] = max($inner['choices'], $state['choices']);
		$inner['countSet'] |= $state['countSet'];
		$inner['counts'] = max($inner['counts'], $state['counts']);
		$inner['costSet'] |= $state['costSet'];
		// the way that skips it ends on no separator
		$inner['sep'] = null;
		if($optional === false)
		{
			$inner['cost'] = max($inner['cost'], $state['cost']);
			$inner['spent'] = max($inner['spent'], $state['spent']);
			[$inner['ways'], $inner['dup']] = [max($inner['ways'], $state['ways']), max($inner['dup'], $state['dup'])];
			$inner['start'] = min($inner['cost'], max($inner['start'], $state['start']));
			
			return $inner;
		}
		[$inner['ways'], $inner['dup']] = [min($inner['ways'] + $state['ways'], self::COST_SATURATION), min($inner['dup'] + $state['dup'], self::COST_SATURATION)];
		$inner['first'] = self::union($inner['first'], $state['first']);
		[$inner['atoms'], $inner['like'], $inner['extra']] = [max($inner['atoms'], $state['atoms']), max($inner['like'], $state['like']), max($inner['extra'], $state['extra']) + 1];
		[$inner['base'], $inner['spent'], $inner['start']] = [min($through + $skip, self::COST_SATURATION), $spent, 1];
		$inner = self::read($inner, $seen);
		$inner['spent'] = max($spent, $read - $inner['cost']);
		$seen['total'] = max($seen['total'], self::total($inner));
		
		return $inner;
	}
	
	/**
	 * The cost run after one more item of its row: a required single atom
	 * the run can swallow ($set), or an item every way of it compares and
	 * goes on past without a choice (null). Each way reads the row from
	 * where it ends, so 250 `\w` behind `\w{0,1023}` cost 1024 × 250, as
	 * `\w{250}` does (JIT 68 s a MiB). A position goes past the first atom
	 * only where its byte matches it, so the atoms count at most one more
	 * than those that share a byte with the first (`\.php` behind `[^/]+`
	 * counts 2, not 4); every other item counts one, an optional byte or
	 * group the run skips included. The row starts where the run's ways last
	 * changed, its ways then the cost (`base`)
	 *
	 * @param array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int} $state
	 * @param array{conflict: string, cost: int, total: int, unbounded: int, fanned: bool} $seen
	 * @return array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int}
	 */
	protected static function row(
		array $state,
		?string $set,
		array &$seen,
	): array
	{
		if($state['atoms'] + $state['extra'] === 0)
		{
			[$state['first'], $state['like'], $state['base']] = [null, 0, $state['cost']];
		}
		if($set === null)
		{
			$state['extra']++;
		}
		else
		{
			$state['first'] ??= $set;
			$state['atoms']++;
			$state['like']+= self::intersects($state['first'], $set) ? 1 : 0;
		}
		
		return self::read($state, $seen);
	}
	
	/**
	 * The cost run as its row has it: the row's ways times its atoms, at
	 * most one more than those like the first, and its other items
	 *
	 * @param array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int} $state
	 * @param array{conflict: string, cost: int, total: int, unbounded: int, fanned: bool} $seen
	 * @return array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int}
	 */
	protected static function read(
		array $state,
		array &$seen,
	): array
	{
		$state['cost'] = min($state['base'] * (min($state['atoms'], $state['like'] + 1) + $state['extra']), self::COST_SATURATION);
		$seen['cost'] = max($seen['cost'], $state['cost']);
		$seen['total'] = max($seen['total'], self::total($state));
		
		return $state;
	}
	
	/**
	 * The runs after one more item with $choices ways through it, $counts
	 * of them its counts' own, $reach what one start reads through it
	 * (run()); $separated, whether it stands right behind a separator its
	 * set cannot match, $spread the ways it makes. A required item the cost
	 * run cannot swallow ends it, what it read then spent; a row ends with
	 * the run or where its ways change
	 *
	 * @param array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int} $state
	 * @param array{conflict: string, cost: int, total: int, unbounded: int, fanned: bool} $seen
	 * @return array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int}
	 */
	protected static function counted(
		array $state,
		string $set,
		int $choices,
		int $counts,
		bool $required,
		array &$seen,
		int $reach = 1,
		bool $separated = false,
		int $spread = 1,
	): array
	{
		[$state['chain'], $state['choices']] = self::run($state['chain'], $state['choices'], $set, $choices, $required);
		[$state['countSet'], $state['counts']] = self::run($state['countSet'], $state['counts'], $set, $counts, $required);
		$cost = $state['cost'];
		$open = str_contains($state['costSet'], "\1");
		$overlaps = self::intersects($state['costSet'], $set);
		$ends = $required && $open && $overlaps === false;
		[$state['costSet'], $state['cost']] = self::costRun($state['costSet'], $state['cost'], $set, $reach, $required, $separated, $state['dup']);
		// past a byte that ends the run only the ways that stood at one position go on; a count the run overlaps, or
		// one with no run going on, stacks at most its choices of them on one position, one behind a separator none;
		// one the run cannot reach spreads only the ways at the run's end
		[$state['ways'], $state['dup']] = match(true)
		{
			$ends => [min($state['dup'] * $spread, self::COST_SATURATION), $state['dup']],
			$spread === 1 => [$state['ways'], $state['dup']],
			$overlaps || $open === false => [min($state['ways'] * $spread, self::COST_SATURATION), $separated ? $state['dup'] : min($state['dup'] * $spread, $state['ways'])],
			default => [min($state['ways'] + $state['dup'] * ($spread - 1), self::COST_SATURATION), $state['dup']],
		};
		if($ends || $state['cost'] !== $cost)
		{
			$state['spent'] = $ends && $cost > 1 ? min($state['spent'] + $cost, self::COST_SATURATION) : $state['spent'];
			[$state['atoms'], $state['extra'], $state['like'], $state['first']] = [0, 0, 0, null];
		}
		if($ends)
		{
			// the ways that go on have read nothing past the byte yet; a count that ends the run reads at once
			$state['start'] = $reach > 1 ? 1 : $state['cost'];
		}
		$seen['cost'] = max($seen['cost'], $state['cost']);
		$seen['total'] = max($seen['total'], self::total($state));
		if($seen['conflict'] === '' && $state['choices'] > self::BOUNDED_CHOICES_MAX)
		{
			$seen['conflict'] = self::CONFLICT_OVERLAP;
		}
		if($seen['conflict'] === '' && $state['counts'] > self::COUNT_CHOICES_MAX)
		{
			$seen['conflict'] = self::CONFLICT_COUNTS;
		}
		
		return $state;
	}
	
	/**
	 * One run — its bytes and the product of its choices — after one more
	 * item with $choices ways through it: an item with a choice multiplies
	 * the run it overlaps or starts one; a required item the run cannot
	 * swallow ends it. The product stops one past BOUNDED_CHOICES_MAX, which
	 * both runs' limits already refuse: forty `(?:x|xx|xxx)` would pass what
	 * an integer holds
	 *
	 * @return array{string, int}
	 */
	protected static function run(
		string $bytes,
		int $product,
		string $set,
		int $choices,
		bool $required,
	): array
	{
		$overlaps = self::intersects($bytes, $set);
		if($choices > 1)
		{
			if($overlaps)
			{
				return [$bytes | $set, min($product * $choices, self::BOUNDED_CHOICES_MAX + 1)];
			}
			
			return $required ? [$set, $choices] : [$bytes | $set, max($product, $choices)];
		}
		
		return $required && $overlaps === false ? [str_repeat("\0", 256), 1] : [$bytes, $product];
	}
	
	/**
	 * The cost run — its bytes and what one start reads — after one more
	 * item reading $reach: one the run overlaps multiplies it (behind a
	 * separator ($separated) by SEPARATED_WAYS, or the item's own where that
	 * is more); with no run going on, every way goes on into it. A required
	 * item the run cannot swallow ends it, the $dup ways that stood at one
	 * position going on; an optional one adds its reach for those ways
	 *
	 * @return array{string, int}
	 */
	protected static function costRun(
		string $bytes,
		int $product,
		string $set,
		int $reach,
		bool $required,
		bool $separated,
		int $dup,
	): array
	{
		if($reach <= 1)
		{
			$ends = $required && str_contains($bytes, "\1") && self::intersects($bytes, $set) === false;
			
			return $ends ? [str_repeat("\0", 256), $dup] : [$bytes, $product];
		}
		if(self::intersects($bytes, $set) || str_contains($bytes, "\1") === false)
		{
			$product = $separated && self::intersects($bytes, $set) ? max($product * self::SEPARATED_WAYS, $reach) : $product * $reach;
			
			return [$bytes | $set, min($product, self::COST_SATURATION)];
		}
		
		return $required ? [$set, min($dup * $reach, self::COST_SATURATION)] : [$bytes | $set, min($product + $dup * ($reach - 1), self::COST_SATURATION)];
	}
	
	/**
	 * What one start has read so far: the runs ended and the one going on,
	 * once it read past what it began with — a run without a choice
	 * nothing (the items it passes are dwarfed by the runs with one), nor
	 * the ways a run that ended left at the end of the pattern
	 *
	 * @param array{open: string, chain: string, choices: int, countSet: string, counts: int, costSet: string, cost: int, spent: int, sep: ?string, atoms: int, first: ?string, like: int, extra: int, base: int, ways: int, dup: int, start: int} $state
	 */
	protected static function total(
		array $state,
	): int
	{
		return min($state['spent'] + ($state['cost'] > $state['start'] ? $state['cost'] : 0), self::COST_SATURATION);
	}
	
	/** two rows' first atoms as one: either one where the other is none */
	protected static function union(
		?string $a,
		?string $b,
	): ?string
	{
		return $a === null || $b === null ? $a ?? $b : $a | $b;
	}
	
	/** whether two byte sets (256 bytes of "\0" or "\1") share a byte */
	protected static function intersects(
		string $a,
		string $b,
	): bool
	{
		return str_contains($a & $b, "\1");
	}
	
	/**
	 * branches := sequence ('|' sequence)* — null when the pattern is not
	 * one this parser follows
	 *
	 * @return list<list<array>>|null
	 */
	protected static function parseAlternation(
		string $value,
		int &$at,
		bool $ci,
	): ?array
	{
		$branches = [];
		while(true)
		{
			$sequence = self::parseSequence($value, $at, $ci);
			if($sequence === null)
			{
				return null;
			}
			$branches[] = $sequence;
			if(($value[$at] ?? '') !== '|')
			{
				return $branches;
			}
			$at++;
		}
	}
	
	/**
	 * Items up to a `|`, a `)` or the end: each a byte set (or a group, or a
	 * zero-width assertion) with its quantifier's min and max (null = no max,
	 * a large count's too), its reach, the count's own max (null = none),
	 * whether it is lazy, and its kind: how a set was written — `byte` one
	 * byte (`a`, `\.`, `[a]`), `short` a shorthand, `.` or every byte but one
	 * (`[^/]`), `class` any other class — or `group`
	 *
	 * @return list<array>|null
	 */
	protected static function parseSequence(
		string $value,
		int &$at,
		bool $ci,
	): ?array
	{
		$items = [];
		$n = strlen($value);
		while($at < $n && $value[$at] !== '|' && $value[$at] !== ')')
		{
			$char = $value[$at];
			if($char === '^' || $char === '$')
			{
				$items[] = ['type' => 'zero', 'anchor' => $char];
				$at++;
				
				continue;
			}
			if($char === '(')
			{
				$at++;
				// only `(?:` and `(?<name>` are followed; any other `(?` construct is not
				if(($value[$at] ?? '') === '?')
				{
					if(($value[$at + 1] ?? '') === ':')
					{
						$at+= 2;
					}
					elseif(preg_match('~\G\?<[A-Za-z_]\w*>~', $value, $match, 0, $at) === 1)
					{
						$at+= strlen($match[0]);
					}
					else
					{
						return null;
					}
				}
				$branches = self::parseAlternation($value, $at, $ci);
				if($branches === null || ($value[$at] ?? '') !== ')')
				{
					return null;
				}
				$at++;
				$item = ['type' => 'group', 'branches' => $branches, 'set' => self::unionOf($branches), 'nullable' => self::nullableOf($branches), 'kind' => 'group'];
			}
			else
			{
				$kind = match(true)
				{
					$char === '[' => preg_match(self::ONE_MEMBER, $value, $member, 0, $at) === 1 ? ($member[1] === '^' ? 'short' : 'byte') : 'class',
					$char === '.' || ($char === '\\' && self::isShorthand($value[$at + 1] ?? '')) => 'short',
					default => 'byte',
				};
				$set = self::parseAtom($value, $at, $ci);
				// `\b`, `\B`: zero-width, and no quantifier is read after them; `word` tells `\b` (lean())
				if($set === null)
				{
					$items[] = ['type' => 'zero', 'anchor' => '', 'word' => $value[$at - 1] === 'b'];
					
					continue;
				}
				$item = ['type' => 'set', 'set' => $set, 'nullable' => false, 'kind' => $kind];
			}
			
			[$min, $max, $reach, $lazy] = self::parseQuantifier($value, $at);
			$item['min'] = $min;
			$item['max'] = $max;
			$item['reach'] = $reach;
			$item['lazy'] = $lazy;
			$item['nullable'] = $item['nullable'] || $min === 0;
			$items[] = $item;
		}
		
		return $items;
	}
	
	/**
	 * Whether a count's max makes it unbounded for the dialect's purposes:
	 * none at all, or LARGE_COUNT and above
	 */
	protected static function isUnboundedMax(
		?int $max,
	): bool
	{
		return $max === null || $max >= self::LARGE_COUNT;
	}
	
	/**
	 * `* + ? {n} {n,} {n,m}`, a lazy `?` after any of them, as [min, max,
	 * reach, lazy]: max null for none and for a large count, reach the
	 * count's own max (null for none); [1, 1, 1, false] when none follows (a
	 * `{` that is no count is a literal, read as an atom)
	 *
	 * @return array{0: int, 1: int|null, 2: int|null, 3: bool}
	 */
	protected static function parseQuantifier(
		string $value,
		int &$at,
	): array
	{
		$char = $value[$at] ?? '';
		$quantifier = match($char)
		{
			'*' => [0, null, null],
			'+' => [1, null, null],
			'?' => [0, 1, 1],
			default => null,
		};
		if($quantifier !== null)
		{
			$at++;
		}
		elseif($char === '{' && preg_match('~\G\{(\d+)(,(\d*))?\}~', $value, $match, 0, $at) === 1)
		{
			$at+= strlen($match[0]);
			$min = (int)$match[1];
			$max = ($match[3] ?? '') === '' ? null : (int)$match[3];
			// a large count backtracks like an unbounded one: read as one
			$quantifier = isset($match[2]) === false
				? [$min, $min, $min]
				: [$min, self::isUnboundedMax($max) ? null : $max, $max];
		}
		else
		{
			return [1, 1, 1, false];
		}
		$lazy = ($value[$at] ?? '') === '?';
		$at+= $lazy ? 1 : 0;
		
		return [...$quantifier, $lazy];
	}
	
	/**
	 * One atom's byte set: a literal, `.`, an escape or a class. Null for a
	 * zero-width escape (`\b`, `\B`)
	 */
	protected static function parseAtom(
		string $value,
		int &$at,
		bool $ci,
	): ?string
	{
		$char = $value[$at];
		if($char === '.')
		{
			$at++;
			// every byte but the newline: no `s` flag
			$set = str_repeat("\1", 256);
			$set[10] = "\0";
			
			return $set;
		}
		if($char === '[')
		{
			return self::fold(self::parseClass($value, $at), $ci);
		}
		if($char === '\\')
		{
			$escape = $value[$at + 1] ?? '';
			if($escape === 'b' || $escape === 'B')
			{
				$at+= 2;
				
				return null;
			}
			
			return self::fold(self::parseEscape($value, $at), $ci);
		}
		$at++;
		
		return self::fold(self::setOf([ord($char)]), $ci);
	}
	
	/**
	 * An escape at $at (the backslash) as its byte set; a shorthand class
	 * is ASCII as the dialect pins it: `\s` the six bytes PCRE reads without
	 * `u`, which the Node twin writes out before V8 compiles it
	 * (Kernel.pcreSpaces(): V8's own `\s` holds 0xA0 too)
	 */
	protected static function parseEscape(
		string $value,
		int &$at,
	): string
	{
		$escape = $value[$at + 1] ?? '';
		$at+= 2;
		$all = str_repeat("\1", 256);
		
		$digits = self::setOf(self::range(48, 57));
		$word = self::setOf([...self::range(48, 57), ...self::range(65, 90), ...self::range(97, 122), 95]);
		$space = self::setOf([9, 10, 11, 12, 13, 32]);
		
		switch($escape)
		{
			case 'd':
				return $digits;
			case 'D':
				return $all ^ $digits;
			case 'w':
				return $word;
			case 'W':
				return $all ^ $word;
			case 's':
				return $space;
			case 'S':
				return $all ^ $space;
			case 'n':
				return self::setOf([10]);
			case 'r':
				return self::setOf([13]);
			case 't':
				return self::setOf([9]);
			case 'f':
				return self::setOf([12]);
			case 'v':
				return self::setOf([11]);
			case '0':
				return self::setOf([0]);
			case 'x':
				if(preg_match('~\G[0-9A-Fa-f]{2}~', $value, $match, 0, $at) === 1)
				{
					$at+= 2;
					
					return self::setOf([(int)hexdec($match[0])]);
				}
				
				return $all;
			case '':
				return $all;
		}
		
		// an escaped punctuation mark is itself; any other letter is read
		// as every byte rather than guessed at
		return preg_match('~[A-Za-z0-9]~', $escape) === 1 ? $all : self::setOf([ord($escape)]);
	}
	
	/**
	 * A class at $at (the `[`) as its byte set — negation, ranges, escapes
	 * and shorthands inside. A range with an escape at either end is read
	 * as every byte rather than guessed at, and so is a class holding an
	 * escape read as every byte (parseEscape()), negated too; $at always
	 * lands past the `]`
	 */
	protected static function parseClass(
		string $value,
		int &$at,
	): string
	{
		$all = str_repeat("\1", 256);
		$n = strlen($value);
		$i = $at + 1;
		$negated = ($value[$i] ?? '') === '^';
		if($negated)
		{
			$i++;
		}
		$set = str_repeat("\0", 256);
		$odd = false;
		$first = true;
		// a `]` first in the class is a literal, not its end
		while($i < $n && ($value[$i] !== ']' || $first))
		{
			$first = false;
			if($value[$i] === '\\')
			{
				$member = self::parseEscape($value, $i);
				// an escape read as every byte is a guess (`\b` is a backspace here): negated it would be no byte
				$odd = $odd || $member === $all;
				$set |= $member;
				// `\x00-\x1f`: a range from an escape
				if(($value[$i] ?? '') === '-' && ($value[$i + 1] ?? ']') !== ']')
				{
					$odd = true;
				}
				
				continue;
			}
			if(($value[$i + 1] ?? '') === '-' && ($value[$i + 2] ?? ']') !== ']')
			{
				$low = ord($value[$i]);
				if($value[$i + 2] === '\\')
				{
					$odd = true;
					$i+= 2;
					
					continue;
				}
				$high = ord($value[$i + 2]);
				// a reversed range does not compile anyway; read as every byte
				$set |= $high < $low ? $all : self::setOf(self::range($low, $high));
				$i+= 3;
				
				continue;
			}
			$set |= self::setOf([ord($value[$i])]);
			$i++;
		}
		$at = $i + 1;
		if($odd)
		{
			return $all;
		}
		
		return $negated ? $all ^ $set : $set;
	}
	
	/** a group's bytes: everything any item in any branch could match */
	protected static function unionOf(
		array $branches,
	): string
	{
		$set = str_repeat("\0", 256);
		foreach($branches as $sequence)
		{
			foreach($sequence as $item)
			{
				if($item['type'] !== 'zero')
				{
					$set |= $item['set'];
				}
			}
		}
		
		return $set;
	}
	
	/** whether a group can match the empty string — one branch of nullable items is enough */
	protected static function nullableOf(
		array $branches,
	): bool
	{
		foreach($branches as $sequence)
		{
			$nullable = true;
			foreach($sequence as $item)
			{
				if($item['type'] !== 'zero' && $item['nullable'] === false)
				{
					$nullable = false;
				}
			}
			if($nullable)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** a set with both cases of every letter in it, when the rule folds case */
	protected static function fold(
		string $set,
		bool $ci,
	): string
	{
		if($ci === false)
		{
			return $set;
		}
		for($byte = 65; $byte <= 90; $byte++)
		{
			if($set[$byte] === "\1" || $set[$byte + 32] === "\1")
			{
				$set[$byte] = "\1";
				$set[$byte + 32] = "\1";
			}
		}
		
		return $set;
	}
	
	/**
	 * @param list<int> $bytes
	 */
	protected static function setOf(
		array $bytes,
	): string
	{
		$set = str_repeat("\0", 256);
		foreach($bytes as $byte)
		{
			$set[$byte & 0xFF] = "\1";
		}
		
		return $set;
	}
	
	/**
	 * @return list<int>
	 */
	protected static function range(
		int $low,
		int $high,
	): array
	{
		$bytes = [];
		for($byte = $low; $byte <= $high; $byte++)
		{
			$bytes[] = $byte;
		}
		
		return $bytes;
	}
}

/**
 * Two tiers. Fast: APCu under a per-install prefix ('' = no APCu tier). Durable:
 * a JSON file the pull writes in place, a second copy beside it first
 * (write()), into a writable, non-web-served directory the adapter names
 * ('' = none): nothing a request runs renames or removes a file, which
 * empties PHP's realpath cache for every path the next page resolves. Each
 * file the store writes is this process's user's alone (0600, one link,
 * its owner: writeInPlace()), and only the lock file is ever locked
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
	
	/**
	 * the second copy of the record beside the file, `<file>` this suffix:
	 * written whole before the file is written in place (write()), and read
	 * where the file reads as no record — a write in progress, one a crash
	 * cut short, a link planted at the file's name (fromFile())
	 */
	public const SECOND = '.second';
	
	/** counters live three minutes: the flush that folds them runs every one */
	public const HITS_TTL = 180;
	
	/**
	 * the names a `user`-keyed rate rule counts apart in one window (rate()):
	 * past it a name new to the window is counted on its sender's address
	 * (Kernel::rateFold()), so a visitor rotating names neither fills APCu (a
	 * full cache with apc.ttl=0 is wiped, every count with it) nor costs the
	 * name it aims at its count, and its own names reach the limit together
	 * while another sender's first name stays apart
	 */
	public const USER_KEYS_MAX = 1000;
	
	/**
	 * the addresses an `ip`-keyed rate rule counts apart in one window
	 * (rate()), as USER_KEYS_MAX the names: a v6 address counts as its /64,
	 * and a visitor holding a /48 has 65536 of them, each a counter of some
	 * 200 bytes with two windows alive — past this an address new to the
	 * window is counted on its /48, a v4 one on its /24 (Kernel::rateFold()),
	 * so a block's rotated addresses reach the limit together. An honest
	 * site reaches it only when more addresses than this send one rule's
	 * requests within one window
	 */
	public const IP_KEYS_MAX = 5000;
	
	/**
	 * the folds (Kernel::rateFold()) a rate rule counts apart in one window
	 * past its keys: past it a key new to the window shares one counter with
	 * every other such key, which counts and observes but never refuses
	 * (Kernel::rated()) — a newcomer there never sent one request too many
	 */
	public const FOLDS_MAX = 1000;
	
	protected bool $apcu;
	
	protected bool $forced = false;
	
	/** @var ?resource the lock file this store holds the record's lock on (hold()); null for none */
	protected mixed $held = null;
	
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
		if(is_array($own) && ($file === null || Ruleset::revisionOf($own) > Ruleset::revisionOf($file) || ($holds !== null && $holds($file) === false && $holds($own))))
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
				$json = (string)json_encode($record, JSON_PRESERVE_ZERO_FRACTION | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
				// the second copy whole first, then the file: a crash or a short write in either leaves the other whole (fromFile()); a file
				// that refuses the write (a link planted at its name) leaves the second copy read in its place
				$written = self::writeInPlace($this->file . self::SECOND, $json) && (self::writeInPlace($this->file, $json) || is_link($this->file));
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
	 * opened without being cut (`c`, openPrivate()), then written over from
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
	 * others may read is made 0600 before the write. True once all of it is
	 * written
	 */
	protected static function writeInPlace(
		string $path,
		string $bytes,
	): bool
	{
		if(is_link($path))
		{
			return false;
		}
		$handle = self::openPrivate($path);
		if($handle === false)
		{
			return false;
		}
		try
		{
			$opened = fstat($handle);
			$named = @lstat($path);
			// the name swapped for a link or another file since the open, a file with a second name, or one another local user made (a shared /tmp)
			if($opened === false || $named === false || is_link($path) || $opened['ino'] !== $named['ino'] || $opened['dev'] !== $named['dev']
				|| self::ours($opened) === false)
			{
				return false;
			}
			// one an earlier kernel left readable by others: theirs to read no longer
			if(($opened['mode'] & 0077) !== 0)
			{
				@chmod($path, 0600);
			}
			
			// @: a write Windows refuses (a lock a reader holds there) warns and returns false
			return @fwrite($handle, $bytes) === strlen($bytes) && @ftruncate($handle, strlen($bytes)) && fflush($handle);
		}
		finally
		{
			fclose($handle);
		}
	}
	
	/**
	 * The file at $path opened to be written without being cut (`cb`), or
	 * false; one it makes is 0600 from its first byte, so no other local
	 * user opens it in between to lock it or read what it holds: made under
	 * a umask of 0077 where PHP runs one thread a process. A threaded PHP
	 * shares the umask with its other threads and keeps it: there the
	 * caller's chmod() follows the open
	 *
	 * @return resource|false
	 */
	protected static function openPrivate(
		string $path,
	): mixed
	{
		$mask = PHP_ZTS ? null : umask(0077);
		try
		{
			return @fopen($path, 'cb');
		}
		finally
		{
			if($mask !== null)
			{
				umask($mask);
			}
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
	 * written — the file there and open for writing, or, for a new one, its
	 * folder taking the lock file hold() makes there anyway. Where neither,
	 * a pull's answer is lost with the request (Kernel::pull() asks nothing)
	 */
	public function keeps(): bool
	{
		if($this->apcu || $this->file === '')
		{
			return true;
		}
		// opened, never written: is_writable() on Windows slows every path lookup the page makes after it
		$there = is_file($this->file);
		if($there === false && (is_dir(dirname($this->file)) === false || is_link($this->file . '.lock')))
		{
			return false;
		}
		$handle = $there ? @fopen($this->file, 'r+b') : self::openPrivate($this->file . '.lock');
		if($handle === false)
		{
			return false;
		}
		fclose($handle);
		
		return true;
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
	 * True once held; false where another holds it past the wait. A store
	 * without a file holds nothing, nor one whose lock file cannot be opened
	 * (its directory out of reach, where the record's file cannot be written
	 * either) or whose file system takes no lock (flock() fails without
	 * would-block), or where a link is planted at the lock's name or the
	 * lock file is another local user's (ours()): true, the write goes on
	 * unlocked — no other user can hold a write off. The lock file is made
	 * 0600 (openPrivate()), the only file the store locks. The operating
	 * system lets go of the lock of a process that died
	 */
	public function hold(): bool
	{
		if($this->file === '' || $this->held !== null)
		{
			return true;
		}
		$path = $this->file . '.lock';
		// a link planted at the name is never what the lock opens: it could name anyone's file, and removing it would empty the realpath cache
		if(is_link($path))
		{
			return true;
		}
		$handle = self::openPrivate($path);
		if($handle === false)
		{
			return true;
		}
		$opened = fstat($handle);
		// a lock file another local user made (a shared /tmp), or a second name of another file: none of this user's processes' lock
		if($opened === false || self::ours($opened) === false)
		{
			fclose($handle);
			
			return true;
		}
		// flock() needs no write access: a lock file another local user may read is one they can hold for good
		if(($opened['mode'] & 0077) !== 0)
		{
			@chmod($path, 0600);
		}
		$until = hrtime(true) + self::LOCK_WAIT_MS * 1000000;
		$busy = 0;
		while(flock($handle, LOCK_EX | LOCK_NB, $busy) === false)
		{
			// held by another: waited for; any other failure is a file system without locks
			if($busy !== 1 || hrtime(true) >= $until)
			{
				fclose($handle);
				
				return $busy !== 1;
			}
			usleep(self::LOCK_STEP_MS * 1000);
		}
		$this->held = $handle;
		
		return true;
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
	 * as the record is: writeInPlace()), so a host without APCu does not
	 * pull on every request either; an eviction costs one more attempt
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
			// written in place, `0` for none: removing the file would empty the realpath cache; never locked, never through a link
			self::writeInPlace($this->file . '.failed', (string)$at);
		}
	}
	
	/**
	 * When the last pull failed, 0 when it did not: this instance's word,
	 * else APCu's, else the file's — only one this process's user wrote
	 * (ours(), no link): a mark another local user planted would hold every
	 * pull off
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
		$path = $this->file === '' ? '' : $this->file . '.failed';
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
	 * covers. A key new to the window past $keysMax (USER_KEYS_MAX,
	 * IP_KEYS_MAX) is counted on its $fold (Kernel::rateFold()), and past
	 * FOLDS_MAX folds, or with none, on the one counter every such key
	 * shares: $shared says so. Null without APCu: the file tier cannot count,
	 * and the rule is skipped
	 */
	public function rate(
		int $ruleId,
		string $key,
		int $window,
		int $now,
		int $keysMax = 0,
		string $fold = '',
		bool &$shared = false,
	): ?float
	{
		$shared = false;
		if($this->apcu === false || $window < 1)
		{
			return null;
		}
		$bucket = intdiv($now, $window);
		// the key as its sha256, a fixed-width name no other key is given: two keys never share a count
		$head = 'rate:' . $ruleId . ':' . hash('sha256', $key) . ':';
		// a bucket outlives the next window, which reads it as the previous one
		$ttl = 2 * $window + 1;
		if($keysMax > 0 && apcu_exists($this->key($head . $bucket)) === false && $this->increment($this->key('rate-keys:' . $ruleId . ':' . $bucket), $ttl) > $keysMax)
		{
			// `fold` is no sha256: no key's counter is ever a fold's
			$folded = 'rate:' . $ruleId . ':fold:' . hash('sha256', $fold) . ':';
			$shared = $fold === '' || (apcu_exists($this->key($folded . $bucket)) === false
				&& $this->increment($this->key('rate-folds:' . $ruleId . ':' . $bucket), $ttl) > self::FOLDS_MAX);
			$head = $shared ? 'rate:' . $ruleId . ':overflow:' : $folded;
		}
		$current = $this->increment($this->key($head . $bucket), $ttl);
		$previous = apcu_fetch($this->key($head . ($bucket - 1)));
		// the share of the previous bucket the sliding window still covers
		$covered = 1 - ($now - $bucket * $window) / $window;
		
		return (float)$current + (is_int($previous) ? $previous * $covered : 0.0);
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
	
	/**
	 * A minute's counters, taken (fetched and deleted) for the fragment that
	 * ships them: [rule id => [outcome => n]], the verdicts (observe, block)
	 * and a vpatch's evidence (entry, match, authed, spared —
	 * Kernel::tallied()); the heartbeat's `spared` is its `entry`, so a
	 * kernel that counts `spared` says so with the count its zeros are
	 * weighed against
	 *
	 * @return array<int, array{observe: int, block: int, entry: int, match: int, authed: int, spared: int}>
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
			$hits[$id] ??= ['observe' => 0, 'block' => 0, 'entry' => 0, 'match' => 0, 'authed' => 0, 'spared' => 0];
			if(isset($hits[$id][$outcome]))
			{
				$hits[$id][$outcome] += (int)$entry['value'];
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
	
	public const KINDS = 'match,rate,threat,vpatch,mode-block,observe-all,trial';
	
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
	
	public const PLATFORM_CORE = 'core';
	
	/** the rule the counting's heartbeat is an `entry` of, once per request it ran on: rule 0, the threat addresses', whose evidence nothing else counts */
	public const HEARTBEAT = Ruleset::THREAT_RULE;
	
	/** the schemes whose slashes a browser reads loosely and whose authority names a host (`offsite`) */
	public const SPECIAL_SCHEMES = ['http', 'https', 'ftp', 'ws', 'wss'];
	
	/** the bytes JavaScript's trim() takes off a byte string, as the Node twin reads an address: never `\0`, which PHP's trim() takes */
	protected const TRIM_BYTES = " \t\n\x0B\f\r\xA0";
	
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
	
	/** @var array<string, int> when this process last said a store could keep no answer, by its file (pull()) */
	protected static array $unkeptSaid = [];
	
	/** @var array<string, array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>}> what each pattern weighs (weighs()), by its `ci` and value */
	protected static array $weights = [];
	
	/** @var array<string, array<string, mixed>> what a stored weighing (packed()) reads as (unpacked()), by its encoding */
	protected static array $unpacked = [];
	
	/**
	 * Whose gate weighed a stored record's patterns (Ruleset::weighed()):
	 * change it with any change to what RegexGate's width(), tried(),
	 * reach(), cost(), loops(), lean(), firstBytes(), needs() or literals()
	 * answer, or to what the pull stores beside a rule (packed(), `walks`),
	 * so a record weighed by an earlier kernel is weighed again
	 * (Tests\Shield\Dialect pins it)
	 */
	public const WEIGHING = 're2-2026.4';
	
	/** the fields of a weighing (weighs()) in the order a stored one lists them (packed()) */
	public const WEIGHS_FIELDS = ['width', 'tried', 'reach', 'cost', 'linear', 'loops', 'lean', 'first', 'needs', 'literals'];
	
	/** the most patterns weighs() keeps: more than a ruleset holds (Ruleset::RULES_MAX, VPATCHES_MAX) */
	protected const WEIGHTS_KEPT = 4096;
	
	/**
	 * @param string $url codesafe instance base URL
	 * @param string $key the project api_key
	 * @param ?callable(string $url, array<string> $headers, int $timeoutMs): array{status: int, headers: array<string, string>, body: string} $http the transport; null = curl or streams
	 * @param ?callable(string $kind, string $message, array<string, mixed> $extra): mixed $report the host's sender
	 * @param ?callable(string $line): mixed $log the host's log
	 * @param list<Platform> $platforms the platform modules loaded: the rules in their words are kept at the pull; anything else is
	 *     ignored, and the host's log names it
	 * @param ?string $sealKey the key the stored record is sealed under, for a layer that holds it without the API key (the
	 *     plugin's prepend, from its consent file); null derives it from the API key (sealKey()), which gives '' for none —
	 *     and a kernel with '' reads no store
	 * @param ?bool $callerTold whether the host tells who is signed in (callerTold()), for a kernel no host adapter is built
	 *     around that pulls for one — a host's own tick; null says nothing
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
	)
	{
		$this->callerTold = $callerTold;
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
		$this->platforms = array_values(array_filter($platforms, static fn(mixed $platform): bool => $platform instanceof Platform));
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
	 * directly). A host adapter sets it when it is built
	 */
	public function callerTold(
		?bool $told,
	): self
	{
		$this->callerTold = $told;
		
		return $this;
	}
	
	/** what the pull names in X-Shield-Kinds: KINDS, and the caller word when the host said one (callerTold()) */
	public function kinds(): string
	{
		return match($this->callerTold)
		{
			true => self::KINDS . ',' . self::KIND_CALLER,
			false => self::KINDS . ',' . self::KIND_CALLER_UNKNOWN,
			null => self::KINDS,
		};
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
		$missing = array_values(array_filter($this->platforms, static fn(Platform $platform): bool => in_array($platform->name(), $given, true) === false));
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
	
	/**
	 * Over the cached ruleset. pass when consent says so, when there is no
	 * store (and the next tick will pull), when the contract is unknown, when
	 * the ruleset is past the ceiling; a listed threat address the section
	 * blocks is refused before any rule (held, as an unanswered vpatch is,
	 * when the host cannot tell the caller). Then every MATCH and VPATCH rule,
	 * in the door's order, blocking first: the first that blocks (set to
	 * block AND enforce, a vpatch's who and nonce answered) is the verdict at
	 * once; one that would block but could not be answered is held, an
	 * observe unless a later rule blocks; one that observes is kept, and
	 * judgement goes on. Then every RATE rule whose predicate matches counts
	 * the request, a held one too, so a hold never lets a flood through
	 * uncounted: the first past its limit that blocks is the verdict, a 429
	 * that drops what observed before it — a refused request is one report;
	 * one that only observes is kept. A held verdict is the word when nothing
	 * refused, what observed beside it (Verdict::$also); else the verdict is
	 * the first rule kept, the others beside it, a listed address the section
	 * only observes last: the rules judge it first, so a blocking rule still
	 * blocks it and a rule's match is the rule's. A value the kernel did not
	 * read whole: a vpatch's condition holds `unread` (patched()); a match
	 * rule, which nothing pins, refuses it `unread` where the visitor's size
	 * left it unread (past what a request may read, a PCRE limit) and it
	 * would block, else observes `unread`, held where it would block; a rate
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
			$now ??= time();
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
			// a vpatch that would block but could not be answered: observed unless a later rule blocks
			$held = null;
			// a listed address the section only observes: beside the rules' word, the verdict when no rule matched
			$observed = null;
			// the rules that matched in observe, in the order judged: the first is the verdict when nothing blocks or is held
			$seen = [];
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
					$block = self::vpatchJudged($rule, $facts, $consent, $subs, $unread, $failed, $held, $seen, $ruleset->signIn);
					if($block !== null)
					{
						return $this->offered($block, $facts, $now);
					}
					
					continue;
				}
				// its own name: $unread holds the modules whose sub-requests went unread, which every vpatch after it asks
				$gaveUp = false;
				$padded = false;
				$matched = $this->matched($rule, $facts, $gaveUp, $padded);
				if($matched === null && $gaveUp === false)
				{
					continue;
				}
				$blocks = Ruleset::blocks($rule['mode'] ?? '') && $consent->blocks();
				// what the visitor padded past what a request may read: a blocking rule refuses it unread rather than pass a payload it never read
				if($matched === null && $blocks && $padded)
				{
					return $this->offered(new Verdict(Verdict::BLOCK, $rule, '', Verdict::REASON_UNREAD), $facts, $now);
				}
				// a pattern the engine cannot read whole here (a cut, a body past Facts::RAW_CAP): no entry point pins a match rule, and
				// an honest value reaches the cut, so it observes as an unpinned vpatch does, held where it would block (a later blocking
				// rule still blocks), and says it read nothing whole
				if($matched === null)
				{
					$unreadVerdict = new Verdict(Verdict::OBSERVE, $rule, '', Verdict::REASON_UNREAD);
					if($blocks)
					{
						$held ??= $unreadVerdict;
						
						continue;
					}
					$seen[] = $unreadVerdict;
					
					continue;
				}
				$verdict = new Verdict($blocks ? Verdict::BLOCK : Verdict::OBSERVE, $rule, substr($matched, 0, self::MATCHED_MAX));
				if($verdict->isBlock())
				{
					return $this->offered($verdict, $facts, $now);
				}
				$seen[] = $verdict;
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
				$now ??= time();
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
			// a sub-request (a batch's) reaches its route's handler as a request of its own; an answered hit wins
			$subHit = $hit !== null && $hit['resolved'] ? null : self::patched($rule, $sub);
			if($subHit !== null && ($hit === null || $subHit['resolved']))
			{
				$hit = $subHit;
				$own = false;
			}
		}
		// sub-requests the kernel could not read may have reached the handler the rule names (Platform::reaches()): past the
		// count the platform itself refuses (overflows()) the rule fails closed for this caller, the padded exploit refused
		// and not only logged; a body the kernel could not read holds unanswered
		if($hit === null && self::reaches($rule, $facts, $unread))
		{
			$overflow = self::overflows($facts, $unread, $failed);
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
			$held ??= new Verdict(Verdict::OBSERVE, $rule, $verdict->matched, Verdict::REASON_UNANSWERED);
			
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
		if($own && $signIn !== null && $signIn['fields'] !== [] && in_array(strtoupper($facts->method), self::SIGN_IN_METHODS, true)
			&& self::signsIn($signIn, $facts) && self::patched($rule, $facts->without($signIn['fields'])) === null)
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
			if(isset($trial['can']) === false || $key === null || ($sent->headers['sec-fetch-site'] ?? null) !== self::OFFER_SITE
				|| in_array($sent->headers['sec-fetch-mode'] ?? null, self::OFFER_MODES, true) === false
				|| in_array($sent->headers['sec-fetch-dest'] ?? null, self::OFFER_DESTS, true) === false || $stored === null || $stored->vouches($key, $now) === false)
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
		$ruleset = Ruleset::fromRecord($seen, $this->sealKey, $this->platformNames());
		// another kernel version's valid record: two such pools would otherwise put their own copy back over each other's on every write
		if($ruleset !== null || $seen === null || Ruleset::sealHolds($seen, $this->sealKey))
		{
			return [$seen, $seen, $ruleset];
		}
		$own = $this->store->read($this->sealed(...));
		$judging = Ruleset::fromRecord($own, $this->sealKey, $this->platformNames());
		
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
					[$seen, , $fresh] = $this->sharedRecord();
					$changed = $fresh === null ? null : $change($fresh);
					if($changed === null || $changed === $fresh)
					{
						return false;
					}
					// just before the write: a record another worker wrote since the read is kept, and the change goes onto it
					if(($this->sharedSeen()['seal'] ?? null) === ($seen['seal'] ?? null))
					{
						$written = $this->store->write($changed->after($fresh->revision)->toRecord($this->sealKey), false);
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
			$now ??= time();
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
			
			return $key !== null && $this->rewrite(static fn(Ruleset $fresh): Ruleset => $fresh->withoutVouch($key), 'unvouch');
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
			$now ??= time();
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
			if($key === null || is_string($can) === false || $caller->callerKnown === false || $caller->authed === false || $caller->session !== true
				|| $caller->can($can) !== true)
			{
				return false;
			}
			$now ??= time();
			$taken = null;
			$written = $this->rewrite(static function(Ruleset $fresh) use ($rule, $at, $key, $can, $now, &$taken): Ruleset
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
					if($offer['rule'] === $rule && $offer['at'] === $at && $offer['who'] === $key && $steps !== $fresh)
					{
						$taken = [(array)$held, $offer];
						
						return $steps->withoutOffers(static fn(array $one): bool => $one['rule'] === $rule);
					}
				}
				
				return $fresh;
			}, 'step back');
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
			
			return $key !== null && $this->rewrite(static fn(Ruleset $fresh): Ruleset => $fresh->withoutOffers(static fn(array $offer): bool => $offer['rule'] === $rule
				&& $offer['who'] === $key), 'dismissal');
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
		
		return array_map(static fn(string $name): string => self::offerText($name, Ruleset::OFFER_NAME_MAX), array_slice($names, 0, Ruleset::OFFER_FIELDS));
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
		if(is_string($host) === false || $host === '' || is_string($referer) === false || preg_match('~^https?://([^/?#]*)([^?#]*)~i', $referer, $parts) !== 1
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
		return (string)preg_replace_callback('~[^\x20-\x7E]|&~', static fn(array $byte): string => sprintf('%%%02X', ord($byte[0])), substr($text, 0, $max));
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
			($this->report)(Verdict::KIND_OBSERVE, sprintf('shield rule %d stepped back %s %s', (int)$rule['id'], $offer['method'], $offer['path']),
				self::extraOf($rule, '', Verdict::REASON_STEPPED, $caller->authed, false, $offer['at'],
					[...($stale === [] ? [] : [Verdict::TAG_STALE]), Verdict::TAG_STEPPED], $stale)
				+ ['stepped_method' => $offer['method'], 'stepped_uri' => $offer['path']]);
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
			$now ??= time();
			// a rule past its expiry is not judged, and one this site stepped back only observes
			$ruleset = $ruleset->current($now);
			// past the ceiling the blocking rules hold, each until its expiry
			if($ruleset->isStale($now, $this->ceiling))
			{
				$ruleset = $ruleset->pastCeiling($now);
			}
			$facts = $this->readable($facts);
			$rules = array_filter($ruleset->rules, static fn(array $rule): bool => Ruleset::framed($rule, $facts->platforms));
			$held = null;
			$seen = [];
			[$subs, $unread, $failed] = self::subRequests($facts);
			foreach(self::blockingFirst($rules) as $rule)
			{
				$block = self::vpatchJudged($rule, $facts, $consent, $subs, $unread, $failed, $held, $seen, $ruleset->signIn);
				if($block !== null)
				{
					return $this->offered($block, $facts, $now);
				}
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
	 * stands as (Facts::known()) — and it is on no way to sign in (signsIn());
	 * null otherwise
	 *
	 * @return ?array{id: int, kind: string, mode: string}
	 */
	protected function threatened(
		Ruleset $ruleset,
		Facts $facts,
	): ?array
	{
		$threats = $ruleset->threats;
		// a caller the host cannot tell, with none it stands as, is not known to be signed in
		$caller = $facts->known();
		if($threats === null || ($caller->authed && $caller->callerKnown) || isset($threats['addresses'][Ruleset::canonical($facts->ip)]) === false)
		{
			return null;
		}
		
		return self::signsIn($threats, $facts) ? null : ['id' => Ruleset::THREAT_RULE, 'kind' => Ruleset::KIND_THREAT, 'mode' => (string)$threats['mode']];
	}
	
	/**
	 * Whether a request is on its way to sign in, which a listed address may
	 * still reach: the script it runs ends in a `pass` path, or its whole path
	 * is a `pass_exact` one, as the server maps it (path()) and as sent — an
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
			$passed = $passed || (str_ends_with($path, $pass) && ($ran === '' || preg_match('~\.php$~i', $pass) !== 1 || str_ends_with($ran, $pass)));
		}
		// a project's own sign-in route, the whole path: an app's router runs another action for /a/b/login or /login/x, and
		// routes the path as sent, decoded once with its dot segments and slash runs as they came
		$exact = (array)($threats['pass_exact'] ?? []);
		$sent = substr($facts->uri, 0, strcspn($facts->uri, '?#'));
		$passed = $passed || ($sent === $facts->path() && in_array($sent, $exact, true));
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
	 * up (its JIT stack, its backtrack or recursion limit), the request's
	 * budget ran out, the subject was cut (Facts::REGEX_SUBJECT_CAP) or the
	 * body ran past Facts::RAW_CAP: held, never "no match", so a payload
	 * padded past what is read is observed, never passed unseen; $padded,
	 * whether it was the subject's size that left one unread — a linear
	 * read past the request's budget, a limit PCRE ran into (regexFind()) —
	 * which a blocking rule refuses
	 */
	protected function matched(
		array $rule,
		Facts $facts,
		bool &$unread = false,
		bool &$padded = false,
	): ?string
	{
		$unread = false;
		$padded = false;
		$whole = $facts->wholeSubjects((string)$rule['field']);
		foreach($facts->subjects((string)$rule['field']) as $subject)
		{
			if(($rule['op'] ?? '') === Ruleset::OP_REGEX)
			{
				// the request's budget lets a long subject be read whole; a spelling beyond the URI decoded whole spends its own
				$found = self::regexFind((string)($rule['value'] ?? ''), ($rule['ci'] ?? true) === true, $subject, false, $facts, in_array($subject, $whole, true) === false,
					$rule['weighs'] ?? null);
				if($found['found'] !== null)
				{
					return $found['found'];
				}
				$unread = $unread || $found['unread'];
				$padded = $padded || $found['padded'];
				
				continue;
			}
			$matched = self::match($rule, $subject);
			if($matched !== null)
			{
				return $matched;
			}
		}
		$unread = $unread || ($rule['field'] === Ruleset::FIELD_BODY && $facts->bodyWasCapped());
		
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
		// a user-keyed rule counts USER_KEYS_MAX names apart in a window, an ip-keyed one IP_KEYS_MAX addresses, so rotating either never
		// wipes the counts; past them a key is counted on its fold; the one route counter needs no bound
		$keysMax = match($rate['key'])
		{
			Ruleset::RATE_KEY_USER => Store::USER_KEYS_MAX,
			Ruleset::RATE_KEY_IP => Store::IP_KEYS_MAX,
			default => 0,
		};
		$shared = false;
		$count = $this->store->rate((int)$rule['id'], $key, $window, $now, $keysMax, $keysMax > 0 ? self::rateFold($rule, $facts) : '', $shared);
		if($count === null || $count <= (int)$rate['limit'])
		{
			return null;
		}
		// the counter every key past the caps shares only observes: the newcomers on it never sent one request too many
		$blocks = $shared === false && Ruleset::blocks($rule['mode'] ?? '') && $consent->blocks();
		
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
		// a zone id is kept whole, as Node keeps it; @: inet_pton() warns on anything it cannot read
		$packed = str_contains($ip, '%') ? false : @inet_pton($ip);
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
	 * The counter a rate key new to its window is counted on once its rule
	 * counts Store::USER_KEYS_MAX names or Store::IP_KEYS_MAX addresses apart
	 * (Store::rate()), byte for byte the Node twin's: a name on its sender's
	 * address (rateAddress()), so names rotated from one address reach the
	 * limit together while another sender's first name stays apart; an
	 * address on its block (foldAddress()), so the /64s rotated inside one
	 * /48 do; '' for none, the counter every such key shares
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
	 * The block an ip-keyed rate rule folds an address's key (rateAddress())
	 * on past its cap (rateFold()), byte for byte the Node twin's: a v4
	 * address's /24, a v6 /64's /48; '' for any other key (a zone id kept
	 * whole)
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
		$verdict = $this->judge($facts, $consent, $now);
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
	 * (routed()), each outcome not counted already, `spared` not for a rule
	 * it matched, and the heartbeat is not counted again: one request is one
	 * count. What was counted, by rule id; never fails the request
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
			$now ??= time();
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
			$rules = $ruleset->rules;
			if($counted === null)
			{
				// the counting ran on this request: what codesafe weighs a vpatch's zero against
				$this->store->hit(intdiv($now, 60), self::HEARTBEAT, 'entry');
				$done[self::HEARTBEAT] = ['entry'];
			}
			else
			{
				$rules = array_values(array_filter($rules, static fn(array $rule): bool => Ruleset::framed($rule, $facts->platforms)));
			}
			foreach(self::tallied($rules, $facts) as $id => $counts)
			{
				// a request an earlier reading matched is no request its rule let pass
				$counts['spared'] = $counts['spared'] && in_array('match', $counted[$id] ?? [], true) === false;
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
	 * never for a rule with none), match (the rule held, who included,
	 * answered or not), authed (a match by a caller signed in or one the
	 * host cannot tell, who may be: the caller the rule was judged as,
	 * callerOf()) and spared (no match, no hold on what was not read whole,
	 * and the request or a sub-request met the entry point read whole and
	 * passed with what the rule tests in it: spared()) — for the rules it
	 * reached, matched or spared. A request counts once with its
	 * sub-requests (a batch's); sub-requests the kernel could not read match
	 * what they may have reached (reaches()), never as an entry
	 *
	 * @return array<int, array{entry: bool, match: bool, authed: bool, spared: bool}>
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
			$selecting = array_filter($conditions, static fn(mixed $entry): bool => Ruleset::selects((array)$entry, $facts->platforms));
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
				$matched ??= $hit === null ? null : self::callerOf($rule, $request);
				// asked once a request passed: one spared request or sub-request is the HTTP request's one count
				$spared = $spared || ($hit === null && $whole && $tested !== [] && self::spared($rule, $tested, $request, $handled));
			}
			// held as judge() holds it: whose request it is says whether it was signed in
			if($matched === null && self::reaches($rule, $facts, $unread))
			{
				$matched = self::callerOf($rule, $facts);
			}
			// a request the rule matched or held anywhere in it is no request it let pass
			$spared = $spared && $matched === null && $heldUnread === false;
			if($entry || $matched !== null || $spared)
			{
				$tally[(int)$rule['id']] = ['entry' => $entry, 'match' => $matched !== null,
					'authed' => $matched !== null && ($matched->authed || $matched->callerKnown === false), 'spared' => $spared];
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
				if(Ruleset::selects((array)$member, $facts->platforms) === false && self::given((array)$member, $facts, $handled))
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
			if((str_starts_with($target, 'json:') && $facts->jsonUnread()) || (self::readsForm($target) && $facts->formUnread()) || self::moduleUnread($target, $facts))
			{
				return false;
			}
			$steps = (array)($entry['decode'] ?? []);
			if($steps === [])
			{
				// answered once per request and target, as the Node twin does: several rules may test one field
				return $facts->kept('filled:' . ($handled ? 1 : 0) . "\0" . $target, static fn(): bool => self::filled($target, $facts, $handled));
			}
			$given = false;
			// read once per request for the count, as the Node twin does: several rules may test one field
			foreach($facts->kept('given:' . ($handled ? 1 : 0) . "\0" . $target, static fn(): array => self::values($target, $facts, $handled)) as $value)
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
		// a module reads its own targets first, as values() asks it first
		$own = match(Ruleset::targetOf($target, $facts->platforms) === null ? $prefix : '')
		{
			'query' => self::walksTo($facts->query, self::segments($name), self::filledLeaf(...)),
			// the query's and the form's, then the request bag's: a value the bag shares with them is one of theirs already
			'request' => self::walksTo($facts->query, self::segments($name), self::filledLeaf(...))
				|| self::walksTo($facts->form(), self::segments($name), self::filledLeaf(...))
				|| ($facts->request !== null && self::walksTo($facts->request, self::segments($name), self::filledLeaf(...))),
			'body' => self::walksTo($facts->form(), self::segments($name), self::filledLeaf(...)),
			'json' => $name !== '' && is_array($json = $facts->json()) && self::walksTo($json, explode('.', $name), self::filledLeaf(...)),
			'cookie' => self::walksTo($facts->cookies, self::segments($name), self::filledLeaf(...)),
			'file' => self::walksTo($facts->files, self::segments($name), self::filledLeaf(...)),
			'query-keys' => self::walksTo($facts->query, self::segments($name), self::keyed(...)),
			'body-keys' => self::walksTo($facts->form(), self::segments($name), self::keyed(...)),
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
			$tags = [...($unread ? [Verdict::REASON_UNREAD] : []), ...($stale === [] ? [] : [Verdict::TAG_STALE])];
			// codesafe's Shield\Alarm reads the rule id off the message's `shield rule N ` start
			($this->report)($verdict->kind(), sprintf('shield rule %d %s %s %s', (int)$rule['id'], $verdict->isBlock() ? 'refused' : 'observed',
				$facts->method, substr($facts->path(), 0, 200)), self::extraOf($rule, $unread ? '' : self::shown($rule, $verdict->matched, $facts),
				$verdict->reason, self::reportedCaller($rule, $facts)->authed, $facts->bodyWasCapped(),
				// the trial's second a rule this site stepped back observes under
				is_int($rule['stepped'] ?? null) ? $rule['stepped'] : null, $tags, $stale));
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
		if($this->store->once('rate:' . (int)$rule['id'] . ':' . hash('sha256', $key), max(1, $verdict->retryAfter)) === false)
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
			return false;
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
	
	/** the uncapped per-rule counter for this minute, of the verdict's rule and of every rule beside it */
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
	 * pull waits RETRY)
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
		$now ??= time();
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
			$failedAt = $this->store->pullFailedAt();
			// no usable ruleset since a pull failed (the stand-in for a refused record, fetched now): asked again after RETRY, as with no record
			// at all, never only after the interval
			$waiting = $current !== null && $current->usable === false && $failedAt !== 0 && $failedAt <= $now;
			if($force === false && $refused === false && $current !== null && $this->store->pullForced() === false && $current->fetchedAt + $this->interval > $now
				&& $waiting === false)
			{
				return self::PULL_SKIPPED;
			}
			// a pull that failed less than RETRY ago holds this one off, forced by a request or not; a failure that lies ahead (the clock
			// set back) holds nothing
			if($force === false && $failedAt !== 0 && $failedAt <= $now && $now < $failedAt + self::RETRY)
			{
				return self::PULL_SKIPPED;
			}
			// an answer no later request could read (no APCu, a file that cannot be written): the door is not asked for it, on any request
			if($this->store->keeps() === false)
			{
				$this->store->pullFailed($now);
				// where not even the hold-off is kept (no folder to write in), this process says it once per RETRY, not on every request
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
			
			return $pulled;
		}
		catch(Throwable $e)
		{
			$this->log('pull failed: ' . $e->getMessage());
			$this->store->pullFailed($now);
			
			return self::PULL_FAILED;
		}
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
		// the digest as the ETag: an unchanged ruleset answers 304
		if($current !== null && $current->digest !== '')
		{
			$headers[] = 'If-None-Match: "' . $current->digest . '"';
		}
		$response = ($this->http ?? Closure::fromCallable([$this, 'transport']))($this->url . self::DOOR, $headers, $this->timeoutMs);
		$status = (int)($response['status'] ?? 0);
		// never the stand-in for a refused record: no If-None-Match went out for it, so a 304 is no answer to this pull
		if($status === 304 && $current !== null && $current->isRefused() === false)
		{
			// only a record that read back sealed is renewed, and it is sealed again
			$renewed = $current->withFetchedAt($now, self::header($response, self::HEADER_VERSION));
			
			return $this->stored(static fn(?Ruleset $latest, int $revision): Ruleset => $renewed->carrying($latest, $now)->after($revision), $current)
				?? self::PULL_UNCHANGED;
		}
		// codesafe refusing this key (rotated, its project switched off or deleted) over the connection the site trusts, not a
		// site cut off: every rule lifts, as on a contract this kernel does not know, and the interval applies
		if($status === 401 && self::refusesKey($response))
		{
			$this->log('pull answered 401: the door refuses this key, every rule lifted until it answers');
			$refused = Ruleset::refused($now, $this->platformNames());
			
			return $this->stored(static fn(?Ruleset $latest, int $revision): Ruleset => $refused->after($revision), $current) ?? self::PULL_REFUSED;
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
		$ruleset = Ruleset::fromPayload($payload, $now, self::header($response, 'X-Shield-Sha256'),
			self::header($response, self::HEADER_VERSION), $this->platforms);
		// stored even when unusable, so an unknown contract is not fetched again on every tick; with the step backs, offers and vouches of
		// the record before it that still hold: the same machine decision served again to block
		$unstored = $this->stored(static fn(?Ruleset $latest, int $revision): Ruleset => $ruleset->carrying($latest, $now)->after($revision), $current);
		if($unstored !== null)
		{
			return $unstored;
		}
		if($ruleset->dropped !== [])
		{
			$this->log('pull kept ' . count($ruleset->rules) . ' rules and left out rule ' . implode(', ', $ruleset->dropped) . ': past the '
				. Ruleset::RULES_MAX . ' match and rate rules or ' . Ruleset::VPATCHES_MAX . ' vpatches a kernel keeps, or refused by its own checks');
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
			$written = $this->store->write($build($latest ?? $current, Ruleset::revisionOf($shared ?? []))->toRecord($this->sealKey));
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
			$this->store->keep($build($latest ?? $current, Ruleset::revisionOf($shared ?? []))->toRecord($this->sealKey));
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
		$ruleset = Ruleset::fromRecord($record, $this->sealKey, $this->platformNames());
		if($ruleset === null && is_array($record))
		{
			$file = $this->store->fromFile($this->sealed(...));
			$read = Ruleset::fromRecord($file, $this->sealKey, $this->platformNames());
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
		// values: its walk never spends what a named value is read with. The pull marked it (`walks`, Ruleset::weighed()), so no
		// request reads a rule's conditions to order it
		$ranked = [[], [], [], []];
		foreach($rules as $rule)
		{
			$ranked[(Ruleset::blocks($rule['mode'] ?? '') ? 0 : 2) + (($rule['walks'] ?? false) === true ? 1 : 0)][] = $rule;
		}
		
		return array_merge(...$ranked);
	}
	
	/** whether a vpatch reads a wildcard: a target or a decode step naming `*`, or a bracket left empty (`a[]`) */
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
					if(is_string($name) && (str_contains($name, '*') || str_contains($name, '[]')))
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
	 * the rule judged, never the request. It is judged as the caller its code
	 * runs as (callerOf()). A rule's answer is kept for the request: tally()
	 * reads what judge() read
	 *
	 * @return ?array{matched: string, resolved: bool, unread: bool}
	 */
	public static function patched(
		array $rule,
		Facts $facts,
	): ?array
	{
		return self::keptFor('patched', $rule, $facts, static fn(): ?array => self::patchedNow($rule, self::callerOf($rule, $facts)));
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
		$reads = [$rule['who'] ?? '', $rule['conditions'] ?? []];
		[$read, $answer] = $facts->kept($kind . ':' . $id, static fn(): array => [$reads, $compute()]);
		
		return $read === $reads ? $answer : $compute();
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
				if(method_exists($platform, 'namesHandler') === false || $platform->namesHandler($rule, $facts) === true)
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
			foreach(isset($entry[Ruleset::GROUP_ANY]) ? (array)$entry[Ruleset::GROUP_ANY] : [$entry] as $member)
			{
				if((((array)$member)['target'] ?? '') === 'method')
				{
					return self::namesHandler($rule, $facts);
				}
			}
		}
		
		return true;
	}
	
	/**
	 * patched(), computed
	 *
	 * @return ?array{matched: string, resolved: bool, unread: bool}
	 */
	protected static function patchedNow(
		array $rule,
		Facts $facts,
	): ?array
	{
		// whether the rule names a handler whose method the app decides, which says what its method condition reads (values())
		$handled = self::handles($rule, $facts);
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
		// whether a condition went unread because the visitor sent more than the request may read: it holds without a pin
		$padded = false;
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
		foreach($uploads === [] ? $entries : [...$entries, ...$uploads] as $entry)
		{
			try
			{
				$hit = self::held((array)$entry, $facts, $handled);
			}
			catch(Throwable)
			{
				// a module or a test that throws costs this entry alone: unread, and it pins nothing
				$hit = ['matched' => '', 'resolved' => false, 'unread' => true, 'frame' => false];
			}
			if($hit === null)
			{
				return null;
			}
			if($hit['unread'] ?? false)
			{
				$unread = true;
				$padded = $padded || ($hit['padded'] ?? false);
			}
			else
			{
				$resolved = $resolved && $hit['resolved'];
			}
			// a module's frame it could not read still names the handler family (an XML-RPC call is xmlrpc.php's whatever it holds)
			$pinned = $pinned || (($hit['resolved'] || (($hit['unread'] ?? false) && $hit['frame'])) && self::pins((array)$entry, $facts->platforms));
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
		
		return ['matched' => $matched !== '' ? $matched : $framed, 'resolved' => $resolved && ($unread === false || $pinned || $padded), 'unread' => $unread];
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
	
	/** whether an entry reads an upload's contents — a plain condition: a group never holds one (Ruleset::entryWellFormed) */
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
	 * @return ?array{matched: string, resolved: bool, unread?: true}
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
		return $facts->keptShared('upload:' . hash('xxh3', $names . "\0" . serialize($condition)), static fn(): ?array => self::conditionNow($condition, $facts));
	}
	
	/**
	 * condition(), computed
	 *
	 * @return ?array{matched: string, resolved: bool, unread?: true}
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
		// before exists and nonce_invalid: an unread body is neither absent nor missing its nonce; past what the kernel reads
		// of what the visitor sent it is padded (Facts::jsonPadded())
		if(str_starts_with($target, 'json:') && $facts->jsonUnread())
		{
			return ['matched' => '', 'resolved' => false, 'unread' => true, 'padded' => $facts->jsonPadded()];
		}
		// a module's target over what the module did not read whole (WordPress's XML-RPC call past its bounds): the same,
		// padded, as the module's bounds are on the visitor's size
		if(self::moduleUnread($target, $facts))
		{
			return ['matched' => '', 'resolved' => false, 'unread' => true, 'padded' => true];
		}
		// what the kernel did not read — the decode steps' values past the request's budget (Facts::DECODED_BUDGET) or a step's own
		// bound, a form's pairs past Facts::FORM_CAP — may hold what no value read did: the condition holds unanswered and says so,
		// padded where the visitor's size left it unread ($over), for patched() to answer
		$cut = ['matched' => '', 'resolved' => false, 'unread' => true];
		$over = $cut + ['padded' => true];
		$formCut = self::readsForm($target) && $facts->formUnread();
		$test = (string)$condition['test'];
		$upload = str_starts_with($target, 'file-content:') ? substr($target, strlen('file-content:')) : null;
		if($upload !== null && $test === 'exists')
		{
			// an upload is there whether or not it is read: its bytes are never needed
			return self::uploaded($facts, $upload) ? ['matched' => '', 'resolved' => true] : null;
		}
		// unreadable: an upload the host could not read — the host's failure, never a cap; $fileCut: one past the upload budget
		[$values, $unreadable, $fileCut] = match(true)
		{
			$upload !== null => self::contents($facts, $upload, Facts::fileWeight($test, self::patternOf($condition), ($condition['ci'] ?? true) === true),
				self::holdsOn($test, $condition)),
			// the folder's index the server runs is no reading a `not_` test turns: GET / stays the home page to `not_in ["/"]`
			$target === 'path' => [self::pathValues($facts, str_starts_with($test, 'not_') === false), false, false],
			default => [self::values($target, $facts, $handled), false, false],
		};
		// a path reading beyond the URI decoded whole reads a long value within a regex budget of its own (Facts::spendRegex())
		$first = $target === 'path' ? $facts->cutPaths() : null;
		if($test === 'exists')
		{
			return $values === [] ? ($formCut ? $over : null) : ['matched' => $values[0], 'resolved' => true];
		}
		if($test === 'nonce_invalid')
		{
			// no nonce sent is an invalid one, unless the form or the upload it would be in was cut
			if($values === [])
			{
				return $formCut || $fileCut ? $over : ['matched' => '', 'resolved' => true];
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
		// whether a value went unread because the visitor sent more than the request may read (regexFind()'s `padded`, a
		// decode step's bound, a json: walk past the budget, an upload past Facts::FILE_BUDGET)
		$padded = $fileCut || (str_starts_with($target, 'json:') && self::jsonPicked($facts, substr($target, strlen('json:')))[1]);
		$short = $padded;
		if($test === 'unsafe_html')
		{
			// the first value the filter changes; a value it cannot judge keeps the match unanswered
			$pending = null;
			foreach($values as $value)
			{
				[$decodedValues, $partly] = $steps === [] ? [[$value], false] : self::decodedOnce($value, $steps, $facts);
				$short = $short || $partly;
				$padded = $padded || $partly;
				foreach($decodedValues as $decoded)
				{
					// the host's filter costs the budget its weight, decoded or not; past it the rest is the visitor's padding
					if($facts->spend(Facts::HOST_TEST_WEIGHT) === false)
					{
						return $over;
					}
					$unsafe = $facts->htmlUnsafe($decoded);
					if($unsafe === true)
					{
						return ['matched' => $decoded, 'resolved' => true];
					}
					$pending ??= $unsafe === null ? $decoded : null;
				}
			}
			// what a step left unread, or an upload past the budget, may hold
			if($short)
			{
				return $padded ? $over : $cut;
			}
			
			// an upload the host could not read is a value the filter could not judge
			return $pending === null && $unreadable === false ? ($formCut ? $over : null) : ['matched' => $pending ?? '', 'resolved' => false];
		}
		foreach($values as $value)
		{
			[$decodedValues, $partly] = $steps === [] ? [[$value], false] : self::decodedOnce($value, $steps, $facts);
			$short = $short || $partly;
			$padded = $padded || $partly;
			foreach($decodedValues as $decoded)
			{
				// every value tested costs the budget one, decoded or not: a body of a million short values is no cheaper to
				// test, and what lies past the budget is the visitor's padding
				if($facts->spend() === false)
				{
					return $over;
				}
				// an upload's regex runs over all of it, which its weight keeps short; any other value's past Facts::REGEX_SUBJECT_CAP may go unread without the JIT
				$valuePadded = false;
				$passed = $test === 'regex' || $test === 'not_regex'
					? self::regexAnswer($test, $decoded, $condition, $upload !== null, $facts, $first !== null && in_array($value, $first, true) === false, $valuePadded)
					: self::passes($test, $decoded, $condition, $facts->host());
				$padded = $padded || $valuePadded;
				if($passed === true)
				{
					return ['matched' => $decoded, 'resolved' => true];
				}
				// a pattern PCRE gave up on (its JIT stack, its backtrack or recursion limit) answered neither yes nor no, whatever it read:
				// `(ab)+c` does on 16 KiB of `ab` under the JIT; so did one that read only the first KiB of a value without the JIT
				$short = $short || $passed === null;
			}
		}
		// what a step left unread, an upload past the budget or a value past a pattern's reach may hold; padded, it holds wherever
		// the rule runs (patchedNow())
		if($short)
		{
			return $padded ? $over : $cut;
		}
		
		// an upload the host could not read may hold what no value read did
		return $unreadable ? ['matched' => '', 'resolved' => false] : ($formCut ? $over : null);
	}
	
	/** whether a target reads the form: `body:`, `body-keys:`, and `request:`, which reads it beside the query */
	protected static function readsForm(
		string $target,
	): bool
	{
		return str_starts_with($target, 'body:') || str_starts_with($target, 'body-keys:') || str_starts_with($target, 'request:');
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
	 * namesHandler()), the method sent too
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
			return $handled ? $methods : array_values(array_unique([...$methods, strtoupper($facts->method)]));
		}
		if($target === 'path')
		{
			return self::pathValues($facts, true);
		}
		$platform = Ruleset::targetOf($target, $facts->platforms);
		if($platform !== null)
		{
			// read once per request: WordPress's routes are read off every spelling of the URI, for each rule that names one
			return $facts->kept('values:' . $platform->name() . "\0" . $target, static fn(): array => $platform->values($target, $facts));
		}
		[$prefix, $name] = explode(':', $target, 2) + [1 => ''];
		// Facts::$headers is keyed by lowercase name
		$header = strtolower($name);
		
		$values = match($prefix)
		{
			'query' => self::pick($facts->query, $name),
			'request' => self::requested($facts, $name),
			'body' => self::pick($facts->form(), $name),
			'json' => self::jsonPicked($facts, $name)[0],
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
			return array_values(array_unique([...$paths, ...($ran === '' ? [] : [$ran]), ...($long === '' ? [] : [$long]), ...$facts->wholePaths()]));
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
			if($path === $folder || (str_ends_with($path, $folder) && str_starts_with($path, $folder) === false) || $path === $name || str_starts_with($path, $name . '/'))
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
	 * nothing the test could hold on (scannedOut()). A failed upload, with
	 * no temp path, never reached the app and is not there. A batch's
	 * sub-request has none of its own: its handler reads its batch's,
	 * through the batch's own reads
	 *
	 * @param ?Closure(string): bool $holds
	 * @return array{list<string>, bool, bool}
	 */
	public static function contents(
		Facts $facts,
		string $name,
		int $weight = 1,
		?Closure $holds = null,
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
			if(Facts::FILE_TEST_MIN > $facts->fileRemaining())
			{
				$cut = true;
				
				continue;
			}
			// asked for no more than this test may still read: a longer upload answers its length and stays on disk
			$content = $facts->fileContent($path, intdiv($facts->fileRemaining(), $weight));
			$unread = $unread || $content === null;
			// checked before it is spent: an upload cut leaves the budget to a smaller one after it
			if(is_string($content) && $facts->spendFile(max(strlen($content) * $weight, Facts::FILE_TEST_MIN)))
			{
				$contents[] = $content;
			}
			// past what its weight reads: cut, unless its bytes tell the test cannot hold on it
			elseif($content !== null && self::scannedOut($facts, $path, $content, $holds) === false)
			{
				$cut = true;
			}
		}
		$outer = $facts->outer();
		if($outer === null)
		{
			return [$contents, $unread, $cut];
		}
		// read once per request, however many sub-requests reach the rule
		[$outers, $outerUnread, $outerCut] = self::contents($outer, $name, $weight, $holds);
		
		return [[...$contents, ...$outers], $unread || $outerUnread, $cut || $outerCut];
	}
	
	/**
	 * Whether an upload past what its test's weight reads holds nothing the
	 * test could hold on: read whole within what the budget left and
	 * charged as a literal test reads it, $holds false — it has no match
	 * then. A test that cannot tell from the bytes ($holds null), or an
	 * upload past what the budget left, stays cut
	 *
	 * @param ?Closure(string): bool $holds
	 */
	protected static function scannedOut(
		Facts $facts,
		string $path,
		string|int $content,
		?Closure $holds,
	): bool
	{
		if($holds === null)
		{
			return false;
		}
		// the length a heavier test was refused: asked again for all the budget left
		$whole = is_int($content) ? $facts->fileContent($path, $facts->fileRemaining()) : $content;
		
		return is_string($whole) && $facts->spendFile(max(strlen($whole), Facts::FILE_TEST_MIN)) && $holds($whole) === false;
	}
	
	/**
	 * What tells from an upload's bytes whether a test could hold on it
	 * (scannedOut()): `has_markup` needs one of `<`, `=`, `:` or `&` (a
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
			return static fn(string $bytes): bool => strpbrk($bytes, '<=:&') !== false;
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
				&& (($weighs['literals'] ?? []) === [] || self::lacksLiterals($bytes, $weighs['literals'], $scanned) === false);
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
		foreach(self::reached($bag, $name) as $node)
		{
			self::leaves($node, $values);
		}
		
		return $values;
	}
	
	/**
	 * The nodes a name reaches in a bag, in each shape a parser holds it in:
	 * nested (PHP, qs); `a[b]` as its own key (the Node twin's querystring
	 * and urlencoded with extended:false, `a[]` too); the brackets past qs's
	 * depth kept as one key (`a[b][c][d][e][f][g]` is f's `[g]`); `a.b`
	 * nested as qs's allowDots nests it, beside its own key — the Node
	 * twin's, so a bag handed over by a framework reads alike in both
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
				// a wildcard past the walk is no key a parser keeps
				if($at > 0 && array_filter($rest, static fn(string $segment): bool => $segment === '' || str_ends_with($segment, '*')) !== [])
				{
					continue;
				}
				$key = $at === 0 ? $name : '[' . implode('][', $rest) . ']';
				foreach(self::walk([$bag], array_slice($segments, 0, $at)) as $node)
				{
					if(is_array($node) && array_key_exists($key, $node))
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
	 * The keys of the arrays at a name ('' = the bag's own) — a key is input too
	 *
	 * @return list<string>
	 */
	public static function keys(
		array $bag,
		string $name,
	): array
	{
		$keys = [];
		foreach(self::walk([$bag], self::segments($name)) as $node)
		{
			if(is_array($node))
			{
				foreach(array_keys($node) as $key)
				{
					$keys[] = (string)$key;
				}
			}
		}
		
		return $keys;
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
		int &$left = PHP_INT_MAX,
	): array
	{
		if(is_array($json) === false || $path === '')
		{
			return [];
		}
		$values = [];
		foreach(self::walk([$json], explode('.', $path), $left) as $node)
		{
			self::leaves($node, $values, $limit, $left);
			if(count($values) >= $limit || $left < 0)
			{
				break;
			}
		}
		
		return $values;
	}
	
	/**
	 * A json: target's values once a request, its walk within what the
	 * request's walks may still visit (Facts::walkRemaining()): each key a
	 * wildcard reads and each node under a value reached costs
	 * Facts::WALK_BUDGET one, so a hundred wildcard spellings over a
	 * document of a million leaves walk what one budget reads, not a million
	 * each. [values, cut]: cut where the walk stopped at the budget, so what
	 * lies past it went unread, the visitor's padding
	 *
	 * @return array{list<string>, bool}
	 */
	protected static function jsonPicked(
		Facts $facts,
		string $name,
	): array
	{
		return $facts->kept('jsonPicked:' . $name, static function() use ($facts, $name): array
		{
			$start = $facts->walkRemaining();
			$left = $start;
			$values = self::pickJson($facts->json(), $name, PHP_INT_MAX, $left);
			// what the walk visited is spent; a cut walk spent all there was, so every later walk is cut at once
			$facts->spendWalk($left < 0 ? $start + 1 : $start - $left);
			
			return [$values, $left < 0];
		});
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
	
	/**
	 * the nodes the segments reach from the given ones; a segment ending in `*`, or empty, takes every key with that
	 * prefix. $left (pickJson()) is charged a key read there, and the walk stops where it runs out, reaching nothing
	 */
	protected static function walk(
		array $nodes,
		array $segments,
		int &$left = PHP_INT_MAX,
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
						if(--$left < 0)
						{
							return [];
						}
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
	 * every scalar under a node, as the string a test reads, until $values holds $limit of them: the rest is never built;
	 * $left (pickJson()) is charged each node read under the one given, which its walk paid for, and the walk stops where
	 * it runs out
	 */
	protected static function leaves(
		mixed $node,
		array &$values,
		int $limit = PHP_INT_MAX,
		int &$left = PHP_INT_MAX,
	): void
	{
		if(count($values) >= $limit || $left < 0)
		{
			return;
		}
		if(is_array($node))
		{
			foreach($node as $child)
			{
				if(--$left < 0)
				{
					return;
				}
				self::leaves($child, $values, $limit, $left);
				if(count($values) >= $limit || $left < 0)
				{
					return;
				}
			}
			
			return;
		}
		$values[] = match(true)
		{
			$node === true => '1',
			$node === false, $node === null => '',
			is_float($node) => self::numberText($node),
			is_scalar($node) => (string)$node,
			default => '',
		};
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
			[$values, $cut] = self::decoded($value, $steps, $facts->platforms, $limit, $meter);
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
		if(strlen($value) + Facts::SPARED_STEP_COST > $facts->sparedRemaining() && $facts->hasShared(self::decodedLength($value, $steps, $facts)) === false)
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
				[$out, $short] = self::step($step, $one, $platform, $room);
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
	 * step over a value past Facts::JSON_CAP). A step none of the core's is
	 * the module's that decodes it; one no module given reads yields nothing
	 *
	 * @return array{list<string>, bool}
	 */
	protected static function step(
		string $step,
		string $value,
		?Platform $platform = null,
		int $room = PHP_INT_MAX,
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
			// not decoded past the cap, as a JSON body is not: a megabyte costs the request its decoding, not a 9 MB value
			if(strlen($value) > Facts::JSON_CAP)
			{
				return [[], true];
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
				self::leaves($json, $values, $room);
				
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
	
	/** one value under one test — the literal ops fold ASCII, as a match rule's do */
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
			'in' => self::among($value, (array)$expected, $ci),
			'not_in' => self::among($value, (array)$expected, $ci) === false,
			'prefix' => self::match(['op' => Ruleset::OP_PREFIX, 'value' => $text, 'ci' => $ci], $value) !== null,
			'suffix' => self::endsWith($value, $text, $ci),
			'contains' => self::match(['op' => Ruleset::OP_CONTAINS, 'value' => $text, 'ci' => $ci], $value) !== null,
			'regex' => self::match(['op' => Ruleset::OP_REGEX, 'value' => $text, 'ci' => $ci], $value) !== null,
			'not_prefix' => self::match(['op' => Ruleset::OP_PREFIX, 'value' => $text, 'ci' => $ci], $value) === null,
			'not_suffix' => self::endsWith($value, $text, $ci) === false,
			'not_contains' => self::match(['op' => Ruleset::OP_CONTAINS, 'value' => $text, 'ci' => $ci], $value) === null,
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
	 * after a quote, `=` or `(` once control characters and spaces are
	 * squeezed out, as a browser reads a URL
	 */
	public static function markup(
		string $value,
	): bool
	{
		foreach([$value, self::referencesDecoded($value)] as $text)
		{
			if(preg_match('~<[a-zA-Z!/?]~', $text) === 1 || preg_match('~[\x09-\x0d\x20"\'`/]on[a-zA-Z]+[\x09-\x0d\x20]*=~i', $text) === 1)
			{
				return true;
			}
			$squeezed = (string)preg_replace('~[\x00-\x20]+~', '', $text);
			if(preg_match('~(?:^|["\'`=(])(?:javascript|vbscript|data):~i', $squeezed) === 1)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** a value with its numeric character references to ASCII decoded, and the named ones markup is written with */
	protected static function referencesDecoded(
		string $value,
	): string
	{
		$value = (string)preg_replace_callback('~&#(?:[xX]0*([0-9a-fA-F]{1,6})|0*([0-9]{1,7}));?~', static function(array $reference): string
		{
			$code = ($reference[1] ?? '') !== '' ? (int)hexdec($reference[1]) : (int)$reference[2];
			
			return $code < 128 ? chr($code) : $reference[0];
		}, $value);
		
		return str_ireplace(['&lt;', '&gt;', '&quot;', '&apos;', '&colon;', '&lpar;', '&rpar;', '&tab;', '&newline;', '&amp;'],
			['<', '>', '"', "'", ':', '(', ')', "\t", "\n", '&'], $value);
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
		$jit ??= Facts::jit();
		$name = ($jit ? 'j' : '') . ($ci ? 'i:' : ':') . $value;
		if(isset($built[$name]) === false && count($built) >= self::WEIGHTS_KEPT)
		{
			$built = [];
		}
		
		return $built[$name] ??= '~' . ($jit ? '' : '(*NO_JIT)') . (string)preg_replace('#(?<!\\\\)((?:\\\\\\\\)*)~#', '$1\\~', $value) . '~D'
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
	 * A regex or not_regex test over a value as a condition reads it
	 * (regexFind()): true or false, null where the answer is not known,
	 * which leaves the condition unread, $padded saying whether the visitor
	 * sent more than the request may read; an upload's whole ($whole),
	 * within its weight; a path reading beyond the URI decoded whole
	 * ($extra) within a budget of its own
	 */
	protected static function regexAnswer(
		string $test,
		string $subject,
		array $condition,
		bool $whole,
		Facts $facts,
		bool $extra = false,
		bool &$padded = false,
	): ?bool
	{
		$value = $condition['value'] ?? '';
		$found = self::regexFind(is_string($value) ? $value : '', ($condition['ci'] ?? true) === true, $subject, $whole, $facts, $extra, $condition['weighs'] ?? null);
		if($found['unread'])
		{
			$padded = $found['padded'];
			
			return null;
		}
		
		return $test === 'regex' ? $found['found'] !== null : $found['found'] === null;
	}
	
	/**
	 * A regex over a subject: `found`, the fragment it matched, null for
	 * none; `unread`, whether that answer is not known; `padded`, whether
	 * what left it unknown was the subject's size — the visitor's choice —
	 * so a blocking match rule refuses it (Kernel::decide()); `error`,
	 * whether PCRE refused the pattern or gave up on it. A pattern that runs
	 * in a line here (linearHere(): none with a quantifier, under the JIT
	 * one whose early exit it keeps, anywhere a lean one) reads all of a
	 * subject, with the request's $facts within what the request may still
	 * spend (Facts::spendLinear(), its own budget for a spelling or path
	 * reading beyond the URI decoded whole: $extra), its bytes weighted by
	 * the pattern's cost (linearWeighted(), widthWeighted()); past it the
	 * value is unread, padded. Any other quantified pattern reads all of a subject up to
	 * Facts::REGEX_SUBJECT_CAP, charged to Facts::REGEX_READ_BUDGET, and a
	 * longer one whole within Facts::spendRegex() up to
	 * Facts::REGEX_WHOLE_MAX_INTERPRETED weighted bytes and
	 * Facts::REGEX_WHOLE_BYTES_INTERPRETED bytes; else only its first KiB,
	 * where no match leaves it unread — as does a match the cut ended for
	 * a pattern that reads the subject's end, and a value past
	 * Facts::REGEX_READ_BUDGET. Each is padded: the subject holds every set
	 * the pattern needs, so a match may lie in what was not read, and its
	 * length is the visitor's choice. A limit PCRE gave up on is not.
	 * Before any of it, a subject without a byte of a set every match holds
	 * one of (RegexGate::needs()), or without any run every match holds one
	 * of whole (RegexGate::literals()), has no match, which a scan of it
	 * tells, charged to the linear budget as it reads (needsWeighted()) unless the
	 * linear read that follows weighs its bytes more: read whole, at any
	 * length. `whole` reads all of it, as an upload is read
	 * within its weight; $stored, what the pull weighed the pattern at
	 * (Ruleset::weighed(), unpacked())
	 *
	 * @return array{found: ?string, unread: bool, error: bool, padded: bool}
	 */
	protected static function regexFind(
		string $value,
		bool $ci,
		string $subject,
		bool $whole,
		?Facts $facts = null,
		bool $extra = false,
		mixed $stored = null,
	): array
	{
		$weighs = self::unpacked($stored, $value, $ci);
		// a pattern whose every branch opens with `^` reads its reach and the byte after (a `\b` there) alone: the rest is
		// neither scanned nor charged, as the engine starts it once
		$reach = $weighs['reach'] ?? null;
		if($reach !== null && strlen($subject) > $reach + 1)
		{
			$subject = substr($subject, 0, $reach + 1);
		}
		// asked once a read: the setting picks the engine, its budget and the pattern's text
		$jit = Facts::jit();
		$length = strlen($subject);
		$scanned = 0;
		$lacks = $weighs['needs'] !== [] && self::lacks($subject, $weighs['needs'], $scanned);
		// a run every match holds whole, searched where every set was found; a weighing without one searches nothing
		if($lacks === false && ($weighs['literals'] ?? []) !== [])
		{
			$lacks = self::lacksLiterals($subject, $weighs['literals'], $scanned);
		}
		$linear = $lacks === false && self::linearHere($weighs, $jit);
		// the scan is a read, charged unless a whole read charged below weighs each of its bytes more: past what the request
		// may read the value is unread, as any read past it
		if($whole === false && $facts !== null && $scanned > 0 && ($lacks || $linear === false)
			&& $facts->spendLinear(self::needsWeighted($scanned, $jit), $extra, $jit) === false)
		{
			return ['found' => null, 'unread' => true, 'error' => false, 'padded' => true];
		}
		if($lacks)
		{
			return ['found' => null, 'unread' => false, 'error' => false, 'padded' => false];
		}
		// cut BEFORE the engine sees it: the interpreter's backtracking runs within pcre.backtrack_limit at every start,
		// and the JIT's too where it has no early exit (RegexGate::loops()); a lean pattern reads past it only within a
		// request's budget
		$cut = $whole === false && $length > Facts::REGEX_SUBJECT_CAP
			&& ($facts === null ? $weighs['width'] === null && ($jit === false || $weighs['loops']) : $linear === false);
		if($whole === false && $facts !== null)
		{
			if($linear)
			{
				// read whole within the request's budget: past it the visitor sent more than any request may have read
				$weighted = $weighs['width'] === null ? self::linearWeighted($subject, $weighs, $value, $jit) : self::widthWeighted($subject, $weighs, $jit);
				if($facts->spendLinear($weighted, $extra, $jit) === false)
				{
					return ['found' => null, 'unread' => true, 'error' => false, 'padded' => true];
				}
			}
			elseif($cut)
			{
				$weighted = self::weighted($length, $value, $ci, $weighs);
				$cut = $length > Facts::REGEX_WHOLE_BYTES_INTERPRETED || $weighted > Facts::REGEX_WHOLE_MAX_INTERPRETED || $facts->spendRegex($weighted, $extra) === false;
			}
			// a value up to the cap, or the KiB a cut reads, is charged to the request's read budget: past it the answer is not
			// known, and the values that spent it are the visitor's, so it is padded
			$read = min($length, Facts::REGEX_SUBJECT_CAP);
			// never less than READ_COST_MIN a KiB: what the cost model weighs light still costs the interpreter its reads
			if($linear === false && ($cut || $length <= Facts::REGEX_SUBJECT_CAP)
				&& $facts->spendRead(max(self::weighted($read, $value, $ci, $weighs), intdiv($read * Facts::READ_COST_MIN + 1023, 1024))) === false)
			{
				return ['found' => null, 'unread' => true, 'error' => false, 'padded' => true];
			}
		}
		$pattern = self::regexPattern($value, $ci, $jit);
		// @: a pattern PCRE refuses warns and returns false, as does one it gives up on
		$found = @preg_match($pattern, $cut ? substr($subject, 0, Facts::REGEX_SUBJECT_CAP) : $subject, $match, PREG_OFFSET_CAPTURE);
		if($found === false)
		{
			// never padded: a host's own low pcre.backtrack_limit fails an honest value too
			return ['found' => null, 'unread' => true, 'error' => true, 'padded' => false];
		}
		// a cut that found nothing in a subject holding every set the pattern needs may hide a match past it: padded, as the
		// subject's length is the visitor's choice
		if($found !== 1)
		{
			return ['found' => null, 'unread' => $cut, 'error' => false, 'padded' => $cut];
		}
		// the cut is not the subject's end: a match that reaches it stands only for a pattern that never reads the end —
		// `\.php$` must not match a value whose first KiB happens to end in .php
		if($cut && $match[0][1] + strlen($match[0][0]) >= Facts::REGEX_SUBJECT_CAP && self::readsTheEnd($value))
		{
			return ['found' => null, 'unread' => true, 'error' => false, 'padded' => true];
		}
		
		return ['found' => $match[0][0], 'unread' => false, 'error' => false, 'padded' => false];
	}
	
	/**
	 * Whether a pattern runs in a line on the engine here, so it reads a
	 * value whole within Facts::spendLinear(): one without a quantifier
	 * (RegexGate::width()), under the JIT one whose early exit it keeps
	 * (RegexGate::loops() false), and anywhere a lean one (RegexGate::lean())
	 *
	 * @param array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>} $weighs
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
	 * @param array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>} $weighs
	 */
	public static function linearWeighted(
		string $subject,
		array $weighs,
		string $value,
		?bool $jit = null,
	): int
	{
		$bytes = strlen($subject);
		$jit ??= Facts::jit();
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
		
		return self::needsWeighted($before, $jit) + intdiv(($bytes - $before) * $halves + 1, 2) + $starts * ($start + intdiv(strlen($value) * $quarters + 3, 4));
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
	 * @param array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>} $weighs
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
		$jit ??= Facts::jit();
		$scan = $jit ? $bytes : intdiv($bytes + Facts::WIDTH_SCAN_INTERPRETED - 1, Facts::WIDTH_SCAN_INTERPRETED);
		$quarters = $jit ? Facts::WIDTH_QUARTERS_JIT : Facts::WIDTH_QUARTERS_INTERPRETED;
		
		// every branch a start tries: an alternation's atoms add up (RegexGate::tried())
		return $scan + $starts * (1 + intdiv((int)($weighs['tried'] ?? $weighs['width']) * $quarters + 3, 4));
	}
	
	/**
	 * Whether a subject lacks every byte of one of the sets a pattern needs
	 * (RegexGate::needs()), $scanned the bytes the scans read to tell: each
	 * set's scan stops at its first byte found
	 *
	 * @param list<string> $needs
	 */
	protected static function lacks(
		string $subject,
		array $needs,
		int &$scanned = 0,
	): bool
	{
		$length = strlen($subject);
		$scanned = 0;
		foreach($needs as $set)
		{
			$at = strcspn($subject, $set);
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
	 * What a pattern weighs, asked once per pattern: `width`, its atoms where
	 * it holds no quantifier (RegexGate::width()); `cost`, what one start of
	 * it costs with an unbounded quantifier as RegexGate::RUN_COST_MAX, as a
	 * byte budget weighs it (RegexGate::cost()); `linear`, the same with an
	 * unbounded quantifier read once, what a byte of it costs an engine that
	 * runs it in a line (linearWeighted()); `loops`, whether PCRE's JIT
	 * runs it as slowly as its interpreter does (RegexGate::loops());
	 * `lean`, whether a backtracking engine runs it in a line
	 * (RegexGate::lean()); `first`, the few bytes a match can start on
	 * (RegexGate::firstBytes()); `needs`, the byte sets every match holds a
	 * byte of (RegexGate::needs()); `literals`, the byte runs every match
	 * holds one of whole (RegexGate::literals()). A pattern the gate cannot read costs
	 * RUN_COST_MAX and is not lean; the cache is dropped past WEIGHTS_KEPT
	 *
	 * @return array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>}
	 */
	public static function weighs(
		string $value,
		bool $ci,
	): array
	{
		$name = ($ci ? 'i:' : ':') . $value;
		if(isset(self::$weights[$name]) === false)
		{
			if(count(self::$weights) >= self::WEIGHTS_KEPT)
			{
				self::$weights = [];
			}
			self::$weights[$name] = [
				'width' => RegexGate::width($value, $ci),
				'tried' => RegexGate::tried($value, $ci),
				'reach' => RegexGate::reach($value, $ci),
				'cost' => RegexGate::cost($value, $ci, RegexGate::RUN_COST_MAX) ?? RegexGate::RUN_COST_MAX,
				'linear' => RegexGate::cost($value, $ci, 1) ?? RegexGate::RUN_COST_MAX,
				'loops' => RegexGate::loops($value, $ci),
				'lean' => RegexGate::lean($value, $ci),
				'first' => RegexGate::firstBytes($value, $ci),
				'needs' => RegexGate::needs($value, $ci),
				'literals' => RegexGate::literals($value, $ci),
			];
		}
		
		return self::$weights[$name];
	}
	
	/**
	 * A weighing (weighs()) as a stored record keeps it: its fields listed
	 * in WEIGHS_FIELDS' order and encoded, one string a request reads past
	 * at the cost of its bytes alone, decoded only for a pattern it runs
	 * (unpacked())
	 */
	public static function packed(
		array $weighs,
	): string
	{
		return (string)json_encode(array_map(static fn(string $field): mixed => $weighs[$field] ?? null, self::WEIGHS_FIELDS), JSON_UNESCAPED_SLASHES);
	}
	
	/**
	 * What a pattern weighs by what the pull stored beside it (packed()),
	 * decoded once a process per encoding; anything else stored, or nothing,
	 * is weighed here (weighs())
	 *
	 * @return array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>}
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
			self::$unpacked[$stored] = array_combine(self::WEIGHS_FIELDS, $fields);
		}
		
		return self::$unpacked[$stored];
	}
	
	/**
	 * Bytes a pattern reads weighted by what one start of it costs, over
	 * RegexGate::RUN_COST_MAX and rounded up: one with `+` weighs them at
	 * least once (`\w+x` 1, `\w{1,4}\w+x` 4), one of counts alone by its cost
	 * (`\w{1,4}\w{1,4}x` 1/64). A start in a value shorter than
	 * RUN_COST_MAX reads no further than its end, so there an unbounded
	 * quantifier weighs the value's length: the cost is taken between the
	 * one that reads an unbounded quantifier once and the one that reads it
	 * RUN_COST_MAX times, in step with the length — never less than either
	 * would charge, as the cost grows at least that fast with the reach;
	 * $weighs, what the pull weighed the pattern at
	 *
	 * @param ?array{width: ?int, tried: ?int, reach: ?int, cost: int, linear: int, loops: bool, lean: bool, first: ?string, needs: list<string>, literals: list<string>} $weighs
	 */
	public static function weighted(
		int $bytes,
		string $value,
		bool $ci,
		?array $weighs = null,
	): int
	{
		$weighs ??= self::weighs($value, $ci);
		$cost = $bytes >= RegexGate::RUN_COST_MAX ? $weighs['cost']
			: $weighs['linear'] + intdiv(max($weighs['cost'] - $weighs['linear'], 0) * $bytes + RegexGate::RUN_COST_MAX - 1, RegexGate::RUN_COST_MAX);
		
		return intdiv($bytes * $cost + RegexGate::RUN_COST_MAX - 1, RegexGate::RUN_COST_MAX);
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
		$prefix = @inet_pton($slash === false ? $cidr : substr($cidr, 0, $slash));
		$packed = @inet_pton(trim($address));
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
		for($i = 0, $n = strlen($packed); $i < $n && $bits > 0; $i++, $bits -= 8)
		{
			$mask = $bits >= 8 ? 0xFF : (0xFF << (8 - $bits)) & 0xFF;
			if((ord($packed[$i]) & $mask) !== (ord($prefix[$i]) & $mask))
			{
				return false;
			}
		}
		
		return true;
	}
	
	/** the default transport: curl when it is there, streams otherwise; never throws */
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
				
				return ['status' => $status] + self::split($raw);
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

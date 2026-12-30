<?php
declare(strict_types=1);
// pair c8748803dc647754d770aa7c96b2c91a36867830b098abb8e54f7eaafa100c82: the kernel file beside this one loads this file only where its Kernel::PAIR names the same

/**
 * ovos/codesafe Shield kernel, its pull side: what only a pull runs (the
 * regex gate, the payload's checks, the weighing). The kernel file beside it
 * (Shield.php, or Kernel.php where vendored) loads it the first time a pull
 * or a record of another kernel version needs it; a request that only
 * judges never compiles it. Copy both files together: alone, the kernel
 * file holds every pull and judges by the ruleset it kept (Kernel::paired()).
 */

namespace Ovos\Codesafe\Shield;

use Closure;
use OverflowException;
use Throwable;

use function abs;
use function array_column;
use function array_fill;
use function array_filter;
use function array_is_list;
use function array_key_exists;
use function array_map;
use function array_pop;
use function array_push;
use function array_reduce;
use function array_slice;
use function array_unique;
use function array_values;
use function chr;
use function count;
use function ctype_digit;
use function explode;
use function filter_var;
use function hash;
use function hexdec;
use function in_array;
use function inet_pton;
use function intdiv;
use function is_array;
use function is_bool;
use function is_int;
use function is_string;
use function json_encode;
use function ltrim;
use function max;
use function min;
use function ord;
use function preg_match;
use function preg_match_all;
use function preg_replace;
use function str_contains;
use function str_repeat;
use function str_starts_with;
use function strcmp;
use function strlen;
use function strpos;
use function strtr;
use function substr;
use function substr_count;
use function trim;
use function usort;

use const FILTER_VALIDATE_IP;
use const JSON_UNESCAPED_SLASHES;
use const JSON_UNESCAPED_UNICODE;
use const PHP_INT_MAX;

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
	
	/** Kernel::RUN_COST_MAX, which the judge side reads without loading this file */
	public const RUN_COST_MAX = Kernel::RUN_COST_MAX;
	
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
	
	/** the most words literals() names, each a search of the subject at worst */
	public const LITERALS_MAX = 4;
	
	/** the most spellings a run of literals() crosses before it ends: an alternation's words and the bytes either side of them */
	public const WORDS_MAX = 16;
	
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
	
	/** @var array<string, array{0: ?string, 1: int, 2: bool}> refusal()'s verdicts by case and pattern, each with the steps its first ask charged and whether the floor keeps it (floorOnly()) */
	protected static array $refusals = [];
	
	/** @var array<string, bool> the patterns the pull under way charged (pulling()): true where the pattern fit its budget */
	protected static array $charged = [];
	
	/** the most verdicts kept: more than a ruleset's patterns (Ruleset::RULES_MAX, VPATCHES_MAX) */
	protected const REFUSALS_KEPT = 4096;
	
	/** parsed patterns by case and pattern (tree()): the walks of one pattern share one parse */
	protected static array $trees = [];
	
	/** the most parsed patterns kept: one pattern is weighed at a time, and a parse of 600 bytes holds a few hundred KiB */
	protected const TREES_KEPT = 4;
	
	/** the most ways through its once-read groups lean() follows a branch by (ways()) */
	protected const WAYS_MAX = 16;
	
	/** the most ways a start may read its few-times sets by, which leanBranch() counts as no run: `['"]?`, `\d{1,3}` */
	protected const LEAN_SHORT_MAX = 4;
	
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
	
	/** the REFUSED_ESCAPES a kernel reads past at the floor (floorOnly()): both engines compile them */
	protected const FLOOR_ESCAPES = ['~\\\\0[0-9]~', '~(?<!\\\\)\[(?:\\\\[^S]|[^\\\\\]])*\\\\S~'];
	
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
			$walked = self::$overlapSteps;
			self::$overlapSteps = 0;
			// a refused pattern asked again without the checks the floor reads past, its walks charged too
			$floor = $refusal !== null && self::refusalOf($value, $ci, true) === null;
			if(count(self::$refusals) >= self::REFUSALS_KEPT)
			{
				self::$refusals = [];
			}
			// the cost walk three times: the gate's own, and the two a kernel weighs the pattern by (Kernel::weighs())
			$known = self::$refusals[$name] = [$refusal, strlen($value) * self::STEP_BYTE + $walked + self::$overlapSteps + 3 * self::$costSteps, $floor];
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
	 * Whether the gate refuses a pattern only for a check a kernel reads past
	 * at the floor: an octal escape or `\S` inside a class (FLOOR_ESCAPES), a
	 * group name past GROUP_NAME_MAX, a branch that matches nothing inside a
	 * repeated or optional group, a repetition without its bound (loops()).
	 * They keep the twins alike and PCRE's JIT on its early exit; what a
	 * pattern costs a run is bounded by the checks it passed and by the
	 * floor's reads. Such a rule is kept and read at the floor
	 * (Kernel::weighs()). Never a pattern PCRE does not compile, nor one past
	 * the pull's budget or past STEPS_MAX
	 */
	public static function floorOnly(
		string $value,
		bool $ci = true,
	): bool
	{
		$refusal = self::refusal($value, $ci);
		
		return $refusal !== null
			&& $refusal !== self::pullReason()
			&& (self::$refusals[($ci ? 'i:' : ':') . $value][2] ?? false);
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
	
	/** refusal() of a pattern not asked before; $floor, without the checks a kernel reads past at the floor (floorOnly()) */
	protected static function refusalOf(
		string $value,
		bool $ci,
		bool $floor = false,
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
			if(($floor === false || in_array($pattern, self::FLOOR_ESCAPES, true) === false)
				&& preg_match($pattern, $escapes) === 1)
			{
				return $reason . ' is not in the ' . Ruleset::DIALECT . ' dialect';
			}
		}
		if(self::hasRepeatedName($bare))
		{
			return 'a group name used twice compiles in JavaScript and not in PCRE — name each group once';
		}
		if($floor === false && self::hasLongName($bare))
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
		if($floor === false && self::hasEmptyBranchRepeated($value, $ci))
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
		if($floor === false && self::loops($value, $ci))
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
				if($stack !== []
					&& ($quantifiedInside || $next === '*' || $next === '+' || $next === '{' || $next === '?'))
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
		
		return strlen($digits) > strlen((string)$max)
			|| (strlen($digits) === strlen((string)$max) && strcmp($digits, (string)$max) > 0);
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
				if(($item['max'] === null || $item['max'] > 1)
					&& self::atomsOf($item['branches']) > self::REPEATED_GROUP_ATOMS_MAX)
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
		$texts = array_values(array_filter(
			array_map(self::texts(...), $branches),
			static fn(?array $text): bool => $text !== null,
		));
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
				$item['type'] === 'set'
					&& $item['max'] === 1 => $item['min'] === 0 ? [[], [$item['set']]] : [[$item['set']]],
				$item['type'] === 'group'
					&& $item['min'] === 1
					&& $item['max'] === 1 => self::branchTexts($item['branches']),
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
			$first|= self::startsOf($sequence);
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
	 * Words every match of a pattern holds one of whole, lowercase: in each
	 * branch the best of its runs and of the groups it cannot skip
	 * (sequenceWords()), every branch's together, a word that holds another
	 * dropped (keptWords()). A run is items that each read one ASCII byte (a
	 * letter's other case beside it, under `ci` or in a class) an exact
	 * count, or a group read once whose every branch is such a run
	 * (spellings()), with nothing but zero-width assertions between them:
	 * `\s(?:href|src)=` holds `href=` or `src=`. A subject that holds none of
	 * them, ASCII case folded, cannot match, which a search tells
	 * (Kernel::regexFind()): a page of `<p>` under `<script[^>]*>`, which
	 * holds a byte of every set needs() names. Empty where a branch holds no
	 * word of two bytes, past LITERALS_MAX words, or where the parser cannot
	 * follow the pattern
	 *
	 * @return list<string>
	 */
	public static function literals(
		string $value,
		bool $ci = true,
	): array
	{
		$tree = self::tree($value, $ci);
		
		return $tree === null ? [] : (self::alternationWords($tree)['words'] ?? []);
	}
	
	/**
	 * The most bytes a match of a pattern reads before the word of
	 * literals() it holds starts: the items before its run or group at their
	 * reach, and for a word dropped for one it holds, that one's place in it
	 * (`\s(?:src|extsrc)=` 4). Only there can a start find its word, so a
	 * long subject is read a start at a time around the places its words
	 * stand (Kernel::wordsRead()). Null where an item before a word is
	 * unbounded, or literals() names none
	 */
	public static function literalsBack(
		string $value,
		bool $ci = true,
	): ?int
	{
		$tree = self::tree($value, $ci);
		
		return $tree === null ? null : (self::alternationWords($tree)['back'] ?? null);
	}
	
	/**
	 * literals() and literalsBack() over a parsed alternation: each branch's
	 * best words (sequenceWords()) together, else, past LITERALS_MAX, each
	 * branch's best single word; null where a branch holds none
	 *
	 * @param list<list<array>> $branches
	 * @return ?array{words: list<string>, back: ?int}
	 */
	protected static function alternationWords(
		array $branches,
	): ?array
	{
		$bests = [];
		$singles = [];
		foreach($branches as $sequence)
		{
			$words = self::sequenceWords($sequence);
			if($words === null)
			{
				return null;
			}
			foreach($words['best']['words'] as $word)
			{
				$bests[] = [$word, $words['best']['back']];
			}
			$singles[] = $words['single'] === null ? null : [$words['single']['words'][0], $words['single']['back']];
		}
		
		return self::keptWords($bests) ?? (in_array(null, $singles, true) ? null : self::keptWords($singles));
	}
	
	/**
	 * The words a sequence's every match holds one of: each run of spelled
	 * items (spellings()) as it grows, their spellings crossed in turn up to
	 * WORDS_MAX, a run opening where none ran into it or right past a group;
	 * and each group the sequence cannot skip, its own alternation's words.
	 * `best`, the one whose shortest word is longest, of equals the one of
	 * fewer words, the first of those (betterWords()); `single`, the best of
	 * one word. Each one's `back`: what the items before it read at most
	 * (reachOf()), null once one is unbounded. Null where none holds words
	 * of two bytes
	 *
	 * @param list<array> $sequence
	 * @return ?array{best: array{words: list<string>, back: ?int}, single: ?array{words: list<string>, back: ?int}}
	 */
	protected static function sequenceWords(
		array $sequence,
	): ?array
	{
		// the items that read a byte (a zero-width assertion reads none: the bytes either side of it stay adjacent), each
		// with what the items before it read at most, null once one is unbounded, and its spellings
		$items = [];
		$reach = 0;
		foreach($sequence as $item)
		{
			if($item['type'] === 'zero')
			{
				continue;
			}
			$items[] = [$item, $reach, self::spellings($item)];
			$inner = $item['type'] === 'group' ? self::reachOf($item['branches']) : 1;
			$reach = $reach === null || $item['reach'] === null || $inner === null ? null : $reach + $item['reach'] * $inner;
		}
		$candidates = [];
		foreach($items as $at => [$item, $before, $spellings])
		{
			// a group a match cannot skip holds a word of its own alternation
			if($spellings === null && $item['type'] === 'group' && $item['nullable'] === false)
			{
				$inner = self::alternationWords($item['branches']);
				$candidates[] = $inner === null ? null : ['words' => $inner['words'], 'back' => $before === null || $inner['back'] === null ? null : $before + $inner['back']];
			}
			// a spelled item a run from before reaches opens none: a byte crosses into a run whatever it holds
			$previous = $items[$at - 1] ?? null;
			if($spellings === null || ($previous !== null && $previous[2] !== null && $previous[0]['type'] !== 'group'))
			{
				continue;
			}
			$run = [''];
			for($next = $at; isset($items[$next]) && $items[$next][2] !== null && count($run) * count($items[$next][2]) <= self::WORDS_MAX; $next++)
			{
				$run = self::crossed($run, $items[$next][2]);
				$candidates[] = self::keptWords(array_map(static fn(string $word): array => [$word, $before], $run));
			}
		}
		$candidates = array_values(array_filter(
			$candidates,
			static fn(?array $candidate): bool => $candidate !== null,
		));
		if($candidates === [])
		{
			return null;
		}
		$singles = array_filter($candidates, static fn(array $candidate): bool => count($candidate['words']) === 1);
		
		return ['best' => array_reduce($candidates, self::betterWords(...)), 'single' => array_reduce($singles, self::betterWords(...))];
	}
	
	/**
	 * Every spelling an item reads where it reads a few exact ones,
	 * lowercase: one ASCII byte (literalOf()) an exact count, LITERAL_MAX
	 * bytes at most, or a group read once whose every branch spells, its
	 * zero-width assertions aside, WORDS_MAX spellings at most. Null for any
	 * other item: a count that varies, an optional item, a class
	 *
	 * @return ?list<string>
	 */
	protected static function spellings(
		array $item,
	): ?array
	{
		if($item['min'] !== $item['max'])
		{
			return null;
		}
		if($item['type'] === 'set')
		{
			$byte = self::literalOf($item['set']);
			
			return $byte === null ? null : [str_repeat($byte, min($item['min'], self::LITERAL_MAX))];
		}
		if($item['min'] !== 1)
		{
			return null;
		}
		$spellings = [];
		foreach($item['branches'] as $sequence)
		{
			$spelled = [''];
			foreach($sequence as $inner)
			{
				if($inner['type'] === 'zero')
				{
					continue;
				}
				$each = self::spellings($inner);
				if($each === null || count($spelled) * count($each) > self::WORDS_MAX)
				{
					return null;
				}
				$spelled = self::crossed($spelled, $each);
			}
			array_push($spellings, ...$spelled);
		}
		$spellings = array_values(array_unique($spellings));
		
		return count($spellings) > self::WORDS_MAX ? null : $spellings;
	}
	
	/**
	 * Each of $heads followed by each of $tails, LITERAL_MAX bytes at most,
	 * each once: a spelling cut there keeps its head, which a match holds
	 * whole
	 *
	 * @param list<string> $heads
	 * @param list<string> $tails
	 * @return list<string>
	 */
	protected static function crossed(
		array $heads,
		array $tails,
	): array
	{
		$crossed = [];
		foreach($heads as $head)
		{
			foreach($tails as $tail)
			{
				$crossed[] = substr($head . $tail, 0, self::LITERAL_MAX);
			}
		}
		
		return array_values(array_unique($crossed));
	}
	
	/**
	 * Words found, each with how far into a match it starts at most, as
	 * literals() names them: each once, in order, a word that holds another
	 * dropped, as a match that holds it holds the other; `back`, the farthest
	 * a kept word starts, a dropped word's start and the place in it of the
	 * kept word it holds. Null past LITERALS_MAX words, or where one is
	 * shorter than two bytes
	 *
	 * @param list<array{0: string, 1: ?int}> $found
	 * @return ?array{words: list<string>, back: ?int}
	 */
	protected static function keptWords(
		array $found,
	): ?array
	{
		$words = array_values(array_unique(array_column($found, 0)));
		// many words seldom come down to a few: past these the pairs are not compared
		if(count($words) > self::LITERALS_MAX * self::WORDS_MAX)
		{
			return null;
		}
		$kept = array_values(array_filter($words, static function(string $word) use ($words): bool
		{
			foreach($words as $other)
			{
				if($other !== $word && str_contains($word, $other))
				{
					return false;
				}
			}
			
			return true;
		}));
		if($kept === [] || count($kept) > self::LITERALS_MAX || min(array_map(strlen(...), $kept)) < 2)
		{
			return null;
		}
		$back = 0;
		foreach($found as [$word, $start])
		{
			foreach($kept as $one)
			{
				$at = strpos($word, $one);
				if($at !== false)
				{
					$back = $back === null || $start === null ? null : max($back, $start + $at);
					
					break;
				}
			}
		}
		
		return ['words' => $kept, 'back' => $back];
	}
	
	/**
	 * The better of two candidates for a branch's words (sequenceWords()):
	 * the one whose shortest word is longer, of equals the one of fewer
	 * words, else $best, found first
	 *
	 * @param ?array{words: list<string>, back: ?int} $best
	 * @param ?array{words: list<string>, back: ?int} $other
	 * @return ?array{words: list<string>, back: ?int}
	 */
	protected static function betterWords(
		?array $best,
		?array $other,
	): ?array
	{
		if($best === null || $other === null)
		{
			return $best ?? $other;
		}
		$rank = static fn(array $words): array => [min(array_map(strlen(...), $words['words'])), -count($words['words'])];
		
		return $rank($other) > $rank($best) ? $other : $best;
	}
	
	/**
	 * The word every match of a pattern opens with, and what one start of it
	 * costs: a pattern of one branch that holds an unbounded quantifier, its
	 * opening items (a zero-width assertion reads no byte) each one ASCII
	 * byte at an exact count, two bytes at least, lowercase as literals()
	 * names them. Every match starts where the word stands, ASCII case
	 * folded, and nowhere else, so a subject is read a start at a time
	 * (Kernel::wordRead()). `cost`, cost() at RUN_COST_MAX: one start that
	 * reads that far; `slope`, what each byte a start reads past it adds,
	 * where cost() grows no faster than a line past it (from twice
	 * RUN_COST_MAX to four times by no more than from once to twice);
	 * `free` and `bounded`, how far a start reads (spanOf()); `under`, what
	 * one start reading 1, 2, 4 … 512 bytes costs, with no credit for its
	 * prefix (walked()). Null for any other pattern, or one the parser
	 * cannot follow
	 *
	 * @return ?array{word: string, cost: int, slope: int, under: list<int>, free: string, bounded: int}
	 */
	public static function opening(
		string $value,
		bool $ci = true,
	): ?array
	{
		$tree = self::tree($value, $ci);
		if($tree === null || count($tree) !== 1 || self::holdsUnbounded($tree[0]) === false)
		{
			return null;
		}
		$word = '';
		foreach($tree[0] as $item)
		{
			if($item['type'] === 'zero')
			{
				continue;
			}
			$byte = $item['type'] === 'set' && $item['min'] === $item['max'] ? self::literalOf($item['set']) : null;
			if($byte === null || strlen($word) >= self::LITERAL_MAX)
			{
				break;
			}
			$word.= str_repeat($byte, min($item['min'], self::LITERAL_MAX - strlen($word)));
		}
		if(strlen($word) < 2)
		{
			return null;
		}
		$once = self::cost($value, $ci, self::RUN_COST_MAX);
		$twice = self::cost($value, $ci, 2 * self::RUN_COST_MAX);
		$fourfold = self::cost($value, $ci, 4 * self::RUN_COST_MAX);
		// a cost that grows faster than a line past RUN_COST_MAX has no slope to charge a start by
		if($once === null
			|| $twice === null
			|| $fourfold === null
			|| $fourfold >= self::COST_SATURATION
			|| $fourfold - $twice > 2 * ($twice - $once))
		{
			return null;
		}
		
		$under = [];
		for($reach = 1; $reach < self::RUN_COST_MAX; $reach*= 2)
		{
			$cost = self::startCost($tree[0], $reach);
			if($cost === null)
			{
				return null;
			}
			$under[] = $cost;
		}
		
		return ['word' => $word, 'cost' => $once, 'slope' => intdiv($twice - $once + self::RUN_COST_MAX - 1, self::RUN_COST_MAX), 'under' => $under]
			+ self::spanOf($tree[0]);
	}
	
	/**
	 * Two words with one counted class between them, a pattern's only items
	 * (`select.+from`, `union[\s\S]{0,40}select`): `one` and `two`, each of
	 * bytes read once (literalOf(), lowercase), two bytes at least; `stops`,
	 * the bytes the class leaves out; `min` and `max`, its count, max null
	 * for none. A match starts where `one` stands and holds `two` past at
	 * least `min` and at most `max` bytes of the class, so a long subject is
	 * read by the words' places and the class's stops (Kernel::gapRead()).
	 * Null for any other pattern: a group, an anchor or `\b`, a third item, a
	 * word under two bytes, a class that holds some bytes past ASCII and not
	 * all (the engines need not fold those alike), or one the parser cannot
	 * follow
	 *
	 * @return ?array{one: string, two: string, stops: string, min: int, max: ?int}
	 */
	public static function gap(
		string $value,
		bool $ci = true,
	): ?array
	{
		$tree = self::tree($value, $ci);
		if($tree === null || count($tree) !== 1)
		{
			return null;
		}
		$words = ['', ''];
		$class = null;
		foreach($tree[0] as $item)
		{
			if($item['type'] !== 'set')
			{
				return null;
			}
			// a byte read once belongs to the word the class has not yet passed, or to the one after it
			$byte = $item['min'] === 1 && $item['max'] === 1 ? self::literalOf($item['set']) : null;
			if($byte !== null)
			{
				$words[$class === null ? 0 : 1].= $byte;
				
				continue;
			}
			if($class !== null || $words[0] === '')
			{
				return null;
			}
			$class = $item;
		}
		if($class === null || strlen($words[0]) < 2 || strlen($words[1]) < 2)
		{
			return null;
		}
		$high = substr_count(substr($class['set'], 128), "\1");
		if($high !== 0 && $high !== 128)
		{
			return null;
		}
		// the bytes the class leaves out, in order
		$stops = '';
		for($at = 0; $at < 256; $at++)
		{
			if($class['set'][$at] === "\0")
			{
				$stops.= chr($at);
			}
		}
		
		return ['one' => $words[0], 'two' => $words[1], 'stops' => $stops, 'min' => $class['min'], 'max' => $class['reach']];
	}
	
	/**
	 * What one start of a sequence costs where its unbounded items read
	 * $reach bytes, with no credit for a prefix it must open with (cost()
	 * gives one below RUN_COST_MAX): a start at a place its word stands
	 * passes the prefix. Null past the gate's steps, or at its saturation
	 *
	 * @param list<array> $sequence
	 */
	protected static function startCost(
		array $sequence,
		int $reach,
	): ?int
	{
		self::$stepsLeft = self::STEPS_MAX;
		try
		{
			$cost = self::walked([$sequence], $reach);
			
			return $cost >= self::COST_SATURATION ? null : $cost;
		}
		catch(OverflowException)
		{
			return null;
		}
		finally
		{
			self::$stepsLeft = null;
		}
	}
	
	/**
	 * How far one start of a sequence reads: `free`, the bytes no unbounded
	 * item can read (nor any item of a group that holds one), listed;
	 * `bounded`, the most bytes its other items that can read a free byte
	 * read together. Only those read one, so a start reads no further than
	 * the free byte past `bounded` of them: `.` stops at a line's end, and
	 * `select.+from` over lines reads a line a start
	 *
	 * @param list<array> $sequence
	 * @return array{free: string, bounded: int}
	 */
	protected static function spanOf(
		array $sequence,
	): array
	{
		$read = str_repeat("\0", 256);
		foreach($sequence as $item)
		{
			// a group's set is every byte any item in it reads
			if($item['type'] !== 'zero' && self::holdsUnbounded([$item]))
			{
				$read|= $item['set'];
			}
		}
		$none = str_repeat("\0", 256);
		$bounded = 0;
		foreach($sequence as $item)
		{
			if($item['type'] !== 'zero' && self::holdsUnbounded([$item]) === false && ($item['set'] & ~$read) !== $none)
			{
				$bounded+= self::longest([$item]);
			}
		}
		$free = '';
		for($at = strpos($read, "\0"); $at !== false; $at = strpos($read, "\0", $at + 1))
		{
			$free.= chr($at);
		}
		
		return ['free' => $free, 'bounded' => $bounded];
	}
	
	/**
	 * The most bytes a sequence of items without an unbounded one reads: each
	 * item its max count times one byte, a group's its longest branch
	 *
	 * @param list<array> $sequence
	 */
	protected static function longest(
		array $sequence,
	): int
	{
		$bytes = 0;
		foreach($sequence as $item)
		{
			if($item['type'] === 'zero')
			{
				continue;
			}
			$width = 1;
			if($item['type'] === 'group')
			{
				$width = 0;
				foreach($item['branches'] as $branch)
				{
					$width = max($width, self::longest($branch));
				}
			}
			$bytes+= (int)$item['max'] * $width;
		}
		
		return $bytes;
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
			$out['open']|= $exit['open'];
			$out['chain']|= $exit['chain'];
			$out['choices'] = max($out['choices'], $exit['choices']);
			$out['countSet']|= $exit['countSet'];
			$out['counts'] = max($out['counts'], $exit['counts']);
			$out['costSet']|= $exit['costSet'];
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
		$out['spent'] = min(
			max($spent, $entry + max($grownTotal) - ($out['cost'] > $out['start'] ? $out['cost'] : 0)),
			self::COST_SATURATION,
		);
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
			$first|= $item['set'];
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
					$first|= self::startsOf($each, true);
				}
			}
			else
			{
				$first|= $item['set'];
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
				$inner = self::walkAlternation(
					$item['branches'],
					$state,
					$seen,
					self::follows($sequence, $index, $after),
				);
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
					$inner = self::counted(
						$inner,
						$item['set'],
						$ways,
						$item['min'] === 0 ? 2 : 1,
						$item['min'] > 0 && $item['nullable'] === false,
						$seen,
					);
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
			$atom = $item['type'] === 'set'
				&& $item['min'] === 1
				&& $item['reach'] === 1
				&& self::intersects($state['costSet'], $set);
			[$before, $ways] = [$state['cost'], $state['ways']];
			// with no run going on there is no row, and nothing to end
			$open = str_contains($state['costSet'], "\1");
			$ends = $required && $open && self::intersects($state['costSet'], $set) === false;
			$beside = $open && $required === false && $reach > 1 && self::intersects($state['costSet'], $set) === false;
			// the ways it makes: a count's choices, a large one's too; an unbounded one what $seen weighs it
			$spread = $item['reach'] === null ? $seen['unbounded'] : max(1, min($item['reach'], self::COST_SATURATION) - $item['min'] + 1);
			$state = self::counted(
				$state,
				$set,
				$item['max'] === null ? self::LARGE_COUNT : $choices,
				$choices,
				$required,
				$seen,
				$reach,
				$separated,
				$spread,
			);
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
			$first|= $next['type'] === 'group' ? array_reduce($next['branches'], static fn(string $bytes, array $branch): string => $bytes | self::firstOf($branch), str_repeat("\0", 256)) : $next['set'];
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
			if($item['type'] !== 'set'
				|| $item['min'] !== 1
				|| $item['reach'] !== 1
				|| self::intersects($set, $item['set']) === false)
			{
				break;
			}
			$first??= $item['set'];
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
	 * about 15 ms a MiB). A group read once is each of its branches in its
	 * place (ways()), and the pattern lean where every way through it is:
	 * `(?:sleep|benchmark)\s*\(` reads `sleep\s*\(` and `benchmark\s*\(`,
	 * the bytes either reads read by a few starts of each. False for a
	 * pattern the parser cannot follow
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
			foreach(self::ways($sequence) as $way)
			{
				if(self::leanBranch($way) === false)
				{
					return false;
				}
			}
		}
		
		return true;
	}
	
	/**
	 * A sequence's ways through the groups it reads once (no quantifier):
	 * each group's branch in its place, every combination; the sequence as
	 * it is where there would be more than WAYS_MAX
	 *
	 * @param list<array> $sequence
	 * @return list<list<array>>
	 */
	protected static function ways(
		array $sequence,
	): array
	{
		$ways = [[]];
		foreach($sequence as $item)
		{
			$options = [[$item]];
			if($item['type'] === 'group' && $item['min'] === 1 && $item['max'] === 1)
			{
				$options = [];
				foreach($item['branches'] as $branch)
				{
					array_push($options, ...self::ways($branch));
				}
			}
			$next = [];
			foreach($ways as $way)
			{
				foreach($options as $option)
				{
					$next[] = [...$way, ...$option];
				}
			}
			if(count($next) > self::WAYS_MAX)
			{
				return [$sequence];
			}
			$ways = $next;
		}
		
		return $ways;
	}
	
	/**
	 * lean() for one branch. Its opening is the single bytes it must read
	 * before its first quantified item or group; a set read a few times at
	 * most (`['"]?`) is no quantified item, as no long run of it can hold a
	 * second start, while the ways a start reads such sets by stay
	 * LEAN_SHORT_MAX at most. Two openings keep a second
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
		if(self::holdsUnbounded($sequence) === false
			|| (($sequence[0]['type'] ?? '') === 'zero' && $sequence[0]['anchor'] === '^'))
		{
			return true;
		}
		$opening = [];
		$word = false;
		$quantified = str_repeat("\0", 256);
		$sets = [];
		$opened = true;
		$choices = 1;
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
			// a set read a few times at most is no run a second start can lie in, while the ways such sets give one start
			// stay LEAN_SHORT_MAX at most
			$ways = $item['type'] === 'set' && $item['max'] !== null ? $choices * ($item['max'] - $item['min'] + 1) : PHP_INT_MAX;
			$short = $opened === false && $single === false && $ways <= self::LEAN_SHORT_MAX;
			$choices = $short ? $ways : $choices;
			if($opened)
			{
				$opening[] = $item['set'];
			}
			elseif($single === false && $short === false)
			{
				$quantified|= $item['set'];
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
		$inner['open']|= $state['open'];
		$inner['chain']|= $state['chain'];
		$inner['choices'] = max($inner['choices'], $state['choices']);
		$inner['countSet']|= $state['countSet'];
		$inner['counts'] = max($inner['counts'], $state['counts']);
		$inner['costSet']|= $state['costSet'];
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
			$state['first']??= $set;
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
		$state['cost'] = min(
			$state['base'] * (min($state['atoms'], $state['like'] + 1) + $state['extra']),
			self::COST_SATURATION,
		);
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
		[$state['countSet'], $state['counts']] = self::run(
			$state['countSet'],
			$state['counts'],
			$set,
			$counts,
			$required,
		);
		$cost = $state['cost'];
		$open = str_contains($state['costSet'], "\1");
		$overlaps = self::intersects($state['costSet'], $set);
		$ends = $required && $open && $overlaps === false;
		[$state['costSet'], $state['cost']] = self::costRun(
			$state['costSet'],
			$state['cost'],
			$set,
			$reach,
			$required,
			$separated,
			$state['dup'],
		);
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
				$set|= $member;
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
				$set|= $high < $low ? $all : self::setOf(self::range($low, $high));
				$i+= 3;
				
				continue;
			}
			$set|= self::setOf([ord($value[$i])]);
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
					$set|= $item['set'];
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
 * What only a pull runs of the rules' intake: the payload's checks
 * (fromPayload() and the dialect's *WellFormed()), the threat section, the
 * weighing kept beside each rule and the clocks a payload carries. Ruleset
 * keeps a delegate for each one called from outside the kernel
 */
final class Pull
{
	/** this file's build: the kernel file beside it names the same (Kernel::PAIR), or holds its pulls */
	public const PAIR = 'c8748803dc647754d770aa7c96b2c91a36867830b098abb8e54f7eaafa100c82';
	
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
	): Ruleset
	{
		$usable = ($payload['contract'] ?? null) === Ruleset::CONTRACT
			&& ($payload['dialect'] ?? null) === Ruleset::DIALECT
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
				$kept = ['match' => 0, 'vpatch' => 0, 'address' => 0];
				$caps = [
					'match' => Ruleset::RULES_MAX,
					'vpatch' => Ruleset::VPATCHES_MAX,
					'address' => Ruleset::ADDRESS_RULES_MAX,
				];
				foreach($payload['rules'] as $rule)
				{
					// a match rule that would refuse every visitor is no door's to serve
					$left = self::wellFormed($rule, $platforms) === false
						|| (Ruleset::isVpatch($rule) === false
							&& Ruleset::isRate($rule) === false
							&& self::reachesEverything($rule));
					$slot = $left ? 'match' : self::slotOf($rule);
					if($left || $kept[$slot] >= $caps[$slot])
					{
						// said at the next pull, so the door's count of what a site holds is the site's
						if(is_array($rule) && is_int($rule['id'] ?? null) && count($dropped) < Ruleset::DROPPED_MAX)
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
			// the rules, the threats, the sign-in lists and the limits as they came
			$digest = hash('sha256', (string)json_encode(is_array($payload['rules'] ?? null) ? $payload['rules'] : [], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)
				. (isset($payload['threats']) ? (string)json_encode($payload['threats'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) : '')
				. (isset($payload['sign_in']) ? (string)json_encode($payload['sign_in'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) : '')
				. (isset($payload['limits'])
					? (string)json_encode($payload['limits'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)
					: ''));
		}
		
		return new Ruleset($rules, $digest, $fetchedAt, $usable, is_string($payload['project'] ?? null) ? $payload['project'] : '',
			Ruleset::isVersion($version) ? $version : '', $usable ? self::threats($payload['threats'] ?? null) : null,
			// an entry that is no module names nothing, as it keeps no rule (targetOf())
			array_values(array_map(static fn(Platform $platform): string => $platform->name(),
				array_filter($platforms, static fn(mixed $platform): bool => $platform instanceof Platform))), $dropped,
			$usable ? Ruleset::signIn($payload['sign_in'] ?? null) : null, [], Ruleset::skewOf(
				$payload['generated_at'] ?? null,
				$fetchedAt,
			), Ruleset::soonestOf($rules),
			limits: Ruleset::limitsOf($payload['limits'] ?? null));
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
			return ($rule['op'] ?? null) === Ruleset::OP_REGEX
				? $rule + ['weighs' => Kernel::packed(Kernel::weighs($rule['value'], ($rule['ci'] ?? true) === true))]
				: $rule;
		}
		foreach($rule['conditions'] as $at => $entry)
		{
			if(isset($entry[Ruleset::GROUP_ANY]))
			{
				$rule['conditions'][$at][Ruleset::GROUP_ANY] = array_map(
					self::conditionWeighed(...),
					$entry[Ruleset::GROUP_ANY],
				);
				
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
	
	/**
	 * The door's threat section, checked: a mode off the list, at most
	 * PASSES_MAX pass paths (each `/…`, under PASS_MAX bytes) of each kind —
	 * `pass` (the end of the script's path) and `pass_exact` (the whole
	 * path), the second kept only when one is left — at most THREATS_MAX
	 * addresses in their canonical
	 * form as a lookup map — an address PHP cannot read is left out — and
	 * `ids`, the numbers of a person's blocks by address (isBlockId()), for
	 * the addresses kept and THREAT_IDS_MAX at most, left out when none is.
	 * Null when there is none
	 *
	 * @return ?array{mode: string, pass: list<string>, pass_exact?: list<string>, addresses: array<string, int>,
	 *     ids?: array<string, int>}
	 */
	public static function threats(
		mixed $section,
	): ?array
	{
		if(is_array($section) === false
			|| in_array(
				$section['mode'] ?? null,
				[Ruleset::MODE_OBSERVE, Ruleset::MODE_BLOCK, Ruleset::MODE_PROVEN],
				true,
			) === false
			|| is_array($section['addresses'] ?? null) === false)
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
					&& strlen($path) <= Ruleset::PASS_MAX
					&& count($kept) < Ruleset::PASSES_MAX)
				{
					$kept[] = $path;
				}
			}
			$passes[$kind] = $kept;
		}
		$addresses = [];
		foreach($section['addresses'] as $address)
		{
			$canonical = is_string($address) ? Ruleset::canonical($address) : '';
			if($canonical !== '')
			{
				$addresses[$canonical] = 1;
			}
			if(count($addresses) >= Ruleset::THREATS_MAX)
			{
				break;
			}
		}
		
		$ids = [];
		foreach(is_array($section['ids'] ?? null) ? $section['ids'] : [] as $address => $id)
		{
			if(count($ids) >= Ruleset::THREAT_IDS_MAX)
			{
				break;
			}
			$canonical = is_string($address) ? Ruleset::canonical($address) : '';
			if($canonical !== ''
				&& isset($addresses[$canonical])
				&& isset($ids[$canonical]) === false
				&& self::isBlockId($id))
			{
				$ids[$canonical] = $id;
			}
		}
		
		// `pass_exact` only where an exact path is kept, `ids` only where a block is numbered: a section without
		// them keeps its shape
		return ['mode' => $section['mode'], 'pass' => $passes['pass']]
			+ ($passes['pass_exact'] === [] ? [] : ['pass_exact' => $passes['pass_exact']])
			+ ['addresses' => $addresses]
			+ ($ids === [] ? [] : ['ids' => $ids]);
	}
	
	/** whether a value is the number of a person's block: an integer above every rule's id, of ten digits at most */
	public static function isBlockId(
		mixed $id,
	): bool
	{
		return is_int($id) && $id > Ruleset::THREAT_ID_MIN && $id <= Ruleset::THREAT_ID_MAX;
	}
	
	/** @param list<Platform> $platforms the modules whose words a vpatch may use */
	public static function wellFormed(
		mixed $rule,
		array $platforms = [],
	): bool
	{
		if(is_array($rule) && Ruleset::isVpatch($rule))
		{
			return self::vpatchWellFormed($rule, $platforms);
		}
		
		return is_array($rule)
			&& is_int($rule['id'] ?? null)
			&& in_array($rule['field'] ?? null, Ruleset::FIELDS, true)
			&& in_array($rule['op'] ?? null, Ruleset::OPS, true)
			&& is_string($rule['value'] ?? null)
			&& trim($rule['value']) !== ''
			&& strlen($rule['value']) <= Ruleset::VALUE_MAX
			&& (isset($rule['ci']) === false || is_bool($rule['ci']))
			&& is_string($rule['mode'] ?? null)
			&& (isset($rule['kind']) === false || in_array($rule['kind'], Ruleset::KINDS, true))
			&& (Ruleset::isRate($rule) === false || self::rateWellFormed($rule['rate'] ?? null))
			// a pattern the dialect's gate refuses never reaches the engine, whoever served it, but one it keeps at the floor
			&& ($rule['op'] !== Ruleset::OP_REGEX
				|| RegexGate::refusal($rule['value'], ($rule['ci'] ?? true) === true) === null
				|| RegexGate::floorOnly($rule['value'], ($rule['ci'] ?? true) === true));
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
		if($rule['op'] === Ruleset::OP_CIDR)
		{
			[$address, $bits] = explode('/', $value, 2) + [1 => null];
			$packed = filter_var($address, FILTER_VALIDATE_IP) === false ? false : inet_pton($address);
			
			// a bare address, or no address at all, is no range
			return $packed !== false && is_string($bits) && ctype_digit($bits)
				&& (int)$bits < (strlen($packed) === 4 ? Ruleset::CIDR_V4_MIN : Ruleset::CIDR_V6_MIN);
		}
		$ordinary = Ruleset::ORDINARY[$rule['field']] ?? null;
		
		return $ordinary !== null && Kernel::match($rule, $ordinary) !== null;
	}
	
	/**
	 * Whether a match rule names one address: on the ip field, an `equals`
	 * whose value is an address, or a `cidr` with a bare address or a prefix
	 * as long as the address (/32, /128 of IPv6). It costs one comparison a
	 * request, so it is counted against a cap of its own (slotOf()) — the
	 * Node twin's and the door's, case for case
	 */
	public static function isAddress(
		array $rule,
	): bool
	{
		if(Ruleset::isRate($rule)
			|| Ruleset::isVpatch($rule)
			|| ($rule['field'] ?? null) !== Ruleset::FIELD_IP
			|| is_string($rule['value'] ?? null) === false)
		{
			return false;
		}
		$value = trim($rule['value']);
		$slash = strpos($value, '/');
		$address = $slash === false ? $value : substr($value, 0, $slash);
		$packed = filter_var($address, FILTER_VALIDATE_IP) === false ? false : inet_pton($address);
		if($packed === false)
		{
			return false;
		}
		$op = $rule['op'] ?? null;
		if($slash === false)
		{
			return $op === Ruleset::OP_EQUALS || $op === Ruleset::OP_CIDR;
		}
		$bits = substr($value, $slash + 1);
		
		// a prefix shorter than the address is a range; an `equals` never reads one
		return $op === Ruleset::OP_CIDR
			&& preg_match('~^\d{1,3}$~D', $bits) === 1
			&& (int)$bits === strlen($packed) * 8;
	}
	
	/**
	 * the cap a rule is counted against (fromPayload()): the virtual patches', the one-address rules' or the
	 * match and rate rules'
	 */
	public static function slotOf(
		array $rule,
	): string
	{
		if(Ruleset::isVpatch($rule))
		{
			return 'vpatch';
		}
		
		return self::isAddress($rule) ? 'address' : 'match';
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
			|| count($conditions) < 1 || count($conditions) > Ruleset::CONDITIONS_MAX)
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
		if(is_array($entry) && array_key_exists(Ruleset::GROUP_ANY, $entry))
		{
			$members = $entry[Ruleset::GROUP_ANY];
			if(count($entry) !== 1 || is_array($members) === false || array_is_list($members) === false
				|| count($members) < Ruleset::GROUP_MIN || count($members) > Ruleset::GROUP_MAX)
			{
				return false;
			}
			foreach($members as $member)
			{
				// no group in a group, nothing the host answers or reads: one unanswered branch would answer for the others
				if(is_array($member) === false || array_key_exists(Ruleset::GROUP_ANY, $member)
					|| in_array($member['test'] ?? null, Ruleset::HOST_TESTS, true)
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
		return $who === Ruleset::WHO_ANYONE || $who === Ruleset::WHO_ANONYMOUS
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
			|| in_array($condition['test'] ?? null, Ruleset::TESTS, true) === false
			|| (isset($condition['ci']) && is_bool($condition['ci']) === false))
		{
			return false;
		}
		$decode = $condition['decode'] ?? [];
		if(is_array($decode) === false
			|| array_is_list($decode) === false
			|| count($decode) > Ruleset::DECODE_STEPS_MAX)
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
		if(in_array($test, Ruleset::BARE_TESTS, true))
		{
			return true;
		}
		if(in_array($test, Ruleset::LIST_TESTS, true))
		{
			if(is_array($value) === false
				|| array_is_list($value) === false
				|| $value === []
				|| count($value) > Ruleset::LIST_MAX)
			{
				return false;
			}
			foreach($value as $item)
			{
				if(is_string($item) === false || strlen($item) > Ruleset::VALUE_MAX)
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
			return is_int($value) && abs($value) <= Ruleset::NUMBER_MAX;
		}
		
		if(is_string($value) === false || trim($value) === '' || strlen($value) > Ruleset::VALUE_MAX)
		{
			return false;
		}
		
		// a pattern the dialect's gate refuses never reaches the engine, whoever served it, but one it keeps at the floor
		return ($test !== 'regex' && $test !== 'not_regex')
			|| RegexGate::refusal($value, ($condition['ci'] ?? true) === true) === null
			|| RegexGate::floorOnly($value, ($condition['ci'] ?? true) === true);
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
		return in_array($step, Ruleset::DECODES, true)
			|| (is_string($step)
				&& str_starts_with($step, 'json:')
				&& $step !== 'json:'
				&& self::targetWellFormed($step))
			|| Ruleset::decoderOf($step, $platforms) !== null;
	}
	
	/**
	 * `method`, `path`, `json-values`, a module's own (`rest`, `xmlrpc:0`),
	 * or a prefix and a name (`query:file`); the keys targets may name the
	 * top level ('')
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
		$framed = Ruleset::isFrame($target, $platforms) || $target === Ruleset::TARGET_JSON_VALUES;
		if($framed || Ruleset::targetOf($target, $platforms) !== null)
		{
			return true;
		}
		// a target without ':' has no name (null)
		[$prefix, $name] = explode(':', $target, 2) + [1 => null];
		
		return in_array($prefix, Ruleset::TARGET_PREFIXES, true) && is_string($name)
			&& ($name !== '' || $prefix === 'query-keys' || $prefix === 'body-keys');
	}
	
	public static function rateWellFormed(
		mixed $rate,
	): bool
	{
		return is_array($rate)
			&& in_array($rate['key'] ?? null, Ruleset::RATE_KEYS, true)
			&& is_int($rate['limit'] ?? null) && $rate['limit'] >= 1 && $rate['limit'] <= Ruleset::RATE_LIMIT_MAX
			&& is_int($rate['window'] ?? null) && $rate['window'] >= 1 && $rate['window'] <= Ruleset::RATE_WINDOW_MAX;
	}
}

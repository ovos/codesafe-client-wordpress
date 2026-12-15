<?php
declare(strict_types=1);

namespace Tests;

use APCUIterator;
use Closure;
use ErrorException;
use Ovos\Codesafe\Lifecycle;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Consent;
use Ovos\Codesafe\Shield\Facts;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend as BasePrepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Codesafe\Shield\Wordpress;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;
use Ovos\Test\Internal;
use ReflectionFunction;
use ReflectionMethod;
use ReflectionProperty;
use RuntimeException;
use Tests\Files\StoreProbe;
use Throwable;

use function apcu_delete;
use function apcu_enabled;
use function array_column;
use function array_diff;
use function array_diff_key;
use function array_fill;
use function array_fill_keys;
use function array_filter;
use function array_keys;
use function array_map;
use function array_pop;
use function array_unique;
use function array_values;
use function base64_encode;
use function basename;
use function bin2hex;
use function chmod;
use function clearstatcache;
use function copy;
use function count;
use function dirname;
use function escapeshellarg;
use function exec;
use function explode;
use function fclose;
use function file_get_contents;
use function file_put_contents;
use function filemtime;
use function filesize;
use function flock;
use function fopen;
use function function_exists;
use function getenv;
use function glob;
use function hrtime;
use function implode;
use function in_array;
use function intdiv;
use function is_array;
use function is_dir;
use function is_file;
use function is_resource;
use function json_decode;
use function json_encode;
use function max;
use function microtime;
use function md5;
use function mkdir;
use function preg_match;
use function preg_match_all;
use function preg_quote;
use function preg_replace;
use function proc_close;
use function proc_get_status;
use function proc_open;
use function proc_terminate;
use function property_exists;
use function random_bytes;
use function range;
use function realpath;
use function restore_error_handler;
use function rmdir;
use function scandir;
use function set_error_handler;
use function sort;
use function sprintf;
use function str_contains;
use function str_ends_with;
use function str_pad;
use function str_repeat;
use function str_replace;
use function str_starts_with;
use function stream_get_contents;
use function stream_wrapper_register;
use function strlen;
use function substr;
use function sys_get_temp_dir;
use function time;
use function token_get_all;
use function touch;
use function trim;
use function uniqid;
use function unlink;
use function usleep;
use function var_export;

use const DIRECTORY_SEPARATOR;
use const FILE_APPEND;
use const LOCK_EX;
use const LOCK_NB;
use const LOCK_UN;
use const PHP_BINARY;
use const PHP_OS_FAMILY;
use const PREG_SET_ORDER;
use const T_COMMENT;
use const T_DOC_COMMENT;

require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'store-probe.file.php';

/**
 * The Shield's file store before WordPress loads, one test per situation of
 * the store table: a temp store directory holds a sealed ruleset (a UA rule
 * that blocks, a URI rule that observes) and the layer is driven directly,
 * or through php-cgi where a disabled function or the SAPI matters.
 */
class ShieldStore extends Test
{
	protected const string BOT = 'zz-prepend-bot/1.0';
	
	protected const string RULES_NAME = 'shield-abababababababababababab.json';
	
	protected const string KEY = 'harness-key';
	
	/** Kernel::sealKey(self::KEY) */
	protected const string SEAL = '7c7a00e4abca682d0f5c8a4e2f46c29f036b9f508e73f10e47198eeb605b1099';
	
	protected const array ENFORCE = ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => '', 'content' => '', 'plugins' => '',
		'uploads' => [], 'uploads_guard' => true, 'entries' => false,
		'rules' => self::RULES_NAME, 'proxy_header' => '', 'proxies' => [], 'rest_prefix' => 'wp-json', 'seal' => self::SEAL, 'login_cookie' => ''];
	
	protected string $dir;
	
	#[Internal]
	public function prepare(): void
	{
		$this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-store-' . uniqid();
		mkdir($this->dir, 0700, true);
		$rules = [
			['id' => 7, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'ua', 'op' => 'contains', 'value' => 'zz-prepend-bot', 'ci' => true, 'mode' => 'proven', 'expires_at' => null],
			['id' => 8, 'origin' => 'finding', 'finding' => 'f', 'cve' => 'CVE-2099-0001', 'field' => 'uri', 'op' => 'regex', 'value' => '[?&]include=[^&]*\.\./', 'ci' => true, 'mode' => 'observe', 'expires_at' => null],
		];
		(new Store($this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => $rules,
		], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		unset($GLOBALS[BasePrepend::STASH]);
		// what the layer keeps for one request starts over with each test, as with each request
		foreach(['seenWaited' => false, 'consentWaitedMs' => 0.0, 'unusable' => []] as $name => $value)
		{
			if(property_exists(BasePrepend::class, $name))
			{
				(new ReflectionProperty(BasePrepend::class, $name))->setValue(null, $value);
			}
		}
	}
	
	#[Internal]
	public function finalize(): void
	{
		unset($GLOBALS[BasePrepend::STASH]);
		$this->remove($this->dir);
	}
	
	/**
	 * RULE: the guard, the executed-file watch and the judge each fail
	 * alone: a guard that throws (here realpath() disabled while the guard
	 * measures the content directory) leaves the rules to judge, and a rule
	 * that blocks still refuses. Through php-cgi. Falsify: one try around the
	 * three — the guard's throw serves the request the rule refuses.
	 */
	public function boundary22AGuardThatThrowsLeavesTheRulesToJudge(): bool
	{
		$cgi = $this->cgiBinary();
		$root = $this->site();
		$plugin = $this->stage($root, 'wp-content/plugins/some-plugin/run.php', "<?php\necho 'plugin ran';\n");
		$stub = BasePrepend::ensureStub($this->dir);
		BasePrepend::writeConsent($this->dir, ['content' => $root . '/wp-content'] + self::ENFORCE);
		$ruled = $this->runCgi($cgi, $stub, $plugin, '/wp-content/plugins/some-plugin/run.php', ['disable_functions=realpath'], self::BOT);
		
		return str_contains($ruled, 'Status: 403') && str_contains($ruled, 'X-Shield-Rule: 7') && str_contains($ruled, 'plugin ran') === false;
	}
	
	/**
	 * RULE: a shutdown function of the layer never throws: settle() with
	 * facts that cannot be read (a host error handler that throws on a
	 * warning) gives its reports up and returns. Falsify: no try in settle()
	 * — the throw stops every shutdown function after it.
	 */
	public function boundary22SettleNeverThrows(): bool
	{
		$GLOBALS[BasePrepend::STASH] = ['verdict' => null, 'reports' => [[Verdict::KIND_OBSERVE, 'shield rule 8 observed GET /', ['rule' => 8]]], 'claimed' => false];
		set_error_handler(static function(int $severity, string $message): bool
		{
			throw new ErrorException($message, 0, $severity);
		});
		try
		{
			$settled = BasePrepend::settle($this->dir, ['REQUEST_URI' => ['not', 'a', 'string']], 200, '203.0.113.9');
			$survived = true;
		}
		catch(Throwable)
		{
			$settled = null;
			$survived = false;
		}
		finally
		{
			restore_error_handler();
		}
		
		return $survived && $settled === false;
	}
	
	/**
	 * RULE: any function the early layer imports may be missing. Generated
	 * from its `use function` lines: each internal one disabled in turn, a
	 * request a blocking rule matches runs through the stub over a store
	 * whose queue does not decode. No case throws past its operation, and
	 * where the judge alone still reaches the block the request is refused.
	 * Falsify: call usleep() unguarded in read() — the usleep case throws;
	 * let a failing http_response_code() out of refuse() — that case serves
	 * the request the judge refuses.
	 */
	public function a1EveryImportedFunctionMayBeMissing(): bool
	{
		$cgi = $this->cgiBinary();
		$root = $this->site();
		$plugin = $this->stage($root, 'wp-content/plugins/some-plugin/run.php', "<?php\necho 'plugin ran';\n");
		$stub = BasePrepend::ensureStub($this->dir);
		$probe = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'judge-probe.file.php';
		$failed = [];
		foreach($this->imported(__DIR__ . '/../src/Shield/Prepend.php') as $function)
		{
			BasePrepend::writeConsent($this->dir, self::ENFORCE);
			file_put_contents($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, BasePrepend::GUARD . '[{"kind":');
			$served = $this->runCgi($cgi, $stub, $plugin, '/wp-content/plugins/some-plugin/run.php', ['disable_functions=' . $function], self::BOT);
			if(str_contains($served, 'Fatal error') || str_contains($served, 'Uncaught'))
			{
				$failed[] = $function . ': threw';
				
				continue;
			}
			if(str_contains($served, 'plugin ran'))
			{
				$judged = $this->runCgi($cgi, '', $probe, '/wp-content/plugins/some-plugin/run.php', ['disable_functions=' . $function], self::BOT,
					['OVOS_STORE_DIR' => $this->dir]);
				if(str_contains($judged, 'judge:block'))
				{
					$failed[] = $function . ': refusal undone';
				}
			}
		}
		
		// the cases that failed, named in the run's table
		return $failed === [] ?: throw new RuntimeException(implode(', ', $failed));
	}
	
	/**
	 * RULE: an unusable consent on a host without usleep() reads as none
	 * after one more read at once, and the plugin's next request writes it
	 * again, also under an error handler that throws on every warning.
	 * Falsify: call usleep() unguarded — every consent read throws, the
	 * rewrite with it, and the Shield stays off for good.
	 */
	public function a5AnUnusableConsentWithoutUsleepIsWrittenAgain(): bool
	{
		$cgi = $this->cgiBinary();
		$results = [];
		foreach([false, true] as $throwing)
		{
			file_put_contents($this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT, BasePrepend::GUARD . '{"detect":tr');
			$results[] = $this->call($cgi, 'write-consent', 'usleep', $throwing);
			$results[] = $this->call($cgi, 'consent', 'usleep', $throwing);
		}
		
		return ($results[0]['written'] ?? null) === true && ($results[1]['reads'] ?? null) === true
			&& ($results[2]['written'] ?? null) === true && ($results[3]['reads'] ?? null) === true;
	}
	
	/**
	 * RULE: a fresh store on a host without glob() still gets its consent,
	 * with a ruleset name drawn new. Falsify: call glob() unguarded in
	 * rulesetIn() — the write throws and a fresh install has no Shield.
	 */
	public function a3WithoutGlobAFreshStoreGetsAConsent(): bool
	{
		$fresh = $this->dir . DIRECTORY_SEPARATOR . 'fresh';
		mkdir($fresh);
		$written = $this->call($this->cgiBinary(), 'write-consent', 'glob', false, $fresh);
		
		return ($written['written'] ?? null) === true && preg_match(BasePrepend::RULES_PATTERN, (string)($written['rules'] ?? '')) === 1;
	}
	
	/**
	 * RULE: where flock() is missing the queue's work runs without the lock:
	 * a report is queued and drained, never dropped. Falsify: call flock()
	 * unguarded — the report is lost and nothing is ever drained.
	 */
	public function a22WithoutFlockTheQueueWorksUnlocked(): bool
	{
		$drained = $this->call($this->cgiBinary(), 'queue-drain', 'flock');
		
		return ($drained['handed'] ?? null) === ['report one'] && ($drained['left'] ?? null) === 0;
	}
	
	/**
	 * RULE: where rename() is missing the report queue works as anywhere,
	 * since neither queueing nor the drain calls it: the report is handed on
	 * once. Falsify: call rename() unguarded on the queue's path — the queue
	 * throws and the report is lost.
	 */
	public function a24WithoutRenameTheQueueIsWrittenAndDrainedInPlace(): bool
	{
		$drained = $this->call($this->cgiBinary(), 'queue-drain', 'rename');
		
		return ($drained['handed'] ?? null) === ['report one'] && ($drained['left'] ?? null) === 0;
	}
	
	/**
	 * RULE: an unusable consent — cut short, or emptied — reads as none on
	 * its one read, with no pause: a consent that stays so costs each
	 * request one open of the file and nothing more. Falsify: read it again
	 * a few ms apart — every request pays the pauses for as long as the file
	 * stays unusable.
	 */
	public function a4AnUnusableFilesRetriesArePaidOnce(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$path = StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
			$opened = [];
			$took = [];
			foreach([BasePrepend::GUARD . '{"detect":tr', ''] as $bytes)
			{
				file_put_contents($path, $bytes);
				StoreProbe::$reads = [];
				$start = hrtime(true);
				$read = BasePrepend::consent($dir);
				$took[] = (hrtime(true) - $start) / 1e6;
				$opened[] = $read === null ? (StoreProbe::$reads[$path] ?? 0) : -1;
			}
			
			// the four reads this replaced paused 2, 4 and 6 ms between them
			return $opened === [1, 1] && max($took) < 2.0;
		});
	}
	
	/**
	 * RULE: a store file whose temp cannot be written whole (a disk that
	 * takes a few bytes of it) is left untouched, never rewritten in place,
	 * and its temp goes. Falsify: fall back to the in-place write — the
	 * consent is cut and reads as none.
	 */
	public function a7AFileThatCannotBeWrittenWholeIsLeftUntouched(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			BasePrepend::writeConsent($dir, self::ENFORCE);
			$before = (string)file_get_contents($real . DIRECTORY_SEPARATOR . BasePrepend::CONSENT);
			StoreProbe::$short = 10;
			$written = BasePrepend::writeConsent($dir, ['prefix' => 'other:'] + self::ENFORCE);
			StoreProbe::$short = -1;
			
			return $written === false
				&& (string)file_get_contents($real . DIRECTORY_SEPARATOR . BasePrepend::CONSENT) === $before
				&& glob($real . DIRECTORY_SEPARATOR . '*.tmp.php') === [];
		});
	}
	
	/**
	 * RULE: an off switch the consent cannot take (its temp cannot be
	 * written whole) removes the consent: the early layers then judge
	 * nothing, never by the switch the owner turned off. Falsify: leave the
	 * old consent — blocking stays on before WordPress.
	 */
	public function a7aAnOffSwitchThatCannotBeWrittenRemovesTheConsent(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			BasePrepend::writeConsent($dir, self::ENFORCE);
			StoreProbe::$short = 10;
			BasePrepend::writeConsent($dir, ['enforce' => false] + self::ENFORCE);
			StoreProbe::$short = -1;
			
			return BasePrepend::consent($dir) === null;
		});
	}
	
	/**
	 * RULE: where the rename fails every try, the temp goes first and the
	 * body is written in place; on a store that cannot lock, in place
	 * without the lock. The same for the store's other files. Falsify: write
	 * in place under LOCK_EX alone — the lockless store keeps the old
	 * consent; keep the temp — every such write leaves a file behind.
	 */
	public function a8WhereTheRenameFailsTheBodyGoesInPlace(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			BasePrepend::writeConsent($dir, self::ENFORCE);
			StoreProbe::$renames = false;
			$locked = BasePrepend::writeConsent($dir, ['prefix' => 'one:'] + self::ENFORCE);
			StoreProbe::$locks = false;
			$unlocked = BasePrepend::writeConsent($dir, ['prefix' => 'two:'] + self::ENFORCE);
			StoreProbe::$locks = true;
			$seen = BasePrepend::write($dir . DIRECTORY_SEPARATOR . BasePrepend::SEEN, ['paths' => ['a.php' => ['n' => 1]], 'dropped' => 2]);
			StoreProbe::$renames = true;
			
			return $locked && $unlocked && $seen
				&& (BasePrepend::consent($dir)['prefix'] ?? null) === 'two:'
				&& (BasePrepend::read($real . DIRECTORY_SEPARATOR . BasePrepend::SEEN)['dropped'] ?? null) === 2
				&& glob($real . DIRECTORY_SEPARATOR . '*.tmp.php') === [];
		});
	}
	
	/**
	 * RULE: a record cut short by a full disk is cut back off: the slot
	 * holds what it held before, and the reports already in it are handed
	 * on, after the count of the one given up. Falsify: leave the bytes
	 * that went in — a partial record stays in the slot.
	 */
	public function a20ARecordCutShortIsCutBackOff(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			BasePrepend::queue($dir, [Verdict::KIND_BLOCK, 'kept', ['rule' => 7]]);
			$before = $this->slotRecords($real);
			StoreProbe::$short = 10;
			BasePrepend::queue($dir, [Verdict::KIND_BLOCK, 'lost', ['rule' => 7]]);
			StoreProbe::$short = -1;
			$after = $this->slotRecords($real);
			$handed = [];
			BasePrepend::drain($dir, static function(string $kind, string $message) use (&$handed): void
			{
				$handed[] = $message;
			});
			
			return $after === $before && $handed === [sprintf(BasePrepend::GIVEN_UP_MESSAGE, 1), 'kept'];
		});
	}
	
	/**
	 * RULE: the stub never says it is safe to delete, nor does the settings
	 * page: PHP fails every request while its configuration names a stub that
	 * is gone. Falsify: keep the old wording — the text says so.
	 */
	public function a38TheStubNeverSaysItIsSafeToDelete(): bool
	{
		$stub = BasePrepend::stubText(BasePrepend::source(), '__DIR__');
		$mu = BasePrepend::muPluginText(BasePrepend::source(), "'/srv/store'");
		
		// the settings page tells the owner the same
		$settings = (string)file_get_contents(__DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Settings.php');
		
		return str_contains($stub, 'safe to delete') === false && str_contains($mu, 'safe to delete') === false && str_contains($settings, 'safe to delete') === false
			&& str_contains($stub, BasePrepend::STUB_MARKER . ' v' . BasePrepend::STUB_VERSION) && str_contains($stub, '::run(__DIR__)');
	}
	
	/**
	 * RULE: a stub or must-use file that cannot be written whole is never
	 * written at all: the old file stays and no temp is left; the temp is
	 * never a `.php` file. Falsify: write the stub in place — it is cut to
	 * the bytes the disk took and every request fails.
	 */
	public function a39AStubThatCannotBeWrittenWholeLeavesTheOldOne(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			$path = $real . DIRECTORY_SEPARATOR . BasePrepend::STUB;
			file_put_contents($path, "<?php\n// " . BasePrepend::STUB_MARKER . " v1 an older text\n");
			$before = (string)file_get_contents($path);
			StoreProbe::$short = 12;
			$written = BasePrepend::ensureStub($dir);
			StoreProbe::$short = -1;
			$leftovers = glob($real . DIRECTORY_SEPARATOR . '*.tmp*') ?: [];
			StoreProbe::$renames = false;
			$unrenamed = BasePrepend::ensureStub($dir);
			StoreProbe::$renames = true;
			
			return $written === '' && $unrenamed === '' && (string)file_get_contents($path) === $before && $leftovers === []
				&& (glob($real . DIRECTORY_SEPARATOR . '*.tmp*') ?: []) === [];
		});
	}
	
	/**
	 * RULE: a temp the stub or the must-use file was written to, left by a
	 * request that died, is no `.php` and goes once older than 60 s, a
	 * younger one being a writer's; the files themselves stay. The end of a
	 * request that pulled removes them (Adapter::tick()).
	 * Falsify: name the temp after the file with its
	 * `.php` — WordPress loads it from mu-plugins; skip the cleanup — it stays.
	 */
	public function a36AStubOrMustUseTempGoesAtTheNextSync(): bool
	{
		$mu = $this->dir . DIRECTORY_SEPARATOR . 'mu';
		mkdir($mu);
		$left = [$this->dir . DIRECTORY_SEPARATOR . 'codesafe-shield.0123456789abcdef.tmp', $mu . DIRECTORY_SEPARATOR . 'ovos-codesafe-shield.0123456789abcdef.tmp'];
		foreach($left as $path)
		{
			file_put_contents($path, "<?php\n// cut");
			touch($path, time() - 120);
		}
		$young = $this->dir . DIRECTORY_SEPARATOR . 'codesafe-shield.fedcba9876543210.tmp';
		file_put_contents($young, '<?php');
		$stub = BasePrepend::ensureStub($this->dir);
		$dropped = BasePrepend::dropStubTemps($this->dir) + BasePrepend::dropStubTemps($mu);
		
		return $dropped === 2 && is_file($left[0]) === false && is_file($left[1]) === false && is_file($stub) && is_file($young)
			&& preg_match(BasePrepend::STUB_TEMP_PATTERN, basename($left[1])) === 1 && str_ends_with($left[1], '.php') === false;
	}
	
	/**
	 * RULE: a stub or must-use file in another version's exact text is
	 * rewritten to this version's, told apart by its whole text: the marker
	 * and the call stay the same. Falsify: tell it by marker, path and call —
	 * the old text stays.
	 */
	public function a40AnotherVersionsStubIsRewritten(): bool
	{
		$source = BasePrepend::source();
		$old = "<?php\n// " . BasePrepend::STUB_MARKER . " v1 — the Shield before WordPress (auto_prepend_file). Written by the\n"
			. "// ovos codesafe plugin; safe to delete: PHP's prepend then points at nothing and the\n"
			. "// plugin writes it again on its next request. Judges the request against the cached\n"
			. "// ruleset only if the plugin's Prepend.php is still where it was; fails open otherwise.\n"
			. "\$ovosCodesafePrepend = '" . $source . "';\nif(is_file(\$ovosCodesafePrepend))\n{\n\t@include_once \$ovosCodesafePrepend;\n"
			. "\tif(class_exists('Ovos\\\\Codesafe\\\\Shield\\\\Prepend', false))\n\t{\n\t\t\\Ovos\\Codesafe\\Shield\\Prepend::run(__DIR__);\n\t}\n}\nunset(\$ovosCodesafePrepend);\n";
		$path = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::STUB;
		file_put_contents($path, $old);
		BasePrepend::ensureStub($this->dir);
		
		return $old !== BasePrepend::stubText($source, '__DIR__') && (string)file_get_contents($path) === BasePrepend::stubText($source, '__DIR__');
	}
	
	/**
	 * RULE: a stub whose Prepend.php is half copied (an update in the middle
	 * of it) serves the request unjudged, never a fatal: the stub catches
	 * every Throwable. Through php-cgi. Falsify: the include without a
	 * catch — the cut file's parse error fails the request.
	 */
	public function a41AHalfCopiedPrependBehindTheStubIsNoFatal(): bool
	{
		$cgi = $this->cgiBinary();
		$cut = $this->dir . DIRECTORY_SEPARATOR . 'Prepend-cut.php';
		$whole = (string)file_get_contents(__DIR__ . '/../src/Shield/Prepend.php');
		file_put_contents($cut, substr($whole, 0, 5000));
		$stub = $this->dir . DIRECTORY_SEPARATOR . 'cut-stub.php';
		file_put_contents($stub, BasePrepend::stubText(str_replace('\\', '/', $cut), '__DIR__'));
		$root = $this->site();
		$page = $this->stage($root, 'page.php', "<?php\necho 'page ran';\n");
		$served = $this->runCgi($cgi, $stub, $page, '/page.php');
		
		return str_contains($served, 'page ran') && str_contains($served, 'Parse error') === false && str_contains($served, 'Fatal') === false;
	}
	
	/**
	 * RULE: a refusal's reports never wait for a lock and never read what
	 * others queued: while another process holds the drain's lock, a
	 * refusal appends its reports, all of them, to a slot and then marks the
	 * queue file, asking each of the two locks once, without waiting, and
	 * the drain's never; nothing is read, listed, renamed or removed. The
	 * second refusal, its first slot held, makes another and leaves the
	 * queue file, which says reports wait already, without asking its lock.
	 * Read off the store's own record of what happened to its files.
	 * Falsify: queue a refusal under the drain's lock — that lock is asked
	 * for; read the slot before the append — a read is counted; list the
	 * directory — a listing shows among the events; mark without the
	 * queue file's size — its lock is asked twice.
	 */
	public function a23ARefusalNeverWaitsNorReadsTheQueue(): bool
	{
		$lock = fopen($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_LOCK, 'c');
		flock($lock, LOCK_EX);
		try
		{
			[$events, $asked, $reads, $first, $second] = $this->probed(function(string $dir): array
			{
				StoreProbe::$events = [];
				BasePrepend::queueRefused($dir, [[Verdict::KIND_BLOCK, 'one', ['rule' => 7]], [Verdict::KIND_OBSERVE, 'two', ['rule' => 8]]],
					['REQUEST_URI' => '/x'], 403, '203.0.113.9');
				$first = $this->slotsHolding(StoreProbe::real($dir));
				$events = StoreProbe::$events;
				StoreProbe::$events = [];
				// the first refusal's slot reads as another request's: the second makes one of its own
				StoreProbe::$busy = $first[0] ?? '';
				BasePrepend::queue($dir, [Verdict::KIND_BLOCK, 'three', ['rule' => 7]]);
				StoreProbe::$busy = '';
				StoreProbe::release();
				$second = array_values(array_diff($this->slotsHolding(StoreProbe::real($dir)), $first));
				
				return [[$events, StoreProbe::$events], StoreProbe::$asked, StoreProbe::$reads, $first, $second];
			});
		}
		finally
		{
			flock($lock, LOCK_UN);
			fclose($lock);
		}
		if(count($first) !== 1 || count($second) !== 1)
		{
			return false;
		}
		[$one, $two] = [$first[0], $second[0]];
		$mark = ['lock ' . BasePrepend::QUEUE, 'unlock ' . BasePrepend::QUEUE];
		// the held slot asked once more where the second refusal drew it
		$asks = [$one => $asked[$one] ?? 0, $two => 1, BasePrepend::QUEUE => 1];
		
		// the first refusal makes its slot and the queue file, the second its own slot alone
		return $events === [['made ' . $one, 'lock ' . $one, 'unlock ' . $one, 'made ' . BasePrepend::QUEUE, ...$mark], ['made ' . $two, 'lock ' . $two, 'unlock ' . $two]]
			&& $asked == $asks && in_array($asked[$one] ?? 0, [1, 2], true) && $reads === []
			&& str_starts_with((string)file_get_contents($this->dir . DIRECTORY_SEPARATOR . $one), BasePrepend::GUARD . "\n[")
			&& $this->drainedMessages() === ['one', 'two', 'three'];
	}
	
	/**
	 * RULE: an observe is queued as a refusal is, into a slot: it never asks
	 * for the drain's lock, so one met while a drain holds it keeps its
	 * report. Falsify: queue an observe under the drain's lock, asked once —
	 * its report is given up.
	 */
	public function a23AnObserveIsQueuedWhileADrainHoldsItsLock(): bool
	{
		$lock = fopen($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_LOCK, 'c');
		flock($lock, LOCK_EX);
		try
		{
			$asked = $this->probed(function(string $dir): array
			{
				BasePrepend::queue($dir, [Verdict::KIND_OBSERVE, 'observe', ['rule' => 8]], [], false);
				BasePrepend::queue($dir, [Verdict::KIND_BLOCK, 'refusal', ['rule' => 7]]);
				
				return StoreProbe::$asked;
			});
		}
		finally
		{
			flock($lock, LOCK_UN);
			fclose($lock);
		}
		
		return isset($asked[BasePrepend::QUEUE_LOCK]) === false && $this->drainedMessages() === ['observe', 'refusal'];
	}
	
	/**
	 * RULE: on a store whose directory cannot be listed a refusal is queued
	 * as anywhere, since it never lists, and the drain finds this build's
	 * slots by their names. Falsify: drain only the slots a listing names —
	 * the report waits for ever.
	 */
	public function a23AStoreThatCannotBeListedStillQueuesAndDrains(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			StoreProbe::$lists = false;
			BasePrepend::queueRefused($dir, [[Verdict::KIND_BLOCK, 'kept', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
			$handed = [];
			BasePrepend::drain($dir, static function(string $kind, string $message) use (&$handed): void
			{
				$handed[] = $message;
			});
			
			return $handed === ['kept'];
		});
	}
	
	/**
	 * RULE: a refusal that reports nothing — a rate rule past its window's
	 * first, a blocked address — touches no file of the queue's: no list, no
	 * stat, no lock, nothing read or made. Read off the store's own record.
	 * Falsify: drop queueRefused()'s return on no reports — the directory is
	 * listed for a file never written.
	 */
	public function a23ARefusalWithNothingToReportTouchesNoFile(): bool
	{
		$touched = $this->probed(function(string $dir): array
		{
			StoreProbe::$events = [];
			StoreProbe::$stats = 'shield-reports';
			BasePrepend::queueRefused($dir, [], ['REQUEST_URI' => '/x'], 429, '203.0.113.9');
			
			return [StoreProbe::$events, StoreProbe::$asked, StoreProbe::$reads];
		});
		
		return $touched === [[], [], []] && glob($this->dir . DIRECTORY_SEPARATOR . 'shield-reports*') === [];
	}
	
	/**
	 * RULE: a claim an earlier build's drainer left is never read by a
	 * page's drain: the tidy, where no visitor waits, carries its reports
	 * into a slot and removes it, and the next drain hands them on; one that
	 * does not decode is removed and hands nothing on. Falsify: remove the
	 * claim before its reports are in a slot — they are lost; keep one that
	 * does not decode — it stays for ever.
	 */
	public function a25AClaimLeftBehindIsCarriedByTheTidyOrRemoved(): bool
	{
		$claim = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_CLAIM;
		BasePrepend::write($claim, [['kind' => Verdict::KIND_BLOCK, 'message' => 'orphan', 'extra' => [], 'context' => [], 'at' => time()]]);
		$before = $this->drainedMessages();
		$carried = BasePrepend::tidyQueue($this->dir);
		$orphan = $this->drainedMessages();
		file_put_contents($claim, BasePrepend::GUARD . '[{"kind":');
		$unusable = BasePrepend::tidyQueue($this->dir);
		
		return $before === [] && $carried === 1 && $orphan === ['orphan'] && $unusable === 1 && is_file($claim) === false
			&& $this->drainedMessages() === [];
	}
	
	/**
	 * RULE: a drain that hands on 50 writes the records past them back into
	 * their slot, and the next drain hands those on; where they cannot be
	 * written back, every report is handed on this request rather than
	 * lost. Falsify: ignore the write-back's answer — the ten past the batch
	 * are lost; hand the whole slot on — the batch carries 60.
	 */
	public function a29aTheRestGoesBackIntoItsSlotOrIsHandedOn(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			// 60 records in one slot, as a slot many writers met holds them, and their writers' mark
			$fill = static function(string $prefix) use ($dir): void
			{
				$records = '';
				for($index = 0; $index < 60; $index++)
				{
					$records .= "\n" . (string)json_encode([['kind' => Verdict::KIND_BLOCK, 'message' => $prefix . $index, 'extra' => [], 'context' => [], 'at' => time()]]);
				}
				file_put_contents(StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_PART . '00.php', BasePrepend::GUARD . $records);
				file_put_contents(StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, BasePrepend::QUEUE_WAITING);
			};
			$drain = static function(int $limit) use ($dir): array
			{
				$handed = [];
				BasePrepend::drain($dir, static function(string $kind, string $message) use (&$handed): void
				{
					$handed[] = $message;
				}, $limit);
				
				return $handed;
			};
			$fill('r');
			$batch = $drain(50);
			$rest = $drain(0);
			$fill('s');
			StoreProbe::$short = 10;
			$cut = $drain(50);
			StoreProbe::$short = -1;
			
			return count($batch) === 50 && count($rest) === 10 && count(array_unique([...$batch, ...$rest])) === 60
				&& count($cut) === 60 && $drain(0) === [];
		});
	}
	
	/**
	 * RULE: a page drains 50 reports where the visitor waits for the post or
	 * no spool keeps what it does not post, all of them only where both a
	 * release and a spool exist. Falsify: drain all wherever a release
	 * exists — a host without APCu loses everything past one batch.
	 */
	public function a29APageDrainsOneBatchUnlessReleasedAndSpooled(): bool
	{
		require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Adapter.php';
		
		return Adapter::drainLimit(true, true) === 0 && Adapter::drainLimit(true, false) === 50 && Adapter::drainLimit(false, true) === 50;
	}
	
	/**
	 * RULE: the seen list is read and written under its own lock, waited for
	 * 50 ms once a request; past it the record is written without the lock.
	 * Falsify: no lock — the request never waits and a record can be lost.
	 */
	public function a35TheSeenListWaitsOnceForItsLock(): bool
	{
		BasePrepend::write($this->dir . DIRECTORY_SEPARATOR . BasePrepend::SEEN, ['paths' => ['a.php' => ['n' => 1]], 'dropped' => 3]);
		$lock = fopen($this->dir . DIRECTORY_SEPARATOR . BasePrepend::SEEN_LOCK, 'c');
		flock($lock, LOCK_EX);
		try
		{
			BasePrepend::forget($this->dir, ['a.php']);
			$waited = (new ReflectionProperty(BasePrepend::class, 'seenWaited'))->getValue();
		}
		finally
		{
			flock($lock, LOCK_UN);
			fclose($lock);
		}
		
		return $waited === true && BasePrepend::seen($this->dir) === ['paths' => [], 'dropped' => 0];
	}
	
	/**
	 * RULE: a consent written whole that no init has fed knows no REST
	 * prefix, never WordPress's default: a request with Basic credentials
	 * where WordPress loads is left to the adapter whatever its path, refused
	 * here only by a rule that holds for anyone. Falsify: read the missing
	 * prefix as wp-json — a site whose REST API lives under another prefix
	 * has its application-password calls judged as nobody.
	 */
	public function a3aAConsentNoInitFedKnowsNoRestPrefix(): bool
	{
		$root = $this->site();
		$consent = self::ENFORCE;
		unset($consent['rest_prefix']);
		BasePrepend::writeConsent($this->dir, ['root' => $root] + $consent);
		$server = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/api/v2/posts?include=../../x', 'SCRIPT_FILENAME' => $root . '/index.php',
			'REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => 'Mozilla/5.0', 'HTTP_AUTHORIZATION' => 'Basic ' . base64_encode('editor:abcd efgh'),
			'PHP_AUTH_USER' => 'editor', 'PHP_AUTH_PW' => 'abcd efgh'];
		$left = BasePrepend::judge($this->dir, $server, [], [], null, null, $ran, ['include' => '../../x']);
		$refused = BasePrepend::judge($this->dir, ['HTTP_USER_AGENT' => self::BOT] + $server, [], [], null, null, $ran, ['include' => '../../x']);
		
		return BasePrepend::consent($this->dir)['rest_prefix'] === '' && $left === null
			&& ($refused['verdict'] ?? null)?->isBlock() === true;
	}
	
	/**
	 * RULE: a consent rewrite leaves the store one ruleset, and with it the
	 * kernel's files of the pruned ones (temp, failed pull, second copy) and
	 * the kept one's temp once older than 60 s; never the kept one's failed
	 * pull or second copy, nor a temp a writer may still be at. Falsify:
	 * leave the kernel's files — they pile up, a pruned ruleset's second
	 * copy with its rules; remove the kept one's failed pull — the kernel
	 * pulls again at once; or its second copy — a write cut short leaves
	 * the kernel no record.
	 */
	public function a16APruneTakesTheKernelsFilesOfPrunedRulesets(): bool
	{
		$other = 'shield-cdcdcdcdcdcdcdcdcdcdcdcd.json';
		$old = time() - 120;
		$files = [
			'gone' => [$other, $other . '.failed', $other . Store::SECOND, $other . '.0123456789abcdef01234567.tmp', self::RULES_NAME . '.0123456789abcdef01234567.tmp'],
			'kept' => [self::RULES_NAME . '.failed', self::RULES_NAME . Store::SECOND],
			'fresh' => [self::RULES_NAME . '.89abcdef0123456789abcdef.tmp'],
		];
		foreach($files as $state => $names)
		{
			foreach($names as $name)
			{
				file_put_contents($this->dir . DIRECTORY_SEPARATOR . $name, '{}');
				touch($this->dir . DIRECTORY_SEPARATOR . $name, $state === 'fresh' ? time() : $old);
			}
		}
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$there = fn(string $name): bool => is_file($this->dir . DIRECTORY_SEPARATOR . $name);
		
		return array_filter($files['gone'], $there) === [] && array_filter($files['kept'], $there) === $files['kept']
			&& array_filter($files['fresh'], $there) === $files['fresh'] && $there(self::RULES_NAME);
	}
	
	/**
	 * RULE: a data temp a writer left goes once older than 60 s, at the
	 * plugin's tick; a younger one stays, a writer may be at it. A temp of
	 * a file the plugin does not write stays however old: the store may
	 * share its directory. Falsify: remove it at once — a writer's rename
	 * fails; never — it stays; take every name the pattern matches —
	 * another program's temp goes.
	 */
	public function a36ADataTempGoesOncePastItsAge(): bool
	{
		$stale = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT . '.0123456789abcdef.tmp.php';
		$young = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE . '.fedcba9876543210.tmp.php';
		$theirs = $this->dir . DIRECTORY_SEPARATOR . 'backup.php.0123456789abcdef.tmp.php';
		file_put_contents($stale, BasePrepend::GUARD . '{"cut');
		touch($stale, time() - 120);
		file_put_contents($young, BasePrepend::GUARD . '[');
		file_put_contents($theirs, '<?php');
		touch($theirs, time() - 120);
		BasePrepend::pruneTemps($this->dir);
		
		return is_file($stale) === false && is_file($young) && is_file($theirs);
	}
	
	/**
	 * RULE: a throw inside one operation costs that operation alone and a
	 * verdict reached stands: on a store where every look at the queue's
	 * files throws, a request a blocking rule matches is still refused, its
	 * report lost. Through php-cgi, the layer run on the store reached
	 * through the probe. Falsify: drop queueRefused()'s own try — the throw
	 * leaves decide() before refuse() and the request is served.
	 */
	public function a2AStoreThatThrowsCostsTheReportNeverTheRefusal(): bool
	{
		$cgi = $this->cgiBinary();
		$root = $this->site();
		$plugin = $this->stage($root, 'wp-content/plugins/some-plugin/run.php', "<?php\necho 'plugin ran';\n");
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$stub = $this->dir . DIRECTORY_SEPARATOR . 'probe-stub.php';
		file_put_contents($stub, "<?php\nrequire " . var_export(__DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'store-probe.file.php', true) . ";\n"
			. "stream_wrapper_register(Tests\\Files\\StoreProbe::SCHEME, Tests\\Files\\StoreProbe::class);\nTests\\Files\\StoreProbe::\$throws = 'shield-reports';\n"
			. "require " . var_export(BasePrepend::source(), true) . ";\n"
			. "Ovos\\Codesafe\\Shield\\Prepend::run(Tests\\Files\\StoreProbe::SCHEME . '://' . " . var_export($this->dir, true) . ");\n");
		$served = $this->runCgi($cgi, $stub, $plugin, '/wp-content/plugins/some-plugin/run.php', [], self::BOT);
		
		return str_contains($served, 'Status: 403') && str_contains($served, 'X-Shield-Rule: 7') && str_contains($served, 'plugin ran') === false
			&& is_file($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE) === false;
	}
	
	/**
	 * RULE: the guard's refusal stands whatever its report costs, as a rule's
	 * does: on a store where every look at the queue's files throws, a script
	 * staged under wp-content/upgrade/ is refused, its report lost. Through
	 * php-cgi, behind a stub that catches every throw as the real one does.
	 * Falsify: queue the guard's report outside queueRefused()'s own try —
	 * the throw leaves run() before refuse() and the staged script runs.
	 */
	public function a2AStoreThatThrowsNeverCostsTheGuardsRefusal(): bool
	{
		$cgi = $this->cgiBinary();
		$root = $this->site();
		$staged = $this->stage($root, 'wp-content/upgrade/some-plugin-a1b2c3/run.php', "<?php\necho 'staged ran';\n");
		BasePrepend::writeConsent($this->dir, ['content' => $root . '/wp-content'] + self::ENFORCE);
		$stub = $this->dir . DIRECTORY_SEPARATOR . 'probe-stub.php';
		file_put_contents($stub, "<?php\nrequire " . var_export(__DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'store-probe.file.php', true) . ";\n"
			. "stream_wrapper_register(Tests\\Files\\StoreProbe::SCHEME, Tests\\Files\\StoreProbe::class);\nTests\\Files\\StoreProbe::\$throws = 'shield-reports';\n"
			. "require " . var_export(BasePrepend::source(), true) . ";\n"
			. "try\n{\n\tOvos\\Codesafe\\Shield\\Prepend::run(Tests\\Files\\StoreProbe::SCHEME . '://' . " . var_export($this->dir, true) . ");\n}\n"
			. "catch(Throwable)\n{\n}\n");
		$served = $this->runCgi($cgi, $stub, $staged, '/wp-content/upgrade/some-plugin-a1b2c3/run.php');
		
		return str_contains($served, 'Status: 403') && str_contains($served, 'X-Shield-Guard: upgrade_dir') && str_contains($served, 'staged ran') === false
			&& is_file($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE) === false;
	}
	
	/**
	 * RULE: a consent that decodes but holds fields missing, of the wrong
	 * type, unknown or another version's (1.0.2's plain JSON, 1.0.3's one
	 * cookie name) reads each field by its type with its safe default — off,
	 * empty, the uploads guard on, the REST prefix unknown, no network — and
	 * is rewritten as wanted on the plugin's next request; a network's
	 * must-use directory reads as written. Falsify: read a truthy field as
	 * on — a string "yes" turns blocking on; drop the uploads guard's
	 * default — a 1.0.2 consent switches the guard off; read any value as a
	 * must-use directory — a number makes a single site a network.
	 */
	public function a6AConsentOfAnotherShapeReadsEachFieldBySafeDefaults(): bool
	{
		$path = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
		file_put_contents($path, BasePrepend::GUARD . (string)json_encode(['detect' => 'yes', 'enforce' => 1, 'kill' => null, 'prefix' => 5, 'proxies' => 'no',
			'rules' => '../../etc/passwd', 'login_cookie' => 'wordpress_logged_in_0123', 'unknown' => true, 'network_mu' => 5]));
		$odd = BasePrepend::consent($this->dir);
		file_put_contents($path, (string)json_encode(['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => 'ovos:codesafe:shield:']));
		$plain = BasePrepend::consent($this->dir);
		file_put_contents($path, BasePrepend::GUARD . (string)json_encode(['network_mu' => '/srv/www/wp-content/mu-plugins'] + self::ENFORCE));
		$network = BasePrepend::consent($this->dir);
		$rewritten = BasePrepend::writeConsent($this->dir, self::ENFORCE);
		
		return $odd !== null && $odd['detect'] === false && $odd['enforce'] === false && $odd['kill'] === false && $odd['prefix'] === ''
			&& $odd['proxies'] === [] && $odd['rules'] === '' && $odd['uploads_guard'] === true && $odd['rest_prefix'] === ''
			&& $odd['login_cookie'] === 'wordpress_logged_in_0123' && isset($odd['unknown']) === false && isset($odd['network_mu']) === false
			&& $plain !== null && $plain['detect'] === true && $plain['enforce'] === true && $plain['uploads_guard'] === true && $plain['seal'] === ''
			&& isset($plain['network_mu']) === false && ($network['network_mu'] ?? null) === '/srv/www/wp-content/mu-plugins'
			&& $rewritten && BasePrepend::consent($this->dir)['seal'] === self::SEAL;
	}
	
	/**
	 * RULE: a consent write decides on the file as it reads it under the
	 * consent's lock: an off switch written after the writer's first read and
	 * before its lock makes the write one that switches the layers on, which
	 * a request whose view of the active plugins is out of date does not
	 * make and a current one does; a consent another writer wrote as wanted
	 * meanwhile is not written again. A write with nothing to change takes no
	 * lock and reads the file once. Falsify: decide on the first read — the
	 * request that read the consent before the deactivation switches the
	 * layers on again; lock and read again on every call — every request
	 * pays for both.
	 */
	public function a10AConsentWriteDecidesOnItsReadUnderTheLock(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
			$lock = StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::CONSENT_LOCK;
			$wanted = ['prefix' => 'other:'] + self::ENFORCE;
			$off = ['detect' => false, 'enforce' => false] + self::ENFORCE;
			// the first read hands the next read of the file another process's write: the one the writer makes under the lock
			$meanwhile = static function(array $written) use ($real): void
			{
				StoreProbe::$onRead[$real] = static function() use ($real, $written): void
				{
					StoreProbe::$onRead[$real] = static fn(): bool => BasePrepend::write($real, $written + ['written_at' => time()]);
				};
			};
			BasePrepend::writeConsent($dir, self::ENFORCE);
			$meanwhile($off);
			$late = BasePrepend::writeConsent($dir, $wanted, static fn(): bool => true);
			$kept = BasePrepend::consent($dir);
			BasePrepend::writeConsent($dir, self::ENFORCE);
			$meanwhile($off);
			$current = BasePrepend::writeConsent($dir, $wanted, static fn(): bool => false);
			$switched = BasePrepend::consent($dir);
			BasePrepend::writeConsent($dir, self::ENFORCE);
			$meanwhile($wanted);
			$same = BasePrepend::writeConsent($dir, $wanted);
			@unlink($lock);
			StoreProbe::$reads = [];
			$unchanged = BasePrepend::writeConsent($dir, $wanted);
			$once = StoreProbe::$reads[$real] ?? 0;
			
			return $late === false && $kept['detect'] === false && $kept['prefix'] === ''
				&& $current && $switched['detect'] === true && $switched['prefix'] === 'other:'
				&& $same === false && BasePrepend::consent($dir)['prefix'] === 'other:'
				&& $unchanged === false && $once === 1 && is_file($lock) === false;
		});
	}
	
	/**
	 * RULE: one request's waits for the consent's lock add up to
	 * CONSENT_WAIT_MS at most: a wait that ends with the lock uses up the
	 * time it took, a later write waits only for what is left, and past it a
	 * write asks once and is made without the lock. Another process holds
	 * the lock first and lets go of it 100 ms on; then this one holds it.
	 * Falsify: count only a wait that ran out — a request whose waits each
	 * end just short of it waits that long for each of its writes; give the
	 * write up past the wait — the file is not written; a budget above
	 * 200 ms — a request that is served waits past the store's bound.
	 */
	public function a10OneRequestsWaitsForTheConsentsLockShareOneBudget(): bool
	{
		$spent = new ReflectionProperty(BasePrepend::class, 'consentWaitedMs');
		$running = $this->consentRace([['role' => 'holder', 'hold_ms' => 100]]);
		$this->heldElsewhere();
		$first = BasePrepend::writeConsent($this->dir, ['prefix' => 'one:'] + self::ENFORCE);
		$afterFirst = $spent->getValue();
		$this->finished($running);
		$lock = fopen($this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT_LOCK, 'c');
		flock($lock, LOCK_EX);
		try
		{
			$second = BasePrepend::writeConsent($this->dir, ['prefix' => 'two:'] + self::ENFORCE);
			$afterSecond = $spent->getValue();
			$third = BasePrepend::writeConsent($this->dir, ['prefix' => 'three:'] + self::ENFORCE);
			$afterThird = $spent->getValue();
			// a request that waited 200 ms already
			$spent->setValue(null, 200.0);
			$fourth = BasePrepend::writeConsent($this->dir, ['prefix' => 'four:'] + self::ENFORCE);
			$afterFourth = $spent->getValue();
		}
		finally
		{
			flock($lock, LOCK_UN);
			fclose($lock);
		}
		
		return $first && $second && $third && $fourth && BasePrepend::consent($this->dir)['prefix'] === 'four:'
			&& $afterFirst >= 60 && $afterFirst < 190 && $afterSecond >= 199 && $afterSecond < 250
			&& $afterThird - $afterSecond < 20 && $afterFourth - 200.0 < 20;
	}
	
	/**
	 * RULE: a deactivation's write of the consent waits for the lock up to
	 * CONSENT_OFF_WAIT_MS, far past what a request waits, and writes once it
	 * comes: another process that holds the lock 1.2 s and writes the boxes
	 * on before it lets go is written over, and the consent ends off. It
	 * waits also where the file says off already when it starts, as the
	 * hook left it, while another process holds the lock to write it on.
	 * Falsify: let the deactivation wait as a request does, or a second —
	 * past it the off switch is written without the lock and the other's
	 * write lands after it; skip the lock where the file says off already —
	 * the write that other process has under way lands after the end of the
	 * deactivating request.
	 */
	public function a10ADeactivationsWriteWaitsForTheLockPastARequestsBudget(): bool
	{
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$running = $this->consentRace([['role' => 'holder', 'hold_ms' => 1200, 'consent' => true]]);
		$this->heldElsewhere();
		$started = microtime(true);
		$written = Lifecycle::disable($this->dir);
		$took = microtime(true) - $started;
		$this->finished($running);
		$consent = BasePrepend::consent($this->dir);
		$running = $this->consentRace([['role' => 'holder', 'hold_ms' => 300, 'consent' => true]]);
		$this->heldElsewhere();
		$again = Lifecycle::disable($this->dir);
		$this->finished($running);
		$after = BasePrepend::consent($this->dir);
		
		return $written && $consent['detect'] === false && $consent['enforce'] === false && $took >= 1.0
			&& $took < BasePrepend::CONSENT_OFF_WAIT_MS / 1000 && $again && $after['detect'] === false && $after['enforce'] === false;
	}
	
	/**
	 * RULE: a consent write holds the consent's lock only to read the file
	 * again, ask whether the request is out of date and rename its new file
	 * into place. The new file is written before the lock is taken; a refused
	 * one is removed, and the store pruned (its ruleset looked for), after
	 * the lock is let go. Only where another request changed the file after
	 * the first read is the new file written again under the lock, for the
	 * file as it reads then. Falsify: write the new file under the lock —
	 * every request that wants to switch the layers on holds the lock while
	 * its file is written and synced, and the end of a deactivation waits for
	 * all of them; remove a refused one, or prune, under the lock — the same;
	 * keep the first new file where the file changed — what the other request
	 * wrote is lost.
	 */
	public function a10AConsentWriteHoldsItsLockOnlyToReadAgainAskAndRename(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
			$off = ['detect' => false, 'enforce' => false] + self::ENFORCE;
			// the question, answered as given, written into the events where it is asked
			$asked = static fn(bool $answer): Closure => static function() use ($answer): bool
			{
				StoreProbe::$events[] = 'asked';
				
				return $answer;
			};
			// what one write does to the store's files, in order, a temp named by its target's name
			$events = static function(callable $write): array
			{
				StoreProbe::$events = [];
				$write();
				$seen = array_map(static fn(string $event): string => (string)preg_replace('~\.[0-9a-f]{16}\.tmp\.php~', '.tmp', $event), StoreProbe::$events);
				StoreProbe::$events = null;
				
				return $seen;
			};
			BasePrepend::writeConsent($dir, $off);
			// prune() looks for the ruleset the consent names before it removes any other
			StoreProbe::$stats = self::RULES_NAME;
			$on = $events(static fn(): bool => BasePrepend::writeConsent($dir, self::ENFORCE, $asked(false)));
			$change = $events(static fn(): bool => BasePrepend::writeConsent($dir, ['prefix' => 'other:'] + self::ENFORCE, $asked(false)));
			BasePrepend::writeConsent($dir, $off);
			$refused = $events(static fn(): bool => BasePrepend::writeConsent($dir, self::ENFORCE, $asked(true)));
			// another request names a login cookie after the first read
			StoreProbe::$onRead[$real] = static function() use ($real, $off): void
			{
				StoreProbe::$onRead[$real] = static fn(): bool => BasePrepend::write($real, ['login_cookie' => 'wordpress_logged_in_x'] + $off + ['written_at' => time()]);
			};
			$again = $events(static fn(): bool => BasePrepend::writeConsent($dir, array_diff_key(self::ENFORCE, ['login_cookie' => true]), $asked(false)));
			$consent = BasePrepend::consent($dir);
			[$temp, $file, $lock, $rules] = ['shield-consent.php.tmp', BasePrepend::CONSENT, BasePrepend::CONSENT_LOCK, self::RULES_NAME];
			
			return $on === ["made $temp", "lock $lock", 'asked', "rename $temp $file", "unlock $lock", "stat $rules"]
				&& $change === ["made $temp", "lock $lock", "rename $temp $file", "unlock $lock", "stat $rules"]
				&& $refused === ["made $temp", "lock $lock", 'asked', "unlock $lock", "remove $temp"]
				&& $again === ["made $temp", "lock $lock", "made $temp", 'asked', "rename $temp $file", "unlock $lock", "remove $temp", "stat $rules"]
				&& $consent['detect'] === true && $consent['login_cookie'] === 'wordpress_logged_in_x' && glob($this->dir . DIRECTORY_SEPARATOR . '*.tmp*') === [];
		});
	}
	
	/**
	 * RULE: where the store cannot be written, a request's consent write
	 * takes no lock and asks nothing: its new file cannot be made, so the
	 * write ends there, and a switch turned off still writes the consent in
	 * place, every switch off. A deactivation's write waits for the lock all
	 * the same: another process that holds it and writes the boxes on before
	 * it lets go is waited for, and the consent ends all off. Falsify: take
	 * the lock before the new file
	 * is written — every request on such a store takes the lock and waits
	 * for whoever holds it; let the deactivation skip the lock too — the
	 * other process's write lands after the deactivation's, and the layers
	 * stay on.
	 */
	public function a10AStoreThatCannotBeWrittenCostsARequestNoLock(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			$path = $real . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
			$asked = 0;
			$stale = static function() use (&$asked): bool
			{
				$asked++;
				
				return false;
			};
			touch($real . DIRECTORY_SEPARATOR . BasePrepend::CONSENT_LOCK);
			// the consent emptied, as a deactivation leaves it where the store cannot be written
			file_put_contents($path, '');
			StoreProbe::$readOnly = true;
			StoreProbe::$events = [];
			$on = BasePrepend::writeConsent($dir, self::ENFORCE, $stale);
			$stillEmpty = (string)file_get_contents($path);
			// detection switched off over a consent that is on: written in place, all off
			BasePrepend::writeConsent($real, self::ENFORCE);
			$off = BasePrepend::writeConsent($dir, ['detect' => false] + self::ENFORCE, $stale);
			$allOff = static function() use ($real): bool
			{
				$left = BasePrepend::consent($real);
				
				return $left !== null && [$left['detect'], $left['enforce'], $left['entries']] === [false, false, false];
			};
			$emptied = $allOff();
			$requests = StoreProbe::$events;
			// the store can be written at the first read; under the lock the file has changed and the store cannot be written
			StoreProbe::$readOnly = false;
			BasePrepend::writeConsent($real, ['detect' => false] + self::ENFORCE);
			StoreProbe::$onRead[$path] = static function() use ($path): void
			{
				StoreProbe::$onRead[$path] = static function() use ($path): void
				{
					BasePrepend::write($path, ['detect' => false, 'prefix' => 'other:'] + self::ENFORCE + ['written_at' => time()]);
					StoreProbe::$readOnly = true;
				};
			};
			$late = BasePrepend::writeConsent($dir, self::ENFORCE, $stale);
			$lateKept = BasePrepend::consent($real)['prefix'] ?? null;
			StoreProbe::$readOnly = false;
			array_map('unlink', glob($real . DIRECTORY_SEPARATOR . '*.tmp*') ?: []);
			StoreProbe::$readOnly = true;
			// the deactivation, while another process holds the lock 300 ms and writes the boxes on before it lets go
			BasePrepend::writeConsent($real, self::ENFORCE);
			StoreProbe::$events = [];
			$running = $this->consentRace([['role' => 'holder', 'hold_ms' => 300, 'consent' => true]]);
			$this->heldElsewhere();
			$disabled = Lifecycle::disable($dir);
			$this->finished($running);
			
			return $on === false && $stillEmpty === '' && $off === false && $emptied && $requests === [] && $asked === 0
				&& $late === false && $lateKept === 'other:' && $disabled === false && in_array('lock ' . BasePrepend::CONSENT_LOCK, StoreProbe::$events, true)
				&& $allOff();
		});
	}
	
	/**
	 * RULE: a consent write that is allowed and then fails is a failed write,
	 * not a refused one: where it turns off a switch the file has on, the
	 * file goes. Here the write turns the watch on and blocking off, the
	 * request is not out of date, and then the file can be neither replaced
	 * nor written in place. Refused, the same write leaves the file as it
	 * was. Falsify: count a write that asked the question as refused — a
	 * failed write keeps on a switch the owner turned off.
	 */
	public function a10AWriteAllowedAndThenFailedIsAFailedWrite(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$path = StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
			$blocking = ['detect' => false, 'entries' => false] + self::ENFORCE;
			$wanted = ['entries' => true, 'enforce' => false] + $blocking;
			BasePrepend::writeConsent($dir, $blocking);
			$kept = (string)file_get_contents($path);
			$refused = BasePrepend::writeConsent($dir, $wanted, static fn(): bool => true);
			$same = (string)file_get_contents($path) === $kept;
			$failed = BasePrepend::writeConsent($dir, $wanted, static function(): bool
			{
				// allowed, and from here on the file can be neither replaced nor written in place
				StoreProbe::$renames = false;
				StoreProbe::$rewrites = false;
				
				return false;
			});
			
			return $refused === false && $same && $failed === false && is_file($path) === false && glob($this->dir . DIRECTORY_SEPARATOR . '*.tmp*') === [];
		});
	}
	
	/**
	 * RULE: a write whose question throws leaves no temp file and the lock
	 * free, and the throw goes on to the caller with the files as they were:
	 * the consent's new file, written before the lock or again under it where
	 * another request changed the file meanwhile, and the must-use file's;
	 * replaceFile()'s temp also where its own gate throws. Falsify: remove the
	 * temp only where the question answered — every request whose question
	 * throws leaves a file behind until the store's sweep.
	 */
	public function a10AWriteWhoseQuestionThrowsLeavesNoTemp(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			$path = $real . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
			$mu = $real . DIRECTORY_SEPARATOR . 'mu';
			mkdir($mu);
			$throws = static function(): bool
			{
				throw new RuntimeException('the question threw');
			};
			// the message of what the write threw
			$threw = static function(callable $write): string
			{
				try
				{
					$write();
				}
				catch(RuntimeException $error)
				{
					return $error->getMessage();
				}
				
				return 'no throw';
			};
			$off = ['detect' => false, 'entries' => false] + self::ENFORCE;
			BasePrepend::writeConsent($dir, $off);
			$kept = (string)file_get_contents($path);
			$consent = $threw(static fn(): bool => BasePrepend::writeConsent($dir, self::ENFORCE, $throws));
			$consentKept = (string)file_get_contents($path) === $kept;
			// another request writes the file after the first read: a second new file is written under the lock
			StoreProbe::$onRead[$path] = static function() use ($path, $off): void
			{
				StoreProbe::$onRead[$path] = static fn(): bool => BasePrepend::write($path, ['prefix' => 'other:'] + $off + ['written_at' => time()]);
			};
			$again = $threw(static fn(): bool => BasePrepend::writeConsent($dir, self::ENFORCE, $throws));
			$mustUse = $threw(static fn(): string => BasePrepend::ensureMuPlugin($dir, $mu, $throws));
			$file = $mu . DIRECTORY_SEPARATOR . 'kept.php';
			file_put_contents($file, '<?php // kept');
			$replaced = $threw(static fn(): bool => BasePrepend::replaceFile($file, '<?php // new', $throws));
			$handle = fopen($real . DIRECTORY_SEPARATOR . BasePrepend::CONSENT_LOCK, 'c');
			$free = flock($handle, LOCK_EX | LOCK_NB);
			fclose($handle);
			
			return $consent === 'the question threw' && $consentKept && $again === 'the question threw' && BasePrepend::consent($dir)['prefix'] === 'other:'
				&& $mustUse === 'the question threw' && is_file($mu . DIRECTORY_SEPARATOR . BasePrepend::MU_PLUGIN) === false
				&& $replaced === 'the question threw' && (string)file_get_contents($file) === '<?php // kept'
				&& [...(glob($real . DIRECTORY_SEPARATOR . '*.tmp*') ?: []), ...(glob($mu . DIRECTORY_SEPARATOR . '*.tmp') ?: [])] === [] && $free;
		});
	}
	
	/**
	 * RULE: a ruleset that is not there, or is sealed under another key,
	 * reads as none: the early layers leave the request to the adapter.
	 * Falsify: judge by a record the seal does not hold — a ruleset another
	 * install wrote, or anyone who can write the store, decides here.
	 */
	public function a14ARulesetMissingOrSealedElsewhereReadsAsNone(): bool
	{
		$server = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/x', 'REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => self::BOT];
		$sealed = BasePrepend::judge($this->dir, $server, [], [], null, self::ENFORCE, $ran);
		$missing = BasePrepend::judge($this->dir, $server, [], [], null, ['rules' => 'shield-cdcdcdcdcdcdcdcdcdcdcdcd.json'] + self::ENFORCE, $ran);
		$elsewhere = BasePrepend::judge($this->dir, $server, [], [], null, ['seal' => Kernel::sealKey('another-key')] + self::ENFORCE, $ran);
		
		return ($sealed['verdict'] ?? null)?->isBlock() === true && $missing === null && $elsewhere === null;
	}
	
	/**
	 * RULE: a ruleset whose new record cannot be written whole (a disk that
	 * takes a few bytes) leaves the old file as it was: a short write never
	 * replaces it. Falsify: write it in place — the ruleset is cut and every
	 * layer reads none.
	 */
	public function a15ARulesetThatCannotBeWrittenLeavesTheOldOne(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir) . DIRECTORY_SEPARATOR . self::RULES_NAME;
			$before = (string)file_get_contents($real);
			StoreProbe::$short = 10;
			(new Store($dir . DIRECTORY_SEPARATOR . self::RULES_NAME, ''))->write(Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness',
				'rules' => []], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
			StoreProbe::$short = -1;
			
			return (string)file_get_contents($real) === $before && glob($real . '.*.tmp') === [];
		});
	}
	
	/**
	 * RULE: a queue file that does not decode hands nothing on and is set to
	 * QUEUE_IDLE in place, and the next refusal is queued and drained as
	 * ever. Falsify: leave it as it is — every page drains it again.
	 */
	public function a18AnUnusableQueueFileIsSetIdle(): bool
	{
		$queue = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE;
		file_put_contents($queue, BasePrepend::GUARD . '[{"kind":"shield_block","mess');
		$first = $this->drainedMessages();
		$idle = (string)file_get_contents($queue) === BasePrepend::QUEUE_IDLE;
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'after', ['rule' => 7]]);
		
		return $first === [] && $idle && $this->drainedMessages() === ['after'];
	}
	
	/**
	 * RULE: a queued entry of another shape — no context, no time, unknown
	 * keys — is handed on with what it has; one without a kind or a message
	 * is skipped. Falsify: require every key — an older version's entries
	 * are lost; hand on one without a kind — the Sender gets no event type.
	 */
	public function a19AQueueEntryOfAnotherShapeIsHandedOnWithWhatItHas(): bool
	{
		BasePrepend::write($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, [
			['kind' => Verdict::KIND_BLOCK, 'message' => 'bare'],
			['kind' => Verdict::KIND_OBSERVE, 'message' => 'odd', 'extra' => 'not a list', 'context' => 5, 'future' => ['x' => 1]],
			['message' => 'no kind'],
			['kind' => Verdict::KIND_BLOCK],
			'not an entry',
		]);
		$handed = [];
		BasePrepend::drain($this->dir, static function(string $kind, string $message, array $extra, array $context) use (&$handed): void
		{
			$handed[] = [$kind, $message, $extra, $context];
		});
		
		return $handed === [[Verdict::KIND_BLOCK, 'bare', ['layer' => 'prepend'], []], [Verdict::KIND_OBSERVE, 'odd', ['layer' => 'prepend'], []]];
	}
	
	/**
	 * RULE: a must-use file that is missing is written again while the
	 * Shield is on, in this version's exact text. Falsify: write it only on
	 * activation — once deleted, the must-use stage never comes back.
	 */
	public function a37AMissingMustUseFileIsWrittenAgain(): bool
	{
		$mu = $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins';
		$path = BasePrepend::ensureMuPlugin($this->dir, $mu);
		unlink($path);
		$again = BasePrepend::ensureMuPlugin($this->dir, $mu);
		
		return $again === $path && (string)file_get_contents($path) === BasePrepend::muPluginText(BasePrepend::source(), var_export($this->dir, true));
	}
	
	/**
	 * RULE: a file by the must-use file's name that is not the plugin's is
	 * never touched: not rewritten while the Shield is on, not removed while
	 * it is off. Falsify: write or remove by name alone — another plugin's
	 * file is replaced or deleted.
	 */
	public function a42AForeignFileByTheMustUseNameIsNeverTouched(): bool
	{
		$mu = $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins';
		mkdir($mu);
		$path = $mu . DIRECTORY_SEPARATOR . BasePrepend::MU_PLUGIN;
		$foreign = "<?php\n// another plugin's own file by this name\n";
		file_put_contents($path, $foreign);
		
		return BasePrepend::ensureMuPlugin($this->dir, $mu) === '' && BasePrepend::removeMuPlugin($mu) === false
			&& (string)file_get_contents($path) === $foreign;
	}
	
	/**
	 * RULE: Kernel.php and Wordpress.php of v1.0.3 and of this version link
	 * whichever pair a copy leaves side by side, both ways: each pair is
	 * loaded in a process of its own from the release's git tag. A pair
	 * that fatals is named. Falsify: give Platform a method v1.0.3's module
	 * lacks — the new kernel beside the old module fatals at its
	 * declaration.
	 */
	public function a41aKernelAndModuleOfTwoVersionsLinkBothWays(): bool
	{
		$kernels = ['new' => __DIR__ . '/../src/Shield/Kernel.php', 'v1.0.3' => $this->released('v1.0.3', 'src/Shield/Kernel.php')];
		$modules = ['new' => __DIR__ . '/../src/Shield/Wordpress.php', 'v1.0.3' => $this->released('v1.0.3', 'src/Shield/Wordpress.php')];
		$fatal = [];
		foreach($kernels as $kernelOf => $kernel)
		{
			foreach($modules as $moduleOf => $module)
			{
				$code = 'require ' . var_export($kernel, true) . '; require ' . var_export($module, true) . '; new Ovos\\Codesafe\\Shield\\Wordpress(); echo \'linked\';';
				$process = proc_open([PHP_BINARY, '-n', '-r', $code], [0 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'], 1 => ['pipe', 'w'],
					2 => ['pipe', 'w']], $pipes);
				$linked = '';
				if(is_resource($process))
				{
					$linked = (string)stream_get_contents($pipes[1]) . (string)stream_get_contents($pipes[2]);
					fclose($pipes[1]);
					fclose($pipes[2]);
					proc_close($process);
				}
				if(str_ends_with(trim($linked), 'linked') === false)
				{
					$fatal[] = 'kernel ' . $kernelOf . ' x module ' . $moduleOf;
				}
			}
		}
		
		// the pairs that fatal, named in the run's table
		return $fatal === [] ?: throw new RuntimeException(implode(', ', $fatal));
	}
	
	/**
	 * RULE: one site under two host names, a request of each at once, each
	 * syncing the consent and naming its host's login cookie: both names end
	 * up kept, the ruleset's name never changes, and once both are kept the
	 * requests stop rewriting the file. Real processes behind a start
	 * barrier. Two late rewrites at most: on Windows a rename over a file
	 * another process reads fails, the consent is then written in place, and
	 * a read that meets it half written rewrites it once more. The site is
	 * a network's, its must-use directory in the consent. Falsify: keep one
	 * name, the newest — the two hosts rewrite the file for each other on
	 * every request; read the must-use directory back unlike it was written
	 * — every request rewrites the file.
	 */
	public function a11TwoHostNamesAddTheirCookieOnceThenRewriteNoMore(): bool
	{
		$mu = '/srv/www/wp-content/mu-plugins';
		BasePrepend::writeConsent($this->dir, ['prefix' => 'ovos:codesafe:shield:site:', 'login_cookie' => ''] + self::ENFORCE);
		$seen = $this->race([['role' => 'host', 'cookie' => 'wordpress_logged_in_alpha', 'network_mu' => $mu],
			['role' => 'host', 'cookie' => 'wordpress_logged_in_beta', 'network_mu' => $mu]], 60);
		$late = [];
		foreach($seen as $one)
		{
			$late = [...$late, ...array_filter($one['rewrites'] ?? [30, 31, 32], static fn(int $round): bool => $round >= 30)];
		}
		$names = explode(' ', (string)(BasePrepend::consent($this->dir)['login_cookie'] ?? ''));
		sort($names);
		
		return count($seen) === 2 && count($late) <= 2 && $names === ['wordpress_logged_in_alpha', 'wordpress_logged_in_beta']
			&& BasePrepend::consent($this->dir)['rules'] === self::RULES_NAME && (BasePrepend::consent($this->dir)['network_mu'] ?? null) === $mu;
	}
	
	/**
	 * RULE: a one-field writer adds its field to the consent as it reads it
	 * under the lock, so what another writer wrote between this writer's
	 * first read and its lock is kept: another host's login cookie name and
	 * an off switch. No host's name is lost, and a writer at init never
	 * switches the layers on again. Each of the three writers; and where the
	 * consent is gone by then, nothing is written. Falsify: write the field
	 * over the consent of the first read — the other host's name is gone,
	 * and the boxes come back on over the off switch; write over a consent
	 * that is gone — a consent of empty fields appears.
	 */
	public function a11AFieldWriterKeepsWhatAnotherWroteBeforeItsLock(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
			$uploads = BasePrepend::uploadsOf([$this->dir . DIRECTORY_SEPARATOR . 'uploads']);
			// the other writer's consent lands between this writer's first read and its read under the lock
			$other = ['detect' => false, 'enforce' => false, 'login_cookie' => 'wordpress_logged_in_beta'] + self::ENFORCE;
			$writes = [
				'prefix' => static fn(): bool => BasePrepend::writeRestPrefix($dir, 'api'),
				'cookie' => static fn(): bool => BasePrepend::writeLoginCookie($dir, 'wordpress_logged_in_alpha'),
				'uploads' => static fn(): bool => BasePrepend::writeUploads($dir, $uploads),
			];
			$seen = [];
			foreach($writes as $field => $write)
			{
				BasePrepend::writeConsent($dir, self::ENFORCE);
				StoreProbe::$onRead[$real] = static function() use ($real, $other): void
				{
					StoreProbe::$onRead[$real] = static fn(): bool => BasePrepend::write($real, $other + ['written_at' => time()]);
				};
				$written = $write();
				$consent = (array)BasePrepend::consent($this->dir);
				$seen[$field] = [$written, $consent['detect'], $consent['enforce'], $consent['login_cookie'], $consent['rest_prefix'], $consent['uploads']];
			}
			// the consent removed between a writer's first read and its read under the lock
			BasePrepend::writeConsent($dir, self::ENFORCE);
			StoreProbe::$onRead[$real] = static function() use ($real): void
			{
				StoreProbe::$onRead[$real] = static fn(): bool => unlink($real);
			};
			$gone = BasePrepend::writeLoginCookie($dir, 'wordpress_logged_in_gamma') === false && is_file($real) === false;
			
			return $gone && $seen === [
				'prefix' => [true, false, false, 'wordpress_logged_in_beta', 'api', []],
				'cookie' => [true, false, false, 'wordpress_logged_in_alpha wordpress_logged_in_beta', 'wp-json', []],
				'uploads' => [true, false, false, 'wordpress_logged_in_beta', 'wp-json', $uploads],
			];
		});
	}
	
	/**
	 * RULE: a deactivation among requests that loaded the plugin as active
	 * and keep syncing ends with the early layers off, the consent off and
	 * no must-use file, in every round. Between the hook and WordPress's save
	 * the requests switch both on again; once it saved, each is a request
	 * whose view of the active plugins is out of date and switches nothing
	 * on; the end of the deactivating request switches both off once more,
	 * under the lock. Four request processes and the deactivation, real
	 * processes, three rounds. Falsify: let an out-of-date request switch
	 * the layers on — they are on again after the end of the deactivating
	 * request; leave that end out — what the requests switched on before
	 * the save stays on.
	 */
	public function aDeactivationAmongSyncingRequestsEndsWithTheEarlyLayersOff(): bool
	{
		$mu = $this->dir . DIRECTORY_SEPARATOR . 'mu';
		$ends = [];
		$between = 0;
		for($round = 0; $round < 3; $round++)
		{
			@unlink($this->dir . DIRECTORY_SEPARATOR . 'stop');
			file_put_contents($this->dir . DIRECTORY_SEPARATOR . 'db', (string)json_encode(['active' => true]));
			BasePrepend::writeConsent($this->dir, self::ENFORCE);
			BasePrepend::ensureMuPlugin($this->dir, $mu);
			$running = $this->consentRace([...array_fill(0, 4, ['role' => 'request']), ['role' => 'deactivation', 'delay_ms' => 150, 'save_ms' => 150]]);
			$deactivation = $this->finished([array_pop($running)]);
			// the requests go on a while after the deactivating request ended
			usleep(200000);
			touch($this->dir . DIRECTORY_SEPARATOR . 'stop');
			$requests = $this->finished($running);
			$ends[] = [BasePrepend::consent($this->dir)['detect'] ?? null, is_file($mu . DIRECTORY_SEPARATOR . BasePrepend::MU_PLUGIN),
				count(array_filter($requests, static fn(array $one): bool => ($one['rounds'] ?? 0) > 0))];
			$between+= (int)(($deactivation[0]['on_before_save'] ?? false) === true);
		}
		
		return $ends === [[false, false, 4], [false, false, 4], [false, false, 4]] && $between > 0;
	}
	
	/**
	 * RULE: v1.0.3 and this version writing the consent in turn, each with
	 * its own prefix, while this version's readers read it: the ruleset's
	 * name never changes and the file ends whole; a reader may meet v1.0.3's
	 * in-place write, which reads as none for that read. v1.0.3 from its git
	 * tag, real processes behind a start barrier; then, without the race's
	 * luck, a writer of this version that meets v1.0.3's write half done in
	 * every read keeps the name too. Falsify: draw a new name for a consent
	 * that does not read — the store gains a ruleset with each torn read.
	 */
	public function a13OldAndNewVersionsWriteInTurnAndKeepOneRuleset(): bool
	{
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$old = $this->released('v1.0.3', 'src/Shield/Prepend.php');
		$seen = $this->race([['role' => 'writer', 'prefix' => 'ovos:codesafe:shield:', 'prepend' => $old], ['role' => 'writer', 'prefix' => 'ovos:codesafe:shield:new:'],
			['role' => 'reader'], ['role' => 'reader']], 100);
		$names = [];
		foreach($seen as $one)
		{
			$names = [...$names, ...($one['rules'] ?? [])];
		}
		// v1.0.3's in-place write caught half done, by every read the new writer makes of it
		$path = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
		$whole = (string)file_get_contents($path);
		file_put_contents($path, substr($whole, 0, intdiv(strlen($whole), 2)));
		// the writer names no ruleset, as the race's writers name none
		$consent = ['prefix' => 'ovos:codesafe:shield:torn:'] + self::ENFORCE;
		unset($consent['rules']);
		BasePrepend::writeConsent($this->dir, $consent);
		$torn = BasePrepend::consent($this->dir)['rules'] ?? null;
		
		return count($seen) === 4 && isset($seen[0]['error']) === false && array_values(array_unique($names)) === [self::RULES_NAME] && $torn === self::RULES_NAME
			&& (BasePrepend::consent($this->dir)['rules'] ?? null) === self::RULES_NAME
			&& glob($this->dir . DIRECTORY_SEPARATOR . 'shield-*.json') === [$this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME];
	}
	
	/**
	 * RULE: on a network this version's consent names the must-use
	 * directory, which v1.0.3 neither reads nor writes. Written in turn under
	 * one prefix, v1.0.3's first write and this version's first are the only
	 * rewrites: v1.0.3 never rewrites the file for the field, and this
	 * version, having added it, finds it there. v1.0.3's reader takes the
	 * file as before, the field unseen. Under each version's own prefix, as
	 * the two really write, every turn is a rewrite with the field as
	 * without it. Each write a process of its own, v1.0.3 from its git tag.
	 * Falsify: read the field back unlike it was written — this version
	 * rewrites the file on every request.
	 */
	public function a13TheNetworksFieldAddsNoRewriteWhileV103AndThisVersionWriteInTurn(): bool
	{
		$old = $this->released('v1.0.3', 'src/Shield/Prepend.php');
		$network = ['network_mu' => '/srv/www/wp-content/mu-plugins'];
		// one write in a process of its own: whether it rewrote the file, 2 where the process failed
		$write = fn(string $prefix, array $writer): int => count($this->race([['role' => 'writer', 'prefix' => $prefix] + $writer], 1)[0]['rewrites'] ?? [0, 0]);
		$turns = [];
		for($turn = 0; $turn < 3; $turn++)
		{
			$turns[] = $write('ovos:codesafe:shield:same:', ['prepend' => $old]);
			$turns[] = $write('ovos:codesafe:shield:same:', $network);
		}
		$read = $this->race([['role' => 'reader', 'prepend' => $old]], 1)[0]['read'] ?? [];
		// each version's own prefix, this version with the field and without it
		$apart = static function(array $field) use ($write, $old): array
		{
			$counts = [];
			for($turn = 0; $turn < 2; $turn++)
			{
				$counts[] = $write('ovos:codesafe:shield:old:', ['prepend' => $old]);
				$counts[] = $write('ovos:codesafe:shield:new:', $field);
			}
			
			return $counts;
		};
		
		return $turns === [1, 1, 0, 0, 0, 0]
			&& ($read['detect'] ?? null) === true && ($read['prefix'] ?? null) === 'ovos:codesafe:shield:same:' && ($read['seal'] ?? null) === str_repeat('a', 64)
			&& isset($read['network_mu']) === false
			&& $apart($network) === [1, 1, 1, 1] && $apart([]) === [1, 1, 1, 1];
	}
	
	/**
	 * RULE: a drainer killed while it hands the reports on, or once its
	 * drain returned and before the post, loses what it took and never has
	 * it handed on twice: each slot is emptied before its records are
	 * handed on. Real processes. Falsify: empty the slots after handing on —
	 * the next drain hands on again what the killed one was handed.
	 */
	public function a26ADrainerKilledAtASeam(): bool
	{
		$fill = function(): void
		{
			foreach(['one', 'two', 'three'] as $message)
			{
				BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, $message, ['rule' => 7]]);
			}
		};
		$fill();
		$this->race([['role' => 'dier', 'at' => 'hand-on']], 1);
		$afterHandOn = $this->drainedMessages();
		$fill();
		$this->race([['role' => 'dier', 'at' => 'post']], 1);
		$afterPost = $this->drainedMessages();
		
		return $afterHandOn === [] && $afterPost === [] && $this->slotsHolding($this->dir) === [];
	}
	
	/**
	 * RULE: a report 1.0.3 queues into the queue file while a drain reads
	 * the slots is kept for the next drain: the drain sets the queue file
	 * idle before it opens a slot and never writes it back after. The older
	 * version's write is made as the drain opens the first slot. Falsify:
	 * set the queue file idle after the slots — 1.0.3's report is written
	 * over.
	 */
	public function a30AnOlderVersionsReportQueuedDuringADrainIsKept(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			for($index = 0; $index < 60; $index++)
			{
				BasePrepend::queue($real, [Verdict::KIND_BLOCK, 'r' . $index, ['rule' => 7]]);
			}
			// v1.0.3's queue() meanwhile: the queue file written in place
			StoreProbe::$onOpen = [$real . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_PART . '00.php' => static function() use ($real): void
			{
				file_put_contents($real . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, BasePrepend::GUARD
					. (string)json_encode([['kind' => Verdict::KIND_BLOCK, 'message' => 'old', 'extra' => [], 'context' => [], 'at' => time()]]));
			}];
			$first = [];
			BasePrepend::drain($dir, static function(string $kind, string $message) use (&$first): void
			{
				$first[] = $message;
			}, 50);
			StoreProbe::$onOpen = [];
			$rest = [];
			BasePrepend::drain($dir, static function(string $kind, string $message) use (&$rest): void
			{
				$rest[] = $message;
			});
			
			return count($first) === 50 && count($rest) === 11 && in_array('old', $rest, true);
		});
	}
	
	/**
	 * RULE: a queue file another request holds — 1.0.3 writes its list
	 * under that lock — is left as it is: a refusal's mark leaves it idle,
	 * and once the holder wrote its list a drain still takes the slots and
	 * leaves the list until the file is free; the next drain takes it. The
	 * lock reads as held through the store's probe, as on every platform.
	 * Falsify: mark it without its lock — the file 1.0.3 is writing is cut;
	 * read it without the lock — a list half written is read.
	 */
	public function a30AQueueFileAnotherHoldsIsLeftAsItIs(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$queue = StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::QUEUE;
			file_put_contents($queue, BasePrepend::QUEUE_IDLE);
			StoreProbe::$busy = BasePrepend::QUEUE;
			BasePrepend::queueRefused($dir, [[Verdict::KIND_BLOCK, 'newer', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
			$unmarked = (string)file_get_contents($queue) === BasePrepend::QUEUE_IDLE;
			// the holder's list, written under its lock
			$list = BasePrepend::GUARD . (string)json_encode([['kind' => Verdict::KIND_BLOCK, 'message' => 'older', 'extra' => [], 'context' => [],
				'at' => time() - 1]]);
			file_put_contents($queue, $list);
			$drain = static function() use ($dir): array
			{
				$handed = [];
				BasePrepend::drain($dir, static function(string $kind, string $message) use (&$handed): void
				{
					$handed[] = $message;
				});
				
				return $handed;
			};
			$first = $drain();
			$kept = (string)file_get_contents($queue) === $list;
			StoreProbe::$busy = '';
			StoreProbe::release();
			
			return $unmarked && $kept && $first === ['newer'] && $drain() === ['older'];
		});
	}
	
	/**
	 * RULE: the first record after a drain marks the queue file with one
	 * look at its name (lstat(), whose answer the look for a link reads from
	 * PHP's stat cache) and one at the file it opened, under its lock: on
	 * Windows each look by name opens the file once more. Read off the
	 * store's own record. Falsify: look at the size by stat() — the look for
	 * a link asks the name again; read the file to its end — PHP asks its
	 * size once more.
	 */
	public function aRefusalMarksTheQueueWithOneLookAtIt(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$queue = StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::QUEUE;
			file_put_contents($queue, BasePrepend::QUEUE_IDLE);
			StoreProbe::$events = [];
			StoreProbe::$stats = BasePrepend::QUEUE;
			StoreProbe::$fstats = BasePrepend::QUEUE;
			BasePrepend::queueRefused($dir, [[Verdict::KIND_BLOCK, 'marked', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
			$seen = array_values(array_filter(StoreProbe::$events, static fn(string $event): bool => str_ends_with($event, ' ' . BasePrepend::QUEUE)));
			$name = BasePrepend::QUEUE;
			
			return $seen === ['stat ' . $name, 'lock ' . $name, 'fstat ' . $name, 'unlock ' . $name]
				&& (string)file_get_contents($queue) === BasePrepend::QUEUE_WAITING;
		});
	}
	
	/**
	 * RULE: a link at the queue file's name is never marked: the record goes
	 * into its slot, and the file the link names keeps every byte. Falsify:
	 * open the queue file without the look for a link — the file the link
	 * names is written.
	 */
	public function aLinkAtTheQueueFilesNameIsNeverMarked(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			$queue = $real . DIRECTORY_SEPARATOR . BasePrepend::QUEUE;
			file_put_contents($queue, BasePrepend::QUEUE_IDLE);
			StoreProbe::$links = BasePrepend::QUEUE;
			BasePrepend::queueRefused($dir, [[Verdict::KIND_BLOCK, 'beside a link', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
			StoreProbe::$links = '';
			$slotted = 0;
			foreach($this->slotPaths($real) as $slot)
			{
				$slotted += is_file($slot) && str_contains((string)file_get_contents($slot), 'beside a link') ? 1 : 0;
			}
			
			return (string)file_get_contents($queue) === BasePrepend::QUEUE_IDLE && $slotted === 1;
		});
	}
	
	/**
	 * RULE: a drain leaves a slot another request holds — its writer may be
	 * halfway through a record — and takes the slots beside it, and marks
	 * the queue file for the slot it left: a writer marks it only for its
	 * slot's first record, so the one appending there now marks nothing.
	 * The next drain takes it. The lock reads as held through the store's
	 * probe, as on every platform. Falsify: read a slot without its lock — a
	 * record still being written is cut, dropped and lost; leave the queue
	 * file idle after a slot was left — its records wait unmarked.
	 */
	public function a30ADrainLeavesASlotItsWriterHolds(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			BasePrepend::queue($real, [Verdict::KIND_BLOCK, 'held', ['rule' => 7]]);
			StoreProbe::$busy = $this->slotsHolding($real)[0] ?? '';
			BasePrepend::queue($dir, [Verdict::KIND_BLOCK, 'beside', ['rule' => 7]]);
			$drain = static function() use ($dir): array
			{
				$handed = [];
				BasePrepend::drain($dir, static function(string $kind, string $message) use (&$handed): void
				{
					$handed[] = $message;
				});
				
				return $handed;
			};
			$first = $drain();
			StoreProbe::$busy = '';
			StoreProbe::release();
			$marked = (string)file_get_contents($real . DIRECTORY_SEPARATOR . BasePrepend::QUEUE) === BasePrepend::QUEUE_WAITING;
			
			return $first === ['beside'] && $marked && $drain() === ['held'];
		});
	}
	
	/**
	 * RULE: v1.0.3 running alone beside a claim and a data temp an earlier
	 * build left hands nothing of the claim on and leaves both; this
	 * version, once back, carries the claim into a slot at its tidy, hands
	 * it on at the next drain and removes the temp past its age. v1.0.3
	 * from its git tag, in a process of its own. Falsify: leave the claim to
	 * the page's drain — it never reads it, and the reports wait for ever.
	 */
	public function a43AClaimAndATempLeftForAnOlderVersionAreClearedOnReturn(): bool
	{
		$claim = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_CLAIM;
		BasePrepend::write($claim, [['kind' => Verdict::KIND_BLOCK, 'message' => 'claimed', 'extra' => [], 'context' => [], 'at' => time()]]);
		$temp = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT . '.0123456789abcdef.tmp.php';
		file_put_contents($temp, BasePrepend::GUARD . '{"cut');
		touch($temp, time() - 120);
		$old = $this->race([['role' => 'drainer', 'prepend' => $this->released('v1.0.3', 'src/Shield/Prepend.php')]], 1);
		$leftByOld = is_file($claim) && is_file($temp);
		BasePrepend::tidyQueue($this->dir);
		$handed = $this->drainedMessages();
		BasePrepend::pruneTemps($this->dir);
		
		return ($old[0]['handed'] ?? null) === [] && $leftByOld && $handed === ['claimed'] && is_file($claim) === false && is_file($temp) === false;
	}
	
	/**
	 * RULE: the layer before WordPress refuses the machine's block (rule 71)
	 * for the editor's browser as for anyone, and keeps an offer for that
	 * browser session, which the adapter's kernel vouched for at a page
	 * WordPress proved, in the record on disk, never a step back; the step
	 * back the editor confirms through the adapter's kernel lands in the
	 * record on disk as well as in APCu, and the layer honours it from the
	 * file: the rule only observes for anyone after, the layer reading the
	 * file alone or APCu under the consent's prefix. With APCu and without.
	 * Falsify: keep the offer or the step back in APCu alone — the editor
	 * confirms nothing, or a layer reading the file refuses the request the
	 * editor stepped back on every server; or let the layer step it back.
	 */
	public function a44AnOfferTheLayerKeepsIsConfirmedThroughTheAdaptersKernel(): bool
	{
		$root = $this->site();
		$file = $this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME;
		$at = 1789990000;
		$machine = ['id' => 71, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null, 'who' => 'anyone',
			'trial' => ['at' => $at, 'can' => 'edit_posts'], 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_trial']]];
		// a form posted from the site's own page, as an offer needs
		$server = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/?action=fx_trial', 'HTTP_USER_AGENT' => 'Mozilla/5.0', 'REMOTE_ADDR' => '203.0.113.9',
			'SCRIPT_FILENAME' => $root . '/index.php', 'HTTP_SEC_FETCH_SITE' => 'same-origin', 'HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_DEST' => 'document'];
		$apcu = function_exists('apcu_enabled') && apcu_enabled();
		$results = [];
		foreach($apcu ? [true, false] : [false] as $tiered)
		{
			$prefix = $tiered ? 'tests:shield-store-step:' . uniqid() . ':' : '';
			try
			{
				(new Store($file, $prefix, $tiered))->write(Ruleset::fromPayload(['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'harness',
					'rules' => [$machine]], time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
				// the rule's state as the layer judges it under the consent's prefix: 71 refused, 0 passed, -71 observed
				$layer = function(string $under, array $cookies = []) use ($root, $server): int
				{
					BasePrepend::writeConsent($this->dir, ['prefix' => $under, 'root' => $root, 'content' => $root . '/wp-content'] + self::ENFORCE);
					$verdict = BasePrepend::judge($this->dir, $server, [], $cookies)['verdict'] ?? null;
					
					return $verdict === null ? 0 : ($verdict->isBlock() ? 1 : -1) * (int)$verdict->rule['id'];
				};
				// the editor's browser session, as every stage tells it by the login cookie's value, in a browser that opened wp-admin
				$cookies = self::opened(['wordpress_logged_in_' . md5('x') => 'editor|1999999999|token|hmac'], $server);
				$who = (string)BasePrepend::whoOf($cookies, $server, Kernel::sealKey(self::KEY));
				$kernel = new Kernel('', '', new Store($file, $prefix, $tiered), static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''], null,
					platforms: BasePrepend::platforms(), sealKey: Kernel::sealKey(self::KEY));
				// the adapter's word on a page WordPress proved that session at
				$kernel->vouch($who);
				$before = [$layer($prefix, $cookies), $layer($prefix)];
				$kept = (new Store($file, '', false))->read();
				$layerKept = [array_column($kept['offers'] ?? [], 'rule'), array_column($kept['stepped'] ?? [], 'rule')];
				// the confirmation at admin-post.php: signed in by the login cookie, who may edit posts, in that browser session
				$editor = Facts::fromServer($server, [], null, true, '203.0.113.9', 'user:8', ['action' => 'fx_trial'],
					can: static fn(string $capability): ?bool => $capability === 'edit_posts', platforms: BasePrepend::platforms(), session: true, who: $who);
				$stepped = $kernel->stepBack(71, $at, $editor);
				$onDisk = array_column((new Store($file, '', false))->read()['stepped'] ?? [], 'rule');
				$results[] = [$before, $layerKept, $stepped, $onDisk, $layer(''), $layer($prefix)];
			}
			finally
			{
				if($tiered)
				{
					apcu_delete(new APCUIterator('~^' . preg_quote($prefix, '~') . '~'));
				}
			}
		}
		$each = [[71, 71], [[71], []], true, [71], -71, -71];
		
		return $results === ($apcu ? [$each, $each] : [$each]);
	}
	
	/**
	 * RULE: the offer a refusal before WordPress keeps for a signed-in
	 * browser session — judged on the file tier alone, so written to the
	 * file — reaches the pool's copy in APCu too: once a byte of the file is
	 * flipped, so its seal fails, the adapter's kernel still lists the row
	 * from that copy, and the next pull writes a sound file that keeps it.
	 * A file that does not read under the key is never copied, of a later
	 * revision too, nor one of an earlier revision than the copy: the copy
	 * keeps the record it had. Falsify: leave the copy as the adapter last
	 * wrote it — the damaged file lists no row and the pull rebuilds the
	 * record without it; or copy whatever the file holds — a damaged file
	 * replaces the good copy and nothing judges; or copy a file behind the
	 * copy — a later write the file missed is lost.
	 */
	public function anOfferKeptBeforeWordPressSurvivesADamagedFile(): bool
	{
		if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
		{
			throw new SkipException('APCu is not enabled for this SAPI (apc.enable_cli).');
		}
		$root = $this->site();
		$file = $this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME;
		$prefix = 'tests:shield-store-copy:' . uniqid() . ':';
		$machine = ['id' => 71, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'block', 'expires_at' => null, 'who' => 'anyone',
			'trial' => ['at' => 1789990000, 'can' => 'edit_posts'], 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_trial']]];
		$payload = ['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'harness', 'rules' => [$machine]];
		// a form posted from the site's own page, as an offer needs
		$server = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/?action=fx_trial', 'HTTP_USER_AGENT' => 'Mozilla/5.0', 'REMOTE_ADDR' => '203.0.113.9',
			'SCRIPT_FILENAME' => $root . '/index.php', 'HTTP_SEC_FETCH_SITE' => 'same-origin', 'HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_DEST' => 'document'];
		$cookies = self::opened(['wordpress_logged_in_' . md5('x') => 'editor|1999999999|token|hmac'], $server);
		$who = (string)BasePrepend::whoOf($cookies, $server, Kernel::sealKey(self::KEY));
		// the adapter's kernel over both tiers, a fresh one per request; codesafe answers its pull with the same rule
		$adapter = static fn(): Kernel => new Kernel('https://codesafe.invalid', self::KEY, new Store($file, $prefix),
			static fn(): array => ['status' => 200, 'headers' => [], 'body' => (string)json_encode($payload)], null, platforms: BasePrepend::platforms(),
			sealKey: Kernel::sealKey(self::KEY));
		$memory = new Store('', $prefix);
		$caught = new ReflectionMethod(BasePrepend::class, 'caughtUp');
		try
		{
			(new Store($file, $prefix))->write(Ruleset::fromPayload($payload, time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
			// the adapter's word on a page WordPress proved that session at
			$adapter()->vouch($who);
			BasePrepend::writeConsent($this->dir, ['prefix' => $prefix, 'root' => $root, 'content' => $root . '/wp-content'] + self::ENFORCE);
			$refused = BasePrepend::judge($this->dir, $server, [], $cookies)['verdict'] ?? null;
			$copied = [array_column($memory->read()['offers'] ?? [], 'rule'), Ruleset::revisionOf((array)$memory->read()),
				Ruleset::revisionOf((array)(new Store($file, '', false))->read())];
			// one byte of the file flipped inside a string, its revision past the copy's: still JSON, its seal fails
			file_put_contents($file, str_replace(['"project":"harness"', '"revision":2,'], ['"project":"harnesz"', '"revision":3,'], (string)file_get_contents($file)));
			$flipped = (int)(json_decode((string)file_get_contents($file), true)['revision'] ?? 0);
			$listed = array_column($adapter()->offersFor($who), 'rule');
			// a file that no longer reads under the key is never copied over the good copy
			$damaged = $caught->invoke(null, new Store($file, $prefix), Kernel::sealKey(self::KEY));
			$copy = $memory->read();
			$kept = array_column($copy['offers'] ?? [], 'rule');
			$pulled = $adapter()->pull(new Consent(true, true, false), null, true);
			$sound = Ruleset::fromRecord((new Store($file, '', false))->read(), Kernel::sealKey(self::KEY), [Wordpress::NAME]);
			$after = array_column($adapter()->offersFor($who), 'rule');
			// a copy ahead of the file stays
			$memory->write(['revision' => 9] + (array)$memory->read(), false);
			$behind = $caught->invoke(null, new Store($file, $prefix), Kernel::sealKey(self::KEY));
			$ahead = Ruleset::revisionOf((array)$memory->read());
		}
		finally
		{
			apcu_delete(new APCUIterator('~^' . preg_quote($prefix, '~') . '~'));
		}
		
		return $refused?->isBlock() === true && $copied === [[71], 2, 2] && $flipped === 3 && $listed === [71] && $damaged === false && $kept === [71] && Ruleset::revisionOf((array)$copy) === 2
			&& $pulled === Kernel::PULL_FRESH && array_column($sound?->offers ?? [], 'rule') === [71] && $after === [71] && $behind === false && $ahead === 9;
	}
	
	/**
	 * RULE: a pull whose write another process's lock held off keeps the
	 * rules it brought in the pool's copy, and the early layer neither
	 * undoes that nor judges past it: the catch-up leaves a copy ahead of
	 * the file, the layer before WordPress refuses by the pulled rule, and
	 * the next pull past RETRY writes the file. Falsify: copy the file over
	 * the pool's whatever its revision — the pulled rule is gone until the
	 * next pull, and the layer lets the bot through.
	 */
	public function aPullTheLockHeldOffJudgesFromThePoolUntilItIsWritten(): bool
	{
		if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
		{
			throw new SkipException('APCu is not enabled for this SAPI (apc.enable_cli).');
		}
		$root = $this->site();
		$file = $this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME;
		$prefix = 'tests:shield-store-kept:' . uniqid() . ':';
		$rule = ['id' => 73, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'ua', 'op' => 'contains', 'value' => 'zz-kept-bot', 'ci' => true,
			'mode' => 'proven', 'expires_at' => null];
		$payload = ['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'harness', 'rules' => [$rule]];
		$kernel = new Kernel('https://codesafe.invalid', self::KEY, new Store($file, $prefix),
			static fn(): array => ['status' => 200, 'headers' => [], 'body' => (string)json_encode($payload)], null, platforms: BasePrepend::platforms(),
			sealKey: Kernel::sealKey(self::KEY));
		$memory = new Store('', $prefix);
		$rules = static fn(?array $record): array => array_column((array)($record['rules'] ?? []), 'id');
		$server = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/wp-content/plugins/some-plugin/file.php', 'HTTP_USER_AGENT' => 'zz-kept-bot',
			'REMOTE_ADDR' => '203.0.113.9'];
		$lock = null;
		try
		{
			// the record as an earlier pull left it, in both tiers: no rule
			(new Store($file, $prefix))->write(Ruleset::fromPayload(['rules' => []] + $payload, time() - Kernel::INTERVAL, platforms: BasePrepend::platforms())
				->toRecord(Kernel::sealKey(self::KEY)));
			BasePrepend::writeConsent($this->dir, ['prefix' => $prefix, 'root' => $root, 'content' => $root . '/wp-content'] + self::ENFORCE);
			$lock = fopen($file . '.lock', 'c');
			$held = $lock !== false && flock($lock, LOCK_EX | LOCK_NB);
			$pulled = $kernel->pull(new Consent(true, true, false), null, true);
			flock($lock, LOCK_UN);
			fclose($lock);
			$lock = null;
			$kept = [$rules($memory->read()), $rules((new Store($file, '', false))->read())];
			$caught = (new ReflectionMethod(BasePrepend::class, 'caughtUp'))->invoke(null, new Store($file, $prefix), Kernel::sealKey(self::KEY));
			$refused = BasePrepend::judge($this->dir, $server)['verdict'] ?? null;
			$written = $kernel->pull(new Consent(true, true, false), time() + Kernel::RETRY + 1);
			$stored = $rules((new Store($file, '', false))->read());
		}
		finally
		{
			if($lock !== null && $lock !== false)
			{
				flock($lock, LOCK_UN);
				fclose($lock);
			}
			@unlink($file . '.lock');
			apcu_delete(new APCUIterator('~^' . preg_quote($prefix, '~') . '~'));
		}
		
		return $held && $pulled === Kernel::PULL_LOCKED && $kept === [[73], []] && $caught === false && $refused?->isBlock() === true
			&& $refused->rule['id'] === 73 && $written === Kernel::PULL_FRESH && $stored === [73];
	}
	
	/**
	 * RULE: a refusal before WordPress takes the record's lock to bring the
	 * pool's copy up to the file only for a browser session the record
	 * vouches for, the one case it can have kept an offer: a flood of
	 * refusals that carry a login cookie nobody vouched for takes the lock
	 * not once — the lock a pull's write, a vouch and a press wait for — nor
	 * does one without a cookie; their read alone brings the copy up to the
	 * file's revision (Store::read()), and the vouched session's refusal
	 * writes its offer onto it. A copy at the file's own revision is never
	 * replaced.
	 * Falsify: catch up after every deferred refusal, or after any with a
	 * login cookie — each of the flood takes the lock; or replace a copy as
	 * current as the file.
	 */
	public function aLoginCookieNobodyVouchedForTakesNoLock(): bool
	{
		if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
		{
			throw new SkipException('APCu is not enabled for this SAPI (apc.enable_cli).');
		}
		$root = $this->site();
		$file = $this->dir . DIRECTORY_SEPARATOR . self::RULES_NAME;
		$prefix = 'tests:shield-store-vouched:' . uniqid() . ':';
		$machine = ['id' => 71, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'block', 'expires_at' => null, 'who' => 'anyone',
			'trial' => ['at' => 1789990000, 'can' => 'edit_posts'], 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => 'fx_trial']]];
		$payload = ['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'harness', 'rules' => [$machine]];
		$server = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/?action=fx_trial', 'HTTP_USER_AGENT' => 'Mozilla/5.0', 'REMOTE_ADDR' => '203.0.113.9',
			'SCRIPT_FILENAME' => $root . '/index.php', 'HTTP_SEC_FETCH_SITE' => 'same-origin', 'HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_DEST' => 'document'];
		$vouched = self::opened(['wordpress_logged_in_' . md5('x') => 'editor|1999999999|token|hmac'], $server);
		// anyone can send a cookie by that name
		$junk = ['wordpress_logged_in_' . md5('x') => 'x'];
		$kernel = new Kernel('https://codesafe.invalid', self::KEY, new Store($file, $prefix), static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''], null,
			platforms: BasePrepend::platforms(), sealKey: Kernel::sealKey(self::KEY));
		$memory = new Store('', $prefix);
		// hold() opens the lock's file, and nothing else a refusal that keeps no offer does
		$lock = $file . '.lock';
		$takes = 0;
		$refused = [];
		try
		{
			(new Store($file, $prefix))->write(Ruleset::fromPayload($payload, time(), platforms: BasePrepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
			$kernel->vouch((string)BasePrepend::whoOf($vouched, $server, Kernel::sealKey(self::KEY)));
			BasePrepend::writeConsent($this->dir, ['prefix' => $prefix, 'root' => $root, 'content' => $root . '/wp-content'] + self::ENFORCE);
			// the copy behind the file, as a write onto the file alone leaves it: another session vouched for there
			(new Kernel('', '', new Store($file, '', false), static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''], null, platforms: BasePrepend::platforms(),
				sealKey: Kernel::sealKey(self::KEY)))->vouch((string)BasePrepend::whoOf(['wordpress_logged_in_' . md5('x') => 'author|1999999999|other|hmac'], $server,
				Kernel::sealKey(self::KEY)));
			foreach([$junk, $junk, $junk, $junk, []] as $cookies)
			{
				@unlink($lock);
				$refused[] = (BasePrepend::judge($this->dir, $server, [], $cookies)['verdict'] ?? null)?->isBlock();
				$takes += is_file($lock) ? 1 : 0;
			}
			$behind = Ruleset::revisionOf((array)$memory->read());
			$offered = (BasePrepend::judge($this->dir, $server, [], $vouched)['verdict'] ?? null)?->isBlock();
			$caught = [Ruleset::revisionOf((array)$memory->read()), Ruleset::revisionOf((array)(new Store($file, '', false))->read())];
			$listed = array_column($memory->read()['offers'] ?? [], 'rule');
			// a copy as current as the file, which the file would not change
			$memory->write(['kept' => 'copy'] + (array)$memory->read(), false);
			$same = (new ReflectionMethod(BasePrepend::class, 'caughtUp'))->invoke(null, new Store($file, $prefix), Kernel::sealKey(self::KEY));
			$kept = $memory->read()['kept'] ?? null;
		}
		finally
		{
			apcu_delete(new APCUIterator('~^' . preg_quote($prefix, '~') . '~'));
		}
		
		return $refused === [true, true, true, true, true] && $takes === 0 && $behind === 2 && $offered === true && $caught === [3, 3]
			&& $listed === [71] && $same === false && $kept === 'copy';
	}
	
	/**
	 * The cookies of a browser that opened wp-admin: its login cookie, and
	 * beside it the proof an offer asks (Prepend::browserProof())
	 *
	 * @param array<string, string> $cookies
	 * @param array<string, mixed> $server
	 * @return array<string, string>
	 */
	protected static function opened(
		array $cookies,
		array $server,
	): array
	{
		$seal = Kernel::sealKey(self::KEY);
		
		return $cookies + [BasePrepend::browserCookie($seal) => BasePrepend::browserProof((string)BasePrepend::whoOf($cookies, $server, $seal), $seal)];
	}
	
	/**
	 * RULE: a slot takes records while it holds fewer than SLOT_MAX bytes:
	 * with every slot past that a refusal's report is given up and counted,
	 * the slots untouched, and once a drain has handed the count and emptied
	 * them a refusal queues again.
	 * Falsify: append without the cap — a flood between two drains grows
	 * the store without a bound.
	 */
	public function a45TheSlotsAreCappedTheNewestGivenUp(): bool
	{
		$full = [];
		for($slot = 0; $slot < BasePrepend::QUEUE_SLOTS; $slot++)
		{
			$path = sprintf('%s%s%s%02d.php', $this->dir, DIRECTORY_SEPARATOR, BasePrepend::QUEUE_PART, $slot);
			file_put_contents($path, BasePrepend::GUARD . "\n" . (string)json_encode([['kind' => Verdict::KIND_BLOCK, 'message' => 'full ' . $slot,
				'extra' => ['pad' => str_repeat('x', BasePrepend::SLOT_MAX)], 'context' => [], 'at' => time()]]));
			$full[$path] = (string)file_get_contents($path);
		}
		file_put_contents($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, BasePrepend::QUEUE_WAITING);
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'given up', ['rule' => 7]]);
		$untouched = array_map(static fn(string $path): string => (string)file_get_contents($path), array_keys($full)) === array_values($full);
		$drained = $this->drainedMessages();
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'after', ['rule' => 7]]);
		
		return $untouched && count($drained) === BasePrepend::QUEUE_SLOTS + 1 && ($drained[0] ?? null) === sprintf(BasePrepend::GIVEN_UP_MESSAGE, 1)
			&& in_array('given up', $drained, true) === false && $this->drainedMessages() === ['after'];
	}
	
	/**
	 * RULE: the queue file as 1.0.3 or an earlier build left it idle
	 * (QUEUE_IDLE_OLDER) has the next drain read every slot whatever it
	 * says: after an update, or a rollback whose 1.0.3 drained its own
	 * queue, the first page hands on what this build's slot, an earlier
	 * build's slot past QUEUE_SLOTS and an earlier build's claimed queue
	 * hold, the oldest first, empties each in place and leaves the file at
	 * this build's QUEUE_IDLE. At QUEUE_IDLE a page reads no slot: the
	 * twenty reports no mark tells of wait there. Falsify: take the older
	 * idle file for this build's — the reports wait unsent; or leave the
	 * claimed queue to the tidy — its report waits for an admin page.
	 */
	public function anOlderVersionsIdleQueueFileHasTheSlotsRead(): bool
	{
		$record = static fn(string $message, int $us): string => "\n" . (string)json_encode([['kind' => Verdict::KIND_BLOCK, 'message' => $message, 'extra' => [],
			'context' => [], 'at' => time(), 'us' => $us]]);
		$slot = fn(int $at): string => sprintf('%s%s%s%02d.php', $this->dir, DIRECTORY_SEPARATOR, BasePrepend::QUEUE_PART, $at);
		$twenty = '';
		for($i = 0; $i < 20; $i++)
		{
			$twenty .= $record('slot ' . $i, 1000 + $i);
		}
		file_put_contents($slot(0), BasePrepend::GUARD . $twenty);
		file_put_contents($slot(42), BasePrepend::GUARD . $record('beyond', 2000));
		$claim = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_CLAIM;
		file_put_contents($claim, BasePrepend::GUARD . (string)json_encode([['kind' => Verdict::KIND_BLOCK, 'message' => 'claimed', 'extra' => [], 'context' => [],
			'at' => time(), 'us' => 3000]]));
		$queue = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE;
		file_put_contents($queue, BasePrepend::QUEUE_IDLE);
		$quiet = $this->drainedMessages();
		// as 1.0.3's drain leaves it
		file_put_contents($queue, BasePrepend::QUEUE_IDLE_OLDER);
		$first = $this->drainedMessages();
		$left = array_map(static fn(string $path): string => (string)file_get_contents($path), [$queue, $slot(0), $slot(42), $claim]);
		
		return $quiet === [] && $first === [...array_map(static fn(int $i): string => 'slot ' . $i, range(0, 19)), 'beyond', 'claimed']
			&& $left === [BasePrepend::QUEUE_IDLE, BasePrepend::GUARD, BasePrepend::GUARD, BasePrepend::QUEUE_IDLE] && $this->drainedMessages() === [];
	}
	
	/**
	 * RULE: where every slot is full — lines that are no record past
	 * SLOT_MAX, the queue file idle — a refusal's reports are counted in
	 * the store (GIVEN_UP) and the queue file is marked: the next drain
	 * hands the count on first, as one report of a refusal, and empties the
	 * slots, after which a refusal queues again; the count goes once.
	 * Falsify: give the reports up uncounted — nothing says they were lost;
	 * count them without the mark — the queue file stays idle and the full
	 * slots keep every later refusal out.
	 */
	public function aRefusalNoSlotTakesIsCountedAndTheQueueMarked(): bool
	{
		$filler = BasePrepend::GUARD . str_repeat("\n" . str_repeat('z', 1000), 66);
		foreach($this->slotPaths($this->dir) as $slot)
		{
			file_put_contents($slot, $filler);
		}
		$queue = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE;
		file_put_contents($queue, BasePrepend::QUEUE_IDLE);
		BasePrepend::queueRefused($this->dir, [[Verdict::KIND_BLOCK, 'given up', ['rule' => 7]], [Verdict::KIND_BLOCK, 'given up too', ['rule' => 8]]],
			['REQUEST_URI' => '/x'], 403, '203.0.113.9');
		$marked = (string)file_get_contents($queue) === BasePrepend::QUEUE_WAITING;
		$counted = (string)file_get_contents($this->dir . DIRECTORY_SEPARATOR . BasePrepend::GIVEN_UP);
		$handed = [];
		BasePrepend::drain($this->dir, static function(string $kind, string $message, array $extra) use (&$handed): void
		{
			$handed[] = [$kind, $message, $extra['given_up'] ?? null];
		});
		$emptied = array_unique(array_map(static fn(string $slot): string => (string)file_get_contents($slot), $this->slotPaths($this->dir))) === [BasePrepend::GUARD];
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'after', ['rule' => 7]]);
		
		return $marked && $counted === BasePrepend::GUARD . str_pad('2', BasePrepend::GIVEN_UP_WIDTH)
			&& $handed === [[Verdict::KIND_BLOCK, sprintf(BasePrepend::GIVEN_UP_MESSAGE, 2), 2]] && $emptied && $this->drainedMessages() === ['after'];
	}
	
	/**
	 * RULE: where nothing in the store can be written a refusal's reports
	 * are counted in APCu: the next drain hands the count on as one report,
	 * though no queue file says anything waits, and only once. Falsify:
	 * count in the store alone — the count is lost with the reports.
	 */
	public function aStoreThatCannotBeWrittenCountsInApcu(): bool
	{
		if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
		{
			throw new SkipException('APCu is not enabled for this SAPI (apc.enable_cli).');
		}
		// a directory that is not there: no file in it can be made
		$gone = $this->dir . DIRECTORY_SEPARATOR . 'not-there';
		for($i = 0; $i < 2; $i++)
		{
			BasePrepend::queueRefused($gone, [[Verdict::KIND_BLOCK, 'lost', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
		}
		$handed = [];
		$drain = static function() use ($gone, &$handed): int
		{
			return BasePrepend::drain($gone, static function(string $kind, string $message, array $extra) use (&$handed): void
			{
				$handed[] = [$kind, $message, $extra['given_up'] ?? null];
			});
		};
		
		return $drain() === 1 && $drain() === 0 && $handed === [[Verdict::KIND_BLOCK, sprintf(BasePrepend::GIVEN_UP_MESSAGE, 2), 2]] && is_dir($gone) === false;
	}
	
	/**
	 * RULE: a refusal never writes into a slot another request holds: it
	 * takes the next one, the other's bytes stay as they were, and where
	 * every slot is held its report is given up at once, and counted.
	 * Falsify: append
	 * without the slot's lock — the held slot takes the record; wait for a
	 * held lock — a stuck writer holds every refusal.
	 */
	public function a45ASlotAnotherHoldsIsNeverWrittenOver(): bool
	{
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'first', ['rule' => 7]]);
		$taken = $this->dir . DIRECTORY_SEPARATOR . ($this->slotsHolding($this->dir)[0] ?? '');
		$before = (string)file_get_contents($taken);
		$held = [];
		$hold = static function(string $slot) use (&$held): void
		{
			$handle = fopen($slot, 'c+b');
			flock($handle, LOCK_EX);
			$held[] = $handle;
		};
		$hold($taken);
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'next', ['rule' => 7]]);
		foreach(array_diff($this->slotPaths($this->dir), [$taken]) as $slot)
		{
			$hold($slot);
		}
		$started = microtime(true);
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'given up', ['rule' => 7]]);
		$took = microtime(true) - $started;
		foreach($held as $handle)
		{
			flock($handle, LOCK_UN);
			fclose($handle);
		}
		
		return (string)file_get_contents($taken) === $before && $took < 0.3
			&& $this->drainedMessages() === [sprintf(BasePrepend::GIVEN_UP_MESSAGE, 1), 'first', 'next'];
	}
	
	/**
	 * RULE: a drain hands every report on once, wherever it was kept — the
	 * queue file an earlier version wrote, a slot as an earlier build left
	 * it, a record this build appended — the oldest first, by the
	 * microsecond each was queued or, for an older version's entry, its
	 * second, and empties what it took in place. Falsify: hand the files on
	 * in the order they were read — the queue file's go before an older
	 * slot's; order by the second alone — of one second the later slot's
	 * report goes first; leave the slots as they were — the next drain hands
	 * them on again.
	 */
	public function a45ADrainHandsEveryFileOnOnceOldestFirst(): bool
	{
		// an older version's entry carries its second alone, this one's its microsecond too
		$entry = static fn(string $message, int $at, ?int $us = null): array => ['kind' => Verdict::KIND_BLOCK, 'message' => $message, 'extra' => [],
			'context' => [], 'at' => $at] + ($us === null ? [] : ['us' => $us]);
		$now = time();
		$us = static fn(int $at, int $micro = 0): int => $at * 1000000 + $micro;
		$queue = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE;
		$one = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_PART . '01.php';
		$two = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_PART . '02.php';
		BasePrepend::write($queue, [$entry('queue old', $now - 40), $entry('queue new', $now)]);
		BasePrepend::write($two, [$entry('part', $now - 30, $us($now - 30)), $entry('early', $now - 5, $us($now - 5, 100000))]);
		BasePrepend::write($one, [$entry('part first', $now - 50, $us($now - 50)), $entry('part second', $now - 10, $us($now - 10))]);
		// a record of this build's behind the earlier build's list
		file_put_contents($one, "\n" . (string)json_encode([$entry('late', $now - 5, $us($now - 5, 900000))]), FILE_APPEND);
		$first = $this->drainedMessages();
		$emptied = (string)file_get_contents($one) === BasePrepend::GUARD && (string)file_get_contents($two) === BasePrepend::GUARD
			&& (string)file_get_contents($queue) === BasePrepend::QUEUE_IDLE;
		
		return $first === ['part first', 'queue old', 'part', 'part second', 'early', 'late', 'queue new'] && $emptied
			&& $this->drainedMessages() === [];
	}
	
	/**
	 * RULE: a record a writer that died left cut is dropped by the drain,
	 * never handed on and never left to stick, and the record written after
	 * it on its own line is handed on. Falsify: hand every line on — the cut
	 * one fails the slot's read and the slot keeps both for ever; write a
	 * record without its leading newline — it joins the cut one and is lost.
	 */
	public function a45ARecordCutByADeadWriterIsDroppedAndTheNextKept(): bool
	{
		foreach($this->slotPaths($this->dir) as $slot)
		{
			file_put_contents($slot, BasePrepend::GUARD . "\n" . '[{"kind":"shield_block","mess');
		}
		// those writers' mark
		file_put_contents($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, BasePrepend::QUEUE_WAITING);
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'whole', ['rule' => 7]]);
		$drained = $this->drainedMessages();
		
		return $drained === ['whole'] && $this->slotsHolding($this->dir) === [] && $this->drainedMessages() === [];
	}
	
	/**
	 * RULE: a slot a writer that died left cut inside its GUARD starts
	 * again with the GUARD before the next record, so the file still prints
	 * nothing when the web asks for it. Falsify: write the GUARD into a
	 * file that is empty alone — the record follows the cut GUARD, and the
	 * file is PHP that fails to parse.
	 */
	public function a45ASlotCutInsideItsGuardStartsAgainWithIt(): bool
	{
		foreach($this->slotPaths($this->dir) as $slot)
		{
			file_put_contents($slot, substr(BasePrepend::GUARD, 0, 5));
		}
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'whole', ['rule' => 7]]);
		$written = $this->slotsHolding($this->dir);
		$guarded = count($written) === 1 && str_starts_with((string)file_get_contents($this->dir . DIRECTORY_SEPARATOR . $written[0]), BasePrepend::GUARD . "\n[");
		
		return $guarded && $this->drainedMessages() === ['whole'];
	}
	
	/**
	 * RULE: a page with nothing queued pays one stat of the queue file for
	 * the drain: no lock asked, no slot opened, nothing listed. Read off the
	 * store's own record. Falsify: drain an idle queue — its lock is asked
	 * and its slots listed on every page.
	 */
	public function a45AnIdleQueueCostsADrainOneStat(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			BasePrepend::queue($dir, [Verdict::KIND_BLOCK, 'gone', ['rule' => 7]]);
			BasePrepend::drain($dir, static fn(): null => null);
			StoreProbe::$events = [];
			StoreProbe::$asked = [];
			StoreProbe::$stats = 'shield-reports';
			$handed = BasePrepend::drain($dir, static fn(): null => null);
			
			return $handed === 0 && StoreProbe::$events === ['stat ' . BasePrepend::QUEUE] && StoreProbe::$asked === [];
		});
	}
	
	/**
	 * RULE: a record is written before the queue file is marked, never
	 * after: a drain that clears the mark while a refusal writes either
	 * reads the slot after the record is in, or meets the mark the refusal
	 * makes once it is. The drain here runs as the refusal opens its slot.
	 * Falsify: mark before the record is written — that drain clears the
	 * mark and finds no record, and the record waits unmarked.
	 */
	public function a45ARecordIsMarkedAfterItIsWritten(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			$meanwhile = [];
			$ran = false;
			$drain = static function() use ($real, &$meanwhile, &$ran): void
			{
				if($ran === false)
				{
					$ran = true;
					BasePrepend::drain($real, static function(string $kind, string $message) use (&$meanwhile): void
					{
						$meanwhile[] = $message;
					});
				}
			};
			StoreProbe::$onOpen = array_fill_keys($this->slotPaths($real), $drain);
			BasePrepend::queueRefused($dir, [[Verdict::KIND_BLOCK, 'written', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
			StoreProbe::$onOpen = [];
			
			return $ran && $meanwhile === [] && $this->drainedMessages() === ['written'];
		});
	}
	
	/**
	 * RULE: the tidy, run where no visitor waits, removes an empty slot past
	 * QUEUE_SLOTS, keeps every one of the QUEUE_SLOTS however long it was
	 * empty and every slot that holds a record, and marks the queue file for
	 * those, so records whose writer died before its mark are drained; with
	 * $all, at the deactivation, every empty slot goes. Falsify: remove a
	 * slot that holds a record — its reports are lost; skip the mark — the
	 * drain never looks at them; remove an empty slot of the 16 — a writer
	 * makes it again, and each removal empties a realpath cache.
	 */
	public function a45TheTidyRemovesOnlyEmptySlotsAndMarksTheRest(): bool
	{
		$path = fn(int $slot): string => sprintf('%s%s%s%02d.php', $this->dir, DIRECTORY_SEPARATOR, BasePrepend::QUEUE_PART, $slot);
		$record = static fn(string $message): string => (string)json_encode([['kind' => Verdict::KIND_BLOCK, 'message' => $message, 'extra' => [],
			'context' => [], 'at' => time()]]);
		file_put_contents($path(0), BasePrepend::GUARD);
		touch($path(0), time() - 120);
		file_put_contents($path(1), BasePrepend::GUARD);
		file_put_contents($path(2), BasePrepend::GUARD . "\n" . $record('waiting'));
		touch($path(2), time() - 120);
		file_put_contents($path(42), BasePrepend::GUARD);
		file_put_contents($path(43), BasePrepend::GUARD . $record('earlier build'));
		$removed = BasePrepend::tidyQueue($this->dir);
		$kept = is_file($path(0)) && is_file($path(1)) && is_file($path(2)) && is_file($path(42)) === false && is_file($path(43));
		$marked = (string)file_get_contents($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE) === BasePrepend::QUEUE_WAITING;
		$drained = $this->drainedMessages();
		$all = BasePrepend::tidyQueue($this->dir, true);
		
		return $removed === 1 && $kept && $marked && $drained === ['waiting', 'earlier build'] && $all === 4
			&& glob($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_PART . '*') === [];
	}
	
	/**
	 * RULE: a writer that opened a slot the tidy removed before the writer
	 * had its lock finds the slot nameless and takes another: its report is
	 * kept, and the removed slot is not made again. The tidy runs as the
	 * writer asks for the lock.
	 * Falsify: append without looking at the slot's links — the record goes
	 * into a file no name leads to, and is lost.
	 */
	public function a45AWriterMeetingASlotTheTidyRemovedTakesTheNext(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			$tidied = 0;
			$removed = '';
			StoreProbe::$onLock = [];
			foreach($this->slotPaths($real) as $path)
			{
				StoreProbe::$onLock[$path] = static function() use ($real, $path, &$tidied, &$removed): void
				{
					if($removed === '')
					{
						$removed = $path;
						$tidied = BasePrepend::tidyQueue($real, true);
					}
				};
			}
			BasePrepend::queueRefused($dir, [[Verdict::KIND_BLOCK, 'moved on', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
			StoreProbe::$onLock = [];
			
			return $tidied === 1 && $removed !== '' && is_file($removed) === false && count($this->slotsHolding($real)) === 1
				&& $this->drainedMessages() === ['moved on'];
		});
	}
	
	/**
	 * RULE: a writer starts at a slot drawn at random and goes on from it,
	 * so refusals at once spread over the slots instead of each asking
	 * first for one the others hold. 30 refusals one after another land in
	 * more than one slot; with 00 held, none in 00. Falsify: start at 00
	 * each time — all 30 land in one slot; go on from a busy 00 to 01 each
	 * time — all 30 land in 01.
	 */
	public function a45RefusalsPastABusySlotSpreadOverTheOthers(): bool
	{
		$slots = function(): array
		{
			$used = [];
			foreach((array)glob($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_PART . '*.php') as $path)
			{
				if(filesize((string)$path) > strlen(BasePrepend::GUARD))
				{
					$used[] = basename((string)$path);
				}
			}
			
			return $used;
		};
		$queue = function(): void
		{
			for($refusal = 0; $refusal < 30; $refusal++)
			{
				BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'refused ' . $refusal, ['rule' => 7]]);
			}
		};
		$queue();
		$quiet = $slots();
		$this->drainedMessages();
		$held = fopen($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_PART . '00.php', 'c+b');
		flock($held, LOCK_EX);
		try
		{
			$queue();
			$busy = $slots();
		}
		finally
		{
			flock($held, LOCK_UN);
			fclose($held);
		}
		
		return count($quiet) > 1 && count($busy) > 1 && in_array(BasePrepend::QUEUE_PART . '00.php', $busy, true) === false
			&& count($this->drainedMessages()) === 30;
	}
	
	/**
	 * RULE: nothing a request runs on every refusal, every page or every hit
	 * on an unknown script removes or renames a file, or empties PHP's
	 * realpath cache otherwise: every function Prepend.php and the adapter
	 * reach from queue(), queueRefused(), settle(), queueAtEnd(), drain(),
	 * entry() (the watch's recorder), recordStatus(), seen() and forget(),
	 * and from the adapter's drain(), is read for unlink(), rename(),
	 * rmdir() and clearstatcache(true) without a path. Of all else a
	 * visitor's request reaches — the stub's run(), recheck() and orphan(),
	 * the adapter's judges, its sync steps and the end of the request — only
	 * writers that run where a file must change hold one: the consent's
	 * (prune(), moved(), unlinked()), the store moved (migrate()), the
	 * Shield off (removeMuPlugin()), and the tidy where no visitor waits
	 * (tidyQueue(), tidiedSlot(), tidiedGivenUp()). Read off the source,
	 * comments left out.
	 * Falsify: write the seen list by write() — the hit's walk reaches
	 * moved(); remove an emptied slot in the drain — the scan names
	 * takenSlot(); empty the realpath cache in the judge — a new name.
	 */
	public function a45ARequestPathNeverRemovesOrRenamesAFile(): bool
	{
		$source = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR;
		// Prepend's parts hold the bodies of its forwarders, one level deeper (inside their PARTS check)
		$methods = ['Prepend' => [...$this->methodsOf($source . 'Prepend.php'), ...$this->methodsOf($source . 'PrependQueue.php', 2),
			...$this->methodsOf($source . 'PrependSeen.php', 2), ...$this->methodsOf($source . 'PrependFiles.php', 2)], 'Adapter' => $this->methodsOf($source . 'Adapter.php')];
		$offending = static function(array $reached): array
		{
			$found = array_keys(array_filter($reached, static fn(string $body): bool
				=> preg_match('~\b(?:unlink|rename|rmdir)\b|clearstatcache\(\s*true\s*\)~i', $body) === 1));
			sort($found);
			
			return $found;
		};
		$hot = $this->walked($methods, ['Prepend::queue', 'Prepend::queueRefused', 'Prepend::settle', 'Prepend::queueAtEnd', 'Prepend::drain',
			'Prepend::entry', 'Prepend::recordStatus', 'Prepend::seen', 'Prepend::forget', 'Adapter::drain']);
		$visitor = $this->walked($methods, ['Prepend::run', 'Prepend::recheck', 'Prepend::orphan', 'Prepend::entry', 'Adapter::register', 'Adapter::judge',
			'Adapter::judgeRoute', 'Adapter::holdRoute', 'Adapter::closeRoute', 'Adapter::settleHeld', 'Adapter::judgeSignedIn', 'Adapter::judgeAgain',
			'Adapter::guardMethods', 'Adapter::syncPrepend', 'Adapter::syncRestPrefix', 'Adapter::syncLoginCookie', 'Adapter::syncUploads', 'Adapter::drain',
			'Adapter::tick']);
		$changeOnly = ['Prepend::migrate', 'Prepend::moved', 'Prepend::prune', 'Prepend::removeMuPlugin', 'Prepend::tidiedGivenUp', 'Prepend::tidiedSlot',
			'Prepend::tidyQueue', 'Prepend::unlinked'];
		
		// the walks reach the queue's and the seen list's own writers and readers, so a renamed function is no way around them
		return $offending($hot) === [] && $offending($visitor) === $changeOnly
			&& isset($hot['Prepend::appended'], $hot['Prepend::mark'], $hot['Prepend::takenSlot'], $hot['Prepend::takenQueue'], $hot['Prepend::seenChanged'],
				$hot['Adapter::drain'], $visitor['Prepend::run'], $visitor['Adapter::syncPrepend'], $visitor['Adapter::tick']);
	}
	
	/**
	 * The methods $from reach, `Class::name` => body (methodsOf()), through
	 * self::, static::, $this-> and Prepend:: or Adapter::
	 *
	 * @param array<string, array<string, string>> $methods
	 * @param list<string> $from
	 * @return array<string, string>
	 */
	protected function walked(
		array $methods,
		array $from,
	): array
	{
		$reached = [];
		$waiting = $from;
		while($waiting !== [])
		{
			$key = (string)array_pop($waiting);
			[$class, $name] = explode('::', $key);
			if(isset($reached[$key]) || isset($methods[$class][$name]) === false)
			{
				continue;
			}
			$reached[$key] = $methods[$class][$name];
			preg_match_all('~(self::|static::|\$this->|Prepend::|Adapter::)([A-Za-z_][A-Za-z0-9_]*)\(~', $reached[$key], $calls, PREG_SET_ORDER);
			foreach($calls as [, $via, $called])
			{
				$waiting[] = (in_array($via, ['self::', 'static::', '$this->'], true) ? $class : substr($via, 0, -2)) . '::' . $called;
			}
		}
		
		return $reached;
	}
	
	/**
	 * RULE: the count of reports given up stays in its file until a drain
	 * hands it on: a tidy meanwhile marks the queue and keeps the file; the
	 * tidy in WP-Cron and at the deactivation removes it once it holds
	 * none, a wp-admin page's tidy leaves it. A rollback finds no file it
	 * does not know. Falsify: never remove it — it stays after the
	 * deactivation; remove it whatever it holds — the count is lost.
	 */
	public function theGivenUpCountGoesWithItsFileOnlyOnceHandedOn(): bool
	{
		$path = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::GIVEN_UP;
		file_put_contents($path, BasePrepend::GUARD . str_pad('3', BasePrepend::GIVEN_UP_WIDTH));
		$queue = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE;
		$held = BasePrepend::tidyQueue($this->dir, true);
		$kept = is_file($path) && (string)file_get_contents($queue) === BasePrepend::QUEUE_WAITING;
		$handed = [];
		BasePrepend::drain($this->dir, static function(string $kind, string $message, array $extra) use (&$handed): void
		{
			$handed[] = $extra['given_up'] ?? null;
		});
		$page = BasePrepend::tidyQueue($this->dir);
		$afterPage = is_file($path);
		$cron = BasePrepend::tidyQueue($this->dir, true);
		
		return $held === 0 && $kept && $handed === [3] && $page === 0 && $afterPage && $cron === 1 && is_file($path) === false;
	}
	
	/**
	 * RULE: a count of reports given up whose file the tidy removed while
	 * the refusal waited for its lock goes to APCu, never into the nameless
	 * file: the next drain hands it on. Falsify: count into the file
	 * whatever its name — the count is lost with it.
	 */
	public function aGivenUpCountWhoseFileWentMeanwhileIsKeptInApcu(): bool
	{
		if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
		{
			throw new SkipException('APCu is off');
		}
		
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			foreach($this->slotPaths($real) as $slot)
			{
				file_put_contents($slot, "another's\n");
			}
			$givenUp = $real . DIRECTORY_SEPARATOR . BasePrepend::GIVEN_UP;
			file_put_contents($givenUp, BasePrepend::GUARD . str_pad('0', BasePrepend::GIVEN_UP_WIDTH));
			// the tidy at work while the refusal asks the file's lock
			StoreProbe::$onLock[$givenUp] = static function() use ($givenUp): void
			{
				unlink($givenUp);
			};
			BasePrepend::queueRefused($dir, [[Verdict::KIND_BLOCK, 'given up', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
			$handed = [];
			BasePrepend::drain($dir, static function(string $kind, string $message, array $extra) use (&$handed): void
			{
				$handed[] = $extra['given_up'] ?? null;
			});
			
			return $handed === [1] && is_file($givenUp) === false;
		});
	}
	
	/**
	 * RULE: a drain lock whose time lies ahead of the clock — a clock set
	 * back, a store shared with a server whose clock runs ahead — is no
	 * drain's: the next page drains and sets it to now. Falsify: count a
	 * time ahead as a drain just made — no page drains until the clock
	 * reaches it.
	 */
	public function aDrainLockAheadOfTheClockIsStale(): bool
	{
		$lock = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_LOCK;
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'waited', ['rule' => 7]]);
		touch($lock, time() + 3600);
		$handed = [];
		BasePrepend::drain($this->dir, static function(string $kind, string $message) use (&$handed): void
		{
			$handed[] = $message;
		}, 0, 1);
		clearstatcache();
		
		return $handed === ['waited'] && (int)filemtime($lock) <= time();
	}
	
	/**
	 * RULE: a record behind another in its slot leaves the queue file alone,
	 * not even a stat: the slot's first record marked it, and a drain that
	 * meets the slot held marks it itself. With every slot holding a record
	 * and the queue file marked, a refusal costs its slot's lock and append
	 * alone, and its report is drained. Read off the store's own record.
	 * Falsify: mark after every record — the queue file's stat shows.
	 */
	public function aRecordBehindAnotherLeavesTheQueueFileAlone(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			foreach($this->slotPaths($real) as $slot)
			{
				file_put_contents($slot, BasePrepend::GUARD . "\n" . (string)json_encode([['kind' => Verdict::KIND_BLOCK, 'message' => 'earlier', 'extra' => [],
					'context' => [], 'at' => time()]]));
			}
			file_put_contents($real . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, BasePrepend::QUEUE_WAITING);
			[StoreProbe::$events, StoreProbe::$stats] = [[], BasePrepend::QUEUE];
			BasePrepend::queueRefused($dir, [[Verdict::KIND_BLOCK, 'behind', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
			$events = StoreProbe::$events;
			StoreProbe::$events = null;
			
			return count($events) === 2 && preg_match('~^lock shield-reports-\d{2}\.php$~', $events[0]) === 1
				&& $events[1] === 'un' . $events[0] && in_array('behind', $this->drainedMessages(), true);
		});
	}
	
	/**
	 * RULE: a file at a slot's name that is no slot of this plugin's —
	 * shorter than the GUARD with bytes that are no part of it, or a link —
	 * is never written into, cut or read whole: a refusal passes it over and its
	 * report is given up, and counted, where every slot is such a file, and
	 * a drain and the tidy leave each as it is; the tidy removes the count's
	 * file alone, once it is handed on. Falsify: append to whatever is there —
	 * the record joins another's file; cut a slot without its GUARD — the
	 * file is emptied; open a link — the record goes where it points.
	 */
	public function aFileThatIsNoSlotIsLeftAsItIs(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			$texts = [];
			foreach($this->slotPaths($real) as $at => $slot)
			{
				// another program's short texts, one that starts as PHP does, and in the last a slot of this plugin's that reads as a link
				$texts[$slot] = $at === BasePrepend::QUEUE_SLOTS - 1 ? BasePrepend::GUARD : ($at % 2 === 0 ? "another's\n" : "<?php x();\n");
				file_put_contents($slot, $texts[$slot]);
			}
			StoreProbe::$links = BasePrepend::QUEUE_PART . sprintf('%02d', BasePrepend::QUEUE_SLOTS - 1);
			BasePrepend::queueRefused($dir, [[Verdict::KIND_BLOCK, 'given up', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
			file_put_contents($real . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, BasePrepend::QUEUE_WAITING);
			$handed = [];
			BasePrepend::drain($dir, static function(string $kind, string $message) use (&$handed): void
			{
				$handed[] = $message;
			});
			$tidied = BasePrepend::tidyQueue($dir, true);
			$same = array_map(static fn(string $slot): string => (string)file_get_contents($slot), array_keys($texts)) === array_values($texts);
			
			return $handed === [sprintf(BasePrepend::GIVEN_UP_MESSAGE, 1)] && $tidied === 1 && $same
				&& is_file($real . DIRECTORY_SEPARATOR . BasePrepend::GIVEN_UP) === false;
		});
	}
	
	/**
	 * RULE: a file of the GUARD's length or longer at a slot's name is taken
	 * for a slot by a refusal unread — reading each slot's start would cost every
	 * refusal an open to be read (aRefusalOpensItsSlotToAppendAlone()) —
	 * but a drain reads and cuts only a file that starts with the GUARD, and
	 * the tidy removes only such a file: another program's file keeps every
	 * byte it had, the record after them. Falsify: drain a slot without the
	 * GUARD — it is cut to the GUARD; tidy one — it is removed.
	 */
	public function aLongFileThatIsNoSlotIsNeverCut(): bool
	{
		$texts = [];
		foreach($this->slotPaths($this->dir) as $slot)
		{
			$texts[$slot] = str_repeat("another program's line\n", 3);
			file_put_contents($slot, $texts[$slot]);
		}
		BasePrepend::queueRefused($this->dir, [[Verdict::KIND_BLOCK, 'taken', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
		file_put_contents($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, BasePrepend::QUEUE_WAITING);
		$handed = $this->drainedMessages();
		$tidied = BasePrepend::tidyQueue($this->dir, true);
		$kept = 0;
		$grown = 0;
		foreach($texts as $slot => $text)
		{
			$now = (string)file_get_contents($slot);
			$kept += str_starts_with($now, $text) ? 1 : 0;
			$grown += strlen($now) > strlen($text) ? 1 : 0;
		}
		
		return $handed === [] && $tidied === 0 && $kept === count($texts) && $grown === 1;
	}
	
	/**
	 * RULE: a refusal opens its slot to append alone, so no byte of it can
	 * be read, where the slot holds records already or the GUARD alone, as a
	 * drain leaves it; only a slot cut inside its GUARD is opened again, to
	 * be read as well. A virus scanner that scans a changed file at each
	 * open to be read (Windows Defender) keeps every refusal of a burst, and
	 * every first refusal after a drain, waiting on such an open. Read off
	 * the modes the slots were opened in. Falsify: open every slot to be
	 * read — the first refusal's slot is; read the slot a drain emptied —
	 * it is opened twice; never read a cut one — it is opened once.
	 */
	public function aRefusalOpensItsSlotToAppendAlone(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			$slotOpens = static fn(): array => array_values(array_filter(StoreProbe::$modes, static fn(string $open): bool => str_contains($open, BasePrepend::QUEUE_PART)));
			foreach($this->slotPaths($real) as $slot)
			{
				file_put_contents($slot, BasePrepend::GUARD . "\n[]");
			}
			StoreProbe::$modes = [];
			BasePrepend::queueRefused($dir, [[Verdict::KIND_BLOCK, 'held', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
			$held = $slotOpens();
			// every slot as a drain leaves it: the GUARD alone
			foreach($this->slotPaths($real) as $slot)
			{
				file_put_contents($slot, BasePrepend::GUARD);
			}
			StoreProbe::$modes = [];
			BasePrepend::queueRefused($dir, [[Verdict::KIND_BLOCK, 'emptied', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
			$emptied = $slotOpens();
			// every slot cut inside its GUARD by a writer that died
			foreach($this->slotPaths($real) as $slot)
			{
				file_put_contents($slot, substr(BasePrepend::GUARD, 0, 5));
			}
			StoreProbe::$modes = [];
			BasePrepend::queueRefused($dir, [[Verdict::KIND_BLOCK, 'cut', ['rule' => 7]]], ['REQUEST_URI' => '/x'], 403, '203.0.113.9');
			$cut = $slotOpens();
			
			return count($held) === 1 && str_starts_with($held[0], 'ab ') && count($emptied) === 1 && str_starts_with($emptied[0], 'ab ')
				&& count($cut) === 2 && str_starts_with($cut[0], 'ab ') && $cut[1] === 'a+b ' . substr($cut[0], 3);
		});
	}
	
	/**
	 * RULE: a lock file that is no lock of this plugin's — past
	 * LOCK_FILE_MAX, a file another program keeps under that name — is
	 * never taken nor touched: the drain runs as on a store that cannot
	 * lock, and the file keeps its bytes and its time. Falsify: lock
	 * whatever file is there — the drain sets its time.
	 */
	public function aLockFileThatIsNoLockIsLeftAsItIs(): bool
	{
		$lock = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_LOCK;
		$text = str_repeat("another program's state\n", 4);
		file_put_contents($lock, $text);
		$time = time() - 600;
		touch($lock, $time);
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'handed', ['rule' => 7]]);
		$handed = $this->drainedMessages();
		clearstatcache();
		
		return strlen($text) > BasePrepend::LOCK_FILE_MAX && $handed === ['handed'] && (int)filemtime($lock) === $time
			&& (string)file_get_contents($lock) === $text;
	}
	
	/**
	 * RULE: where the store cannot lock, a drain hands nothing on unless its
	 * caller allows it without the lock: WP-Cron's runs follow one another,
	 * two pages at once could hand on the same records. The reports wait for
	 * the drain that may. Both ways a store cannot lock: through the store's
	 * probe, whose flock() fails as on a network file system, and with a
	 * file at the lock's name that is no lock of this plugin's. Falsify:
	 * drain without the lock anyway where flock() fails — the page hands
	 * them on through the probe; where the lock file is none — beside it.
	 */
	public function aStoreThatCannotLockDrainsOnlyWhereAllowed(): bool
	{
		$drain = static function(string $dir, bool $unlocked): array
		{
			$handed = [];
			BasePrepend::drain($dir, static function(string $kind, string $message) use (&$handed): void
			{
				$handed[] = $message;
			}, 0, 0, $unlocked);
			
			return $handed;
		};
		$probed = $this->probed(function(string $dir) use ($drain): bool
		{
			BasePrepend::queue($dir, [Verdict::KIND_BLOCK, 'waits', ['rule' => 7]]);
			StoreProbe::$locks = false;
			
			return $drain($dir, false) === [] && $drain($dir, true) === ['waits'];
		});
		// another program's file where the lock would be
		file_put_contents($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_LOCK, str_repeat('another program\'s notes ', 10));
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'waits beside', ['rule' => 7]]);
		
		return $probed && $drain($this->dir, false) === [] && $drain($this->dir, true) === ['waits beside'];
	}
	
	/**
	 * RULE: a request's text that holds `<?php` is written into a slot with
	 * its `<` and `>` escaped, so the slot still parses and prints nothing
	 * when the web asks for it, and the report is drained as it was sent.
	 * Falsify: encode without JSON_HEX_TAG — PHP fails to parse the slot and
	 * its error names the path.
	 */
	public function aRequestsTextNeverOpensPhpInAStoreFile(): bool
	{
		$open = '<?php echo "x"; (((';
		BasePrepend::queueRefused($this->dir, [[Verdict::KIND_BLOCK, 'refused ' . $open, ['rule' => 7]]],
			['REQUEST_URI' => '/x?q=' . $open, 'HTTP_USER_AGENT' => $open, 'REQUEST_METHOD' => 'GET'], 403, '203.0.113.9');
		$printed = '';
		$status = 0;
		foreach($this->slotsHolding($this->dir) as $name)
		{
			$output = [];
			exec(escapeshellarg(PHP_BINARY) . ' -d display_errors=1 ' . escapeshellarg($this->dir . DIRECTORY_SEPARATOR . $name) . ' 2>&1', $output, $code);
			$printed .= implode('', $output);
			$status = max($status, $code);
		}
		$contexts = [];
		BasePrepend::drain($this->dir, static function(string $kind, string $message, array $extra, array $context) use (&$contexts): void
		{
			$contexts[$message] = $context;
		});
		
		return $printed === '' && $status === 0 && ($contexts['refused ' . $open]['ua'] ?? null) === $open;
	}
	
	/**
	 * RULE: a stub replaced is dropped from the opcode cache at once: with
	 * opcache.validate_timestamps off, the next include runs the new file,
	 * not the copy the cache kept. Run in a PHP of its own with the cache on
	 * for the command line, under a cache id of its own: on Windows another
	 * PHP running meanwhile keeps the shared cache, and with it a copy of
	 * Prepend.php from an earlier run. Falsify: rename without opcache_invalidate() —
	 * the old stub runs until PHP restarts.
	 */
	public function aReplacedStubIsDroppedFromTheOpcodeCache(): bool
	{
		$stage = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'opcache-stage.file.php';
		$command = [PHP_BINARY, '-d', 'opcache.enable=1', '-d', 'opcache.enable_cli=1', '-d', 'opcache.validate_timestamps=0', '-d', 'opcache.file_update_protection=0',
			'-d', 'opcache.cache_id=' . bin2hex(random_bytes(4)), $stage];
		$environment = ['OVOS_STORE_DIR' => $this->dir] + (getenv('SYSTEMROOT') !== false ? ['SYSTEMROOT' => (string)getenv('SYSTEMROOT')] : []);
		$process = proc_open($command, [0 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes,
			$this->dir, $environment);
		if(is_resource($process) === false)
		{
			return false;
		}
		$output = (string)stream_get_contents($pipes[1]) . (string)stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		proc_close($process);
		$answer = json_decode($output, true);
		if(($answer['cached'] ?? null) === false)
		{
			throw new SkipException('this PHP runs no opcode cache on the command line');
		}
		
		return $answer === ['before' => 'old', 'after' => 'new', 'cached' => true];
	}
	
	/**
	 * RULE: a report whose request carries bytes that are no valid UTF-8 —
	 * a User-Agent, a Referer, the URI — is queued, those bytes read as
	 * U+FFFD: a refusal's and an observe's alike. Falsify: encode a record
	 * without JSON_INVALID_UTF8_SUBSTITUTE — it is never written and its
	 * report is lost.
	 */
	public function a45ABrokenUtf8RequestIsStillQueued(): bool
	{
		$server = ['REQUEST_URI' => "/x?q=\xC3\x28", 'REQUEST_METHOD' => 'GET', 'HTTP_USER_AGENT' => "Bot \xFF\xFE", 'HTTP_REFERER' => "https://x.test/\xE2\x82"];
		BasePrepend::queueRefused($this->dir, [[Verdict::KIND_BLOCK, 'broken', ['rule' => 7]]], $server, 403, '203.0.113.9');
		BasePrepend::queue($this->dir, [Verdict::KIND_OBSERVE, 'observed', ['rule' => 8]], BasePrepend::contextOf($server, null, '203.0.113.9'), false);
		$contexts = [];
		BasePrepend::drain($this->dir, static function(string $kind, string $message, array $extra, array $context) use (&$contexts): void
		{
			$contexts[$message] = $context;
		});
		$replaced = array_filter($contexts, static fn(array $context): bool => str_contains((string)($context['ua'] ?? ''), "\u{FFFD}")
			&& str_contains(json_encode($context) ?: '', '\\ufffd'));
		
		return array_keys($replaced) === ['broken', 'observed'];
	}
	
	/**
	 * RULE: a Prepend another path loaded first is never declared twice: a
	 * copied site whose PHP configuration still names the other site's stub
	 * loads that site's Prepend.php first, and its own must-use file, naming
	 * its own copy, runs the class already there. Through php-cgi, two
	 * copies at two paths. Falsify: include the must-use file's copy
	 * unguarded — PHP stops the request at "Cannot declare class".
	 */
	public function a46TwoCopiesAtTwoPathsNeverDeclareThePrependTwice(): bool
	{
		$cgi = $this->cgiBinary();
		$copies = [];
		foreach(['a', 'b'] as $site)
		{
			$shield = $this->dir . DIRECTORY_SEPARATOR . $site . DIRECTORY_SEPARATOR . 'Shield';
			mkdir($shield, 0700, true);
			foreach(['Prepend.php', 'Kernel.php', 'Kernel-pull.php', 'Wordpress.php'] as $file)
			{
				copy(dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . $file, $shield . DIRECTORY_SEPARATOR . $file);
			}
			$copies[$site] = str_replace('\\', '/', $shield . DIRECTORY_SEPARATOR . 'Prepend.php');
		}
		BasePrepend::writeConsent($this->dir, self::ENFORCE);
		$store = var_export($this->dir, true);
		$stub = $this->dir . DIRECTORY_SEPARATOR . 'a-stub.php';
		file_put_contents($stub, BasePrepend::stubText($copies['a'], $store));
		$mu = $this->dir . DIRECTORY_SEPARATOR . 'b-mu.php';
		file_put_contents($mu, BasePrepend::muPluginText($copies['b'], $store));
		$page = $this->stage($this->site(), 'page.php', "<?php\nrequire " . var_export($mu, true) . ";\necho 'page ran by ', str_replace('\\\\', '/', (new ReflectionClass("
			. var_export(BasePrepend::class, true) . "))->getFileName());\n");
		$served = $this->runCgi($cgi, $stub, $page, '/page.php');
		$refused = $this->runCgi($cgi, $stub, $page, '/page.php', [], self::BOT);
		
		return str_contains($served, 'page ran by ' . $copies['a']) && str_contains($served, 'Cannot declare') === false && str_contains($served, 'Fatal') === false
			&& str_contains($refused, 'Status: 403') && str_contains($refused, 'page ran') === false;
	}
	
	/**
	 * RULE: a stub and a must-use file 1.0.3 wrote, whose include no
	 * class_exists() guards, are rewritten to this version's text, which
	 * guards it, at the first sync after the update: told apart by the
	 * whole text. 1.0.3's texts from its git tag, made in a process of its
	 * own. Falsify: tell the files apart by their marker — 1.0.3's text
	 * stays, and a copied site's two paths still declare the class twice.
	 */
	public function a46TheTextsOfOneZeroThreeAreRewritten(): bool
	{
		$old = $this->released('v1.0.3', 'src/Shield/Prepend.php');
		$source = BasePrepend::source();
		$muDir = $this->dir . DIRECTORY_SEPARATOR . 'mu-plugins';
		mkdir($muDir);
		$script = $this->dir . DIRECTORY_SEPARATOR . 'old-texts.php';
		file_put_contents($script, "<?php\nrequire " . var_export($old, true) . ";\necho json_encode([\\Ovos\\Codesafe\\Shield\\Prepend::stubText("
			. var_export($source, true) . ", '__DIR__'), \\Ovos\\Codesafe\\Shield\\Prepend::muPluginText(" . var_export($source, true) . ', '
			. var_export(var_export($this->dir, true), true) . ")]);\n");
		$process = proc_open([PHP_BINARY, '-n', $script], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
		$texts = null;
		if(is_resource($process))
		{
			$texts = json_decode((string)stream_get_contents($pipes[1]), true);
			stream_get_contents($pipes[2]);
			fclose($pipes[1]);
			fclose($pipes[2]);
			proc_close($process);
		}
		if(is_array($texts) === false || count($texts) !== 2)
		{
			return false;
		}
		$stub = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::STUB;
		$mu = $muDir . DIRECTORY_SEPARATOR . BasePrepend::MU_PLUGIN;
		file_put_contents($stub, $texts[0]);
		file_put_contents($mu, $texts[1]);
		BasePrepend::ensureStub($this->dir);
		BasePrepend::ensureMuPlugin($this->dir, $muDir);
		$guard = "if(class_exists('Ovos\\\\Codesafe\\\\Shield\\\\Prepend', false) === false)";
		
		return str_contains($texts[0], $guard) === false && str_contains($texts[1], $guard) === false
			&& (string)file_get_contents($stub) === BasePrepend::stubText($source, '__DIR__')
			&& (string)file_get_contents($mu) === BasePrepend::muPluginText($source, var_export($this->dir, true))
			&& str_contains((string)file_get_contents($stub), $guard) && str_contains((string)file_get_contents($mu), $guard);
	}
	
	/**
	 * RULE: a rename over the file PHP prepends to this request is not tried
	 * again while the request runs — PHP holds that file open until its
	 * scripts end, and Windows renames nothing over an open file — but once
	 * more when the request ends, after PHP has let it go. The file is known
	 * by its spelling or its real path. A file the request does not prepend,
	 * or any file where PHP prepends none, keeps its tries (another request
	 * may hold it for a moment); a try that fails at the end asks for none
	 * again; the uninstall's inert stub goes the same way, by no code of its
	 * own. Each case in a CLI process that prepends the stub, its renames
	 * failed by the directory's rights or, on Windows, by the open file
	 * itself (tests/files/held-stub.file.php). Falsify: drop the prepend
	 * check — the tries take their pauses (15 ms at least) and the stub stays
	 * old; read every file as prepended — the other file is written at the
	 * end; drop the try at the end — the stub stays old; ask for another one
	 * from there — the process never ends; know the file by its spelling
	 * alone — the stub PHP names through `sub/..` keeps its tries.
	 */
	public function a47AStubThisRequestPrependsIsReplacedAtItsEnd(): bool
	{
		$stub = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::STUB;
		$other = $this->dir . DIRECTORY_SEPARATOR . 'other.php';
		$old = "<?php\n// " . BasePrepend::STUB_MARKER . " v1 an older text\n";
		$new = BasePrepend::stubText(BasePrepend::source(), '__DIR__');
		mkdir($this->dir . DIRECTORY_SEPARATOR . 'sub');
		if(PHP_OS_FAMILY !== 'Windows')
		{
			// a superuser passes by a directory's rights: no rename fails here
			$probe = $this->dir . DIRECTORY_SEPARATOR . 'probe';
			chmod($this->dir, 0555);
			$bound = @file_put_contents($probe, '') === false;
			chmod($this->dir, 0755);
			@unlink($probe);
			if($bound === false)
			{
				throw new SkipException('Directory rights do not bind this user: no rename can be made to fail.');
			}
		}
		// the stub as a configuration may spell it: through a directory and back
		$through = implode(DIRECTORY_SEPARATOR, [$this->dir, 'sub', '..', BasePrepend::STUB]);
		$cases = [
			'held' => ['held', $stub, $stub],
			'real' => ['held', $through, $stub],
			'other' => ['other', $stub, $other],
			'unset' => ['other', '', $other],
			'stuck' => ['stuck', $stub, $stub],
			'inert' => ['inert', $stub, $stub],
		];
		$runs = [];
		foreach($cases as $label => [$mode, $ini, $path])
		{
			file_put_contents($stub, $old);
			file_put_contents($other, $old);
			$runs[$label] = $this->heldStub($mode, $ini, $path, $new);
		}
		$replacedAtEnd = static fn(array $run): bool => $run['ended'] && $run['answer'] === false
			&& ($run['ms'] ?? 99) < 15 && $run['now'] === $old && $run['after'] === $new && $run['left'] === [];
		$triedOn = static fn(array $run): bool => $run['ended'] && $run['answer'] === false && ($run['ms'] ?? 0) >= 15
			&& $run['after'] === $old && $run['left'] === [];
		// PHP's own hold fails the uninstall's rename on Windows; elsewhere its directory stays open: made at once
		$inertNow = PHP_OS_FAMILY === 'Windows' ? $old : Lifecycle::INERT_STUB;
		// `inert` times the whole removal, which alone takes up to 14 ms on Windows; five pauses take 60 ms and more there
		$inertWithin = PHP_OS_FAMILY === 'Windows' ? 40 : 15;
		
		return $replacedAtEnd($runs['held'])
			&& $replacedAtEnd($runs['real'])
			&& $triedOn($runs['other'])
			&& $triedOn($runs['unset'])
			&& $runs['stuck']['ended'] && $runs['stuck']['answer'] === false && $runs['stuck']['after'] === $old
			&& $runs['stuck']['left'] === []
			&& $runs['inert']['ended'] && ($runs['inert']['ms'] ?? 99) < $inertWithin && $runs['inert']['now'] === $inertNow
			&& $runs['inert']['after'] === Lifecycle::INERT_STUB && $runs['inert']['left'] === [];
	}
	
	/**
	 * tests/files/held-stub.file.php in a CLI process whose PHP prepends
	 * $ini: what it printed, decoded, with `after` (the file once the process
	 * ended), `left` (the temps left beside it) and `ended` (false where it
	 * ran past 30 s and was stopped)
	 *
	 * @return array<string, mixed>
	 */
	protected function heldStub(
		string $mode,
		string $ini,
		string $path,
		string $text,
	): array
	{
		$order = $this->dir . DIRECTORY_SEPARATOR . 'held-order.json';
		file_put_contents($order, (string)json_encode(['mode' => $mode, 'path' => $path, 'text' => $text]));
		$script = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'held-stub.file.php';
		$command = [PHP_BINARY, '-n', '-d', 'auto_prepend_file=' . $ini, $script, $order];
		$null = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
		// into a file, not a pipe: Windows reads a pipe only by waiting for the process to end
		$output = $this->dir . DIRECTORY_SEPARATOR . 'held-output.txt';
		$streams = [0 => ['file', $null, 'r'], 1 => ['file', $output, 'w'], 2 => ['file', $null, 'w']];
		$process = proc_open($command, $streams, $pipes);
		if(is_resource($process) === false)
		{
			return ['ended' => false];
		}
		$ended = false;
		$deadline = hrtime(true) + 30_000_000_000;
		while(hrtime(true) < $deadline)
		{
			if(proc_get_status($process)['running'] === false)
			{
				$ended = true;
				
				break;
			}
			usleep(20_000);
		}
		if($ended === false)
		{
			proc_terminate($process);
		}
		proc_close($process);
		$printed = json_decode((string)file_get_contents($output), true);
		$temps = glob(dirname($path) . DIRECTORY_SEPARATOR . '*.tmp*') ?: [];
		
		return (is_array($printed) ? $printed : ['answer' => null, 'ms' => null, 'now' => null])
			+ ['after' => (string)@file_get_contents($path), 'left' => $temps, 'ended' => $ended];
	}
	
	/**
	 * tests/files/store-race.file.php, one CLI process for each of $roles
	 * (its role and settings), all started before the barrier file is made:
	 * what each saw, in their order
	 *
	 * @param list<array<string, mixed>> $roles
	 * @return list<array<string, mixed>>
	 */
	protected function race(
		array $roles,
		int $rounds,
	): array
	{
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'store-race.file.php';
		$barrier = $this->dir . DIRECTORY_SEPARATOR . 'race-barrier-' . uniqid();
		$running = [];
		foreach($roles as $index => $role)
		{
			$environment = ['OVOS_STORE_RACE' => (string)json_encode(['dir' => $this->dir, 'rounds' => $rounds, 'barrier' => $barrier] + $role)];
			// Windows' own libraries need it in any process
			if(getenv('SYSTEMROOT') !== false)
			{
				$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
			}
			// what a process prints goes to a file: a pipe nobody reads yet fills and stalls it
			$out = $barrier . '-' . $index . '.out';
			$process = proc_open([PHP_BINARY, '-d', 'opcache.enable_cli=0', $file], [0 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'],
				1 => ['file', $out, 'w'], 2 => ['file', $out . '.err', 'w']], $pipes, $this->dir, $environment);
			if(is_resource($process))
			{
				$running[] = [$process, $out];
			}
		}
		touch($barrier);
		$seen = [];
		foreach($running as [$process, $out])
		{
			proc_close($process);
			$decoded = json_decode((string)file_get_contents($out), true);
			$seen[] = is_array($decoded) ? $decoded : ['error' => (string)file_get_contents($out) . (string)file_get_contents($out . '.err')];
			unlink($out);
			unlink($out . '.err');
		}
		unlink($barrier);
		
		return $seen;
	}
	
	/**
	 * tests/files/consent-race.file.php, one CLI process for each of $roles
	 * over the store and the must-use directory `mu` in it, all started
	 * before the barrier file is made: the running processes, each with the
	 * file its output goes to
	 *
	 * @param list<array<string, mixed>> $roles
	 * @return list<array{0: resource, 1: string}>
	 */
	protected function consentRace(
		array $roles,
	): array
	{
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'consent-race.file.php';
		$barrier = $this->dir . DIRECTORY_SEPARATOR . 'barrier';
		if(is_file($barrier))
		{
			unlink($barrier);
		}
		$running = [];
		foreach($roles as $role)
		{
			$environment = ['OVOS_CONSENT_RACE' => (string)json_encode(['dir' => $this->dir, 'mu' => $this->dir . DIRECTORY_SEPARATOR . 'mu'] + $role)];
			// Windows' own libraries need it in any process
			if(getenv('SYSTEMROOT') !== false)
			{
				$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
			}
			// what a process prints goes to a file: a pipe nobody reads yet fills and stalls it
			$out = $this->dir . DIRECTORY_SEPARATOR . 'consent-race-' . uniqid() . '.out';
			$process = proc_open([PHP_BINARY, '-d', 'opcache.enable_cli=0', $file], [0 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'],
				1 => ['file', $out, 'w'], 2 => ['file', $out . '.err', 'w']], $pipes, $this->dir, $environment);
			if(is_resource($process))
			{
				$running[] = [$process, $out];
			}
		}
		touch($barrier);
		
		return $running;
	}
	
	/**
	 * What each of the processes consentRace() started printed, once it
	 * ended
	 *
	 * @param list<array{0: resource, 1: string}> $running
	 * @return list<array<string, mixed>>
	 */
	protected function finished(
		array $running,
	): array
	{
		$seen = [];
		foreach($running as [$process, $out])
		{
			proc_close($process);
			$decoded = json_decode((string)file_get_contents($out), true);
			$seen[] = is_array($decoded) ? $decoded : ['error' => (string)file_get_contents($out) . (string)file_get_contents($out . '.err')];
			unlink($out);
			unlink($out . '.err');
		}
		
		return $seen;
	}
	
	/** waits until a holder consentRace() started has the consent's lock: its `ready` file, which is taken away */
	protected function heldElsewhere(): void
	{
		$ready = $this->dir . DIRECTORY_SEPARATOR . 'ready';
		$until = microtime(true) + 30;
		while(is_file($ready) === false)
		{
			if(microtime(true) > $until)
			{
				throw new RuntimeException('The process that holds the consent\'s lock never took it.');
			}
			usleep(1000);
		}
		unlink($ready);
	}
	
	/**
	 * A file of a released version, as its git tag holds it, written into
	 * the store's scratch directory; the test is skipped where git or the tag
	 * is not there (a shallow checkout)
	 */
	protected function released(
		string $tag,
		string $file,
	): string
	{
		$path = $this->dir . DIRECTORY_SEPARATOR . str_replace('.', '-', $tag) . '-' . basename($file);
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
	
	/**
	 * The names of the queue's files in the store, its lock among them
	 *
	 * @return list<string>
	 */
	protected function queueFiles(): array
	{
		return array_map(basename(...), glob($this->dir . DIRECTORY_SEPARATOR . 'shield-reports*') ?: []);
	}
	
	/**
	 * The methods a source file declares $depth tabs deep (a Prepend part's
	 * two: inside its PARTS check), by name, each body with its comments
	 * left out
	 *
	 * @return array<string, string>
	 */
	protected function methodsOf(
		string $file,
		int $depth = 1,
	): array
	{
		$code = '';
		foreach(token_get_all((string)file_get_contents($file)) as $token)
		{
			$code .= is_array($token) ? (in_array($token[0], [T_COMMENT, T_DOC_COMMENT], true) ? '' : $token[1]) : $token;
		}
		$tabs = str_repeat('\t', $depth);
		preg_match_all('~\n' . $tabs . '(?:public|protected) (?:static )?function ([A-Za-z_][A-Za-z0-9_]*)\(.*?\n' . $tabs . '\}\n~s', $code, $methods, PREG_SET_ORDER);
		$bodies = [];
		foreach($methods as [$body, $name])
		{
			$bodies[$name] = $body;
		}
		
		return $bodies;
	}
	
	/**
	 * The names of the slots in $dir that hold a record, sorted
	 *
	 * @return list<string>
	 */
	protected function slotsHolding(
		string $dir,
	): array
	{
		$held = [];
		foreach($this->slotPaths($dir) as $path)
		{
			if(is_file($path) && filesize($path) > strlen(BasePrepend::GUARD))
			{
				$held[] = basename($path);
			}
		}
		
		return $held;
	}
	
	/**
	 * Every slot's path in $dir, 00 to the last
	 *
	 * @return list<string>
	 */
	protected function slotPaths(
		string $dir,
	): array
	{
		return array_map(static fn(int $slot): string => sprintf('%s%s%s%02d.php', $dir, DIRECTORY_SEPARATOR, BasePrepend::QUEUE_PART, $slot),
			range(0, BasePrepend::QUEUE_SLOTS - 1));
	}
	
	/** what every slot holds in $dir, behind its GUARD, one after another */
	protected function slotRecords(
		string $dir,
	): string
	{
		$records = '';
		foreach($this->slotPaths($dir) as $path)
		{
			$records .= is_file($path) ? substr((string)file_get_contents($path), strlen(BasePrepend::GUARD)) : '';
		}
		
		return $records;
	}
	
	/** the queued reports' messages, oldest first, the queue drained */
	protected function drainedMessages(): array
	{
		$messages = [];
		BasePrepend::drain($this->dir, static function(string $kind, string $message) use (&$messages): void
		{
			$messages[] = $message;
		});
		
		return $messages;
	}
	
	/**
	 * $check run against the store reached through the StoreProbe wrapper,
	 * its switches reset after
	 *
	 * @param callable(string): mixed $check
	 */
	protected function probed(
		callable $check,
	): mixed
	{
		@stream_wrapper_register(StoreProbe::SCHEME, StoreProbe::class);
		try
		{
			return $check(StoreProbe::SCHEME . '://' . $this->dir);
		}
		finally
		{
			StoreProbe::$short = -1;
			StoreProbe::$room = -1;
			StoreProbe::$renames = true;
			StoreProbe::$locks = true;
			StoreProbe::$torn = 0;
			StoreProbe::$reads = [];
			StoreProbe::$modes = [];
			StoreProbe::$throws = '';
			StoreProbe::$onRead = [];
			StoreProbe::$onOpen = [];
			StoreProbe::$onLock = [];
			StoreProbe::$busy = '';
			StoreProbe::release();
			StoreProbe::$readOnly = false;
			StoreProbe::$rewrites = true;
			StoreProbe::$events = null;
			StoreProbe::$stats = '';
			StoreProbe::$fstats = '';
			StoreProbe::$links = '';
			StoreProbe::$asked = [];
			StoreProbe::$lists = true;
			StoreProbe::$unlisted = '';
		}
	}
	
	/**
	 * The internal functions a source file imports by `use function`: the
	 * ones this PHP has, WordPress's own left out
	 *
	 * @return list<string>
	 */
	protected function imported(
		string $file,
	): array
	{
		preg_match_all('~^use function ([a-z0-9_]+);$~m', (string)file_get_contents($file), $matches);
		$functions = [];
		foreach($matches[1] as $function)
		{
			if(function_exists($function) && (new ReflectionFunction($function))->isInternal())
			{
				$functions[] = $function;
			}
		}
		
		return $functions;
	}
	
	/**
	 * tests/files/store-call.file.php through php-cgi with $disabled
	 * switched off: what it printed, decoded
	 *
	 * @return array<string, mixed>
	 */
	protected function call(
		string $cgi,
		string $call,
		string $disabled,
		bool $throwing = false,
		?string $dir = null,
	): array
	{
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'store-call.file.php';
		$output = $this->runCgi($cgi, '', $file, '/', ['disable_functions=' . $disabled], 'Mozilla/5.0',
			['OVOS_STORE_CALL' => (string)json_encode(['dir' => $dir ?? $this->dir, 'call' => $call, 'throwing' => $throwing])]);
		$decoded = json_decode(explode("\r\n\r\n", $output, 2)[1] ?? '', true);
		
		return is_array($decoded) ? $decoded : ['output' => $output];
	}
	
	/** the site root with WordPress's entries, resolved */
	protected function site(): string
	{
		$root = $this->dir . DIRECTORY_SEPARATOR . 'site';
		foreach(['index.php', 'wp-login.php', 'wp-admin/admin.php'] as $file)
		{
			$this->stage($root, $file);
		}
		
		return str_replace('\\', '/', (string)realpath($root));
	}
	
	/** one file below the site root, made with its directories; its path */
	protected function stage(
		string $root,
		string $relative,
		string $body = "<?php\n",
	): string
	{
		$path = $root . '/' . $relative;
		if(is_dir(dirname($path)) === false)
		{
			mkdir(dirname($path), 0700, true);
		}
		file_put_contents($path, $body);
		
		return $path;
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
	 * One request through php-cgi with the stub as auto_prepend_file, no
	 * php.ini but the $ini settings given, and $agent as its user agent:
	 * what it printed, headers and body
	 *
	 * @param list<string> $ini
	 * @param array<string, string> $extra more of the request's environment
	 */
	protected function runCgi(
		string $cgi,
		string $stub,
		string $script,
		string $uri,
		array $ini = [],
		string $agent = 'Mozilla/5.0',
		array $extra = [],
	): string
	{
		$environment = ['GATEWAY_INTERFACE' => 'CGI/1.1', 'SCRIPT_FILENAME' => $script, 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => $uri,
			'REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => $agent] + $extra;
		// Windows' own libraries need it in any process
		if(getenv('SYSTEMROOT') !== false)
		{
			$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
		}
		// no OPcache: on Windows a php-cgi runs the code another php-cgi alive at that moment cached, and code cached while other functions
		// were disabled calls the wrong ones
		$command = [$cgi, '-n', '-d', 'cgi.force_redirect=0', '-d', 'opcache.enable=0', '-d', 'auto_prepend_file=' . $stub, '-d', 'display_errors=1'];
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
		// Windows keeps a directory busy for a moment after a process that worked in it has ended
		for($tries = 0; @rmdir($dir) === false && is_dir($dir) && $tries < 50; $tries++)
		{
			usleep(20000);
		}
	}
}

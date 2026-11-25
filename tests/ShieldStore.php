<?php
declare(strict_types=1);

namespace Tests;

use ErrorException;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend as BasePrepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;
use Ovos\Test\Internal;
use ReflectionFunction;
use ReflectionProperty;
use RuntimeException;
use Tests\Files\StoreProbe;
use Throwable;

use function array_filter;
use function base64_encode;
use function basename;
use function count;
use function dirname;
use function explode;
use function fclose;
use function file_get_contents;
use function file_put_contents;
use function flock;
use function fopen;
use function function_exists;
use function getenv;
use function glob;
use function implode;
use function is_array;
use function is_dir;
use function is_file;
use function is_resource;
use function json_decode;
use function json_encode;
use function mkdir;
use function preg_match;
use function preg_match_all;
use function proc_close;
use function proc_open;
use function property_exists;
use function realpath;
use function restore_error_handler;
use function rmdir;
use function scandir;
use function set_error_handler;
use function str_contains;
use function str_ends_with;
use function str_replace;
use function stream_get_contents;
use function stream_wrapper_register;
use function substr;
use function sys_get_temp_dir;
use function time;
use function touch;
use function uniqid;
use function unlink;

use const DIRECTORY_SEPARATOR;
use const LOCK_EX;
use const LOCK_UN;
use const PHP_BINARY;
use const PHP_OS_FAMILY;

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
		foreach(['queueWaited' => false, 'seenWaited' => false, 'unusable' => []] as $name => $value)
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
	 * RULE: where rename() is missing a store file is written in place and
	 * the drain reads and empties the queue in place: the report is handed
	 * on once. Falsify: call rename() unguarded — write() and the drain
	 * throw and the report is lost.
	 */
	public function a24WithoutRenameTheQueueIsWrittenAndDrainedInPlace(): bool
	{
		$drained = $this->call($this->cgiBinary(), 'queue-drain', 'rename');
		
		return ($drained['handed'] ?? null) === ['report one'] && ($drained['left'] ?? null) === 0;
	}
	
	/**
	 * RULE: an unusable consent reads as none after at most four reads, paid
	 * once per request and file: read again in the same request it is read
	 * once. Falsify: retry on every read — the second read opens the file
	 * four times more.
	 */
	public function a4AnUnusableFilesRetriesArePaidOnce(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			file_put_contents(StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::CONSENT, BasePrepend::GUARD . '{"detect":tr');
			$first = BasePrepend::consent($dir);
			$opened = StoreProbe::$reads[StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::CONSENT] ?? 0;
			$second = BasePrepend::consent($dir);
			$again = (StoreProbe::$reads[StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::CONSENT] ?? 0) - $opened;
			
			return $first === null && $second === null && $opened === BasePrepend::READ_TRIES && $again === 1;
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
	 * without the lock. Falsify: write in place under LOCK_EX alone — the
	 * lockless store keeps the old consent.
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
			StoreProbe::$renames = true;
			
			return $locked && $unlocked
				&& (BasePrepend::consent($dir)['prefix'] ?? null) === 'two:'
				&& glob($real . DIRECTORY_SEPARATOR . '*.tmp.php') === [];
		});
	}
	
	/**
	 * RULE: a queue that cannot be written stays as it was: the report is
	 * lost, the queue's earlier reports are not. Falsify: write it in
	 * place — the queue is cut and its reports are gone.
	 */
	public function a20AQueueThatCannotBeWrittenStaysAsItWas(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			BasePrepend::queue($dir, [Verdict::KIND_BLOCK, 'kept', ['rule' => 7]]);
			StoreProbe::$short = 10;
			BasePrepend::queue($dir, [Verdict::KIND_BLOCK, 'lost', ['rule' => 7]]);
			StoreProbe::$short = -1;
			$handed = [];
			BasePrepend::drain($dir, static function(string $kind, string $message) use (&$handed): void
			{
				$handed[] = $message;
			});
			
			return $handed === ['kept'];
		});
	}
	
	/**
	 * RULE: the stub never says it is safe to delete: PHP fails every
	 * request while its configuration names a stub that is gone. Falsify:
	 * keep the old wording — the text says so.
	 */
	public function a38TheStubNeverSaysItIsSafeToDelete(): bool
	{
		$stub = BasePrepend::stubText(BasePrepend::source(), '__DIR__');
		$mu = BasePrepend::muPluginText(BasePrepend::source(), "'/srv/store'");
		
		return str_contains($stub, 'safe to delete') === false && str_contains($mu, 'safe to delete') === false
			&& str_contains($stub, BasePrepend::STUB_MARKER . ' v1') && str_contains($stub, '::run(__DIR__)');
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
	 * request that died, is no `.php` and goes at the next sync once older
	 * than 60 s, a younger one being a writer's; the files themselves stay.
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
	 * RULE: while another holds the queue's lock a refusal waits once a
	 * request for all its reports and writes them without the lock past the
	 * wait; a later refusal of the request asks once and writes the same way;
	 * an observe asks once and gives its report up. Read off the request's
	 * own record of its wait, never a clock. Falsify: wait per report, or
	 * give a refusal's reports up past the wait — they are missing.
	 */
	public function a23ARefusalWaitsOncePerRequestAndWritesPastIt(): bool
	{
		$lock = fopen($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_LOCK, 'c');
		flock($lock, LOCK_EX);
		try
		{
			BasePrepend::queueRefused($this->dir, [[Verdict::KIND_BLOCK, 'one', ['rule' => 7]], [Verdict::KIND_OBSERVE, 'two', ['rule' => 8]]],
				['REQUEST_URI' => '/x'], 403, '203.0.113.9');
			$waited = (new ReflectionProperty(BasePrepend::class, 'queueWaited'))->getValue();
			BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'three', ['rule' => 7]]);
			BasePrepend::queue($this->dir, [Verdict::KIND_OBSERVE, 'observe', ['rule' => 8]], [], false);
		}
		finally
		{
			flock($lock, LOCK_UN);
			fclose($lock);
		}
		
		return $waited === true && $this->drainedMessages() === ['one', 'two', 'three'];
	}
	
	/**
	 * RULE: a claim a drainer left, with no queue beside it, is drained; one
	 * that does not decode is removed. Falsify: return when no queue is
	 * there — the claim waits for the next refusal; read the claim before
	 * removing it — the unusable claim stays and fails every drain.
	 */
	public function a25AClaimLeftBehindIsDrainedOrRemoved(): bool
	{
		$claim = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_CLAIM;
		BasePrepend::write($claim, [['kind' => Verdict::KIND_BLOCK, 'message' => 'orphan', 'extra' => [], 'context' => [], 'at' => time()]]);
		$orphan = $this->drainedMessages();
		file_put_contents($claim, BasePrepend::GUARD . '[{"kind":');
		$unusable = $this->drainedMessages();
		
		return $orphan === ['orphan'] && $unusable === [] && is_file($claim) === false;
	}
	
	/**
	 * RULE: a drain that hands on 50 writes the rest back before the claim
	 * goes; where the rest cannot be written back, every report is handed on
	 * this request. Falsify: remove the claim before the write-back and
	 * ignore its answer — the ten past the batch are lost.
	 */
	public function a29aTheRestIsWrittenBackBeforeTheClaimGoes(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$entries = [];
			for($index = 0; $index < 60; $index++)
			{
				$entries[] = ['kind' => Verdict::KIND_BLOCK, 'message' => 'r' . $index, 'extra' => [], 'context' => [], 'at' => time()];
			}
			BasePrepend::write($dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, $entries);
			StoreProbe::$short = 10;
			$handed = [];
			BasePrepend::drain($dir, static function(string $kind, string $message) use (&$handed): void
			{
				$handed[] = $message;
			}, 50);
			StoreProbe::$short = -1;
			
			return count($handed) === 60 && is_file(StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_CLAIM) === false;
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
	 * kernel's files of the pruned ones and the kept one's temp once older
	 * than 60 s; never the kept one's failed pull, nor a temp a writer may
	 * still be at. Falsify: leave the kernel's files — they pile up; remove
	 * the kept one's failed pull — the kernel pulls again at once.
	 */
	public function a16APruneTakesTheKernelsFilesOfPrunedRulesets(): bool
	{
		$other = 'shield-cdcdcdcdcdcdcdcdcdcdcdcd.json';
		$old = time() - 120;
		$files = [
			'gone' => [$other, $other . '.failed', $other . '.0123456789abcdef01234567.tmp', self::RULES_NAME . '.0123456789abcdef01234567.tmp'],
			'kept' => [self::RULES_NAME . '.failed'],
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
	 * plugin's tick; a younger one stays, a writer may be at it. Falsify:
	 * remove it at once — a writer's rename fails; never — it stays.
	 */
	public function a36ADataTempGoesOncePastItsAge(): bool
	{
		$stale = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT . '.0123456789abcdef.tmp.php';
		$young = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE . '.fedcba9876543210.tmp.php';
		file_put_contents($stale, BasePrepend::GUARD . '{"cut');
		touch($stale, time() - 120);
		file_put_contents($young, BasePrepend::GUARD . '[');
		BasePrepend::pruneTemps($this->dir);
		
		return is_file($stale) === false && is_file($young);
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
	 * @param callable(string): bool $check
	 */
	protected function probed(
		callable $check,
	): bool
	{
		@stream_wrapper_register(StoreProbe::SCHEME, StoreProbe::class);
		try
		{
			return $check(StoreProbe::SCHEME . '://' . $this->dir);
		}
		finally
		{
			StoreProbe::$short = -1;
			StoreProbe::$renames = true;
			StoreProbe::$locks = true;
			StoreProbe::$torn = 0;
			StoreProbe::$reads = [];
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
		$command = [$cgi, '-n', '-d', 'cgi.force_redirect=0', '-d', 'auto_prepend_file=' . $stub, '-d', 'display_errors=1'];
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

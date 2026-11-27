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
use function array_unique;
use function array_values;
use function base64_encode;
use function basename;
use function count;
use function dirname;
use function explode;
use function fclose;
use function file_get_contents;
use function file_put_contents;
use function filesize;
use function flock;
use function fopen;
use function function_exists;
use function getenv;
use function glob;
use function implode;
use function in_array;
use function intdiv;
use function is_array;
use function is_dir;
use function is_file;
use function is_resource;
use function json_decode;
use function json_encode;
use function microtime;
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
use function sort;
use function str_contains;
use function str_ends_with;
use function str_repeat;
use function str_replace;
use function stream_get_contents;
use function stream_wrapper_register;
use function strlen;
use function substr;
use function sys_get_temp_dir;
use function time;
use function touch;
use function trim;
use function uniqid;
use function unlink;
use function var_export;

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
		foreach(['queueWaited' => false, 'seenWaited' => false, 'consentWaited' => false, 'unusable' => []] as $name => $value)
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
	 * RULE: an observe that meets the queue's lock held asks once and gives
	 * its report up: it never waits, and the request's one wait stays a
	 * refusal's, which still waits and writes past it. Read off the request's
	 * own record of its wait, never a clock. Falsify: let an observe wait like
	 * a refusal — it pays the half second at shutdown and spends the
	 * request's wait.
	 */
	public function a23AnObserveAsksTheLockOnceAndGivesItsReportUp(): bool
	{
		$waited = new ReflectionProperty(BasePrepend::class, 'queueWaited');
		$lock = fopen($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_LOCK, 'c');
		flock($lock, LOCK_EX);
		try
		{
			BasePrepend::queue($this->dir, [Verdict::KIND_OBSERVE, 'observe', ['rule' => 8]], [], false);
			$observed = $waited->getValue();
			BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'refusal', ['rule' => 7]]);
			$refused = $waited->getValue();
		}
		finally
		{
			flock($lock, LOCK_UN);
			fclose($lock);
		}
		
		return $observed === false && $refused === true && $this->drainedMessages() === ['refusal'];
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
	 * RULE: a deactivation's mark reads as one only as a whole number above
	 * 0: a string, zero, a negative number, a fraction or true reads as no
	 * mark, so a consent of another shape never holds the layers off; a mark
	 * reads back as written, and the same consent written again is no
	 * rewrite. Falsify: read any value as a mark — a stray field keeps a
	 * reactivated plugin's early layers off until the database is asked;
	 * read the mark back unlike it was written — every request rewrites the
	 * file.
	 */
	public function a6TheDeactivationMarkReadsOnlyAsATime(): bool
	{
		$path = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
		$read = [];
		foreach(['1700000000', 0, -5, 1.5, true] as $odd)
		{
			file_put_contents($path, BasePrepend::GUARD . (string)json_encode([BasePrepend::OFF_AT => $odd] + self::ENFORCE));
			$consent = (array)BasePrepend::consent($this->dir);
			$read[] = isset($consent[BasePrepend::OFF_AT]);
		}
		$marked = [BasePrepend::OFF_AT => 1700000000] + self::ENFORCE;
		$written = BasePrepend::writeConsent($this->dir, $marked);
		$again = BasePrepend::writeConsent($this->dir, $marked);
		
		return $read === [false, false, false, false, false] && $written && $again === false
			&& BasePrepend::consent($this->dir) === self::ENFORCE + [BasePrepend::OFF_AT => 1700000000];
	}
	
	/**
	 * RULE: a consent write decides on the file as it reads it under the
	 * consent's lock: a deactivation's mark written after the writer's first
	 * read and before its write is kept, and a consent another writer wrote
	 * as wanted meanwhile is not written again. A write with nothing to
	 * change takes no lock and reads the file once, or not at all where the
	 * caller hands the consent it read. Falsify: decide on the first read —
	 * the request that read the consent before the deactivation switches the
	 * layers on again; lock and read again on every call — every request
	 * pays for both.
	 */
	public function a10AConsentWriteDecidesOnItsReadUnderTheLock(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::CONSENT;
			$lock = StoreProbe::real($dir) . DIRECTORY_SEPARATOR . BasePrepend::CONSENT_LOCK;
			BasePrepend::writeConsent($dir, self::ENFORCE);
			$wanted = ['prefix' => 'other:'] + self::ENFORCE;
			// the first read hands the next read of the file another process's write: the one the writer makes under the lock
			$meanwhile = static function(array $written) use ($real): void
			{
				StoreProbe::$onRead[$real] = static function() use ($real, $written): void
				{
					StoreProbe::$onRead[$real] = static fn(): bool => BasePrepend::write($real, $written + ['written_at' => time()]);
				};
			};
			$meanwhile(['detect' => false, 'enforce' => false, BasePrepend::OFF_AT => 1700000000] + self::ENFORCE);
			$late = BasePrepend::writeConsent($dir, $wanted);
			$marked = BasePrepend::consent($dir);
			BasePrepend::writeConsent($dir, self::ENFORCE, null);
			$meanwhile($wanted);
			$same = BasePrepend::writeConsent($dir, $wanted);
			@unlink($lock);
			StoreProbe::$reads = [];
			$unchanged = BasePrepend::writeConsent($dir, $wanted);
			$once = StoreProbe::$reads[$real] ?? 0;
			// the consent read once more, as the sync reads it before it writes
			$given = BasePrepend::writeConsent($dir, $wanted, 0, BasePrepend::consent($dir));
			$twice = StoreProbe::$reads[$real] ?? 0;
			
			return $late === false && ($marked[BasePrepend::OFF_AT] ?? 0) === 1700000000 && $marked['detect'] === false
				&& $same === false && BasePrepend::consent($dir)['prefix'] === 'other:'
				&& $unchanged === false && $once === 1 && $given === false && $twice === 2 && is_file($lock) === false;
		});
	}
	
	/**
	 * RULE: while another holds the consent's lock a write waits for it
	 * CONSENT_WAIT_MS once a request and writes past the wait without the
	 * lock; a later write of the same request asks once. Falsify: give the
	 * write up past the wait — a frozen writer's lock keeps a deactivation's
	 * off switch out of the file; never ask for the lock — two writers
	 * interleave their reads and writes; wait on every write — a request
	 * pays the wait once for each.
	 */
	public function a10AConsentWriteWaitsOnceForItsLockAndWritesPastIt(): bool
	{
		$waited = new ReflectionProperty(BasePrepend::class, 'consentWaited');
		$lock = fopen($this->dir . DIRECTORY_SEPARATOR . BasePrepend::CONSENT_LOCK, 'c');
		flock($lock, LOCK_EX);
		try
		{
			$started = microtime(true);
			$first = BasePrepend::writeConsent($this->dir, self::ENFORCE);
			$firstTook = microtime(true) - $started;
			$afterFirst = $waited->getValue();
			$started = microtime(true);
			$second = BasePrepend::writeConsent($this->dir, ['prefix' => 'other:'] + self::ENFORCE);
			$secondTook = microtime(true) - $started;
		}
		finally
		{
			flock($lock, LOCK_UN);
			fclose($lock);
		}
		$wait = BasePrepend::CONSENT_WAIT_MS / 1000;
		
		return $first && $second && $afterFirst === true && BasePrepend::consent($this->dir)['prefix'] === 'other:'
			&& $firstTook >= $wait * 0.9 && $secondTook < $wait * 0.75;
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
	 * RULE: a queue that does not decode hands nothing on, is removed by the
	 * drain, and the next refusal starts a new list. Falsify: leave it — every
	 * later report is appended to a file nobody can read.
	 */
	public function a18AnUnusableQueueIsRemovedAndANewListStarts(): bool
	{
		$queue = $this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE;
		file_put_contents($queue, BasePrepend::GUARD . '[{"kind":"shield_block","mess');
		$first = $this->drainedMessages();
		$gone = is_file($queue) === false;
		BasePrepend::queue($this->dir, [Verdict::KIND_BLOCK, 'after', ['rule' => 7]]);
		
		return $first === [] && $gone && $this->drainedMessages() === ['after'];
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
	 * RULE: a deactivation's mark in this version's consent, which v1.0.3
	 * neither reads nor writes, adds no rewrite while the two write in turn:
	 * under one prefix v1.0.3's first write and this version's first are the
	 * only rewrites, and the mark stays; v1.0.3's reader takes the file as
	 * before, the field unseen. Under each version's own prefix every turn
	 * is a rewrite with the mark as without it. Each write a process of its
	 * own, v1.0.3 from its git tag. Falsify: read the mark back unlike it
	 * was written — this version rewrites the file on every request.
	 */
	public function a13TheDeactivationMarkAddsNoRewriteWhileV103AndThisVersionWriteInTurn(): bool
	{
		$old = $this->released('v1.0.3', 'src/Shield/Prepend.php');
		$marked = ['off_at' => 1700000000];
		// one write in a process of its own: whether it rewrote the file, 2 where the process failed
		$write = fn(string $prefix, array $writer): int => count($this->race([['role' => 'writer', 'prefix' => $prefix] + $writer], 1)[0]['rewrites'] ?? [0, 0]);
		$turns = [];
		for($turn = 0; $turn < 3; $turn++)
		{
			$turns[] = $write('ovos:codesafe:shield:same:', ['prepend' => $old]);
			$turns[] = $write('ovos:codesafe:shield:same:', $marked);
		}
		$kept = BasePrepend::consent($this->dir);
		$read = $this->race([['role' => 'reader', 'prepend' => $old]], 1)[0]['read'] ?? [];
		// each version's own prefix, this version with the mark and without it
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
		
		return $turns === [1, 1, 0, 0, 0, 0] && ($kept[BasePrepend::OFF_AT] ?? 0) === 1700000000
			&& ($read['detect'] ?? null) === true && ($read['prefix'] ?? null) === 'ovos:codesafe:shield:same:' && isset($read['off_at']) === false
			&& $apart($marked) === [1, 1, 1, 1] && $apart([]) === [1, 1, 1, 1];
	}
	
	/**
	 * RULE: a drainer killed between the claim's rename and its removal
	 * loses nothing: the next drain hands every report on (the claim it
	 * left); one killed once its drain returned, before the post, loses what
	 * it was handed, never hands it twice. Real processes. Falsify: remove
	 * the claim before handing on — the first kill loses the reports.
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
		
		return $afterHandOn === ['one', 'two', 'three'] && $afterPost === []
			&& is_file($this->dir . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_CLAIM) === false;
	}
	
	/**
	 * RULE: a drain that hands on a batch writes the rest back behind what
	 * was queued meanwhile without the lock, as v1.0.3 queues in place: the
	 * queue is read again under the lock before the write-back. The older
	 * version's write is made while the drain reads its claim. Falsify:
	 * write the rest back alone — the report queued meanwhile is gone.
	 */
	public function a30AnOlderVersionsReportQueuedDuringADrainIsKept(): bool
	{
		return $this->probed(function(string $dir): bool
		{
			$real = StoreProbe::real($dir);
			$entries = [];
			for($index = 0; $index < 60; $index++)
			{
				$entries[] = ['kind' => Verdict::KIND_BLOCK, 'message' => 'r' . $index, 'extra' => [], 'context' => [], 'at' => time()];
			}
			BasePrepend::write($real . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, $entries);
			// v1.0.3's queue() meanwhile: the file written in place, no lock asked
			StoreProbe::$onRead = [$real . DIRECTORY_SEPARATOR . BasePrepend::QUEUE_CLAIM => static function() use ($real): void
			{
				file_put_contents($real . DIRECTORY_SEPARATOR . BasePrepend::QUEUE, BasePrepend::GUARD
					. (string)json_encode([['kind' => Verdict::KIND_BLOCK, 'message' => 'old', 'extra' => [], 'context' => [], 'at' => time()]]));
			}];
			$first = [];
			BasePrepend::drain($dir, static function(string $kind, string $message) use (&$first): void
			{
				$first[] = $message;
			}, 50);
			StoreProbe::$onRead = [];
			$rest = [];
			BasePrepend::drain($dir, static function(string $kind, string $message) use (&$rest): void
			{
				$rest[] = $message;
			});
			
			return count($first) === 50 && count($rest) === 11 && in_array('old', $rest, true);
		});
	}
	
	/**
	 * RULE: v1.0.3 running alone beside a claim and a data temp a crashed
	 * request of this version left hands nothing of the claim on and leaves
	 * both; this version, once back, hands the claim's reports on at its
	 * next drain and removes the temp past its age. v1.0.3 from its git tag,
	 * in a process of its own. Falsify: return from the drain where no queue
	 * is there — the claim's reports wait for the next refusal.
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
		$handed = $this->drainedMessages();
		BasePrepend::pruneTemps($this->dir);
		
		return ($old[0]['handed'] ?? null) === [] && $leftByOld && $handed === ['claimed'] && is_file($claim) === false && is_file($temp) === false;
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
			StoreProbe::$renames = true;
			StoreProbe::$locks = true;
			StoreProbe::$torn = 0;
			StoreProbe::$reads = [];
			StoreProbe::$throws = '';
			StoreProbe::$onRead = [];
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

<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Test;
use Ovos\Test\Internal;
use Ovos\Test\Exception\SkipException;
use Tests\Files\StoreProbe;

use function basename;
use function copy;
use function dirname;
use function explode;
use function fclose;
use function file_get_contents;
use function file_put_contents;
use function getenv;
use function is_dir;
use function is_file;
use function is_resource;
use function json_decode;
use function json_encode;
use function mkdir;
use function proc_close;
use function proc_open;
use function rmdir;
use function scandir;
use function str_contains;
use function str_replace;
use function stream_get_contents;
use function sys_get_temp_dir;
use function time;
use function uniqid;
use function unlink;
use function usleep;

use const DIRECTORY_SEPARATOR;
use const PHP_BINARY;
use const PHP_OS_FAMILY;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'store-probe.file.php';

/**
 * The Shield where the web server can no longer write or read the store
 * the layers before WordPress read — a deploy as another user, a restore, a
 * hardening script: the plugin stage takes their verdict only where they
 * judged by the rules it holds, a store it cannot write is found and told
 * and a ruleset file the kernel replaces is not, and the stub never fails
 * a request. Each request is a php-cgi process of its own
 * (tests/files/stale-stage.file.php); the store's rights are the store
 * probe's, which answers alike on every file system.
 */
class ShieldStaleStore extends Test
{
	protected const string KEY = 'stage-key';
	
	/** the request every stage serves: the rules below name its query */
	protected const string URI = '/x.php?stale=1';
	
	/** the words the status line has for a store it cannot write, and for rules it cannot read */
	protected const string FROZEN_WORDS = 'cannot write the Shield\'s store';
	
	protected const string UNREADABLE_WORDS = 'cannot read the Shield\'s rules';
	
	/** the status line's sentence for a site without any store directory */
	protected const string MISSING_WORDS = 'no store directory can be written';
	
	/** the hello's two fields for a store that is fine, and for one stuck */
	protected const array FINE = ['shield_prepend' => true, 'shield_store' => true];
	
	protected const array STUCK = ['shield_prepend' => false, 'shield_store' => false];
	
	protected string $dir;
	
	/** what the last stage printed, whole */
	protected string $printed = '';
	
	#[Internal]
	public function prepare(): void
	{
		$this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-stale-store-' . uniqid();
		mkdir($this->dir . DIRECTORY_SEPARATOR . 'tmp', 0700, true);
	}
	
	#[Internal]
	public function finalize(): void
	{
		$this->remove($this->dir);
	}
	
	/**
	 * RULE: a rule codesafe sent past a store folder the web server can no
	 * longer write refuses from the request after the pull that brought it:
	 * the adapter pulls into its temp copy, and the layer before WordPress,
	 * still judging by the store's older record, no longer speaks for the
	 * request — the adapter judges it again and refuses, its stash claimed
	 * and never sent. The folder is found on every page, the first before
	 * any pull too, and nothing is noted for it. Falsify: take the layer's
	 * verdict whatever it judged by — the rule never refuses while the
	 * folder stays as it is, and the layer's observe is sent for it.
	 */
	public function aRulePulledPastAStoreFolderTheWebServerCannotWriteRefusesAtTheNextRequest(): bool
	{
		$store = $this->store('frozen', [self::rule(8, 'observe')], 600);
		$given = [
			'store' => $store,
			'probe' => true,
			'frozen' => true,
			'payload' => self::payload([self::rule(21, 'proven')]),
		];
		$first = (array)$this->stage($given);
		$second = (array)$this->stage(['options' => $first['options'] ?? []] + $given);
		
		return ($first['early'] ?? null) === 'mark'
			&& $first['refused'] === ''
			&& $first['said'] === [[Verdict::KIND_OBSERVE, 8, 'prepend']]
			&& $first['asked'] === 1
			&& $first['hello'] === [self::STUCK, self::STUCK]
			&& ($second['early'] ?? null) === 'mark'
			&& $second['refused'] === '403'
			&& $second['said'] === [[Verdict::KIND_BLOCK, 21, null]]
			&& $second['claimed'] === true
			&& $first['state'] === Adapter::STORE_FROZEN
			&& [$first['writes'], $second['writes']] === [0, 0]
			&& isset($second['options'][Adapter::STORE_NOTED]) === false;
	}
	
	/**
	 * RULE: a request the layer before WordPress passed by older rules is
	 * judged again by the adapter's newer ones: refused where they refuse
	 * it. Falsify: count the layer's pass as the request's verdict — the
	 * request is served.
	 */
	public function aRequestTheLayerPassedByOlderRulesIsJudgedAgain(): bool
	{
		$store = $this->store('passed', [self::rule(9, 'observe', 'other=1')], 600);
		$answer = (array)$this->stage([
			'store' => $store,
			'probe' => true,
			'frozen' => true,
			'temp' => [[self::rule(21, 'proven')], 10],
		]);
		
		return ($answer['early'] ?? null) === 'judged'
			&& $answer['refused'] === '403'
			&& $answer['said'] === [[Verdict::KIND_BLOCK, 21, null]];
	}
	
	/**
	 * RULE: a request the layer before WordPress observed by older rules,
	 * which the adapter's newer ones let pass, is reported by nobody: the
	 * layer's observe, of a rule codesafe has replaced since, is neither
	 * sent nor queued for the next request. Falsify: leave the layer's stash
	 * unclaimed when the adapter judges again — its shutdown queues the old
	 * rule's observe.
	 */
	public function aRequestTheLayerObservedByOlderRulesLeavesNoReportOfThem(): bool
	{
		$store = $this->store('replaced', [self::rule(8, 'observe')], 600);
		$answer = (array)$this->stage([
			'store' => $store,
			'probe' => true,
			'frozen' => true,
			'temp' => [[self::rule(9, 'observe', 'other=1')], 10],
		]);
		$queue = (string)@file_get_contents($store . DIRECTORY_SEPARATOR . Prepend::QUEUE);
		
		return ($answer['early'] ?? null) === 'mark'
			&& $answer['refused'] === ''
			&& $answer['said'] === []
			&& $answer['claimed'] === true
			&& $queue !== Prepend::QUEUE_WAITING;
	}
	
	/**
	 * RULE: the layer's verdict stands, its stash sent as the layer's, where
	 * it judged by the rules the adapter holds — the same rules pulled again
	 * later into the temp copy, other rules the temp copy got before the
	 * layer's record, or the very file the adapter reads where the store is
	 * as it should be (its temp copy, newer, then never read). Falsify:
	 * judge again wherever the files differ — the layer's observe is
	 * reported as the adapter's, and the older temp copy refuses; or
	 * judge again by the temp copy where the store is fine — it refuses.
	 */
	public function theLayersVerdictStandsWhereItJudgedByTheSameOrNewerRules(): bool
	{
		// [frozen, the temp copy's rules, pulled how long ago]
		$cases = [
			'same' => [true, [self::rule(8, 'observe')], 10],
			'older' => [true, [self::rule(21, 'proven')], 900],
			'fine' => [false, [self::rule(21, 'proven')], 10],
		];
		foreach($cases as $case => [$frozen, $temp, $ago])
		{
			$store = $this->store($case, [self::rule(8, 'observe')], 600);
			$answer = (array)$this->stage([
				'store' => $store,
				'probe' => $frozen,
				'frozen' => $frozen,
				'temp' => [$temp, $ago],
				'payload' => self::payload([self::rule(8, 'observe')]),
			]);
			$file = ($answer['file'] ?? '') === Prepend::rules($store);
			if(($answer['early'] ?? null) !== 'mark'
				|| $answer['refused'] !== ''
				|| $answer['said'] !== [[Verdict::KIND_OBSERVE, 8, 'prepend']]
				|| $file === $frozen)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * RULE: a store folder the web server cannot write, and a site with no
	 * store folder at all, are found on every page and told: the state, the
	 * status line naming the folder and what to do, Site Health's status, and
	 * the hello — `shield_store` false, and `shield_prepend` false where a
	 * layer before WordPress judges by older rules or none; the pull writes
	 * nothing into the folder and notes nothing. A store that is fine takes
	 * the pull and says nothing. Falsify: send `shield_store` true whatever
	 * the store, or `shield_prepend` without it — codesafe counts the site as
	 * running rules it does not run; or leave the status line or Site
	 * Health quiet about it.
	 */
	public function aStoreFolderTheWebServerCannotWriteIsFoundAndTold(): bool
	{
		// no store: no layer before WordPress reads one; the stub is told as PHP prepends it
		$none = ['shield_prepend' => true, 'shield_store' => false];
		// [frozen, recorded, missing]; the state and Site Health's status, the hello before and after the pull, the
		// status line's words, the rules the store's file holds after the pull
		$cases = [
			'fine' => [[false, true, false], ['', 'good'], [self::FINE, self::FINE], '', [21]],
			'folder' => [[true, true, false], [Adapter::STORE_FROZEN, 'critical'], [self::STUCK, self::STUCK],
				self::FROZEN_WORDS, [8]],
			'empty' => [[true, false, false], [Adapter::STORE_UNREADABLE, 'critical'], [self::STUCK, self::STUCK],
				self::UNREADABLE_WORDS, null],
			'missing' => [[false, false, true], [Adapter::STORE_MISSING, 'recommended'], [$none, $none],
				self::MISSING_WORDS, null],
		];
		foreach($cases as $case => [[$frozen, $recorded, $missing], [$state, $health], $hello, $words, $stored])
		{
			$store = $this->store($case, $recorded ? [self::rule(8, 'observe')] : null, 600);
			$this->freshTemp();
			$answer = (array)$this->stage([
				'store' => $store,
				'probe' => true,
				'frozen' => $frozen,
				'missing' => $missing,
				'payload' => self::payload([self::rule(21, 'proven')]),
			]);
			$status = (string)($answer['status'] ?? '');
			// the sentence a missing store had before names the folder from wp-content on
			$named = $missing || str_contains($status, (string)$answer['dir']);
			$told = $words === '' ? $this->quiet($status) : str_contains($status, $words) && $named;
			if(($answer['state'] ?? null) !== $state
				|| $answer['health'] !== $health
				|| $answer['hello'] !== $hello
				|| $answer['writes'] !== 0
				|| $told === false
				|| ($missing === false && $answer['stored'] !== $stored))
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * RULE: a ruleset file the web server may not write in place, in a
	 * folder it can — another user's file, readable or not, as a deploy or a
	 * restore as root leaves it — is replaced by the next pull and never
	 * said: the record holds the rules pulled, the adapter reads the store's
	 * file again, nothing is noted, and the hello, the status line and Site
	 * Health read fine before the pull and after it. Falsify: judge the file
	 * by whether it opens to be written — the settings page and Site Health
	 * warn about a file the next pull replaces.
	 */
	public function aRulesetFileTheKernelReplacesIsNeverSaid(): bool
	{
		foreach(['foreign' => false, 'hidden' => true] as $case => $hidden)
		{
			$store = $this->store($case, [self::rule(8, 'observe')], 600);
			$this->freshTemp();
			$answer = (array)$this->stage([
				'store' => $store,
				'probe' => true,
				'foreign' => true,
				'hidden' => $hidden,
				'payload' => self::payload([self::rule(21, 'proven')]),
			]);
			$file = StoreProbe::SCHEME . '://' . Prepend::rules($store);
			if(($answer['state'] ?? null) !== ''
				|| $answer['writes'] !== 0
				|| $answer['stored'] !== [21]
				|| $answer['after'] !== $file
				|| $answer['hello'] !== [self::FINE, self::FINE]
				|| [$answer['before'][0], $answer['health']] !== ['good', 'good']
				|| $this->quiet((string)$answer['before'][1]) === false
				|| $this->quiet((string)$answer['status']) === false)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * RULE: a ruleset file that refuses the pull's record — written in place
	 * or replaced, as a file made read-only on Windows — is noted at that
	 * pull, once, and told from then on (FROZEN where it still reads,
	 * UNREADABLE where it does not), and the adapter keeps current rules in
	 * its temp copy: it pulls there at the next request and refuses by the
	 * rules pulled from the request after. Falsify: note nothing at the pull
	 * — the file's trouble is never told and the adapter keeps reading the
	 * record nobody can renew; or write the note on every pull.
	 */
	public function aRulesetFileThatRefusesThePullIsNotedAndTheAdapterKeepsCurrentRules(): bool
	{
		$store = $this->store('sealed', [self::rule(8, 'observe')], 600);
		$given = [
			'store' => $store,
			'probe' => true,
			'sealed' => true,
			'payload' => self::payload([self::rule(21, 'proven')]),
		];
		$first = (array)$this->stage($given);
		$second = (array)$this->stage(['options' => $first['options'] ?? []] + $given);
		$third = (array)$this->stage(['options' => $second['options'] ?? []] + $given);
		$file = StoreProbe::SCHEME . '://' . Prepend::rules($store);
		$noted = $first['options'][Adapter::STORE_NOTED] ?? [];
		$expected = ['state' => Adapter::STORE_FROZEN, 'dir' => StoreProbe::SCHEME . '://' . $store, 'file' => $file];
		$told = [$first['health'], str_contains((string)$first['status'], self::FROZEN_WORDS)];
		$closed = $this->store('closed', [self::rule(8, 'observe')], 600);
		$this->freshTemp();
		$unread = (array)$this->stage(['store' => $closed, 'closed' => true] + $given);
		
		return ($first['state'] ?? null) === Adapter::STORE_FROZEN
			&& $noted === $expected
			&& [$first['writes'], $second['writes'], $third['writes']] === [1, 0, 0]
			&& $first['hello'] === [self::FINE, self::STUCK]
			&& $told === ['critical', true]
			&& [$first['file'], $first['after']] === [$file, $first['temp']]
			&& $first['stored'] === [8]
			&& $second['refused'] === ''
			&& $second['asked'] === 1
			&& $third['refused'] === '403'
			&& $third['said'] === [[Verdict::KIND_BLOCK, 21, null]]
			&& ($third['options'][Adapter::STORE_NOTED] ?? null) === $noted
			&& ($unread['state'] ?? null) === Adapter::STORE_UNREADABLE
			&& str_contains((string)$unread['status'], self::UNREADABLE_WORDS);
	}
	
	/**
	 * RULE: a pull codesafe does not answer writes nothing and notes
	 * nothing, whatever the ruleset file would do with a record — a site
	 * cut off just after a restore says no trouble it has not met; and a
	 * ruleset file noted before is given nothing then: the temp copy's
	 * record was not pulled now, and the file may hold newer rules another
	 * process wrote. Falsify: note every pull that was asked — the site
	 * warns about a store it has not tried; or copy the temp copy's record
	 * after any pull — the file goes back to older rules.
	 */
	public function aPullCodesafeDoesNotAnswerNotesNothing(): bool
	{
		$store = $this->store('outage', [self::rule(8, 'observe')], 600);
		$answer = (array)$this->stage([
			'store' => $store,
			'probe' => true,
			'sealed' => true,
			'answer' => 503,
			'payload' => self::payload([self::rule(21, 'proven')]),
		]);
		$parked = $this->store('parked', [self::rule(9, 'observe', 'other=1')], 600);
		$this->freshTemp();
		$file = StoreProbe::SCHEME . '://' . Prepend::rules($parked);
		$noted = ['state' => Adapter::STORE_FROZEN, 'dir' => StoreProbe::SCHEME . '://' . $parked, 'file' => $file];
		$left = (array)$this->stage([
			'store' => $parked,
			'probe' => true,
			'temp' => [[self::rule(8, 'observe')], 900],
			'options' => [Adapter::STORE_NOTED => $noted],
			'answer' => 503,
		]);
		
		return ($answer['asked'] ?? null) === 1
			&& $answer['state'] === ''
			&& $answer['writes'] === 0
			&& $answer['hello'] === [self::FINE, self::FINE]
			&& $answer['after'] === StoreProbe::SCHEME . '://' . Prepend::rules($store)
			&& ($left['asked'] ?? null) === 1
			&& $left['stored'] === [9]
			&& $left['writes'] === 0
			&& ($left['options'][Adapter::STORE_NOTED] ?? null) === $noted;
	}
	
	/**
	 * RULE: a ruleset file the last pull found refusing is tried again at
	 * every pull the temp copy takes, with the record that pull brought: the
	 * first it takes clears the note — the adapter reads the store's file
	 * again, which holds the rules pulled, and the warning is gone —, one it
	 * still refuses leaves the note as it is. Falsify: leave the store's
	 * file for good once noted — it is never written again, and the layer
	 * before WordPress keeps the old rules after the file is set right.
	 */
	public function aNotedRulesetFileHealsAtThePullThatWritesIt(): bool
	{
		foreach(['healed' => false, 'still' => true] as $case => $sealed)
		{
			$store = $this->store($case, [self::rule(8, 'observe')], 600);
			$this->freshTemp();
			$file = StoreProbe::SCHEME . '://' . Prepend::rules($store);
			$noted = ['state' => Adapter::STORE_FROZEN, 'dir' => StoreProbe::SCHEME . '://' . $store, 'file' => $file];
			$answer = (array)$this->stage([
				'store' => $store,
				'probe' => true,
				'sealed' => $sealed,
				'temp' => [[self::rule(8, 'observe')], 900],
				'options' => [Adapter::STORE_NOTED => $noted],
				'payload' => self::payload([self::rule(21, 'proven')]),
			]);
			$expected = $sealed
				? [Adapter::STORE_FROZEN, 0, [8], $answer['temp'] ?? null, [self::STUCK, self::STUCK]]
				: ['', 1, [21], $file, [self::STUCK, self::FINE]];
			$found = [
				$answer['state'] ?? null,
				$answer['writes'] ?? null,
				$answer['stored'] ?? null,
				$answer['after'] ?? null,
				$answer['hello'] ?? null,
			];
			if(($answer['file'] ?? null) !== $answer['temp'] || $found !== $expected)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * RULE: a ruleset file the last pull found refusing, in a store
	 * directory the web server can write, is left for the temp copy: the
	 * adapter judges by the rules pulled there, and refuses what they
	 * refuse. Falsify: read the store's file whatever the note says — both
	 * stages judge by the record nobody can renew.
	 */
	public function aRulesetFileTheLastPullFoundRefusingIsLeftForTheTempCopy(): bool
	{
		$store = $this->store('noted', [self::rule(8, 'observe')], 600);
		$file = Prepend::rules($store);
		$answer = (array)$this->stage([
			'store' => $store,
			'probe' => false,
			'temp' => [[self::rule(21, 'proven')], 10],
			'options' => [Adapter::STORE_NOTED => ['state' => Adapter::STORE_FROZEN, 'dir' => $store, 'file' => $file]],
		]);
		
		return ($answer['early'] ?? null) === 'mark'
			&& ($answer['file'] ?? $file) !== $file
			&& $answer['refused'] === '403'
			&& $answer['said'] === [[Verdict::KIND_BLOCK, 21, null]]
			&& $answer['claimed'] === true;
	}
	
	/**
	 * Pure: the layer's verdict is taken where either side tells no record
	 * (a layer of an older build; an adapter with none yet), where both hold
	 * the same rules, and where the adapter's were pulled no later than the
	 * layer's — the same second included; it is not where the adapter
	 * pulled other rules since. Falsify: compare by the digest alone — the
	 * temp copy left from an earlier outage outvotes the store's newer
	 * record; or by the time alone — the same rules pulled again later are
	 * judged twice; or take a pull of the same second as newer — a rate
	 * rule counts the request twice.
	 */
	public function theLayersVerdictIsTakenOnlyForTheRulesTheAdapterHolds(): bool
	{
		$at = 1789990000;
		$set = static fn(array $rules, int $fetched): Ruleset => Ruleset::fromPayload(self::payload($rules), $fetched);
		$layer = $set([self::rule(8, 'observe')], $at);
		// [the layer's record, the adapter's, taken]
		$cases = [
			[null, $set([self::rule(21, 'proven')], $at + 60), true],
			[$layer, null, true],
			[$layer, $set([self::rule(8, 'observe')], $at + 60), true],
			[$layer, $set([self::rule(21, 'proven')], $at + 60), false],
			[$layer, $set([self::rule(21, 'proven')], $at - 60), true],
			[$layer, $set([self::rule(21, 'proven')], $at), true],
		];
		foreach($cases as [$early, $own, $takes])
		{
			if(Adapter::takesEarly($early, $own) !== $takes)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * RULE: the stub PHP prepends never fails a request: where the plugin's
	 * Prepend.php is gone, where it is there without the kernel beside it,
	 * where its store holds no consent and no rules, and where the ruleset
	 * file the consent names opens for nothing, the script after it runs,
	 * with no error printed. Through php-cgi, display_errors on. Falsify:
	 * include Prepend.php unchecked, or the kernel from it — PHP fails the
	 * request.
	 */
	public function theStubNeverFailsARequest(): bool
	{
		$cgi = $this->cgiBinary();
		$page = $this->dir . DIRECTORY_SEPARATOR . 'site' . DIRECTORY_SEPARATOR . 'page.php';
		mkdir(dirname($page), 0700, true);
		file_put_contents($page, "<?php\necho 'page ran';\n");
		$source = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR
			. 'Prepend.php';
		$alone = $this->dir . DIRECTORY_SEPARATOR . 'alone' . DIRECTORY_SEPARATOR . 'Prepend.php';
		mkdir(dirname($alone), 0700, true);
		copy($source, $alone);
		$unopened = $this->store('unopened', null, 0);
		// a folder at the ruleset file's name: it opens for nothing
		mkdir(Prepend::rules($unopened), 0700);
		$gone = $this->dir . DIRECTORY_SEPARATOR . 'gone' . DIRECTORY_SEPARATOR . 'Prepend.php';
		// [the Prepend.php the stub names, the store it lies in]
		$cases = [
			'gone' => [$gone, $this->store('gone', [self::rule(21, 'proven')], 10)],
			'alone' => [$alone, $this->store('alone', [self::rule(21, 'proven')], 10)],
			'empty' => [$source, $this->dir . DIRECTORY_SEPARATOR . 'site'],
			'unopened' => [$source, $unopened],
		];
		foreach($cases as [$prepend, $store])
		{
			$stub = $store . DIRECTORY_SEPARATOR . 'stub.php';
			file_put_contents($stub, Prepend::stubText(str_replace('\\', '/', $prepend), '__DIR__'));
			$served = $this->request($cgi, ['-d', 'auto_prepend_file=' . $stub, '-d', 'display_errors=1'], $page, []);
			if(str_contains($served, 'page ran') === false
				|| str_contains($served, 'error')
				|| str_contains($served, 'Warning'))
			{
				return false;
			}
		}
		
		return true;
	}
	
	/** a match rule on the request's address: `proven` refuses, `observe` reports */
	protected static function rule(
		int $id,
		string $mode,
		string $value = 'stale=1',
	): array
	{
		return [
			'id' => $id,
			'origin' => 'manual',
			'finding' => '',
			'cve' => '',
			'field' => 'uri',
			'op' => 'contains',
			'value' => $value,
			'ci' => true,
			'mode' => $mode,
			'expires_at' => null,
		];
	}
	
	/** codesafe's answer to a pull holding $rules */
	protected static function payload(
		array $rules,
	): array
	{
		return [
			'contract' => Ruleset::CONTRACT,
			'dialect' => Ruleset::DIALECT,
			'project' => 'stage',
			'rules' => $rules,
		];
	}
	
	/** whether the status line $status says nothing of a store it cannot write or read */
	protected function quiet(
		string $status,
	): bool
	{
		return str_contains($status, self::FROZEN_WORDS) === false
			&& str_contains($status, self::UNREADABLE_WORDS) === false
			&& str_contains($status, self::MISSING_WORDS) === false;
	}
	
	/** the adapter's temp copy emptied: each site of a test its own */
	protected function freshTemp(): void
	{
		$this->remove($this->dir . DIRECTORY_SEPARATOR . 'tmp');
		mkdir($this->dir . DIRECTORY_SEPARATOR . 'tmp', 0700, true);
	}
	
	/**
	 * A store as the site left it before its rights changed, named $name:
	 * the consent the layer before WordPress reads and, unless $rules is
	 * null, the record of $rules pulled $ago seconds ago. Its path
	 */
	protected function store(
		string $name,
		?array $rules,
		int $ago,
	): string
	{
		$store = $this->dir . DIRECTORY_SEPARATOR . 'store-' . $name;
		mkdir($store, 0700, true);
		Prepend::writeConsent($store, [
			'detect' => true,
			'enforce' => true,
			'kill' => false,
			'prefix' => '',
			'root' => '',
			'content' => '',
			'plugins' => '',
			'uploads' => [],
			'uploads_guard' => true,
			'entries' => false,
			'proxy_header' => '',
			'proxies' => [],
			'rest_prefix' => 'wp-json',
			'seal' => Kernel::sealKey(self::KEY),
			'login_cookie' => '',
		]);
		if($rules !== null)
		{
			$ruleset = Ruleset::fromPayload(self::payload($rules), time() - $ago, platforms: Prepend::platforms());
			(new Store(Prepend::rules($store), ''))->write($ruleset->toRecord(Kernel::sealKey(self::KEY)));
		}
		
		return $store;
	}
	
	/**
	 * tests/files/stale-stage.file.php as one request through php-cgi, $given
	 * its setting, the adapter's temp copy in this test's folder: what it
	 * printed, decoded
	 */
	protected function stage(
		array $given,
	): mixed
	{
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'stale-stage.file.php';
		$temp = $this->dir . DIRECTORY_SEPARATOR . 'tmp';
		$environment = ['OVOS_STALE_STAGE' => (string)json_encode($given + ['dir' => $this->dir])];
		$this->printed = $this->request($this->cgiBinary(), ['-d', 'sys_temp_dir=' . $temp], $file, $environment);
		
		return json_decode($this->printed, true);
	}
	
	/**
	 * One GET of self::URI through php-cgi, $script its script, with no
	 * php.ini but the settings $ini gives and $environment besides the
	 * request's own: the body it printed
	 *
	 * @param list<string> $ini
	 * @param array<string, string> $environment
	 */
	protected function request(
		string $cgi,
		array $ini,
		string $script,
		array $environment,
	): string
	{
		$environment+= [
			'GATEWAY_INTERFACE' => 'CGI/1.1',
			'SCRIPT_FILENAME' => $script,
			'REQUEST_METHOD' => 'GET',
			'REQUEST_URI' => self::URI,
			'QUERY_STRING' => explode('?', self::URI, 2)[1],
			'REMOTE_ADDR' => '203.0.113.9',
			'HTTP_USER_AGENT' => 'Mozilla/5.0',
		];
		// Windows' own libraries need it in any process
		if(getenv('SYSTEMROOT') !== false)
		{
			$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
		}
		// no OPcache: on Windows a php-cgi runs the code another php-cgi alive at that moment cached
		$command = [$cgi, '-n', '-d', 'cgi.force_redirect=0', '-d', 'opcache.enable=0', ...$ini];
		// stdin from the null device: php-cgi takes an inherited pipe for a FastCGI server and answers nothing
		$null = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
		$streams = [0 => ['file', $null, 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
		$process = proc_open($command, $streams, $pipes, $this->dir, $environment);
		if(is_resource($process) === false)
		{
			return '';
		}
		$output = (string)stream_get_contents($pipes[1]) . (string)stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		proc_close($process);
		
		return explode("\r\n\r\n", $output, 2)[1] ?? '';
	}
	
	/** php-cgi beside this PHP — the SAPI a site's prepend runs in; the test is skipped without one */
	protected function cgiBinary(): string
	{
		$dir = dirname(PHP_BINARY);
		// Windows ships php-cgi.exe beside php.exe; Debian's packages name it php-cgi8.x beside php8.x
		$candidates = [
			$dir . DIRECTORY_SEPARATOR . 'php-cgi.exe',
			$dir . DIRECTORY_SEPARATOR . str_replace('php', 'php-cgi', basename(PHP_BINARY)),
			$dir . DIRECTORY_SEPARATOR . 'php-cgi',
		];
		foreach($candidates as $candidate)
		{
			if(is_file($candidate))
			{
				return $candidate;
			}
		}
		
		throw new SkipException('No php-cgi beside ' . PHP_BINARY . '.');
	}
	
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

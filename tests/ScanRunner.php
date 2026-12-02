<?php
declare(strict_types=1);

namespace Tests;

use Closure;
use Ovos\Codesafe\Config;
use Ovos\Codesafe\Scan;
use Ovos\Codesafe\ScanRunner as PluginScanRunner;
use Ovos\Test;
use Ovos\Test\Internal;
use RuntimeException;

use function addslashes;
use function array_key_exists;
use function array_map;
use function in_array;
use function preg_match;
use function str_replace;
use function time;
use function vsprintf;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';

/**
 * The scan runner's two stored times, the lock and the last pass: written
 * by the runner as the time it acted, so one ahead of the clock was planted
 * in the options table and is stale, never a reason to wait.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class ScanRunner extends Test
{
	/** ten years: a plant meant to hold for good */
	protected const int AHEAD = 315_360_000;
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
	}
	
	/**
	 * RULE: a lock dated ahead of the clock is taken over like a dead
	 * request's; a lock taken just now, or a few seconds ahead by another
	 * server's clock, holds; one past its TTL is taken over.
	 * Falsify: drop the check — a planted future lock starves the scan for
	 * good, since its age is negative and below the TTL forever.
	 */
	public function aLockFromTheFutureIsTakenOver(): bool
	{
		$runner = $this->runner();
		$GLOBALS['wp']['options'][PluginScanRunner::LOCK] = time() + self::AHEAD;
		$planted = $runner->take();
		$taken = (int)($GLOBALS['wp']['options'][PluginScanRunner::LOCK] ?? 0);
		$GLOBALS['wp']['options'][PluginScanRunner::LOCK] = time();
		$held = $runner->take();
		$GLOBALS['wp']['options'][PluginScanRunner::LOCK] = time() + 3;
		$skewed = $runner->take();
		$GLOBALS['wp']['options'][PluginScanRunner::LOCK] = time() - 91;
		$dead = $runner->take();
		
		return $planted
			&& $taken <= time()
			&& $held === false
			&& $skewed === false
			&& $dead;
	}
	
	/**
	 * RULE: a last pass finished ahead of the clock never finished: the next
	 * pass is due now; an ordinary one is due an interval after it finished.
	 * Falsify: read `finished` as it is — a pass dated ten years out puts the
	 * background scan off for ten years.
	 */
	public function aPassFinishedInTheFutureIsDueNow(): bool
	{
		$runner = $this->runner();
		$GLOBALS['wp']['options'][PluginScanRunner::OPTION] = ['state' => null,
			'last' => ['finished' => time() + self::AHEAD, 'sent' => 202, 'report' => []]];
		$planted = $runner->dueAt();
		$GLOBALS['wp']['options'][PluginScanRunner::OPTION]['last']['finished'] = time() - 60;
		$ordinary = $runner->dueAt();
		
		return $planted !== null && $planted <= time()
			&& $ordinary !== null && $ordinary > time();
	}
	
	/**
	 * RULE: the runner hands the scan a checkpoint that keeps the file it is
	 * about to judge in an option of its own and drops it once cleared,
	 * writing nothing of the pass; the next chunk hands that name to the pass
	 * it resumes or begins, and drops the option. A finished pass's resume
	 * points become the next pass's start. Falsify: keep the name in the
	 * pass's own option (the whole pass is written on every large file);
	 * leave the option behind (the name is handed on twice); drop
	 * resume_next with the pass (every pass starts at the top).
	 */
	public function aDyingChunkLeavesItsCheckpointAndResumePointsCarryOver(): bool
	{
		$config = new Config();
		$scan = new class($config) extends Scan
		{
			/** @var list<array<string, mixed>> the resume points each new pass was started with */
			public array $started = [];
			
			public bool $dies = true;
			
			/** @var list<mixed> the name each chunk was handed */
			public array $handed = [];
			
			public bool $clears = false;
			
			public function start(
				string $mode,
				array $resume = [],
			): array
			{
				$this->started[] = $resume;
				
				return ['mode' => $mode, 'done' => false];
			}
			
			public function advance(
				array $state,
				int $budgetMs,
			): array
			{
				$this->handed[] = $state['judging'] ?? null;
				
				if($this->dies || $this->clears)
				{
					($this->checkpoint)(['area' => 'themes', 'path' => '/site/boom.php', 'size' => 300000]);
				}
				
				if($this->dies)
				{
					throw new RuntimeException('died judging');
				}
				
				if($this->clears)
				{
					($this->checkpoint)(null);
				}
				
				return ['done' => true, 'resume_next' => ['cache' => 'pages/p08']] + $state;
			}
			
			public function report(
				array $state,
				string $client,
			): array
			{
				return ['v' => 1];
			}
		};
		$runner = new class($config, $scan) extends PluginScanRunner
		{
			public function once(): string
			{
				return $this->run('manual', 1000);
			}
		};
		
		try
		{
			$runner->once();
		}
		catch(RuntimeException)
		{
			// the chunk died after its checkpoint
		}
		
		$left = $GLOBALS['wp']['options'][PluginScanRunner::JUDGING] ?? null;
		$pass = $GLOBALS['wp']['options'][PluginScanRunner::OPTION]['state'] ?? null;
		$scan->dies = false;
		$finished = $runner->once();
		$taken = array_key_exists(PluginScanRunner::JUDGING, $GLOBALS['wp']['options']) === false;
		$scan->clears = true;
		$runner->once();
		$cleared = array_key_exists(PluginScanRunner::JUDGING, $GLOBALS['wp']['options']) === false;
		
		return $left === ['area' => 'themes', 'path' => '/site/boom.php', 'size' => 300000]
			&& $pass === null
			&& $finished === 'done'
			&& $taken
			&& $cleared
			&& $scan->handed === [null, $left, null]
			&& $scan->started === [[], [], ['cache' => 'pages/p08']];
	}
	
	/**
	 * RULE: Continue only carries a pass in progress on: a Continue post that
	 * finds none — a background chunk finished the pass in the moment before
	 * the page sent itself — starts nothing and shows the pass that ended
	 * (`done`; nothing where none ever ended); Scan now starts a pass, and a
	 * Continue with a pass in progress advances it; the lock is given back
	 * every time, and a lock another request holds is `busy` for either.
	 * Falsify: let Continue start a pass as Scan now does — one press runs
	 * two full passes.
	 */
	public function aContinueWithNoPassInProgressStartsNothing(): bool
	{
		$config = new Config();
		$scan = new class($config) extends Scan
		{
			public int $started = 0;
			
			public int $advanced = 0;
			
			public function start(
				string $mode,
				array $resume = [],
			): array
			{
				$this->started++;
				
				return ['mode' => $mode, 'done' => false];
			}
			
			public function advance(
				array $state,
				int $budgetMs,
			): array
			{
				$this->advanced++;
				
				return $state;
			}
		};
		$runner = new class($config, $scan) extends PluginScanRunner
		{
			public function press(
				bool $continuing,
			): string
			{
				return $this->round($continuing);
			}
		};
		$GLOBALS['wp']['options'][PluginScanRunner::OPTION] = ['state' => null, 'last' => ['finished' => time() - 5, 'sent' => 202, 'report' => []]];
		$ended = [$runner->press(true), $scan->started, $scan->advanced];
		$GLOBALS['wp']['options'][PluginScanRunner::OPTION] = ['state' => null];
		$never = [$runner->press(true), $scan->started, $scan->advanced];
		$pressed = [$runner->press(false), $scan->started, $scan->advanced];
		$continued = [$runner->press(true), $scan->started, $scan->advanced];
		$free = array_key_exists(PluginScanRunner::LOCK, $GLOBALS['wp']['options']) === false;
		$GLOBALS['wp']['options'][PluginScanRunner::LOCK] = time();
		$busy = [$runner->press(true), $runner->press(false), $scan->started, $scan->advanced];
		
		return $ended === ['done', 0, 0] && $never === ['', 0, 0] && $pressed === ['running', 1, 1] && $continued === ['running', 1, 2] && $free
			&& $busy === ['busy', 'busy', 1, 2];
	}
	
	/**
	 * RULE: of two presses of Scan now in the same instant one takes the
	 * lock: where the row is missing when read and another request inserts
	 * it before this one does, or a stale row is taken over by another
	 * first, this one holds nothing; a free lock, and a stale one no one
	 * else took, are taken, the row dated now, and what WordPress cached of
	 * the option forgotten. Against $wpdb, whose options table answers as
	 * MySQL's does: an INSERT IGNORE of a name that is there changes no row.
	 * Falsify: take the lock with add_option() — it inserts with ON
	 * DUPLICATE KEY UPDATE, and both presses hold it; take a stale one over
	 * without comparing the time read — both hold it.
	 */
	public function twoPressesAtOnceTakeTheLockOnce(): bool
	{
		$database = new class
		{
			public string $options = 'wp_options';
			
			/** @var array<string, string> option_name => option_value */
			public array $rows = [];
			
			/** run once before the next write: another request at work meanwhile */
			public ?Closure $meanwhile = null;
			
			public function prepare(
				string $query,
				string ...$values,
			): string
			{
				return vsprintf(str_replace('%s', "'%s'", $query), array_map(addslashes(...), $values));
			}
			
			public function get_var(
				string $query,
			): ?string
			{
				return preg_match("~^SELECT option_value FROM wp_options WHERE option_name = '([^']*)'$~D", $query, $name) === 1
					? $this->rows[$name[1]] ?? null
					: null;
			}
			
			public function query(
				string $query,
			): int|false
			{
				if($this->meanwhile !== null)
				{
					$meanwhile = $this->meanwhile;
					$this->meanwhile = null;
					$meanwhile();
				}
				// the unique name: a plain INSERT of a name that is there fails, an INSERT IGNORE changes nothing
				if(preg_match("~^INSERT (IGNORE )?INTO wp_options \(option_name, option_value, autoload\) VALUES \('([^']*)', '([^']*)', '[a-z]+'\)$~D", $query, $insert) === 1)
				{
					if(array_key_exists($insert[2], $this->rows))
					{
						return $insert[1] === '' ? false : 0;
					}
					$this->rows[$insert[2]] = $insert[3];
					
					return 1;
				}
				if(preg_match("~^UPDATE wp_options SET option_value = '([^']*)' WHERE option_name = '([^']*)'(?: AND option_value = '([^']*)')?$~D", $query, $update) === 1)
				{
					if(array_key_exists($update[2], $this->rows) === false || (isset($update[3]) && $this->rows[$update[2]] !== $update[3]))
					{
						return 0;
					}
					$this->rows[$update[2]] = $update[1];
					
					return 1;
				}
				
				return false;
			}
		};
		$GLOBALS['wpdb'] = $database;
		try
		{
			$runner = $this->runner();
			$now = time();
			$free = [$runner->take(), $database->rows[PluginScanRunner::LOCK] ?? null];
			$held = $runner->take();
			// another press inserts the row between this one's read and its insert
			$database->rows = [];
			$database->meanwhile = static function() use ($database, $now): void
			{
				$database->rows[PluginScanRunner::LOCK] = (string)$now;
			};
			$racedFree = $runner->take();
			// a stale lock, taken over by another press between this one's read and its update
			$database->rows = [PluginScanRunner::LOCK => (string)($now - 91)];
			$database->meanwhile = static function() use ($database, $now): void
			{
				$database->rows[PluginScanRunner::LOCK] = (string)$now;
			};
			$racedStale = $runner->take();
			$database->rows = [PluginScanRunner::LOCK => (string)($now - 91)];
			$stale = [$runner->take(), (int)($database->rows[PluginScanRunner::LOCK] ?? 0) >= $now];
		}
		finally
		{
			unset($GLOBALS['wpdb']);
		}
		
		return $free[0] === true && (int)$free[1] >= $now && $held === false && $racedFree === false && $racedStale === false
			&& $stale === [true, true]
			&& in_array([PluginScanRunner::LOCK, 'options'], $GLOBALS['wp']['cache_deleted'] ?? [], true)
			&& array_key_exists(PluginScanRunner::LOCK, $GLOBALS['wp']['options']) === false;
	}
	
	/**
	 * A runner whose lock the test takes directly
	 *
	 * @return PluginScanRunner&object{take: callable}
	 */
	protected function runner(): PluginScanRunner
	{
		$config = new Config();
		
		return new class($config, new Scan($config)) extends PluginScanRunner
		{
			public function take(): bool
			{
				return $this->lock();
			}
		};
	}
}

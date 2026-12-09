<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Sender;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;

use function apcu_enabled;
use function array_diff;
use function fclose;
use function function_exists;
use function getenv;
use function in_array;
use function is_array;
use function is_dir;
use function is_resource;
use function json_decode;
use function json_encode;
use function mkdir;
use function proc_close;
use function proc_open;
use function rmdir;
use function scandir;
use function stream_get_contents;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;

use const DIRECTORY_SEPARATOR;
use const PHP_BINARY;

/**
 * A request the kernel holds, through WordPress's adapter
 * (Adapter::armFor(), heldBy(), refuseHeld()): refused only on codesafe's
 * signed word and before the site runs, at each place the adapter settles
 * a caller; never at the shutdown, where the request has run. Each request
 * is a process of tests/files/hold-stage.file.php, since a refusal ends
 * it. Tests\Shield\KernelHold in the console's repository holds the
 * kernel's part.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class ShieldHold extends Test
{
	/**
	 * RULE: where the ruleset's hold is on, a held request of no one is
	 * refused with 403 before the site's code runs when codesafe's signed
	 * answer refuses it, and is not watched; a pass and a failed answer let
	 * the site run, watched. Falsify: watch first and refuse after — the
	 * refused request's shutdown reports what the site never did.
	 */
	public function aHeldRequestIsRefusedBeforeTheSiteRunsOnlyOnCodesafesWord(): bool
	{
		$refused = $this->stage('judge', ['hold' => true]);
		$passed = $this->stage('judge', ['hold' => true], 'pass');
		$failed = $this->stage('judge', ['hold' => true], 'refuse', 500);
		
		return $refused === self::answer(1, 'refused', false, false, '403')
			&& $passed === self::answer(1, 'passed')
			&& $failed === self::answer(1, 'failed');
	}
	
	/**
	 * RULE: with the hold off the request is reported as one the Shield
	 * would hold, nobody is asked and the site runs. Falsify: ask whenever
	 * a request is held — every site waits on codesafe before the owner
	 * turned the hold on.
	 */
	public function withTheHoldOffNobodyIsAskedAndTheSiteRuns(): bool
	{
		$off = $this->stage('judge', []);
		
		return $off === self::answer(0, 'would');
	}
	
	/**
	 * RULE: a request an earlier layer judged is held where the adapter
	 * counts it, and its refusal ends the request there too. Falsify:
	 * refuse inside the count's own try — what ends the request is caught
	 * as a lost count wherever ending it throws.
	 */
	public function aRequestOnlyCountedIsHeldToo(): bool
	{
		$refused = $this->stage('tally', ['hold' => true]);
		$passed = $this->stage('tally', ['hold' => true], 'pass');
		
		return $refused === self::answer(1, 'refused', false, false, '403')
			&& $passed === self::answer(1, 'passed');
	}
	
	/**
	 * RULE: a request settled at the shutdown has run: codesafe is not
	 * asked and nothing is refused; it is reported as one the Shield would
	 * hold. Falsify: ask at the shutdown — the visitor waits for an answer
	 * that can no longer stop anything.
	 */
	public function atTheShutdownNobodyIsAsked(): bool
	{
		$late = $this->stage('shutdown', ['hold' => true]);
		
		return $late === self::answer(0, 'would');
	}
	
	/**
	 * RULE: the Sender takes the kind `shield_hold` under the Shield's
	 * switch, at most 6 a minute. Falsify: leave the kind out — every
	 * report of a held request is dropped at the Sender.
	 */
	public function theSenderTakesTheKind(): bool
	{
		$budget = Sender::SECURITY_BUDGETS['shield_hold'] ?? null;
		
		return in_array('shield_hold', Sender::SECURITY_KINDS, true) && $budget === 6;
	}
	
	/**
	 * What the stage prints for a request the kernel reported once, in
	 * $state: how often codesafe was asked, whether the site's code ran,
	 * whether the request is watched, and the status a refusal ended it with
	 */
	protected static function answer(
		int $asked,
		string $state,
		bool $ran = true,
		bool $watched = true,
		string $refused = '',
	): array
	{
		return [
			'asked' => $asked,
			'states' => [$state],
			'kinds' => ['shield_hold'],
			'ran' => $ran,
			'watched' => $watched,
			'refused' => $refused,
		];
	}
	
	/**
	 * One request through the stage: where the adapter settles it
	 * ($entry), under the ruleset's $limits, codesafe answering $verdict
	 * with $status
	 *
	 * @return array{asked: int, states: list<string>, kinds: list<string>, ran: bool, watched: bool, refused: string}
	 */
	protected function stage(
		string $entry,
		array $limits,
		string $verdict = 'refuse',
		int $status = 200,
	): array
	{
		if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
		{
			throw new SkipException('The hold counts in APCu.');
		}
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'hold-stage.file.php';
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-hold-stage-' . uniqid();
		mkdir($dir, 0700, true);
		$given = ['dir' => $dir, 'entry' => $entry, 'limits' => $limits, 'verdict' => $verdict, 'status' => $status];
		$environment = ['OVOS_HOLD_STAGE' => (string)json_encode($given)];
		// Windows' own libraries need it in any process
		if(getenv('SYSTEMROOT') !== false)
		{
			$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
		}
		$command = [PHP_BINARY, '-d', 'opcache.enable_cli=0', '-d', 'apc.enable_cli=1', $file];
		$output = '';
		$process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $dir, $environment);
		if(is_resource($process))
		{
			$output = (string)stream_get_contents($pipes[1]);
			fclose($pipes[1]);
			fclose($pipes[2]);
			proc_close($process);
		}
		foreach(array_diff((array)scandir($dir), ['.', '..']) as $name)
		{
			unlink($dir . DIRECTORY_SEPARATOR . $name);
		}
		if(is_dir($dir))
		{
			rmdir($dir);
		}
		$answer = json_decode($output, true);
		
		return is_array($answer) ? $answer : [];
	}
}

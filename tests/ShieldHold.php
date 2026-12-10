<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Redactor;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Hold;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;
use ReflectionClassConstant;

use function apcu_enabled;
use function array_diff;
use function array_filter;
use function array_unique;
use function class_exists;
use function dechex;
use function dirname;
use function explode;
use function fclose;
use function function_exists;
use function getenv;
use function implode;
use function in_array;
use function is_array;
use function is_dir;
use function is_file;
use function is_resource;
use function json_decode;
use function json_encode;
use function mkdir;
use function ord;
use function preg_match_all;
use function proc_close;
use function proc_open;
use function rawurlencode;
use function rmdir;
use function rtrim;
use function scandir;
use function str_contains;
use function stream_get_contents;
use function strlen;
use function substr;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;

use const DIRECTORY_SEPARATOR;
use const PHP_BINARY;
use const PHP_OS_FAMILY;

// Hold stands in the kernel's file: loading Kernel brings it
class_exists(Kernel::class);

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
	/** a JWT, a UUID, a hash and a generated key, as a path carries them */
	protected const array TOKENS = [
		'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk',
		'3f2504e0-4f89-11d3-9a0c-0305e82c3301',
		'9a7da2719ac2b3c12f911ef821fcfcbfc317914b',
		'NCK4HYFTDw11vpCJTGU1FRXmGvAXFcYd',
	];
	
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
	 * RULE: the hold's refusal names rule 0 in the Shield's header: no rule
	 * of the site's decided it. Read under php-cgi, the one SAPI here that
	 * keeps headers. Falsify: send no header — a refused visitor's page
	 * says nothing of the Shield.
	 */
	public function theRefusalNamesRuleZero(): bool
	{
		$dir = dirname(PHP_BINARY) . DIRECTORY_SEPARATOR;
		$cgi = is_file($dir . 'php-cgi.exe') ? $dir . 'php-cgi.exe' : $dir . 'php-cgi';
		if(is_file($cgi) === false)
		{
			throw new SkipException('No php-cgi beside ' . PHP_BINARY . '.');
		}
		$refused = $this->stage('judge', ['hold' => true], 'refuse', 200, $cgi);
		if(($refused['kinds'] ?? []) === [])
		{
			throw new SkipException('php-cgi runs without APCu here: nothing is armed.');
		}
		$passed = $this->stage('judge', ['hold' => true], 'pass', 200, $cgi);
		
		return $refused === self::answer(1, 'refused', false, false, '403') + ['rule' => '0']
			&& $passed === self::answer(1, 'passed') + ['rule' => null];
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
	 * with $status; through php-cgi where $cgi names one
	 *
	 * @return array{asked: int, states: list<string>, kinds: list<string>, ran: bool, watched: bool, refused: string}
	 */
	protected function stage(
		string $entry,
		array $limits,
		string $verdict = 'refuse',
		int $status = 200,
		?string $cgi = null,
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
		if($cgi !== null)
		{
			// php-cgi reads its script from the environment, and runs with the machine's ini for its APCu
			$environment+= [
				'GATEWAY_INTERFACE' => 'CGI/1.1',
				'SCRIPT_FILENAME' => $file,
				'REQUEST_METHOD' => 'GET',
				'REQUEST_URI' => '/x.php',
			];
			$command = [$cgi, '-d', 'cgi.force_redirect=0', '-d', 'opcache.enable=0'];
		}
		$output = '';
		// stdin from the null device: php-cgi takes an inherited pipe for a FastCGI server and answers nothing
		$null = ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'];
		$streams = [0 => $null, 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
		$process = proc_open($command, $streams, $pipes, $dir, $environment);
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
		// php-cgi prints its headers first
		$body = $cgi === null ? $output : (explode("\r\n\r\n", $output, 2)[1] ?? '');
		$answer = json_decode($body, true);
		
		return is_array($answer) ? $answer : [];
	}
	
	/**
	 * RULE: the question's URI keeps nothing the plugin's own report takes
	 * out of a URL (Redactor::scrubUrl() over rawUrl(), identities kept):
	 * under every name the Redactor's lists hold, in each place a URL
	 * carries a named secret (secretShapes()), and for a token in the
	 * path. The names are read from the Redactor's own constants, so a
	 * name added there is asked of the question here. Falsify: add a name
	 * to SECRET_NAMES alone — its value leaves the site in the question.
	 */
	public function theQuestionKeepsNothingThePluginsReportTakesOutOfAUrl(): bool
	{
		$secretNames = new ReflectionClassConstant(Redactor::class, 'SECRET_NAMES');
		$rule = $secretNames->getValue() . ' ' . implode(' ', Redactor::QUERY_NAMES);
		preg_match_all('~[A-Za-z0-9]{2,}~', $rule, $found);
		$words = $found[0];
		// each word of the rule, and each with the next: `api` and `key` make `apikey`, `api_key` and `api-key`;
		// each without a last `s` too, as `codes?` names `code`
		$names = $words;
		foreach($words as $at => $word)
		{
			foreach(['', '_', '-'] as $glue)
			{
				$names[] = $word . $glue . ($words[$at + 1] ?? '');
			}
		}
		foreach($names as $name)
		{
			$names[] = rtrim($name, 's');
		}
		$names = array_filter($names, static fn(string $name): bool => strlen($name) > 1);
		$names = array_unique($names);
		$secret = 'm4815162342q';
		$cases = [];
		foreach($names as $name)
		{
			foreach(self::secretShapes($name, $secret) as $uri)
			{
				$cases[] = [$uri, $secret];
			}
		}
		foreach(self::TOKENS as $token)
		{
			foreach(['/x/' . $token . '/y', '/x/' . $token, '/x/' . $token . '?a=1', '/x/' . $token . '#top'] as $uri)
			{
				$cases[] = [$uri, $token];
			}
		}
		$taken = 0;
		$kept = [];
		foreach($cases as [$uri, $hidden])
		{
			$report = Redactor::scrubUrl(Redactor::rawUrl($uri), identities: false);
			if(str_contains($report, $hidden))
			{
				continue;
			}
			$taken++;
			if(str_contains(Hold::reduced($uri), $hidden))
			{
				$kept[] = $uri;
			}
		}
		
		return $kept === []
			&& $taken > 900
			&& in_array('token', $names, true)
			&& in_array('api_key', $names, true);
	}
	
	/**
	 * Where a URL carries a secret under a name: as a parameter, behind a
	 * `#`, a second `?` or an `&` in the path, with a line end or an escape
	 * in the name, in a URL, a path or a pair inside a value or a name, as
	 * a path's segment, also behind a `#` or an `&`
	 *
	 * @return list<string>
	 */
	protected static function secretShapes(
		string $name,
		string $secret,
	): array
	{
		$escaped = '%' . dechex(ord($name[0])) . substr($name, 1);
		
		return [
			'/?' . $name . '=' . $secret,
			'/?a=1&' . $name . '=' . $secret . '&b=2',
			'/x#' . $name . '=' . $secret,
			'/?a#' . $name . '=' . $secret,
			'/?a?' . $name . '=' . $secret,
			'/x&' . $name . '=' . $secret . '/z?b=2',
			'/?' . $name . '%0A=' . $secret,
			'/?' . $escaped . '=' . $secret,
			'/?next=' . rawurlencode('https://x.example/?' . $name . '=' . $secret),
			'/?next=' . rawurlencode('/x/' . $name . '/' . $secret),
			'/x/' . $name . '/' . $secret . '/y',
			'/x#a/' . $name . '/' . $secret . '/y',
			'/x&a/' . $name . '/' . $secret . '/y',
			'/?' . rawurlencode($name . '=' . $secret) . '=1',
			'/?a=1&' . $name . '=' . $secret . '#x&b=2',
			'/x?next=' . rawurlencode($name . '=' . $secret),
		];
	}
}

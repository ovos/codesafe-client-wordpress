<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Test;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;

use function count;
use function file_get_contents;
use function in_array;
use function is_array;
use function ksort;
use function preg_match;
use function preg_match_all;
use function str_contains;
use function str_ends_with;
use function token_get_all;

use const DIRECTORY_SEPARATOR;
use const T_COMMENT;
use const T_STRING;
use const T_WHITESPACE;

/**
 * Every request the plugin sends to codesafe names its key twice: as
 * X-Codesafe-Key, which every instance since the rename (2026-09-24) reads,
 * and as X-Console-Key, which an instance from before it reads alone. A
 * site cannot know which one it reports to, so no sender may drop either
 * name until every instance has been upgraded.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class KeyHeader extends Test
{
	protected const string SOURCE = __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src';
	
	/**
	 * RULE: every X-Console-Key under src/ comes right after an
	 * X-Codesafe-Key in the same form, on its line or the one above.
	 * Falsify: delete one X-Codesafe-Key line from src/Sender.php.
	 */
	public function everyKeyHeaderIsSentUnderBothNames(): bool
	{
		$sites = 0;
		$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(self::SOURCE, RecursiveDirectoryIterator::SKIP_DOTS));
		foreach($files as $file)
		{
			if(str_ends_with($file->getFilename(), '.php') === false)
			{
				continue;
			}
			$code = (string)file_get_contents($file->getPathname());
			$old = preg_match_all("/'X-Console-Key(?:' =>|: ')/", $code);
			$paired = preg_match_all("/'X-Codesafe-Key(' =>|: ')[^\\n]*\\n?\\s*'X-Console-Key\\1/", $code);
			if($old !== $paired)
			{
				return false;
			}
			$sites += $old;
		}
		
		// Sender (five: the batch, the test error, the release, the hello, the word to a console left), Rollup, Inventory (two: curl and
		// WordPress's HTTP API), ScanRunner, Code, Flagged and the Shield kernel (two: the pull and a held request's question)
		return $sites === 13;
	}
	
	/**
	 * RULE: no send to codesafe follows a redirect: each call of WordPress's
	 * HTTP API under src/ passes `'redirection' => 0` — the key rides its
	 * headers, and WordPress's default of five redirects sends them on to
	 * whatever a Location names — but for the ones to wordpress.org and
	 * GitHub, which carry no key; and no curl call is told to follow one.
	 * Each call site by file and order. Falsify: drop the argument from one
	 * of the Sender's five posts.
	 */
	public function noSendWithTheKeyFollowsARedirect(): bool
	{
		$sites = [];
		$follows = 0;
		$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(self::SOURCE, RecursiveDirectoryIterator::SKIP_DOTS));
		foreach($files as $file)
		{
			if(str_ends_with($file->getFilename(), '.php') === false)
			{
				continue;
			}
			$code = (string)file_get_contents($file->getPathname());
			$follows += preg_match_all('~CURLOPT_FOLLOWLOCATION\s*=>~', $code);
			$tokens = token_get_all($code);
			$calls = 0;
			foreach($tokens as $at => $token)
			{
				if(is_array($token) === false || $token[0] !== T_STRING || preg_match('~^wp_remote_(get|post|head|request)$~D', $token[1]) !== 1
					|| ($tokens[$at + 1] ?? null) !== '(')
				{
					continue;
				}
				// the call's arguments to its closing parenthesis, a string with one inside a token of its own
				$depth = 0;
				$arguments = '';
				for($next = $at + 1; $next < count($tokens); $next++)
				{
					$part = $tokens[$next];
					$depth += match($part)
					{
						'(' => 1,
						')' => -1,
						default => 0,
					};
					if(is_array($part) && in_array($part[0], [T_WHITESPACE, T_COMMENT], true))
					{
						continue;
					}
					$arguments .= is_array($part) ? $part[1] : $part;
					if($depth === 0)
					{
						break;
					}
				}
				$calls++;
				$sites[$file->getFilename() . ':' . $calls] = str_contains($arguments, "'redirection'=>0,");
			}
		}
		ksort($sites);
		
		// Checksums asks wordpress.org, and the Updater GitHub, whose release assets are served through a redirect
		// Adapter's second asks the site's own address for the Shield's store: no key, and no redirect followed either
		// Secrets asks the site's own address for a file the scan found: no key, and no redirect followed either
		return $follows === 0 && $sites === ['Adapter.php:1' => true, 'Adapter.php:2' => true, 'Checksums.php:1' => false, 'Code.php:1' => true, 'Connect.php:1' => true, 'Flagged.php:1' => true,
			'Inventory.php:1' => true, 'ScanRunner.php:1' => true, 'Secrets.php:1' => true, 'Sender.php:1' => true, 'Sender.php:2' => true, 'Sender.php:3' => true, 'Sender.php:4' => true, 'Sender.php:5' => true,
			'Updater.php:1' => false, 'Updater.php:2' => false];
	}
}

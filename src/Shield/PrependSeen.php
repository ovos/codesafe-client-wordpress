<?php
declare(strict_types=1);

namespace Ovos\Codesafe\Shield;

use stdClass;
use Throwable;

use function clearstatcache;
use function count;
use function fflush;
use function fseek;
use function fstat;
use function ftruncate;
use function function_exists;
use function fwrite;
use function is_array;
use function is_int;
use function is_string;
use function json_decode;
use function json_encode;
use function lstat;
use function max;
use function md5_file;
use function preg_match;
use function stat;
use function str_pad;
use function str_starts_with;
use function stream_get_contents;
use function strlen;
use function substr;
use function time;

use const DIRECTORY_SEPARATOR;
use const JSON_HEX_TAG;
use const JSON_INVALID_UTF8_SUBSTITUTE;
use const LOCK_EX;
use const LOCK_NB;
use const LOCK_UN;
use const PHP_INT_MAX;
use const PHP_INT_MIN;
use const PHP_SAPI;
use const SEEK_END;
use const SORT_STRING;

// a part of another version than the Prepend.php loaded (an update in flight) stays undeclared, and Prepend::inPart()
// throws; declared inside the check, so PHP never links it to a Prepend whose methods it does not match
if(Prepend::PARTS === 'a8c570306edf')
{
	/**
	 * Prepend's half of the executed-file watch that writes: a file nobody shipped recorded in the seen list, the
	 * plugin's half that takes the judged paths out of it, and the known set the plugin exports. Loaded by
	 * Prepend::inPart() the first time one is needed: a quiet request compiles none of it
	 */
	class PrependSeen extends Prepend
	{
		/**
		 * The plugin's half: the known set, written whole
		 *
		 * @param array<string, string> $known path → core|learnt
		 */
		public static function writeKnown(
			string $dir,
			string $core,
			string $plugin,
			array $known,
		): bool
		{
			return self::write($dir . DIRECTORY_SEPARATOR . self::ENTRIES, [
				'core' => $core,
				'plugin' => $plugin,
				'known' => $known === [] ? new stdClass : $known,
				'written_at' => time(),
			]);
		}
		
		/**
		 * The plugin's half, after a judge: the judged paths leave the queue,
		 * whatever arrived meanwhile stays; the dropped count starts over
		 *
		 * @param list<string> $judged
		 */
		public static function forget(
			string $dir,
			array $judged,
		): void
		{
			self::seenLocked($dir, static fn(): bool => self::seenChanged($dir, static function(array $seen) use ($judged): array
			{
				foreach($judged as $relative)
				{
					unset($seen['paths'][$relative]);
				}
				$seen['dropped'] = 0;
				
				return $seen;
			}));
		}
		
		/**
		 * One executed stranger onto the queue: a path seen before counts one
		 * more hit and takes this request's facts; a new one is measured as it
		 * is right now, before whatever it does. $refused counts the hit as one
		 * a guard kept from running
		 *
		 * @param array<string, mixed> $server
		 * @return ?array<string, mixed> the facts it stored (contextOf()), null when the queue was full
		 */
		protected static function record(
			string $dir,
			string $relative,
			string $file,
			array $server,
			int $now,
			string $ip = '',
			bool $refused = false,
		): ?array
		{
			$context = self::contextOf($server, null, $ip);
			
			return self::seenLocked($dir, static fn(): ?array => self::recorded($dir, $relative, $file, $context, $now, $refused));
		}
		
		/**
		 * $work under the seen list's lock (SEEN_LOCK): waited for SEEN_WAIT_MS
		 * once a request, asked once after; past the wait, or on a store that
		 * cannot lock, run without it
		 *
		 * @template T
		 * @param callable(): T $work
		 * @return ?T
		 */
		protected static function seenLocked(
			string $dir,
			callable $work,
		): mixed
		{
			$wait = self::$seenWaited ? 0 : self::SEEN_WAIT_MS;
			$done = false;
			$answer = self::lockedQueue($dir, static function() use ($work, &$done): mixed
			{
				$done = true;
				
				return $work();
			}, $wait, self::SEEN_LOCK);
			if($done)
			{
				return $answer;
			}
			self::$seenWaited = true;
			
			return $work();
		}
		
		/**
		 * record()'s read, count and write of the seen list (seenChanged()): a
		 * hit past SEEN_MAX counts in the dropped count alone
		 *
		 * @param array<string, mixed> $context
		 * @return ?array<string, mixed>
		 */
		protected static function recorded(
			string $dir,
			string $relative,
			string $file,
			array $context,
			int $now,
			bool $refused,
		): ?array
		{
			$listed = false;
			self::seenChanged($dir, static function(array $seen) use ($relative, $file, $context, $now, $refused, &$listed): array
			{
				if(isset($seen['paths'][$relative]))
				{
					$seen['paths'][$relative]['n'] = (int)($seen['paths'][$relative]['n'] ?? 0) + 1;
					$seen['paths'][$relative]['refused'] = (int)($seen['paths'][$relative]['refused'] ?? 0) + ($refused ? 1 : 0);
					$seen['paths'][$relative]['last'] = $now;
					$seen['paths'][$relative]['context'] = $context;
					$listed = true;
					
					return $seen;
				}
				if(count($seen['paths']) >= self::SEEN_MAX)
				{
					$seen['dropped']++;
					
					return $seen;
				}
				$stat = @stat($file);
				$md5 = @md5_file($file);
				$seen['paths'][$relative] = [
					'n' => 1,
					'refused' => $refused ? 1 : 0,
					'first' => $now,
					'last' => $now,
					'size' => is_array($stat) ? (int)$stat['size'] : null,
					'mtime' => is_array($stat) ? (int)$stat['mtime'] : null,
					'md5' => is_string($md5) ? $md5 : '',
					'context' => $context,
				];
				$listed = true;
				
				return $seen;
			});
			
			return $listed ? $context : null;
		}
		
		/**
		 * The seen list changed by $change in place, under the caller's lock
		 * (seenLocked()): opened, made where it is not there, read, and handed
		 * to $change, which answers the list as it is to be, or null to leave
		 * it. Where only the dropped count moved and the file starts with
		 * SEEN_HEAD, those SEEN_COUNTER bytes alone are overwritten; any other
		 * change writes the whole body (seenBody()) over the file and cuts it to
		 * its length. A write cut short (a full disk) puts the bytes that were
		 * there back, which took no new room, so the list stays as it was.
		 * Never by temp and rename: rename() and unlink() empty PHP's realpath
		 * cache, and a hit on a stranger is a visitor's request.
		 * A list unchanged is not written, unless the file is new, damaged or
		 * of an earlier build (no SEEN_HEAD): then it is written whole once.
		 * A link, anything but a regular file, one past STORE_READ_MAX, or bytes
		 * that are no seen list (neither the GUARD nor JSON) are left as they
		 * are. Whether the file holds $change's list. One look at the name, by
		 * lstat() under the seen lock, tells a link, anything but a regular file
		 * and the size to read; opened()'s is_link() reads it from PHP's stat
		 * cache. Never throws, unless $change does
		 *
		 * @param callable(array{paths: array<string, array>, dropped: int}): ?array{paths: array<string, array>, dropped: int} $change
		 */
		protected static function seenChanged(
			string $dir,
			callable $change,
		): bool
		{
			$path = $dir . DIRECTORY_SEPARATOR . self::SEEN;
			clearstatcache();
			$stat = function_exists('lstat') ? @lstat($path) : false;
			if(is_array($stat) && self::regular($stat, self::STORE_READ_MAX) === false)
			{
				return false;
			}
			$handle = self::opened($path, 'c+b');
			if($handle === false)
			{
				return false;
			}
			try
			{
				$raw = self::seenRaw($handle, is_array($stat) ? (int)$stat['size'] : null);
				if($raw === null)
				{
					return false;
				}
				$guarded = str_starts_with($raw, self::GUARD);
				$seen = self::seenOf(json_decode($guarded ? substr($raw, strlen(self::GUARD)) : $raw, true));
				$new = $change($seen);
				$head = self::GUARD . self::SEEN_HEAD;
				if($new === null || ($new === $seen && str_starts_with($raw, $head)))
				{
					return $new !== null;
				}
				$counter = str_pad((string)max(0, (int)$new['dropped']), self::SEEN_COUNTER);
				// a hit past the cap: the count's bytes in place, the records as they are
				$counted = $new['paths'] === $seen['paths'] && str_starts_with($raw, $head)
					&& preg_match('~^\d+ *,~', substr($raw, strlen($head), self::SEEN_COUNTER + 1)) === 1;
				$at = $counted ? strlen($head) : 0;
				$bytes = $counted ? $counter : self::seenBody($new['paths'], $counter);
				if($bytes === null || @fseek($handle, $at) !== 0)
				{
					return false;
				}
				// the new bytes over the old, then the rest cut: a reader meanwhile meets a file that does not decode and reads again
				if(@fwrite($handle, $bytes) === strlen($bytes) && ($counted || @ftruncate($handle, strlen($bytes))) && @fflush($handle))
				{
					return true;
				}
				// cut short: the old bytes back over what went in, the file at its old length
				@fseek($handle, 0);
				@fwrite($handle, $raw);
				@ftruncate($handle, strlen($raw));
				@fflush($handle);
				
				return false;
			}
			catch(Throwable)
			{
				return false;
			}
			finally
			{
				self::close($handle);
			}
		}
		
		/**
		 * What the seen list's open file holds: '' for a new one; null for a
		 * file that is no seen list of this plugin's (anything but a regular
		 * file, past STORE_READ_MAX, or bytes that are neither the GUARD nor
		 * JSON). A file behind the GUARD that does not decode is read again,
		 * READ_TRIES times a few ms apart — a writer without the lock may be in
		 * the middle of it — and then reads as an empty list. $known is the size
		 * an lstat() under the lock gave, read on the first try without asking
		 * the open file; null, and on every later try, fstat() tells it
		 *
		 * @param resource $handle
		 */
		protected static function seenRaw(
			mixed $handle,
			?int $known = null,
		): ?string
		{
			for($try = 1; $try <= self::READ_TRIES; $try++)
			{
				// the caller checked $known against the bound already
				$size = $try === 1 ? $known : null;
				if($size === null)
				{
					$stat = @fstat($handle);
					if(self::regular($stat, self::STORE_READ_MAX) === false)
					{
						return null;
					}
					$size = (int)$stat['size'];
				}
				// to that size: reading to the end would ask it once more; a file that grew meanwhile reads cut, and again
				$raw = $size === 0 ? '' : (string)@stream_get_contents($handle, $size, 0);
				$guarded = str_starts_with($raw, self::GUARD);
				if($raw === '' || is_array(json_decode($guarded ? substr($raw, strlen(self::GUARD)) : $raw, true)))
				{
					return $raw;
				}
				if($guarded === false && str_starts_with(self::GUARD, $raw) === false)
				{
					return null;
				}
				if($try < self::READ_TRIES && self::pause($try * 2000) === false)
				{
					break;
				}
			}
			
			// this plugin's file, damaged: written again from an empty list, as a missing one is
			return self::GUARD;
		}
		
		/**
		 * The seen list's whole file: the GUARD, SEEN_HEAD, the dropped count
		 * $counter (SEEN_COUNTER bytes), the records; null where they do not
		 * encode
		 *
		 * @param array<string, array> $paths
		 */
		protected static function seenBody(
			array $paths,
			string $counter,
		): ?string
		{
			$json = json_encode($paths === [] ? new stdClass : $paths, self::JSON_FLAGS);
			
			return is_string($json) ? self::GUARD . self::SEEN_HEAD . $counter . ',"paths":' . $json . '}' : null;
		}
		
		/**
		 * The status the request that ran a recorded file ended with, onto its
		 * record — only while the record still holds that request's context: a
		 * later hit's facts, or a record the judge took meanwhile, stay as they are.
		 * Never throws
		 */
		public static function recordStatus(
			string $dir,
			string $relative,
			array $context,
			int|false $status,
		): void
		{
			try
			{
				if(is_int($status) === false || $status < 100 || $status > 599)
				{
					return;
				}
				self::seenLocked($dir, static fn(): bool => self::seenChanged($dir, static function(array $seen) use ($relative, $context, $status): ?array
				{
					if(($seen['paths'][$relative]['context'] ?? null) !== $context)
					{
						return null;
					}
					$seen['paths'][$relative]['context']['status'] = $status;
					
					return $seen;
				}));
			}
			catch(Throwable)
			{
				// a recorder: the status is a detail, the record stands without it
			}
		}
	}
}

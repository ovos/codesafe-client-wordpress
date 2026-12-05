<?php
declare(strict_types=1);

namespace Ovos\Codesafe\Shield;

use Closure;
use Throwable;

use function basename;
use function bin2hex;
use function clearstatcache;
use function dirname;
use function fflush;
use function file_get_contents;
use function file_put_contents;
use function filemtime;
use function filesize;
use function flock;
use function fopen;
use function fsync;
use function ftruncate;
use function function_exists;
use function fwrite;
use function in_array;
use function ini_get;
use function is_array;
use function is_file;
use function is_string;
use function json_encode;
use function max;
use function microtime;
use function opcache_invalidate;
use function preg_match;
use function random_bytes;
use function realpath;
use function register_shutdown_function;
use function rtrim;
use function str_contains;
use function str_ends_with;
use function stream_get_meta_data;
use function strlen;
use function strtolower;
use function substr;
use function time;
use function trim;
use function unlink;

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
	 * Prepend's writes of whole store files: the consent when it changed, the must-use file and the stub when they
	 * must be written again, the store's repair after an update, temporary files left behind, and the lines the
	 * settings page shows. Loaded by Prepend::inPart() the first time one is needed: a quiet request compiles none
	 * of it
	 */
	class PrependFiles extends Prepend
	{
		/** @var array<string, array{string, string, ?Closure}> replacedAtEnd()'s path, text and gate, by file */
		protected static array $atEnd = [];
		
		/**
		 * writeConsent()'s work under the lock, the consent it wrote; null where
		 * it wrote none. The file is read again. Where it reads as before the
		 * lock ($read), the new file written for that read ($new) is renamed into
		 * place. Where another request changed it meanwhile, the consent $of
		 * answers for the new read is worked out and its file written again, here
		 * under the lock. A write that switches the early layers on is not made
		 * where $stale answers true, and the file stays as it was; $stale is
		 * asked only where the new file is written, so a store that cannot be
		 * written costs no query. A write that is allowed and then fails is a
		 * failed write (consentFailed())
		 *
		 * @param Closure(?array<string, mixed>): ?array<string, mixed> $of
		 * @param ?callable(): bool $stale
		 * @param ?array<string, mixed> $read the consent as read before the lock
		 * @param array<string, mixed> $wanted the consent wanted for that read
		 * @param ?array{temp: string, body: string} $new its new file, null where it could not be written or none was needed
		 * @return ?array<string, mixed>
		 */
		protected static function consentWritten(
			string $dir,
			Closure $of,
			?callable $stale,
			?array $read,
			array $wanted,
			?array $new,
		): ?array
		{
			$path = $dir . DIRECTORY_SEPARATOR . self::CONSENT;
			$current = self::consent($dir);
			$again = null;
			try
			{
				// another request wrote the file after the first read: what is wanted now, and its new file, worked out again
				if($current !== $read)
				{
					$given = $of($current);
					if($given === null)
					{
						return null;
					}
					$wanted = self::wantedConsent($dir, $given, $current);
					$new = $again = $current === $wanted ? null : self::tempWritten($path, $wanted + ['written_at' => time()]);
				}
				if($current === $wanted)
				{
					return null;
				}
				// a request that loaded its active plugins before WordPress saved a deactivation switches nothing on
				if($new !== null && $stale !== null && self::switchesOn($current, $wanted) && $stale() === true)
				{
					return null;
				}
				if($new === null || self::landed($new, $path) === false)
				{
					self::consentFailed($path, $current, $wanted);
					
					return null;
				}
			}
			finally
			{
				// a new file written here and not renamed into place goes, also where the question threw
				self::unlinked($again['temp'] ?? '');
			}
			
			return $wanted;
		}
		
		/**
		 * A consent write of $wanted over $current that could not be made: where
		 * it turns off a switch $current has on, the file is removed, else
		 * written in place with every switch off (a directory that refuses new
		 * files may still let its files be written), as plainly as the emptying
		 * it replaces, else emptied: the switch the owner turned off stops the
		 * early layers all the same, and a consent that reads, all off, costs
		 * each request one read
		 *
		 * @param ?array<string, mixed> $current
		 * @param array<string, mixed> $wanted
		 */
		protected static function consentFailed(
			string $path,
			?array $current,
			array $wanted,
		): void
		{
			if($current !== null && self::switchesOff($current, $wanted))
			{
				self::unlinked($path);
				if(is_file($path))
				{
					// the fields kept, so a store written again later keeps its ruleset's name; a reader that meets it half written reads
					// none, also off
					$off = json_encode(['detect' => false, 'enforce' => false, 'entries' => false, 'written_at' => time()] + $wanted, self::JSON_FLAGS);
					if(is_string($off) === false || @file_put_contents($path, self::GUARD . $off) === false)
					{
						@file_put_contents($path, '');
					}
				}
			}
		}
		
		/**
		 * $work under the consent's lock (CONSENT_LOCK), its answer: waited for
		 * $waitMs, a deactivation's own wait, else for what is left of this
		 * request's CONSENT_WAIT_MS, which every wait uses up; past the wait, or
		 * on a store that cannot lock, run without the lock
		 *
		 * @template T
		 * @param callable(): T $work
		 * @return T
		 */
		public static function consentLocked(
			string $dir,
			callable $work,
			?int $waitMs = null,
		): mixed
		{
			$started = microtime(true);
			$waited = null;
			$answer = self::lockedQueue($dir, static function() use ($work, $started, &$waited): mixed
			{
				$waited = (microtime(true) - $started) * 1000;
				
				return $work();
			}, $waitMs ?? (int)max(0, self::CONSENT_WAIT_MS - self::$consentWaitedMs), self::CONSENT_LOCK);
			// a wait that ended with the lock uses the budget up as one that ran out
			self::$consentWaitedMs+= $waited ?? (microtime(true) - $started) * 1000;
			
			return $waited !== null ? $answer : $work();
		}
		
		/**
		 * Whether $wanted turns off a switch $current has on: the kill constant
		 * set, or detection, blocking or the uploads guard switched off
		 *
		 * @param array<string, mixed> $current
		 * @param array<string, mixed> $wanted
		 */
		protected static function switchesOff(
			array $current,
			array $wanted,
		): bool
		{
			return ($wanted['kill'] === true && $current['kill'] !== true)
				|| ($wanted['detect'] === false && $current['detect'] === true)
				|| ($wanted['enforce'] === false && $current['enforce'] === true)
				|| ($wanted['uploads_guard'] === false && $current['uploads_guard'] === true);
		}
		
		/**
		 * Whether writing $wanted over $current switches the early layers on:
		 * there is no consent, or detection and the executed-file watch are both
		 * off, and $wanted has either on
		 *
		 * @param ?array<string, mixed> $current
		 * @param array<string, mixed> $wanted
		 */
		protected static function switchesOn(
			?array $current,
			array $wanted,
		): bool
		{
			return ($current === null || ($current['detect'] === false && $current['entries'] === false))
				&& ($wanted['detect'] === true || $wanted['entries'] === true);
		}
		
		/**
		 * After a rewrite of the consent: every ruleset file but the one it names,
		 * once that one is there (until then another may be all a layer has), and
		 * every temp file a writer left more than TEMP_AGE ago, removed. Never
		 * throws
		 */
		protected static function prune(
			string $dir,
			string $rules,
		): void
		{
			try
			{
				if(is_file($dir . DIRECTORY_SEPARATOR . $rules))
				{
					foreach(self::listed($dir . DIRECTORY_SEPARATOR . 'shield-*.json') as $path)
					{
						$name = basename($path);
						if($name !== $rules && preg_match(self::RULES_PATTERN, $name) === 1)
						{
							@unlink($path);
						}
					}
				}
				// the kernel's own files beside a ruleset: a pruned one's temp, failed pull and second copy, the kept one's temp,
				// once no writer can be at work; never the kept one's failed pull or second copy, which the kernel still reads
				foreach(self::listed($dir . DIRECTORY_SEPARATOR . 'shield-*.json.*') as $path)
				{
					$name = basename($path);
					if(preg_match(self::KERNEL_FILE_PATTERN, $name, $match) === 1 && ($match[1] !== $rules || in_array($match[2], ['failed', 'second'], true) === false)
						&& (int)@filemtime($path) < time() - self::TEMP_AGE)
					{
						self::unlinked($path);
					}
				}
				self::pruneTemps($dir);
			}
			catch(Throwable)
			{
				// the store keeps a stale file: no request depends on it
			}
		}
		
		/**
		 * Every data temp a writer left more than TEMP_AGE ago, removed: at a
		 * rewrite of the consent and at the plugin's shutdown tick once a pull
		 * interval. Only a temp of one of DATA_FILES: a store CODESAFE_STORE_DIR
		 * shares with other files keeps theirs. Never throws
		 */
		public static function pruneTemps(
			string $dir,
		): void
		{
			try
			{
				foreach(self::listed($dir . DIRECTORY_SEPARATOR . '*.tmp.php') as $path)
				{
					if(preg_match(self::TEMP_PATTERN, basename($path), $match) === 1 && in_array($match[1], self::DATA_FILES, true)
						&& (int)@filemtime($path) < time() - self::TEMP_AGE)
					{
						self::unlinked($path);
					}
				}
			}
			catch(Throwable)
			{
				// a stale temp runs no code: it waits for the next prune
			}
		}
		
		/**
		 * One of the store's files, written behind the GUARD; false when it could
		 * not be. Written whole to a temp file beside it (TEMP_PATTERN) and renamed
		 * over it, so a reader without a lock — every layer reading the consent —
		 * reads the old file or the new one, never a part. Where the rename keeps
		 * failing (Windows, while another process holds the file open) the file is
		 * written in place under LOCK_EX and the temp file removed: read() then
		 * reads a file caught mid-write again
		 */
		public static function write(
			string $path,
			mixed $data,
		): bool
		{
			$new = self::tempWritten($path, $data);
			
			return $new !== null && self::landed($new, $path);
		}
		
		/**
		 * $data as write() writes it, into a temp file beside $path
		 * (TEMP_PATTERN), written whole: its name and bytes; null where it could
		 * not be, and then no temp is left. The consent's temp is synced too
		 * (writeWhole())
		 *
		 * @return ?array{temp: string, body: string}
		 */
		protected static function tempWritten(
			string $path,
			mixed $data,
		): ?array
		{
			$json = json_encode($data, self::JSON_FLAGS);
			if(is_string($json) === false)
			{
				return null;
			}
			$body = self::GUARD . $json;
			$temp = self::tempName($path, '.tmp.php');
			// a temp that cannot be made or written whole leaves the target as it is: written in place it could be cut
			if($temp === '' || self::writeWhole($temp, $body, basename($path) === self::CONSENT) === false)
			{
				self::unlinked($temp);
				
				return null;
			}
			
			return ['temp' => $temp, 'body' => $body];
		}
		
		/**
		 * A temp tempWritten() wrote, renamed over $path: whether $path holds its
		 * bytes now. Where the rename keeps failing they are written in place
		 * (writeInPlace()), the temp removed first. Never throws
		 *
		 * @param array{temp: string, body: string} $new
		 */
		protected static function landed(
			array $new,
			string $path,
		): bool
		{
			for($try = 1; $try <= self::RENAME_TRIES; $try++)
			{
				if(self::moved($new['temp'], $path))
				{
					return true;
				}
				// without a pause one try alone: tries at once would meet the same open file
				if(self::pause($try * 1000) === false)
				{
					break;
				}
			}
			// the rename keeps failing (Windows, a reader holds the file): the room is there, so in place, the temp gone first
			self::unlinked($new['temp']);
			return self::writeInPlace($path, $new['body']);
		}
		
		/**
		 * $body into a new file at $path, whole: false when it could not be made,
		 * the bytes written or its size read back are not the body's, or, where
		 * $sync asks and the file is a plain one, fsync() answered false. A
		 * stream that is no plain file cannot be synced at all and is held to
		 * the size alone, as where fsync() is missing
		 */
		public static function writeWhole(
			string $path,
			string $body,
			bool $sync,
		): bool
		{
			try
			{
				$handle = @fopen($path, 'xb');
				if($handle === false)
				{
					return false;
				}
				try
				{
					$written = @fwrite($handle, $body);
					$flushed = @fflush($handle);
					$plain = (stream_get_meta_data($handle)['wrapper_type'] ?? '') === 'plainfile';
					$synced = $sync === false || $plain === false || function_exists('fsync') === false || @fsync($handle);
				}
				finally
				{
					self::close($handle);
				}
				clearstatcache(true, $path);
				
				return $written === strlen($body) && $flushed && $synced && @filesize($path) === strlen($body);
			}
			catch(Throwable)
			{
				return false;
			}
		}
		
		/**
		 * $body over the file at $path in place, under an exclusive lock asked
		 * without blocking, a few times a few ms apart; on a store that cannot
		 * lock at all (the lock fails with nobody holding it) without the lock.
		 * False when another holds the lock past the tries, or the write fails
		 */
		protected static function writeInPlace(
			string $path,
			string $body,
		): bool
		{
			try
			{
				$handle = self::opened($path, 'cb');
				if($handle === false)
				{
					return false;
				}
				try
				{
					$locked = false;
					for($try = 1; $try <= self::RENAME_TRIES; $try++)
					{
						$locked = function_exists('flock') && @flock($handle, LOCK_EX | LOCK_NB, $held);
						// held by nobody: this store cannot lock, and waiting would not change that
						if($locked || ($held ?? 0) !== 1 || self::pause($try * 1000) === false)
						{
							break;
						}
					}
					if($locked === false && ($held ?? 0) === 1)
					{
						return false;
					}
					$written = @ftruncate($handle, 0) && @fwrite($handle, $body) === strlen($body) && @fflush($handle);
					if($locked)
					{
						@flock($handle, LOCK_UN);
					}
					
					return $written;
				}
				finally
				{
					self::close($handle);
				}
			}
			catch(Throwable)
			{
				return false;
			}
		}
		
		/**
		 * The store as 1.0.2 and earlier left it, brought to this version's: each
		 * plain-JSON file rewritten behind the GUARD (the queue and the seen list
		 * carry reports not sent yet), the ruleset renamed to the name the consent
		 * draws, and the old files gone. $to is where the data lives now
		 * (CODESAFE_STORE_DIR), $from by default: a store the constant moved is
		 * carried over the same way, the stub alone staying behind. Run by the
		 * plugin AFTER it wrote the consent in $to; returns how many files moved
		 */
		public static function migrate(
			string $from,
			?string $to = null,
		): int
		{
			$to ??= $from;
			$moved = 0;
			$files = self::LEGACY_FILES;
			if($to !== $from)
			{
				$files += [self::CONSENT => self::CONSENT, self::QUEUE => self::QUEUE, self::ENTRIES => self::ENTRIES, self::SEEN => self::SEEN];
			}
			foreach($files as $old => $new)
			{
				$path = $from . DIRECTORY_SEPARATOR . $old;
				if(is_file($path) === false)
				{
					continue;
				}
				$data = self::read($path);
				$target = $to . DIRECTORY_SEPARATOR . $new;
				// the consent is the plugin's, written in $to on this request; the
				// others carry what has not been judged or sent yet
				if($new !== self::CONSENT && is_array($data) && is_file($target) === false)
				{
					self::write($target, $data);
				}
				@unlink($path);
				$moved++;
			}
			// each slot's records carried along as one record into the new store's slots, and its queue file marked
			$carried = false;
			foreach($to === $from ? [] : (self::parts($from) ?? []) as $path)
			{
				$entries = self::takenSlot($path, 0)['entries'];
				$json = $entries === [] ? false : json_encode($entries, self::JSON_FLAGS);
				$carried = (is_string($json) && self::appended($to, $json, PHP_INT_MAX)) || $carried;
				@unlink($path);
				$moved++;
			}
			if($carried)
			{
				self::mark($to);
			}
			$rules = self::rules($to);
			$old = self::listed($from . DIRECTORY_SEPARATOR . 'shield*.json');
			foreach($old as $path)
			{
				$name = basename($path);
				if($name !== self::RULES && preg_match(self::RULES_PATTERN, $name) !== 1)
				{
					continue;
				}
				if($path === $rules)
				{
					continue;
				}
				if($rules !== '' && is_file($rules) === false && self::moved($path, $rules))
				{
					$moved++;
					
					continue;
				}
				@unlink($path);
			}
			
			return $moved;
		}
		
		/**
		 * A file PHP runs (the stub, the must-use file, the uninstall's inert
		 * stub) replaced whole: $text into a temp beside it that is no `.php`
		 * (STUB_TEMP_PATTERN), checked whole and synced, then renamed over it.
		 * On any failure the old file stays and the temp goes: written in place a
		 * cut file would fail every request. $gate, where given, is handed the
		 * rename once the temp is written, and answers whether it ran: a write
		 * that must be allowed first asks only where it can be made at all. The
		 * temp goes also where $gate answers false or throws. Once renamed, the
		 * opcode cache's copy is dropped (invalidated()). A file PHP prepends to
		 * this request (prependedHere()) is held open until the request's scripts
		 * end, and Windows renames nothing over an open file: a failed rename is
		 * not tried again before then, but once more at the request's end
		 * (replacedAtEnd()). Never throws, unless $gate does
		 *
		 * @param ?Closure(Closure(): bool): bool $gate
		 */
		public static function replaceFile(
			string $path,
			string $text,
			?Closure $gate = null,
		): bool
		{
			$temp = self::tempName(dirname($path) . DIRECTORY_SEPARATOR . self::stemOf(basename($path)), '.tmp');
			if($temp === '' || self::writeWhole($temp, $text, true) === false)
			{
				self::unlinked($temp);
				
				return false;
			}
			$move = static function() use ($temp, $path, $text, $gate): bool
			{
				for($try = 1; $try <= self::RENAME_TRIES; $try++)
				{
					if(self::moved($temp, $path))
					{
						self::invalidated($path);
						
						return true;
					}
					// held open by this request's own PHP until its scripts end: no pause helps before then
					if(self::prependedHere($path))
					{
						self::replacedAtEnd($path, $text, $gate);
						
						break;
					}
					if(self::pause($try * 1000) === false)
					{
						break;
					}
				}
				self::unlinked($temp);
				
				return false;
			};
			if($gate === null)
			{
				return $move();
			}
			try
			{
				return $gate($move) === true;
			}
			finally
			{
				// a temp the gate kept from its place, or threw over, goes
				self::unlinked($temp);
			}
		}
		
		/**
		 * Whether $path is the file PHP prepends to this request
		 * (auto_prepend_file), by its spelling or its real path. Never throws
		 */
		protected static function prependedHere(
			string $path,
		): bool
		{
			try
			{
				$ini = trim((string)ini_get('auto_prepend_file'));
				if($ini === '')
				{
					return false;
				}
				if(self::spelled($ini) === self::spelled($path))
				{
					return true;
				}
				// a link or a junction on the way: each resolved
				$real = @realpath($ini);
				
				return $real !== false && self::spelled($real) === self::spelled((string)@realpath($path));
			}
			catch(Throwable)
			{
				return false;
			}
		}
		
		/**
		 * $text over $path by replaceFile() once more when the request ends: PHP
		 * closes the file it prepends before it runs the shutdown functions. One
		 * shutdown function per file, which writes the text asked for last, and
		 * only where the file does not hold it by then; a try that fails there
		 * asks for none again. Never throws
		 *
		 * @param ?Closure(Closure(): bool): bool $gate
		 */
		protected static function replacedAtEnd(
			string $path,
			string $text,
			?Closure $gate,
		): void
		{
			$key = self::spelled($path);
			$asked = isset(self::$atEnd[$key]);
			self::$atEnd[$key] = [$path, $text, $gate];
			if($asked)
			{
				return;
			}
			try
			{
				register_shutdown_function(static function() use ($key): void
				{
					[$path, $text, $gate] = self::$atEnd[$key];
					try
					{
						// another request may have written it meanwhile
						if((string)@file_get_contents($path) !== $text)
						{
							self::replaceFile($path, $text, $gate);
						}
					}
					catch(Throwable)
					{
						// the next request that writes it tries again
					}
				});
			}
			catch(Throwable)
			{
				// no shutdown function here: the next request that writes it tries again
			}
		}
		
		/**
		 * The opcode cache's copy of $path dropped, so the next request compiles
		 * the file now there: with opcache.validate_timestamps off PHP would run
		 * the old stub or must-use file until it restarts. Nothing where the
		 * opcode cache is off or its API restricted. Never throws
		 */
		protected static function invalidated(
			string $path,
		): void
		{
			try
			{
				if(function_exists('opcache_invalidate'))
				{
					@opcache_invalidate($path, true);
				}
			}
			catch(Throwable)
			{
				// the cached copy goes when PHP restarts
			}
		}
		
		/** a file's name without its `.php`: what its temp is named after, so the temp never reads as PHP */
		protected static function stemOf(
			string $name,
		): string
		{
			return str_ends_with(strtolower($name), '.php') ? substr($name, 0, -4) : $name;
		}
		
		/**
		 * The temps replaceFile() left in $dir (a request that died between the
		 * write and the rename) removed once older than TEMP_AGE; how many.
		 * Never throws
		 */
		public static function dropStubTemps(
			string $dir,
		): int
		{
			$dropped = 0;
			foreach(self::listed(rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . '*.tmp') as $path)
			{
				// only past TEMP_AGE: a younger one may be a writer's between its write and its rename
				if(preg_match(self::STUB_TEMP_PATTERN, basename($path), $match) === 1 && in_array($match[1], self::STUB_STEMS, true)
					&& (int)@filemtime($path) < time() - self::TEMP_AGE)
				{
					self::unlinked($path);
					$dropped++;
				}
			}
			
			return $dropped;
		}
		
		/** the mu-plugin taken away — only one this plugin wrote, never another file by that name */
		public static function removeMuPlugin(
			string $muDir,
		): bool
		{
			$path = rtrim($muDir, '/\\') . DIRECTORY_SEPARATOR . self::MU_PLUGIN;
			if(is_file($path) === false || str_contains((string)file_get_contents($path), self::MU_MARKER) === false)
			{
				return false;
			}
			
			return @unlink($path);
		}
		
		/** $path with 16 random hex and $suffix: a temp file beside it; '' where no random bytes can be had */
		protected static function tempName(
			string $path,
			string $suffix,
		): string
		{
			try
			{
				return $path . '.' . bin2hex(random_bytes(8)) . $suffix;
			}
			catch(Throwable)
			{
				return '';
			}
		}
		
		/** the two lines an operator pastes — the ini form and the .htaccess form — for the settings page */
		public static function lines(
			string $dir,
		): array
		{
			$stub = $dir . DIRECTORY_SEPARATOR . self::STUB;
			
			return [
				'ini' => 'auto_prepend_file = "' . $stub . '"',
				'htaccess' => 'php_value auto_prepend_file "' . $stub . '"',
			];
		}
	}
}

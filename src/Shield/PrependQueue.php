<?php
declare(strict_types=1);

namespace Ovos\Codesafe\Shield;

use Throwable;

use function apcu_add;
use function apcu_enabled;
use function apcu_inc;
use function array_filter;
use function array_is_list;
use function array_map;
use function array_shift;
use function array_values;
use function basename;
use function clearstatcache;
use function closedir;
use function count;
use function explode;
use function fflush;
use function fseek;
use function fstat;
use function ftruncate;
use function function_exists;
use function fwrite;
use function http_response_code;
use function implode;
use function in_array;
use function intdiv;
use function is_array;
use function is_file;
use function is_int;
use function is_scalar;
use function is_string;
use function json_decode;
use function json_encode;
use function lstat;
use function microtime;
use function opendir;
use function preg_match;
use function preg_replace;
use function preg_replace_callback;
use function random_int;
use function rawurldecode;
use function rawurlencode;
use function readdir;
use function realpath;
use function rtrim;
use function sort;
use function sprintf;
use function str_contains;
use function str_pad;
use function str_replace;
use function str_starts_with;
use function stream_get_contents;
use function strlen;
use function strpos;
use function strtolower;
use function strtoupper;
use function strtr;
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
	 * Prepend's report queue: a refusal's or an observe's report written to its slot, the drain's reading of the
	 * slots, the tidy, and the reports given up where the store cannot be written. Loaded by Prepend::inPart() the
	 * first time one is needed: a quiet request compiles none of it
	 */
	class PrependQueue extends Prepend
	{
		/**
		 * The route of each WordPress entry this layer names (routeOf()), by the
		 * script under the site root, in the words of the plugin's rollup
		 * (Rollup::routeFor()), restated: this layer references no other plugin
		 * class. Tests\Prepend holds them to the rollup's
		 */
		public const ROUTES = ['xmlrpc.php' => '/xmlrpc', 'wp-login.php' => '/login', 'wp-cron.php' => '/cron',
			'wp-admin/admin-ajax.php' => '/admin/ajax'];
		
		/** any other page of wp-admin's */
		public const ROUTE_ADMIN = '/admin';
		
		/** a request that matched nothing the site serves: its 404 */
		public const ROUTE_UNMATCHED = '__unmatched';
		
		/**
		 * A report, kept for the plugin's next request — the layer has no
		 * Sender: appended as a record to one of the queue's slots (appended()),
		 * with no wait for a lock, no read of what others queued and no file
		 * renamed or removed. A refusal's ($refusal) fills a slot up to
		 * SLOT_MAX, an observe's up to half, so a full queue gives the observes
		 * up first: codesafe's alarm reads the blocks, a request may queue
		 * several observes, and the hits keep the count of every one. Never
		 * throws
		 *
		 * @param array{0: string, 1: string, 2: array} $report
		 * @param array<string, int|string> $context the request's facts (contextOf())
		 */
		public static function queue(
			string $dir,
			array $report,
			array $context = [],
			bool $refusal = true,
		): void
		{
			try
			{
				self::enqueue($dir, [self::entryOf($report, $context)], $refusal);
			}
			catch(Throwable)
			{
				// the report is lost, never the request
			}
		}
		
		/**
		 * A refusal's reports queued in one write, each with the refused
		 * request's facts (contextOf()) and, as `userId`, the id of the user its
		 * login cookie signs in where the must-use stage proved it ($userId,
		 * judge()'s `user`), before refuse() sends it: whatever fails here costs
		 * the reports, never the refusal. Never throws
		 *
		 * @param list<array{0: string, 1: string, 2: array}> $reports
		 * @param array<string, mixed> $server
		 */
		public static function queueRefused(
			string $dir,
			array $reports,
			array $server,
			int $status,
			string $ip,
			?int $userId = null,
		): void
		{
			// a refusal that reports nothing (a rate rule past its window's first, a blocked address) costs no file at all
			if($reports === [])
			{
				return;
			}
			try
			{
				// by the script alone: this layer's own answer says nothing of what the site serves
				$context = self::routed($dir, self::contextOf($server, $status, $ip), $server, null);
				// the id alone: nothing else of the session, neither the cookie nor the login, enters the file
				if($userId !== null && $userId > 0)
				{
					$context['userId'] = $userId;
				}
				$entries = [];
				foreach($reports as $report)
				{
					$entries[] = self::entryOf($report, $context);
				}
				self::enqueue($dir, $entries, true);
			}
			catch(Throwable)
			{
				// without its own facts a report would wear the draining request's: none is queued
			}
		}
		
		/**
		 * One report as the queue holds it
		 *
		 * @param array{0: string, 1: string, 2: array} $report
		 * @param array<string, mixed> $context
		 * @return array<string, mixed>
		 */
		protected static function entryOf(
			array $report,
			array $context,
		): array
		{
			// `us`, the microsecond, orders the reports of one second wherever each was kept (queuedAt())
			return ['kind' => $report[0], 'message' => $report[1], 'extra' => $report[2], 'context' => $context, 'at' => time(),
				'us' => (int)(microtime(true) * 1000000)];
		}
		
		/**
		 * $entries queued: appended as one record to a slot (appended()), a
		 * refusal's up to SLOT_MAX, an observe's up to half, and the queue file
		 * marked once the record is there (mark()) where it is the slot's first:
		 * a slot that held a record already had a writer before this one, whose
		 * mark comes after its record, and a drain that meets a slot another
		 * request holds marks the queue file itself (takenSlot()). A refusal's
		 * reports no slot took are counted (gaveUp())
		 *
		 * @param list<array<string, mixed>> $entries
		 */
		protected static function enqueue(
			string $dir,
			array $entries,
			bool $refusal,
		): void
		{
			$json = json_encode($entries, self::JSON_FLAGS);
			if(is_string($json) && self::appended($dir, $json, $refusal ? self::SLOT_MAX : intdiv(self::SLOT_MAX, 2), $first))
			{
				// after the record, never before: a drain clears the mark before it reads the slots (drain())
				if($first)
				{
					self::mark($dir);
				}
				
				return;
			}
			// an observe given up is the cap's own choice (SLOT_MAX); the hits count it
			if($refusal)
			{
				self::gaveUp($dir, count($entries));
			}
		}
		
		/**
		 * $count refusal reports no slot took, counted where the next drain finds
		 * them: in the store's GIVEN_UP file, else in APCu (GIVEN_UP_KEY), as
		 * where the store cannot be written. Then the queue file is marked, so
		 * the next page drains the slots that were full. Where neither can be
		 * written nothing counts them. Never throws
		 */
		protected static function gaveUp(
			string $dir,
			int $count,
		): void
		{
			try
			{
				if(self::countedInFile($dir, $count) === false)
				{
					self::countedInApcu($dir, $count);
				}
				self::mark($dir);
			}
			catch(Throwable)
			{
				// the refusal stands; its report and its count are lost
			}
		}
		
		/**
		 * $count more in the store's GIVEN_UP file, in place under its lock (a
		 * few short waits for it); false where the file cannot be opened or
		 * written, is no file of this plugin's (a link, anything but a regular
		 * file, bytes that do not start with the GUARD), or another request held
		 * the lock past those waits
		 */
		protected static function countedInFile(
			string $dir,
			int $count,
		): bool
		{
			$handle = self::opened($dir . DIRECTORY_SEPARATOR . self::GIVEN_UP, 'c+b');
			if($handle === false)
			{
				return false;
			}
			$locked = null;
			try
			{
				$locked = self::lockedNow($handle);
				// another request counts at this moment: a millisecond each, three times at most
				for($wait = 0; $locked === null && $wait < 3 && self::pause(1000); $wait++)
				{
					$locked = self::lockedNow($handle);
				}
				$was = $locked === null ? null : self::givenUpIn($handle);
				// removed by the tidy while this request waited for the lock: the count goes to APCu instead (gaveUp())
				if($was === null || (int)(@fstat($handle)['nlink'] ?? 1) === 0)
				{
					return false;
				}
				$body = self::GUARD . str_pad((string)($was + $count), self::GIVEN_UP_WIDTH);
				
				return @fseek($handle, 0) === 0 && @fwrite($handle, $body) === strlen($body) && @fflush($handle);
			}
			finally
			{
				self::released($handle, $locked === true);
			}
		}
		
		/**
		 * The count a GIVEN_UP file open in $handle holds: 0 for an empty one,
		 * or one cut inside its GUARD; null for one that is no file of this
		 * plugin's
		 *
		 * @param resource $handle
		 */
		protected static function givenUpIn(
			mixed $handle,
		): ?int
		{
			if(self::regular(@fstat($handle), strlen(self::GUARD) + self::GIVEN_UP_WIDTH) === false)
			{
				return null;
			}
			$raw = (string)@stream_get_contents($handle, -1, 0);
			// new, or cut inside its GUARD by a write that failed
			if(str_starts_with(self::GUARD, $raw))
			{
				return 0;
			}
			$count = rtrim(substr($raw, strlen(self::GUARD)));
			
			return str_starts_with($raw, self::GUARD) && preg_match('~^[0-9]+$~D', $count) === 1 ? (int)$count : null;
		}
		
		/** $count more in APCu (GIVEN_UP_KEY), where APCu runs in this SAPI; false where it does not */
		protected static function countedInApcu(
			string $dir,
			int $count,
		): bool
		{
			if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
			{
				return false;
			}
			$key = self::givenUpKey($dir);
			// apcu_inc() makes a missing key itself; the add is for an increment that failed
			if(apcu_inc($key, $count, $success) === false || $success === false)
			{
				return apcu_add($key, $count);
			}
			
			return true;
		}
		
		/**
		 * The given-up count the store's GIVEN_UP file holds, taken under its
		 * lock, asked once, and set to 0 in place; 0 while another request
		 * holds it, where it cannot be written, or for a file that is no
		 * plugin's
		 */
		protected static function takenFromFile(
			string $dir,
		): int
		{
			$handle = self::opened($dir . DIRECTORY_SEPARATOR . self::GIVEN_UP, 'r+b');
			if($handle === false)
			{
				return 0;
			}
			$locked = null;
			try
			{
				$locked = self::lockedNow($handle);
				$count = $locked === null ? null : self::givenUpIn($handle);
				if($count === null || $count === 0)
				{
					return 0;
				}
				$body = self::GUARD . str_pad('0', self::GIVEN_UP_WIDTH);
				
				// set to 0 before the count is handed on: a drain that dies after it loses the count, never hands it twice
				return @fseek($handle, 0) === 0 && @fwrite($handle, $body) === strlen($body) && @fflush($handle) ? $count : 0;
			}
			finally
			{
				self::released($handle, $locked === true);
			}
		}
		
		/**
		 * $json, one request's entries, appended as a record ("\n" and the JSON)
		 * to the first slot that this request locks without waiting, that still
		 * has its name (tidyQueue() may have removed it since it was opened) and
		 * that holds fewer than $cap bytes, from one drawn at random, so
		 * refusals at once spread over the slots instead of each trying the ones
		 * the others hold. A slot that is new, or cut inside its GUARD, starts
		 * with the GUARD, and $first says the record is its first. A link, or a
		 * file there that is no slot (anything but a regular file, past $cap, or
		 * shorter than the GUARD with bytes that are no part of it), is
		 * passed over and left as it is (appendedTo()). Nothing another request
		 * queued is read, nothing waited for, renamed or removed: PHP's unlink()
		 * and rename() empty the realpath cache of the process or thread that
		 * runs them, and the next request it serves resolves every path again.
		 * A write cut short is cut back off,
		 * so no partial record stays. False where every slot is full, busy or
		 * cannot be written: the report is given up
		 */
		protected static function appended(
			string $dir,
			string $json,
			int $cap,
			?bool &$first = null,
		): bool
		{
			$first = false;
			$from = self::drawn(self::QUEUE_SLOTS);
			for($try = 0; $try < self::QUEUE_SLOTS; $try++)
			{
				$path = self::slotPath($dir, ($from + $try) % self::QUEUE_SLOTS);
				$state = self::appendedTo($path, $json, $cap, false, $first);
				// shorter than the GUARD: opened again, to be read as well
				if($state === 'short')
				{
					$state = self::appendedTo($path, $json, $cap, true, $first);
				}
				if($state === 'written' || $state === 'failed')
				{
					return $state === 'written';
				}
			}
			
			return false;
		}
		
		/**
		 * $json appended as a record to the slot at $path, for appended():
		 * `written`; `failed` where the write was cut short (cut back off);
		 * `passed` where another request holds the slot, it is a link, no
		 * regular file, $cap long or longer, removed since it was opened, or
		 * its bytes are no part of the GUARD; `short` where it is shorter than
		 * the GUARD but not empty and $read is false. The slot is opened to
		 * append alone, so no byte of it can be read: a virus scanner that scans
		 * a changed file each time it is opened to be read (Windows Defender)
		 * keeps every refusal of a burst waiting on its open, and every refusal
		 * after a drain that emptied the slots. Only a slot shorter than the
		 * GUARD is read ($read): cut inside its GUARD by a writer that died, or
		 * another's short file, told apart by their bytes; an empty one is new,
		 * and one of the GUARD's length or longer is taken for a slot unread (a
		 * drain leaves the GUARD alone), while a drain reads and cuts only a
		 * file that starts with the GUARD
		 */
		protected static function appendedTo(
			string $path,
			string $json,
			int $cap,
			bool $read,
			?bool &$first,
		): string
		{
			$first = false;
			// appending: on a store that cannot lock, two writers never write over each other
			$handle = self::opened($path, $read ? 'a+b' : 'ab');
			if($handle === false)
			{
				return 'passed';
			}
			$locked = null;
			try
			{
				$locked = self::lockedNow($handle);
				$stat = $locked === null ? false : @fstat($handle);
				// another request writes or drains it, it is no regular file, it is full, or it was removed since it was opened (tidyQueue())
				if(self::regular($stat, $cap - 1) === false || (int)$stat['nlink'] === 0)
				{
					return 'passed';
				}
				$size = (int)$stat['size'];
				if($size > 0 && $size < strlen(self::GUARD) && $read === false)
				{
					return 'short';
				}
				// the slot's start: the GUARD, a part of it a writer that died left, or nothing yet; any other bytes are another's file
				$head = match(true)
				{
					$size === 0 => '',
					$read => (string)@stream_get_contents($handle, strlen(self::GUARD), 0),
					default => self::GUARD,
				};
				if(str_starts_with(self::GUARD, $head) === false)
				{
					return 'passed';
				}
				$first = $size <= strlen(self::GUARD);
				$record = "\n" . $json;
				// new, or cut inside its GUARD by a writer that died: the GUARD first, so the file prints nothing
				if($head !== self::GUARD)
				{
					$size = 0;
					$record = self::GUARD . $record;
					if(@ftruncate($handle, 0) === false)
					{
						$first = false;
						
						return 'passed';
					}
				}
				if(@fwrite($handle, $record) === strlen($record) && @fflush($handle))
				{
					return 'written';
				}
				// a full disk: the part that went in goes again, never a partial record left for the drain
				@ftruncate($handle, $size);
				$first = false;
				
				return 'failed';
			}
			finally
			{
				self::released($handle, $locked === true);
			}
		}
		
		/**
		 * The queue file set to QUEUE_WAITING in place where it says nothing
		 * waits (QUEUE_IDLE, an older version's QUEUE_IDLE_OLDER, not there yet,
		 * or cut short), after a record went into a slot; one that says reports
		 * wait already costs one lstat(), no lock and no write, and the look for
		 * a link before the open reads that lstat() from PHP's stat cache. While
		 * another request holds its lock it is left
		 * as it is: a drain holds it to clear it before it reads the slots, so it
		 * reads this record too, and a writer holds it to mark it. Anything
		 * longer is an earlier version's queue, which says already that reports
		 * wait. A link, or a short file there whose bytes are no part of
		 * QUEUE_IDLE, is another's, left as it is. Never throws
		 */
		protected static function mark(
			string $dir,
		): void
		{
			try
			{
				$path = $dir . DIRECTORY_SEPARATOR . self::QUEUE;
				// the size on disk: a drain sets the file idle before it reads the slots, so the record written before this look is
				// read by that drain; clearstatcache() without a path keeps the realpath cache
				clearstatcache();
				// lstat(), not stat(): opened()'s is_link() is then answered from PHP's stat cache, with no second look at the name
				$stat = function_exists('lstat') ? @lstat($path) : false;
				if(is_array($stat) && (int)$stat['size'] > strlen(self::QUEUE_IDLE))
				{
					return;
				}
				$handle = self::opened($path, 'c+b');
				if($handle === false)
				{
					return;
				}
				$locked = null;
				try
				{
					$locked = self::lockedNow($handle);
					$stat = $locked === null ? false : @fstat($handle);
					// no longer than QUEUE_IDLE, so read to that length: reading to the end would ask the file's size once more
					if(self::regular($stat, strlen(self::QUEUE_IDLE))
						&& str_starts_with(self::QUEUE_IDLE, (string)@stream_get_contents($handle, strlen(self::QUEUE_IDLE), 0)))
					{
						// at the start: QUEUE_IDLE's bytes, then the one byte that marks it
						@fseek($handle, 0);
						@fwrite($handle, self::QUEUE_WAITING);
						@fflush($handle);
					}
				}
				finally
				{
					self::released($handle, $locked === true);
				}
			}
			catch(Throwable)
			{
				// the records wait for the next writer's mark, or tidyQueue()'s
			}
		}
		
		/** one of $count at random; the first where no random number can be had */
		protected static function drawn(
			int $count,
		): int
		{
			try
			{
				return random_int(0, $count - 1);
			}
			catch(Throwable)
			{
				return 0;
			}
		}
		
		/** the path of slot $slot (QUEUE_PART) in $dir */
		protected static function slotPath(
			string $dir,
			int $slot,
		): string
		{
			return sprintf('%s%s%s%02d.php', $dir, DIRECTORY_SEPARATOR, self::QUEUE_PART, $slot);
		}
		
		/**
		 * The paths of the queue's slots in $dir (QUEUE_PART_PATTERN), by name;
		 * null where the directory cannot be read. $also names which of the
		 * queue's other files (QUEUE_CLAIM, GIVEN_UP) the same listing met
		 *
		 * @param list<string> $also
		 * @return ?list<string>
		 */
		protected static function parts(
			string $dir,
			?array &$also = null,
		): ?array
		{
			$also = [];
			try
			{
				$handle = function_exists('opendir') ? @opendir($dir) : false;
				if($handle === false)
				{
					return null;
				}
				$found = [];
				try
				{
					while(is_string($name = readdir($handle)))
					{
						if(preg_match(self::QUEUE_PART_PATTERN, $name) === 1)
						{
							$found[] = $name;
						}
						elseif($name === self::QUEUE_CLAIM || $name === self::GIVEN_UP)
						{
							$also[] = $name;
						}
					}
				}
				finally
				{
					closedir($handle);
				}
				sort($found);
				
				return array_map(static fn(string $name): string => $dir . DIRECTORY_SEPARATOR . $name, $found);
			}
			catch(Throwable)
			{
				return null;
			}
		}
		
		/**
		 * The queue's entries as a file holds them, each an array; [] for none
		 *
		 * @return list<array<string, mixed>>
		 */
		protected static function queued(
			string $path,
		): array
		{
			$queued = self::read($path);
			
			return is_array($queued) ? array_values(array_filter($queued, 'is_array')) : [];
		}
		
		/**
		 * The claim of an adapter older than this file, which sends one report:
		 * the first stashed, or null. The others stay in the stash for settle()
		 * to queue at shutdown, so none is lost while an upgrade has copied this
		 * file and not yet the adapter
		 *
		 * @return ?array{0: string, 1: string, 2: array}
		 */
		public static function claim(): ?array
		{
			$reports = self::claimAll();
			if($reports === [])
			{
				return null;
			}
			$first = array_shift($reports);
			if($reports !== [])
			{
				$GLOBALS[self::STASH]['reports'] = $reports;
				$GLOBALS[self::STASH]['claimed'] = false;
			}
			
			return $first;
		}
		
		/**
		 * The adapter's claim on this request's verdict: the stashed reports,
		 * once, and the stash marked claimed so settle() leaves it alone. None
		 * when this layer did not judge, had nothing to report, or was claimed
		 * already
		 *
		 * @return list<array{0: string, 1: string, 2: array}>
		 */
		public static function claimAll(): array
		{
			$stash = $GLOBALS[self::STASH] ?? null;
			if(is_array($stash) === false || ($stash['claimed'] ?? false) === true)
			{
				return [];
			}
			$GLOBALS[self::STASH]['claimed'] = true;
			$claimed = [];
			foreach(is_array($stash['reports'] ?? null) ? $stash['reports'] : [] as $report)
			{
				if(is_array($report) && is_string($report[0] ?? null) && is_string($report[1] ?? null))
				{
					$claimed[] = [$report[0], $report[1], is_array($report[2] ?? null) ? $report[2] : []];
				}
			}
			
			return $claimed;
		}
		
		/**
		 * Shutdown's half: a stash nobody claimed — WordPress never loaded for the
		 * request, so no adapter ran — goes to the queue for the site's next
		 * request, each report with this request's facts and the status it ended
		 * with. True when a report was queued
		 *
		 * @param ?array<string, mixed> $server the request, $_SERVER by default
		 * @param ?int $status the response status, PHP's own by default
		 * @param ?string $ip the visitor's address (clientIp()), REMOTE_ADDR by default
		 */
		public static function settle(
			string $dir,
			?array $server = null,
			?int $status = null,
			?string $ip = null,
		): bool
		{
			// a shutdown function never throws: a throw here would stop the ones after it
			try
			{
				$reports = self::claimAll();
				if($reports === [])
				{
					return false;
				}
				if($status === null)
				{
					$code = http_response_code();
					$status = is_int($code) ? $code : null;
				}
				$server ??= $_SERVER;
				$context = self::routed($dir, self::contextOf($server, $status, $ip), $server, $status);
				foreach($reports as $report)
				{
					self::queue($dir, $report, $context, false);
				}
				
				return true;
			}
			catch(Throwable)
			{
				return false;
			}
		}
		
		/**
		 * Shutdown's half for a report no stash carries (the guard's observe):
		 * queued with this request's facts and the status it ended with. Never
		 * throws
		 *
		 * @param array{0: string, 1: string, 2: array} $report
		 */
		protected static function queueAtEnd(
			string $dir,
			array $report,
			string $ip,
		): void
		{
			try
			{
				$code = http_response_code();
				$status = is_int($code) ? $code : null;
				$context = self::contextOf($_SERVER, $status, $ip);
				self::queue($dir, $report, self::routed($dir, $context, $_SERVER, $status), false);
			}
			catch(Throwable)
			{
				// the report is lost, never the request
			}
		}
		
		/**
		 * The refused request's own facts for its row — the plugin reports a
		 * queued verdict from a LATER request, whose URI, address and user agent
		 * are somebody else's; the console's offender score follows the ip. The
		 * uri and referer are scrubbed HERE, before the file holds them (scrubUri(),
		 * M13) — the adapter scrubs them again with the Redactor on the drain;
		 * the rest is raw (no WordPress to sanitize with) but the browser's Fetch
		 * Metadata, kept as tokens under `headers` (fetchHeaders())
		 *
		 * @param array<string, mixed> $server
		 * @param ?string $ip the visitor's address (clientIp()), REMOTE_ADDR by default
		 * @return array<string, int|string|array<string, string>>
		 */
		public static function contextOf(
			array $server,
			?int $status,
			?string $ip = null,
		): array
		{
			// capped: every hit rewrites the file that holds them
			$context = [
				'uri' => self::capped(self::scrubUri(trim((string)($server['REQUEST_URI'] ?? ''))), self::CONTEXT_URI_MAX),
				'method' => self::capped(trim((string)($server['REQUEST_METHOD'] ?? '')), self::CONTEXT_FIELD_MAX),
				'ip' => self::capped(trim($ip ?? (string)($server['REMOTE_ADDR'] ?? '')), self::CONTEXT_FIELD_MAX),
				'ua' => self::capped(trim((string)($server['HTTP_USER_AGENT'] ?? '')), self::CONTEXT_FIELD_MAX),
				'referer' => self::capped(self::scrubUri(trim((string)($server['HTTP_REFERER'] ?? ''))), self::CONTEXT_FIELD_MAX),
				'host' => self::capped(trim((string)($server['HTTP_HOST'] ?? '')), self::CONTEXT_FIELD_MAX),
				'at' => time(),
			];
			if($status !== null && $status >= 100 && $status <= 599)
			{
				$context['status'] = $status;
			}
			$headers = self::fetchHeaders($server);
			if($headers !== [])
			{
				$context['headers'] = $headers;
			}
			
			return $context;
		}
		
		/**
		 * $context with the route the request reached (routeOf()) where this
		 * layer can name one, against the site root the consent in $dir
		 * carries; as it is where it cannot, or no consent reads
		 *
		 * @param array<string, mixed> $context
		 * @param array<string, mixed> $server
		 * @return array<string, mixed>
		 */
		protected static function routed(
			string $dir,
			array $context,
			array $server,
			?int $status,
		): array
		{
			$consent = self::attempt(static fn(): ?array => self::consent($dir));
			$route = self::routeOf($server, $status, (string)($consent['root'] ?? ''));
			
			return $route === '' ? $context : $context + ['route' => $route];
		}
		
		/**
		 * The route a request reached, in the words the plugin's rollup counts
		 * requests under and never the URI, as far as this layer can tell
		 * without WordPress: a 404 answer matched nothing the site serves; else
		 * the WordPress entry the request ran, by the script's place under the
		 * site root $root. '' for any other request (the front controller's, a
		 * plugin's own file, a root this layer does not know): its report then
		 * names no route, which codesafe reads as a handler's answer
		 *
		 * @param array<string, mixed> $server
		 */
		public static function routeOf(
			array $server,
			?int $status,
			string $root,
		): string
		{
			if($status === 404)
			{
				return self::ROUTE_UNMATCHED;
			}
			$script = $server['SCRIPT_FILENAME'] ?? '';
			$file = $root !== '' && is_string($script) && $script !== '' ? realpath($script) : false;
			if($file === false)
			{
				return '';
			}
			$file = str_replace('\\', '/', $file);
			$root = rtrim(str_replace('\\', '/', $root), '/') . '/';
			if(str_starts_with($file, $root) === false)
			{
				return '';
			}
			$relative = substr($file, strlen($root));
			if(isset(self::ROUTES[$relative]))
			{
				return self::ROUTES[$relative];
			}
			// wp-admin's own pages, but the asset loaders and the installer's, which WordPress runs without its plugins
			$admin = preg_match('~^wp-admin/(?:(?:network|user)/)?([a-z0-9_-]+\.php)$~', $relative, $match) === 1
				&& in_array($match[1], self::ADMIN_WITHOUT_PLUGINS, true) === false;
				
			return $admin ? self::ROUTE_ADMIN : '';
		}
		
		/**
		 * FETCH_HEADERS out of a $_SERVER-shaped array, each value a token
		 * (fetchToken()); a header without a token is left out
		 *
		 * @param array<mixed> $server
		 * @return array<string, string>
		 */
		public static function fetchHeaders(
			array $server,
		): array
		{
			$headers = [];
			foreach(self::FETCH_HEADERS as $name)
			{
				$value = $server['HTTP_' . strtoupper(str_replace('-', '_', $name))] ?? null;
				$token = is_scalar($value) ? self::fetchToken((string)$value) : '';
				if($token !== '')
				{
					$headers[$name] = $token;
				}
			}
			
			return $headers;
		}
		
		/** a Fetch Metadata value as it is kept: lowercase, nothing but `[a-z0-9?-]`, FETCH_VALUE_MAX characters; '' for none */
		public static function fetchToken(
			string $value,
		): string
		{
			return substr((string)preg_replace('~[^a-z0-9?-]~', '', strtolower($value)), 0, self::FETCH_VALUE_MAX);
		}
		
		/**
		 * What the queue file holds — an earlier version's queued entries, or
		 * none — taken under its lock, asked once, and the file set to
		 * QUEUE_IDLE in place. While another request holds the lock, or where
		 * the file cannot be set, nothing is taken and the file stays as it is:
		 * 1.0.3 writes its queue under the same lock
		 *
		 * @return list<array<string, mixed>>
		 */
		protected static function takenQueue(
			string $path,
		): array
		{
			try
			{
				$handle = self::opened($path, 'r+b');
				if($handle === false)
				{
					return [];
				}
				$locked = null;
				try
				{
					$locked = self::lockedNow($handle);
					if($locked === null || self::regular(@fstat($handle), self::STORE_READ_MAX) === false)
					{
						return [];
					}
					$raw = (string)@stream_get_contents($handle, -1, 0);
					// this plugin's queue file starts with the GUARD, or with a part of it where a write was cut; another's is left as it is
					if(str_starts_with($raw, self::GUARD) === false && str_starts_with(self::GUARD, $raw) === false)
					{
						return [];
					}
					$decoded = json_decode(str_starts_with($raw, self::GUARD) ? substr($raw, strlen(self::GUARD)) : $raw, true);
					// QUEUE_WAITING loses its last byte; an earlier version's list, or a file cut short, is written over
					$idle = str_starts_with($raw, self::QUEUE_IDLE) ? @ftruncate($handle, strlen(self::QUEUE_IDLE))
						: @ftruncate($handle, 0) && @fseek($handle, 0) === 0 && @fwrite($handle, self::QUEUE_IDLE) === strlen(self::QUEUE_IDLE);
					@fflush($handle);
					
					// entries the file still holds would be handed on again by the next drain
					return $idle && is_array($decoded) ? array_values(array_filter($decoded, 'is_array')) : [];
				}
				finally
				{
					self::released($handle, $locked === true);
				}
			}
			catch(Throwable)
			{
				return [];
			}
		}
		
		/**
		 * The entries a slot holds, taken under its lock, asked once, and the
		 * slot emptied to its GUARD in place before any is handed on. With $max
		 * above 0 the records past the one that reaches $max entries go back
		 * into the slot (`left`); where they cannot, they are taken too rather
		 * than lost. A record that does not decode — cut by a writer that died —
		 * is dropped. Nothing while another request holds the slot, or where it
		 * cannot be emptied: its records wait for a later drain, and `left` has
		 * the queue file marked for it. A link, or a file there that is no slot
		 * (anything but a regular file, past STORE_READ_MAX, bytes that do not
		 * start with the GUARD), is never read whole nor cut: left as it is
		 *
		 * @return array{entries: list<array<string, mixed>>, left: bool}
		 */
		protected static function takenSlot(
			string $path,
			int $max,
		): array
		{
			$none = ['entries' => [], 'left' => false];
			$waits = ['entries' => [], 'left' => true];
			try
			{
				$handle = self::opened($path, 'r+b');
				if($handle === false)
				{
					return $none;
				}
				$locked = null;
				try
				{
					$locked = self::lockedNow($handle);
					// its writer marks the queue file only for a slot's first record: the records of a slot left here are marked by the drain
					if($locked === null)
					{
						return $waits;
					}
					if(self::regular(@fstat($handle), self::STORE_READ_MAX) === false)
					{
						return $none;
					}
					$raw = (string)@stream_get_contents($handle, -1, 0);
					// nothing but the GUARD, a part of it a writer finishes, or another's bytes
					if(str_starts_with($raw, self::GUARD) === false || $raw === self::GUARD)
					{
						return $none;
					}
					$entries = [];
					$rest = [];
					foreach(explode("\n", substr($raw, strlen(self::GUARD))) as $line)
					{
						$record = $line === '' ? null : json_decode($line, true);
						// an empty line, or a record cut short: never handed on
						if(is_array($record) === false || array_is_list($record) === false)
						{
							continue;
						}
						if($max > 0 && count($entries) >= $max)
						{
							$rest[] = $line;
							
							continue;
						}
						$entries = [...$entries, ...array_values(array_filter($record, 'is_array'))];
					}
					// emptied before anything is handed on: a drain that dies after this line loses the records, never sends them twice;
					// a slot that cannot be emptied keeps the queue file marked
					if(@ftruncate($handle, strlen(self::GUARD)) === false || @fseek($handle, 0, SEEK_END) !== 0)
					{
						return $waits;
					}
					$back = "\n" . implode("\n", $rest);
					if($rest !== [] && @fwrite($handle, $back) !== strlen($back))
					{
						@ftruncate($handle, strlen(self::GUARD));
						foreach($rest as $line)
						{
							$entries = [...$entries, ...array_values(array_filter((array)json_decode($line, true), 'is_array'))];
						}
						$rest = [];
					}
					@fflush($handle);
					
					return ['entries' => $entries, 'left' => $rest !== []];
				}
				finally
				{
					self::released($handle, $locked === true);
				}
			}
			catch(Throwable)
			{
				return $none;
			}
		}
		
		/**
		 * The queue's files that only a removal clears, removed where no visitor
		 * waits for the page (Adapter::tick() in WP-Cron or wp-admin, and the
		 * deactivation), since unlink() empties the realpath cache: the claim an
		 * earlier build's drainer left (QUEUE_CLAIM), once what it holds is in a
		 * slot; every empty slot past QUEUE_SLOTS (an earlier build's); and with
		 * $all, in WP-Cron and at the deactivation, every empty one and the
		 * GIVEN_UP file once its count is handed on. An empty slot of the
		 * QUEUE_SLOTS stays otherwise: a writer would make it again, and the
		 * next removal empty a realpath cache again. Each goes under its own
		 * lock, and a writer that opened it before sees it nameless once it has
		 * the lock and takes another (appended()). Where a slot still holds
		 * records the queue file is marked, so the records of a writer that died
		 * before its mark() are drained too. Under the drain's lock, asked once.
		 * How many files went. Never throws
		 */
		public static function tidyQueue(
			string $dir,
			bool $all = false,
		): int
		{
			try
			{
				$claim = $dir . DIRECTORY_SEPARATOR . self::QUEUE_CLAIM;
				$also = [];
				$slots = self::parts($dir, $also) ?? [];
				$givenUp = in_array(self::GIVEN_UP, $also, true) ? $dir . DIRECTORY_SEPARATOR . self::GIVEN_UP : '';
				// nothing of the queue's to look at: not even the lock is asked
				if($slots === [] && is_file($claim) === false && $givenUp === '')
				{
					return 0;
				}
				
				return (int)self::lockedQueue($dir, static function() use ($dir, $claim, $slots, $all, $givenUp): int
				{
					$removed = 0;
					$waiting = false;
					if(is_file($claim))
					{
						$entries = self::queued($claim);
						$json = json_encode($entries, self::JSON_FLAGS);
						// kept where its entries found no slot: the next tidy tries again
						if($entries === [] || (is_string($json) && self::appended($dir, $json, PHP_INT_MAX)))
						{
							$waiting = $entries !== [];
							$removed += @unlink($claim) ? 1 : 0;
						}
					}
					foreach($slots as $path)
					{
						$beyond = (int)substr(basename($path), strlen(self::QUEUE_PART), 2) >= self::QUEUE_SLOTS;
						$state = self::tidiedSlot($path, $all || $beyond);
						$removed += $state === 'removed' ? 1 : 0;
						$waiting = $waiting || $state === 'waiting';
					}
					if($givenUp !== '')
					{
						$state = self::tidiedGivenUp($givenUp, $all);
						$removed += $state === 'removed' ? 1 : 0;
						$waiting = $waiting || $state === 'waiting';
					}
					if($waiting)
					{
						self::mark($dir);
					}
					
					return $removed;
				}, 0);
			}
			catch(Throwable)
			{
				return 0;
			}
		}
		
		/**
		 * One slot, for tidyQueue(): `removed` under its lock where it holds no
		 * record and $now says so; `waiting` where it holds more than its GUARD;
		 * `kept` otherwise, while another request holds it, where the store
		 * cannot lock (a writer may be at work in it), and for a file there that
		 * is no slot (a link, anything but a regular file, bytes that do not
		 * start with the GUARD), which is left as it is
		 */
		protected static function tidiedSlot(
			string $path,
			bool $now,
		): string
		{
			$handle = self::opened($path, 'r+b');
			if($handle === false)
			{
				return 'kept';
			}
			$locked = null;
			try
			{
				$locked = self::lockedNow($handle);
				$stat = $locked === null ? false : @fstat($handle);
				if(self::regular($stat, self::STORE_READ_MAX) === false)
				{
					return 'kept';
				}
				$head = (string)@stream_get_contents($handle, strlen(self::GUARD), 0);
				if((int)$stat['size'] > strlen(self::GUARD))
				{
					return $head === self::GUARD ? 'waiting' : 'kept';
				}
				
				// removed while its lock is held: a writer that opened it before finds it nameless once it has the lock
				return $now && $locked && str_starts_with(self::GUARD, $head) && @unlink($path) ? 'removed' : 'kept';
			}
			finally
			{
				self::released($handle, $locked === true);
			}
		}
		
		/**
		 * The GIVEN_UP file, for tidyQueue(): `waiting` while it holds a count,
		 * which the next drain hands on; `removed` under its lock where it holds
		 * none and $now says so; `kept` otherwise, while another request holds
		 * it, and for a file there that is no plugin's
		 */
		protected static function tidiedGivenUp(
			string $path,
			bool $now,
		): string
		{
			$handle = self::opened($path, 'r+b');
			if($handle === false)
			{
				return 'kept';
			}
			$locked = null;
			try
			{
				$locked = self::lockedNow($handle);
				$count = $locked === null ? null : self::givenUpIn($handle);
				if($count === null)
				{
					return 'kept';
				}
				if($count > 0)
				{
					return 'waiting';
				}
				
				// removed while its lock is held: a request that opened it before counts in APCu once it has the lock (countedInFile())
				return $now && $locked && @unlink($path) ? 'removed' : 'kept';
			}
			finally
			{
				self::released($handle, $locked === true);
			}
		}
		
		/** when a queued entry was queued, in microseconds: its `us`, else its second's start (an older version's entry) */
		protected static function queuedAt(
			array $entry,
		): int
		{
			return isset($entry['us']) ? (int)$entry['us'] : (int)($entry['at'] ?? 0) * 1000000;
		}
		
		/**
		 * A uri scrubbed before this layer writes it to a file: the value of
		 * every secret-named query parameter (SECRET_NAMES, QUERY_NAMES) dropped,
		 * the name judged DECODED — percent-encoded, behind an encoded `=`
		 * (`token%3Dx`), or inside a URL carried as a value (wp-login's
		 * redirect_to) — exactly as Redactor::scrubUrl() judges it. Secrets
		 * only: the e-mails and usernames stay, as everywhere the plugin
		 * reports to codesafe, which masks them on arrival and keeps the
		 * original for an audited reveal.
		 * The adapter's Redactor adds what only it knows (token-shaped path
		 * segments) on the drain; Tests\Prepend holds the two equal on queries
		 */
		public static function scrubUri(
			string $uri,
			int $depth = 0,
		): string
		{
			$at = strpos($uri, '?');
			
			return $at === false ? $uri : substr($uri, 0, $at + 1) . self::scrubQuery(substr($uri, $at + 1), $depth);
		}
		
		/** scrubUri()'s query half — Redactor::scrubQuery() with the secrets alone */
		protected static function scrubQuery(
			string $query,
			int $depth,
		): string
		{
			return (string)preg_replace_callback('~(^|&)([^&]*)~', static function(array $match) use ($depth): string
			{
				$equals = strpos($match[2], '=');
				if($match[2] === '' || $equals === false)
				{
					$decoded = self::decoded($match[2]);
					$cut = strpos($decoded, '=');
					
					return $cut !== false && self::isSecretParameter(substr($decoded, 0, $cut))
						? $match[1] . strtr(rawurlencode(substr($decoded, 0, $cut)), ['%5B' => '[', '%5D' => ']']) . '=[redacted]'
						: $match[0];
				}
				$name = substr($match[2], 0, $equals);
				if(self::isSecretParameter(self::decoded($name)))
				{
					return $match[1] . $name . '=[redacted]';
				}
				$value = self::decoded(substr($match[2], $equals + 1));
				if($depth >= 3 || str_contains($value, '=') === false)
				{
					return $match[0];
				}
				$clean = str_contains($value, '?') ? self::scrubUri($value, $depth + 1) : self::scrubQuery($value, $depth + 1);
				
				return $clean === $value
					? $match[0]
					: $match[1] . $name . '=' . strtr(rawurlencode($clean), ['%40' => '@', '%2A' => '*', '%5B' => '[', '%5D' => ']']);
			}, $query);
		}
		
		/** a name whose value never leaves the site — Redactor::isSecretParameter() restated */
		protected static function isSecretParameter(
			string $name,
		): bool
		{
			return preg_match('/' . self::SECRET_NAMES . '/i', $name) === 1
				|| in_array(strtolower(trim($name)), self::QUERY_NAMES, true);
		}
		
		/** percent-decoded until it holds still, at most three rounds — Redactor::decoded() restated */
		protected static function decoded(
			string $value,
		): string
		{
			for($round = 0; $round < 3; $round++)
			{
				$next = rawurldecode($value);
				if($next === $value)
				{
					break;
				}
				$value = $next;
			}
			
			return $value;
		}
	}
}

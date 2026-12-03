<?php
declare(strict_types=1);

namespace Tests\Files;

use RuntimeException;

use function basename;
use function closedir;
use function fclose;
use function feof;
use function fflush;
use function file_exists;
use function file_get_contents;
use function flock;
use function fopen;
use function fread;
use function fseek;
use function fstat;
use function ftell;
use function ftruncate;
use function fwrite;
use function getmypid;
use function intdiv;
use function is_array;
use function is_dir;
use function max;
use function min;
use function opendir;
use function readdir;
use function rename;
use function rewinddir;
use function stat;
use function str_contains;
use function strlen;
use function substr;
use function sys_get_temp_dir;
use function unlink;

use const DIRECTORY_SEPARATOR;
use const LOCK_EX;
use const LOCK_NB;
use const LOCK_UN;
use const STREAM_URL_STAT_LINK;

/**
 * A store directory reached through `ovos-probe://<path>`, for the store tests:
 * every file operation goes to the real path, but where $locks is false
 * every flock() fails with no one holding the lock, as on a network file
 * system that cannot lock, and the next $torn reads of a file find only its
 * first half, as a reader meets a file a writer is in the middle of. Where
 * $busy names a file, a lock asked for on it fails as one another process
 * holds fails (EWOULDBLOCK); $onOpen and $onLock run another process's
 * work as a file is next opened, or its lock next asked for. Where
 * $throws names part of a file name, every open and stat of such a file
 * throws; $onRead runs another
 * process's work when a file is next opened to be read. Where $readOnly is
 * true the directories read as ones the web server cannot write: no file is
 * made, renamed or removed there, and one that is there is written in place.
 * Where $rewrites is false a file that is there cannot be opened to be
 * written. Where $events is a list, what happens to the files here is
 * added to it in order, by file name: a file made, a lock taken or let go,
 * a rename, a removal, a directory listed, and each stat of a file $stats
 * names.
 *
 * Under tests/files/, so the runner never takes it for a test.
 */
class StoreProbe
{
	public const SCHEME = 'ovos-probe';
	
	/** whether flock() can lock here */
	public static bool $locks = true;
	
	/** how many of the next reads find a file cut in half */
	public static int $torn = 0;
	
	/** where 0 or more, each write takes at most this many bytes, as on a full disk */
	public static int $short = -1;
	
	/**
	 * where 0 or more, a disk with this much room left for each handle: a
	 * write over bytes the file holds already goes in whole, a write past
	 * its end takes at most what is left
	 */
	public static int $room = -1;
	
	/** whether rename() can replace a file here */
	public static bool $renames = true;
	
	/** @var array<string, int> how often each real path was opened to be read */
	public static array $reads = [];
	
	/** @var list<string> each open of a file here, `<mode> <file name>`, in order */
	public static array $modes = [];
	
	/** part of a file name: every open and stat of such a file throws, as a stream layer or an error handler of the host may; '' for none */
	public static string $throws = '';
	
	/** @var array<string, callable(): void> run once when the real path given is next opened to be read: another process at work meanwhile */
	public static array $onRead = [];
	
	/** @var array<string, callable(): void> run once when the real path given is next opened, in any mode */
	public static array $onOpen = [];
	
	/** @var array<string, callable(): void> run once when a lock on the real path given is next asked for, before it is taken */
	public static array $onLock = [];
	
	/** a file name whose lock reads as held by another process, as a writer at work holds it; '' for none */
	public static string $busy = '';
	
	/** @var list<resource> a side file's handles: the one that holds its lock, and those refused it */
	protected static array $sides = [];
	
	/** whether the directories here read as ones the web server cannot write, their files still its own */
	public static bool $readOnly = false;
	
	/** whether a file that is there may be opened to be written */
	public static bool $rewrites = true;
	
	/** whether a directory here can be listed, as one an open_basedir or a host's rights close to opendir() */
	public static bool $lists = true;
	
	/** a file name a listing leaves out, as a file another process made after the list was read; '' for none */
	public static string $unlisted = '';
	
	/** @var ?list<string> where a list, `made <name>`, `lock <name>`, `unlock <name>`, `rename <from> <to>`, `remove <name>` and `list <dir>` in order */
	public static ?array $events = null;
	
	/** @var array<string, int> how often a lock on each file was asked for, by file name, granted or not */
	public static array $asked = [];
	
	/** part of a file name whose stats are added to $events too, as `stat <name>`; '' for none */
	public static string $stats = '';
	
	/** part of a file name that reads as a symbolic link to lstat() and is_link(), as one another user put there; '' for none */
	public static string $links = '';
	
	/** part of a file name whose fstat()s are added to $events too, as `fstat <name>`; '' for none */
	public static string $fstats = '';
	
	/** @var resource|null set by PHP */
	public $context;
	
	/** @var resource|null */
	protected $handle = null;
	
	/** a torn read's bytes, served instead of the file's */
	protected ?string $data = null;
	
	protected int $at = 0;
	
	protected string $real = '';
	
	/** the bytes this handle wrote */
	protected int $wrote = 0;
	
	/** the bytes this handle wrote past the file's end ($room) */
	protected int $grew = 0;
	
	/** whether this handle appends: each write goes to the file's end */
	protected bool $appends = false;
	
	/** @var resource|null a directory opened to be listed */
	protected $listing = null;
	
	/** the real path behind a probe URL */
	public static function real(
		string $path,
	): string
	{
		return substr($path, strlen(self::SCHEME . '://'));
	}
	
	public function stream_open(
		string $path,
		string $mode,
		int $options,
		?string &$opened,
	): bool
	{
		$this->real = self::real($path);
		self::$modes[] = $mode . ' ' . basename($this->real);
		$reads = str_contains($mode, 'r') && str_contains($mode, '+') === false;
		if(self::$throws !== '' && str_contains($this->real, self::$throws))
		{
			throw new RuntimeException('the store threw on ' . $path);
		}
		if(isset(self::$onOpen[$this->real]))
		{
			$meanwhile = self::$onOpen[$this->real];
			unset(self::$onOpen[$this->real]);
			$meanwhile();
		}
		if($reads)
		{
			self::$reads[$this->real] = (self::$reads[$this->real] ?? 0) + 1;
			if(isset(self::$onRead[$this->real]))
			{
				$meanwhile = self::$onRead[$this->real];
				unset(self::$onRead[$this->real]);
				$meanwhile();
			}
		}
		$there = file_exists($this->real);
		// a directory that cannot be written takes no new file
		if(self::$readOnly && $reads === false && $there === false)
		{
			return false;
		}
		if(self::$rewrites === false && $reads === false && $there)
		{
			return false;
		}
		if($reads && self::$torn > 0 && $there)
		{
			self::$torn--;
			$whole = (string)file_get_contents($this->real);
			$this->data = substr($whole, 0, intdiv(strlen($whole), 2));
			
			return true;
		}
		$handle = @fopen($this->real, $mode);
		if($handle === false)
		{
			return false;
		}
		$this->handle = $handle;
		$this->appends = str_contains($mode, 'a');
		if($there === false)
		{
			self::event('made ' . basename($this->real));
		}
		
		return true;
	}
	
	public function stream_read(
		int $count,
	): string|false
	{
		if($this->data !== null)
		{
			$part = substr($this->data, $this->at, min($count, strlen($this->data) - $this->at));
			$this->at+= strlen($part);
			
			return $part;
		}
		
		return fread($this->handle, $count);
	}
	
	public function stream_write(
		string $data,
	): int
	{
		if(self::$room >= 0)
		{
			// over the file's own bytes nothing new is taken; past its end what room is left
			$size = (int)(fstat($this->handle)['size'] ?? 0);
			$inside = max(0, min(strlen($data), $size - ($this->appends ? $size : (int)ftell($this->handle))));
			$wrote = (int)fwrite($this->handle, substr($data, 0, $inside + max(0, min(strlen($data) - $inside, self::$room - $this->grew))));
			$this->grew+= max(0, $wrote - $inside);
			
			return $wrote;
		}
		// a full disk takes the first bytes of a file and then nothing more
		$room = self::$short >= 0 ? max(0, self::$short - $this->wrote) : strlen($data);
		$wrote = $room === 0 ? 0 : (int)fwrite($this->handle, substr($data, 0, $room));
		$this->wrote+= $wrote;
		
		return $wrote;
	}
	
	public function stream_eof(): bool
	{
		return $this->data !== null ? $this->at >= strlen($this->data) : feof($this->handle);
	}
	
	public function stream_close(): void
	{
		if($this->handle !== null)
		{
			fclose($this->handle);
		}
	}
	
	public function stream_flush(): bool
	{
		return $this->handle === null || fflush($this->handle);
	}
	
	public function stream_stat(): array|false
	{
		if(self::$fstats !== '' && str_contains($this->real, self::$fstats))
		{
			self::event('fstat ' . basename($this->real));
		}
		
		return $this->data !== null ? ['size' => strlen($this->data)] : fstat($this->handle);
	}
	
	public function stream_seek(
		int $offset,
		int $whence,
	): bool
	{
		return $this->handle !== null && fseek($this->handle, $offset, $whence) === 0;
	}
	
	public function stream_tell(): int
	{
		return $this->handle !== null ? (int)ftell($this->handle) : $this->at;
	}
	
	public function stream_truncate(
		int $size,
	): bool
	{
		return $this->handle !== null && ftruncate($this->handle, $size);
	}
	
	public function stream_set_option(
		int $option,
		int $first,
		?int $second,
	): bool
	{
		return false;
	}
	
	public function stream_lock(
		int $operation,
	): bool
	{
		$asks = $operation !== 0 && ($operation & ~LOCK_NB) !== LOCK_UN;
		if($asks && isset(self::$onLock[$this->real]))
		{
			$meanwhile = self::$onLock[$this->real];
			unset(self::$onLock[$this->real]);
			$meanwhile();
		}
		if($asks)
		{
			$name = basename($this->real);
			self::$asked[$name] = (self::$asked[$name] ?? 0) + 1;
		}
		if($asks && self::$busy !== '' && basename($this->real) === self::$busy)
		{
			return self::held();
		}
		if(self::$locks)
		{
			// PHP asks with no operation whether the stream locks at all
			$locked = $this->handle !== null && ($operation === 0 || flock($this->handle, $operation));
			if($locked && $operation !== 0)
			{
				self::event((($operation & ~LOCK_NB) === LOCK_UN ? 'unlock ' : 'lock ') . basename($this->real));
			}
			
			return $locked;
		}
		// fails as a file system without locks fails it: a missing file's error, never "held by another" (EWOULDBLOCK)
		@fopen($this->real . '.absent' . DIRECTORY_SEPARATOR . 'none', 'r');
		
		return false;
	}
	
	public function url_stat(
		string $path,
		int $flags,
	): array|false
	{
		$real = self::real($path);
		if(self::$throws !== '' && str_contains($real, self::$throws))
		{
			throw new RuntimeException('the store threw on ' . $path);
		}
		if(self::$stats !== '' && str_contains($real, self::$stats))
		{
			self::event('stat ' . basename($real));
		}
		
		$stat = file_exists($real) ? stat($real) : false;
		if(is_array($stat) && self::$links !== '' && ($flags & STREAM_URL_STAT_LINK) !== 0 && str_contains($real, self::$links))
		{
			$stat[2] = $stat['mode'] = ($stat['mode'] & ~0170000) | 0120000;
		}
		if(self::$readOnly && is_dir($real))
		{
			// no write bit for anyone, as for a directory owned by another user
			$stat[2] = $stat['mode'] = $stat['mode'] & ~0222;
		}
		
		return $stat;
	}
	
	public function unlink(
		string $path,
	): bool
	{
		$removed = self::$readOnly === false && @unlink(self::real($path));
		if($removed)
		{
			self::event('remove ' . basename(self::real($path)));
		}
		
		return $removed;
	}
	
	public function rename(
		string $from,
		string $to,
	): bool
	{
		$renamed = self::$renames && self::$readOnly === false && @rename(self::real($from), self::real($to));
		if($renamed)
		{
			self::event('rename ' . basename(self::real($from)) . ' ' . basename(self::real($to)));
		}
		
		return $renamed;
	}
	
	public function dir_opendir(
		string $path,
		int $options,
	): bool
	{
		$real = self::real($path);
		if(self::$throws !== '' && str_contains($real, self::$throws))
		{
			throw new RuntimeException('the store threw on ' . $path);
		}
		$listing = self::$lists ? @opendir($real) : false;
		if($listing === false)
		{
			return false;
		}
		$this->listing = $listing;
		self::event('list ' . basename($real));
		
		return true;
	}
	
	public function dir_readdir(): string|false
	{
		$name = readdir($this->listing);
		
		return self::$unlisted !== '' && $name === self::$unlisted ? readdir($this->listing) : $name;
	}
	
	public function dir_rewinddir(): bool
	{
		rewinddir($this->listing);
		
		return true;
	}
	
	public function dir_closedir(): bool
	{
		closedir($this->listing);
		
		return true;
	}
	
	/**
	 * False, with the error a lock another process holds leaves (EWOULDBLOCK),
	 * which flock() reads to tell a held lock: a second handle on a side file
	 * is refused the lock the first one holds, the last call before the answer
	 */
	protected static function held(): bool
	{
		// this process's own: another process holding it would hold up the first lock below
		$side = self::side();
		if(self::$sides === [])
		{
			$holder = fopen($side, 'c');
			flock($holder, LOCK_EX);
			self::$sides[] = $holder;
		}
		$asker = fopen($side, 'c');
		self::$sides[] = $asker;
		flock($asker, LOCK_EX | LOCK_NB);
		
		return false;
	}
	
	/** the side file's handles closed, its lock let go first */
	public static function release(): void
	{
		if(self::$sides !== [])
		{
			flock(self::$sides[0], LOCK_UN);
		}
		foreach(self::$sides as $handle)
		{
			fclose($handle);
		}
		self::$sides = [];
		@unlink(self::side());
	}
	
	/** the side file held() locks, this process's own */
	protected static function side(): string
	{
		return sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-store-probe-held-' . getmypid() . '.lock';
	}
	
	/** $what added to $events where that is a list */
	protected static function event(
		string $what,
	): void
	{
		if(self::$events !== null)
		{
			self::$events[] = $what;
		}
	}
}

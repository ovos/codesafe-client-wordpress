<?php
declare(strict_types=1);

namespace Tests\Files;

use RuntimeException;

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
use function intdiv;
use function is_dir;
use function max;
use function min;
use function rename;
use function stat;
use function str_contains;
use function strlen;
use function substr;
use function unlink;

use const DIRECTORY_SEPARATOR;

/**
 * A store directory reached through `ovos-probe://<path>`, for the store tests:
 * every file operation goes to the real path, but where $locks is false
 * every flock() fails with no one holding the lock, as on a network file
 * system that cannot lock, and the next $torn reads of a file find only its
 * first half, as a reader meets a file a writer is in the middle of. Where
 * $throws names part of a file name, every open and stat of such a file
 * throws; $onRead runs another
 * process's work when a file is next opened to be read. Where $readOnly is
 * true the directories read as ones the web server cannot write: no file is
 * made, renamed or removed there, and one that is there is written in place.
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
	
	/** whether rename() can replace a file here */
	public static bool $renames = true;
	
	/** @var array<string, int> how often each real path was opened to be read */
	public static array $reads = [];
	
	/** part of a file name: every open and stat of such a file throws, as a stream layer or an error handler of the host may; '' for none */
	public static string $throws = '';
	
	/** @var array<string, callable(): void> run once when the real path given is next opened to be read: another process at work meanwhile */
	public static array $onRead = [];
	
	/** whether the directories here read as ones the web server cannot write, their files still its own */
	public static bool $readOnly = false;
	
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
		$reads = str_contains($mode, 'r') && str_contains($mode, '+') === false;
		if(self::$throws !== '' && str_contains($this->real, self::$throws))
		{
			throw new RuntimeException('the store threw on ' . $path);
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
		// a directory that cannot be written takes no new file
		if(self::$readOnly && $reads === false && file_exists($this->real) === false)
		{
			return false;
		}
		if($reads && self::$torn > 0 && file_exists($this->real))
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
		if(self::$locks)
		{
			// PHP asks with no operation whether the stream locks at all
			return $this->handle !== null && ($operation === 0 || flock($this->handle, $operation));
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
		
		$stat = file_exists($real) ? stat($real) : false;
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
		return self::$readOnly === false && @unlink(self::real($path));
	}
	
	public function rename(
		string $from,
		string $to,
	): bool
	{
		return self::$renames && self::$readOnly === false && @rename(self::real($from), self::real($to));
	}
}

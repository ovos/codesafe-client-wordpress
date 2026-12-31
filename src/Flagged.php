<?php
declare(strict_types=1);

namespace Ovos\Codesafe;

use Throwable;

use function __;
use function array_filter;
use function array_pop;
use function array_slice;
use function array_values;
use function base64_encode;
use function class_exists;
use function constant;
use function count;
use function defined;
use function explode;
use function file_get_contents;
use function function_exists;
use function gzencode;
use function hash;
use function in_array;
use function is_array;
use function is_file;
use function is_string;
use function json_encode;
use function ltrim;
use function method_exists;
use function preg_match;
use function preg_replace;
use function realpath;
use function register_shutdown_function;
use function str_contains;
use function str_replace;
use function strlen;
use function strtolower;
use function usort;
use function wp_remote_post;

use const JSON_UNESCAPED_SLASHES;
use const JSON_UNESCAPED_UNICODE;
use const PHP_SAPI;

/**
 * A file the integrity scan or the executed-file watch flagged, sent when
 * codesafe asks for it, so that a model there can say what it is.
 *
 * The answer to this site's own files report may name up to ASKS places
 * (`flagged_wanted`: an area and a path a report of this site named). At
 * the end of the same request the site reads those files and posts them in
 * one post; codesafe deletes each right after it was read.
 *
 * What never leaves: anything without such an ask; a file outside its
 * area's folder or reached through a link; a file with a credential's name
 * (kept()) or a private key in its bytes; a file larger than FILE_BYTES.
 * Where a file spells out one of this site's own secrets, the value is
 * masked. For a place that is not sent the post says why in one word.
 *
 * On unless CODESAFE_CODE is false in wp-config.php. Nothing is stored: an
 * ask that got no answer is named again in the answer to the next report.
 */
class Flagged
{
	public const DOOR = '/api/v1/ingest/flagged';
	
	public const PLATFORM = 'wordpress';
	
	/** The places one answer may name and one post carries */
	public const ASKS = 5;
	
	/** The largest file sent */
	public const FILE_BYTES = 65536;
	
	/** The longest path answered */
	public const PATH_BYTES = 512;
	
	/** The largest post: five files at FILE_BYTES that do not compress, and their places */
	public const POST_BYTES = 524288;
	
	/** The areas a file is asked from; the database's holds none */
	public const AREAS = ['root', 'uploads', 'content', 'plugins', 'core', 'themes'];
	
	/** why a place is not sent */
	public const GONE = 'gone';
	
	public const TOO_LARGE = 'too_large';
	
	public const SENSITIVE = 'sensitive';
	
	public const UNREADABLE = 'unreadable';
	
	public const OFF = 'off';
	
	/** Hidden folders whose every file stays, as codesafe's Security\Files\Reading::KEPT_DIRECTORIES */
	public const KEPT_DIRECTORIES = ['.ssh', '.aws', '.gnupg', '.git', '.svn', '.hg'];
	
	/** Hidden files that hold credentials, as codesafe's Security\Files\Reading::KEPT_NAMES */
	public const KEPT_NAMES = ['.npmrc', '.netrc', '.pgpass', '.my.cnf', '.git-credentials', '.dockercfg'];
	
	/** A name that holds this is WordPress's configuration or a copy, as codesafe's Reading::KEPT_WORD */
	public const KEPT_WORD = 'wp-config';
	
	/** How a copy's name ends, as codesafe's Reading::COPY_ENDING: it holds the credentials of its day */
	public const COPY_ENDING = '/(?:\.(?:bak|backup|old|orig|save|swp|swo|tmp|txt|copy|\d+)|~)+$/';
	
	/** A database's dump or file, a log and an archive, as codesafe's Reading::KEPT_ENDING: a site's data */
	public const KEPT_ENDING = '/\.(?:sql|sqlite3?|db|dump|log|zip|gz|tgz|tar|bz2|xz|zst|zstd|7z|rar)$/';
	
	/** The constants whose values are masked in a file that spells them out */
	public const SECRETS = [
		'DB_PASSWORD',
		'AUTH_KEY',
		'SECURE_AUTH_KEY',
		'LOGGED_IN_KEY',
		'NONCE_KEY',
		'AUTH_SALT',
		'SECURE_AUTH_SALT',
		'LOGGED_IN_SALT',
		'NONCE_SALT',
	];
	
	/** The shortest value masked: a shorter one stands in ordinary words too */
	public const SECRET_BYTES = 8;
	
	/** What stands where a secret's value stood */
	public const MASK = '[masked by the site]';
	
	/** @var list<array{area: string, path: string}> the places this request's answers named */
	protected array $asks = [];
	
	protected ?Scan $scan = null;
	
	public function __construct(
		protected Config $config,
	)
	{
	}
	
	public function register(): void
	{
		// a ScanRunner.php older than this file, met while an update copies the files, hands no answer on
		if(method_exists(ScanRunner::class, 'onFlagged') === false)
		{
			return;
		}
		
		ScanRunner::onFlagged([$this, 'hear']);
		// after the scan's and the watch's shutdown handlers, whose reports the asks answer
		register_shutdown_function(self::behindGuard([$this, 'work']));
	}
	
	/**
	 * Whether a flagged file may leave: CODESAFE_CODE not false, the plugin
	 * on and a codesafe to send to. A Config older than this file, met while
	 * an update copies the files, knows no such switch: off
	 */
	public function isEnabled(): bool
	{
		return method_exists($this->config, 'flagged')
			&& $this->config->flagged()
			&& $this->sends();
	}
	
	/** The settings page's line: what may leave, what never does, and the constant that keeps it here */
	public function status(): string
	{
		if(method_exists($this->config, 'flagged') === false || $this->config->flagged() === false)
		{
			return __(
				'off — no flagged file leaves this site: CODESAFE_CODE is false in wp-config.php.',
				'ovos-codesafe',
			);
		}
		
		return __('codesafe may ask for a file the integrity scan or the executed-file watch reported as urgent or high, so that a model there can say what it is: 64 KB at most, deleted there right after it was read; never a file with a credential\'s name, a copy of one, a database dump, a log, an archive or a file with a private key in it, and this site\'s own secrets masked. CODESAFE_CODE set to false in wp-config.php keeps every such file on this site.', 'ovos-codesafe');
	}
	
	/**
	 * A files answer's `flagged_wanted`: the first ASKS entries, each kept
	 * only when it is well-formed (ask()), a place once. Kept for this
	 * request alone. Never throws
	 */
	public function hear(
		mixed $wanted,
	): void
	{
		try
		{
			if(is_array($wanted) === false)
			{
				return;
			}
			
			foreach(array_slice(array_values($wanted), 0, static::ASKS) as $entry)
			{
				$ask = static::ask($entry);
				
				if($ask !== null
					&& in_array($ask, $this->asks, true) === false
					&& count($this->asks) < static::ASKS)
				{
					$this->asks[] = $ask;
				}
			}
		}
		catch(Throwable)
		{
			// telemetry must never break the host site
		}
	}
	
	/**
	 * Pure: one entry of `flagged_wanted` as {area, path}, null for
	 * anything else: an area that holds files, a relative path of steps
	 * that can each be a file's name, PATH_BYTES at most
	 *
	 * @return ?array{area: string, path: string}
	 */
	public static function ask(
		mixed $entry,
	): ?array
	{
		$area = is_array($entry) ? ($entry['area'] ?? null) : null;
		$path = is_array($entry) ? ($entry['path'] ?? null) : null;
		
		if(in_array($area, static::AREAS, true) === false
			|| is_string($path) === false
			|| strlen($path) > static::PATH_BYTES)
		{
			return null;
		}
		
		$steps = explode('/', $path);
		$named = array_filter($steps, Code::named(...));
		
		return count($named) === count($steps) ? ['area' => $area, 'path' => $path] : null;
	}
	
	/**
	 * The shutdown step: nothing without an ask, never on the CLI, never
	 * with the plugin off. The visitor is let go where PHP can, then the
	 * files are read and posted once; whatever the post's answer, the asks
	 * are over
	 */
	public function work(): void
	{
		try
		{
			$asks = $this->asks;
			$this->asks = [];
			
			if($asks === [] || $this->web() === false || $this->sends() === false)
			{
				return;
			}
			
			// the visitor has the response before a file is read, where PHP can let them go
			$this->release();
			$json = static::fitted($this->answer($asks));
			
			if($json !== null)
			{
				$this->transmit($this->config->url() . static::DOOR, $json);
			}
		}
		catch(Throwable)
		{
			// telemetry must never break the host site
		}
	}
	
	/**
	 * The post for the places asked: each as its file, or among the
	 * withheld with the word why
	 *
	 * @param list<array{area: string, path: string}> $asks
	 * @return array{platform: string, client: string, files: list<array>, withheld: list<array>}
	 */
	public function answer(
		array $asks,
	): array
	{
		$enabled = $this->isEnabled();
		$roots = $enabled ? $this->roots() : [];
		$secrets = $enabled ? $this->secrets() : [];
		$files = [];
		$withheld = [];
		
		foreach($asks as $ask)
		{
			$packed = $enabled ? $this->packed($roots, $secrets, $ask['area'], $ask['path']) : static::OFF;
			
			if(is_array($packed))
			{
				$files[] = $ask + $packed;
				
				continue;
			}
			
			$withheld[] = $ask + ['why' => $packed];
		}
		
		return [
			'platform' => static::PLATFORM,
			'client' => 'wordpress/' . Plugin::VERSION,
			'files' => $files,
			'withheld' => $withheld,
		];
	}
	
	/**
	 * Pure: the post as JSON within POST_BYTES, the last file left out
	 * until it fits: codesafe names a place that got no answer again.
	 * Null where nothing is left to say or the post does not encode
	 */
	public static function fitted(
		array $post,
	): ?string
	{
		while(true)
		{
			if($post['files'] === [] && $post['withheld'] === [])
			{
				return null;
			}
			
			$json = json_encode($post, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
			
			if(is_string($json) && strlen($json) <= static::POST_BYTES)
			{
				return $json;
			}
			
			if($post['files'] === [])
			{
				return null;
			}
			
			array_pop($post['files']);
		}
	}
	
	/**
	 * One place as what is sent, or the word why it is not: its bytes with
	 * this site's secrets masked, their hash, gzipped where PHP can
	 *
	 * @param array<string, string> $roots
	 * @param list<string> $secrets
	 * @return array{sha256: string, gz?: string, raw?: string}|string
	 */
	protected function packed(
		array $roots,
		array $secrets,
		string $area,
		string $path,
	): array|string
	{
		if(static::kept($path))
		{
			return static::SENSITIVE;
		}
		
		$base = static::base($roots, $area);
		$full = $base === null ? null : Code::inside($base, $path);
		
		if($full === null || is_file($full) === false)
		{
			return static::GONE;
		}
		
		$bytes = $this->read($full);
		
		if($bytes === null)
		{
			return static::UNREADABLE;
		}
		
		if(strlen($bytes) > static::FILE_BYTES)
		{
			return static::TOO_LARGE;
		}
		
		// an emptied file holds nothing of what was flagged
		if($bytes === '')
		{
			return static::GONE;
		}
		
		if(preg_match(Code::PRIVATE_KEY, $bytes) === 1)
		{
			return static::SENSITIVE;
		}
		
		$bytes = static::masked($bytes, $secrets);
		$sent = ['sha256' => hash('sha256', $bytes)];
		$packed = $this->zlib() ? @gzencode($bytes, 6) : false;
		
		return is_string($packed)
			? $sent + ['gz' => base64_encode($packed)]
			: $sent + ['raw' => base64_encode($bytes)];
	}
	
	/** A file's first FILE_BYTES and one byte more, which says it is larger; null where it does not read */
	protected function read(
		string $full,
	): ?string
	{
		$bytes = @file_get_contents($full, false, null, 0, static::FILE_BYTES + 1);
		
		return is_string($bytes) ? $bytes : null;
	}
	
	/**
	 * Pure: whether a path's content stays on the site by its name, as
	 * codesafe's Security\Files\Reading::kept(): a credential's name
	 * (Code::SENSITIVE_NAME) with or without a leading dot, a copy of one
	 * (COPY_ENDING), a copy of WordPress's configuration under any name
	 * (KEPT_WORD), a database's dump, a log or an archive (KEPT_ENDING) or
	 * a copy of one, a folder of credentials hidden or not, a hidden folder
	 * or file of KEPT_*. Any other hidden file is read: a dropped script
	 * hides behind a dot. The names the rule knows are ASCII, so they are
	 * compared without mbstring, which a host may lack
	 */
	public static function kept(
		string $path,
	): bool
	{
		$segments = explode('/', $path);
		$name = (string)array_pop($segments);
		
		foreach($segments as $segment)
		{
			$segment = strtolower($segment);
			$bare = ltrim($segment, '.');
			
			if(in_array($bare, Code::SENSITIVE_DIRECTORIES, true)
				|| in_array($segment, static::KEPT_DIRECTORIES, true))
			{
				return true;
			}
		}
		
		$name = strtolower($name);
		$bare = ltrim($name, '.');
		// a copy is judged by the name it was copied from
		$copied = (string)preg_replace(static::COPY_ENDING, '', $bare);
		
		return in_array($name, static::KEPT_NAMES, true)
			|| str_contains($name, static::KEPT_WORD)
			|| preg_match(static::KEPT_ENDING, $copied) === 1
			|| preg_match(Code::SENSITIVE_NAME, $name) === 1
			|| preg_match(Code::SENSITIVE_NAME, $bare) === 1
			|| preg_match(Code::SENSITIVE_NAME, $copied) === 1;
	}
	
	/**
	 * Pure: $bytes with every secret's value replaced by MASK, the longest
	 * first, so a value that holds another is masked whole
	 *
	 * @param list<string> $secrets
	 */
	public static function masked(
		string $bytes,
		array $secrets,
	): string
	{
		usort($secrets, static fn(string $a, string $b): int => strlen($b) <=> strlen($a));
		
		return str_replace($secrets, static::MASK, $bytes);
	}
	
	/**
	 * The values a file must not carry out: the constants of SECRETS as
	 * wp-config.php defines them and this site's codesafe key, each from
	 * SECRET_BYTES on
	 *
	 * @return list<string>
	 */
	protected function secrets(): array
	{
		$values = [$this->config->apiKey()];
		
		foreach(static::SECRETS as $name)
		{
			$values[] = defined($name) ? constant($name) : '';
		}
		
		$long = static fn(mixed $value): bool => is_string($value) && strlen($value) >= static::SECRET_BYTES;
		
		return array_values(array_filter($values, $long));
	}
	
	/**
	 * Pure but for the file system: the resolved folder an area's paths
	 * are relative to, as the scan reports them (Scan::start()); null for
	 * an area without one
	 *
	 * @param array<string, string> $roots
	 */
	protected static function base(
		array $roots,
		string $area,
	): ?string
	{
		$root = match($area)
		{
			'uploads', 'content', 'plugins', 'themes' => $roots[$area] ?? '',
			'root', 'core' => $roots['root'] ?? '',
			default => '',
		};
		$resolved = $root === '' ? false : realpath($root);
		
		return is_string($resolved) ? $resolved : null;
	}
	
	/**
	 * The area roots as the scan names them
	 *
	 * @return array<string, string>
	 */
	protected function roots(): array
	{
		$this->scan??= new Scan($this->config);
		
		return $this->scan->roots();
	}
	
	/** the plugin on and a codesafe to post to */
	protected function sends(): bool
	{
		return $this->config->enabled()
			&& $this->config->url() !== ''
			&& $this->config->apiKey() !== '';
	}
	
	/** WordPress's HTTP API, the one way out */
	protected function transmit(
		string $url,
		string $json,
	): void
	{
		wp_remote_post($url, [
			'timeout' => 5,
			// never followed: a redirect would carry the key and the files on to wherever it points
			'redirection' => 0,
			'limit_response_size' => 4096,
			'headers' => [
				'Content-Type' => 'application/json',
				'X-Codesafe-Key' => $this->config->apiKey(),
				'X-Console-Key' => $this->config->apiKey(),
			],
			'body' => $json,
			'sslverify' => (bool)Legacy::filter('ovos_codesafe_sslverify', true),
		]);
	}
	
	/** whether a web server's PHP runs this request: on the command line no report is answered */
	protected function web(): bool
	{
		return PHP_SAPI !== 'cli';
	}
	
	/** the visitor let go where PHP can (Sender::releaseVisitor()); elsewhere the post is made as the scan's is */
	protected function release(): void
	{
		if(method_exists(Sender::class, 'releaseVisitor'))
		{
			Sender::releaseVisitor();
		}
	}
	
	/** whether this PHP can gzip */
	protected function zlib(): bool
	{
		return function_exists('gzencode');
	}
	
	/**
	 * $callback behind a Guard, or as it is where Guard's file is not there:
	 * an update that copies the files one by one can bring this file before it
	 */
	protected static function behindGuard(
		callable $callback,
	): callable
	{
		return class_exists(Guard::class) ? new Guard($callback) : $callback;
	}
}

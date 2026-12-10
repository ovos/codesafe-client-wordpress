<?php
declare(strict_types=1);

namespace Tests\Files;

use Closure;
use Ovos\Codesafe\Code;
use Ovos\Codesafe\Config;
use Ovos\Codesafe\Inventory;
use RuntimeException;

use function array_is_list;
use function base64_decode;
use function count;
use function gzdecode;
use function hash;
use function in_array;
use function is_array;
use function is_bool;
use function is_int;
use function is_string;
use function json_decode;
use function json_encode;
use function preg_match;
use function str_replace;
use function strcmp;
use function strlen;
use function substr_count;

/**
 * The site's own list as a test sets it: the plugins and themes the
 * inventory report would name
 */
class TestCodeInventory extends Inventory
{
	/** @var array<string, array<string, string>> plugin file => headers */
	public array $installedPlugins = [];
	
	/** @var array<string, array<string, string>> stylesheet => headers */
	public array $installedThemes = [];
	
	/** the lists cannot be read: plugins() throws */
	public bool $broken = false;
	
	/** how often the lists were read */
	public int $reads = 0;
	
	public function __construct()
	{
		parent::__construct(new Config);
	}
	
	protected function plugins(): array
	{
		$this->reads++;
		
		if($this->broken)
		{
			throw new RuntimeException('the plugin list does not read');
		}
		
		return $this->installedPlugins;
	}
	
	protected function themes(): array
	{
		return $this->installedThemes;
	}
	
	/** apply() from outside: codesafe's answer to a report */
	public function codesafeAnswers(
		string $body,
	): void
	{
		$this->apply($body);
	}
}

/**
 * Code with its seams open: where the folders are, whether this is a web
 * request whose visitor PHP can let go, what was read and posted and in
 * which order, and a console that answers
 */
class TestCode extends Code
{
	public bool $onWeb = true;
	
	public bool $canRelease = true;
	
	/** whether the release let the visitor go */
	public bool $lets = true;
	
	public bool $hasZlib = true;
	
	public string $plugins = '';
	
	public string $themes = '';
	
	public ?CodeConsole $console = null;
	
	/** @var list<string> `release`, `read <path>` and `post`, in order */
	public array $events = [];
	
	/** @var list<array{0: string, 1: string}> every [url, body] handed to the transport */
	public array $sent = [];
	
	/** what happens on the site while a file is read: run before each read */
	public ?Closure $meanwhile = null;
	
	/** the transport is WordPress's own, the shim's */
	public bool $wire = false;
	
	protected function web(): bool
	{
		return $this->onWeb;
	}
	
	protected function releasable(): bool
	{
		return $this->canRelease;
	}
	
	protected function release(): bool
	{
		$this->events[] = 'release';
		
		return $this->lets;
	}
	
	protected function root(
		string $type,
		string $key,
	): string
	{
		return $type === self::TYPE_PLUGIN ? $this->plugins : $this->themes;
	}
	
	protected function zlib(): bool
	{
		return $this->hasZlib;
	}
	
	protected function read(
		string $full,
	): string|false|null
	{
		$this->events[] = 'read ' . str_replace('\\', '/', $full);
		
		if($this->meanwhile !== null)
		{
			($this->meanwhile)($full);
		}
		
		return parent::read($full);
	}
	
	protected function transmit(
		string $url,
		string $json,
	): array
	{
		$this->events[] = 'post';
		$this->sent[] = [$url, $json];
		
		if($this->wire || $this->console === null)
		{
			return parent::transmit($url, $json);
		}
		
		return $this->console->answer($url, $json);
	}
	
	/** the lock, taken as a request takes it */
	public function take(): bool
	{
		return $this->lock();
	}
	
	/** whether the lock just taken was a dead request's */
	public function tookOver(): bool
	{
		return $this->tookOver;
	}
	
	/** one post as a step makes it */
	public function send(
		array $body,
	): array
	{
		return $this->post($body);
	}
}

/** a Config whose CODESAFE_CODE is the constant a test names */
class TestCodeConfig extends Config
{
	public string $constant = '';
	
	public function constantName(
		string $key,
	): string
	{
		return $key === 'code' && $this->constant !== '' ? $this->constant : parent::constantName($key);
	}
}

/**
 * Code whose request ends inside its step, as one that ran out of memory
 * or time does: nothing after the step runs, and its lock stays
 */
class TestCodeDying extends TestCode
{
	protected bool $dead = false;
	
	protected function step(
		array $state,
		int $now,
	): array
	{
		$this->events[] = 'step';
		$this->dead = true;
		
		throw new RuntimeException('the request ends here');
	}
	
	protected function store(
		array $state,
	): void
	{
		if($this->dead === false)
		{
			parent::store($state);
		}
	}
	
	protected function unlock(): void
	{
		if($this->dead === false)
		{
			parent::unlock();
		}
	}
}

/** Code whose walk handles one name a request */
class TestCodeSlow extends TestCode
{
	protected const BUDGET_MS = 0;
}

/** Code with caps a small fixture reaches */
class TestCodeTight extends TestCode
{
	public const LISTED = 3;
	
	public const HITS = 2;
}

/** Code whose walk stops at few names and few folders */
class TestCodeNarrow extends TestCode
{
	public const ENTRIES = 12;
}

/** Code that keeps few folders waiting, lists short paths and goes few steps deep */
class TestCodeShallow extends TestCode
{
	public const QUEUED = 2;
	
	public const PATH_BYTES = 24;
	
	public const DEPTH = 3;
}

/** Code whose posts are small: a list goes in parts, files a few a post */
class TestCodeSmallPosts extends TestCode
{
	public const POST_BYTES = 1536;
	
	protected const ENVELOPE_BYTES = 1024;
	
	public const PARTS = 4;
}

/**
 * A console that answers as codesafe's code door (`/api/v1/ingest/code`) does: it
 * refuses what the format refuses (`400`, the reason kept in $refused), an
 * ask that is not open (`409`), and answers the last part of a list with
 * the files it wants. What it took is kept for the tests
 */
class CodeConsole
{
	/** @var array<string, array{type: string, slug: string, version: string}> the open asks */
	public array $asks = [];
	
	/** @var array<string, list<string>|Closure> per ask the paths wanted, or a function of the listed files */
	public array $want = [];
	
	/** @var array<string, array{files: list<array>, hits: array, skipped: array, complete: bool, parts: int}> */
	public array $lists = [];
	
	/** @var array<string, list<array>> the files of the parts taken so far */
	public array $pending = [];
	
	/** @var array<string, array<string, string>> per ask the bytes kept, by path */
	public array $files = [];
	
	/** @var array<string, list<array{path: string, why: string}>> */
	public array $withheld = [];
	
	/** @var array<string, bool> the asks whose last files post came */
	public array $ended = [];
	
	/** @var list<array> every body, decoded */
	public array $posts = [];
	
	/** @var list<string> every body, as sent */
	public array $bodies = [];
	
	/** @var list<string> why a post was refused */
	public array $refused = [];
	
	/** @var list<int> the statuses to answer the next posts with, in place of taking them; 0 is no answer */
	public array $fail = [];
	
	/** what the last list part is answered with, in place of the wanted files */
	public ?string $answerWith = null;
	
	/**
	 * @return array{status: int, body: string}
	 */
	public function answer(
		string $url,
		string $body,
	): array
	{
		$this->bodies[] = $body;
		$post = json_decode($body, true);
		$this->posts[] = is_array($post) ? $post : [];
		
		if($this->fail !== [])
		{
			$status = $this->fail[0];
			$this->fail = array_slice_from($this->fail, 1);
			
			return ['status' => $status, 'body' => ''];
		}
		
		$why = $this->refusal($url, $body, $post);
		
		if($why !== null)
		{
			$this->refused[] = $why;
			
			return ['status' => 400, 'body' => (string)json_encode(['success' => false, 'error' => 'refused'])];
		}
		
		$open = $this->asks[$post['ask']] ?? null;
		
		if($open === null || $open !== $post['item'])
		{
			return ['status' => 409, 'body' => (string)json_encode(['success' => false, 'error' => 'not asked'])];
		}
		
		return $post['kind'] === Code::KIND_LIST ? $this->list($post) : $this->files($post);
	}
	
	/** why the format refuses a post, null for one it takes */
	protected function refusal(
		string $url,
		string $body,
		mixed $post,
	): ?string
	{
		return match(true)
		{
			preg_match('~/api/v1/ingest/code$~', $url) !== 1 => 'another door',
			strlen($body) > 262144 => 'a post past 256 KB',
			is_array($post) === false => 'no JSON',
			($post['v'] ?? null) !== 1 || ($post['type'] ?? null) !== 'code' => 'not a code post',
			($post['platform'] ?? null) !== 'wordpress' => 'no platform',
			preg_match('~^wordpress/\d+\.\d+\.\d+$~', (string)($post['client'] ?? '')) !== 1 => 'no client',
			is_string($post['ask'] ?? null) === false || preg_match('~^[0-9a-f]{16}$~D', $post['ask']) !== 1 => 'no ask',
			is_array($post['item'] ?? null) === false || count($post['item']) !== 3 => 'no item',
			($post['kind'] ?? null) === Code::KIND_LIST => $this->listRefusal($post),
			($post['kind'] ?? null) === Code::KIND_FILES => $this->filesRefusal($post),
			default => 'no kind',
		};
	}
	
	protected function listRefusal(
		array $post,
	): ?string
	{
		$part = $post['part'] ?? null;
		$parts = $post['parts'] ?? null;
		$files = $post['files'] ?? null;
		
		if(is_int($part) === false || is_int($parts) === false || $part < 1 || $parts > 8 || $part > $parts)
		{
			return 'parts';
		}
		
		if($part !== count($this->pendingOf($post['ask'])) + 1)
		{
			return 'a part out of turn';
		}
		
		if(is_array($files) === false || array_is_list($files) === false)
		{
			return 'no files';
		}
		
		foreach($files as $file)
		{
			$shaped = is_array($file) && count($file) === 3 && is_string($file[0]) && is_int($file[1]) && is_string($file[2]);
			
			if($shaped === false || self::path($file[0]) === false || preg_match('~^[0-9a-f]{64}$~D', $file[2]) !== 1)
			{
				return 'a file row';
			}
		}
		
		$last = $part === $parts;
		$carries = isset($post['hits']) || isset($post['skipped']) || isset($post['complete']);
		
		if($last === false)
		{
			return $carries ? 'the end in a part that is not the last' : null;
		}
		
		$skipped = $post['skipped'] ?? null;
		$words = ['not_code', 'dropped', 'too_large', 'sensitive', 'unreadable', 'over'];
		
		if(is_array($post['hits'] ?? null) === false || is_bool($post['complete'] ?? null) === false)
		{
			return 'the last part without its end';
		}
		
		if(is_array($skipped) === false || array_keys_of($skipped) !== $words)
		{
			return 'skipped';
		}
		
		return null;
	}
	
	protected function filesRefusal(
		array $post,
	): ?string
	{
		if(is_array($post['files'] ?? null) === false || is_array($post['withheld'] ?? null) === false)
		{
			return 'no files';
		}
		
		if(is_bool($post['last'] ?? null) === false)
		{
			return 'no last';
		}
		
		foreach($post['files'] as $file)
		{
			$packed = is_array($file) && (is_string($file['gz'] ?? null) xor is_string($file['raw'] ?? null));
			
			if($packed === false || is_string($file['path'] ?? null) === false || is_string($file['sha256'] ?? null) === false)
			{
				return 'a file';
			}
		}
		
		foreach($post['withheld'] as $row)
		{
			$why = is_array($row) ? ($row['why'] ?? null) : null;
			
			if(is_string($row['path'] ?? null) === false || in_array($why, ['changed', 'gone', 'too_large', 'sensitive'], true) === false)
			{
				return 'a withheld row';
			}
		}
		
		return null;
	}
	
	/** a path as a list may name it: 1 to 512 bytes, no control character, no empty, `.` or `..` step */
	public static function path(
		string $path,
	): bool
	{
		return strlen($path) >= 1
			&& strlen($path) <= 512
			&& preg_match('~[\x00-\x1F\x7F\\\\]~', $path) !== 1
			&& preg_match('~(?:^|/)(?:\.\.?)?(?:/|$)~', $path) !== 1;
	}
	
	/** @return list<array> */
	protected function pendingOf(
		string $ask,
	): array
	{
		return $this->pending[$ask] ?? [];
	}
	
	protected function list(
		array $post,
	): array
	{
		$ask = $post['ask'];
		$this->pending[$ask][] = $post['files'];
		
		if($post['part'] !== $post['parts'])
		{
			return ['status' => 202, 'body' => (string)json_encode(['success' => true, 'accepted' => 1])];
		}
		
		$files = [];
		
		foreach($this->pending[$ask] as $part)
		{
			foreach($part as $file)
			{
				$files[] = $file;
			}
		}
		
		unset($this->pending[$ask]);
		$this->lists[$ask] = [
			'files' => $files,
			'hits' => $post['hits'],
			'skipped' => $post['skipped'],
			'complete' => $post['complete'],
			'parts' => $post['parts'],
		];
		$want = $this->want[$ask] ?? [];
		$want = $want instanceof Closure ? $want($files) : $want;
		
		return [
			'status' => 202,
			'body' => $this->answerWith ?? (string)json_encode(['success' => true, 'accepted' => 1, 'want' => $want]),
		];
	}
	
	protected function files(
		array $post,
	): array
	{
		$ask = $post['ask'];
		$listed = [];
		
		foreach($this->lists[$ask]['files'] ?? [] as $file)
		{
			$listed[$file[0]] = $file[2];
		}
		
		$kept = 0;
		$refused = [];
		
		foreach($post['files'] as $file)
		{
			$bytes = isset($file['gz']) ? @gzdecode((string)base64_decode($file['gz'], true)) : base64_decode($file['raw'], true);
			$named = $listed[$file['path']] ?? null;
			
			// kept only when the bytes hash to what the list said of that path
			if(is_string($bytes) === false || $named === null || hash('sha256', $bytes) !== $named || $file['sha256'] !== $named)
			{
				$refused[] = $file['path'];
				
				continue;
			}
			
			$this->files[$ask][$file['path']] = $bytes;
			$kept++;
		}
		
		foreach($post['withheld'] as $row)
		{
			$this->withheld[$ask][] = $row;
		}
		
		if($post['last'])
		{
			$this->ended[$ask] = true;
		}
		
		$this->refused = [...$this->refused, ...$refused];
		
		return ['status' => 202, 'body' => (string)json_encode(['success' => true, 'accepted' => $kept] + ($refused === [] ? [] : ['refused' => $refused]))];
	}
	
	/** whether a list is in the order a list keeps: the shallowest first, then by name */
	public static function ordered(
		array $files,
	): bool
	{
		foreach($files as $index => $file)
		{
			$before = $files[$index - 1] ?? null;
			
			if($before === null)
			{
				continue;
			}
			
			$depth = substr_count($before[0], '/') <=> substr_count($file[0], '/');
			
			if($depth > 0 || ($depth === 0 && strcmp($before[0], $file[0]) >= 0))
			{
				return false;
			}
		}
		
		return true;
	}
}

/** a list without its first $from entries */
function array_slice_from(
	array $list,
	int $from,
): array
{
	$rest = [];
	
	foreach($list as $index => $value)
	{
		if($index >= $from)
		{
			$rest[] = $value;
		}
	}
	
	return $rest;
}

/** an array's keys as a list of strings */
function array_keys_of(
	array $values,
): array
{
	$keys = [];
	
	foreach($values as $key => $value)
	{
		$keys[] = (string)$key;
	}
	
	return $keys;
}

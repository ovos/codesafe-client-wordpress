<?php
declare(strict_types=1);

namespace Ovos\Codesafe;

use Throwable;

use function __;
use function add_option;
use function array_filter;
use function array_key_last;
use function array_keys;
use function array_pop;
use function array_shift;
use function array_slice;
use function array_values;
use function base64_encode;
use function class_exists;
use function clearstatcache;
use function count;
use function defined;
use function delete_option;
use function dirname;
use function end;
use function explode;
use function file_exists;
use function file_get_contents;
use function function_exists;
use function get_option;
use function get_theme_root;
use function gzencode;
use function hash;
use function in_array;
use function is_array;
use function is_dir;
use function is_file;
use function is_int;
use function is_link;
use function is_object;
use function is_scalar;
use function is_string;
use function is_wp_error;
use function json_decode;
use function json_encode;
use function method_exists;
use function microtime;
use function pathinfo;
use function preg_match;
use function realpath;
use function register_shutdown_function;
use function scandir;
use function sort;
use function sprintf;
use function str_ends_with;
use function str_replace;
use function str_starts_with;
use function strcmp;
use function stripos;
use function strlen;
use function strtolower;
use function substr_count;
use function time;
use function uasort;
use function update_option;
use function usort;
use function wp_cache_delete;
use function wp_remote_post;
use function wp_remote_retrieve_body;
use function wp_remote_retrieve_response_code;

use const DIRECTORY_SEPARATOR;
use const JSON_UNESCAPED_SLASHES;
use const JSON_UNESCAPED_UNICODE;
use const PATHINFO_EXTENSION;
use const PHP_INT_MAX;
use const PHP_SAPI;
use const SORT_STRING;
use const WP_PLUGIN_DIR;

/**
 * The code of a plugin or theme, sent when codesafe asks for it.
 *
 * A paid plugin's code is in no public repository, so codesafe cannot read
 * what a fix changed. The answer to this site's own inventory report may
 * name up to three asks (`code_wanted`): a plugin or theme this site reports,
 * at the version it reports. For one ask at a time the site walks that one
 * folder after a response went out, half a second a request, and posts the
 * list of its code files with their sizes and hashes; codesafe's answer names
 * the files it wants, and the site posts those, a few a post.
 *
 * What never leaves: anything without such an ask; a file outside the
 * item's folder or reached through a link; a file with a credential's name
 * or a private key in its bytes; anything that is no code, lies in a folder
 * a request never runs, or is larger than FILE_BYTES. The caps (LISTED,
 * WANT_FILES, WANT_BYTES, POST_BYTES, ASKS_DAY) hold whatever codesafe's
 * answer says.
 *
 * On while the inventory is sent; CODESAFE_CODE false in wp-config.php keeps
 * the code on the site. One option holds the asks and the walk's position.
 */
class Code
{
	/**
	 * {asks: id => {type, slug, version, terms, heard, done?}, starts: the
	 * times asks were begun in the last day, work: the ask in work with the
	 * walk's position, the list or the wanted files, retries, retry_at, died:
	 * the requests in a row that ended inside a step}
	 */
	public const OPTION = 'ovos_codesafe_code';
	
	public const LOCK = 'ovos_codesafe_code_lock';
	
	/** A lock older than this was left by a request that died mid-step */
	protected const LOCK_TTL = 90;
	
	/** The requests in a row that may end inside a step before its ask is given up */
	protected const DEATHS = 3;
	
	/** Milliseconds of the walk a request spends after its response went out */
	protected const BUDGET_MS = 500;
	
	public const DOOR = '/api/v1/ingest/code';
	
	public const TYPE_PLUGIN = 'plugin';
	
	public const TYPE_THEME = 'theme';
	
	public const KIND_LIST = 'list';
	
	public const KIND_FILES = 'files';
	
	public const STEP_WALK = 'walk';
	
	public const STEP_LIST = 'list';
	
	public const STEP_FILES = 'files';
	
	/** why a file of the folder is not listed */
	public const NOT_CODE = 'not_code';
	
	public const DROPPED = 'dropped';
	
	public const TOO_LARGE = 'too_large';
	
	public const SENSITIVE = 'sensitive';
	
	public const UNREADABLE = 'unreadable';
	
	public const OVER = 'over';
	
	/** why a wanted file is not sent, beside TOO_LARGE and SENSITIVE */
	public const CHANGED = 'changed';
	
	public const GONE = 'gone';
	
	public const DAY = 86400;
	
	/** Seconds after which an ask is forgotten, whatever became of it */
	public const FORGET = 604800;
	
	/** The asks read from one answer */
	public const ASKS_ANSWER = 3;
	
	/** The asks kept at once, the finished ones included */
	public const ASKS_KEPT = 12;
	
	/** The asks begun within a day */
	public const ASKS_DAY = 6;
	
	/** The files one list names */
	public const LISTED = 3000;
	
	/** The names one walk looks at */
	public const ENTRIES = 20000;
	
	/** The folders one walk keeps waiting */
	public const QUEUED = 2000;
	
	/** The largest file listed or sent, in bytes */
	public const FILE_BYTES = 1048576;
	
	/** The files sent for one ask, and their bytes by the list's sizes */
	public const WANT_FILES = 120;
	
	public const WANT_BYTES = 6291456;
	
	/** The largest post, in bytes: the limit of every post of the plugin */
	public const POST_BYTES = 262144;
	
	/** The room a post keeps for everything but its files */
	protected const ENVELOPE_BYTES = 2048;
	
	/** The parts one list is sent in */
	public const PARTS = 8;
	
	/** The files named for one term, and the bytes all hits may take in the last part */
	public const HITS = 50;
	
	protected const HITS_BYTES = 65536;
	
	public const TERMS = 12;
	
	/** A listed path's bytes and steps */
	public const PATH_BYTES = 512;
	
	public const DEPTH = 32;
	
	/** The bytes read of codesafe's answer: 120 paths of 512 bytes fit twice */
	protected const ANSWER_BYTES = 131072;
	
	/** A post that was not sent: its body could not be written or is larger than POST_BYTES */
	protected const UNSENDABLE = -1;
	
	/** The extensions of code, as codesafe's Learn\Advisory::KEEP */
	public const KEEP = ['php', 'phtml', 'inc', 'js', 'mjs', 'twig', 'blade'];
	
	/** What a request never runs, as codesafe's Platforms\Wordpress\FixSource::DROPS */
	public const DROPS = [
		'~\.asset\.php$~i',
		'~\.min\.(?:js|css)$~i',
		'~(?:^|/)(?:assets|build|dist|vendor|node_modules|languages)/~i',
	];
	
	/** The names of files that hold credentials, as codesafe's Github\CodeContext::SENSITIVE_NAME */
	public const SENSITIVE_NAME = '~^(?:'
		. '.+\.(?:pem|key|p12|pfx|jks|keystore|ppk|kdbx|asc|gpg|crt|cer|der)|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?'
		. '|.*\.env(?:\..+)?|env\.(?:php|js|json|ya?ml)|.+\.(?:enc|secret|secrets)'
		. '|(?:.*[._-])?(?:secrets?|credentials?|passwords?|tokens?)(?:[._-].*)?\.(?:json|ya?ml|xml|ini|toml|properties|txt|conf|cfg)'
		. '|wp-config(?:-.+)?\.php|configuration\.php|localsettings\.php|settings(?:\.local)?\.php|local\.xml'
		. '|database\.ya?ml|parameters\.ya?ml|secrets\.ya?ml|master\.key|auth\.json|config\.inc\.php'
		. '|environments\.ya?ml|application\.properties|appsettings(?:\..+)?\.json|web\.config|htpasswd|shadow'
		. '|service[-_]?account.*\.json|.*firebase.*\.json|terraform\.tfstate(?:\.backup)?|.+\.tfvars'
		. '|(?:local[._-])?(?:settings|config)(?:[._-].+)?\.py|config\.php'
		. ')$~i';
		
	/** Folders whose every file is withheld, without case, as codesafe's SENSITIVE_DIRECTORIES */
	public const SENSITIVE_DIRECTORIES = ['secrets', 'secret', 'credentials', 'certs'];
	
	/** Folders that hold configuration, as written, as codesafe's CONFIG_DIRECTORIES */
	public const CONFIG_DIRECTORIES = ['config', 'configs', 'conf'];
	
	/** A folder whose Python files are settings, as codesafe's SETTINGS_DIRECTORY */
	public const SETTINGS_DIRECTORY = 'settings';
	
	/** The first line of a private key, PEM's or PGP's, anywhere in a file's bytes */
	protected const PRIVATE_KEY = '~-----BEGIN[^\r\n-]{0,40}PRIVATE KEY[^\r\n-]{0,12}-----~i';
	
	/**
	 * @var ?array<string, array{type: string, key: string, version: string}> the site's own list, read once a
	 * request
	 */
	protected ?array $installed = null;
	
	/** whether the lock this request holds was left by a request that ended inside its step */
	protected bool $tookOver = false;
	
	public function __construct(
		protected Config $config,
		protected Inventory $inventory,
	)
	{
	}
	
	public function register(): void
	{
		// after every other shutdown handler of the plugin: the least urgent thing a request does
		register_shutdown_function(self::behindGuard([$this, 'work']));
	}
	
	/**
	 * The inventory's switch, CODESAFE_CODE not false, the plugin on and a
	 * codesafe to send to. A Config older than this file, met while an
	 * update copies the files, knows no such switch: off
	 */
	public function isEnabled(): bool
	{
		return method_exists($this->config, 'code')
			&& $this->config->code()
			&& $this->config->enabled()
			&& $this->config->url() !== ''
			&& $this->config->apiKey() !== '';
	}
	
	/**
	 * The inventory answer's `code_wanted`: the first ASKS_ANSWER entries,
	 * each kept only when it is well-formed (ask()) and this site's own list
	 * holds that type and slug at exactly that version. An ask already known
	 * keeps its first record and time. Never throws. $now for the tests
	 */
	public function hear(
		mixed $wanted,
		?int $now = null,
	): void
	{
		try
		{
			if(is_array($wanted) === false || $wanted === [] || $this->isEnabled() === false)
			{
				return;
			}
			
			// a request in its step writes the state when it ends: codesafe names the ask again in its next answer
			if($this->lock() === false)
			{
				return;
			}
			
			try
			{
				$now??= time();
				wp_cache_delete(self::OPTION, 'options');
				$stored = $this->option();
				$state = static::forgotten($stored, $now);
				
				foreach(array_slice($wanted, 0, static::ASKS_ANSWER) as $entry)
				{
					$state = $this->heard($state, $entry, $now);
				}
				
				if($state !== $stored)
				{
					$this->store($state);
				}
			}
			finally
			{
				$this->unlock();
			}
		}
		catch(Throwable)
		{
			// telemetry must never break the host site
		}
	}
	
	/**
	 * The state with one entry of `code_wanted` kept, or as it was: the
	 * entry is not the format, its id is known, ASKS_KEPT are kept already,
	 * or the site's own list does not hold that item at that version (its
	 * next report says what it runs)
	 */
	protected function heard(
		array $state,
		mixed $entry,
		int $now,
	): array
	{
		$ask = static::ask($entry);
		
		if($ask === null || isset($state['asks'][$ask['ask']]) || count($state['asks']) >= static::ASKS_KEPT)
		{
			return $state;
		}
		
		$item = $this->installed()[$ask['type'] . '|' . $ask['slug']] ?? null;
		
		if($item === null || $item['version'] !== $ask['version'])
		{
			return $state;
		}
		
		$state['asks'][$ask['ask']] = [
			'type' => $ask['type'],
			'slug' => $ask['slug'],
			'version' => $ask['version'],
			'terms' => $ask['terms'],
			'heard' => $now,
		];
		
		return $state;
	}
	
	/**
	 * Pure: one entry of `code_wanted` as {ask, type, slug, version, terms},
	 * null for anything that is not exactly the format: an id of 16 lowercase
	 * hex characters, a plugin or a theme, a slug and a version in the
	 * inventory report's shapes, at most TERMS words of 4 to 64 characters
	 *
	 * @return ?array{ask: string, type: string, slug: string, version: string, terms: list<string>}
	 */
	public static function ask(
		mixed $entry,
	): ?array
	{
		if(is_array($entry) === false)
		{
			return null;
		}
		
		$id = $entry['ask'] ?? null;
		$type = $entry['type'] ?? null;
		$slug = $entry['slug'] ?? null;
		$version = $entry['version'] ?? null;
		$terms = $entry['terms'] ?? [];
		
		if(is_string($id) === false || preg_match('~^[0-9a-f]{16}$~D', $id) !== 1)
		{
			return null;
		}
		
		if(in_array($type, [self::TYPE_PLUGIN, self::TYPE_THEME], true) === false)
		{
			return null;
		}
		
		if(is_string($slug) === false || preg_match('~^[a-z0-9][a-z0-9._-]{0,99}$~D', $slug) !== 1)
		{
			return null;
		}
		
		if(is_string($version) === false || $version === '' || Inventory::version($version) !== $version)
		{
			return null;
		}
		
		if(is_array($terms) === false || count($terms) > static::TERMS)
		{
			return null;
		}
		
		foreach($terms as $term)
		{
			if(is_string($term) === false || preg_match('~^[A-Za-z0-9_-]{4,64}$~D', $term) !== 1)
			{
				return null;
			}
		}
		
		return ['ask' => $id, 'type' => $type, 'slug' => $slug, 'version' => $version, 'terms' => array_values($terms)];
	}
	
	/**
	 * The shutdown step: nothing without an ask to work on, never on the
	 * CLI, never while a pause runs, never where PHP cannot let this
	 * request's visitor go, never beside another request's step. Then one
	 * step: half a second of the walk, or one post. A step that throws ends
	 * its ask, and so do DEATHS requests in a row that ended inside one.
	 * $now for the tests
	 */
	public function work(
		?int $now = null,
	): void
	{
		try
		{
			if($this->web() === false || $this->isEnabled() === false)
			{
				return;
			}
			
			$now??= time();
			$stored = $this->option();
			$state = static::forgotten($stored, $now);
			
			// nothing kept, or nothing of it due and nothing to forget: the request ends here
			if($stored === [] || ($state === $stored && static::due($state, $now) === false))
			{
				return;
			}
			
			if($this->releasable() === false || $this->lock() === false)
			{
				return;
			}
			
			try
			{
				// the visitor has the response before a folder is read or a post is made
				if($this->release() === false)
				{
					return;
				}
				
				// past this request's cache of the option: the state as the request before left it
				wp_cache_delete(self::OPTION, 'options');
				$state = static::forgotten($this->option(), $now);
				
				// the request before ended inside this step: noted before the step is tried again
				if($this->tookOver && $state['work'] !== null)
				{
					$state['died']++;
					$state = $state['died'] >= static::DEATHS ? static::finished($state, $now) : $state;
					$this->store($state);
				}
				
				try
				{
					$state = static::due($state, $now) ? ['died' => 0] + $this->step($state, $now) : $state;
				}
				catch(Throwable)
				{
					// a step that throws is not tried again: its ask, or the one it was to begin, is finished
					$state['work']??= ['ask' => static::waiting($state)];
					$state = static::finished($state, $now);
				}
				
				$this->store($state);
			}
			finally
			{
				$this->unlock();
			}
		}
		catch(Throwable)
		{
			// telemetry must never break the host site
		}
	}
	
	/**
	 * The settings page's line: why nothing is sent, that nothing is asked
	 * for, or what is in work
	 */
	public function status(): string
	{
		if($this->isEnabled() === false)
		{
			return __('off — no code file leaves this site: CODESAFE_CODE is false in wp-config.php, or the software inventory is not sent from here.', 'ovos-codesafe');
		}
		
		$state = static::forgotten($this->option(), time());
		$work = $state['work'];
		$ask = $work === null ? null : ($state['asks'][$work['ask']] ?? null);
		$about = __('codesafe may ask for the code files of a plugin or theme this site reports, to read a vulnerability no public source shows; never a file with a credential\'s name or a private key in it. CODESAFE_CODE set to false in wp-config.php keeps them on the site.', 'ovos-codesafe');
		
		if($ask === null)
		{
			return __('nothing asked for.', 'ovos-codesafe') . ' ' . $about;
		}
		
		return sprintf(
			/* translators: 1: plugin or theme, 2: its folder name, 3: its version */
			__('codesafe asked for the code of the %1$s %2$s %3$s; it is listed and sent at the end of the next requests.', 'ovos-codesafe'),
			$ask['type'],
			$ask['slug'],
			$ask['version'],
		) . ' ' . $about;
	}
	
	/**
	 * Pure: the state without what time ended. An ask is forgotten FORGET
	 * seconds after it was heard, also one heard ahead of the clock, which
	 * no request wrote; with it its work. A start older than a day, or ahead
	 * of the clock, counts no longer. Anything that is not the option's
	 * shape reads as nothing. What it answers for a state nothing ended in
	 * is that state, key for key (shape())
	 *
	 * @return array{asks: array, starts: list<int>, work: ?array, retries: int, retry_at: int, died: int}
	 */
	public static function forgotten(
		array $state,
		int $now,
	): array
	{
		$asks = [];
		
		foreach(is_array($state['asks'] ?? null) ? $state['asks'] : [] as $id => $ask)
		{
			$heard = is_array($ask) && is_int($ask['heard'] ?? null) ? $ask['heard'] : null;
			
			if($heard === null || $now - $heard >= static::FORGET || Clock::ahead($heard, $now))
			{
				continue;
			}
			
			if(is_string($ask['type'] ?? null) && is_string($ask['slug'] ?? null) && is_string($ask['version'] ?? null))
			{
				$asks[(string)$id] = $ask;
			}
		}
		
		$starts = [];
		
		foreach(is_array($state['starts'] ?? null) ? $state['starts'] : [] as $start)
		{
			if(is_int($start) && $now - $start < self::DAY && Clock::ahead($start, $now) === false)
			{
				$starts[] = $start;
			}
		}
		
		$work = is_array($state['work'] ?? null) ? $state['work'] : null;
		$known = $work !== null
			&& is_string($work['ask'] ?? null)
			&& isset($asks[$work['ask']])
			&& isset($asks[$work['ask']]['done']) === false;
			
		if($known === false)
		{
			return static::shape(['asks' => $asks, 'starts' => $starts]);
		}
		
		return static::shape(['asks' => $asks, 'starts' => $starts] + $state);
	}
	
	/**
	 * Pure: a state with its six keys in the one order the option is
	 * written in, so a state read back equals the state written
	 *
	 * @return array{asks: array, starts: list<int>, work: ?array, retries: int, retry_at: int, died: int}
	 */
	protected static function shape(
		array $state,
	): array
	{
		return [
			'asks' => (array)($state['asks'] ?? []),
			'starts' => array_values((array)($state['starts'] ?? [])),
			'work' => is_array($state['work'] ?? null) ? $state['work'] : null,
			'retries' => (int)($state['retries'] ?? 0),
			'retry_at' => (int)($state['retry_at'] ?? 0),
			'died' => (int)($state['died'] ?? 0),
		];
	}
	
	/**
	 * Pure: whether a step is due: an ask in work whose pause is over (one
	 * dated past the longest pause was planted), or one waiting while fewer
	 * than ASKS_DAY were begun within a day
	 */
	public static function due(
		array $state,
		int $now,
	): bool
	{
		if($state['work'] !== null)
		{
			$retryAt = $state['retry_at'];
			
			return $now >= $retryAt || Clock::ahead($retryAt, $now, Inventory::pause(PHP_INT_MAX));
		}
		
		return static::waiting($state) !== null && count($state['starts']) < static::ASKS_DAY;
	}
	
	/** Pure: the ask heard first among those not finished, null when none waits */
	public static function waiting(
		array $state,
	): ?string
	{
		$open = array_filter($state['asks'], static fn(array $ask): bool => isset($ask['done']) === false);
		uasort($open, static fn(array $one, array $other): int => $one['heard'] <=> $other['heard']);
		$ids = array_keys($open);
		
		return $ids === [] ? null : (string)$ids[0];
	}
	
	/**
	 * Pure: the state with the ask in work finished: nothing more is walked
	 * or sent for it, and its id stays known until it is forgotten, so the
	 * same ask named again starts nothing
	 */
	public static function finished(
		array $state,
		int $now,
	): array
	{
		$id = $state['work']['ask'] ?? null;
		
		if(is_string($id) && isset($state['asks'][$id]))
		{
			$state['asks'][$id]['done'] = $now;
			$state['asks'][$id]['terms'] = [];
		}
		
		return ['work' => null, 'retries' => 0, 'retry_at' => 0, 'died' => 0] + $state;
	}
	
	/**
	 * One step for the ask in work, or the next ask begun. Before a folder
	 * is read or a post is made the site's own list is asked again: an item
	 * that is gone, or at another version, ends the ask without a post
	 */
	protected function step(
		array $state,
		int $now,
	): array
	{
		if($state['work'] === null)
		{
			$state = $this->begin($state, $now);
		}
		
		$work = $state['work'];
		
		if($work === null)
		{
			return $state;
		}
		
		$ask = $state['asks'][$work['ask']];
		$item = $this->installed()[$ask['type'] . '|' . $ask['slug']] ?? null;
		
		if($item === null || $item['version'] !== $ask['version'] || $item['key'] !== $work['key'])
		{
			return static::finished($state, $now);
		}
		
		$base = $this->folder($ask['type'], $work['key'], $work['single']);
		
		if($work['step'] === self::STEP_WALK)
		{
			$state['work'] = $base === null
				? static::listing(['changed' => true] + $work)
				: $this->walk($work, $ask['terms'], $base, microtime(true) + static::BUDGET_MS / 1000);
				
			return $state;
		}
		
		if($work['step'] === self::STEP_LIST)
		{
			return $this->sendList($state, $ask, $now);
		}
		
		return $this->sendFiles($state, $ask, $base, $now);
	}
	
	/**
	 * The ask heard first becomes the work, counted among the day's starts.
	 * An item whose folder cannot be read as its own (folder()) gets a list
	 * without files that says so
	 */
	protected function begin(
		array $state,
		int $now,
	): array
	{
		$id = static::waiting($state);
		
		// due() let this step run: an ask waits and the day has room for it
		if($id === null)
		{
			return $state;
		}
		
		$ask = $state['asks'][$id];
		$item = $this->installed()[$ask['type'] . '|' . $ask['slug']] ?? null;
		$state['work'] = ['ask' => $id];
		
		if($item === null || $item['version'] !== $ask['version'])
		{
			return static::finished($state, $now);
		}
		
		$key = $item['key'];
		$single = $ask['type'] === self::TYPE_PLUGIN && substr_count($key, '/') === 0;
		$state['starts'][] = $now;
		$state['work'] = [
			'ask' => $id,
			'key' => $key,
			'single' => $single,
			'step' => self::STEP_WALK,
			// the folders still to read, the one being read and the last name handled in it
			'queue' => [''],
			'dir' => null,
			'after' => null,
			'seen' => 0,
			'files' => [],
			'hits' => [],
			'skipped' => [
				self::NOT_CODE => 0,
				self::DROPPED => 0,
				self::TOO_LARGE => 0,
				self::SENSITIVE => 0,
				self::UNREADABLE => 0,
				self::OVER => 0,
			],
			// the folder changed under the walk, or the walk stopped at a cap
			'changed' => false,
		];
		
		if($this->folder($ask['type'], $key, $single) === null)
		{
			$state['work']['skipped'][self::UNREADABLE] = 1;
			$state['work'] = static::listing(['changed' => true] + $state['work']);
		}
		
		return $state;
	}
	
	/**
	 * The item's own folder, resolved, or its one file for a plugin that is
	 * a single file: the plugin file's first step under the plugins folder,
	 * the stylesheet's folder under its theme root. Null where that is a
	 * link, does not resolve to itself, or is no folder (no file)
	 */
	protected function folder(
		string $type,
		string $key,
		bool $single,
	): ?string
	{
		$name = explode('/', $key)[0];
		$root = $this->root($type, $key);
		
		// a theme in a folder of folders is listed under its first step's name: not the item the ask names
		if($root === '' || self::named($name) === false || ($type === self::TYPE_THEME && $name !== $key))
		{
			return null;
		}
		
		$resolved = realpath($root);
		
		if($resolved === false)
		{
			return null;
		}
		
		$path = self::inside($resolved, $name);
		
		if($path === null)
		{
			return null;
		}
		
		return ($single ? is_file($path) : is_dir($path)) ? $path : null;
	}
	
	/** the folder WordPress keeps plugins in, or the theme root of one theme; '' where WordPress names none */
	protected function root(
		string $type,
		string $key,
	): string
	{
		if($type === self::TYPE_PLUGIN)
		{
			return defined('WP_PLUGIN_DIR') ? (string)WP_PLUGIN_DIR : '';
		}
		
		return function_exists('get_theme_root') ? (string)get_theme_root($key) : '';
	}
	
	/**
	 * Pure but for the file system: $relative under the resolved folder
	 * $base as an absolute path, null where it is a link or any step of it
	 * is one (it then resolves to another path than it is written as)
	 */
	protected static function inside(
		string $base,
		string $relative,
	): ?string
	{
		$path = $base . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relative);
		
		return is_link($path) === false && realpath($path) === $path ? $path : null;
	}
	
	/**
	 * Pure: whether $name can be one step of a listed path: not empty, not
	 * `.` or `..`, no slash of either kind, no control character, valid
	 * UTF-8
	 */
	public static function named(
		string $name,
	): bool
	{
		return $name !== ''
			&& $name !== '.'
			&& $name !== '..'
			&& preg_match('~^[^/\\\\\x00-\x1F\x7F]+$~Du', $name) === 1;
	}
	
	/**
	 * Pure: whether a path's content must stay on the site by its name:
	 * codesafe's Github\CodeContext::sensitive(), for a path relative to the
	 * item's folder. The folder names it knows are ASCII, so they are
	 * compared without mbstring, which a host may lack
	 */
	public static function sensitive(
		string $path,
	): bool
	{
		$segments = explode('/', $path);
		$name = (string)end($segments);
		
		foreach($segments as $index => $segment)
		{
			if(str_starts_with($segment, '.') && $segment !== '.' && $segment !== '..')
			{
				return true;
			}
			
			if(in_array(strtolower($segment), self::SENSITIVE_DIRECTORIES, true))
			{
				return true;
			}
			
			// the folders only: a file that is merely called config is not one
			if($index === count($segments) - 1)
			{
				continue;
			}
			
			$settings = $segment === self::SETTINGS_DIRECTORY && str_ends_with(strtolower($name), '.py');
			
			if($settings || in_array($segment, self::CONFIG_DIRECTORIES, true))
			{
				return true;
			}
		}
		
		return preg_match(self::SENSITIVE_NAME, $name) === 1;
	}
	
	/** Pure: whether a path is what a request never runs (DROPS) */
	public static function dropped(
		string $path,
	): bool
	{
		foreach(self::DROPS as $pattern)
		{
			if(preg_match($pattern, $path) === 1)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** Pure: whether a path's extension is code's (KEEP) */
	public static function code(
		string $path,
	): bool
	{
		$extension = pathinfo($path, PATHINFO_EXTENSION);
		
		return in_array(strtolower($extension), self::KEEP, true);
	}
	
	/**
	 * The walk from where the last request left it until $until, breadth
	 * first, the names of a folder in byte order: the position is the folder
	 * and the last name handled in it, so a folder that changed between two
	 * requests is read on from that name. Ends as the list (listing()) when
	 * no folder waits, or at a cap
	 *
	 * @param list<string> $terms
	 */
	protected function walk(
		array $work,
		array $terms,
		string $base,
		float $until,
	): array
	{
		// a size or a link this request read before is not the one now
		clearstatcache();
		
		if($work['single'])
		{
			// the plugin is this one file: the folder it lies in is read for nothing else
			$work = $this->entry($work, $terms, dirname($base), '', $work['key']);
			
			return static::listing($work);
		}
		
		while(true)
		{
			if($work['dir'] === null)
			{
				if($work['queue'] === [])
				{
					return static::listing($work);
				}
				
				$work['dir'] = array_shift($work['queue']);
				$work['after'] = null;
			}
			
			$dir = $work['dir'];
			$path = $dir === '' ? $base : self::inside($base, $dir);
			$names = $path === null ? false : @scandir($path);
			
			if(is_array($names) === false)
			{
				// a folder that became a link or went away changed under the walk; one PHP may not read is counted
				clearstatcache();
				$unreadable = $path !== null && is_dir($path);
				$work['skipped'][self::UNREADABLE]+= $unreadable ? 1 : 0;
				$work['changed'] = $work['changed'] || $unreadable === false;
				$work['dir'] = null;
				
				continue;
			}
			
			$entries = static fn(string $name): bool => $name !== '.' && $name !== '..';
			$names = array_values(array_filter($names, $entries));
			sort($names, SORT_STRING);
			
			if($work['after'] === null)
			{
				$work['seen']+= count($names);
			}
			
			// more names than any plugin holds: the walk stops and the list says it is not whole
			if($work['seen'] > static::ENTRIES)
			{
				return static::listing(['changed' => true] + $work);
			}
			
			foreach($names as $name)
			{
				if($work['after'] !== null && strcmp($name, $work['after']) <= 0)
				{
					continue;
				}
				
				$work = $this->entry($work, $terms, $path, $dir, $name);
				$work['after'] = $name;
				
				if(microtime(true) >= $until)
				{
					return $work;
				}
			}
			
			$work['dir'] = null;
		}
	}
	
	/**
	 * One name of the folder $path (the walk's $dir): a folder is queued
	 * unless a rule withholds it, and then it counts once and is never
	 * opened; a file is counted by the first rule that keeps it out, by its
	 * name before a byte of it is read, or listed (listed())
	 *
	 * @param list<string> $terms
	 */
	protected function entry(
		array $work,
		array $terms,
		string $path,
		string $dir,
		string $name,
	): array
	{
		$relative = $dir === '' ? $name : $dir . '/' . $name;
		$full = self::named($name) && strlen($relative) <= static::PATH_BYTES ? self::inside($path, $name) : null;
		
		// a link, a name no list can carry, or neither file nor folder
		if($full === null || (is_dir($full) === false && is_file($full) === false))
		{
			$work['skipped'][self::UNREADABLE]++;
			
			return $work;
		}
		
		$folder = is_dir($full);
		// a folder is asked as the place of a file in it
		$asked = $folder ? $relative . '/-' : $relative;
		$why = match(true)
		{
			self::sensitive($asked) => self::SENSITIVE,
			self::dropped($asked) => self::DROPPED,
			$folder && substr_count($relative, '/') + 2 > static::DEPTH => self::UNREADABLE,
			$folder && count($work['queue']) >= static::QUEUED => self::OVER,
			$folder => null,
			self::code($relative) === false => self::NOT_CODE,
			default => null,
		};
		
		if($why !== null)
		{
			$work['skipped'][$why]++;
			$work['changed'] = $work['changed'] || $why === self::OVER;
			
			return $work;
		}
		
		if($folder)
		{
			$work['queue'][] = $relative;
			
			return $work;
		}
		
		return $this->listed($work, $terms, $full, $relative);
	}
	
	/**
	 * A code file by its bytes: past LISTED it is counted and not read;
	 * larger than FILE_BYTES, or with a private key's first line in it, it
	 * is counted and its hash is never taken; else it is listed with the
	 * size and hash of the bytes read, and named under each term they hold
	 *
	 * @param list<string> $terms
	 */
	protected function listed(
		array $work,
		array $terms,
		string $full,
		string $relative,
	): array
	{
		if(count($work['files']) >= static::LISTED)
		{
			$work['skipped'][self::OVER]++;
			$work['changed'] = true;
			
			return $work;
		}
		
		$bytes = $this->read($full);
		
		if($bytes === false)
		{
			$work['skipped'][self::TOO_LARGE]++;
			
			return $work;
		}
		
		if($bytes === null)
		{
			clearstatcache();
			$work['skipped'][self::UNREADABLE]++;
			// gone since its folder was read: the folder changed under the walk
			$work['changed'] = $work['changed'] || file_exists($full) === false;
			
			return $work;
		}
		
		if(preg_match(self::PRIVATE_KEY, $bytes) === 1)
		{
			$work['skipped'][self::SENSITIVE]++;
			
			return $work;
		}
		
		$work['files'][] = [$relative, strlen($bytes), hash('sha256', $bytes)];
		
		foreach($terms as $term)
		{
			if(count($work['hits'][$term] ?? []) < static::HITS && stripos($bytes, $term) !== false)
			{
				$work['hits'][$term][] = $relative;
			}
		}
		
		return $work;
	}
	
	/**
	 * A file's bytes; false for one larger than FILE_BYTES, null for one
	 * that does not read
	 */
	protected function read(
		string $full,
	): string|false|null
	{
		$bytes = @file_get_contents($full, false, null, 0, static::FILE_BYTES + 1);
		
		if(is_string($bytes) === false)
		{
			return null;
		}
		
		return strlen($bytes) > static::FILE_BYTES ? false : $bytes;
	}
	
	/**
	 * Pure: the finished walk as the list to send: the shallowest files
	 * first, then by name; no walk position any more
	 */
	protected static function listing(
		array $work,
	): array
	{
		$files = $work['files'];
		usort($files, static function(array $one, array $other): int
		{
			$depth = substr_count($one[0], '/') <=> substr_count($other[0], '/');
			
			return $depth !== 0 ? $depth : strcmp($one[0], $other[0]);
		});
		
		return [
			'ask' => $work['ask'],
			'key' => $work['key'],
			'single' => $work['single'],
			'step' => self::STEP_LIST,
			'files' => $files,
			'hits' => $work['hits'],
			'skipped' => $work['skipped'],
			'changed' => $work['changed'],
			'part' => 0,
		];
	}
	
	/**
	 * Pure: the list's posts in order, each within POST_BYTES. A list that
	 * needs more than PARTS posts is cut to the files that fit, the rest
	 * counted as OVER. The last post carries the hits among the files sent,
	 * the counts and whether the list is whole
	 *
	 * @param array{type: string, slug: string, version: string} $ask
	 * @return list<array>
	 */
	public static function parts(
		array $work,
		array $ask,
		string $id,
	): array
	{
		$room = static::POST_BYTES - static::ENVELOPE_BYTES;
		$chunks = [[]];
		$size = 0;
		
		foreach($work['files'] as $file)
		{
			$bytes = static::bytes($file) + 1;
			
			if($size + $bytes > $room)
			{
				$chunks[] = [];
				$size = 0;
			}
			
			$chunks[array_key_last($chunks)][] = $file;
			$size+= $bytes;
		}
		
		$skipped = $work['skipped'];
		
		// the last post may be one for the hits alone: one part fewer for the files then
		if(count($chunks) > static::PARTS - 1)
		{
			$cut = array_slice($chunks, static::PARTS - 1);
			$chunks = array_slice($chunks, 0, static::PARTS - 1);
			
			foreach($cut as $chunk)
			{
				$skipped[self::OVER]+= count($chunk);
			}
		}
		
		$sent = [];
		
		foreach($chunks as $chunk)
		{
			foreach($chunk as $file)
			{
				$sent[$file[0]] = true;
			}
		}
		
		$hits = static::hits($work['hits'], $sent);
		$last = (array)end($chunks);
		
		if(static::bytes([$last, $hits]) > $room)
		{
			$chunks[] = [];
		}
		
		$posts = [];
		
		foreach($chunks as $index => $chunk)
		{
			$posts[] = static::envelope(self::KIND_LIST, $ask, $id) + [
				'part' => $index + 1,
				'parts' => count($chunks),
				'files' => $chunk,
			];
		}
		
		$posts[array_key_last($posts)]+= [
			'hits' => (object)$hits,
			'skipped' => $skipped,
			'complete' => $work['changed'] === false && $skipped[self::OVER] === 0,
		];
		
		return $posts;
	}
	
	/**
	 * Pure: the hits among the files sent (the walk kept at most HITS a
	 * term), in all no more than HITS_BYTES: the longest list loses its last
	 * path until they fit
	 *
	 * @param array<string, list<string>> $found
	 * @param array<string, true> $sent
	 * @return array<string, list<string>>
	 */
	protected static function hits(
		array $found,
		array $sent,
	): array
	{
		$hits = [];
		
		foreach($found as $term => $paths)
		{
			$listed = static fn(mixed $path): bool => is_string($path) && isset($sent[$path]);
			$paths = array_filter((array)$paths, $listed);
			$paths = array_values($paths);
			
			if($paths !== [])
			{
				$hits[(string)$term] = $paths;
			}
		}
		
		while($hits !== [] && static::bytes($hits) > static::HITS_BYTES)
		{
			uasort($hits, static fn(array $one, array $other): int => count($other) <=> count($one));
			$longest = array_keys($hits)[0];
			array_pop($hits[$longest]);
			
			if($hits[$longest] === [])
			{
				unset($hits[$longest]);
			}
		}
		
		return $hits;
	}
	
	/** Pure: the bytes a value takes in a post */
	protected static function bytes(
		mixed $value,
	): int
	{
		return strlen((string)json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
	}
	
	/**
	 * Pure: what every post of an ask begins with
	 *
	 * @param array{type: string, slug: string, version: string} $ask
	 */
	protected static function envelope(
		string $kind,
		array $ask,
		string $id,
	): array
	{
		return [
			'v' => 1,
			'type' => 'code',
			'platform' => 'wordpress',
			'kind' => $kind,
			'client' => 'wordpress/' . Plugin::VERSION,
			'ask' => $id,
			'item' => ['type' => $ask['type'], 'slug' => $ask['slug'], 'version' => $ask['version']],
		];
	}
	
	/**
	 * One part of the list posted. Answered, the next part is the next
	 * request's; the last part's answer names the files codesafe wants
	 * (wanted()), and with none the ask is finished
	 */
	protected function sendList(
		array $state,
		array $ask,
		int $now,
	): array
	{
		$work = $state['work'];
		$posts = static::parts($work, $ask, $work['ask']);
		$post = $posts[$work['part']] ?? null;
		
		if($post === null)
		{
			return static::finished($state, $now);
		}
		
		$answer = $this->post($post);
		$state = static::settled($state, $answer['status'], $now);
		
		if($state['work'] === null || static::taken($answer['status']) === false)
		{
			return $state;
		}
		
		if($work['part'] + 1 < count($posts))
		{
			$state['work']['part'] = $work['part'] + 1;
			
			return $state;
		}
		
		$sent = [];
		
		foreach($posts as $part)
		{
			foreach($part['files'] as $file)
			{
				$sent[] = $file;
			}
		}
		
		$want = static::wanted($answer['body'], $sent);
		
		if($want === [])
		{
			return static::finished($state, $now);
		}
		
		$state['work'] = [
			'ask' => $work['ask'],
			'key' => $work['key'],
			'single' => $work['single'],
			'step' => self::STEP_FILES,
			'want' => $want,
			'at' => 0,
		];
		
		return $state;
	}
	
	/**
	 * Pure: the files of the list's answer that are sent: each a path of the
	 * list this site sent, once, at most WANT_FILES, and by the list's sizes
	 * at most WANT_BYTES in all, with the list's size and hash
	 *
	 * @param list<array{0: string, 1: int, 2: string}> $sent
	 * @return list<array{0: string, 1: int, 2: string}>
	 */
	public static function wanted(
		string $answer,
		array $sent,
	): array
	{
		$decoded = json_decode($answer, true, 4);
		$named = is_array($decoded) && is_array($decoded['want'] ?? null) ? $decoded['want'] : [];
		$listed = [];
		
		foreach($sent as $file)
		{
			$listed[$file[0]] = $file;
		}
		
		$want = [];
		$bytes = 0;
		
		foreach($named as $path)
		{
			if(count($want) >= static::WANT_FILES)
			{
				break;
			}
			
			$file = is_string($path) ? ($listed[$path] ?? null) : null;
			
			if($file === null || $bytes + $file[1] > static::WANT_BYTES)
			{
				continue;
			}
			
			$want[] = $file;
			$bytes+= $file[1];
			// named once more, it is not sent twice
			unset($listed[$path]);
		}
		
		return $want;
	}
	
	/**
	 * One post of wanted files, as many as fit, in the order asked. A file
	 * that cannot be sent as the list named it is said with why and its
	 * bytes stay (packed()). Answered, the next post is the next request's;
	 * after the last one the ask is finished
	 */
	protected function sendFiles(
		array $state,
		array $ask,
		?string $base,
		int $now,
	): array
	{
		$work = $state['work'];
		$want = is_array($work['want'] ?? null) ? $work['want'] : [];
		$at = (int)($work['at'] ?? 0);
		$files = [];
		$withheld = [];
		$size = 0;
		$room = static::POST_BYTES - static::ENVELOPE_BYTES;
		clearstatcache();
		
		while($at < count($want) && $at < static::WANT_FILES)
		{
			$path = (string)($want[$at][0] ?? '');
			$packed = $this->packed($base, $work['single'], $work['key'], $path, (string)($want[$at][2] ?? ''));
			$row = is_string($packed) ? ['path' => $path, 'why' => $packed] : $packed;
			$bytes = static::bytes($row) + 1;
			
			// a file whose packed form no post can hold stays, and is said
			if($bytes > $room)
			{
				$row = ['path' => $path, 'why' => self::TOO_LARGE];
				$bytes = static::bytes($row) + 1;
			}
			
			if($size + $bytes > $room)
			{
				break;
			}
			
			if(isset($row['why']))
			{
				$withheld[] = $row;
			}
			else
			{
				$files[] = $row;
			}
			
			$size+= $bytes;
			$at++;
		}
		
		$last = $at >= count($want) || $at >= static::WANT_FILES;
		$answer = $this->post(static::envelope(self::KIND_FILES, $ask, $work['ask']) + [
			'files' => $files,
			'withheld' => $withheld,
			'last' => $last,
		]);
		$state = static::settled($state, $answer['status'], $now);
		
		if($state['work'] === null || static::taken($answer['status']) === false)
		{
			return $state;
		}
		
		if($last)
		{
			return static::finished($state, $now);
		}
		
		$state['work']['at'] = $at;
		
		return $state;
	}
	
	/**
	 * One wanted file as {path, sha256, gz} (`raw` on a host without zlib),
	 * or the word for why it stays: GONE for a path that is no file inside
	 * the item's folder any more or that no list of this site could name,
	 * SENSITIVE by its name or a private key in its bytes, TOO_LARGE, and
	 * CHANGED where its bytes no longer hash to what the list said
	 *
	 * @return array{path: string, sha256: string, gz?: string, raw?: string}|string
	 */
	protected function packed(
		?string $base,
		bool $single,
		string $key,
		string $path,
		string $sha,
	): array|string
	{
		$steps = explode('/', $path);
		$named = array_filter($steps, self::named(...));
		
		if($base === null
			|| count($named) !== count($steps)
			|| strlen($path) > static::PATH_BYTES
			|| ($single && $path !== $key))
		{
			return self::GONE;
		}
		
		if(self::sensitive($path))
		{
			return self::SENSITIVE;
		}
		
		if(self::dropped($path) || self::code($path) === false)
		{
			return self::GONE;
		}
		
		$full = $single ? $base : self::inside($base, $path);
		
		if($full === null || is_link($full) || is_file($full) === false)
		{
			return self::GONE;
		}
		
		$bytes = $this->read($full);
		
		if($bytes === false)
		{
			return self::TOO_LARGE;
		}
		
		if($bytes === null)
		{
			return self::GONE;
		}
		
		if(preg_match(self::PRIVATE_KEY, $bytes) === 1)
		{
			return self::SENSITIVE;
		}
		
		$hash = hash('sha256', $bytes);
		
		if($hash !== $sha)
		{
			return self::CHANGED;
		}
		
		$packed = $this->zlib() ? @gzencode($bytes, 6) : false;
		
		return is_string($packed)
			? ['path' => $path, 'sha256' => $hash, 'gz' => base64_encode($packed)]
			: ['path' => $path, 'sha256' => $hash, 'raw' => base64_encode($bytes)];
	}
	
	/** whether this PHP can gzip */
	protected function zlib(): bool
	{
		return function_exists('gzencode');
	}
	
	/** Pure: whether codesafe took a post */
	protected static function taken(
		int $status,
	): bool
	{
		return $status >= 200 && $status < 300;
	}
	
	/**
	 * Pure: the state after a post's answer. Taken: no pause. Too large for
	 * now (413), too many (429), a 3xx, a 5xx or nothing at all: the same
	 * step again after the inventory's pauses. Any other answer, `not asked`
	 * (409) and a refused body (400) among them, and a post that could not
	 * be sent: the ask is finished
	 */
	public static function settled(
		array $state,
		int $status,
		int $now,
	): array
	{
		if(static::taken($status))
		{
			return ['retries' => 0, 'retry_at' => 0] + $state;
		}
		
		$again = $status === 0
			|| $status === 413
			|| $status === 429
			|| ($status >= 300 && $status < 400)
			|| $status >= 500;
		
		if($again === false)
		{
			return static::finished($state, $now);
		}
		
		$retries = $state['retries'] + 1;
		
		return ['retries' => $retries, 'retry_at' => $now + Inventory::pause($retries)] + $state;
	}
	
	/**
	 * One post to codesafe's code door, never larger than POST_BYTES, after
	 * the visitor was let go: the status (0 where nothing came back,
	 * UNSENDABLE where nothing was sent) and the answer's first ANSWER_BYTES
	 *
	 * @return array{status: int, body: string}
	 */
	protected function post(
		array $body,
	): array
	{
		$json = json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
		
		if(is_string($json) === false || strlen($json) > static::POST_BYTES)
		{
			return ['status' => self::UNSENDABLE, 'body' => ''];
		}
		
		return $this->transmit($this->config->url() . self::DOOR, $json);
	}
	
	/**
	 * WordPress's HTTP API, the one way out
	 *
	 * @return array{status: int, body: string}
	 */
	protected function transmit(
		string $url,
		string $json,
	): array
	{
		$response = wp_remote_post($url, [
			'timeout' => 5,
			// never followed: a redirect would carry the key on to wherever it points, and a 3xx is a send that failed
			'redirection' => 0,
			'limit_response_size' => static::ANSWER_BYTES,
			'headers' => [
				'Content-Type' => 'application/json',
				'X-Codesafe-Key' => $this->config->apiKey(),
				'X-Console-Key' => $this->config->apiKey(),
			],
			'body' => $json,
			'sslverify' => (bool)Legacy::filter('ovos_codesafe_sslverify', true),
		]);
		
		if(is_wp_error($response))
		{
			return ['status' => 0, 'body' => ''];
		}
		
		return [
			'status' => (int)wp_remote_retrieve_response_code($response),
			'body' => (string)wp_remote_retrieve_body($response),
		];
	}
	
	/**
	 * The site's own plugins and themes as its inventory report lists them
	 * (Inventory::installed()), read once a request
	 *
	 * @return array<string, array{type: string, key: string, version: string}>
	 */
	protected function installed(): array
	{
		return $this->installed??= $this->inventory->installed();
	}
	
	/** whether a web server's PHP runs this request: on the command line nobody's response went out */
	protected function web(): bool
	{
		return PHP_SAPI !== 'cli';
	}
	
	/** whether PHP can let this request's visitor go, or nobody waits for it (Sender::releasable()) */
	protected function releasable(): bool
	{
		return method_exists(Sender::class, 'releasable') && Sender::releasable();
	}
	
	/** the visitor let go, or WordPress's own cron, which nobody waits for: whether the response is out */
	protected function release(): bool
	{
		if(method_exists(Sender::class, 'releaseVisitor') === false || method_exists(Sender::class, 'cron') === false)
		{
			return false;
		}
		
		return Sender::releaseVisitor() || Sender::cron();
	}
	
	/** the option in its own shape (forgotten() reads anything else as nothing) */
	protected function option(): array
	{
		$stored = get_option(self::OPTION);
		
		return is_array($stored) ? $stored : [];
	}
	
	/**
	 * The state kept, its keys in the one order (shape()), or the option
	 * removed where nothing is left to keep
	 */
	protected function store(
		array $state,
	): void
	{
		$state = static::shape($state);
		
		if($state['asks'] === [] && $state['starts'] === [] && $state['work'] === null)
		{
			delete_option(self::OPTION);
			
			return;
		}
		
		update_option(self::OPTION, $state, false);
	}
	
	/**
	 * The scan runner's lock, one request's at a time: a row of the options
	 * table made by an INSERT that does nothing where the row is there, a
	 * stale one taken over by an UPDATE of the time it was read at. A lock
	 * older than LOCK_TTL, or dated more than LOCK_TTL ahead of the clock,
	 * belongs to no running request: taking it over is noted ($tookOver),
	 * since a request that ends its step removes its lock. Without $wpdb
	 * add_option()
	 */
	protected function lock(): bool
	{
		global $wpdb;
		$now = time();
		$this->tookOver = false;
		$database = isset($wpdb)
			&& is_object($wpdb)
			&& method_exists($wpdb, 'query')
			&& method_exists($wpdb, 'get_var');
		$select = $database ? "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s" : '';
		// read past the options cache: the row as the database holds it now
		$held = $database ? $wpdb->get_var($wpdb->prepare($select, self::LOCK)) : get_option(self::LOCK, null);
		$held = is_scalar($held) ? (string)$held : null;
		$fresh = $held !== null && $now - (int)$held < static::LOCK_TTL;
		
		if($fresh && Clock::ahead((int)$held, $now, static::LOCK_TTL) === false)
		{
			return false;
		}
		
		if($database === false)
		{
			if($held !== null)
			{
				delete_option(self::LOCK);
			}
			
			$this->tookOver = $held !== null && add_option(self::LOCK, $now, '', false);
			
			return $this->tookOver || ($held === null && add_option(self::LOCK, $now, '', false));
		}
		
		$insert = "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')";
		$update = "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s";
		$query = $held === null
			? $wpdb->prepare($insert, self::LOCK, (string)$now)
			: $wpdb->prepare($update, (string)$now, self::LOCK, $held);
		$taken = $wpdb->query($query);
		// what get_option() cached of the row is no longer so
		wp_cache_delete(self::LOCK, 'options');
		$this->tookOver = $taken === 1 && $held !== null;
		
		return $taken === 1;
	}
	
	protected function unlock(): void
	{
		delete_option(self::LOCK);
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

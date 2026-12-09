<?php
declare(strict_types=1);
// phpcs:disable WordPress.WP.AlternativeFunctions -- the sweep reads the site's own files (is_file, filesize)

namespace Ovos\Codesafe;

use Closure;
use Throwable;

use function add_option;
use function array_flip;
use function array_key_exists;
use function array_slice;
use function basename;
use function class_exists;
use function count;
use function delete_option;
use function explode;
use function file_get_contents;
use function filesize;
use function function_exists;
use function get_bloginfo;
use function get_locale;
use function get_option;
use function gmdate;
use function implode;
use function in_array;
use function ini_get;
use function is_array;
use function is_file;
use function is_int;
use function is_string;
use function mb_substr;
use function md5;
use function memory_get_usage;
use function method_exists;
use function microtime;
use function opcache_get_status;
use function preg_match;
use function register_shutdown_function;
use function str_contains;
use function str_replace;
use function str_split;
use function str_starts_with;
use function strlen;
use function strpos;
use function strtoupper;
use function substr;
use function time;
use function trim;
use function update_option;
use function usort;

use const PHP_SAPI;

/**
 * The compiled-script sweep: what PHP's OPcache holds under the site's own
 * folder that belongs to nothing. PHP keeps a list of every script it
 * compiled, so the list shows what the other detectors do not: a planted file
 * a real page includes (the executed-file watch sees only the script that was
 * requested), a file that ran and removed itself, a file in a folder the daily
 * scan does not walk.
 *
 * Once an hour, after the response, under a lock, one request reads the list:
 * the summary first, nothing above CEILING scripts or without HEADROOM of
 * memory to spare. A script is placed by its path alone. A core or plugin
 * file is held against the cached wordpress.org lists by name (no fetch, no
 * hash: the daily scan compares contents). A file under uploads, in
 * wp-content outside any plugin or theme, or in the document root is handed
 * to the daily scan's own reading of one file (Scan::judgeFiles()), at most
 * JUDGED_MAX a sweep, the newest first. A file gone from disk is reported
 * where nothing explains its going (Scan::removedByDesign()). What an
 * installed theme, a must-use plugin or a plugin without a list holds is the
 * inventory's and is not reported, and no info row is sent: PHP compiles
 * thousands of files.
 *
 * The findings go as the watch's report (`entry` mode, never complete) under
 * the detector words `compiled_*`. A file is judged once per compile time
 * (SEEN). Nothing here deletes, quarantines or refuses, and no security event
 * is sent: no request is known for a compiled file.
 *
 * Nothing where OPcache is off or its interface is restricted, nothing for
 * what ran before PHP was restarted, nothing for the command line.
 */
class Compiled
{
	/** {next, swept_at, state, scripts, last} — autoloaded, a few bytes */
	public const OPTION = 'ovos_codesafe_compiled';
	
	/** the keys of the files judged, KEY hex characters each in one string: the sweep's alone, never autoloaded */
	public const SEEN = 'ovos_codesafe_compiled_seen';
	
	public const LOCK = 'ovos_codesafe_compiled_lock';
	
	/** a lock older than this was left by a request that died in the sweep */
	protected const LOCK_TTL = 120;
	
	/** seconds between two sweeps */
	public const INTERVAL = 3600;
	
	/** above this many cached scripts the full list is not asked for: it is built in this request's memory */
	public const CEILING = 20000;
	
	/** bytes of memory that must be free under memory_limit before the full list is asked for */
	public const HEADROOM = 33554432;
	
	/** files handed to the scan's reading in one sweep; the rest wait for the next */
	public const JUDGED_MAX = 50;
	
	/** findings one report carries; the rest wait for the next sweep */
	public const FINDINGS_MAX = 50;
	
	/** judged files remembered; past it the oldest go and are judged again */
	public const SEEN_MAX = 4000;
	
	/** hex characters of a remembered file's key */
	protected const KEY = 8;
	
	/** what a sweep ended as: the list was read */
	public const STATE_SWEPT = 'swept';
	
	/** OPcache is off, absent, or its interface is restricted to another path */
	public const STATE_UNAVAILABLE = 'unavailable';
	
	/** more scripts than CEILING */
	public const STATE_CROWDED = 'crowded';
	
	/** less memory to spare than HEADROOM */
	public const STATE_TIGHT = 'tight';
	
	public const DETECTOR_UPLOADS = 'compiled_uploads';
	
	public const DETECTOR_ROOT = 'compiled_root';
	
	public const DETECTOR_HIDDEN = 'compiled_hidden';
	
	public const DETECTOR_CONTENT = 'compiled_content';
	
	public const DETECTOR_CORE_FOREIGN = 'compiled_core_foreign';
	
	public const DETECTOR_PLUGIN_FOREIGN = 'compiled_plugin_foreign';
	
	public const DETECTOR_LEFTOVER = 'compiled_leftover';
	
	public const DETECTOR_VANISHED = 'compiled_vanished';
	
	/** the scan's word for a file in a hidden path: its twin is DETECTOR_HIDDEN wherever it stands */
	protected const SCAN_HIDDEN = 'hidden_php';
	
	/** the place of each detector word, in the words a finding's detail carries */
	public const PLACES = [
		self::DETECTOR_UPLOADS => 'PHP under uploads',
		self::DETECTOR_ROOT => 'in the document root, not shipped by core',
		self::DETECTOR_HIDDEN => 'in a hidden path',
		self::DETECTOR_CONTENT => 'in wp-content outside any plugin or theme',
		self::DETECTOR_CORE_FOREIGN => 'under core, not in the wordpress.org list for this version',
		self::DETECTOR_PLUGIN_FOREIGN => 'in a wordpress.org plugin, not in its list for this version',
		self::DETECTOR_LEFTOVER => 'in a directory of software the site does not run',
		self::DETECTOR_VANISHED => 'gone since',
	];
	
	/**
	 * What reads OPcache: `false` for the summary, `true` for the summary
	 * with every script; null where it cannot be read
	 *
	 * @var Closure(bool): ?array
	 */
	protected Closure $reader;
	
	/** plugin slug → version, read once per sweep on the first plugin file placed */
	protected ?array $versions = null;
	
	/** core's list where it is cached, false where it is not, read once per sweep */
	protected array|false|null $core = null;
	
	/** a plugin's list by slug where it is cached, null where wordpress.org has none, false where it is not cached */
	protected array $lists = [];
	
	public function __construct(
		protected Config $config,
		protected Entries $entries,
		protected ?Scan $scan = null,
		protected ?Checksums $sums = null,
		?Closure $reader = null,
	)
	{
		$this->reader = $reader ?? self::opcache(...);
	}
	
	public function register(): void
	{
		if($this->isEnabled() === false)
		{
			return;
		}
		
		register_shutdown_function(self::behindGuard([$this, 'shutdown']));
	}
	
	/**
	 * The sweep's consent: the background integrity scan's switch, whose
	 * report it sends, and a console to report to
	 */
	public function isEnabled(): bool
	{
		return $this->config->scan()
			&& $this->config->enabled()
			&& $this->config->url() !== ''
			&& $this->config->apiKey() !== '';
	}
	
	/**
	 * After the response: one request an hour reads the list, under the lock.
	 * The next sweep's time is written before the list is read, so a request
	 * that dies reading it is not followed by another within the hour
	 */
	public function shutdown(): void
	{
		try
		{
			$asked = $this->web() && $this->isEnabled() && $this->due();
			
			if($asked === false || $this->lock() === false)
			{
				return;
			}
			
			try
			{
				$this->remember(['next' => time() + self::INTERVAL]);
				// the plugin's one release; an older Sender.php, met while an update copies the files, has none
				method_exists(Sender::class, 'releaseVisitor') && Sender::releaseVisitor();
				$this->sweep();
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
	
	/** whether a web server's PHP runs this request: the command line has an OPcache of its own, if any */
	protected function web(): bool
	{
		return PHP_SAPI !== 'cli';
	}
	
	/**
	 * Whether the next sweep's time has come, or lies further ahead than
	 * INTERVAL, which no request wrote
	 */
	public function due(): bool
	{
		$next = (int)($this->option()['next'] ?? 0);
		$now = time();
		
		return $next <= $now || Clock::ahead($next, $now, self::INTERVAL);
	}
	
	/**
	 * One sweep: the list read, every script under the site placed, the
	 * strangers reported in one `entry`-mode report, the judged remembered.
	 * A report codesafe did not take leaves its files to the next sweep
	 *
	 * @return array{state: string, scripts: int, findings: list<array>, sent: int}
	 */
	public function sweep(): array
	{
		$begun = microtime(true);
		$this->versions = null;
		$this->core = null;
		$this->lists = [];
		// an older Scan.php, met while an update copies the files one by one, reads no single file: no sweep with it
		$reads = method_exists($this->scan(), 'judgeFiles');
		[$scripts, $state] = $reads ? $this->scripts() : [null, self::STATE_UNAVAILABLE];
		
		if($scripts === null)
		{
			$this->remember(['state' => $state, 'swept_at' => time()]);
			
			return ['state' => $state, 'scripts' => 0, 'findings' => [], 'sent' => -1];
		}
		
		$roots = $this->scan()->roots();
		$placed = $this->placed($scripts, $roots, $this->seen());
		$findings = array_slice($placed['findings'], 0, self::FINDINGS_MAX);
		$reported = array_slice($placed['reported'], 0, self::FINDINGS_MAX);
		$counts = [Scan::TIER_URGENT => 0, Scan::TIER_HIGH => 0, Scan::TIER_INFO => 0];
		
		foreach($findings as $finding)
		{
			$counts[$finding['tier']]++;
		}
		
		$sent = -1;
		
		if($findings !== [])
		{
			$report = $this->entries->report($roots, $findings, $counts, count($scripts), $begun);
			$sent = ScanRunner::post($this->config, $report);
		}
		
		// taken, or refused for good (the project's file switch is off): not sent again; out of reach: the next sweep's
		$settled = $sent === 202 || ($sent >= 400 && $sent < 500);
		$this->seeNow($settled ? [...$placed['clean'], ...$reported] : $placed['clean']);
		$last = $this->option()['last'] ?? null;
		
		if($findings !== [])
		{
			$last = ['at' => time(), 'findings' => count($findings), 'sent' => $sent];
		}
		
		$this->remember([
			'state' => self::STATE_SWEPT,
			'swept_at' => time(),
			'scripts' => count($scripts),
			'last' => $last,
		]);
		
		return ['state' => self::STATE_SWEPT, 'scripts' => count($scripts), 'findings' => $findings, 'sent' => $sent];
	}
	
	/**
	 * The list as OPcache holds it, path → what it says of the script, or
	 * null with the reason: the summary is asked first, and the full list
	 * only below CEILING scripts and with HEADROOM to spare
	 *
	 * @return array{0: ?array<string, mixed>, 1: string}
	 */
	protected function scripts(): array
	{
		$summary = ($this->reader)(false);
		
		if($summary === null)
		{
			return [null, self::STATE_UNAVAILABLE];
		}
		
		if((int)($summary['opcache_statistics']['num_cached_scripts'] ?? 0) > self::CEILING)
		{
			return [null, self::STATE_CROWDED];
		}
		
		if($this->roomy() === false)
		{
			return [null, self::STATE_TIGHT];
		}
		
		$scripts = ($this->reader)(true)['scripts'] ?? null;
		
		if(is_array($scripts) === false)
		{
			return [null, self::STATE_UNAVAILABLE];
		}
		
		// the list grew past the ceiling between the two answers
		return count($scripts) <= self::CEILING ? [$scripts, self::STATE_SWEPT] : [null, self::STATE_CROWDED];
	}
	
	/**
	 * OPcache's own answer, or null where asking would warn or tell nothing:
	 * no OPcache, switched off, or its interface kept to scripts under
	 * another path (opcache.restrict_api), where PHP answers with a warning
	 * the site's error handler would report
	 */
	protected static function opcache(
		bool $scripts,
	): ?array
	{
		if(function_exists('opcache_get_status') === false || (bool)ini_get('opcache.enable') === false)
		{
			return null;
		}
		
		$restricted = (string)ini_get('opcache.restrict_api');
		
		if($restricted !== '' && str_starts_with((string)($_SERVER['SCRIPT_FILENAME'] ?? ''), $restricted) === false)
		{
			return null;
		}
		
		$status = @opcache_get_status($scripts);
		
		return is_array($status) ? $status : null;
	}
	
	/** whether HEADROOM is free under memory_limit; a limit of none is room */
	protected function roomy(): bool
	{
		$limit = self::bytes((string)ini_get('memory_limit'));
		
		return $limit <= 0 || $limit - memory_get_usage(true) >= self::HEADROOM;
	}
	
	/** an ini size (`256M`, `1G`, `-1`) in bytes */
	public static function bytes(
		string $value,
	): int
	{
		$value = trim($value);
		$number = (int)$value;
		
		return match(strtoupper(substr($value, -1)))
		{
			'G' => $number * 1073741824,
			'M' => $number * 1048576,
			'K' => $number * 1024,
			default => $number,
		};
	}
	
	/**
	 * Every script under the site's folder placed: the findings that need no
	 * reading at once, the files of the open areas read by the scan, the
	 * newest first. `reported` holds the key of each finding, in the same
	 * order; `clean` the keys of the files judged that nothing is said of.
	 * A file whose key is in `$seen` was judged at this compile time already
	 *
	 * @param array<string, mixed> $scripts
	 * @param array<string, string> $roots Scan::roots()
	 * @param array<string, int> $seen
	 * @return array{findings: list<array>, reported: list<string>, clean: list<string>}
	 */
	public function placed(
		array $scripts,
		array $roots,
		array $seen,
	): array
	{
		$root = $roots['root'] . '/';
		$findings = [];
		$reported = [];
		$clean = [];
		$ask = [];
		
		foreach($scripts as $path => $script)
		{
			$file = str_replace('\\', '/', (string)$path);
			
			// another site's script on a shared server, or one of no PHP name: not this site's to name
			if(str_starts_with($file, $root) === false || preg_match(Scan::EXECUTABLE, basename($file)) !== 1)
			{
				continue;
			}
			
			$relative = substr($file, strlen($root));
			$script = is_array($script) ? $script : [];
			[$area, $inside] = $this->entries->locate($relative, $roots);
			$word = $this->word($relative, $area, $inside, $file, $roots);
			
			if($word === null)
			{
				continue;
			}
			
			$key = self::key($relative, $script);
			
			if(isset($seen[$key]))
			{
				continue;
			}
			
			$row = [
				'key' => $key,
				'area' => $area,
				'path' => $inside,
				'file' => $file,
				'script' => $script,
				'word' => $word,
				'more' => $this->more($word, $area, $inside, $roots),
			];
				
			if($word === '')
			{
				$ask[] = $row;
			}
			elseif($this->said($row, $roots))
			{
				$tier = self::tier($row['word'], $area);
				$findings[] = $this->finding($row, $tier);
				$reported[] = $key;
			}
			else
			{
				$clean[] = $key;
			}
		}
		
		// the newest files first: a file dropped today is read before a second application's old ones
		usort($ask, static fn(array $a, array $b): int => self::stamp($b['script']) <=> self::stamp($a['script']));
		
		foreach($this->read(array_slice($ask, 0, self::JUDGED_MAX)) as [$row, $finding])
		{
			if($finding === null)
			{
				$clean[] = $row['key'];
				
				continue;
			}
			
			$findings[] = $finding;
			$reported[] = $row['key'];
		}
		
		return ['findings' => $findings, 'reported' => $reported, 'clean' => $clean];
	}
	
	/**
	 * What a script's place says of it before anything is read: null for a
	 * file that belongs to something (core's, a listed plugin's, a theme's, a
	 * must-use plugin's, the plugin's own store, a file whose list is not at
	 * hand), a detector word for one a list or the plugins' list disowns, ''
	 * for a file of the open areas, which the scan reads
	 *
	 * @param array<string, string> $roots
	 */
	protected function word(
		string $relative,
		string $area,
		string $inside,
		string $file,
		array $roots,
	): ?string
	{
		return match($area)
		{
			'core' => $this->coreWord($relative),
			'plugins' => $this->pluginWord($inside),
			'themes' => null,
			'content' => $this->contentWord($inside, $file, $roots),
			// core's own files at the root's top, the configuration WordPress loads among them
			'root' => in_array($relative, Sender::CORE_ROOT_FILES, true) ? null : '',
			default => '',
		};
	}
	
	/** a file under wp-admin/ or wp-includes/: foreign where the cached core list does not name it */
	protected function coreWord(
		string $relative,
	): ?string
	{
		if($this->core === null)
		{
			$version = Inventory::version((string)get_bloginfo('version'));
			$locale = function_exists('get_locale') ? (string)get_locale() : 'en_US';
			// only a list at hand: the sweep fetches none
			$cached = $this->sums()->coreCached($version, $locale);
			$this->core = $cached ? ($this->sums()->core($version, $locale) ?? false) : false;
		}
		
		return $this->core === false || isset($this->core[$relative]) ? null : self::DETECTOR_CORE_FOREIGN;
	}
	
	/**
	 * A file inside the plugins folder: a leftover where no installed plugin
	 * owns its directory, foreign where the plugin's cached wordpress.org
	 * list does not name it; nothing for a single-file plugin, a plugin
	 * without a version or a list, and while the installed plugins or the
	 * list cannot be read
	 */
	protected function pluginWord(
		string $inside,
	): ?string
	{
		$slash = strpos($inside, '/');
		$this->versions ??= $this->scan()->pluginVersions();
		
		if($slash === false || $this->versions === [])
		{
			return null;
		}
		
		$slug = substr($inside, 0, $slash);
		
		// no key is no installed plugin; a key with '' is one whose header names no version
		if(array_key_exists($slug, $this->versions) === false)
		{
			return self::DETECTOR_LEFTOVER;
		}
		
		$version = (string)$this->versions[$slug];
		
		if(array_key_exists($slug, $this->lists) === false)
		{
			$cached = $version !== '' && $this->sums()->pluginCached($slug, $version);
			$this->lists[$slug] = $cached ? $this->sums()->plugin($slug, $version) : false;
		}
		
		$list = $this->lists[$slug];
		
		$name = substr($inside, $slash + 1);
		
		return is_array($list) && isset($list[$name]) === false ? self::DETECTOR_PLUGIN_FOREIGN : null;
	}
	
	/**
	 * A file in wp-content outside plugins, themes and uploads: nothing for
	 * the plugin's own store and a must-use plugin, a leftover inside a
	 * plugin-owned data directory whose plugin is not installed, else the
	 * scan's to read
	 *
	 * @param array<string, string> $roots
	 */
	protected function contentWord(
		string $inside,
		string $file,
		array $roots,
	): ?string
	{
		$own = str_starts_with($inside, 'ovos-codesafe/') || str_starts_with($inside, 'ovos-console/');
		
		if($own || str_starts_with($file, $roots['mu'] . '/'))
		{
			return null;
		}
		
		$top = explode('/', $inside, 2)[0];
		
		$orphan = str_contains($inside, '/') && $this->scan()->writerOwners($top, $roots) !== null;
		
		return $orphan ? self::DETECTOR_LEFTOVER : '';
	}
	
	/**
	 * Whether a file with a word is said: one on disk as its word names it,
	 * unless it runs nothing (runsNothing()); one gone from disk only where
	 * nothing explains its going (Scan::removedByDesign()), and then as
	 * vanished. An update explains a core or plugin file that is gone
	 *
	 * @param array<string, mixed> $row
	 * @param array<string, string> $roots
	 */
	protected function said(
		array &$row,
		array $roots,
	): bool
	{
		if(@is_file($row['file']))
		{
			return $this->runsNothing($row['file']) === false;
		}
		
		if($this->scan()->removedByDesign($row['area'], $row['file']))
		{
			return false;
		}
		
		$row['word'] = self::DETECTOR_VANISHED;
		$row['more'] = self::PLACES[self::DETECTOR_VANISHED];
		
		return true;
	}
	
	/**
	 * Whether a file on disk is a listing guard (Scan::isStub()) or stops
	 * before any of its code runs (Scan::inert()): a plugin's data under a PHP
	 * name, which the watch and the scan list as info
	 */
	protected function runsNothing(
		string $file,
	): bool
	{
		$size = @filesize($file);
		
		if(is_int($size) === false || $size > Scan::DATA_BYTES)
		{
			return false;
		}
		
		if($this->scan()->isStub($file, $size))
		{
			return true;
		}
		
		$source = @file_get_contents($file, false, null, 0, Scan::DATA_BYTES);
		
		return is_string($source) && Scan::inert($source);
	}
	
	/**
	 * The files of the open areas as the scan reads them: each with the
	 * finding to report or null. A file gone from disk is vanished where
	 * nothing explains it; one on disk is reported where the scan's own
	 * reading finds something above info, under the twin of the place's
	 * word, in the scan's words; urgent, or at the scan's own tier (scans())
	 *
	 * @param list<array<string, mixed>> $rows
	 * @return list<array{0: array, 1: ?array}>
	 */
	protected function read(
		array $rows,
	): array
	{
		$roots = $this->scan()->roots();
		$files = [];
		
		foreach($rows as $index => $row)
		{
			if(@is_file($row['file']))
			{
				$files[$index] = [$row['area'], $row['file']];
			}
		}
		
		$said = $files === [] ? [] : $this->scan()->judgeFiles($files);
		$read = [];
		
		foreach($rows as $index => $row)
		{
			if(isset($files[$index]) === false)
			{
				$gone = $this->said($row, $roots);
				$read[] = [$row, $gone ? $this->finding($row, Scan::TIER_URGENT) : null];
				
				continue;
			}
			
			$worst = self::worst($said[$index] ?? []);
			
			if($worst === null)
			{
				$read[] = [$row, null];
				
				continue;
			}
			
			$row['word'] = $worst['detector'] === self::SCAN_HIDDEN ? self::DETECTOR_HIDDEN : self::twin($row['area']);
			$words = (string)($worst['detail'] ?? '');
			$row['more'] = self::PLACES[$row['word']] . ($words === '' ? '' : ' · ' . $words);
			$tier = self::scans($row['area'], $row['path']) ? $worst['tier'] : Scan::TIER_URGENT;
			$read[] = [$row, $this->finding($row, $tier)];
		}
		
		return $read;
	}
	
	/**
	 * The scan's finding above info for one file, the urgent one before the
	 * high one; null where it found nothing to say
	 *
	 * @param list<array<string, mixed>> $said
	 */
	protected static function worst(
		array $said,
	): ?array
	{
		$worst = null;
		
		foreach($said as $finding)
		{
			$tops = $finding['tier'] === Scan::TIER_URGENT && ($worst['tier'] ?? '') !== Scan::TIER_URGENT;
			
			if($finding['tier'] !== Scan::TIER_INFO && ($worst === null || $tops))
			{
				$worst = $finding;
			}
		}
		
		return $worst;
	}
	
	/** the detector word of an open area's stranger */
	protected static function twin(
		string $area,
	): string
	{
		return match($area)
		{
			'uploads' => self::DETECTOR_UPLOADS,
			'content' => self::DETECTOR_CONTENT,
			default => self::DETECTOR_ROOT,
		};
	}
	
	/**
	 * Whether the scan's own tier stands for a file it read, where the place
	 * alone makes nothing urgent: a folder of the document root, which may be
	 * a second application's, and the cache, where a cache plugin no list
	 * names writes code. Everywhere else a stranger PHP compiled is urgent
	 */
	protected static function scans(
		string $area,
		string $inside,
	): bool
	{
		return ($area === 'root' && str_contains($inside, '/'))
			|| ($area === 'content' && str_starts_with($inside, 'cache/'));
	}
	
	/**
	 * The tier of a word no reading stands behind, as the executed-file
	 * watch gives its twin: urgent, but high for a leftover in the plugins
	 * folder
	 */
	public static function tier(
		string $word,
		string $area,
	): string
	{
		return $word === self::DETECTOR_LEFTOVER && $area === 'plugins' ? Scan::TIER_HIGH : Scan::TIER_URGENT;
	}
	
	/**
	 * What follows the compile's own words in a finding's detail: the place,
	 * and for a leftover whose directory it is
	 *
	 * @param array<string, string> $roots
	 */
	protected function more(
		string $word,
		string $area,
		string $inside,
		array $roots,
	): string
	{
		if($word !== self::DETECTOR_LEFTOVER)
		{
			return self::PLACES[$word] ?? '';
		}
		
		$top = explode('/', $inside, 2)[0];
		
		if($area === 'plugins')
		{
			return 'no installed plugin owns plugins/' . $top;
		}
		
		$owners = $this->scan()->writerOwners($top, $roots) ?? [];
		
		$installed = count($owners) > 1 ? ', none installed)' : ', not installed)';
		
		return 'in ' . $top . '/ (' . implode(' or ', $owners) . $installed;
	}
	
	/**
	 * One finding in the integrity report's shape: the detector word, the
	 * tier, the scan's area and path, and the compile's story in the detail
	 *
	 * @param array<string, mixed> $row
	 * @return array<string, mixed>
	 */
	protected function finding(
		array $row,
		string $tier,
	): array
	{
		$used = (int)($row['script']['last_used_timestamp'] ?? 0);
		$text = 'compiled by PHP' . ($used > 0 ? ' · last used ' . gmdate('d.m. H:i', $used) . ' UTC' : '');
		$finding = [
			'detector' => $row['word'],
			'tier' => $tier,
			'area' => $row['area'],
			'path' => $this->scan()->cleanPath($row['path']),
			'detail' => mb_substr($text . ($row['more'] === '' ? '' : ' · ' . $row['more']), 0, Scan::MAX_DETAIL),
		];
		$size = @is_file($row['file']) ? @filesize($row['file']) : false;
		
		if(is_int($size))
		{
			$finding['size'] = $size;
		}
		
		if(self::stamp($row['script']) > 0)
		{
			$finding['mtime'] = self::stamp($row['script']);
		}
		
		return $finding;
	}
	
	/** the file's time as PHP compiled it; 0 where OPcache does not check times */
	protected static function stamp(
		array $script,
	): int
	{
		return (int)($script['timestamp'] ?? 0);
	}
	
	/** a file at one compile time, as SEEN remembers it */
	protected static function key(
		string $relative,
		array $script,
	): string
	{
		$stamp = self::stamp($script);
		
		return substr(md5($relative . '|' . $stamp), 0, self::KEY);
	}
	
	/**
	 * The files judged before, by key
	 *
	 * @return array<string, int>
	 */
	public function seen(): array
	{
		$kept = get_option(self::SEEN, '');
		
		return is_string($kept) && $kept !== '' ? array_flip(str_split($kept, self::KEY)) : [];
	}
	
	/**
	 * More keys onto SEEN; past SEEN_MAX the oldest go
	 *
	 * @param list<string> $keys
	 */
	protected function seeNow(
		array $keys,
	): void
	{
		if($keys === [])
		{
			return;
		}
		
		$kept = get_option(self::SEEN, '');
		$all = (is_string($kept) ? $kept : '') . implode('', $keys);
		
		update_option(self::SEEN, substr($all, -self::SEEN_MAX * self::KEY), false);
	}
	
	/**
	 * What the settings page may say: the switch, how the last sweep ended,
	 * when, how many scripts it read and what it last reported
	 *
	 * @return array{enabled: bool, state: string, swept_at: int, scripts: int, last: ?array}
	 */
	public function status(): array
	{
		$option = $this->option();
		
		return [
			'enabled' => $this->isEnabled(),
			'state' => (string)($option['state'] ?? ''),
			'swept_at' => (int)($option['swept_at'] ?? 0),
			'scripts' => (int)($option['scripts'] ?? 0),
			'last' => is_array($option['last'] ?? null) ? $option['last'] : null,
		];
	}
	
	protected function scan(): Scan
	{
		return $this->scan ??= new Scan($this->config);
	}
	
	protected function sums(): Checksums
	{
		return $this->sums ??= new Checksums(2);
	}
	
	/**
	 * @return array<string, mixed>
	 */
	protected function option(): array
	{
		return (array)get_option(self::OPTION, []);
	}
	
	protected function remember(
		array $patch,
	): void
	{
		update_option(self::OPTION, $patch + $this->option(), true);
	}
	
	/**
	 * The scan runner's lock idiom: a lock older than LOCK_TTL, or dated more
	 * than LOCK_TTL ahead of the clock, which no request took, is taken over
	 */
	protected function lock(): bool
	{
		$held = get_option(self::LOCK);
		$now = time();
		
		$fresh = $held !== false && $now - (int)$held < self::LOCK_TTL;
		
		if($fresh && Clock::ahead((int)$held, $now, self::LOCK_TTL) === false)
		{
			return false;
		}
		
		if($held !== false)
		{
			delete_option(self::LOCK);
		}
		
		return add_option(self::LOCK, $now, '', false);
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

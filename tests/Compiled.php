<?php
declare(strict_types=1);

namespace Tests;

use Closure;
use Ovos\Codesafe\Checksums;
use Ovos\Codesafe\Compiled as BaseCompiled;
use Ovos\Codesafe\Config;
use Ovos\Codesafe\Entries as BaseEntries;
use Ovos\Codesafe\Lifecycle;
use Ovos\Codesafe\Scan;
use Ovos\Codesafe\Sender;
use Ovos\Test;
use Ovos\Test\Internal;
use RuntimeException;

use function array_column;
use function array_combine;
use function array_unique;
use function array_keys;
use function array_map;
use function array_merge;
use function count;
use function delete_option;
use function dirname;
use function file_get_contents;
use function file_put_contents;
use function gmdate;
use function in_array;
use function is_dir;
use function is_int;
use function json_decode;
use function md5;
use function mkdir;
use function realpath;
use function rmdir;
use function scandir;
use function sort;
use function str_contains;
use function str_ends_with;
use function str_repeat;
use function str_replace;
use function str_starts_with;
use function strlen;
use function strpos;
use function substr;
use function sys_get_temp_dir;
use function time;
use function uniqid;
use function unlink;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';

/**
 * The compiled-script sweep without WordPress and without OPcache: a temp
 * WordPress-shaped tree, the wordpress.org lists and the installed plugins as
 * fixtures, and OPcache's answer handed in as a closure.
 */
class Compiled extends Test
{
	/** core's listing guard */
	protected const string GOLDEN = "<?php\n// Silence is golden.\n";
	
	/** W3 Total Cache's config: an exit, then the data */
	protected const string W3TC = "<?php exit; ?>{\"pgcache.enabled\":false}";
	
	/** the settings of a site connected to a console */
	protected const array CONNECTED = [
		'enabled' => true,
		'url' => 'https://codesafe.example',
		'api_key' => 'secret-key',
	];
	
	/** the versions of the fixture's installed plugins; '' is a header that names none */
	protected const array INSTALLED = [
		'akismet' => '5.7',
		'premium' => '1.0',
		'noversion' => '',
		'w3-total-cache' => '2.8',
		'sitepress-multilingual-cms' => '4.7',
	];
	
	/** a script's times as OPcache says them */
	protected const int USED = 1796817600;
	
	protected const int BUILT = 1796800000;
	
	protected string $root;
	
	/** @var array<string, string> */
	protected array $roots;
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		$GLOBALS['wp']['options'][Config::OPTION] = self::CONNECTED;
		
		$base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-compiled-' . uniqid();
		mkdir($base, 0700, true);
		$this->root = str_replace('\\', '/', (string)realpath($base));
		$this->roots = [
			'root' => $this->root,
			'content' => $this->root . '/wp-content',
			'plugins' => $this->root . '/wp-content/plugins',
			'mu' => $this->root . '/wp-content/mu-plugins',
			'themes' => $this->root . '/wp-content/themes',
			'uploads' => $this->root . '/wp-content/uploads',
		];
		
		foreach([
			'index.php' => '<?php // the site',
			'wp-config.php' => '<?php // the configuration',
			'about.php' => '<?php echo 1; // a stranger in the root',
			'tools/app.php' => '<?php echo 1; // a second application',
			'tools/shell.php' => "<?php\nif(isset(\$_POST['k'])) { eval(\$_POST['k']); }\n",
			'tools/packed.php' => "<?php\n@eval(base64_decode('ZWNobyAxOw=='));\n",
			'wp-admin/admin-ajax.php' => '<?php // core entry',
			'wp-admin/evil.php' => '<?php echo 1; // not in the core list',
			'wp-admin/index.php' => self::GOLDEN,
			'wp-includes/version.php' => '<?php // core',
			'wp-content/x.php' => '<?php echo 1; // loose in wp-content',
			'wp-content/tool/y.php' => '<?php echo 1; // in a folder nobody owns',
			'wp-content/.hidden/s.php' => '<?php echo 1; // hidden',
			'wp-content/index.php' => self::GOLDEN,
			'wp-content/advanced-cache.php' => '<?php echo 1; // a drop-in of an installed plugin',
			'wp-content/wp-cache-config.php' => '<?php echo 1; // a drop-in nobody installed owns',
			'wp-content/cache/page.php' => '<?php die(); ?><html>',
			'wp-content/cache/code.php' => '<?php echo 1; // code where caches keep data',
			'wp-content/languages/de_DE.l10n.php' => "<?php\nreturn ['messages' => ['a' => 'b']];",
			'wp-content/upgrade/pkg/x.php' => '<?php echo 1; // an update being unpacked',
			'wp-content/uploads/2026/09/x.php' => '<?php echo 1; // PHP under uploads',
			'wp-content/uploads/2026/index.php' => self::GOLDEN,
			'wp-content/uploads/aios/settings.php' => "<?php __halt_compiler();{\"rules\":[]}",
			'wp-content/plugins/akismet/akismet.php' => '<?php // listed',
			'wp-content/plugins/akismet/inc.php' => '<?php echo 1; // not in the list',
			'wp-content/plugins/akismet/index.php' => self::GOLDEN,
			'wp-content/plugins/premium/api.php' => '<?php echo 1; // no list on wordpress.org',
			'wp-content/plugins/hello.php' => '<?php echo 1; // single-file plugin',
			'wp-content/plugins/noversion/x.php' => '<?php echo 1;',
			'wp-content/plugins/leftover/inc.php' => '<?php echo 1;',
			'wp-content/plugins/leftover/data.php' => self::W3TC,
			'wp-content/plugins/leftover/index.php' => self::GOLDEN,
			'wp-content/plugins/w3-total-cache/w3-total-cache.php' => '<?php // installed owner',
			'wp-content/plugins/sitepress-multilingual-cms/sitepress.php' => '<?php // installed compiler',
			'wp-content/mu-plugins/m.php' => '<?php echo 1; // must-use',
			'wp-content/themes/t/f.php' => '<?php echo 1; // a theme file',
			'wp-content/themes/t/packed.php' => "<?php\n@eval(base64_decode('ZWNobyAxOw=='));\n",
			'wp-content/ovos-codesafe/index.php' => "<?php\n// silence is golden\n",
			'wp-content/w3tc-config/master.php' => '<?php echo 1; // in an installed plugin\'s data directory',
			'wp-content/wp-rocket-config/site.php' => '<?php echo 1; // left by wp-rocket',
			'wp-content/nfwlog/cache.php' => self::W3TC,
		] as $path => $content)
		{
			$file = $this->root . '/' . $path;
			
			if(is_dir(dirname($file)) === false)
			{
				mkdir(dirname($file), 0700, true);
			}
			
			file_put_contents($file, $content);
		}
	}
	
	#[Internal]
	public function finalize(): void
	{
		$this->remove($this->root);
	}
	
	protected function remove(
		string $path,
	): void
	{
		if(is_dir($path) === false)
		{
			return;
		}
		
		foreach((array)scandir($path) as $entry)
		{
			if($entry === '.' || $entry === '..')
			{
				continue;
			}
			
			$child = $path . '/' . $entry;
			is_dir($child) ? $this->remove($child) : unlink($child);
		}
		
		rmdir($path);
	}
	
	/**
	 * OPcache's list for paths relative to the tree, a path with a leading
	 * slash taken as it is: each as OPcache describes a script
	 *
	 * @param list<string>|array<string, int> $paths a list of paths, or path → compile time
	 * @return array<string, array<string, mixed>>
	 */
	protected function scripts(
		array $paths,
	): array
	{
		$scripts = [];
		
		foreach($paths as $path => $built)
		{
			[$path, $built] = is_int($path) ? [$built, self::BUILT] : [$path, $built];
			$full = str_starts_with($path, '/') || str_contains($path, ':') ? $path : $this->root . '/' . $path;
			$scripts[$full] = [
				'full_path' => $full,
				'hits' => 3,
				'last_used_timestamp' => self::USED,
				'timestamp' => $built,
			];
		}
		
		return $scripts;
	}
	
	/**
	 * A sweep over the temp tree: the fixture lists (cached unless said), the
	 * installed plugins, and OPcache answering $scripts, or nothing where it
	 * is not readable. asked() holds what OPcache was asked, the scan's
	 * `read` the files it was handed
	 *
	 * @param array<string, array<string, mixed>> $scripts
	 * @return BaseCompiled&object{asked: list<bool>, scan: Scan, lists: Checksums}
	 */
	protected function compiled(
		array $scripts,
		bool $cached = true,
		?array $versions = null,
		?int $summary = null,
		bool $readable = true,
	): BaseCompiled
	{
		$config = new Config;
		$lists = new class($cached) extends Checksums
		{
			/** how often a list was asked for while none was cached */
			public int $fetched = 0;
			
			public function __construct(
				public bool $isCached,
			)
			{
				parent::__construct(1);
			}
			
			public function core(
				string $version,
				string $locale,
			): ?array
			{
				$this->fetched+= $this->isCached ? 0 : 1;
				
				return [
					'wp-admin/admin-ajax.php' => md5('a'),
					'wp-admin/index.php' => md5('b'),
					'wp-includes/version.php' => md5('c'),
				];
			}
			
			public function coreCached(
				string $version,
				string $locale,
			): bool
			{
				return $this->isCached;
			}
			
			public function plugin(
				string $slug,
				string $version,
			): ?array
			{
				$this->fetched+= $this->isCached ? 0 : 1;
				
				$listed = $slug === 'akismet' && $version === '5.7';
				
				return $listed ? ['akismet.php' => md5('a'), 'index.php' => md5('b')] : null;
			}
			
			public function pluginCached(
				string $slug,
				string $version,
			): bool
			{
				return $this->isCached;
			}
		};
		$versions ??= self::INSTALLED;
		$scan = new class($config, $this->roots, $versions) extends Scan
		{
			/** @var list<list<string>> the paths each judgeFiles() call was handed */
			public array $read = [];
			
			public function __construct(
				Config $config,
				protected array $tree,
				public array $installed,
			)
			{
				parent::__construct($config);
			}
			
			public function roots(): array
			{
				return $this->tree;
			}
			
			public function pluginVersions(): array
			{
				return $this->installed;
			}
			
			public function judgeFiles(
				array $files,
			): array
			{
				$this->read[] = array_column($files, 1);
				
				return parent::judgeFiles($files);
			}
			
			protected function storePaths(): array
			{
				$store = $this->tree['content'] . '/ovos-codesafe';
				
				return ['store' => $store, 'stub' => $store, 'legacy' => ''];
			}
		};
		$entries = new class($config, new Sender($config), $scan, $lists) extends BaseEntries
		{
			protected function coreVersion(): string
			{
				return '7.1.2';
			}
		};
		$asked = [];
		$reader = static function(bool $full) use ($scripts, $summary, $readable, &$asked): ?array
		{
			$asked[] = $full;
			
			if($readable === false)
			{
				return null;
			}
			
			$counted = $summary ?? count($scripts);
			$status = ['opcache_enabled' => true, 'opcache_statistics' => ['num_cached_scripts' => $counted]];
			
			return $full ? $status + ['scripts' => $scripts] : $status;
		};
		
		$compiled = new class($config, $entries, $scan, $lists, $reader) extends BaseCompiled
		{
			public bool $onWeb = true;
			
			public bool $room = true;
			
			public bool $throws = false;
			
			public ?Closure $whatWasAsked = null;
			
			public Scan $theScan;
			
			public Checksums $theLists;
			
			protected function web(): bool
			{
				return $this->onWeb;
			}
			
			protected function roomy(): bool
			{
				return $this->room;
			}
			
			public function sweep(): array
			{
				if($this->throws)
				{
					throw new RuntimeException('the sweep died');
				}
				
				return parent::sweep();
			}
			
			/** @return list<bool> */
			public function asked(): array
			{
				return ($this->whatWasAsked)();
			}
			
			public function take(): bool
			{
				return $this->lock();
			}
		};
		$compiled->whatWasAsked = static function() use (&$asked): array
		{
			return $asked;
		};
		$compiled->theScan = $scan;
		$compiled->theLists = $lists;
		
		return $compiled;
	}
	
	/**
	 * The findings of one sweep by `area:path`
	 *
	 * @return array<string, array<string, mixed>>
	 */
	protected function found(
		array $result,
	): array
	{
		$key = static fn(array $finding): string => $finding['area'] . ':' . $finding['path'];
		$keys = array_map($key, $result['findings']);
		
		return (array)array_combine($keys, $result['findings']);
	}
	
	/** the memory of judged files emptied: the next sweep judges every file again */
	protected function forget(): void
	{
		delete_option(BaseCompiled::SEEN);
	}
	
	/** the body of the report posted as the $index-th */
	protected function posted(
		int $index = 0,
	): array
	{
		return (array)json_decode((string)($GLOBALS['wp']['posted'][$index][1]['body'] ?? ''), true);
	}
	
	/**
	 * RULE: only a PHP-named script under the site's own folder is placed:
	 * another site's on the same server, a sibling folder that begins with
	 * this one's name, and a script of no PHP name say nothing, are read by
	 * nobody and are in no report.
	 * Falsify: drop the trailing slash of the root's prefix — the sibling's
	 * about.php reads as this site's; skip the name check — notes.txt is
	 * handed to the scan.
	 */
	public function onlyTheSitesOwnFolderIsPlaced(): bool
	{
		$scripts = $this->scripts([
			'/srv/other-site/wp-content/uploads/shell.php',
			$this->root . '-staging/about.php',
			dirname($this->root) . '/about.php',
			'wp-content/uploads/2026/09/notes.txt',
			'about.php',
		]);
		$compiled = $this->compiled($scripts);
		$result = $compiled->sweep();
		$body = (string)($GLOBALS['wp']['posted'][0][1]['body'] ?? '');
		
		return array_keys($this->found($result)) === ['root:about.php']
			&& $compiled->theScan->read === [[$this->root . '/about.php']]
			&& $result['scripts'] === 5
			&& count($GLOBALS['wp']['posted']) === 1
			&& str_contains($body, 'other-site') === false
			&& str_contains($body, '-staging') === false
			&& str_contains($body, 'notes.txt') === false;
	}
	
	/**
	 * RULE: a stranger in a place no list vouches for is read by the scan
	 * and said under the place's word at the watch's tier: urgent under
	 * uploads, at the document root's top, in wp-content and in a hidden
	 * path; in a folder of the document root at the tier of the code shape
	 * the scan finds. The detail tells the compile's story, the place, and
	 * what the scan read.
	 * Falsify: answer the root's word for every area — uploads reads as
	 * compiled_root; make every stranger urgent — tools/packed.php reads
	 * urgent; take the scan's word before the hidden twin — .hidden reads as
	 * compiled_content.
	 */
	public function aStrangerIsSaidUnderItsPlacesWord(): bool
	{
		$compiled = $this->compiled($this->scripts([
			'about.php',
			'tools/shell.php',
			'tools/packed.php',
			'wp-content/uploads/2026/09/x.php',
			'wp-content/x.php',
			'wp-content/tool/y.php',
			'wp-content/.hidden/s.php',
		]));
		$found = $this->found($compiled->sweep());
		$used = gmdate('d.m. H:i', self::USED);
		$tiers = array_column($found, 'tier', 'detector');
		$uploads = $found['uploads:2026/09/x.php'] ?? [];
		$packed = (string)($found['root:tools/packed.php']['detail'] ?? '');
		
		return count($found) === 7
			&& ($found['root:about.php']['detector'] ?? '') === 'compiled_root'
			&& $found['root:about.php']['tier'] === 'urgent'
			&& ($found['root:tools/shell.php']['detector'] ?? '') === 'compiled_root'
			&& $found['root:tools/shell.php']['tier'] === 'urgent'
			&& ($found['root:tools/packed.php']['detector'] ?? '') === 'compiled_root'
			&& $found['root:tools/packed.php']['tier'] === 'high'
			&& str_ends_with($packed, '· in the document root, not shipped by core · eval() fed by base64_decode()')
			&& ($uploads['detector'] ?? '') === 'compiled_uploads'
			&& $uploads['tier'] === 'urgent'
			&& $uploads['detail'] === 'compiled by PHP · last used ' . $used . ' UTC · PHP under uploads'
			&& $uploads['size'] === strlen('<?php echo 1; // PHP under uploads')
			&& $uploads['mtime'] === self::BUILT
			&& array_keys($uploads) === ['detector', 'tier', 'area', 'path', 'detail', 'size', 'mtime']
			&& ($found['content:x.php']['detector'] ?? '') === 'compiled_content'
			&& ($found['content:tool/y.php']['detector'] ?? '') === 'compiled_content'
			&& $tiers['compiled_content'] === 'urgent'
			&& ($found['content:.hidden/s.php']['detector'] ?? '') === 'compiled_hidden'
			&& $tiers['compiled_hidden'] === 'urgent'
			&& str_contains($found['content:.hidden/s.php']['detail'], 'in a hidden path');
	}
	
	/**
	 * RULE: what belongs to something is not said, and no info row is sent:
	 * core's own files, the configuration, a listed plugin file, a plugin
	 * without a list or a version, a single-file plugin, a theme, a must-use
	 * plugin, the plugin's own store, an installed plugin's data directory, a
	 * drop-in its plugin owns, a translation, the upgrade folder, a listing guard, a file
	 * that stops before any code runs, a cached page, and a second
	 * application's plain code. Nothing is posted.
	 * Falsify: report the scan's info rows — aios/settings.php is sent as
	 * inert; place a theme's file with the open areas — themes/t/f.php is
	 * read; drop runsNothing() — leftover/data.php reads as a leftover.
	 */
	public function whatBelongsToSomethingIsNotSaid(): bool
	{
		$compiled = $this->compiled($this->scripts([
			'index.php',
			'wp-config.php',
			'tools/app.php',
			'wp-admin/admin-ajax.php',
			'wp-admin/index.php',
			'wp-includes/version.php',
			'wp-content/index.php',
			'wp-content/advanced-cache.php',
			'wp-content/languages/de_DE.l10n.php',
			'wp-content/upgrade/pkg/x.php',
			'wp-content/cache/page.php',
			'wp-content/uploads/2026/index.php',
			'wp-content/uploads/aios/settings.php',
			'wp-content/plugins/akismet/akismet.php',
			'wp-content/plugins/akismet/index.php',
			'wp-content/plugins/premium/api.php',
			'wp-content/plugins/hello.php',
			'wp-content/plugins/noversion/x.php',
			'wp-content/plugins/leftover/data.php',
			'wp-content/plugins/leftover/index.php',
			'wp-content/mu-plugins/m.php',
			'wp-content/themes/t/f.php',
			'wp-content/ovos-codesafe/index.php',
			'wp-content/w3tc-config/master.php',
			'wp-content/nfwlog/cache.php',
		]));
		$result = $compiled->sweep();
		$read = $compiled->theScan->read[0] ?? [];
		
		return $result['findings'] === []
			&& $result['sent'] === -1
			&& $result['state'] === BaseCompiled::STATE_SWEPT
			&& $GLOBALS['wp']['posted'] === []
			&& in_array($this->root . '/wp-content/themes/t/f.php', $read, true) === false
			&& in_array($this->root . '/wp-content/mu-plugins/m.php', $read, true) === false
			&& in_array($this->root . '/index.php', $read, true) === false
			&& in_array($this->root . '/wp-config.php', $read, true) === false
			&& in_array($this->root . '/wp-content/ovos-codesafe/index.php', $read, true) === false
			&& in_array($this->root . '/tools/app.php', $read, true);
	}
	
	/**
	 * RULE: a drop-in no installed plugin owns and code where caches keep
	 * data are said as the scan reads them: the cache's at the scan's own
	 * tier, high, the drop-in at the place's.
	 * Falsify: give the cache file the place's tier — it reads urgent.
	 */
	public function theCachesCodeKeepsTheScansTier(): bool
	{
		$compiled = $this->compiled($this->scripts(['wp-content/cache/code.php', 'wp-content/wp-cache-config.php']));
		$found = $this->found($compiled->sweep());
		
		return ($found['content:cache/code.php']['detector'] ?? '') === 'compiled_content'
			&& $found['content:cache/code.php']['tier'] === 'high'
			&& str_contains($found['content:cache/code.php']['detail'], 'code where caches keep data')
			&& ($found['content:wp-cache-config.php']['detector'] ?? '') === 'compiled_content'
			&& $found['content:wp-cache-config.php']['tier'] === 'urgent';
	}
	
	/**
	 * RULE: under core and inside a wordpress.org plugin a name its cached
	 * list does not hold is foreign, urgent. The sweep fetches no list: with
	 * none at hand nothing is said and nothing is asked of wordpress.org.
	 * Falsify: ask for the list whether cached or not — `fetched` counts;
	 * test the name's presence the other way round — admin-ajax.php is
	 * foreign.
	 */
	public function aNameNoListHoldsIsForeign(): bool
	{
		$scripts = $this->scripts([
			'wp-admin/admin-ajax.php',
			'wp-admin/evil.php',
			'wp-content/plugins/akismet/akismet.php',
			'wp-content/plugins/akismet/inc.php',
		]);
		$found = $this->found($this->compiled($scripts)->sweep());
		$evil = $found['core:wp-admin/evil.php'] ?? [];
		$this->forget();
		$blind = $this->compiled($scripts, cached: false);
		$nothing = $blind->sweep();
		
		return array_keys($found) === ['core:wp-admin/evil.php', 'plugins:akismet/inc.php']
			&& $evil['detector'] === 'compiled_core_foreign'
			&& $evil['tier'] === 'urgent'
			&& str_ends_with($evil['detail'], '· under core, not in the wordpress.org list for this version')
			&& $found['plugins:akismet/inc.php']['detector'] === 'compiled_plugin_foreign'
			&& $found['plugins:akismet/inc.php']['tier'] === 'urgent'
			&& $nothing['findings'] === []
			&& $blind->theLists->fetched === 0;
	}
	
	/**
	 * RULE: code in a plugins directory no installed plugin owns is a
	 * leftover, high; code in a plugin's data directory whose plugin is not
	 * installed is one, urgent; each named by its directory. While the
	 * installed plugins cannot be read, no plugins directory is a leftover.
	 * Falsify: read an empty plugin list as nothing installed — every
	 * plugin's file is a leftover; drop the plugins rule of tier() — the
	 * plugins leftover reads urgent.
	 */
	public function aLeftoverIsNamedByItsDirectory(): bool
	{
		$scripts = $this->scripts([
			'wp-content/plugins/leftover/inc.php',
			'wp-content/plugins/akismet/akismet.php',
			'wp-content/wp-rocket-config/site.php',
		]);
		$found = $this->found($this->compiled($scripts)->sweep());
		$rocket = $found['content:wp-rocket-config/site.php'] ?? [];
		$this->forget();
		$unread = $this->found($this->compiled($scripts, versions: [])->sweep());
		
		return array_keys($found) === ['plugins:leftover/inc.php', 'content:wp-rocket-config/site.php']
			&& $found['plugins:leftover/inc.php']['detector'] === 'compiled_leftover'
			&& $found['plugins:leftover/inc.php']['tier'] === 'high'
			&& str_ends_with($found['plugins:leftover/inc.php']['detail'], 'no installed plugin owns plugins/leftover')
			&& $rocket['detector'] === 'compiled_leftover'
			&& $rocket['tier'] === 'urgent'
			&& str_ends_with($rocket['detail'], '· in wp-rocket-config/ (wp-rocket, not installed)')
			&& array_keys($unread) === ['content:wp-rocket-config/site.php'];
	}
	
	/**
	 * RULE: a script PHP compiled that is no longer on disk is vanished,
	 * urgent, under uploads, in wp-content outside any plugin or theme and
	 * at the document root's top; nowhere else, and not where software
	 * writes and removes PHP by design.
	 * Falsify: report a file gone from any area — the updated plugin's file
	 * is vanished; drop the cache from removedByDesign() — a purged cache
	 * page is vanished; read a folder of the root as its top — tools/gone.php
	 * is vanished.
	 */
	public function aFileGoneIsVanishedOnlyWhereNothingExplainsIt(): bool
	{
		$compiled = $this->compiled($this->scripts([
			'gone.php',
			'wp-content/gone.php',
			'wp-content/tool/gone.php',
			'wp-content/uploads/2026/gone.php',
			'wp-content/uploads/cache/other/gone.php',
			// explained, every one
			'tools/gone.php',
			'wp-admin/gone.php',
			'wp-includes/gone.php',
			'wp-content/plugins/akismet/gone.php',
			'wp-content/plugins/removed/gone.php',
			'wp-content/themes/t/gone.php',
			'wp-content/mu-plugins/gone.php',
			'wp-content/cache/gone.php',
			'wp-content/upgrade/pkg/gone.php',
			'wp-content/languages/fr_FR.l10n.php',
			'wp-content/object-cache.php',
			'wp-content/w3tc-config/gone.php',
			'wp-content/wp-rocket-config/gone.php',
			'wp-content/uploads/cache/wpml/twig/ab/gone.php',
		]));
		$result = $compiled->sweep();
		$found = $this->found($result);
		$keys = array_keys($found);
		sort($keys);
		$gone = $found['uploads:2026/gone.php'] ?? [];
		
		$expected = [
			'content:gone.php',
			'content:tool/gone.php',
			'root:gone.php',
			'uploads:2026/gone.php',
			'uploads:cache/other/gone.php',
		];
		$words = array_unique(array_column($found, 'detector'));
		$tiers = array_unique(array_column($found, 'tier'));
		
		return $keys === $expected
			&& $words === ['compiled_vanished']
			&& $tiers === ['urgent']
			&& str_ends_with($gone['detail'], 'UTC · gone since')
			&& isset($gone['size']) === false
			&& $gone['mtime'] === self::BUILT
			// a file that is gone is read by nobody
			&& $compiled->theScan->read === [];
	}
	
	/**
	 * RULE: the scan's own answer for where a file gone says nothing, asked
	 * directly: an uploads folder an installed engine compiles into and one
	 * an installed plugin writes are explained, the same folders without
	 * their plugin are not.
	 * Falsify: answer by the folder's name alone — the folder reads as
	 * explained on a site that never had the plugin.
	 */
	public function aCompilersFolderExplainsOnlyWhereItIsInstalled(): bool
	{
		$scan = $this->compiled([])->theScan;
		$twig = $this->roots['uploads'] . '/cache/wpml/twig/ab/x.php';
		$fonts = $this->roots['uploads'] . '/smile_fonts/set/charmap.php';
		mkdir($this->roots['plugins'] . '/Ultimate_VC_Addons', 0700, true);
		$with = $scan->removedByDesign('uploads', $twig) && $scan->removedByDesign('uploads', $fonts);
		$this->remove($this->roots['plugins'] . '/sitepress-multilingual-cms');
		$this->remove($this->roots['plugins'] . '/Ultimate_VC_Addons');
		$bare = $this->compiled([])->theScan;
		
		return $with === true
			&& $bare->removedByDesign('uploads', $twig) === false
			&& $bare->removedByDesign('uploads', $fonts) === false
			&& $bare->removedByDesign('uploads', $this->roots['uploads'] . '/2026/x.php') === false
			&& $bare->removedByDesign('root', $this->root . '/x.php') === false
			&& $bare->removedByDesign('root', $this->root . '/tools/x.php') === true
			&& $bare->removedByDesign('content', $this->roots['content'] . '/x.php') === false
			&& $bare->removedByDesign('content', $this->roots['content'] . '/languages/x.php') === false
			&& $bare->removedByDesign('content', $this->roots['content'] . '/languages/plugins/a-de_DE.l10n.php')
			&& $bare->removedByDesign('content', $this->roots['content'] . '/db.php') === true
			&& $bare->removedByDesign('content', $this->roots['content'] . '/wp-cache-config.php') === true
			&& $bare->removedByDesign('content', $this->roots['content'] . '/upgrade-temp-backup/a/x.php') === true
			&& $bare->removedByDesign('content', $this->roots['mu'] . '/x.php') === true
			&& $bare->removedByDesign('plugins', $this->roots['plugins'] . '/a/x.php') === true;
	}
	
	/**
	 * RULE: the scan reads a single file as its walk would: nothing for a
	 * file of an area a list or the inventory answers for, of the must-use
	 * root, of the upgrade folder and of a plugin's data directory; the
	 * cache judged as a cache, a dot folder at any depth as hidden; each
	 * file's findings under its own key.
	 * Falsify: read every area — the theme's file gets a finding; forget
	 * the cache's bound — the cached page is content_php; look for the dot
	 * in the first folder alone — a/.b/c.php is not hidden.
	 */
	public function theScanReadsASingleFileAsItsWalkWould(): bool
	{
		mkdir($this->roots['content'] . '/a/.b', 0700, true);
		file_put_contents($this->roots['content'] . '/a/.b/c.php', '<?php echo 1;');
		$scan = $this->compiled([])->theScan;
		$said = $scan->judgeFiles([
			3 => ['themes', $this->roots['themes'] . '/t/packed.php'],
			4 => ['plugins', $this->roots['plugins'] . '/akismet/inc.php'],
			5 => ['core', $this->root . '/wp-admin/evil.php'],
			6 => ['content', $this->roots['mu'] . '/m.php'],
			7 => ['content', $this->roots['content'] . '/upgrade/pkg/x.php'],
			8 => ['content', $this->roots['content'] . '/w3tc-config/master.php'],
			9 => ['content', $this->roots['content'] . '/cache/page.php'],
			10 => ['content', $this->roots['content'] . '/cache/code.php'],
			11 => ['content', $this->roots['content'] . '/a/.b/c.php'],
			12 => ['uploads', $this->roots['uploads'] . '/2026/09/x.php'],
			13 => ['uploads', $this->roots['uploads'] . '/2026/09/none.php'],
			14 => ['root', $this->root . '/about.php'],
			15 => ['content', $this->roots['content'] . '/x.php'],
		]);
		
		return array_keys($said) === [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
			&& array_merge($said[3], $said[4], $said[5], $said[6], $said[7], $said[8], $said[9], $said[13]) === []
			&& array_column($said[10], 'detector') === ['cache_php']
			&& array_column($said[11], 'detector') === ['hidden_php']
			&& $said[11][0]['path'] === 'a/.b/c.php'
			&& array_column($said[12], 'detector') === ['uploads_php']
			&& $said[12][0]['path'] === '2026/09/x.php'
			&& array_column($said[14], 'detector') === ['root_php']
			&& count($said[15]) === 1
			&& $said[15][0]['area'] === 'content'
			&& $said[15][0]['path'] === 'x.php';
	}
	
	/**
	 * RULE: a file is judged once per compile time: the next sweep neither
	 * reads nor reports it, clean or not, until PHP compiles it again.
	 * Falsify: key the memory by the path alone — the recompiled file is
	 * never looked at again; forget the clean files — tools/app.php is read
	 * every hour.
	 */
	public function aFileIsJudgedOncePerCompileTime(): bool
	{
		$scripts = $this->scripts(['about.php', 'tools/app.php', 'wp-admin/evil.php']);
		$first = $this->compiled($scripts);
		$one = $first->sweep();
		$kept = count($first->seen());
		$second = $this->compiled($scripts);
		$two = $second->sweep();
		$again = ['about.php' => self::BUILT + 60, 'tools/app.php' => self::BUILT, 'wp-admin/evil.php' => self::BUILT];
		$third = $this->compiled($this->scripts($again));
		$three = $third->sweep();
		
		return count($one['findings']) === 2
			&& $two['findings'] === []
			&& $second->theScan->read === []
			&& count($GLOBALS['wp']['posted']) === 2
			&& array_keys($this->found($three)) === ['root:about.php']
			&& $third->theScan->read === [[$this->root . '/about.php']]
			&& $kept === 3
			&& count($third->seen()) === 4;
	}
	
	/**
	 * RULE: a report codesafe could not take (unreachable, a 5xx) leaves its
	 * files to the next sweep; one it refused for good (a 4xx) and one it
	 * took are not sent again. The clean files are remembered either way.
	 * Falsify: remember before the answer — a report lost to a timeout is
	 * never sent again; treat a 403 as out of reach — a project with its
	 * file switch off is sent the same findings every hour.
	 */
	public function aReportNotTakenIsSentAgain(): bool
	{
		$scripts = $this->scripts(['about.php', 'tools/app.php']);
		$GLOBALS['wp']['post_status'] = 0;
		$down = $this->compiled($scripts);
		$unreachable = $down->sweep();
		$GLOBALS['wp']['post_status'] = 503;
		$busy = $this->compiled($scripts);
		$failed = $busy->sweep();
		$GLOBALS['wp']['post_status'] = 403;
		$refused = $this->compiled($scripts)->sweep();
		$GLOBALS['wp']['post_status'] = 202;
		$after = $this->compiled($scripts)->sweep();
		
		return $unreachable['sent'] === 0
			&& count($unreachable['findings']) === 1
			&& $failed['sent'] === 503
			&& count($failed['findings']) === 1
			// the clean file was read once, by the first sweep alone
			&& $down->theScan->read === [[$this->root . '/about.php', $this->root . '/tools/app.php']]
			&& $busy->theScan->read === [[$this->root . '/about.php']]
			&& $refused['sent'] === 403
			&& count($refused['findings']) === 1
			&& $after['findings'] === []
			&& count($GLOBALS['wp']['posted']) === 3;
	}
	
	/**
	 * RULE: the list is not asked for where it cannot be read, above CEILING
	 * scripts (the summary says so before the list is built) or without
	 * HEADROOM of memory; a list that grew past the ceiling between the two
	 * answers is dropped. Nothing is placed, read or sent then.
	 * Falsify: ask for the full list first — `asked` begins with true; hold
	 * the ceiling against the list alone — a crowded cache is built in the
	 * request's memory before it is refused.
	 */
	public function theGuardsStopTheSweepBeforeTheListIsBuilt(): bool
	{
		$scripts = $this->scripts(['about.php']);
		$crowded = $this->compiled($scripts, summary: BaseCompiled::CEILING + 1);
		$atCeiling = $this->compiled($scripts, summary: BaseCompiled::CEILING);
		$tight = $this->compiled($scripts);
		$tight->room = false;
		$off = $this->compiled($scripts, readable: false);
		$many = [];
		
		for($i = 0; $i <= BaseCompiled::CEILING; $i++)
		{
			$many['/srv/elsewhere/' . $i . '.php'] = [];
		}
		
		$grown = $this->compiled($many, summary: 10);
		$results = [$crowded->sweep(), $tight->sweep(), $off->sweep(), $grown->sweep()];
		$sent = count($GLOBALS['wp']['posted']);
		$said = $grown->status()['state'];
		$fine = $atCeiling->sweep();
		
		return array_column($results, 'state') === [BaseCompiled::STATE_CROWDED, BaseCompiled::STATE_TIGHT,
				BaseCompiled::STATE_UNAVAILABLE, BaseCompiled::STATE_CROWDED]
			&& array_column($results, 'findings') === [[], [], [], []]
			&& $crowded->asked() === [false]
			&& $tight->asked() === [false]
			&& $off->asked() === [false]
			&& $grown->asked() === [false, true]
			&& $sent === 0
			&& $said === BaseCompiled::STATE_CROWDED
			&& $fine['state'] === BaseCompiled::STATE_SWEPT
			&& count($fine['findings']) === 1
			&& $atCeiling->asked() === [false, true];
	}
	
	/**
	 * RULE: the scan reads at most JUDGED_MAX files a sweep, the newest
	 * compiled first; the rest are neither remembered nor reported and are
	 * the next sweep's.
	 * Falsify: hand every file to the scan — 60 are read; take the oldest
	 * first — the file dropped last waits an hour behind a second
	 * application's old ones.
	 */
	public function theScanReadsTheNewestFilesFirstUpToItsCap(): bool
	{
		$paths = [];
		
		for($i = 0; $i < BaseCompiled::JUDGED_MAX + 10; $i++)
		{
			$name = 'wp-content/uploads/2026/s' . $i . '.php';
			file_put_contents($this->root . '/' . $name, '<?php echo 1;');
			$paths[$name] = self::BUILT + $i;
		}
		
		$first = $this->compiled($this->scripts($paths));
		$one = $first->sweep();
		$second = $this->compiled($this->scripts($paths));
		$two = $second->sweep();
		$read = $first->theScan->read[0] ?? [];
		
		return count($read) === BaseCompiled::JUDGED_MAX
			&& $read[0] === $this->root . '/wp-content/uploads/2026/s59.php'
			&& in_array($this->root . '/wp-content/uploads/2026/s10.php', $read, true)
			&& in_array($this->root . '/wp-content/uploads/2026/s9.php', $read, true) === false
			&& count($one['findings']) === BaseCompiled::JUDGED_MAX
			&& count($second->theScan->read[0] ?? []) === 10
			&& count($two['findings']) === 10
			&& ($this->posted(0)['scan']['counts']['urgent'] ?? 0) === BaseCompiled::JUDGED_MAX;
	}
	
	/**
	 * RULE: a report carries at most FINDINGS_MAX findings; the ones past it
	 * are not remembered and go with the next sweep.
	 * Falsify: remember every finding placed — the ten past the cap are
	 * never sent.
	 */
	public function aReportCarriesAtMostItsCapAndTheRestFollow(): bool
	{
		$paths = [];
		
		for($i = 0; $i < BaseCompiled::FINDINGS_MAX + 10; $i++)
		{
			file_put_contents($this->root . '/wp-admin/f' . $i . '.php', '<?php echo 1;');
			$paths[] = 'wp-admin/f' . $i . '.php';
		}
		
		$one = $this->compiled($this->scripts($paths))->sweep();
		$two = $this->compiled($this->scripts($paths))->sweep();
		$three = $this->compiled($this->scripts($paths))->sweep();
		
		return count($one['findings']) === BaseCompiled::FINDINGS_MAX
			&& count($this->posted(0)['findings'] ?? []) === BaseCompiled::FINDINGS_MAX
			&& count($two['findings']) === 10
			&& $two['findings'][0]['path'] === 'wp-admin/f50.php'
			&& $three['findings'] === []
			&& count($GLOBALS['wp']['posted']) === 2;
	}
	
	/**
	 * RULE: the memory of judged files holds SEEN_MAX keys; past it the
	 * oldest go, and their files are judged again.
	 * Falsify: let the option grow — a site with a busy cache folder keeps a
	 * megabyte of keys.
	 */
	public function theMemoryOfJudgedFilesIsCapped(): bool
	{
		$filled = 'aaaaaaaa' . str_repeat('0123abcd', BaseCompiled::SEEN_MAX - 2) . 'ffffffff';
		$GLOBALS['wp']['options'][BaseCompiled::SEEN] = $filled;
		$compiled = $this->compiled($this->scripts(['tools/app.php', 'wp-admin/evil.php']));
		$compiled->sweep();
		$kept = (string)$GLOBALS['wp']['options'][BaseCompiled::SEEN];
		
		$newest = substr(md5('wp-admin/evil.php|' . self::BUILT), 0, 8);
		
		return strlen($kept) === BaseCompiled::SEEN_MAX * 8
			&& str_starts_with($kept, '0123abcd')
			&& str_contains($kept, 'ffffffff')
			&& str_contains($kept, 'aaaaaaaa') === false
			&& str_ends_with($kept, $newest)
			&& ($GLOBALS['wp']['autoload'][BaseCompiled::SEEN] ?? true) !== true;
	}
	
	/**
	 * RULE: the report is the watch's: posted to the files door with the
	 * project's key, `entry` mode, never complete, no posture, the findings
	 * with relative paths, the counts by tier, the scripts read as its file
	 * count; and no security event is sent.
	 * Falsify: send it complete — the console reads every finding the walk
	 * made as gone; send the absolute path — the report names the server's
	 * folders in every row.
	 */
	public function theReportIsTheWatchsShape(): bool
	{
		$compiled = $this->compiled($this->scripts(['about.php', 'tools/packed.php', 'index.php']));
		$compiled->sweep();
		[$url, $args] = $GLOBALS['wp']['posted'][0] ?? ['', []];
		$report = $this->posted();
		$paths = array_column($report['findings'] ?? [], 'path');
		$status = $compiled->status();
		
		return $url === 'https://codesafe.example/api/v1/ingest/files'
			&& ($args['headers']['X-Codesafe-Key'] ?? '') === 'secret-key'
			&& count($GLOBALS['wp']['posted']) === 1
			&& $report['type'] === 'files'
			&& $report['platform'] === 'wordpress'
			&& $report['scan']['mode'] === 'entry'
			&& $report['scan']['complete'] === false
			&& $report['scan']['files'] === 3
			&& $report['scan']['counts'] === ['urgent' => 1, 'high' => 1, 'info' => 0]
			&& $report['posture'] === []
			&& $paths === ['about.php', 'tools/packed.php']
			&& $status['state'] === BaseCompiled::STATE_SWEPT
			&& $status['scripts'] === 3
			&& $status['last']['findings'] === 2
			&& $status['last']['sent'] === 202
			&& $status['swept_at'] >= time() - 5;
	}
	
	/**
	 * RULE: a path on its way to the report is cleaned as the scan cleans
	 * its own: a control character replaced, whatever the file is named.
	 * Falsify: send the row's path as OPcache spelled it — a folder named
	 * with a line break writes one into the report.
	 */
	public function aReportedPathIsCleaned(): bool
	{
		$compiled = $this->compiled($this->scripts(["wp-content/go\tne.php", "wp-content/uploads/a\nb/gone.php"]));
		$found = $this->found($compiled->sweep());
		
		return array_keys($found) === ['content:go?ne.php', 'uploads:a?b/gone.php'];
	}
	
	/**
	 * RULE: after the response one web request an hour sweeps, under the
	 * lock: the next sweep's time is written before the list is read, so a
	 * sweep that dies is not followed by another within the hour, and its
	 * lock is given back. The command line never sweeps; a time further
	 * ahead than any request writes is due.
	 * Falsify: write the time after the sweep — a dying sweep runs on every
	 * request; keep the lock of a sweep that threw — the next hour's sweep
	 * waits out the lock's age.
	 */
	public function oneRequestAnHourSweepsUnderTheLock(): bool
	{
		$scripts = $this->scripts(['about.php']);
		$cli = $this->compiled($scripts);
		$cli->onWeb = false;
		$cli->shutdown();
		$notOnCli = $GLOBALS['wp']['posted'] === [] && $cli->due();
		
		$held = $this->compiled($scripts);
		$taken = $held->take();
		$held->shutdown();
		$notUnderALock = $taken && $GLOBALS['wp']['posted'] === [] && $held->due();
		delete_option(BaseCompiled::LOCK);
		
		$dying = $this->compiled($scripts);
		$dying->throws = true;
		$dying->shutdown();
		$next = (int)($GLOBALS['wp']['options'][BaseCompiled::OPTION]['next'] ?? 0);
		$diedOnce = $dying->due() === false
			&& $next >= time() + BaseCompiled::INTERVAL - 5
			&& isset($GLOBALS['wp']['options'][BaseCompiled::LOCK]) === false;
			
		$GLOBALS['wp']['options'][BaseCompiled::OPTION]['next'] = time() - 1;
		$web = $this->compiled($scripts);
		$web->shutdown();
		$web->shutdown();
		$swept = count($GLOBALS['wp']['posted']) === 1 && $web->due() === false && $web->asked() === [false, true];
		
		$GLOBALS['wp']['options'][BaseCompiled::OPTION]['next'] = time() + BaseCompiled::INTERVAL + 3600;
		$ahead = $web->due();
		$GLOBALS['wp']['options'][BaseCompiled::OPTION]['next'] = time() + BaseCompiled::INTERVAL - 60;
		
		return $notOnCli && $notUnderALock && $diedOnce && $swept && $ahead && $web->due() === false;
	}
	
	/**
	 * RULE: the sweep has the background scan's consent and needs a console:
	 * without the scan's switch, the connection, the address or the key it
	 * is off and a shutdown reads nothing.
	 * Falsify: sweep whatever the scan's switch says — a site that turned
	 * the integrity scan off still sends its report.
	 */
	public function withoutTheScansSwitchOrAConsoleNothingIsRead(): bool
	{
		$on = $this->compiled($this->scripts(['about.php']))->isEnabled();
		$offs = [];
		
		foreach([['scan' => false], ['enabled' => false], ['url' => ''], ['api_key' => '']] as $change)
		{
			$GLOBALS['wp']['options'][Config::OPTION] = $change + self::CONNECTED;
			$compiled = $this->compiled($this->scripts(['about.php']));
			$compiled->shutdown();
			$offs[] = $compiled->isEnabled() === false && $compiled->asked() === [];
		}
		
		return $on && $offs === [true, true, true, true] && $GLOBALS['wp']['posted'] === [];
	}
	
	/**
	 * RULE: an ini size is read in bytes, a limit of none as none.
	 * Falsify: read `1G` as one byte — every site is tight.
	 */
	public function anIniSizeIsReadInBytes(): bool
	{
		return BaseCompiled::bytes('256M') === 268435456
			&& BaseCompiled::bytes('1G') === 1073741824
			&& BaseCompiled::bytes('512k') === 524288
			&& BaseCompiled::bytes(' 1048576 ') === 1048576
			&& BaseCompiled::bytes('-1') === -1
			&& BaseCompiled::bytes('') === 0;
	}
	
	/**
	 * RULE: a lock a dead request left behind, older than the sweep may
	 * take or dated ahead of the clock, is taken over; a fresh one holds.
	 * Falsify: hold every lock found — one request that died sweeping ends
	 * the sweeps for good.
	 */
	public function aLockLeftBehindIsTakenOver(): bool
	{
		$compiled = $this->compiled([]);
		$GLOBALS['wp']['options'][BaseCompiled::LOCK] = time() - 30;
		$fresh = $compiled->take();
		$GLOBALS['wp']['options'][BaseCompiled::LOCK] = time() - 121;
		$old = $compiled->take();
		$GLOBALS['wp']['options'][BaseCompiled::LOCK] = time() + 3600;
		$ahead = $compiled->take();
		$again = $compiled->take();
		
		return $fresh === false && $old && $ahead && $again === false;
	}
	
	/**
	 * RULE: uninstalling removes the sweep's three options.
	 * Falsify: leave the memory of judged files out of the list — 32 KB of
	 * keys stay in the options table of a site that removed the plugin.
	 */
	public function uninstallRemovesTheSweepsOptions(): bool
	{
		return in_array(BaseCompiled::OPTION, Lifecycle::OPTIONS, true)
			&& in_array(BaseCompiled::SEEN, Lifecycle::OPTIONS, true)
			&& in_array(BaseCompiled::LOCK, Lifecycle::OPTIONS, true);
	}
	
	/**
	 * RULE: the plugin starts the sweep where it starts the watch, with the
	 * watch's own judge, and only where the class's file is there.
	 * Falsify: leave the line out — the class is shipped and nothing runs it.
	 */
	public function thePluginStartsTheSweepBesideTheWatch(): bool
	{
		$plugin = (string)file_get_contents(dirname(__DIR__) . '/src/Plugin.php');
		$watch = strpos($plugin, '$entries->register();');
		$guard = strpos($plugin, 'if(class_exists(Compiled::class))');
		$start = strpos($plugin, '(new Compiled($this->config, $entries))->register();');
		
		return $watch !== false && $guard !== false && $start !== false
			&& $watch < $guard
			&& $guard < $start
			// the start stands in the guard's own block
			&& $start - $guard < 60;
	}
}

<?php
declare(strict_types=1);
// phpcs:disable WordPress.WP.AlternativeFunctions -- the judge reads the site's own files (is_file, md5_file, filesize) the way the integrity scan does; the only writes are the plugin's own store files under wp-content/ovos-codesafe/

namespace Ovos\Codesafe;

use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Prepend;
use Throwable;

use function add_option;
use function array_key_exists;
use function basename;
use function bin2hex;
use function class_exists;
use function clearstatcache;
use function count;
use function defined;
use function delete_option;
use function explode;
use function fastcgi_finish_request;
use function file_get_contents;
use function filesize;
use function function_exists;
use function get_bloginfo;
use function get_locale;
use function get_option;
use function gmdate;
use function implode;
use function in_array;
use function is_array;
use function is_dir;
use function is_file;
use function is_int;
use function is_string;
use function max;
use function mb_substr;
use function md5;
use function md5_file;
use function method_exists;
use function microtime;
use function min;
use function preg_match;
use function random_bytes;
use function realpath;
use function register_shutdown_function;
use function round;
use function rtrim;
use function sprintf;
use function str_contains;
use function str_replace;
use function str_starts_with;
use function strlen;
use function strpos;
use function strtolower;
use function substr;
use function time;
use function update_option;

use const ABSPATH;
use const DIRECTORY_SEPARATOR;
use const PHP_SAPI;
use const PHP_VERSION;

/**
 * The executed-file watch, the plugin's half (ovos/codesafe
 * docs/plans/prepend-entry-watch.md). The prepend layer (Shield\Prepend::entry)
 * records every PHP file PHP runs that is neither a WordPress root entry nor
 * known; this class, with WordPress loaded, does the two things the layer
 * cannot:
 *
 * - EXPORT the known set — wp-admin's entry scripts off the core checksum
 *   list for the running version (never a pattern: `wp-admin/evil.php` would
 *   match one; never the disk vouching for itself, since a compromised tree
 *   would vouch for its own shell), plus every path the judge found shipped —
 *   into the store directory, where the layer reads it;
 * - DRAIN the queue — judge each recorded path against what wordpress.org
 *   shipped (Checksums) and the site's roots (Scan), report what nobody
 *   shipped as an integrity-scan finding in `entry` mode (the console's
 *   ledger, INBOX case, mail and chat digest, removal advice and it-came-back
 *   logic are the scan's), and one security event per foreign file, so the
 *   address that ran it lands on the offender bar and in the attack waves.
 *
 * Both run at shutdown, after the response, at most once per request, behind
 * the scan runner's lock idiom so parallel requests never post twice. Nothing
 * here deletes, quarantines or refuses: a finding is a place to look. Executed
 * is a stronger fact than present — where the scan says high for a plugin's
 * foreign file, this proposes urgent. The console decides.
 *
 * A file that ran inside a directory no installed software owns — a plugin's
 * data directory, a plugins/ directory get_plugins() does not list — is a
 * leftover, worded by the place: the directory's name says whose it was, not
 * who put the file there, so code that ran in a data directory stays urgent.
 * A file of a plugin or theme no site runs that ran directly is said in
 * words: WordPress does not load it, the web server still serves it.
 */
class Entries
{
	/** a security event of this kind per executed foreign file (the console: App::SECURITY_KINDS) */
	public const KIND = 'file_executed';
	
	/** {core, plugin, exported_at, retry, drained_at, last, refused} — autoloaded, a few bytes */
	public const OPTION = 'ovos_codesafe_entries';
	
	public const LOCK = 'ovos_codesafe_entries_lock';
	
	/** a lock older than this was left by a request that died mid-drain */
	protected const LOCK_TTL = 60;
	
	/** learnt paths kept in the known set, beside the core entries */
	public const KNOWN_MAX = 500;
	
	/** checksum lists the drain may fetch in one request — after the response, like the scan's background chunk */
	protected const FETCHES = 1;
	
	/** seconds before an export without a core list, or a drain the console did not take, is tried again */
	protected const RETRY = 300;
	
	/** wp-admin's entry scripts in the core list: one level, plus network/ and user/ */
	protected const ADMIN_ENTRY = '~^wp-admin/(?:network/|user/)?[^/]+\.php$~';
	
	protected const HIDDEN = '~(?:^|/)\.[^/]~';
	
	/** the detector words in plain words, for the security event's line */
	public const LABELS = [
		'executed_uploads' => 'PHP under uploads ran',
		'executed_root' => 'PHP in the document root that core did not ship ran',
		'executed_root_owned' => 'a plugin\'s root file ran',
		'executed_hidden' => 'PHP in a hidden path ran',
		'executed_content' => 'PHP in wp-content outside any plugin or theme ran',
		'executed_core_foreign' => 'a file under core that wordpress.org never shipped ran',
		'executed_core_modified' => 'a core file differing from what wordpress.org shipped ran',
		'executed_plugin_foreign' => 'a file in a wp.org plugin that its release never shipped ran',
		'executed_plugin_modified' => 'a plugin file differing from what wordpress.org shipped ran',
		'executed_unverified' => 'a file no list vouches for ran',
		'executed_leftover' => 'a file ran inside a directory of software the site does not run',
		'executed_inactive' => 'a file of a plugin or theme active on no site ran directly',
		'executed_vanished' => 'a file ran and is gone since',
	];
	
	/** LABELS for a file every request of which a guard refused: what the file is, never that it ran */
	public const REFUSED_LABELS = [
		'executed_uploads' => 'PHP under uploads, refused by the uploads guard',
		'executed_root' => 'PHP in the document root that core did not ship',
		'executed_root_owned' => 'a plugin\'s root file',
		'executed_hidden' => 'PHP in a hidden path',
		'executed_content' => 'PHP in wp-content outside any plugin or theme',
		'executed_core_foreign' => 'a file under core that wordpress.org never shipped',
		'executed_core_modified' => 'a core file differing from what wordpress.org shipped',
		'executed_plugin_foreign' => 'a file in a wp.org plugin that its release never shipped',
		'executed_plugin_modified' => 'a plugin file differing from what wordpress.org shipped',
		'executed_unverified' => 'a file no list vouches for',
		'executed_leftover' => 'a file inside a directory of software the site does not run',
		'executed_inactive' => 'a file of a plugin or theme active on no site, requested directly',
		'executed_vanished' => 'a file requested and gone since',
	];
	
	protected int $fetches = 0;
	
	/**
	 * What the site runs (Scan::activeAnywhere()), read once per drain on
	 * the first plugin or theme file judged; false when it cannot be known
	 *
	 * @var array{plugins: list<string>, themes: list<string>}|false|null
	 */
	protected array|false|null $active = null;
	
	public function __construct(
		protected Config $config,
		protected Sender $sender,
		protected ?Scan $scan = null,
		protected ?Checksums $sums = null,
	)
	{
	}
	
	public function register(): void
	{
		if($this->isEnabled() === false)
		{
			return;
		}
		
		// the last shutdown handler: the drain posts by itself and needs nothing the others do
		register_shutdown_function(self::behindGuard([$this, 'shutdown']));
	}
	
	/**
	 * The watch's consent: its switch, and a console to report to
	 */
	public function isEnabled(): bool
	{
		return $this->config->entryWatch()
			&& $this->config->enabled()
			&& $this->config->url() !== ''
			&& $this->config->apiKey() !== '';
	}
	
	/**
	 * The site root the layer measures against — realpath of ABSPATH, the
	 * way the layer resolves SCRIPT_FILENAME; '' when it cannot be resolved
	 */
	public static function root(): string
	{
		if(defined('ABSPATH') === false)
		{
			return '';
		}
		
		$root = realpath((string)ABSPATH);
		
		return $root === false ? '' : rtrim(str_replace('\\', '/', $root), '/');
	}
	
	/**
	 * After the response: the known set when it is missing or stale, the
	 * queue when something waits — one request pays, under the lock
	 */
	public function shutdown(): void
	{
		try
		{
			if(PHP_SAPI === 'cli' || $this->isEnabled() === false)
			{
				return;
			}
			
			$dir = Adapter::storeDir();
			
			if($dir === '')
			{
				return;
			}
			
			$export = $this->exportDue($dir);
			$seen = Prepend::seen($dir);
			$drain = $this->drainDue($seen);
			
			if($export === false && $drain === false)
			{
				return;
			}
			
			if($this->lock() === false)
			{
				return;
			}
			
			try
			{
				// the plugin's one release; an older Sender.php, met while an update copies the files, has none
				method_exists(Sender::class, 'releaseVisitor') ? Sender::releaseVisitor() : (function_exists('fastcgi_finish_request') && @fastcgi_finish_request());
				
				if($export)
				{
					$this->export($dir);
				}
				
				if($drain)
				{
					$this->drain($dir, $seen);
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
	 * Whether the known set has to be (re)written: never written, not at the
	 * size the plugin last wrote it (cut short, emptied, written by another
	 * hand), or written for another core or plugin version — the wp-admin
	 * entries follow the core release. The size comes from the stat
	 * is_file() made: the file is never read on a request to tell
	 */
	public function exportDue(
		string $dir,
	): bool
	{
		$stored = $this->option();
		
		$path = $dir . DIRECTORY_SEPARATOR . Prepend::ENTRIES;
		if(is_file($path) === false || @filesize($path) !== ($stored['size'] ?? null))
		{
			return $this->retryDue('retry');
		}
		
		return (string)($stored['core'] ?? '') !== $this->coreVersion()
			|| (string)($stored['plugin'] ?? '') !== Plugin::VERSION;
	}
	
	/**
	 * Whether the queue the layer recorded is to be judged now: something
	 * waits, and no drain the console did not take holds it back
	 *
	 * @param array{paths: array<string, array>, dropped: int} $seen
	 */
	public function drainDue(
		array $seen,
	): bool
	{
		return $seen['paths'] !== [] && $this->retryDue('retry_drain');
	}
	
	/**
	 * Whether the retry time stored under $key has come, or lies further
	 * ahead than the RETRY this class puts one, which no request wrote
	 */
	protected function retryDue(
		string $key,
	): bool
	{
		$at = (int)($this->option()[$key] ?? 0);
		$now = time();
		
		return $at <= $now || Clock::ahead($at, $now, self::RETRY);
	}
	
	/**
	 * The known set: wp-admin's entries off the core list, the learnt paths
	 * carried over. False when the core list is not at hand — the watch
	 * stays inactive rather than guess, and a later request tries again
	 */
	public function export(
		string $dir,
	): bool
	{
		$version = $this->coreVersion();
		$locale = function_exists('get_locale') ? (string)get_locale() : 'en_US';
		$list = $this->sums()->core($version, $locale);
		
		if($list === null)
		{
			$this->remember(['retry' => time() + self::RETRY]);
			
			return false;
		}
		
		$known = [];
		$current = Prepend::known($dir);
		
		foreach((array)($current['known'] ?? []) as $path => $word)
		{
			if($word === 'learnt')
			{
				$known[(string)$path] = 'learnt';
			}
		}
		
		foreach($list as $path => $md5)
		{
			if(preg_match(self::ADMIN_ENTRY, (string)$path) === 1)
			{
				$known[(string)$path] = 'core';
			}
		}
		
		if(Prepend::writeKnown($dir, $version, Plugin::VERSION, $known) === false)
		{
			return false;
		}
		
		$this->remember(['core' => $version, 'plugin' => Plugin::VERSION, 'exported_at' => time(), 'retry' => 0, 'size' => $this->knownSize($dir)]);
		
		return true;
	}
	
	/** the known set's size on disk now, as exportDue() compares it; null where it cannot be told */
	protected function knownSize(
		string $dir,
	): ?int
	{
		$path = $dir . DIRECTORY_SEPARATOR . Prepend::ENTRIES;
		// the stat this request made before the write would answer the old size
		clearstatcache(true, $path);
		$size = @filesize($path);
		
		return is_int($size) ? $size : null;
	}
	
	/**
	 * Every queued path judged; the strangers reported as one `entry`-mode
	 * integrity report and, once the console took it, one security event
	 * each; the shipped ones learnt so the layer stops recording them
	 *
	 * @param array{paths: array<string, array>, dropped: int} $seen
	 * @return array{findings: list<array>, learnt: list<string>, waiting: list<string>, sent: int}
	 */
	public function drain(
		string $dir,
		array $seen,
	): array
	{
		$begun = microtime(true);
		$this->fetches = 0;
		$this->active = null;
		$roots = $this->scan()->roots();
		$versions = null;
		$rows = [];
		$learnt = [];
		$judged = [];
		$waiting = [];
		$counts = ['urgent' => 0, 'high' => 0, 'info' => 0];
		
		foreach($seen['paths'] as $relative => $record)
		{
			$relative = (string)$relative;
			$verdict = $this->judge($relative, $record, $roots, $versions);
			
			if($verdict['wait'])
			{
				$waiting[] = $relative;
				
				continue;
			}
			
			$judged[] = $relative;
			
			if($verdict['learn'])
			{
				$learnt[] = $relative;
			}
			
			if($verdict['finding'] !== null)
			{
				$rows[] = ['finding' => $verdict['finding'], 'relative' => $relative, 'record' => $record];
				$counts[$verdict['finding']['tier']]++;
			}
		}
		
		$findings = [];
		
		foreach($rows as $row)
		{
			$findings[] = $row['finding'];
		}
		
		$this->learn($dir, $learnt);
		
		$sent = -1;
		
		if($findings !== [])
		{
			$sent = ScanRunner::post($this->config, $this->report($roots, $findings, $counts, count($seen['paths']), $begun));
		}
		
		if($findings === [] || $sent === 202)
		{
			Prepend::forget($dir, $judged);
			$this->events($rows);
			$this->remember(['drained_at' => time(), 'retry_drain' => 0, 'last' => $this->lastOf($rows, $sent)]);
		}
		elseif($sent >= 400 && $sent < 500)
		{
			// the console said no (the project's file switch is off, a shape it refuses):
			// the judged paths go, or every request would post the same refusal again
			Prepend::forget($dir, $judged);
			$this->remember(['drained_at' => time(), 'retry_drain' => 0, 'refused' => ['status' => $sent, 'at' => time()], 'last' => $this->lastOf($rows, $sent)]);
		}
		else
		{
			// out of reach: the shipped paths are known now and will not queue again,
			// the strangers wait for a later drain
			Prepend::forget($dir, $learnt);
			$this->remember(['drained_at' => time(), 'retry_drain' => time() + self::RETRY]);
		}
		
		return ['findings' => $findings, 'learnt' => $learnt, 'waiting' => $waiting, 'sent' => $sent];
	}
	
	/**
	 * One recorded path against the roots and the lists. `finding` is the
	 * integrity-scan finding to report or null; `learn` whether the path
	 * joins the known set (shipped, owned, or judged once as unverifiable);
	 * `wait` when a list it needs could not be fetched within this request's
	 * budget — the path stays queued
	 *
	 * @param array<string, mixed> $record the layer's record (Prepend::seen)
	 * @param array<string, string> $roots Scan::roots()
	 * @param ?array<string, string> $versions plugin slug → version, resolved on first need
	 * @return array{finding: ?array, learn: bool, wait: bool}
	 */
	public function judge(
		string $relative,
		array $record,
		array $roots,
		?array &$versions,
	): array
	{
		$file = $roots['root'] . '/' . $relative;
		[$area, $path] = $this->locate($relative, $roots);
		
		if(is_file($file) === false)
		{
			$md5 = (string)($record['md5'] ?? '');
			
			return $this->finding('executed_vanished', Scan::TIER_URGENT, $area, $path, $record,
				'gone since' . ($md5 !== '' ? ' · md5 ' . substr($md5, 0, 12) : ''));
		}
		
		if(preg_match(self::HIDDEN, $relative) === 1)
		{
			return $this->finding('executed_hidden', Scan::TIER_URGENT, $area, $path, $record);
		}
		
		// a stub runs no code: core's listing guards in wp-content/, plugins/
		// and themes/, the ones plugins write under uploads; core and the
		// document root keep their list and their owners
		if(in_array($area, ['uploads', 'content', 'plugins', 'themes'], true) && $this->ranAsStub($file, $record))
		{
			return self::verdict(null, true);
		}
		
		if(str_starts_with($relative, 'wp-content/') && $this->coreShipped($relative, $file, $record))
		{
			return self::verdict(null, true);
		}
		
		switch($area)
		{
			case 'uploads':
				if($this->ranInert($file, $record))
				{
					return $this->finding('inert_php', Scan::TIER_INFO, $area, $path, $record, 'stops before any code runs', true);
				}
				
				return $this->finding('executed_uploads', Scan::TIER_URGENT, $area, $path, $record);
				
			case 'plugins':
				return $this->judgePlugin($path, $file, $area, $record, $versions);
				
			case 'core':
				return $this->judgeCore($relative, $file, $area, $path, $record);
				
			case 'themes':
				// a theme no site runs: WordPress never loads it, the web server still serves its files
				if(str_contains($path, '/') && $this->inactive('theme', $path))
				{
					return $this->finding('executed_inactive', Scan::TIER_INFO, $area, $path, $record, 'a theme the site does not run — no list vouches for it', true);
				}
				
				// no list vouches for a theme (wp.org has no theme checksums)
				return $this->finding('executed_unverified', Scan::TIER_INFO, $area, $path, $record, 'a theme file — no list vouches for it', true);
				
			case 'content':
				if(str_starts_with($path, 'ovos-codesafe/') || str_starts_with($path, 'ovos-console/'))
				{
					// the plugin's own store, under either directory name: its stub by any of its names
					return self::verdict(null, true);
				}
				
				if(str_starts_with($file, $roots['mu'] . '/'))
				{
					// must-use plugins are custom code by definition
					return $this->finding('executed_unverified', Scan::TIER_INFO, $area, $path, $record, 'a must-use plugin — no list vouches for it', true);
				}
				
				// inside a plugin's data directory whose plugin is not installed: the name says
				// whose the directory was, not who wrote the file, so code that ran is urgent
				$slash = strpos($path, '/');
				$owners = $slash === false ? null : $this->scan()->writerOwners(substr($path, 0, $slash), $roots);
				
				if($owners !== null)
				{
					return $this->leftover($area, $path, $file, $record, Scan::TIER_URGENT,
						'in ' . substr($path, 0, $slash) . '/ (' . implode(' or ', $owners) . (count($owners) > 1 ? ', none installed)' : ', not installed)'));
				}
				
				// a drop-in whose owner is installed is no stranger: the scan reads its code, as WordPress loads it on every request
				$owner = $slash === false ? $this->scan()->dropinOwner($path, $roots) : null;
				
				if($owner !== null)
				{
					return $this->finding('executed_unverified', Scan::TIER_INFO, $area, $path, $record, 'a drop-in owned by ' . $owner . ', requested directly', true);
				}
				
				// a plugin's data file under a PHP name (W3 Total Cache's config): the scan lists it as inert too
				if($this->ranInert($file, $record))
				{
					return $this->finding('inert_php', Scan::TIER_INFO, $area, $path, $record, 'stops before any code runs', true);
				}
				
				return $this->finding('executed_content', Scan::TIER_URGENT, $area, $path, $record);
				
			default:
				return $this->judgeRoot($relative, $area, $path, $record, $roots);
		}
	}
	
	/**
	 * A file in the document root: a core entry the layer should have
	 * skipped, a plugin's own root file, or nobody's; a directory of its
	 * own under the root is a place WordPress does not own — high, not
	 * urgent, since a site may carry a second application there
	 *
	 * @param array<string, string> $roots
	 * @return array{finding: ?array, learn: bool, wait: bool}
	 */
	protected function judgeRoot(
		string $relative,
		string $area,
		string $path,
		array $record,
		array $roots,
	): array
	{
		if(strpos($relative, '/') !== false)
		{
			return $this->finding('executed_root', Scan::TIER_HIGH, $area, $path, $record, 'in a directory WordPress does not own');
		}
		
		if(in_array($relative, Sender::CORE_ROOT_FILES, true))
		{
			return self::verdict(null, true);
		}
		
		foreach(Scan::ROOT_OWNERS[basename($relative)] ?? [] as $owner)
		{
			[$type, $slug] = str_contains($owner, ':') ? explode(':', $owner, 2) : ['plugin', $owner];
			
			if($slug !== '' && is_dir(($type === 'theme' ? $roots['themes'] : $roots['plugins']) . '/' . $slug))
			{
				return $this->finding('executed_root_owned', Scan::TIER_INFO, $area, $path, $record, 'owned by ' . $owner, true);
			}
		}
		
		return $this->finding('executed_root', Scan::TIER_URGENT, $area, $path, $record);
	}
	
	/**
	 * A file inside a plugin directory against the plugin's wp.org list —
	 * judged on the md5 the layer took AS IT RAN, so a file restored after
	 * use is still the modified one that ran. No list (a premium or custom
	 * plugin, a single-file plugin): unverified, once. A directory no
	 * installed plugin owns is a leftover; a file of a plugin active on no
	 * site that ran is said in words, its foreign or modified file stays urgent
	 *
	 * @return array{finding: ?array, learn: bool, wait: bool}
	 */
	protected function judgePlugin(
		string $path,
		string $file,
		string $area,
		array $record,
		?array &$versions,
	): array
	{
		$slash = strpos($path, '/');
		
		if($slash === false)
		{
			return $this->finding('executed_unverified', Scan::TIER_INFO, $area, $path, $record, 'a single-file plugin — no list vouches for it', true);
		}
		
		$slug = substr($path, 0, $slash);
		$key = substr($path, $slash + 1);
		$versions ??= $this->scan()->pluginVersions();
		
		// an empty list is get_plugins() unavailable, not a site without plugins: this one is installed
		if($versions === [])
		{
			return $this->finding('executed_unverified', Scan::TIER_INFO, $area, $path, $record, 'the installed plugins cannot be read', true);
		}
		
		// no key is no installed plugin; a key with '' is one whose header names no version
		if(array_key_exists($slug, $versions) === false)
		{
			return $this->leftover($area, $path, $file, $record, Scan::TIER_HIGH, 'no installed plugin owns plugins/' . $slug);
		}
		
		$version = (string)$versions[$slug];
		
		if($version === '')
		{
			return $this->finding('executed_unverified', Scan::TIER_INFO, $area, $path, $record, 'no version to look up for ' . $slug, true);
		}
		
		$list = $this->list(fn(): ?array => $this->sums()->plugin($slug, $version), $this->sums()->pluginCached($slug, $version), $waiting);
		
		if($waiting)
		{
			return self::verdict(null, false, true);
		}
		
		$inactive = $this->inactive('plugin', $slug);
		
		if($list === null)
		{
			return $inactive
				? $this->finding('executed_inactive', Scan::TIER_INFO, $area, $path, $record, 'not active on any site, no wordpress.org list for ' . $slug . ' ' . $version, true)
				: $this->finding('executed_unverified', Scan::TIER_INFO, $area, $path, $record, 'no wordpress.org list for ' . $slug . ' ' . $version, true);
		}
		
		$verdict = $this->verify($list, $key, $file, 'plugin', $area, $path, $record, $inactive ? 'not active on any site' : '');
		
		// a shipped file is no stranger, but WordPress never loads it: the request asked for it by name
		if($inactive && $verdict['finding'] === null)
		{
			return $this->finding('executed_inactive', Scan::TIER_INFO, $area, $path, $record, 'not active on any site, yet the web server still serves it', true);
		}
		
		return $verdict;
	}
	
	/**
	 * A file under wp-admin/ or wp-includes/ against the core list; one the
	 * locale's list names with another md5 against the en_US list too, within
	 * the same fetch budget
	 *
	 * @return array{finding: ?array, learn: bool, wait: bool}
	 */
	protected function judgeCore(
		string $relative,
		string $file,
		string $area,
		string $path,
		array $record,
	): array
	{
		$version = $this->coreVersion();
		$locale = function_exists('get_locale') ? (string)get_locale() : 'en_US';
		$list = $this->list(fn(): ?array => $this->sums()->core($version, $locale), $this->sums()->coreCached($version, $locale), $waiting);
		
		if($waiting)
		{
			return self::verdict(null, false, true);
		}
		
		if($list === null)
		{
			return $this->finding('executed_unverified', Scan::TIER_INFO, $area, $path, $record, 'the wordpress.org core list is unavailable');
		}
		
		$verdict = $this->verify($list, $relative, $file, 'core', $area, $path, $record);
		
		// a site updated from the English package holds its files whatever its locale: a file the locale's list names otherwise is held against en_US's
		if($verdict['finding'] === null || $locale === 'en_US' || isset($list[$relative]) === false)
		{
			return $verdict;
		}
		
		$english = $this->list(fn(): ?array => $this->sums()->core($version, 'en_US'), $this->sums()->coreCached($version, 'en_US'), $waiting);
		
		if($waiting)
		{
			return self::verdict(null, false, true);
		}
		
		return $english !== null && Checksums::matches($english, $relative, $this->ranMd5($file, $record)) ? self::verdict(null, true) : $verdict;
	}
	
	/**
	 * The three verdicts a list gives: not in it (foreign), in it with
	 * another md5 (modified), in it byte for byte (shipped — learnt).
	 * `$lead` opens a foreign or modified detail, ahead of the words the
	 * detail cap would cut first
	 *
	 * @param array<string, string|list<string>> $list
	 * @return array{finding: ?array, learn: bool, wait: bool}
	 */
	protected function verify(
		array $list,
		string $key,
		string $file,
		string $kind,
		string $area,
		string $path,
		array $record,
		string $lead = '',
	): array
	{
		$lead = $lead !== '' ? $lead . ' · ' : '';
		
		if(isset($list[$key]) === false)
		{
			return $this->finding('executed_' . $kind . '_foreign', Scan::TIER_URGENT, $area, $path, $record, $lead . 'not in the wordpress.org list for this version');
		}
		
		if(Checksums::matches($list, $key, $this->ranMd5($file, $record)))
		{
			return self::verdict(null, true);
		}
		
		// the md5 is taken when the file is first seen, which for a refused file is no run
		return $this->finding('executed_' . $kind . '_modified', Scan::TIER_URGENT, $area, $path, $record,
			$lead . 'md5 ' . (self::runs($record)[0] === 0 ? 'as first seen' : 'as it ran') . ' differs from the wordpress.org list for this version');
	}
	
	/**
	 * A file that ran inside a directory no installed software owns, worded by
	 * the place: $tier when its code ran, info and learnt when PHP stops
	 * before any of it runs (a config or a log under a PHP name)
	 *
	 * @return array{finding: ?array, learn: bool, wait: bool}
	 */
	protected function leftover(
		string $area,
		string $path,
		string $file,
		array $record,
		string $tier,
		string $place,
	): array
	{
		return $this->ranInert($file, $record)
			? $this->finding('executed_leftover', Scan::TIER_INFO, $area, $path, $record, $place . ' · stops before any code runs', true)
			// a guard that refused every request kept the code from running: the detail already opens with that
			: $this->finding('executed_leftover', $tier, $area, $path, $record, $place . (self::runs($record)[0] === 0 ? '' : ' · code ran'));
	}
	
	/**
	 * Whether a plugin (`$name` its slug) or a theme (`$name` the file's path
	 * under the themes root) runs on no site: a theme runs when its
	 * directory leads the path, one level deep or more (`vendor/mytheme`, as
	 * search_theme_directories() registers a theme in a subdirectory). False
	 * when that cannot be known, so a guess never reads as not active
	 */
	protected function inactive(
		string $kind,
		string $name,
	): bool
	{
		$active = $this->activeAnywhere();
		
		if($active === null)
		{
			return false;
		}
		
		if($kind !== 'theme')
		{
			return in_array($name, $active['plugins'], true) === false;
		}
		
		foreach($active['themes'] as $theme)
		{
			if(str_starts_with($name, $theme . '/'))
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * What the site runs, read once per drain
	 *
	 * @return ?array{plugins: list<string>, themes: list<string>}
	 */
	protected function activeAnywhere(): ?array
	{
		$this->active ??= $this->scan()->activeAnywhere() ?? false;
		
		return $this->active === false ? null : $this->active;
	}
	
	/**
	 * The md5 of the bytes that ran: the layer's, taken as the file ran, or
	 * the file's on disk when the layer took none; '' when neither is at hand
	 */
	protected function ranMd5(
		string $file,
		array $record,
	): string
	{
		$ran = strtolower((string)($record['md5'] ?? ''));
		
		if($ran === '')
		{
			$now = @md5_file($file);
			$ran = is_string($now) ? strtolower($now) : '';
		}
		
		return $ran;
	}
	
	/**
	 * Whether the file is a stub — an opener, comments, an optional closer —
	 * and was one when it ran: a shell swapped for a stub after use has
	 * another md5 than the one the layer took, and stays the shell
	 */
	protected function ranAsStub(
		string $file,
		array $record,
	): bool
	{
		$size = @filesize($file);
		
		if(is_int($size) === false || $this->scan()->isStub($file, $size) === false)
		{
			return false;
		}
		
		$now = @md5_file($file);
		
		return is_string($now) && strtolower($now) === $this->ranMd5($file, $record);
	}
	
	/**
	 * Whether PHP stops before any code in the file runs (Scan::inert()) and
	 * did so when it ran: the md5 is taken of the very bytes judged, held
	 * against the one the layer took
	 */
	protected function ranInert(
		string $file,
		array $record,
	): bool
	{
		$size = @filesize($file);
		
		if(is_int($size) === false || $size > Scan::DATA_BYTES)
		{
			return false;
		}
		
		$source = @file_get_contents($file, false, null, 0, Scan::DATA_BYTES);
		
		return is_string($source) && Scan::inert($source) && md5($source) === $this->ranMd5($file, $record);
	}
	
	/**
	 * Whether core's own list names a wp-content file with the md5 it ran
	 * with: the release package ships the listing guards, Hello Dolly,
	 * Akismet and the default themes. Read only from a cached list, so a
	 * drain never spends its one fetch here — the export needs the same list
	 * before the watch records anything. A file the list names with another
	 * md5 is no verdict: a bundled plugin or theme updates on its own
	 */
	protected function coreShipped(
		string $relative,
		string $file,
		array $record,
	): bool
	{
		$version = $this->coreVersion();
		$locale = function_exists('get_locale') ? (string)get_locale() : 'en_US';
		
		if($this->sums()->coreCached($version, $locale) === false)
		{
			return false;
		}
		
		$list = $this->sums()->core($version, $locale);
		
		return $list !== null && isset($list[$relative]) && Checksums::matches($list, $relative, $this->ranMd5($file, $record));
	}
	
	/**
	 * A list from the transient, or over the network while this request's
	 * fetch budget lasts; past it `$waiting` is set and the path stays queued
	 *
	 * @param callable(): ?array $fetch
	 */
	protected function list(
		callable $fetch,
		bool $cached,
		?bool &$waiting,
	): ?array
	{
		$waiting = false;
		
		if($cached === false)
		{
			if($this->fetches >= self::FETCHES)
			{
				$waiting = true;
				
				return null;
			}
			
			$this->fetches++;
		}
		
		return $fetch();
	}
	
	/**
	 * The area the executed file falls in and its path relative to that
	 * area's root — the scan's own vocabulary, so the ledger keys the same
	 * file the walk will list next to this
	 *
	 * @param array<string, string> $roots
	 * @return array{0: string, 1: string}
	 */
	protected function locate(
		string $relative,
		array $roots,
	): array
	{
		$file = $roots['root'] . '/' . $relative;
		
		foreach(['uploads' => 'uploads', 'plugins' => 'plugins', 'mu' => 'content', 'themes' => 'themes', 'content' => 'content'] as $root => $area)
		{
			$prefix = ($roots[$root] ?? '') . '/';
			
			if($prefix !== '/' && str_starts_with($file, $prefix))
			{
				$base = $roots[$area === 'content' ? 'content' : $root];
				
				return [$area, str_starts_with($file, $base . '/') ? substr($file, strlen($base) + 1) : substr($file, strlen($prefix))];
			}
		}
		
		if(str_starts_with($relative, 'wp-admin/') || str_starts_with($relative, 'wp-includes/'))
		{
			return ['core', $relative];
		}
		
		return ['root', $relative];
	}
	
	/**
	 * @return array{finding: ?array, learn: bool, wait: bool}
	 */
	protected function finding(
		string $detector,
		string $tier,
		string $area,
		string $path,
		array $record,
		string $more = '',
		bool $learn = false,
	): array
	{
		$finding = [
			'detector' => $detector,
			'tier' => $tier,
			'area' => $area,
			'path' => $path,
			'detail' => $this->detail($record, $more),
		];
		
		foreach(['size', 'mtime'] as $field)
		{
			if(is_int($record[$field] ?? null) && $record[$field] >= 0)
			{
				$finding[$field] = $record[$field];
			}
		}
		
		[$ran, $refused] = self::runs($record);
		
		// the guard's share, for codesafe to tell a file that never ran from one that did
		if($refused > 0)
		{
			$finding['ran'] = $ran;
			$finding['refused'] = $refused;
		}
		
		return self::verdict($finding, $learn);
	}
	
	/**
	 * How many of a record's hits ran and how many a guard refused; a record
	 * without `refused` (an older plugin's) ran every time
	 *
	 * @return array{0: int, 1: int}
	 */
	public static function runs(
		array $record,
	): array
	{
		$n = max(1, (int)($record['n'] ?? 1));
		$refused = min($n, max(0, (int)($record['refused'] ?? 0)));
		
		return [$n - $refused, $refused];
	}
	
	/**
	 * @return array{finding: ?array, learn: bool, wait: bool}
	 */
	protected static function verdict(
		?array $finding,
		bool $learn,
		bool $wait = false,
	): array
	{
		return ['finding' => $finding, 'learn' => $learn, 'wait' => $wait];
	}
	
	/**
	 * The row's line: how often, when, from where — the request's own facts
	 * ride the security event, this is the file's story in 160 characters.
	 * A file a guard refused says so first: "refused N×, no run recorded"
	 * (codesafe's FILES advice keys on those words), or "ran M×, refused N×"
	 */
	protected function detail(
		array $record,
		string $more = '',
	): string
	{
		[$ran, $refused] = self::runs($record);
		$first = (int)($record['first'] ?? 0);
		$last = (int)($record['last'] ?? $first);
		$context = is_array($record['context'] ?? null) ? $record['context'] : [];
		$ip = (string)($context['ip'] ?? '');
		$method = (string)($context['method'] ?? '');
		$runs = match(true)
		{
			$refused === 0 => sprintf('executed %d×', $ran),
			$ran === 0 => sprintf('refused %d×, no run recorded', $refused),
			default => sprintf('ran %d×, refused %d×', $ran, $refused),
		};
		$text = sprintf('%s · first %s · last %s UTC', $runs, gmdate('d.m. H:i', $first), gmdate('d.m. H:i', $last));
		
		if($ip !== '')
		{
			$text .= ' · from ' . $ip;
		}
		
		if($method !== '')
		{
			$text .= ' · ' . $method;
		}
		
		if($more !== '')
		{
			$text .= ' · ' . $more;
		}
		
		return mb_substr($text, 0, Scan::MAX_DETAIL);
	}
	
	/**
	 * The `entry`-mode integrity report around the findings: the same shape
	 * the walk sends, never complete — it saw the queue, not the tree, so
	 * the console's ledger never reads a missing path as gone from it
	 *
	 * @param array<string, string> $roots
	 * @param list<array> $findings
	 * @param array<string, int> $counts
	 */
	protected function report(
		array $roots,
		array $findings,
		array $counts,
		int $paths,
		float $begun,
	): array
	{
		$areas = [];
		
		foreach(Scan::AREAS as $area)
		{
			$areas[$area] = [
				'root' => match($area)
				{
					'uploads' => $roots['uploads'],
					'content' => $roots['content'],
					'plugins' => $roots['plugins'],
					'themes' => $roots['themes'],
					Database::AREA => '',
					default => $roots['root'],
				},
				'files' => 0,
				'dirs' => 0,
				'executable' => 0,
				'bytes' => 0,
				'probed' => 0,
			];
		}
		
		$report = [
			'v' => 1,
			'type' => 'files',
			'platform' => 'wordpress',
			'core' => $this->coreVersion(),
			'php' => Inventory::version(PHP_VERSION),
			'client' => 'wordpress/' . Plugin::VERSION,
			'scan' => [
				'id' => bin2hex(random_bytes(8)),
				'mode' => 'entry',
				'started' => (int)$begun,
				'finished' => time(),
				'duration' => (int)round((microtime(true) - $begun) * 1000),
				'chunks' => 1,
				'complete' => false,
				'files' => $paths,
				'dirs' => 0,
				'unreadable' => 0,
				'symlinks' => 0,
				'skipped' => [],
				'counts' => $counts,
				'truncated' => ['urgent' => 0, 'high' => 0, 'info' => 0],
			],
			'areas' => $areas,
			'findings' => $findings,
			'posture' => [],
		];
		
		$release = $this->config->release();
		
		if($release !== '')
		{
			$report['release'] = $release;
		}
		
		$environment = $this->config->environment();
		
		if($environment !== '')
		{
			$report['environment'] = $environment;
		}
		
		return $report;
	}
	
	/**
	 * One security event per foreign file (not per hit — the count is in
	 * the line and in `extra.hits`), wearing the LAST request's own facts
	 * the way a drained prepend block does: the console's offender score
	 * follows the ip, and its `foreign-file` / `unshipped-file` signatures
	 * read `extra.source`. Info rows (owned, unverified) are listed, not
	 * scored. Flushed explicitly: the Sender's own shutdown flush has run
	 *
	 * @param list<array{finding: array, relative: string, record: array}> $rows
	 */
	protected function events(
		array $rows,
	): void
	{
		$reported = 0;
		
		foreach($rows as $row)
		{
			$finding = $row['finding'];
			
			if($finding['tier'] === Scan::TIER_INFO)
			{
				continue;
			}
			
			$record = $row['record'];
			$n = max(1, (int)($record['n'] ?? 1));
			[$ran, $refused] = self::runs($record);
			$context = is_array($record['context'] ?? null) ? $record['context'] : [];
			$context['at'] = (int)($record['last'] ?? time());
			$label = self::LABELS[$finding['detector']] ?? $finding['detector'];
			
			$this->sender->reportRefusal(self::KIND,
				match(true)
				{
					$refused === 0 => sprintf('%s ran %d× — %s', $row['relative'], $ran, $label),
					$ran === 0 => sprintf('%s refused %d×, no run recorded — %s', $row['relative'], $refused,
						self::REFUSED_LABELS[$finding['detector']] ?? $finding['detector']),
					default => sprintf('%s ran %d×, refused %d× — %s', $row['relative'], $ran, $refused, $label),
				},
				[
					// under uploads, or under the site and shipped by nobody (Sender::sourceFor's two words worth a look)
					'source' => $finding['area'] === 'uploads' ? 'uploads' : 'unknown',
					'file' => $row['relative'],
					'detector' => $finding['detector'],
					'tier' => $finding['tier'],
					'hits' => $n,
					'refused' => $refused,
					'md5' => (string)($record['md5'] ?? ''),
					'layer' => 'prepend',
				],
				Adapter::drained($context));
			$reported++;
		}
		
		if($reported > 0)
		{
			$this->sender->flush();
		}
	}
	
	/**
	 * The learnt paths onto the known set, capped — past KNOWN_MAX the
	 * oldest learnt entries go, the core entries stay
	 *
	 * @param list<string> $paths
	 */
	protected function learn(
		string $dir,
		array $paths,
	): void
	{
		if($paths === [])
		{
			return;
		}
		
		$current = Prepend::known($dir);
		
		if($current === null)
		{
			return;
		}
		
		$known = $current['known'];
		
		foreach($paths as $path)
		{
			$known[$path] = 'learnt';
		}
		
		$learnt = 0;
		
		foreach($known as $path => $word)
		{
			if($word === 'learnt' && ++$learnt > self::KNOWN_MAX)
			{
				unset($known[$path]);
			}
		}
		
		if(Prepend::writeKnown($dir, $current['core'], $current['plugin'], $known))
		{
			$this->remember(['size' => $this->knownSize($dir)]);
		}
	}
	
	/**
	 * What the settings page says: the switch, whether the known set is
	 * exported, how many paths it holds, what waits, and the last drain
	 *
	 * @return array{enabled: bool, exported: bool, core: int, learnt: int, queued: int, dropped: int,
	 *   last: ?array, refused: ?array, exported_at: int}
	 */
	public function status(): array
	{
		$dir = Adapter::storeDir();
		$option = $this->option();
		$known = $dir === '' ? null : Prepend::known($dir);
		$seen = $dir === '' ? ['paths' => [], 'dropped' => 0] : Prepend::seen($dir);
		$core = 0;
		$learnt = 0;
		
		foreach((array)($known['known'] ?? []) as $word)
		{
			if($word === 'core')
			{
				$core++;
			}
			else
			{
				$learnt++;
			}
		}
		
		return [
			'enabled' => $this->isEnabled(),
			'exported' => $known !== null,
			'core' => $core,
			'learnt' => $learnt,
			'queued' => count($seen['paths']),
			'dropped' => $seen['dropped'],
			'last' => is_array($option['last'] ?? null) ? $option['last'] : null,
			'refused' => is_array($option['refused'] ?? null) ? $option['refused'] : null,
			'exported_at' => (int)($option['exported_at'] ?? 0),
		];
	}
	
	/**
	 * The most urgent finding of a drain, for the status line
	 *
	 * @param list<array{finding: array, relative: string, record: array}> $rows
	 */
	protected function lastOf(
		array $rows,
		int $sent,
	): ?array
	{
		$best = null;
		$rank = [Scan::TIER_URGENT => 3, Scan::TIER_HIGH => 2, Scan::TIER_INFO => 1];
		
		foreach($rows as $row)
		{
			if($best === null || ($rank[$row['finding']['tier']] ?? 0) > ($rank[$best['tier']] ?? 0))
			{
				$best = ['path' => $row['relative'], 'tier' => $row['finding']['tier'], 'detector' => $row['finding']['detector'],
					'at' => (int)($row['record']['last'] ?? time()), 'sent' => $sent];
			}
		}
		
		return $best ?? (is_array($this->option()['last'] ?? null) ? $this->option()['last'] : null);
	}
	
	protected function coreVersion(): string
	{
		return Inventory::version((string)get_bloginfo('version'));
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
		
		if($held !== false && $now - (int)$held < self::LOCK_TTL && Clock::ahead((int)$held, $now, self::LOCK_TTL) === false)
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
	 * an update that copies the files one by one can bring this file before
	 * it, beside a Plugin of the version before, and the request then runs
	 * as that version did, without the Guard
	 */
	protected static function behindGuard(
		callable $callback,
	): callable
	{
		return class_exists(Guard::class) ? new Guard($callback) : $callback;
	}
}

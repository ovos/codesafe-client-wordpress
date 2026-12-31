<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Scan as PluginScan;
use Ovos\Codesafe\ScanRunner;
use Ovos\Codesafe\Secrets;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Settings;
use Ovos\Test;
use Ovos\Test\Internal;
use WP_Error;

use function array_column;
use function array_filter;
use function array_keys;
use function array_map;
use function array_unique;
use function array_values;
use function basename;
use function count;
use function dirname;
use function file_put_contents;
use function hash_hmac;
use function implode;
use function in_array;
use function intdiv;
use function is_dir;
use function mkdir;
use function range;
use function realpath;
use function rmdir;
use function scandir;
use function sort;
use function str_ends_with;
use function str_repeat;
use function str_replace;
use function substr;
use function sys_get_temp_dir;
use function time;
use function uniqid;
use function unlink;
use function usleep;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';

/**
 * The files that hold secrets inside the folders the web server hands
 * out: which names the scan notes, and what it reports once the site was
 * asked for each, over a temp WordPress-shaped tree and a stand-in for
 * the site's answers.
 */
class ScanSecrets extends Test
{
	/** the budget of a chunk that is to end by its own work alone, ms */
	protected const int PASS_MS = 60_000;
	
	protected const string SITE = 'https://site.test';
	
	protected const string DOTENV = "DB_PASSWORD=made-up\nAPP_KEY=made-up-too\n";
	
	protected const string DUMP = "-- MySQL dump 10.13  Distrib 8.0\n--\nINSERT INTO made_up VALUES (1);\n";
	
	protected const string REPOSITORY = "[core]\n\tbare = false\n";
	
	/** the two detectors these tests read */
	protected const array DETECTORS = [Secrets::DETECTOR_SERVED, Secrets::DETECTOR_KEPT];
	
	protected string $root;
	
	/** @var array<string, string> */
	protected array $roots;
	
	/** the stand-in the last scanner asks the site through */
	protected Secrets $asker;
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		$base = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-secrets-' . uniqid();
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
		foreach($this->roots as $dir)
		{
			if(is_dir($dir) === false)
			{
				mkdir($dir, 0700, true);
			}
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
	
	protected function write(
		string $path,
		string $content,
	): void
	{
		if(is_dir(dirname($path)) === false)
		{
			mkdir(dirname($path), 0700, true);
		}
		file_put_contents($path, $content);
	}
	
	/**
	 * The folders the test's site hands out, as Scan::bases() names them
	 *
	 * @return list<array{0: string, 1: string}>
	 */
	protected function bases(): array
	{
		return [
			[$this->roots['uploads'], self::SITE . '/wp-content/uploads'],
			[$this->roots['plugins'], self::SITE . '/wp-content/plugins'],
			[$this->roots['themes'], self::SITE . '/wp-content/themes'],
			[$this->roots['content'], self::SITE . '/wp-content'],
			[$this->roots['root'], self::SITE],
		];
	}
	
	/**
	 * A scan of the temp tree whose site answers $answers by address, 404
	 * for any other, and lists what it was asked for
	 *
	 * @param array<string, array{0: int, 1: string}> $answers
	 * @param list<array{0: string, 1: string}>|null $bases null for the test's site
	 * @param bool $own whether the scan names the folders itself, by WordPress's own functions
	 * @param array<string, int> $limits walk bounds lowered for the test, by name
	 */
	protected function scanner(
		array $answers = [],
		?array $bases = null,
		array $limits = [],
		bool $own = false,
	): PluginScan
	{
		$this->asker = new class($answers) extends Secrets
		{
			/** @var list<string> */
			public array $asked = [];
			
			/** microseconds an answer takes */
			public int $slow = 0;
			
			/** @var list<string> the header's value each request carried */
			public array $tokens = [];
			
			public function __construct(
				protected array $answers,
			)
			{
			}
			
			public function ask(
				string $url,
				string $token = '',
			): array
			{
				$this->asked[] = $url;
				$this->tokens[] = $token;
				usleep($this->slow);
				
				return $this->answers[$url] ?? [404, 'Not Found'];
			}
		};
		$elsewhere = $this->root . '/elsewhere';
		$store = ['store' => $elsewhere, 'stub' => $elsewhere, 'legacy' => $elsewhere];
		
		$handed = $own ? null : ($bases ?? $this->bases());
		
		return new class(new Config, $this->roots, $store, $this->asker, $handed, $limits) extends PluginScan
		{
			public function __construct(
				Config $config,
				protected array $tree,
				protected array $own,
				Secrets $asker,
				protected ?array $handed,
				protected array $limits,
			)
			{
				parent::__construct($config);
				$this->look = $asker;
			}
			
			public function roots(): array
			{
				return $this->tree;
			}
			
			public function pluginVersions(): array
			{
				return [];
			}
			
			protected function storePaths(): array
			{
				return $this->own;
			}
			
			protected function bases(): array
			{
				return $this->handed ?? parent::bases();
			}
			
			protected function limit(
				string $name,
			): int
			{
				return $this->limits[$name] ?? parent::limit($name);
			}
		};
	}
	
	/**
	 * A fresh pass of $mode over the phases of $areas, with no core list,
	 * so nothing is fetched
	 *
	 * @param list<string> $areas
	 * @param array<string, mixed> $resume the last pass's resume_next
	 */
	protected function begun(
		PluginScan $scan,
		array $areas,
		string $mode = 'manual',
		array $resume = [],
	): array
	{
		$state = $scan->start($mode, $resume);
		$phases = array_filter($state['phases'], static fn(array $phase): bool => in_array($phase[0], $areas, true));
		$state['phases'] = array_values($phases);
		$state['checksums']['core'] = 'unavailable';
		
		return $state;
	}
	
	/**
	 * A pass run to its end: as many chunks as the asking takes, twenty at most
	 */
	protected function finished(
		PluginScan $scan,
		array $state,
	): array
	{
		foreach(range(1, 20) as $chunk)
		{
			$state = $scan->advance($state, 3_600_000);
			if($state['done'])
			{
				break;
			}
		}
		
		return $state;
	}
	
	/**
	 * The findings of the two detectors as "area path detector tier", sorted
	 *
	 * @return list<string>
	 */
	protected function found(
		array $state,
	): array
	{
		$found = [];
		foreach($state['findings'] as $finding)
		{
			if(in_array($finding['detector'], self::DETECTORS, true))
			{
				$found[] = implode(' ', [$finding['area'], $finding['path'], $finding['detector'], $finding['tier']]);
			}
		}
		sort($found);
		
		return $found;
	}
	
	/** the detail of the pass's finding of one of the two detectors for a path, '' when there is none */
	protected function detail(
		array $state,
		string $path,
	): string
	{
		foreach($state['findings'] as $finding)
		{
			if($finding['path'] === $path && in_array($finding['detector'], self::DETECTORS, true))
			{
				return (string)($finding['detail'] ?? '');
			}
		}
		
		return '';
	}
	
	/**
	 * RULE: a name says which file holds secrets: an environment file but
	 * not the copies that ship without values, wp-config under another
	 * name unless PHP runs it or it is the sample, and a database dump,
	 * also compressed, only where the caller looks for dumps. A plain dump
	 * needs a dump tool's first lines. Falsify: take the example for an
	 * environment file, a copy PHP runs for one handed out, or a schema a
	 * package ships for a dump.
	 */
	public function aNameSaysWhichFileHoldsSecrets(): bool
	{
		$kinds = [];
		$names = [
			'.env', '.env.local', '.ENV.production', '.env.example', '.env.sample', '.env.dist', '.env.template',
			'.env.tpl', '.env.default', '.env.defaults', '.environment', 'env', 'x.env',
			'wp-config.php.bak', 'wp-config.php~', '.wp-config.php.swp', 'wp-config.txt', 'wp-config.old',
			'wp-config.php', 'wp-config-sample.php', 'wp-config-backup.php', 'wp-config.php.bak.php',
			'wp-config-sample.php.bak', 'my-wp-config.bak', 'wp-config.bak.phtml', 'wp-config.bak.php7', 'wp-config.old.phar',
			'backup.sql', 'db.sql.gz', 'site.SQL.zip', 'notes.sqlite', 'sql.txt', 'backup-mysql', 'sql',
		];
		foreach($names as $name)
		{
			$kinds[$name] = Secrets::kind($name, true);
		}
		$env = Secrets::KIND_ENV;
		$config = Secrets::KIND_CONFIG;
		$dump = Secrets::KIND_DUMP;
		$sandboxed = "/*M!999999\\- enable the sandbox mode */ \n-- MariaDB dump 10.19\n";
		$schema = "-- the tables this package needs\nCREATE TABLE made_up (id int);\n";
		
		return array_values($kinds) === [
				$env, $env, $env, null, null, null, null,
				null, null, null, null, null, null,
				$config, $config, $config, $config, $config,
				null, null, null, null,
				null, null, null, null, null,
				$dump, $dump, $dump, null, null, null, null,
			]
			&& Secrets::kind('backup.sql', false) === null
			&& Secrets::kind('db.sql.gz', false) === null
			&& Secrets::kind('.env', false) === $env
			&& Secrets::dumped('backup.sql', self::DUMP)
			&& Secrets::dumped('backup.sql', "-- phpMyAdmin SQL Dump\n-- version 5.2\n")
			&& Secrets::dumped('backup.sql', "# WordPress MySQL database backup\n#\n")
			&& Secrets::dumped('backup.sql', $sandboxed)
			&& Secrets::dumped('backup.sql', "CREATE TABLE made_up (id int);\n") === false
			&& Secrets::dumped('backup.sql', $schema) === false
			&& Secrets::dumped('backup.sql', "INSERT INTO made_up VALUES ('an export');\n") === false
			&& Secrets::dumped('db.sql.gz', "\x1f\x8b\x08");
	}
	
	/**
	 * RULE: handed out means a 2xx whose bytes are the file's own first
	 * ones, compared over HEAD_BYTES at most. A status alone says nothing,
	 * and neither does an answer that only begins as a short file does.
	 * The detail says the kind and what the site did. Falsify: trust the
	 * status, and a site that answers every address with a page hands out
	 * every file; compare a prefix, and a file of two bytes is handed out
	 * by any page that begins with them.
	 */
	public function handedOutIsAnAnswerOfTheFilesOwnBytes(): bool
	{
		$long = str_repeat('k=v', 400);
		$head = substr($long, 0, Secrets::HEAD_BYTES);
		$words = [
			Secrets::detail(Secrets::KIND_ENV, '/site/.env', true, 200),
			Secrets::detail(Secrets::KIND_REPOSITORY, '/site/.git/config', true, 200),
			Secrets::detail(Secrets::KIND_DUMP, '/site/db.sql', false, 403),
			Secrets::detail(Secrets::KIND_CONFIG, '/site/wp-config.php.bak', false, 200),
			Secrets::detail(Secrets::KIND_REPOSITORY, '/site/.git/HEAD', false, 0),
		];
		
		return Secrets::handedOut(self::DOTENV, 200, self::DOTENV)
			&& Secrets::handedOut(self::DOTENV, 206, self::DOTENV)
			&& Secrets::handedOut($head, 200, $head)
			// a transport that does not cut the answer
			&& Secrets::handedOut($head, 200, $long)
			&& Secrets::handedOut(self::DOTENV, 403, self::DOTENV) === false
			&& Secrets::handedOut(self::DOTENV, 301, self::DOTENV) === false
			&& Secrets::handedOut(self::DOTENV, 199, self::DOTENV) === false
			&& Secrets::handedOut(self::DOTENV, 300, self::DOTENV) === false
			&& Secrets::handedOut(self::DOTENV, 200, '<!DOCTYPE html><html>') === false
			&& Secrets::handedOut('ok', 200, 'ok, and a page behind it') === false
			&& Secrets::handedOut(null, 200, '') === false
			&& Secrets::handedOut('', 200, '') === false
			&& $words === [
				'an environment file: the site hands it out when asked',
				'a repository\'s folder: the site hands its config out when asked',
				'a database dump inside the web root: the site answered 403 when asked for it',
				'a copy of the WordPress config inside the web root: the site answered with something else when asked for it',
				'a repository\'s folder inside the web root: the site gave no answer when asked for its HEAD',
			];
	}
	
	/**
	 * RULE: a file that holds secrets is asked for at the site's own
	 * address, once, and reported by the answer: urgent where the site
	 * hands it out, info with what the site said where it does not. A
	 * repository's folder is asked by one small file in it and reported as
	 * the folder. The example, an empty file, a schema, a dump inside a
	 * plugin and anything in core's folders are not asked for. Falsify:
	 * report by the name alone, and a file the server refuses is urgent;
	 * report by the status, and the page a site answers every address with
	 * is a leak.
	 */
	public function aFileTheSiteHandsOutIsUrgent(): bool
	{
		$root = $this->root;
		$this->write($root . '/.env', self::DOTENV);
		$this->write($root . '/.env.example', "DB_PASSWORD=\n");
		$this->write($root . '/wp-config.php.bak', "<?php\ndefine('DB_PASSWORD', 'made-up');\n");
		$this->write($root . '/wp-admin/.env', self::DOTENV);
		$this->write($root . '/wp-admin/.git/config', self::REPOSITORY);
		$this->write($root . '/wp-content/.env', '');
		$this->write($root . '/wp-content/uploads/db.sql', self::DUMP);
		$this->write($root . '/wp-content/uploads/2026/site.sql.gz', "\x1f\x8b\x08made up");
		$this->write($root . '/wp-content/uploads/schema.sql', "CREATE TABLE made_up (id int);\n");
		$this->write($root . '/wp-content/plugins/made/install.sql', self::DUMP);
		$this->write($root . '/wp-content/plugins/made/.env.production', self::DOTENV);
		$this->write($root . '/wp-content/themes/made/.git/config', self::REPOSITORY);
		$this->write($root . '/wp-content/themes/made/.git/HEAD', "ref: refs/heads/main\n");
		$this->write($root . '/wp-content/themes/other/.git/HEAD', "ref: refs/heads/main\n");
		$answers = [
			self::SITE . '/.env' => [200, self::DOTENV],
			self::SITE . '/wp-config.php.bak' => [200, '<!DOCTYPE html><html><body>made up</body></html>'],
			self::SITE . '/wp-content/uploads/db.sql' => [403, 'Forbidden'],
			self::SITE . '/wp-content/uploads/2026/site.sql.gz' => [200, "\x1f\x8b\x08made up"],
			self::SITE . '/wp-content/plugins/made/.env.production' => [0, ''],
			self::SITE . '/wp-content/themes/made/.git/config' => [200, self::REPOSITORY],
		];
		$scan = $this->scanner($answers);
		$areas = ['root', 'uploads', 'content', 'plugins', 'core', 'themes', 'secrets'];
		$state = $this->finished($scan, $this->begun($scan, $areas));
		$asked = $this->asker->asked;
		sort($asked);
		$refused = 'a database dump inside the web root: the site answered 403 when asked for it';
		$missing = 'a repository\'s folder inside the web root: the site answered 404 when asked for its HEAD';
		
		return $state['done']
			&& $this->found($state) === [
				'plugins made/.env.production secret_in_webroot info',
				'root .env secret_exposed urgent',
				'root wp-config.php.bak secret_in_webroot info',
				'themes made/.git secret_exposed urgent',
				'themes other/.git secret_in_webroot info',
				'uploads 2026/site.sql.gz secret_exposed urgent',
				'uploads db.sql secret_in_webroot info',
			]
			&& $asked === [
				self::SITE . '/.env',
				self::SITE . '/wp-config.php.bak',
				self::SITE . '/wp-content/plugins/made/.env.production',
				self::SITE . '/wp-content/themes/made/.git/config',
				self::SITE . '/wp-content/themes/other/.git/HEAD',
				self::SITE . '/wp-content/uploads/2026/site.sql.gz',
				self::SITE . '/wp-content/uploads/db.sql',
			]
			&& $this->detail($state, '.env') === 'an environment file: the site hands it out when asked'
			&& $this->detail($state, 'made/.git') === 'a repository\'s folder: the site hands its config out when asked'
			&& $this->detail($state, 'db.sql') === $refused
			&& $this->detail($state, 'other/.git') === $missing;
	}
	
	/**
	 * RULE: a chunk asks the site as often as it may fetch checksum lists,
	 * once in the background and three times by hand, and the next chunk
	 * goes on where it stopped: every noted file is asked for exactly
	 * once. Falsify: no bound, and a background chunk waits for every
	 * answer of the pass; no place kept, and the first file is asked for
	 * by every chunk.
	 */
	public function aChunkAsksAsOftenAsItMayFetch(): bool
	{
		foreach(range(1, 5) as $number)
		{
			$this->write($this->roots['uploads'] . '/site' . $number . '/.env', self::DOTENV);
		}
		$scan = $this->scanner();
		$state = $this->begun($scan, ['uploads', 'secrets'], 'background');
		$asked = [];
		$done = [];
		foreach(range(1, 5) as $chunk)
		{
			$state = $scan->advance($state, self::PASS_MS);
			$asked[] = count($this->asker->asked);
			$done[] = $state['done'];
		}
		$all = $this->asker->asked;
		$manual = $this->scanner();
		$first = $manual->advance($this->begun($manual, ['uploads', 'secrets']), self::PASS_MS);
		$once = count($this->asker->asked);
		$second = $manual->advance($first, self::PASS_MS);
		$twice = count($this->asker->asked);
		// a chunk whose time is over asks no more
		$timed = $this->scanner();
		$walked = $timed->advance($this->begun($timed, ['uploads']), self::PASS_MS);
		$walked['phases'] = [['secrets', '', false, []]];
		$walked['phase'] = 0;
		$walked['done'] = false;
		$this->asker->slow = 40_000;
		$short = $timed->advance($walked, 20);
		
		return $asked === [1, 2, 3, 4, 5]
			&& $done === [false, false, false, false, true]
			&& count(array_unique($all)) === 5
			&& count($this->found($state)) === 5
			&& [$once, $first['done']] === [3, false]
			&& [$twice, $second['done'], $second['secrets_at']] === [5, true, 5]
			&& count($this->found($second)) === 5
			&& [count($this->asker->asked), $short['done'], $short['secrets_at']] === [1, false, 1];
	}
	
	/**
	 * RULE: a pass notes Secrets::MAX places at most, and one past them is
	 * named among the places the pass did not read. A file outside every
	 * folder the web server hands out has no address: it is not asked for
	 * and no finding. A file gone before its turn is neither. Falsify: no
	 * cap, and a tree of a thousand copies makes a thousand requests.
	 */
	public function aPassNotesSoManyPlacesAndAsksOnlyWhatHasAnAddress(): bool
	{
		foreach(range(1, Secrets::MAX + 2) as $number)
		{
			$this->write($this->roots['uploads'] . '/site' . $number . '/.env', self::DOTENV);
		}
		$scan = $this->scanner();
		$capped = $this->finished($scan, $this->begun($scan, ['uploads', 'secrets']));
		$many = count($this->asker->asked);
		$left = array_filter($capped['skipped'], static fn(string $place): bool => str_ends_with($place, '/.env'));
		// a site that hands out its uploads alone
		$this->write($this->root . '/.env', self::DOTENV);
		$narrow = $this->scanner([], [[$this->roots['uploads'], self::SITE . '/wp-content/uploads']]);
		$outside = $narrow->advance($this->begun($narrow, ['root', 'secrets']), self::PASS_MS);
		$none = $this->asker->asked;
		// noted by the walk, gone before the site is asked
		$late = $this->scanner();
		$walked = $late->advance($this->begun($late, ['root']), self::PASS_MS);
		$noted = array_keys($walked['secrets']);
		unlink($this->root . '/.env');
		$walked['phases'] = [['secrets', '', false, []]];
		$walked['phase'] = 0;
		$walked['done'] = false;
		$gone = $late->advance($walked, self::PASS_MS);
		
		return Secrets::MAX === 20
			&& $many === Secrets::MAX
			&& count($this->found($capped)) === Secrets::MAX
			&& count($left) === 2
			&& $this->found($outside) === []
			&& $none === []
			&& $noted === [$this->root . '/.env']
			&& $this->found($gone) === []
			&& $this->asker->asked === [];
	}
	
	/**
	 * RULE: a place noted inside a bounded walk is noted again by the next
	 * pass when its walk does not reach it, a file and a repository's
	 * folder alike, so a report that is complete lists it still; one gone
	 * since drops out. Falsify: note only what the walk reaches, and the
	 * finding leaves the next pass's report while the file is still there.
	 */
	public function aPlaceBeyondThisPassIsNotedAgain(): bool
	{
		$app = $this->root . '/app';
		$this->write($app . '/aa/.env', self::DOTENV);
		$this->write($app . '/aa/.git/config', self::REPOSITORY);
		$this->write($app . '/aa/.svn/wc.db', 'made up');
		// beside them, a folder the walk skips and a file with nothing in it
		$this->write($app . '/aa/node_modules/made/index.js', 'x');
		$this->write($app . '/aa/zz.txt', 'x');
		foreach(range(1, 30) as $number)
		{
			$this->write($app . '/pages/p' . $number . '/index.html', 'x');
		}
		$areas = ['root', 'recheck', 'secrets'];
		$limits = ['root_entries' => 10];
		$resume = [];
		$found = null;
		foreach(range(1, 12) as $pass)
		{
			$scan = $this->scanner([], null, $limits);
			$walked = $this->finished($scan, $this->begun($scan, $areas, 'manual', $resume));
			$resume = $walked['resume_next'] ?? [];
			if($this->found($walked) !== [])
			{
				$found = $walked;
				
				break;
			}
		}
		$scan = $this->scanner([], null, $limits);
		$next = $this->finished($scan, $this->begun($scan, $areas, 'manual', $resume));
		$plain = $this->scanner([], null, $limits);
		$unread = $this->finished($plain, $this->begun($plain, ['root', 'secrets'], 'manual', $resume));
		$scan = $this->scanner([], null, $limits);
		$third = $this->finished($scan, $this->begun($scan, $areas, 'manual', $next['resume_next'] ?? []));
		// one folder is no repository any more, the other is gone, the file stays
		unlink($app . '/aa/.git/config');
		unlink($app . '/aa/.svn/wc.db');
		rmdir($app . '/aa/.svn');
		$scan = $this->scanner([], null, $limits);
		$partly = $this->finished($scan, $this->begun($scan, $areas, 'manual', $third['resume_next'] ?? []));
		unlink($app . '/aa/.env');
		$scan = $this->scanner([], null, $limits);
		$gone = $this->finished($scan, $this->begun($scan, $areas, 'manual', $partly['resume_next'] ?? []));
		$kept = static function(array $state): array
		{
			$names = array_map(basename(...), array_keys($state['recheck_next']));
			sort($names);
			
			return $names;
		};
		$both = [
			'root app/aa/.env secret_in_webroot info',
			'root app/aa/.git secret_in_webroot info',
			'root app/aa/.svn secret_in_webroot info',
		];
		
		return $found !== null
			&& $this->found($found) === $both
			&& $this->found($next) === $both
			&& $this->found($third) === $both
			&& $this->found($unread) === []
			&& $kept($found) === ['.env', '.git', '.svn']
			&& $kept($third) === ['.env', '.git', '.svn']
			&& $this->found($partly) === [$both[0]]
			&& $kept($partly) === ['.env']
			// the file and the folder that is still there were read again
			&& $partly['rechecked'] === 2
			&& $this->found($gone) === []
			&& $kept($gone) === []
			&& $gone['rechecked'] === 0;
	}
	
	/**
	 * RULE: a file's address is its folder's as WordPress names it, the
	 * most particular folder first: uploads, plugins, themes, wp-content,
	 * then WordPress's own folder, which need not be the site's home.
	 * Falsify: take the site's home for every file, and on a site whose
	 * uploads or WordPress folder stand elsewhere the scan asks for
	 * addresses that do not exist and calls every file kept.
	 */
	public function aFilesAddressIsItsFoldersAsWordPressNamesIt(): bool
	{
		$GLOBALS['wp']['site_url'] = self::SITE . '/wp';
		$GLOBALS['wp']['content_url'] = self::SITE . '/content';
		$GLOBALS['wp']['plugins_url'] = self::SITE . '/content/add-ons';
		$GLOBALS['wp']['theme_root_uri'] = self::SITE . '/content/looks';
		$GLOBALS['wp']['upload_basedir'] = $this->roots['uploads'];
		$GLOBALS['wp']['upload_baseurl'] = 'https://files.site.test/media';
		$this->write($this->root . '/.env', self::DOTENV);
		$this->write($this->roots['content'] . '/.env', self::DOTENV);
		$this->write($this->roots['uploads'] . '/2026/.env', self::DOTENV);
		$this->write($this->roots['plugins'] . '/made/.env', self::DOTENV);
		$this->write($this->roots['themes'] . '/made/a b/.env', self::DOTENV);
		$scan = $this->scanner([], null, [], true);
		$this->finished($scan, $this->begun($scan, ['root', 'uploads', 'content', 'plugins', 'themes', 'secrets']));
		$asked = $this->asker->asked;
		sort($asked);
		
		return $asked === [
			'https://files.site.test/media/2026/.env',
			self::SITE . '/content/.env',
			self::SITE . '/content/add-ons/made/.env',
			self::SITE . '/content/looks/made/a%20b/.env',
			self::SITE . '/wp/.env',
		];
	}
	
	/**
	 * RULE: the plugin's own page words both findings: the one the site
	 * hands out and the one it keeps. Falsify: leave either to the default,
	 * and the page's table prints `secret_exposed` as the thing found.
	 */
	public function thePluginsPageWordsBothFindings(): bool
	{
		$config = new Config;
		$runner = new ScanRunner($config, new PluginScan($config));
		$page = new class($config, new Sender($config), '/srv/wp/wp-content/plugins/made/made.php', $runner) extends Settings
		{
			public function label(
				string $detector,
			): string
			{
				return $this->detectorLabel($detector);
			}
		};
		
		return $page->label(Secrets::DETECTOR_SERVED) === 'file that holds secrets, handed out by the site'
			&& $page->label(Secrets::DETECTOR_KEPT) === 'file that holds secrets inside the web root'
			&& $page->label('secret_someday') === 'secret_someday';
	}
	
	/**
	 * RULE: the scan's request carries a value signed with the site's key
	 * for the minute, and a request is the scan's own where its header
	 * carries this minute's value or the last one's; without a key there is
	 * no value and no request is the scan's. Falsify: take any value, and
	 * a visitor who sends the header is never reported; take this minute's
	 * alone, and a request that crosses a minute's end is a visitor's.
	 */
	public function theScansOwnRequestIsToldFromAVisitors(): bool
	{
		$key = 'key0000000000000000000000000000000000000';
		$GLOBALS['wp']['options'][Config::OPTION] = ['api_key' => $key];
		$this->write($this->root . '/.env', self::DOTENV);
		$scan = $this->scanner();
		$this->finished($scan, $this->begun($scan, ['root', 'secrets']));
		$sent = $this->asker->tokens;
		$minute = intdiv(time(), 60);
		$signed = [
			hash_hmac('sha256', 'ovos-codesafe-scan|' . ($minute - 1), $key),
			hash_hmac('sha256', 'ovos-codesafe-scan|' . $minute, $key),
			hash_hmac('sha256', 'ovos-codesafe-scan|' . ($minute + 1), $key),
		];
		$own = [];
		$values = [
			Secrets::token($key), Secrets::token($key, 1), Secrets::token($key, 2), Secrets::token($key, -1),
			Secrets::token('another'), 'made-up', '', ['x'],
		];
		foreach($values as $value)
		{
			$_SERVER['HTTP_X_OVOS_CODESAFE_SCAN'] = $value;
			$own[] = Secrets::own($key);
		}
		$_SERVER['HTTP_X_OVOS_CODESAFE_SCAN'] = '';
		$keyless = Secrets::own('');
		unset($_SERVER['HTTP_X_OVOS_CODESAFE_SCAN']);
		
		return count($sent) === 1
			&& in_array($sent[0], [Secrets::token($key), Secrets::token($key, 1)], true)
			&& in_array($sent[0], $signed, true)
			&& Secrets::token($key) !== Secrets::token($key, 1)
			&& Secrets::token('') === ''
			&& $own === [true, true, false, false, false, false, false, false]
			&& $keyless === false
			&& Secrets::own($key) === false;
	}
	
	/**
	 * RULE: the request is one WordPress makes to its own address: three
	 * seconds, no redirect followed, HEAD_BYTES of the answer, the
	 * certificate checked as WordPress's own loopbacks are, and the bytes
	 * asked for as they are. No answer is status 0. Falsify: follow a
	 * redirect, and the sign-in page a refused address is sent to reads as
	 * the site's answer; ask for a compressed answer, and one cut short is
	 * no file's bytes.
	 */
	public function theRequestIsOneToTheSitesOwnAddress(): bool
	{
		$url = self::SITE . '/.env';
		$GLOBALS['wp']['get_by_url'][$url] = ['code' => 200, 'headers' => [], 'body' => self::DOTENV];
		$GLOBALS['wp']['get_by_url'][self::SITE . '/down'] = new WP_Error('http_request_failed', 'unreachable');
		$GLOBALS['wp']['get_by_url'][self::SITE . '/kept'] = ['code' => 403, 'headers' => [], 'body' => 'Forbidden'];
		$look = new Secrets;
		$got = $look->ask($url, 'made-up');
		$args = $GLOBALS['wp']['got'][0][1] ?? [];
		$GLOBALS['wp']['filters']['https_local_ssl_verify'] = [static fn(bool $verify): bool => true];
		$look->ask($url);
		$checked = $GLOBALS['wp']['got'][1][1]['sslverify'] ?? null;
		
		return $got === [200, self::DOTENV]
			&& array_column($GLOBALS['wp']['got'], 0) === [$url, $url]
			&& $args === [
				'timeout' => 3,
				'redirection' => 0,
				'limit_response_size' => 512,
				'sslverify' => false,
				'headers' => ['Accept-Encoding' => 'identity', 'X-Ovos-Codesafe-Scan' => 'made-up'],
			]
			&& $GLOBALS['wp']['got'][1][1]['headers'] === ['Accept-Encoding' => 'identity']
			&& $checked === true
			&& $look->ask(self::SITE . '/kept') === [403, 'Forbidden']
			&& $look->ask(self::SITE . '/down') === [0, ''];
	}
}

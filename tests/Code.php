<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Code as PluginCode;
use Ovos\Codesafe\Config;
use Ovos\Codesafe\Inventory;
use Ovos\Codesafe\Lifecycle;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;
use Ovos\Test\Internal;
use ReflectionClassConstant;
use Tests\Files\CodeConsole;
use Tests\Files\TestCode;
use Tests\Files\TestCodeConfig;
use Tests\Files\TestCodeDying;
use Tests\Files\TestCodeInventory;
use Tests\Files\TestCodeNarrow;
use Tests\Files\TestCodeShallow;
use Tests\Files\TestCodeSlow;
use Tests\Files\TestCodeSmallPosts;
use Tests\Files\TestCodeTight;

use function array_column;
use function array_count_values;
use function array_filter;
use function array_keys;
use function array_map;
use function array_merge;
use function array_slice;
use function array_sum;
use function array_unique;
use function array_values;
use function base64_decode;
use function clearstatcache;
use function count;
use function define;
use function defined;
use function dirname;
use function exec;
use function file_get_contents;
use function file_put_contents;
use function getenv;
use function gzdecode;
use function hash;
use function implode;
use function in_array;
use function is_array;
use function is_dir;
use function is_file;
use function is_link;
use function is_string;
use function json_encode;
use function ksort;
use function max;
use function mkdir;
use function ob_get_clean;
use function ob_start;
use function preg_match;
use function range;
use function realpath;
use function rename;
use function rmdir;
use function scandir;
use function sprintf;
use function str_contains;
use function str_pad;
use function str_repeat;
use function str_replace;
use function str_starts_with;
use function strlen;
use function strpos;
use function strval;
use function substr;
use function substr_count;
use function symlink;
use function sys_get_temp_dir;
use function time;
use function token_get_all;
use function uniqid;
use function unlink;
use function usleep;
use function wp_shim_reset;

use const ARRAY_FILTER_USE_KEY;
use const DIRECTORY_SEPARATOR;
use const T_CONSTANT_ENCAPSED_STRING;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'TestCode.file.php';

/**
 * A plugin's or theme's code, sent when codesafe asks for it (Code): what
 * is heard, what is listed, what is sent, and above all what never is. A
 * site on disk with a plugin that holds one of each kind the rules
 * withhold, and a console that answers as codesafe's code door does.
 */
class Code extends Test
{
	protected const string ASK = 'a1b2c3d4e5f6a7b8';
	
	/** an id of digits alone, which PHP keeps as a number where it is an array's key */
	protected const string DIGITS = '1234567890123456';
	
	protected const string BUILDER = 'paid-builder/paid-builder.php';
	
	protected const string PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n";
	
	/** the files of the fixture plugin a list names, in the order a list names them: the shallowest first, then by name */
	protected const array LISTED = [
		'10.php',
		'9.php',
		'paid-builder.php',
		'a-b/x.php',
		'a/x.php',
		'conf/app.php',
		'config/map.php',
		'lib/app.js',
		'lib/template.twig',
		'include/classes/vc-btn.php',
		'lib/Deep/x.inc',
		'lib/configs/routes.php',
	];
	
	/** the files of the fixture plugin no list may name and no post may hold, with why */
	protected const array WITHHELD = [
		'readme.txt' => 'not_code',
		'style.css' => 'not_code',
		'lib/data.json' => 'not_code',
		'assets/js/front.js' => 'dropped',
		'vendor/autoload.php' => 'dropped',
		'lib/node_modules/m/index.js' => 'dropped',
		'Build/out.js' => 'dropped',
		'js/app.min.js' => 'dropped',
		'blocks/index.asset.php' => 'dropped',
		'WP-Config.php' => 'sensitive',
		'Config.PHP' => 'sensitive',
		'.env' => 'sensitive',
		'.hidden/tool.php' => 'sensitive',
		'lib/.git/hook.php' => 'sensitive',
		'Secrets/api.php' => 'sensitive',
		'lib/id_rsa' => 'sensitive',
		'lib/keys.php' => 'sensitive',
		'include/Big.php' => 'too_large',
		'config/settings.php' => 'sensitive',
		'config/keys.php' => 'sensitive',
		'config/data.json' => 'not_code',
		'config/.cache/x.php' => 'sensitive',
		'conf/secrets/api.php' => 'sensitive',
	];
	
	/** the listed files a folder of configuration holds, one under each of its three names */
	protected const array CONFIGURED = ['conf/app.php', 'config/map.php', 'lib/configs/routes.php'];
	
	/** the files of WITHHELD whose bytes may be read: a private key and a size show only there */
	protected const array READ = ['lib/keys.php', 'include/Big.php', 'config/keys.php'];
	
	/** the site on disk, removed after each test */
	protected string $tree = '';
	
	protected CodeConsole $console;
	
	protected TestCodeInventory $inventory;
	
	/** @var list<string> what every request of the test read and posted, in order */
	protected array $events = [];
	
	protected int $now = 0;
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		$this->events = [];
		$this->now = time();
		$this->console = new CodeConsole;
		$this->site();
	}
	
	#[Internal]
	public function finalize(): void
	{
		if($this->tree !== '')
		{
			$this->remove($this->tree);
			$this->tree = '';
		}
	}
	
	/**
	 * RULE: an ask is kept only for a plugin or theme the site's own list
	 * holds under that type and slug at exactly that version; anything else
	 * is dropped without a post: another version, a slug the site does not
	 * report, a must-use plugin's slug, a plugin's slug asked as a theme.
	 * Falsify: keep an ask whatever the site's list says.
	 */
	public function anAskIsKeptOnlyForAnItemTheSiteReportsAtThatVersion(): bool
	{
		$this->hear([
			$this->ask('aaaaaaaaaaaaaaa1', 'plugin', 'paid-builder', '9.2'),
			$this->ask('aaaaaaaaaaaaaaa2', 'plugin', 'never-installed', '1.0'),
			$this->ask('aaaaaaaaaaaaaaa3', 'plugin', 'must-use', '1.0'),
		]);
		$this->hear([
			$this->ask('aaaaaaaaaaaaaaa4', 'theme', 'paid-builder', '9.1'),
			$this->ask('aaaaaaaaaaaaaaa5', 'plugin', 'paid-theme', '3.2'),
		]);
		$none = $this->state() === [];
		$this->hear([$this->ask(self::ASK), $this->ask(self::DIGITS, 'theme', 'paid-theme', '3.2')]);
		$asks = $this->state()['asks'] ?? [];
		$this->run();
		
		return $none
			// an id of digits alone is a number where it is an array's key
			&& array_map(strval(...), array_keys($asks)) === [self::ASK, self::DIGITS]
			&& $asks[self::ASK]['heard'] === $this->now
			&& array_map(strval(...), array_keys($this->console->lists)) === [self::ASK, self::DIGITS]
			// nothing was ever posted for the five
			&& count(array_unique(array_column($this->console->posts, 'ask'))) === 2;
	}
	
	/**
	 * RULE: an ask that is not exactly the format is dropped whole, and of
	 * one answer the first three entries are read. Falsify: read a term
	 * that is no word as a term; read a fourth entry.
	 */
	public function anAskThatIsNotTheFormatIsDroppedWhole(): bool
	{
		$good = $this->ask(self::ASK);
		$bad = [
			'no array' => 'paid-builder',
			'an id in capitals' => ['ask' => 'A1B2C3D4E5F6A7B8'] + $good,
			'a short id' => ['ask' => 'a1b2c3d4e5f6a7b'] + $good,
			'an id with a line end' => ['ask' => self::ASK . "\n"] + $good,
			'an id that is a number' => ['ask' => 1234567890123456] + $good,
			'core' => ['type' => 'core'] + $good,
			'a must-use plugin' => ['type' => 'mu-plugin'] + $good,
			'a slug that climbs' => ['slug' => '../other'] + $good,
			'a slug with a folder' => ['slug' => 'paid-builder/lib'] + $good,
			'an empty slug' => ['slug' => ''] + $good,
			'a slug in capitals' => ['slug' => 'Paid-Builder'] + $good,
			'no version' => ['version' => ''] + $good,
			'a version with a space' => ['version' => '9.1 beta'] + $good,
			'a version that is a number' => ['version' => 9.1] + $good,
			'terms that are no list' => ['terms' => 'vc_btn'] + $good,
			'thirteen terms' => ['terms' => array_map(static fn(int $n): string => 'term_' . $n, range(1, 13))] + $good,
			'a term of three characters' => ['terms' => ['abc']] + $good,
			'a term with a space' => ['terms' => ['vc btn']] + $good,
			'a term that is a pattern' => ['terms' => ['.*.*.*']] + $good,
			'a term that is no string' => ['terms' => [['vc_btn']]] + $good,
			'a term of 65 characters' => ['terms' => [str_repeat('a', 65)]] + $good,
		];
		$refused = array_filter($bad, static fn(mixed $entry): bool => PluginCode::ask($entry) !== null);
		$read = PluginCode::ask($good + ['more' => 'a field of a later console']);
		
		$this->hear([
			['ask' => 'A1B2C3D4E5F6A7B8'] + $good,
			['terms' => ['vc btn']] + $good,
			['slug' => '../other'] + $good,
			$good,
		]);
		$fourth = $this->state();
		$this->hear([['ask' => 'bad'] + $good, ['terms' => ['.*']] + $good, $good]);
		
		return $refused === []
			&& $read === ['ask' => self::ASK, 'type' => 'plugin', 'slug' => 'paid-builder', 'version' => '9.1',
				'terms' => ['hover_custom_background', 'vc_btn', 'nothing_here']]
			&& PluginCode::ask(['terms' => []] + $good) !== null
			&& $fourth === []
			&& array_keys($this->state()['asks'] ?? []) === [self::ASK];
	}
	
	/**
	 * RULE: with CODESAFE_CODE false, or the inventory off, or the plugin
	 * off, or no console, nothing is heard, walked or sent, and an ask kept
	 * before stays untouched. `false` and `off` read as false; a value that
	 * is no boolean keeps it on. Falsify: read the constant in hear() alone.
	 */
	public function withTheConstantFalseOrTheInventoryOffNothingIsHeardWalkedOrSent(): bool
	{
		foreach(['TESTS_CODE_FALSE' => false, 'TESTS_CODE_OFF' => 'off', 'TESTS_CODE_TRUE' => true, 'TESTS_CODE_ODD' => 'perhaps'] as $name => $value)
		{
			defined($name) || define($name, $value);
		}
		
		$switch = [];
		
		foreach(['', 'TESTS_CODE_FALSE', 'TESTS_CODE_OFF', 'TESTS_CODE_TRUE', 'TESTS_CODE_ODD'] as $constant)
		{
			$config = $this->config();
			$config->constant = $constant;
			$switch[] = $config->code();
		}
		
		$this->hear([$this->ask(self::ASK)]);
		$kept = $this->state();
		$offs = [];
		
		foreach([['constant' => 'TESTS_CODE_FALSE'], ['inventory' => false], ['enabled' => false], ['url' => ''], ['api_key' => '']] as $off)
		{
			$config = $this->config(array_filter($off, static fn(string $key): bool => $key !== 'constant', ARRAY_FILTER_USE_KEY));
			$config->constant = $off['constant'] ?? '';
			$code = $this->code(TestCode::class, $config);
			$code->hear([$this->ask('bbbbbbbbbbbbbbb1')], $this->now);
			$code->work($this->now);
			$offs[] = $code->isEnabled() === false && $code->events === [] && $this->state() === $kept;
		}
		
		// a subsite of a network sends no inventory: nothing there either
		$GLOBALS['wp']['multisite'] = true;
		$GLOBALS['wp']['main_site'] = false;
		$subsite = $this->code(TestCode::class, $this->config());
		$subsite->hear([$this->ask('bbbbbbbbbbbbbbb2')], $this->now);
		$subsite->work($this->now);
		
		return $switch === [true, false, false, true, true]
			&& $kept !== []
			&& $offs === [true, true, true, true, true]
			&& $subsite->isEnabled() === false
			&& $subsite->events === []
			&& $this->inventory->reads === 1
			&& $this->console->posts === [];
	}
	
	/**
	 * RULE: the inventory hands the answer's `code_wanted` on as it came,
	 * whatever the auto-update box says, and nothing where the answer has
	 * none; its own list names plugins and themes by the report's slug and
	 * version, the first of two that share a slug, never a must-use plugin.
	 * Falsify: hand it on after the auto-update box is asked.
	 */
	public function theInventoryHandsTheAnswersAsksOnWhateverTheAutoUpdateBoxSays(): bool
	{
		$heard = [];
		$GLOBALS['wp']['options'][Config::OPTION] = ['auto_update_vulnerable' => false] + $this->settings();
		$inventory = new TestCodeInventory;
		$inventory->installedPlugins = $this->inventory->installedPlugins + ['Paid-Builder/other.php' => ['Version' => '1.0']];
		$inventory->installedThemes = $this->inventory->installedThemes;
		$inventory->onCode(static function(mixed $wanted) use (&$heard): void
		{
			$heard[] = $wanted;
		});
		$inventory->codesafeAnswers((string)json_encode(['success' => true, 'code_wanted' => [$this->ask(self::ASK)]]));
		$inventory->codesafeAnswers((string)json_encode(['success' => true, 'auto_update_items' => []]));
		$inventory->codesafeAnswers('not json');
		$inventory->codesafeAnswers('');
		$installed = $inventory->installed();
		
		return $heard === [[$this->ask(self::ASK)]]
			&& array_keys($installed) === ['plugin|paid-builder', 'plugin|other', 'plugin|hello', 'theme|paid-theme']
			&& $installed['plugin|paid-builder'] === ['type' => 'plugin', 'key' => self::BUILDER, 'version' => '9.1']
			&& $installed['plugin|hello']['key'] === 'hello.php'
			&& $installed['theme|paid-theme'] === ['type' => 'theme', 'key' => 'paid-theme', 'version' => '3.2'];
	}
	
	/**
	 * RULE: the list names the plugin's code files, the shallowest first,
	 * then by name, each with the size and hash of its bytes; the terms'
	 * hits name listed files alone; every other file is counted by why, and
	 * neither its name, its hash nor a byte of it is in any post. A file
	 * kept out by its name or its folder is never opened.
	 * Falsify: any one of the rules left out (see the mutants).
	 */
	public function theListHoldsTheCodeFilesAndNothingTheRulesWithhold(): bool
	{
		$this->hear([$this->ask(self::ASK)]);
		$this->run();
		$list = $this->console->lists[self::ASK] ?? null;
		
		if($list === null)
		{
			return false;
		}
		
		$expected = [];
		
		foreach(self::LISTED as $path)
		{
			$bytes = (string)file_get_contents($this->builder($path));
			$expected[] = [$path, strlen($bytes), hash('sha256', $bytes)];
		}
		
		$opened = $this->opened('paid-builder');
		$mayOpen = array_merge(self::LISTED, self::READ);
		
		return $list['files'] === $expected
			&& CodeConsole::ordered($list['files'])
			&& $list['hits'] === ['hover_custom_background' => ['paid-builder.php'], 'vc_btn' => ['include/classes/vc-btn.php']]
			&& $list['skipped'] === ['not_code' => 4, 'dropped' => 6, 'too_large' => 1, 'sensitive' => 12, 'unreadable' => 0, 'over' => 0]
			&& $list['complete'] === true
			&& $list['parts'] === 1
			&& $this->leaked() === []
			&& array_values(array_filter($opened, static fn(string $path): bool => in_array($path, $mayOpen, true) === false)) === []
			&& count($opened) === count($mayOpen)
			&& $this->console->refused === [];
	}
	
	/**
	 * RULE: only the asked item's folder is read: no file of another plugin,
	 * of the plugins folder itself or of a theme. A plugin that is one file
	 * is that file alone; a theme is its own folder.
	 * Falsify: walk from the plugins folder for a plugin that is one file.
	 */
	public function onlyTheAskedItemsFolderIsRead(): bool
	{
		$this->hear([
			$this->ask(self::ASK),
			$this->ask('cccccccccccccc01', 'plugin', 'hello', '1.7.2', ['hello_dolly']),
			$this->ask('cccccccccccccc02', 'theme', 'paid-theme', '3.2', []),
		]);
		$this->run();
		$outside = array_filter($this->reads(), fn(string $path): bool => str_contains($path, '/plugins/other/')
			|| str_contains($path, '/plugins/stray.php')
			|| str_contains($path, '/themes/other-theme/'));
		$hello = $this->console->lists['cccccccccccccc01'] ?? ['files' => []];
		$theme = $this->console->lists['cccccccccccccc02'] ?? ['files' => []];
		
		return $outside === []
			&& array_column($hello['files'], 0) === ['hello.php']
			&& $hello['hits'] === ['hello_dolly' => ['hello.php']]
			&& $hello['complete'] === true
			&& array_column($theme['files'], 0) === ['functions.php', 'inc/setup.php']
			&& $theme['skipped']['not_code'] === 1
			&& count($this->reads()) === count(self::LISTED) + count(self::READ) + 3;
	}
	
	/**
	 * RULE: nothing is read and nothing is posted before the visitor has
	 * the response: not on the command line, not where PHP cannot let the
	 * visitor go, not where the release did not let them go, and never
	 * beside another request's step. The release is the first thing a
	 * working request does. Falsify: walk before the release; work on a
	 * request that could not release.
	 */
	public function nothingIsReadOrSentBeforeTheVisitorHasTheResponse(): bool
	{
		$this->hear([$this->ask(self::ASK)]);
		$kept = $this->state();
		$quiet = [];
		
		foreach(['onWeb' => false, 'canRelease' => false, 'lets' => false] as $seam => $value)
		{
			$code = $this->code();
			$code->$seam = $value;
			$code->work($this->now);
			$quiet[] = array_filter($code->events, static fn(string $event): bool => $event !== 'release') === []
				&& $this->state() === $kept
				&& isset($GLOBALS['wp']['options'][PluginCode::LOCK]) === false;
		}
		
		$held = $this->code();
		$GLOBALS['wp']['options'][PluginCode::LOCK] = $this->now;
		$held->work($this->now);
		$beside = $held->events === [] && $this->state() === $kept;
		unset($GLOBALS['wp']['options'][PluginCode::LOCK]);
		
		$working = $this->code();
		$working->work($this->now);
		
		return $quiet === [true, true, true]
			&& $beside
			&& ($working->events[0] ?? '') === 'release'
			&& count($working->events) > 1
			&& isset($GLOBALS['wp']['options'][PluginCode::LOCK]) === false;
	}
	
	/**
	 * RULE: a request with nothing due asks for one option and ends: it
	 * takes no lock, lets no visitor go, reads no list of plugins and
	 * writes nothing, with no ask at all, with only finished asks, and
	 * while a pause runs. Falsify: take the lock before asking whether
	 * anything is due.
	 */
	public function aRequestWithNothingDueDoesNothing(): bool
	{
		$idle = $this->code();
		$idle->work($this->now);
		$nothing = $idle->events === [] && ($GLOBALS['wp']['writes'] ?? []) === [] && $this->inventory->reads === 0;
		
		$this->hear([$this->ask(self::ASK)]);
		$this->run();
		$done = $this->state();
		$reads = $this->inventory->reads;
		$GLOBALS['wp']['writes'] = [];
		$after = $this->code();
		$after->work($this->now + 60);
		$finished = $after->events === [] && $GLOBALS['wp']['writes'] === [] && $this->state() === $done;
		
		$this->hear([$this->ask('dddddddddddddd01', 'theme', 'paid-theme', '3.2')]);
		$this->console->fail = [503];
		$this->tick($this->now);
		$this->tick($this->now);
		$paused = $this->state();
		$GLOBALS['wp']['writes'] = [];
		$waiting = $this->code();
		$waiting->work($this->now + 59);
		
		return $nothing
			&& $finished
			&& $this->inventory->reads > $reads
			&& ($paused['retry_at'] ?? 0) === $this->now + 60
			&& $waiting->events === []
			&& $GLOBALS['wp']['writes'] === []
			&& $this->state() === $paused;
	}
	
	/**
	 * RULE: the walk goes on where the request before left it, one request
	 * after another, and ends in the same list as a walk in one request;
	 * nothing is posted before the walk is over; a request makes one post at
	 * most. Falsify: start the folder in work from its first name again.
	 */
	public function theWalkGoesOnWhereTheRequestBeforeLeftIt(): bool
	{
		$this->hear([$this->ask(self::ASK)]);
		$this->run();
		$whole = $this->console->lists[self::ASK] ?? null;
		$reads = $this->reads();
		
		$this->prepare();
		$this->hear([$this->ask(self::ASK)]);
		$requests = [];
		
		for($request = 0; $request < 200 && $this->open(); $request++)
		{
			$requests[] = $this->tick($this->now, TestCodeSlow::class)->events;
		}
		
		$posting = array_keys(array_filter($requests, static fn(array $events): bool => in_array('post', $events, true)));
		$most = max(array_map(static fn(array $events): int => array_count_values($events)['post'] ?? 0, $requests));
		
		return $whole !== null
			&& ($this->console->lists[self::ASK] ?? null) === $whole
			&& count($requests) > 30
			&& $posting === [count($requests) - 1]
			&& $most === 1
			// every file was read once, as in the walk of one request
			&& count($this->reads()) === count($reads);
	}
	
	/**
	 * RULE: a link to a folder is neither followed nor listed, wherever it
	 * points, and counts as unreadable; so does the item's own folder where
	 * it is a link: one list without files that says it is not whole.
	 * Falsify: take a link for the folder it points to.
	 */
	public function aLinkToAFolderIsNeitherFollowedNorListed(): bool
	{
		if($this->link($this->tree . '/plugins/other', $this->builder('linked')) === false
			|| $this->link($this->tree . '/plugins/other', $this->tree . '/plugins/linked-plugin') === false)
		{
			throw new SkipException('this system makes no link to a folder');
		}
		
		$this->inventory->installedPlugins['linked-plugin/other.php'] = ['Version' => '2.0'];
		$this->hear([$this->ask(self::ASK), $this->ask('eeeeeeeeeeeeee01', 'plugin', 'linked-plugin', '2.0')]);
		$this->run();
		$list = $this->console->lists[self::ASK] ?? null;
		$linked = $this->console->lists['eeeeeeeeeeeeee01'] ?? null;
		
		return $list !== null
			&& array_column($list['files'], 0) === self::LISTED
			&& $list['skipped']['unreadable'] === 1
			&& $linked !== null
			&& $linked['files'] === []
			&& $linked['skipped']['unreadable'] === 1
			&& $linked['complete'] === false
			&& array_filter($this->reads(), static fn(string $path): bool => str_contains($path, '/other/') || str_contains($path, '/linked')) === [];
	}
	
	/**
	 * RULE: a link to a file is neither read nor listed, inside the folder
	 * or out of it, and a wanted path that became one is `gone`.
	 * Falsify: read a link whose target lies inside the folder.
	 */
	public function aLinkToAFileIsNeitherReadNorListed(): bool
	{
		$out = @symlink($this->tree . '/plugins/other/other.php', $this->builder('out.php'));
		$in = $out && @symlink($this->builder('paid-builder.php'), $this->builder('lib/in.php'));
		
		if($in === false)
		{
			throw new SkipException('this system makes no link to a file');
		}
		
		$this->console->want[self::ASK] = ['9.php'];
		$this->hear([$this->ask(self::ASK)]);
		$this->tick($this->now);
		$this->tick($this->now);
		$listed = $this->console->lists[self::ASK] ?? null;
		unlink($this->builder('9.php'));
		symlink($this->builder('10.php'), $this->builder('9.php'));
		$this->run();
		
		return $listed !== null
			&& array_column($listed['files'], 0) === self::LISTED
			&& $listed['skipped']['unreadable'] === 2
			&& ($this->console->withheld[self::ASK] ?? []) === [['path' => '9.php', 'why' => 'gone']]
			&& ($this->console->files[self::ASK] ?? []) === []
			&& array_filter($this->reads(), static fn(string $path): bool => str_contains($path, 'out.php') || str_contains($path, 'in.php')) === [];
	}
	
	/**
	 * RULE: what cannot be a path of a list is counted and left: a path
	 * past its bytes, a folder past the depth, and folders past the ones a
	 * walk keeps waiting, which make the list not whole.
	 * Falsify: queue every folder; list a path of any length.
	 */
	public function aPathNoListCanCarryIsCountedAndLeft(): bool
	{
		$this->put('plugins/paid-builder/a/a-name-past-the-bytes.php', '<?php // long');
		$this->put('plugins/paid-builder/a/b/c/d.php', '<?php // deep');
		$this->hear([$this->ask(self::ASK)]);
		$this->run(TestCodeShallow::class);
		$list = $this->console->lists[self::ASK] ?? null;
		$paths = array_column($list['files'] ?? [], 0);
		$long = array_filter($paths, static fn(string $path): bool => strlen($path) > 24);
		$deep = array_filter($paths, static fn(string $path): bool => substr_count($path, '/') > 2);
		$names = [
			PluginCode::named('vc-btn.php'),
			PluginCode::named('ü.php'),
			PluginCode::named(''),
			PluginCode::named('.'),
			PluginCode::named('..'),
			PluginCode::named('a/b'),
			PluginCode::named('a\\b'),
			PluginCode::named("a\nb"),
			PluginCode::named("a\x00b"),
			PluginCode::named("a\x7Fb"),
			PluginCode::named("\xFF.php"),
		];
		
		return $list !== null
			&& $paths !== []
			&& $long === []
			&& $deep === []
			&& $list['skipped']['over'] > 0
			&& $list['skipped']['unreadable'] > 0
			&& $list['complete'] === false
			&& $names === [true, true, false, false, false, false, false, false, false, false, false];
	}
	
	/**
	 * RULE: a list names at most LISTED files: a code file past them is
	 * counted, never opened, and the list says it is not whole; a term names
	 * at most HITS files; a walk past ENTRIES names stops.
	 * Falsify: list every file; read a file past the cap to count it.
	 */
	public function aListStopsAtItsCaps(): bool
	{
		$this->hear([$this->ask(self::ASK, terms: ['listed_file'])]);
		$this->run(TestCodeTight::class);
		$tight = $this->console->lists[self::ASK] ?? null;
		$opened = $this->opened('paid-builder');
		
		$this->prepare();
		$this->hear([$this->ask(self::ASK)]);
		$this->run(TestCodeNarrow::class);
		$narrow = $this->console->lists[self::ASK] ?? null;
		
		return $tight !== null
			&& array_column($tight['files'], 0) === ['10.php', '9.php', 'paid-builder.php']
			&& $tight['skipped']['over'] === count(self::LISTED) - 3 + count(self::READ)
			&& $tight['complete'] === false
			&& ($tight['hits']['listed_file'] ?? []) === ['10.php', '9.php']
			&& $opened === ['10.php', '9.php', 'paid-builder.php']
			&& $narrow !== null
			&& $narrow['complete'] === false
			&& count($narrow['files']) < count(self::LISTED);
	}
	
	/**
	 * RULE: the caps are the ones the format names, whatever an answer
	 * says. Falsify: raise one.
	 */
	public function theCapsAreTheFormats(): bool
	{
		$caps = [];
		
		foreach(['LISTED', 'FILE_BYTES', 'WANT_FILES', 'WANT_BYTES', 'POST_BYTES', 'PARTS', 'HITS', 'TERMS', 'PATH_BYTES',
			'ASKS_ANSWER', 'ASKS_DAY', 'FORGET', 'BUDGET_MS', 'ANSWER_BYTES', 'ASKS_KEPT'] as $name)
		{
			$caps[$name] = (new ReflectionClassConstant(PluginCode::class, $name))->getValue();
		}
		
		return $caps === [
			'LISTED' => 3000,
			'FILE_BYTES' => 1048576,
			'WANT_FILES' => 120,
			'WANT_BYTES' => 6291456,
			'POST_BYTES' => 262144,
			'PARTS' => 8,
			'HITS' => 50,
			'TERMS' => 12,
			'PATH_BYTES' => 512,
			'ASKS_ANSWER' => 3,
			'ASKS_DAY' => 6,
			'FORGET' => 604800,
			'BUDGET_MS' => 500,
			'ANSWER_BYTES' => 131072,
			'ASKS_KEPT' => 12,
		];
	}
	
	/**
	 * RULE: no post is larger than 256 KB: a list of 3000 files goes in
	 * parts, each within the limit, at most eight; what eight parts cannot
	 * hold is counted as over and the list is not whole; the hits name only
	 * files sent and fit the last part. A body past the limit is not sent at
	 * all, and its ask is finished.
	 * Falsify: send a list in one post; send a body of any size.
	 */
	public function noPostIsLargerThanTheLimit(): bool
	{
		$ask = ['type' => 'plugin', 'slug' => 'paid-builder', 'version' => '9.1'];
		$skipped = ['not_code' => 0, 'dropped' => 0, 'too_large' => 0, 'sensitive' => 0, 'unreadable' => 0, 'over' => 0];
		$sizes = [];
		$sums = [];
		
		foreach([60 => 3000, 500 => 3000, 500 . 'b' => 5000] as $length => $count)
		{
			$files = [];
			$hits = [];
			
			for($index = 0; $index < $count; $index++)
			{
				$path = str_pad('lib/' . $index . '-', (int)$length, 'x') . '.php';
				$files[] = [$path, 1000, hash('sha256', $path)];
				$hits['term_' . ($index % 12)]??= [];
				$hits['term_' . ($index % 12)] = array_slice([...$hits['term_' . ($index % 12)], $path], 0, 50);
			}
			
			// a hit in the last file, which a list cut to its parts does not name
			$hits['term_last'] = [$files[$count - 1][0]];
			
			$work = ['files' => $files, 'hits' => $hits, 'skipped' => $skipped, 'changed' => false];
			$posts = PluginCode::parts($work, $ask, self::ASK);
			$last = $posts[count($posts) - 1];
			$sent = array_merge(...array_column($posts, 'files'));
			$named = array_column($sent, 0);
			$strangers = 0;
			
			foreach((array)$last['hits'] as $paths)
			{
				$strangers+= count(array_filter($paths, static fn(string $path): bool => in_array($path, $named, true) === false));
				$strangers+= count($paths) > 50 ? 1 : 0;
			}
			
			$sizes[$length] = max(array_map(static fn(array $post): int => strlen((string)json_encode($post)), $posts));
			$sums[$length] = [
				count($posts) <= 8,
				count($sent) + $last['skipped']['over'] === $count,
				$last['complete'] === ($last['skipped']['over'] === 0),
				$strangers === 0,
				array_column($posts, 'part') === range(1, count($posts)),
				array_unique(array_column($posts, 'parts')) === [count($posts)],
				isset($posts[0]['complete']) === (count($posts) === 1),
			];
		}
		
		$this->hear([$this->ask(self::ASK)]);
		$code = $this->code();
		$big = $code->send(['v' => 1, 'pad' => str_repeat('x', 262144)]);
		$small = $code->send(['v' => 1, 'pad' => 'x']);
		
		return max($sizes) <= 262144
			&& $sums[60] === [true, true, true, true, true, true, true]
			&& $sums[500] === [true, true, true, true, true, true, true]
			&& $sums['500b'] === [true, true, true, true, true, true, true]
			&& $big === ['status' => -1, 'body' => '']
			&& $small['status'] === 400
			&& count($code->sent) === 1;
	}
	
	/**
	 * RULE: the list of a real walk goes in parts, one a request, in
	 * order, and the files in as many posts as they need, in the order
	 * asked; the console holds every wanted file byte for byte.
	 * Falsify: send every part in one request; begin the files again from
	 * the first after each post.
	 */
	public function aListGoesInPartsAndTheFilesAFewAPost(): bool
	{
		$this->console->want[self::ASK] = static fn(array $files): array => array_column($files, 0);
		$this->hear([$this->ask(self::ASK)]);
		$requests = [];
		
		for($request = 0; $request < 60 && $this->open(); $request++)
		{
			$requests[] = $this->tick($this->now, TestCodeSmallPosts::class)->events;
		}
		
		$list = $this->console->lists[self::ASK] ?? null;
		$kinds = array_column($this->console->posts, 'kind');
		$counted = array_count_values($kinds);
		$most = max(array_map(static fn(array $events): int => array_count_values($events)['post'] ?? 0, $requests));
		$sent = [];
		
		foreach($this->console->posts as $post)
		{
			foreach($post['kind'] === 'files' ? $post['files'] : [] as $file)
			{
				$sent[] = $file['path'];
			}
		}
		
		$bytes = [];
		
		foreach(self::LISTED as $path)
		{
			$bytes[$path] = (string)file_get_contents($this->builder($path));
		}
		
		$kept = $this->console->files[self::ASK] ?? [];
		ksort($bytes);
		ksort($kept);
		
		return $list !== null
			&& $list['parts'] === 3
			&& count($this->console->posts[0]['files'] ?? []) < count(self::LISTED)
			&& ($counted['list'] ?? 0) === 3
			&& ($counted['files'] ?? 0) > 2
			&& $most === 1
			&& max(array_map(strlen(...), $this->console->bodies)) <= 1536
			&& $sent === array_column($list['files'], 0)
			&& $kept === $bytes
			&& ($this->console->ended[self::ASK] ?? false) === true
			&& $this->console->refused === []
			&& $this->leaked() === [];
	}
	
	/**
	 * RULE: of the answer's `want` only paths of the list this site sent are
	 * taken, each once, at most 120 and at most 6 MiB by the list's sizes,
	 * whatever the answer holds: ten thousand paths, paths of no list,
	 * climbing and absolute paths, values that are no strings, no JSON.
	 * Falsify: take a path the list does not hold; take all that are named.
	 */
	public function ofWhatTheAnswerWantsOnlyTheListsOwnPathsAreTaken(): bool
	{
		$sent = [];
		
		for($index = 0; $index < 300; $index++)
		{
			$sent[] = ['lib/' . $index . '.php', 40000, hash('sha256', (string)$index)];
		}
		
		$all = array_column($sent, 0);
		$hostile = [];
		
		for($index = 0; $index < 10000; $index++)
		{
			$hostile[] = '../../../wp-config.php';
			$hostile[] = 'lib/' . ($index % 300) . '.php';
		}
		
		$many = PluginCode::wanted((string)json_encode(['want' => $all]), $sent);
		$flood = PluginCode::wanted((string)json_encode(['want' => $hostile]), $sent);
		$large = array_map(static fn(array $file): array => [$file[0], 1048576, $file[2]], $sent);
		$heavy = PluginCode::wanted((string)json_encode(['want' => $all]), $large);
		$odd = PluginCode::wanted((string)json_encode(['want' => [
			'/etc/passwd', '..', 'lib/../lib/1.php', 'LIB/1.php', 'lib/1.php ', ['lib/1.php'], 7, null, 'lib/1.php', 'lib/1.php', 'lib/2.php',
		]]), $sent);
		
		return count($many) === 120
			&& array_column($many, 0) === array_slice($all, 0, 120)
			&& count($flood) === 120
			&& count(array_unique(array_column($flood, 0))) === 120
			&& count($heavy) === 6
			&& array_sum(array_column($heavy, 1)) <= 6291456
			&& $odd === [$sent[1], $sent[2]]
			&& PluginCode::wanted('not json', $sent) === []
			&& PluginCode::wanted((string)json_encode(['want' => 'lib/1.php']), $sent) === []
			&& PluginCode::wanted((string)json_encode(['success' => true]), $sent) === [];
	}
	
	/**
	 * RULE: an answer that wants what the list did not name gets no file:
	 * a credential's file, another plugin's file by a climbing path, an
	 * absolute path. The ask ends without a files post.
	 * Falsify: send what the answer names.
	 */
	public function aWantedPathThatWasNotInTheListIsNeverSent(): bool
	{
		$this->console->want[self::ASK] = ['WP-Config.php', '../other/other.php', $this->builder('WP-Config.php'),
			'config/settings.php', 'lib/keys.php', '/etc/passwd', 'readme.txt', '.env'];
		$this->hear([$this->ask(self::ASK)]);
		$this->run();
		
		return isset($this->console->lists[self::ASK])
			&& array_column($this->console->posts, 'kind') === ['list']
			&& $this->open() === false
			&& isset($this->state()['asks'][self::ASK]['done'])
			&& $this->leaked() === [];
	}
	
	/**
	 * RULE: a wanted file is read from the item's own folder and sent only
	 * as the list named it. Whoever can write the options table names paths
	 * and hashes of their choosing and gets none of them: a climbing path, a
	 * credential's name, a file that is no code, a key's file, each with
	 * the right hash, are said as `gone` or `sensitive` and never opened
	 * (the key's file is opened, and stays).
	 * Falsify: trust the kept list; check the path only when the list is made.
	 */
	public function aPlantedWantGetsNoFile(): bool
	{
		$this->console->want[self::ASK] = ['9.php'];
		$this->hear([$this->ask(self::ASK)]);
		$this->tick($this->now);
		$this->tick($this->now);
		$planted = ['../other/other.php', 'WP-Config.php', 'readme.txt', 'config/settings.php', 'lib/keys.php', 'lib/./app.js',
			'assets/js/front.js', 'lib//app.js', "lib/app.js\x00", '9.php'];
		$want = [];
		
		foreach($planted as $path)
		{
			$bytes = (string)@file_get_contents($this->builder(str_replace("\x00", '', $path)));
			$want[] = [$path, strlen($bytes), hash('sha256', $bytes)];
		}
		
		$state = $this->state();
		$step = $state['work']['step'] ?? '';
		$GLOBALS['wp']['options'][PluginCode::OPTION]['work']['want'] = $want;
		$this->events = [];
		$this->run();
		$whys = array_column($this->console->withheld[self::ASK] ?? [], 'why', 'path');
		
		return $step === PluginCode::STEP_FILES
			&& array_keys($this->console->files[self::ASK] ?? []) === ['9.php']
			&& $whys === [
				'../other/other.php' => 'gone',
				'WP-Config.php' => 'sensitive',
				'readme.txt' => 'gone',
				'config/settings.php' => 'sensitive',
				'lib/keys.php' => 'sensitive',
				'lib/./app.js' => 'gone',
				'assets/js/front.js' => 'gone',
				'lib//app.js' => 'gone',
				"lib/app.js\x00" => 'gone',
			]
			&& $this->opened('paid-builder') === ['lib/keys.php', '9.php']
			&& $this->leaked() === [];
	}
	
	/**
	 * RULE: a file whose bytes changed since the list is `changed`, one
	 * that is gone `gone`, one that grew past 1 MiB `too_large`, one that
	 * now holds a private key `sensitive`: none of them is sent, with the
	 * old hash or a new one. A folder put in the item's place under its
	 * name sends none of its files either.
	 * Falsify: send a changed file with the hash of its new bytes.
	 */
	public function aFileThatChangedSinceTheListStays(): bool
	{
		$this->console->want[self::ASK] = ['10.php', '9.php', 'paid-builder.php', 'a/x.php', 'lib/app.js'];
		$this->hear([$this->ask(self::ASK)]);
		$this->tick($this->now);
		$this->tick($this->now);
		$this->put('plugins/paid-builder/10.php', '<?php // another line');
		unlink($this->builder('9.php'));
		$this->put('plugins/paid-builder/paid-builder.php', str_repeat('x', 1048577));
		$this->put('plugins/paid-builder/a/x.php', '<?php $key = "' . self::PEM . '";');
		$this->run();
		$first = $this->console;
		$kept = array_keys($first->files[self::ASK] ?? []);
		$whys = array_column($first->withheld[self::ASK] ?? [], 'why', 'path');
		
		// the folder renamed away and another put under its name, between the list and the files
		$this->prepare();
		$this->console->want[self::ASK] = ['paid-builder.php', '10.php'];
		$this->hear([$this->ask(self::ASK)]);
		$this->tick($this->now);
		$this->tick($this->now);
		rename($this->tree . '/plugins/paid-builder', $this->tree . '/plugins/moved');
		rename($this->tree . '/plugins/other', $this->tree . '/plugins/paid-builder');
		$this->run();
		$swapped = array_column($this->console->withheld[self::ASK] ?? [], 'why', 'path');
		
		return $kept === ['lib/app.js']
			&& $whys === ['10.php' => 'changed', '9.php' => 'gone', 'paid-builder.php' => 'too_large', 'a/x.php' => 'sensitive']
			&& ($first->ended[self::ASK] ?? false) === true
			&& $first->refused === []
			&& ($this->console->files[self::ASK] ?? []) === []
			&& $swapped === ['paid-builder.php' => 'changed', '10.php' => 'gone']
			&& $this->console->refused === [];
	}
	
	/**
	 * RULE: on a host without zlib a file's bytes go base64-encoded under
	 * `raw`, and the console still keeps them by their hash.
	 * Falsify: call gzencode() where PHP has none: the step throws and the
	 * ask ends without its files.
	 */
	public function withoutZlibTheBytesGoRaw(): bool
	{
		$this->console->want[self::ASK] = ['paid-builder.php'];
		$this->hear([$this->ask(self::ASK)]);
		$this->run(TestCode::class, zlib: false);
		$post = $this->console->posts[1] ?? [];
		$file = $post['files'][0] ?? [];
		$bytes = (string)file_get_contents($this->builder('paid-builder.php'));
		
		return isset($file['gz']) === false
			&& base64_decode((string)($file['raw'] ?? ''), true) === $bytes
			&& ($this->console->files[self::ASK] ?? []) === ['paid-builder.php' => $bytes]
			&& $post['last'] === true;
	}
	
	/**
	 * RULE: a post codesafe does not answer (nothing, 503, 429, 413, a
	 * redirect) is made again after the inventory's pauses, 1, 5 and 15
	 * minutes, the same part, and no request between works. Answered, the
	 * pause is gone. Falsify: move on after a post that was not taken; try
	 * again on the next request.
	 */
	public function aPostCodesafeDidNotAnswerIsMadeAgainAfterThePauses(): bool
	{
		$this->console->want[self::ASK] = ['9.php'];
		$this->console->fail = [0, 503, 429, 413, 302];
		$this->hear([$this->ask(self::ASK)]);
		$this->tick($this->now);
		$at = $this->now;
		$pauses = [];
		$early = [];
		
		foreach([60, 300, 900, 3600, 3600] as $pause)
		{
			$this->tick($at);
			$state = $this->state();
			$pauses[] = [$state['retries'] ?? 0, ($state['retry_at'] ?? 0) - $at, $state['work']['part'] ?? null];
			$posts = count($this->console->posts);
			$this->tick($at + $pause - 1);
			$early[] = count($this->console->posts) === $posts;
			$at+= $pause;
		}
		
		$this->tick($at);
		$taken = $this->state();
		$this->run(now: $at);
		
		return $pauses === [[1, 60, 0], [2, 300, 0], [3, 900, 0], [4, 3600, 0], [5, 3600, 0]]
			&& $early === [true, true, true, true, true]
			&& ($taken['retries'] ?? null) === 0
			&& ($taken['work']['step'] ?? '') === PluginCode::STEP_FILES
			&& count($this->console->posts) === 7
			&& array_keys($this->console->files[self::ASK] ?? []) === ['9.php'];
	}
	
	/**
	 * RULE: `not asked` (409), a refused body (400) and every other refusal
	 * forget the ask: nothing more is walked or posted for it, and the same
	 * ask named again starts nothing. Falsify: try a refused post again.
	 */
	public function aRefusalForgetsTheAsk(): bool
	{
		$forgot = [];
		
		foreach([409, 400, 401, 403, 404, 422] as $status)
		{
			$this->prepare();
			$this->console->want[self::ASK] = ['9.php'];
			$this->console->fail = [$status];
			$this->hear([$this->ask(self::ASK)]);
			$this->run();
			$this->hear([$this->ask(self::ASK)], $this->now + 3600);
			$this->run(now: $this->now + 7200);
			$forgot[$status] = count($this->console->posts) === 1 && isset($this->state()['asks'][self::ASK]['done']);
		}
		
		// the files' door refuses: the ask ends there too
		$this->prepare();
		$this->console->want[self::ASK] = ['9.php', '10.php'];
		$this->hear([$this->ask(self::ASK)]);
		$this->tick($this->now);
		$this->tick($this->now);
		$this->console->fail = [409];
		$this->run();
		
		return $forgot === [409 => true, 400 => true, 401 => true, 403 => true, 404 => true, 422 => true]
			&& count($this->console->posts) === 2
			&& $this->open() === false;
	}
	
	/**
	 * RULE: an ask is forgotten seven days after it was heard, whatever
	 * became of it: waiting, in its walk, paused, or finished; an ask named
	 * again within them keeps its first time. One heard ahead of the clock
	 * was planted and is forgotten at once.
	 * Falsify: count the days from the last time the ask was named.
	 */
	public function anAskIsForgottenAfterSevenDays(): bool
	{
		$this->hear([$this->ask(self::ASK)]);
		$this->tick($this->now, TestCodeSlow::class);
		$walking = ($this->state()['work']['step'] ?? '') === PluginCode::STEP_WALK;
		$this->hear([$this->ask(self::ASK)], $this->now + 86400);
		$first = ($this->state()['asks'][self::ASK]['heard'] ?? 0) === $this->now;
		$this->tick($this->now + 604799, TestCodeSlow::class);
		$still = isset($this->state()['asks'][self::ASK]);
		$posts = count($this->console->posts);
		$this->tick($this->now + 604800, TestCodeSlow::class);
		$gone = $this->state() === [];
		$this->run(TestCodeSlow::class, now: $this->now + 604801);
		
		$GLOBALS['wp']['options'][PluginCode::OPTION] = ['asks' => [self::ASK => ['type' => 'plugin', 'slug' => 'paid-builder',
			'version' => '9.1', 'terms' => [], 'heard' => $this->now + 3600]], 'starts' => [], 'work' => null, 'retries' => 0,
			'retry_at' => 0, 'died' => 0];
		$this->tick($this->now);
		
		return $walking
			&& $first
			&& $still
			&& $gone
			&& count($this->console->posts) === $posts
			&& $this->state() === [];
	}
	
	/**
	 * RULE: at most six asks are begun within a day, however many the
	 * answers name, and at most twelve are kept; the seventh waits for the
	 * day to pass. A start dated ahead of the clock does not count.
	 * Falsify: begin every ask heard.
	 */
	public function atMostSixAsksAreBegunWithinADay(): bool
	{
		$this->inventory->installedPlugins = [];
		
		for($index = 1; $index <= 14; $index++)
		{
			$this->put(sprintf('plugins/p%02d/p%02d.php', $index, $index), '<?php // ' . $index);
			$this->inventory->installedPlugins[sprintf('p%02d/p%02d.php', $index, $index)] = ['Version' => '1.0'];
		}
		
		for($answer = 0; $answer < 5; $answer++)
		{
			$asks = [];
			
			for($index = $answer * 3 + 1; $index <= $answer * 3 + 3 && $index <= 14; $index++)
			{
				$asks[] = $this->ask(sprintf('ffffffffffffff%02d', $index), 'plugin', sprintf('p%02d', $index), '1.0', []);
			}
			
			$this->hear($asks, $this->now + $answer);
		}
		
		$kept = count($this->state()['asks'] ?? []);
		$this->run(now: $this->now + 10);
		$firstDay = count($this->console->lists);
		$quiet = $this->code();
		$quiet->work($this->now + 86399);
		$this->run(now: $this->now + 86400 + 10);
		$secondDay = count($this->console->lists);
		
		// room among the asks kept, and six starts dated ahead of the clock
		$GLOBALS['wp']['options'][PluginCode::OPTION]['asks'] = array_slice($this->state()['asks'], 0, 3, true);
		$GLOBALS['wp']['options'][PluginCode::OPTION]['starts'] = array_map(fn(int $n): int => $this->now + 172800 + 3600 + $n, range(1, 6));
		$this->hear([$this->ask(self::DIGITS, 'plugin', 'p13', '1.0', [])], $this->now + 172800);
		$this->run(now: $this->now + 172800);
		
		return $kept === 12
			&& $firstDay === 6
			&& $quiet->events === []
			&& $secondDay === 12
			&& isset($this->console->lists[self::DIGITS]);
	}
	
	/**
	 * RULE: before a folder is read or a post is made the site's own list
	 * is asked again: an item updated or removed meanwhile ends its ask
	 * without a post, at any step. Falsify: ask the list only when the ask
	 * is heard.
	 */
	public function anItemThatChangedItsVersionEndsItsAsk(): bool
	{
		$ended = [];
		
		foreach([0, 1, 2] as $ticks)
		{
			$this->prepare();
			$this->console->want[self::ASK] = ['9.php'];
			$this->hear([$this->ask(self::ASK)]);
			
			for($tick = 0; $tick < $ticks; $tick++)
			{
				$this->tick($this->now);
			}
			
			$posts = count($this->console->posts);
			$this->inventory->installedPlugins[self::BUILDER] = ['Version' => '9.2'];
			$this->events = [];
			$this->run();
			$ended[] = count($this->console->posts) === $posts && $this->events === ['release'] && $this->open() === false;
		}
		
		$this->prepare();
		$this->hear([$this->ask(self::ASK)]);
		unset($this->inventory->installedPlugins[self::BUILDER]);
		$this->run();
		
		return $ended === [true, true, true]
			&& $this->console->posts === []
			&& $this->open() === false;
	}
	
	/**
	 * RULE: nothing thrown reaches WordPress: a site's list that does not
	 * read, a folder that is gone, a file that vanishes while the walk
	 * stands on it, a state that is not the option's shape. The ask ends or
	 * the list says it is not whole. Falsify: let a step's throw through.
	 */
	public function nothingThrownReachesWordPress(): bool
	{
		$this->hear([$this->ask(self::ASK)]);
		$this->inventory->broken = true;
		$broken = $this->tick($this->now);
		$this->hear([$this->ask('bbbbbbbbbbbbbbb1')]);
		$listBroken = $broken->events === ['release'] && $this->open() === false;
		$this->inventory->broken = false;
		
		$this->prepare();
		$this->hear([$this->ask(self::ASK)]);
		$this->remove($this->tree . '/plugins/paid-builder');
		$this->run();
		$folderGone = $this->console->lists[self::ASK] ?? null;
		
		$this->prepare();
		$this->hear([$this->ask(self::ASK)]);
		$vanishing = $this->code();
		$vanishing->meanwhile = function(string $full): void
		{
			if(str_contains($full, '9.php'))
			{
				unlink($full);
			}
		};
		$vanishing->work($this->now);
		$this->run();
		$vanished = $this->console->lists[self::ASK] ?? null;
		
		$shapes = [];
		
		foreach(['a word', ['asks' => 'none'], ['asks' => [self::ASK => 7]], ['work' => ['ask' => self::ASK]],
			['asks' => [self::ASK => ['type' => 'plugin', 'slug' => 'paid-builder', 'version' => '9.1', 'heard' => $this->now]],
				'work' => ['ask' => self::ASK, 'step' => 'walk']],
			['asks' => [self::ASK => ['type' => 'plugin', 'slug' => 'paid-builder', 'version' => '9.1', 'heard' => $this->now]],
				'work' => ['ask' => self::ASK, 'key' => self::BUILDER, 'single' => false, 'step' => 'files', 'want' => 'all']],
		] as $planted)
		{
			$this->prepare();
			$GLOBALS['wp']['options'][PluginCode::OPTION] = $planted;
			$this->run();
			$shapes[] = $this->open() === false && $this->leaked() === [];
		}
		
		return $listBroken
			&& $folderGone !== null
			&& $folderGone['files'] === []
			&& $folderGone['skipped']['unreadable'] === 1
			&& $folderGone['complete'] === false
			&& $vanished !== null
			&& in_array('9.php', array_column($vanished['files'], 0), true) === false
			&& $vanished['skipped']['unreadable'] === 1
			&& $vanished['complete'] === false
			&& $shapes === [true, true, true, true, true, true];
	}
	
	/**
	 * RULE: a step that ended three requests in a row without removing its
	 * lock is not tried a fourth time: its ask is finished. A lock taken
	 * over is a dead request's; a fresh one holds, one dated ahead of the
	 * clock was planted. Falsify: try the step again for seven days.
	 */
	public function aStepThatKeepsEndingItsRequestIsGivenUp(): bool
	{
		$lock = $this->code();
		$GLOBALS['wp']['options'][PluginCode::LOCK] = $this->now - 30;
		$fresh = $lock->take();
		$GLOBALS['wp']['options'][PluginCode::LOCK] = $this->now - 91;
		$old = $lock->take() && $lock->tookOver();
		$GLOBALS['wp']['options'][PluginCode::LOCK] = $this->now + 3600;
		$ahead = $lock->take() && $lock->tookOver();
		$again = $lock->take();
		unset($GLOBALS['wp']['options'][PluginCode::LOCK]);
		$free = $lock->take() && $lock->tookOver() === false;
		unset($GLOBALS['wp']['options'][PluginCode::LOCK]);
		
		$this->hear([$this->ask(self::ASK)]);
		$this->tick($this->now, TestCodeSlow::class);
		$died = [];
		
		foreach([1, 2, 3] as $death)
		{
			$GLOBALS['wp']['options'][PluginCode::LOCK] = $this->now - 91;
			$dying = $this->tick($this->now, TestCodeDying::class);
			$died[] = [$this->state()['died'] ?? null, $this->open(), in_array('step', $dying->events, true)];
		}
		
		$this->prepare();
		$this->hear([$this->ask(self::ASK)]);
		$this->tick($this->now, TestCodeSlow::class);
		$GLOBALS['wp']['options'][PluginCode::LOCK] = $this->now - 91;
		$this->tick($this->now, TestCodeSlow::class);
		$this->tick($this->now, TestCodeSlow::class);
		$reset = ($this->state()['died'] ?? null) === 0;
		
		return $fresh === false
			&& $old
			&& $ahead
			&& $again === false
			&& $free
			&& $died === [[1, true, true], [2, true, true], [0, false, false]]
			&& $reset;
	}
	
	/**
	 * RULE: an ask named again, in work or finished, starts nothing and
	 * keeps its record; while a request is in its step nothing is heard,
	 * so no state is written over. Falsify: begin a finished ask again.
	 */
	public function anAskNamedAgainStartsNothing(): bool
	{
		$this->hear([$this->ask(self::ASK)]);
		$this->run();
		$posts = count($this->console->posts);
		$done = $this->state();
		$this->hear([$this->ask(self::ASK), ['version' => '9.1', 'terms' => ['other_term']] + $this->ask(self::ASK)], $this->now + 600);
		$this->run(now: $this->now + 700);
		$same = $this->state() === $done && count($this->console->posts) === $posts;
		
		$held = time();
		$GLOBALS['wp']['options'][PluginCode::LOCK] = $held;
		$this->hear([$this->ask('bbbbbbbbbbbbbbb1', 'theme', 'paid-theme', '3.2')], $this->now + 800);
		$beside = $this->state() === $done && $GLOBALS['wp']['options'][PluginCode::LOCK] === $held;
		unset($GLOBALS['wp']['options'][PluginCode::LOCK]);
		$this->hear([$this->ask('bbbbbbbbbbbbbbb1', 'theme', 'paid-theme', '3.2')], $this->now + 800);
		$free = isset($this->state()['asks']['bbbbbbbbbbbbbbb1']);
		
		return $posts === 1 && $same && $beside && $free;
	}
	
	/**
	 * RULE: the post goes to codesafe's code door with the key under both
	 * names, follows no redirect, and reads no more of the answer than
	 * twice what 120 paths take. Falsify: follow a redirect.
	 */
	public function thePostGoesToTheCodeDoorWithTheKeyAndFollowsNoRedirect(): bool
	{
		$code = $this->code();
		$code->wire = true;
		$GLOBALS['wp']['post_status'] = 202;
		$GLOBALS['wp']['post_body'] = '{"success":true}';
		$answer = $code->send(['v' => 1]);
		[$url, $arguments] = $GLOBALS['wp']['posted'][0] ?? ['', []];
		$GLOBALS['wp']['post_status'] = 0;
		$none = $code->send(['v' => 1]);
		
		return $answer === ['status' => 202, 'body' => '{"success":true}']
			&& $none === ['status' => 0, 'body' => '']
			&& $url === 'https://codesafe.invalid/api/v1/ingest/code'
			&& $arguments['redirection'] === 0
			&& $arguments['limit_response_size'] === 131072
			&& $arguments['timeout'] === 5
			&& $arguments['headers']['X-Codesafe-Key'] === str_repeat('a', 64)
			&& $arguments['headers']['X-Console-Key'] === str_repeat('a', 64)
			&& $arguments['body'] === '{"v":1}';
	}
	
	/**
	 * RULE: the three rule sets are codesafe's own: the extensions of code,
	 * the patterns of what a request never runs, the names and folders of
	 * credentials, compared with the console's source when a checkout is at
	 * hand. One difference, by the format: the folders the console's
	 * CONFIG_DIRECTORIES names keep a repository's files back and none of a
	 * site's, so the plugin has no such list and withholds under none of
	 * its names. Falsify: drop `vendor` from the plugin's copy.
	 */
	public function theRulesAreTheConsolesOwn(): bool
	{
		$console = $this->consolePath() . '/project/libraries/Codesafe/';
		
		if(is_file($console . 'Github/CodeContext.php') === false)
		{
			throw new SkipException('no console checkout at ' . $console);
		}
		
		$plugin = dirname(__DIR__) . '/src/Code.php';
		$folders = self::constant($console . 'Github/CodeContext.php', 'CONFIG_DIRECTORIES');
		$folders = explode('|', str_replace("'", '', $folders));
		
		return self::constant($plugin, 'KEEP') === self::constant($console . 'Learn/Advisory.php', 'KEEP')
			&& self::constant($plugin, 'KEEP') !== ''
			&& self::constant($plugin, 'DROPS') === self::constant($console . 'Platforms/Wordpress/FixSource.php', 'DROPS')
			&& self::constant($plugin, 'DROPS') !== ''
			&& self::constant($plugin, 'SENSITIVE_NAME') === self::constant($console . 'Github/CodeContext.php', 'SENSITIVE_NAME')
			&& strlen(self::constant($plugin, 'SENSITIVE_NAME')) > 500
			&& self::constant($plugin, 'SENSITIVE_DIRECTORIES') === self::constant($console . 'Github/CodeContext.php', 'SENSITIVE_DIRECTORIES')
			&& self::constant($plugin, 'SETTINGS_DIRECTORY') === self::constant($console . 'Github/CodeContext.php', 'SETTINGS_DIRECTORY')
			&& self::constant($plugin, 'CONFIG_DIRECTORIES') === ''
			&& $folders === ['config', 'configs', 'conf']
			&& array_filter($folders, static fn(string $folder): bool => PluginCode::sensitive($folder . '/map.php')) === []
			&& array_filter($folders, static fn(string $folder): bool => PluginCode::sensitive('lib/' . $folder . '/map.php')) === [];
	}
	
	/**
	 * RULE: a folder called config, configs or conf is listed and sent as
	 * any other: a plugin keeps code there. Inside one, every other rule
	 * holds: a credential's name, a private key in the bytes, an extension
	 * that is no code, a dot folder and a folder of secrets are neither
	 * named, hashed nor sent, whatever the answer wants, and the ones kept
	 * out by name are never opened.
	 * Falsify: keep such a folder back; let one of the rules go inside it.
	 */
	public function aFolderOfConfigurationIsSentAndTheRulesHoldInsideIt(): bool
	{
		$inside = ['config/settings.php', 'config/keys.php', 'config/data.json', 'config/.cache/x.php', 'conf/secrets/api.php'];
		$this->console->want[self::ASK] = [...self::CONFIGURED, ...$inside];
		$this->hear([$this->ask(self::ASK)]);
		$this->run();
		$list = $this->console->lists[self::ASK] ?? ['files' => []];
		$sent = $this->console->files[self::ASK] ?? [];
		$expected = [];
		
		foreach(self::CONFIGURED as $path)
		{
			$expected[$path] = (string)file_get_contents($this->builder($path));
		}
		
		$opened = $this->opened('paid-builder');
		$unread = ['config/settings.php', 'config/data.json', 'config/.cache/x.php', 'conf/secrets/api.php'];
		
		return array_intersect(self::CONFIGURED, array_column($list['files'], 0)) === self::CONFIGURED
			&& array_intersect($inside, array_column($list['files'], 0)) === []
			&& $sent === $expected
			&& count($sent) === 3
			&& ($this->console->withheld[self::ASK] ?? []) === []
			&& array_intersect($unread, $opened) === []
			&& in_array('config/keys.php', $opened, true)
			&& $this->leaked() === []
			&& $this->console->refused === [];
	}
	
	/**
	 * RULE: what the rules say of a path, row by row: a credential's name
	 * in any case, a dot folder at any depth, the folders of secrets, what a
	 * request never runs, the extensions of code. A folder called config,
	 * configs or conf keeps nothing back by its name, and every other row
	 * holds inside it. Falsify: compare a name with its case.
	 */
	public function theRulesSayWhatStays(): bool
	{
		$sensitive = ['wp-config.php', 'WP-CONFIG.PHP', 'wp-config-sample.php', 'lib/Config.php', 'settings.php', 'Settings.Local.php',
			'.env', 'lib/.env.local', 'production.env', '.git/config', 'a/b/.svn/entries.php', '.htaccess', 'keys/server.KEY',
			'cert.pem', 'id_rsa', 'id_ed25519.pub', 'secrets/list.php', 'Credentials/api.php', 'CERTS/ca.php', 'api-tokens.json',
			'credentials.yml', 'auth.json', 'config.inc.php', 'settings/base.py', 'config/settings.php', 'config/wp-config.php',
			'config/config.php', 'conf/.env', 'configs/.git/x.php', 'config/secrets/a.php', 'lib/conf/Certs/a.php', 'config/server.key',
			'config/settings/base.py'];
		$plain = ['paid-builder.php', 'Config/Loader.php', 'lib/configuration-reader.php', 'config', 'settings/page.php',
			'my-settings.php', 'environment.php', 'tokens.php', 'secret-santa.php', 'include/classes/vc-btn.php', 'config/routes.php',
			'conf/app.php', 'lib/configs/x.php', 'config/conf/configs/map.php', 'config/base.py'];
		$dropped = ['assets/x.php', 'lib/Assets/x.js', 'build/index.js', 'DIST/app.js', 'vendor/autoload.php', 'a/node_modules/m/i.js',
			'languages/de.php', 'blocks/index.asset.php', 'js/app.min.js', 'css/app.MIN.css'];
		$kept = ['asset.php', 'lib/vendors.php', 'minify.js', 'distribution/x.php', 'builder/x.php'];
		$code = ['a.php', 'a.PHP', 'a.phtml', 'a.inc', 'a.js', 'a.mjs', 'a.twig', 'a.blade', 'lib/a.blade.php'];
		$other = ['a.css', 'a.json', 'a.txt', 'a.php5', 'a.php.bak', 'php', 'a', 'a.py', 'a.sh', 'a.xml', 'a.svg', 'a.html'];
		
		return array_filter($sensitive, static fn(string $path): bool => PluginCode::sensitive($path) === false) === []
			&& array_filter($plain, PluginCode::sensitive(...)) === []
			&& array_filter($dropped, static fn(string $path): bool => PluginCode::dropped($path) === false) === []
			&& array_filter($kept, PluginCode::dropped(...)) === []
			&& array_filter($code, static fn(string $path): bool => PluginCode::code($path) === false) === []
			&& array_filter($other, PluginCode::code(...)) === [];
	}
	
	/**
	 * RULE: a private key's first line anywhere in a file keeps the file
	 * on the site: after other text, with other line ends, of any kind of
	 * key, in any case. Falsify: look at a file's first bytes alone.
	 */
	public function aPrivateKeyAnywhereInAFileKeepsItHere(): bool
	{
		$keys = [
			self::PEM,
			"<?php\n\$k = '-----BEGIN PRIVATE KEY-----';",
			str_repeat("// padding\r\n", 5000) . '-----BEGIN EC PRIVATE KEY-----',
			'-----BEGIN OPENSSH PRIVATE KEY-----',
			'-----BEGIN ENCRYPTED PRIVATE KEY-----',
			'-----begin rsa private key-----',
			'-----BEGIN DSA PRIVATE KEY-----',
			"-----BEGIN PGP PRIVATE KEY BLOCK-----\n",
		];
		$plain = ['<?php // -----BEGIN PUBLIC KEY-----', '<?php // -----BEGIN CERTIFICATE-----', '<?php $privateKey = 1;',
			"-----BEGIN\nPRIVATE KEY-----"];
		$listed = [];
		
		foreach([...$keys, ...$plain] as $index => $bytes)
		{
			$this->put('plugins/keys/k' . $index . '.php', $bytes);
		}
		
		$this->put('plugins/keys/keys.php', '<?php // main');
		$this->inventory->installedPlugins['keys/keys.php'] = ['Version' => '1.0'];
		$this->hear([$this->ask(self::ASK, 'plugin', 'keys', '1.0', [])]);
		$this->run();
		$list = $this->console->lists[self::ASK] ?? null;
		
		foreach($list['files'] ?? [] as $file)
		{
			$listed[] = $file[0];
		}
		
		return $list !== null
			&& $listed === ['k10.php', 'k11.php', 'k8.php', 'k9.php', 'keys.php']
			&& $list['skipped']['sensitive'] === count($keys);
	}
	
	/**
	 * RULE: uninstalling removes the option and its lock; the plugin starts
	 * the work beside the inventory that hears the asks, only where the
	 * inventory is sent and the class's file is there; the settings page
	 * says in one line what may leave and how to keep it.
	 * Falsify: leave the option out of the list.
	 */
	public function thePluginStartsItAndUninstallRemovesIt(): bool
	{
		$plugin = (string)file_get_contents(dirname(__DIR__) . '/src/Plugin.php');
		$guard = strpos($plugin, "if(\$inventory !== null && class_exists(Code::class) && method_exists(\$inventory, 'onCode'))");
		$built = strpos($plugin, '$code = new Code($this->config, $inventory);');
		$heard = strpos($plugin, "\$inventory->onCode([\$code, 'hear']);");
		$started = strpos($plugin, '$code->register();');
		$off = $this->config();
		$off->constant = 'TESTS_CODE_FALSE';
		defined('TESTS_CODE_FALSE') || define('TESTS_CODE_FALSE', false);
		$idle = $this->code()->status();
		$this->hear([$this->ask(self::ASK)]);
		$this->tick($this->now, TestCodeSlow::class);
		$working = $this->code()->status();
		
		return in_array(PluginCode::OPTION, Lifecycle::OPTIONS, true)
			&& in_array(PluginCode::LOCK, Lifecycle::OPTIONS, true)
			&& $guard !== false
			&& $built !== false
			&& $heard !== false
			&& $started !== false
			&& $guard < $built
			&& $built < $heard
			&& $heard < $started
			&& $started - $guard < 260
			&& str_contains($this->code(TestCode::class, $off)->status(), 'no code file leaves this site')
			&& str_contains($idle, 'nothing asked for')
			&& str_contains($idle, 'CODESAFE_CODE')
			&& str_contains($working, 'paid-builder 9.1');
	}
	
	/** one entry of `code_wanted` */
	protected function ask(
		string $id,
		string $type = 'plugin',
		string $slug = 'paid-builder',
		string $version = '9.1',
		array $terms = ['hover_custom_background', 'vc_btn', 'nothing_here'],
	): array
	{
		return ['ask' => $id, 'type' => $type, 'slug' => $slug, 'version' => $version, 'terms' => $terms];
	}
	
	/** the asks as codesafe's answer to the inventory names them, opened at the console */
	protected function hear(
		array $asks,
		?int $now = null,
	): void
	{
		foreach($asks as $ask)
		{
			if(is_string($ask['ask'] ?? null))
			{
				$this->console->asks[$ask['ask']]??= [
					'type' => $ask['type'] ?? '',
					'slug' => $ask['slug'] ?? '',
					'version' => $ask['version'] ?? '',
				];
			}
		}
		
		$this->code()->hear($asks, $now ?? $this->now);
	}
	
	/** one request's shutdown, on a Code of its own as every request has */
	protected function tick(
		int $now,
		string $class = TestCode::class,
		bool $zlib = true,
	): TestCode
	{
		$code = $this->code($class);
		$code->hasZlib = $zlib;
		$code->work($now);
		$this->events = [...$this->events, ...$code->events];
		
		return $code;
	}
	
	/** requests until no ask is open, 300 at most */
	protected function run(
		string $class = TestCode::class,
		?int $now = null,
		bool $zlib = true,
	): void
	{
		for($request = 0; $request < 300 && $this->open(); $request++)
		{
			$this->tick($now ?? $this->now, $class, $zlib);
		}
	}
	
	/** whether an ask is in work or waits */
	protected function open(): bool
	{
		$state = $this->state();
		
		if(($state['work'] ?? null) !== null)
		{
			return true;
		}
		
		foreach((array)($state['asks'] ?? []) as $ask)
		{
			if(isset($ask['done']) === false)
			{
				return true;
			}
		}
		
		return false;
	}
	
	protected function state(): array
	{
		$state = $GLOBALS['wp']['options'][PluginCode::OPTION] ?? [];
		
		return is_array($state) ? $state : ['planted' => $state];
	}
	
	/** a Code over the site on disk, connected, with this test's console and list */
	protected function code(
		string $class = TestCode::class,
		?Config $config = null,
	): TestCode
	{
		$code = new $class($config ?? $this->config(), $this->inventory);
		$code->plugins = $this->tree . '/plugins';
		$code->themes = $this->tree . '/themes';
		$code->console = $this->console;
		
		return $code;
	}
	
	/** @return array<string, mixed> */
	protected function settings(): array
	{
		return ['enabled' => true, 'url' => 'https://codesafe.invalid', 'api_key' => str_repeat('a', 64)];
	}
	
	protected function config(
		array $settings = [],
	): TestCodeConfig
	{
		$GLOBALS['wp']['options'][Config::OPTION] = $settings + $this->settings();
		
		return new TestCodeConfig;
	}
	
	/** the files a request opened, as paths on disk */
	protected function reads(): array
	{
		$reads = array_filter($this->events, static fn(string $event): bool => str_starts_with($event, 'read '));
		
		return array_values(array_map(static fn(string $event): string => substr($event, 5), $reads));
	}
	
	/** the files opened under one plugin's folder, relative to it, in order */
	protected function opened(
		string $folder,
	): array
	{
		$root = str_replace('\\', '/', (string)realpath($this->tree)) . '/plugins/' . $folder . '/';
		$inside = array_filter($this->reads(), static fn(string $path): bool => str_starts_with($path, $root));
		
		return array_values(array_map(static fn(string $path): string => substr($path, strlen($root)), $inside));
	}
	
	/**
	 * What no post may hold of the fixture plugin's withheld files: a path,
	 * a hash of the bytes, or the mark each one carries in its bytes
	 *
	 * @return list<string>
	 */
	protected function leaked(): array
	{
		$leaked = [];
		$all = implode("\n", $this->console->bodies);
		$unpacked = '';
		
		foreach($this->console->posts as $post)
		{
			foreach(($post['kind'] ?? '') === 'files' ? (array)($post['files'] ?? []) : [] as $file)
			{
				$unpacked.= isset($file['gz']) ? (string)@gzdecode((string)base64_decode((string)$file['gz'])) : '';
				$unpacked.= isset($file['raw']) ? (string)base64_decode((string)$file['raw']) : '';
			}
		}
		
		foreach(array_keys(self::WITHHELD) as $path)
		{
			$file = $this->tree . '/plugins/paid-builder/' . $path;
			$bytes = is_file($file) ? (string)file_get_contents($file) : '';
			$named = str_contains($all, '"' . $path . '"') && str_contains($all, '"why"') === false;
			
			if($named || str_contains($all, hash('sha256', $bytes)) || str_contains($all . $unpacked, 'MARK-' . hash('crc32b', $path)))
			{
				$leaked[] = $path;
			}
		}
		
		foreach(['other/other.php', 'stray.php'] as $path)
		{
			if(str_contains($all . $unpacked, 'MARK-' . hash('crc32b', $path)))
			{
				$leaked[] = $path;
			}
		}
		
		return $leaked;
	}
	
	/**
	 * The site on disk: the plugin paid-builder 9.1 with one of each kind
	 * of file (LISTED, WITHHELD), another plugin, a plugin that is one file,
	 * a stray file in the plugins folder, and two themes. Every withheld
	 * file, and every file outside paid-builder, carries a mark of its own
	 */
	protected function site(): void
	{
		$this->finalize();
		$this->tree = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-code-' . uniqid();
		$builder = 'plugins/paid-builder/';
		
		foreach(self::LISTED as $path)
		{
			$this->put($builder . $path, '<?php // listed_file ' . $path);
		}
		
		$this->put($builder . 'paid-builder.php', "<?php\n/* Version: 9.1 */\nfunction Hover_Custom_Background() {} // listed_file\n");
		$this->put($builder . 'include/classes/vc-btn.php', "<?php // the VC_BTN shortcode\n");
		
		foreach(self::WITHHELD as $path => $why)
		{
			$this->put($builder . $path, '<?php // hover_custom_background MARK-' . hash('crc32b', $path));
		}
		
		$this->put($builder . 'lib/keys.php', '<?php // MARK-' . hash('crc32b', 'lib/keys.php') . "\n\$key = '" . self::PEM . "';");
		$this->put($builder . 'config/keys.php', '<?php // MARK-' . hash('crc32b', 'config/keys.php') . "\n\$key = '" . self::PEM . "';");
		$this->put($builder . 'include/Big.php', '<?php // MARK-' . hash('crc32b', 'include/Big.php') . str_repeat("\n// pad", 150000));
		
		foreach(['other/other.php', 'stray.php'] as $path)
		{
			$this->put('plugins/' . $path, '<?php // hover_custom_background MARK-' . hash('crc32b', $path));
		}
		
		$this->put('plugins/other/paid-builder.php', '<?php // another plugin under the same file name');
		$this->put('plugins/hello.php', "<?php\n/* Version: 1.7.2 */\nfunction hello_dolly() {}\n");
		$this->put('themes/paid-theme/functions.php', '<?php // theme');
		$this->put('themes/paid-theme/inc/setup.php', '<?php // setup');
		$this->put('themes/paid-theme/style.css', '/* Version: 3.2 */');
		$this->put('themes/other-theme/functions.php', '<?php // MARK-other-theme');
		
		$this->inventory = new TestCodeInventory;
		$this->inventory->installedPlugins = [
			self::BUILDER => ['Name' => 'Paid Builder', 'Version' => '9.1'],
			'other/other.php' => ['Name' => 'Other', 'Version' => '2.0'],
			'hello.php' => ['Name' => 'Hello Dolly', 'Version' => '1.7.2'],
		];
		$this->inventory->installedThemes = [
			'paid-theme' => ['Name' => 'Paid Theme', 'Version' => '3.2'],
		];
	}
	
	/** a file of the fixture plugin, as a path on disk */
	protected function builder(
		string $path,
	): string
	{
		return $this->tree . '/plugins/paid-builder/' . $path;
	}
	
	protected function put(
		string $relative,
		string $bytes,
	): void
	{
		$path = $this->tree . '/' . $relative;
		
		if(is_dir(dirname($path)) === false)
		{
			mkdir(dirname($path), 0700, true);
		}
		
		file_put_contents($path, $bytes);
	}
	
	/** a link at $link to $target: a symbolic link, or on Windows a junction to a folder; whether it was made */
	protected function link(
		string $target,
		string $link,
	): bool
	{
		if(@symlink($target, $link))
		{
			return true;
		}
		
		if(DIRECTORY_SEPARATOR !== '\\' || is_dir($target) === false)
		{
			return false;
		}
		
		$from = str_replace('/', '\\', $link);
		$to = str_replace('/', '\\', $target);
		ob_start();
		exec('cmd /c mklink /J "' . $from . '" "' . $to . '" 2>&1', $output, $status);
		ob_get_clean();
		
		return $status === 0;
	}
	
	/** a file, a link, or a folder with everything in it; a link's target stays */
	protected function remove(
		string $path,
	): void
	{
		clearstatcache();
		
		// a link or a junction goes as a name, its target stays: rmdir() takes one, and leaves a folder with files
		if(@rmdir($path) || is_link($path) || is_dir($path) === false)
		{
			@unlink($path);
			
			return;
		}
		
		foreach(scandir($path) ?: [] as $name)
		{
			if($name !== '.' && $name !== '..')
			{
				$this->remove($path . DIRECTORY_SEPARATOR . $name);
			}
		}
		
		// Windows may still hold a file just deleted: the folder is asked again for a moment, and left where it stays
		for($try = 0; $try < 25 && @rmdir($path) === false; $try++)
		{
			usleep(20000);
		}
	}
	
	/** OVOS_CONSOLE_PATH, or ../codesafe or ../console beside this repository */
	protected function consolePath(): string
	{
		$given = getenv('OVOS_CONSOLE_PATH');
		
		if(is_string($given) && $given !== '')
		{
			return $given;
		}
		
		$beside = dirname(__DIR__, 2);
		
		return is_dir($beside . '/codesafe') ? $beside . '/codesafe' : $beside . '/console';
	}
	
	/**
	 * The string literals of one class constant's value in a PHP source,
	 * joined: what the constant holds, whatever its comments and layout
	 */
	protected static function constant(
		string $file,
		string $name,
	): string
	{
		$source = (string)file_get_contents($file);
		
		if(preg_match('~\bconst\s+(?:array\s+|string\s+)?' . $name . '\s*=(.*?);\s*\n~s', $source, $match) !== 1)
		{
			return '';
		}
		
		$literals = [];
		
		foreach(token_get_all('<?php ' . $match[1]) as $token)
		{
			if(is_array($token) && $token[0] === T_CONSTANT_ENCAPSED_STRING)
			{
				$literals[] = $token[1];
			}
		}
		
		return implode('|', $literals);
	}
}

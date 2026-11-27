<?php
declare(strict_types=1);

namespace Tests;

use APCUIterator;
use Ovos\Codesafe\Config;
use Ovos\Codesafe\Rollup;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Consent;
use Ovos\Codesafe\Shield\Facts;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Verdict;
use Ovos\Codesafe\Shield\Wordpress;
use Ovos\Test;
use Ovos\Test\Internal;
use Ovos\Test\Exception\SkipException;
use ReflectionClass;

use function apcu_delete;
use function array_diff;
use function array_splice;
use function basename;
use function chmod;
use function class_exists;
use function clearstatcache;
use function copy;
use function count;
use function dirname;
use function escapeshellarg;
use function exec;
use function explode;
use function fclose;
use function file_get_contents;
use function file_put_contents;
use function function_exists;
use function get_option;
use function getenv;
use function implode;
use function is_dir;
use function is_file;
use function is_resource;
use function is_string;
use function is_writable;
use function json_decode;
use function json_encode;
use function md5;
use function mkdir;
use function preg_quote;
use function proc_close;
use function proc_open;
use function realpath;
use function rmdir;
use function rtrim;
use function scandir;
use function sha1_file;
use function str_contains;
use function str_replace;
use function stream_get_contents;
use function strpos;
use function substr;
use function sys_get_temp_dir;
use function time;
use function uniqid;
use function unlink;
use function wp_shim_reset;

use const BASE_DIR;
use const DIRECTORY_SEPARATOR;
use const PHP_BINARY;
use const PHP_OS_FAMILY;

if(class_exists(Kernel::class, false) === false)
{
	require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel.php';
}
// right after the kernel and by path: autoloaded first, the module would not find the kernel's Platform
if(class_exists(Wordpress::class, false) === false)
{
	require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Wordpress.php';
}
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';

/**
 * The Shield kernel the plugin vendors, its core and WordPress's module: that
 * each is the console's file byte for byte, that they are the copies under
 * test, that the adapter and the prepend layer both read the module, and a
 * smoke judge over a fake ruleset in a temp-dir store.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class Shield extends Test
{
	protected const string KERNEL = __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel.php';
	
	protected const string MODULE = __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Wordpress.php';
	
	protected const string PREPEND = __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php';
	
	/** the harness kernel's API key: its store is sealed under Kernel::sealKey() of it */
	protected const string KEY = 'harness-key';
	
	protected string $path;
	
	protected Kernel $kernel;
	
	protected array $reports;
	
	protected int $pulls;
	
	#[Internal]
	public function prepare(): void
	{
		$this->path = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-harness-' . uniqid() . '.json';
		$store = new Store($this->path, '');
		$rules = [
			['id' => 2, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'ua', 'op' => 'prefix', 'value' => 'python-requests', 'ci' => true, 'mode' => 'proven', 'expires_at' => null],
			['id' => 1, 'origin' => 'finding', 'finding' => 'f', 'cve' => 'CVE-2099-0001', 'field' => 'uri', 'op' => 'regex', 'value' => '[?&]include=[^&]*\.\./', 'ci' => true, 'mode' => 'observe', 'expires_at' => null],
		];
		$store->write(Ruleset::fromPayload([
			'contract' => 1,
			'dialect' => 're2-2026',
			'project' => 'harness',
			'rules' => $rules,
		], time())->toRecord(Kernel::sealKey(self::KEY)));
		
		$this->reports = [];
		$this->pulls = 0;
		$this->kernel = new Kernel('https://console.invalid', self::KEY, $store,
			function(): array
			{
				$this->pulls++;
				
				return ['status' => 304, 'headers' => [], 'body' => ''];
			},
			function(
				string $kind,
				string $message,
				array $extra,
			): void
			{
				$this->reports[] = [$kind, $message, $extra];
			});
	}
	
	#[Internal]
	public function finalize(): void
	{
		if(is_file($this->path))
		{
			unlink($this->path);
		}
	}
	
	/**
	 * php-library carries the same names — if its copy were the one loaded,
	 * every claim below would test the wrong file
	 */
	public function kernelUnderTestIsThePluginsCopy(): bool
	{
		return realpath((new ReflectionClass(Kernel::class))->getFileName()) === realpath(self::KERNEL)
			&& realpath((new ReflectionClass(Wordpress::class))->getFileName()) === realpath(self::MODULE);
	}
	
	/**
	 * Both copies of each file are synced from the console's client-php/Shield.php
	 * and client-php/Shield/Wordpress.php; the console's own suite holds
	 * php-library's copies to the sources, so equal here is equal to the source
	 */
	public function kernelIsPhpLibrarysCopyByteForByte(): bool
	{
		$library = BASE_DIR . 'vendor/ovos/php-library/src/Codesafe/Shield/';
		if(is_file($library . 'Kernel.php') === false)
		{
			throw new SkipException('no php-library checkout at ' . $library);
		}
		
		return sha1_file($library . 'Kernel.php') === sha1_file(self::KERNEL) && sha1_file($library . 'Wordpress.php') === sha1_file(self::MODULE);
	}
	
	/**
	 * Against the source itself, when a console checkout is at hand
	 * (OVOS_CONSOLE_PATH, or ../codesafe or ../console beside this repository)
	 */
	public function kernelIsConsolesClientPhpShieldByteForByte(): bool
	{
		$source = $this->consolePath() . '/client-php/Shield.php';
		if(is_file($source) === false)
		{
			throw new SkipException('no console checkout at ' . $source);
		}
		
		return sha1_file($source) === sha1_file(self::KERNEL) && sha1_file($this->consolePath() . '/client-php/Shield/Wordpress.php') === sha1_file(self::MODULE);
	}
	
	public function provenRuleUnderEnforceBlocksAndReportsShieldBlock(): bool
	{
		return $this->kernel->handle($this->bot(), new Consent(true, true, false))->outcome === Verdict::BLOCK
			&& ($this->reports[0][0] ?? '') === Verdict::KIND_BLOCK;
	}
	
	public function sameRuleWithoutEnforceObserves(): bool
	{
		return $this->kernel->handle($this->bot(), new Consent(true, false, false))->outcome === Verdict::OBSERVE
			&& ($this->reports[0][0] ?? '') === Verdict::KIND_OBSERVE;
	}
	
	/**
	 * Greedy [^&]* runs to the LAST ../ before the class stops — the fragment
	 * is what a person would want to see
	 */
	public function observeRuleMatchesTheDecodedQueryAndReportsTheFragment(): bool
	{
		$probe = Facts::fromServer([
			'REQUEST_METHOD' => 'GET',
			'REQUEST_URI' => '/wp-admin/admin-ajax.php?action=x&include=%2e%2e/%2e%2e/etc/passwd',
			'HTTP_USER_AGENT' => 'Mozilla/5.0',
			'REMOTE_ADDR' => '203.0.113.9',
		]);
		
		return $this->kernel->handle($probe, new Consent(true, true, false))->outcome === Verdict::OBSERVE
			&& ($this->reports[0][2]['matched'] ?? '') === '&include=../../';
	}
	
	/**
	 * RULE: the adapter hands the kernel the parsed bags a virtual patch reads
	 * — the query, the form, the cookies, the uploads' names, WordPress's module with the REST prefix — and WordPress's
	 * two answers only where WordPress gives them: outside it can() and
	 * nonceValid() say nothing, and the rule only observes. Falsify: build
	 * the facts without the bags — every vpatch condition on a parameter
	 * reads nothing and no vpatch ever holds on a WordPress site.
	 */
	public function theAdapterHandsTheKernelTheBagsAndWordPressAnswers(): bool
	{
		$server = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-admin/admin-ajax.php?page=1',
			'CONTENT_TYPE' => 'application/x-www-form-urlencoded', 'HTTP_X_REQUESTED_WITH' => 'XMLHttpRequest'];
		$caller = Adapter::caller($server, ['page' => '1'], ['action' => 'fx_settings'], false, false);
		$facts = Adapter::facts($server, ['page' => '1'], ['action' => 'fx_settings'], ['fx_session' => 'abc'],
			['fx_upload' => ['name' => 'notes.txt', 'tmp_name' => '/tmp/x']], $caller, '203.0.113.9', 'api');
		
		return $facts->query === ['page' => '1'] && $facts->form === ['action' => 'fx_settings'] && $facts->cookies === ['fx_session' => 'abc']
			&& $facts->files === ['fx_upload' => 'notes.txt'] && $facts->headers['x-requested-with'] === 'XMLHttpRequest'
			&& count($facts->platforms) === 1 && $facts->platforms[0] instanceof Wordpress && Wordpress::restPrefix($facts) === 'api'
			&& (function_exists('current_user_can') || $facts->can('manage_options') === null)
			&& (function_exists('wp_verify_nonce') || $facts->nonceValid('fx_save', 'abc123') === null);
	}
	
	/**
	 * RULE: a batch item's header reaches the kernel as WordPress hands it to
	 * the item's handler (WP_REST_Request::set_headers(), get_header()): its
	 * values joined with `,`, each a scalar as PHP writes it and anything
	 * else empty, under its name lower-cased with `_` read as `-`, so a later
	 * name that is the same one takes the earlier one's place. Falsify: read
	 * the first value alone, join with anything but `,`, keep `_` apart from
	 * `-`, or let the first of two such names win.
	 */
	public function aBatchItemsHeaderIsReadAsWordPressJoinsIt(): bool
	{
		$server = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-json/batch/v1', 'CONTENT_TYPE' => 'application/json'];
		$facts = Adapter::facts($server, [], [], [], [], Adapter::caller($server, [], [], false, true), '203.0.113.9', 'wp-json');
		$item = Wordpress::subRequest($facts, 'POST', '/fx/v1/save', [], [
			'X_Foo' => ['a', 'evil', 3, true, null, ['nested']],
			'Content-Type' => 'application/json',
			'x-bar' => 'first',
			'X_BAR' => ['second'],
		]);
		
		return $item?->headers === ['x-foo' => 'a,evil,3,1,,', 'content-type' => 'application/json', 'x-bar' => 'second'];
	}
	
	/**
	 * RULE: the kernel the adapter builds for itself — the one that pulls —
	 * reads WordPress's module: its pull names the module to the door, with
	 * the word for the XML-RPC targets the module reads beyond its first
	 * release (`wordpress-xmlrpc`), and keeps a `rest` rule and a
	 * `shortcode:` rule, and the adapter refuses
	 * the exploit of each, the route under the site's own REST prefix.
	 * Falsify: build kernel() without Prepend::platforms() — the core leaves
	 * both rules out at the pull, and both exploits pass every WordPress site.
	 */
	public function theAdaptersOwnKernelReadsWordPresssModule(): bool
	{
		wp_shim_reset();
		// a home of its own: the kernel's APCu keys are this test's alone
		$GLOBALS['wp']['options']['home'] = 'https://shield-module-' . uniqid() . '.test';
		// the door's answer to the pull, through the adapter's own transport
		$GLOBALS['wp']['api'] = ['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => $this->moduleRules()];
		$config = new class extends Config
		{
			public function __construct()
			{
			}
			
			public function enabled(): bool
			{
				return true;
			}
			
			public function url(): string
			{
				return 'https://codesafe.invalid';
			}
			
			public function apiKey(): string
			{
				return 'harness-key';
			}
			
			public function shieldDetect(): bool
			{
				return true;
			}
			
			public function shieldEnforce(): bool
			{
				return true;
			}
			
			public function shieldKill(): bool
			{
				return false;
			}
		};
		// no kernel handed in: kernel() builds the site's own
		$adapter = new Adapter($config, new Sender(new Config));
		try
		{
			$pulled = $adapter->kernel()->pull($adapter->consent(), force: true);
			$named = $GLOBALS['wp']['got'][0][1]['headers'][Kernel::HEADER_PLATFORMS] ?? '';
			$kept = count($adapter->kernel()->ruleset()->rules ?? []);
			$anonymous = ['authed' => false, 'user' => '', 'can' => null, 'nonce' => null, 'known' => true];
			[$route, $shortcode] = $this->moduleExploits('api');
			$routed = $adapter->judgeRequest([$route[0], [], $route[1], [], []], $anonymous, '203.0.113.9', 'api');
			$coded = $adapter->judgeRequest([$shortcode[0], [], $shortcode[1], [], []], $anonymous, '203.0.113.9', 'api');
		}
		finally
		{
			apcu_delete(new APCUIterator('~^' . preg_quote($adapter->prefix(), '~') . '~'));
			wp_shim_reset();
		}
		
		return $pulled === Kernel::PULL_FRESH && $named === 'core,wordpress,wordpress-xmlrpc' && $kept === 2
			&& $routed?->isBlock() === true && $routed->rule['id'] === 31
			&& $coded?->isBlock() === true && $coded->rule['id'] === 32;
	}
	
	/**
	 * RULE: the install's APCu prefix, which the early layers read from the
	 * consent, is the site's home URL as stored with the install's directory:
	 * a site whose wp-config builds WP_HOME from the request's host answers
	 * one prefix on every host name it serves, so no request rewrites the
	 * consent for its host; two sites keep two prefixes, and so do two
	 * installs whose databases store one home URL (a copy). Falsify: read the
	 * home URL as get_option() filters it — every host name draws its own
	 * prefix and the consent is rewritten whenever the next request comes in
	 * under the other one; or leave the directory out — a copy of a site
	 * beside it on one APCu pool shares its counters and cached ruleset.
	 */
	public function thePrefixIsTheStoredHomeWhateverTheHost(): bool
	{
		wp_shim_reset();
		$GLOBALS['wp']['options']['home'] = 'http://localhost:18701';
		$host = 'localhost:18701';
		// WP_HOME built from HTTP_HOST, as _config_wp_home() hands it over
		$GLOBALS['wp']['filters']['option_home'][] = static function(mixed $value) use (&$host): string
		{
			return 'http://' . $host;
		};
		try
		{
			$first = Adapter::prefixOf('/srv/site/');
			$host = 'localhost:18702';
			$second = Adapter::prefixOf('/srv/site/');
			$served = get_option('home');
			$copy = Adapter::prefixOf('/srv/copy/');
			$GLOBALS['wp']['options']['home'] = 'http://other.test';
			$other = Adapter::prefixOf('/srv/site/');
		}
		finally
		{
			wp_shim_reset();
		}
		
		return $served === 'http://localhost:18702' && $first === $second && $first !== $other && $first !== $copy
			&& $first === 'ovos:codesafe:shield:' . substr(md5('http://localhost:18701|/srv/site/'), 0, 8) . ':';
	}
	
	/**
	 * RULE: a page drains the reports queued before WordPress all at once
	 * where PHP can release the visitor before the posts (php-fpm, LiteSpeed),
	 * and one batch's worth where the visitor waits for them (mod_php, CGI),
	 * the rest left for the next page. Falsify: drain everything where the
	 * visitor waits — the page that drains a hundred reports waits for the
	 * posts of all of them.
	 */
	public function aPageDrainsWhatItsPostsCanCarry(): bool
	{
		return Adapter::drainLimit(true) === 0 && Adapter::drainLimit(false) === Sender::MAX_BATCH;
	}
	
	/**
	 * RULE: the adapter's kernel keeps its ruleset on disk wherever it runs —
	 * in the store directory under the consent's name, else (no consent yet,
	 * no directory it can write) in the system temp dir under a name of the
	 * install and the key — never in APCu alone, which an idle eviction
	 * empties (apc.ttl): past the ceiling a site cut off from codesafe holds
	 * its blocking rules only while there is a record to hold them. Falsify:
	 * answer '' without a consent — the record lives in APCu alone, and an
	 * eviction leaves the site without a rule.
	 */
	public function theAdaptersRulesetIsOnDiskWithoutAConsent(): bool
	{
		wp_shim_reset();
		$GLOBALS['wp']['options']['home'] = 'https://shield-file-' . uniqid() . '.test';
		$GLOBALS['wp']['api'] = ['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => $this->moduleRules()];
		$config = $this->pullingConfig();
		$adapter = new Adapter($config, new Sender(new Config));
		$file = $adapter->file();
		try
		{
			$pulled = $adapter->kernel()->pull($adapter->consent(), force: true);
			// APCu emptied, as an idle eviction empties it: the next request's adapter reads the record off the disk
			apcu_delete(new APCUIterator('~^' . preg_quote($adapter->prefix(), '~') . '~'));
			$kept = count((new Adapter($config, new Sender(new Config)))->kernel()->ruleset()->rules ?? []);
		}
		finally
		{
			apcu_delete(new APCUIterator('~^' . preg_quote($adapter->prefix(), '~') . '~'));
			if($file !== '' && is_file($file))
			{
				unlink($file);
			}
			wp_shim_reset();
		}
		
		return $file !== '' && $pulled === Kernel::PULL_FRESH && $kept === 2;
	}
	
	/**
	 * RULE: the temp dir's folder holds the record where it can (TEMP_DIR,
	 * made 0700), and where it cannot — a file in its place, one another user
	 * of a shared temp dir made — the temp dir itself does, never nowhere.
	 * Falsify: keep the folder's path whatever mkdir answered — the Store
	 * writes into a folder that is not there, and the record lives in APCu
	 * alone.
	 */
	public function theTempFolderFallsBackToTheTempDirWhenItIsNoFolder(): bool
	{
		$root = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'shield-temp-' . uniqid();
		mkdir($root, 0700);
		$folder = $root . DIRECTORY_SEPARATOR . Adapter::TEMP_DIR;
		try
		{
			$made = dirname(Adapter::tempFile('harness', 'key', $root)) === $folder && is_dir($folder);
			rmdir($folder);
			// a file where the folder belongs: mkdir cannot make it
			file_put_contents($folder, '');
			$planted = dirname(Adapter::tempFile('harness', 'key', $root)) === $root;
		}
		finally
		{
			if(is_file($folder))
			{
				unlink($folder);
			}
			if(is_dir($folder))
			{
				rmdir($folder);
			}
			rmdir($root);
		}
		
		return $made && $planted;
	}
	
	/**
	 * RULE: a temp folder the site cannot write — another user of a shared
	 * temp dir made it, 0700 — falls back to the temp dir itself. Falsify:
	 * take the folder because it exists — the Store's writes fail there, and
	 * the record lives in APCu alone. Skipped where a folder stays writable
	 * after chmod 0500 (Windows, root).
	 */
	public function aTempFolderTheSiteCannotWriteFallsBackToTheTempDir(): bool
	{
		$root = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'shield-temp-' . uniqid();
		mkdir($root, 0700);
		$folder = $root . DIRECTORY_SEPARATOR . Adapter::TEMP_DIR;
		mkdir($folder, 0700);
		chmod($folder, 0500);
		clearstatcache();
		try
		{
			if(is_writable($folder))
			{
				throw new SkipException('a folder chmod 0500 stays writable here');
			}
			
			return dirname(Adapter::tempFile('harness', 'key', $root)) === $root;
		}
		finally
		{
			chmod($folder, 0700);
			rmdir($folder);
			rmdir($root);
		}
	}
	
	/** a Config that pulls from a harness door, with the Shield on and enforcing */
	protected function pullingConfig(): Config
	{
		return new class extends Config
		{
			public function __construct()
			{
			}
			
			public function enabled(): bool
			{
				return true;
			}
			
			public function url(): string
			{
				return 'https://codesafe.invalid';
			}
			
			public function apiKey(): string
			{
				return 'harness-key';
			}
			
			public function shieldDetect(): bool
			{
				return true;
			}
			
			public function shieldEnforce(): bool
			{
				return true;
			}
			
			public function shieldKill(): bool
			{
				return false;
			}
		};
	}
	
	/**
	 * RULE: the prepend layer — before WordPress and at the mu-plugin stage
	 * inside it — reads WordPress's module too: it refuses a `rest` rule's
	 * exploit under the REST prefix the consent carries and a `shortcode:`
	 * rule's, and does so in a process that loads Prepend.php as the stubs
	 * do, by path and with no autoloader. Falsify: build its kernel or Facts
	 * without Prepend::platforms() — the core reads neither the route nor the
	 * shortcode, and the earliest layer lets both exploits through to
	 * WordPress; or drop Prepend.php's require of the module — every request
	 * the stubs judge dies on a class not found.
	 */
	public function thePrependLayerReadsWordPresssModule(): bool
	{
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-module-' . uniqid();
		mkdir($dir, 0700, true);
		$consent = ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => '', 'entries' => false,
			'rules' => 'shield-cdcdcdcdcdcdcdcdcdcdcdcd.json', 'proxy_header' => '', 'proxies' => [], 'rest_prefix' => 'api', 'seal' => Kernel::sealKey(self::KEY)];
		$rules = $dir . DIRECTORY_SEPARATOR . $consent['rules'];
		$input = $dir . DIRECTORY_SEPARATOR . 'alone.json';
		$script = $dir . DIRECTORY_SEPARATOR . 'alone.php';
		(new Store($rules, ''))->write(Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => $this->moduleRules()],
			time(), platforms: Prepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$refused = [];
		$alone = [];
		try
		{
			foreach($this->moduleExploits('api') as [$server, $post])
			{
				// before WordPress (a direct hit), then at the mu-plugin stage
				foreach([false, true] as $wordpress)
				{
					$judged = Prepend::judge($dir, $server, $post, [], null, $consent, wordpress: $wordpress);
					$refused[] = $judged !== null && $judged['verdict']->isBlock() ? $judged['verdict']->rule['id'] : 0;
				}
			}
			// the request handed over in a file: escapeshellarg() on Windows blanks the quotes of JSON
			file_put_contents($input, json_encode([$dir, ...$this->moduleExploits('api')[0], $consent]));
			file_put_contents($script, "<?php\n// Prepend.php as the stubs include it: by path, no autoloader\nrequire \$argv[1];\n"
				. "[\$dir, \$server, \$post, \$consent] = json_decode((string)file_get_contents(\$argv[2]), true);\n"
				. "\$judged = Ovos\\Codesafe\\Shield\\Prepend::judge(\$dir, \$server, \$post, [], null, \$consent, wordpress: false);\n"
				. "echo \$judged === null ? 0 : \$judged['verdict']->rule['id'];\n");
			exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' ' . escapeshellarg(self::PREPEND) . ' ' . escapeshellarg($input) . ' 2>&1', $alone);
		}
		finally
		{
			foreach([$rules, $input, $script] as $path)
			{
				if(is_file($path))
				{
					unlink($path);
				}
			}
			rmdir($dir);
		}
		
		return $refused === [31, 31, 32, 32] && $alone === ['31'];
	}
	
	/**
	 * RULE: an upgrade copies the plugin file by file, so a request can find
	 * Prepend.php and Adapter.php new while a kernel file is missing or half
	 * written. Loaded by path with no autoloader, in either order, they never
	 * die: the layer is not ready, judges nothing and trusts no proxy header
	 * it cannot check; with both files whole it refuses the exploit.
	 * Falsify: require either file without its is_file() guard, drop either
	 * catch, judge without ready(), or check a proxy range without the
	 * kernel — the process dies on a fatal.
	 */
	public function aKernelFileAnUpgradeHasNotCopiedYetLeavesTheRequestUnjudged(): bool
	{
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-upgrade-' . uniqid();
		$copy = $dir . DIRECTORY_SEPARATOR . 'Shield';
		mkdir($copy, 0700, true);
		$consent = ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => '', 'entries' => false,
			'rules' => 'shield-efefefefefefefefefefefef.json', 'proxy_header' => '', 'proxies' => [], 'rest_prefix' => 'api', 'seal' => Kernel::sealKey(self::KEY)];
		$rules = $dir . DIRECTORY_SEPARATOR . $consent['rules'];
		$input = $dir . DIRECTORY_SEPARATOR . 'upgrade.json';
		$script = $dir . DIRECTORY_SEPARATOR . 'upgrade.php';
		(new Store($rules, ''))->write(Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => $this->moduleRules()],
			time(), platforms: Prepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$module = (string)file_get_contents(self::MODULE);
		// what the upgrade has copied of each kernel file: true whole, false nothing yet, a string the part written so far
		$states = [
			['Kernel.php' => true, 'Wordpress.php' => true],
			['Kernel.php' => true, 'Wordpress.php' => false],
			['Kernel.php' => false, 'Wordpress.php' => true],
			['Kernel.php' => true, 'Wordpress.php' => substr($module, 0, (int)strpos($module, "'wordpress';"))],
		];
		$files = ['Prepend.php', 'Adapter.php', 'Kernel.php', 'Wordpress.php'];
		$seen = [];
		try
		{
			// the request handed over in a file: escapeshellarg() on Windows blanks the quotes of JSON
			file_put_contents($input, json_encode([$dir, ...$this->moduleExploits('api')[0], $consent]));
			file_put_contents($script, "<?php\n// the Shield directory as an upgrade may leave it, loaded by path with no autoloader\n"
				. "foreach(explode(',', \$argv[3]) as \$file)\n{\n\trequire \$argv[1] . '/' . \$file;\n}\n"
				. "[\$dir, \$server, \$post, \$consent] = json_decode((string)file_get_contents(\$argv[2]), true);\n"
				. "\$judged = Ovos\\Codesafe\\Shield\\Prepend::judge(\$dir, \$server, \$post, [], null, \$consent, wordpress: false);\n"
				. "\$ip = Ovos\\Codesafe\\Shield\\Prepend::clientIp(['REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.9'], 'X-Forwarded-For', ['10.0.0.0/8']);\n"
				. "echo Ovos\\Codesafe\\Shield\\Prepend::ready() ? 'ready' : 'not ready', ' ', \$judged === null ? 0 : \$judged['verdict']->rule['id'], ' ', \$ip;\n");
			foreach($states as $state)
			{
				foreach(['Prepend.php' => true, 'Adapter.php' => true] + $state as $name => $content)
				{
					$path = $copy . DIRECTORY_SEPARATOR . $name;
					if(is_file($path))
					{
						unlink($path);
					}
					if($content === true)
					{
						copy(dirname(self::PREPEND) . DIRECTORY_SEPARATOR . $name, $path);
					}
					elseif(is_string($content))
					{
						file_put_contents($path, $content);
					}
				}
				// the stubs load Prepend.php first, WordPress's autoloader may load Adapter.php first
				foreach(['Prepend.php,Adapter.php', 'Adapter.php,Prepend.php'] as $order)
				{
					$output = [];
					exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($script) . ' ' . escapeshellarg($copy) . ' ' . escapeshellarg($input) . ' '
						. escapeshellarg($order) . ' 2>&1', $output);
					$seen[] = implode("\n", $output);
				}
			}
		}
		finally
		{
			foreach($files as $name)
			{
				if(is_file($copy . DIRECTORY_SEPARATOR . $name))
				{
					unlink($copy . DIRECTORY_SEPARATOR . $name);
				}
			}
			rmdir($copy);
			foreach([$rules, $input, $script] as $path)
			{
				if(is_file($path))
				{
					unlink($path);
				}
			}
			rmdir($dir);
		}
		
		return $seen === ['ready 31 203.0.113.9', 'ready 31 203.0.113.9', 'not ready 0 203.0.113.9', 'not ready 0 203.0.113.9',
			'not ready 0 10.0.0.1', 'not ready 0 10.0.0.1', 'not ready 0 203.0.113.9', 'not ready 0 203.0.113.9'];
	}
	
	/**
	 * RULE: the adapter hands the Sender every report the prepend layer
	 * stashed for the request, each marked as the layer's, and claims the
	 * stash, so the layer's shutdown queues none of them again. Falsify: send
	 * the first claimed report alone — a second rule's observe before
	 * WordPress never reaches codesafe.
	 */
	public function theAdapterSendsEveryReportThePrependClaimed(): bool
	{
		$sender = new class extends Sender
		{
			/** @var list<array{0: string, 1: string, 2: array}> */
			public array $said = [];
			
			public function __construct()
			{
			}
			
			public function reportRefusal(
				string $kind,
				string $message = '',
				array $extra = [],
				array $context = [],
				?int $priority = null,
			): void
			{
				$this->said[] = [$kind, $message, $extra];
			}
		};
		$adapter = new Adapter(new Config, $sender, $this->kernel);
		$GLOBALS[Prepend::STASH] = ['verdict' => new Verdict(Verdict::OBSERVE), 'reports' => [
			[Verdict::KIND_OBSERVE, 'shield rule 8 observed GET /x.php', ['rule' => 8]],
			[Verdict::KIND_OBSERVE, 'shield rule 9 observed GET /x.php', ['rule' => 9]],
		], 'claimed' => false];
		try
		{
			$sent = $adapter->sendClaimed();
			$again = $adapter->sendClaimed();
		}
		finally
		{
			unset($GLOBALS[Prepend::STASH]);
		}
		
		return $sent === 2 && $again === 0
			&& $sender->said === [
				[Verdict::KIND_OBSERVE, 'shield rule 8 observed GET /x.php', ['rule' => 8, 'layer' => 'prepend']],
				[Verdict::KIND_OBSERVE, 'shield rule 9 observed GET /x.php', ['rule' => 9, 'layer' => 'prepend']],
			];
	}
	
	/**
	 * RULE: through php-cgi, as a site runs it: a request the prepend layer
	 * judged (Prepend::MARK) is not judged again at plugins_loaded, and every
	 * report the layer stashed for it reaches the Sender there, marked as the
	 * layer's, the stash claimed. Falsify: leave the claim out of judge() —
	 * the layer's shutdown queues the reports for a later request, which
	 * sends them without this request's user.
	 */
	public function aMarkedRequestsReportsReachTheSenderAtPluginsLoaded(): bool
	{
		$answer = json_decode($this->stage('marked', $this->cgiBinary()), true);
		
		return $answer === ['said' => [[Verdict::KIND_OBSERVE, ['rule' => 8, 'layer' => 'prepend']], [Verdict::KIND_OBSERVE, ['rule' => 9, 'layer' => 'prepend']]],
			'claimed' => true];
	}
	
	/**
	 * RULE: the drain is its own boundary at plugins_loaded: a drain that
	 * throws (here the Sender, at the first queued report it is handed)
	 * costs the queued reports this request, never the request's own
	 * judging, whose two observes still reach the Sender. Through php-cgi.
	 * Falsify: drop the drain's own try — the throw ends judge() and the
	 * request's reports are lost.
	 */
	public function boundary22ADrainThatThrowsLeavesTheRequestJudged(): bool
	{
		$answer = json_decode($this->stage('drain-throws', $this->cgiBinary()), true);
		
		return $answer === ['said' => [[Verdict::KIND_OBSERVE, ['rule' => 8, 'layer' => 'prepend']], [Verdict::KIND_OBSERVE, ['rule' => 9, 'layer' => 'prepend']]],
			'claimed' => true];
	}
	
	/**
	 * RULE: each step of syncPrepend() fails alone: a must-use file that
	 * cannot be written (here var_export() disabled, which only its text
	 * needs) leaves the consent and the stub written. Through php-cgi.
	 * Falsify: one try around the steps — the must-use step's throw leaves
	 * neither the consent nor the stub.
	 */
	public function boundary22ASyncStepThatThrowsLeavesTheOthers(): bool
	{
		$cgi = $this->cgiBinary();
		$healthy = json_decode($this->stage('sync-steps', $cgi), true);
		$failing = json_decode($this->stage('sync-steps', $cgi, ['disable_functions=var_export']), true);
		
		return $healthy === ['mu' => true, 'consent' => true, 'stub' => true] && $failing === ['mu' => false, 'consent' => true, 'stub' => true];
	}
	
	/**
	 * RULE: the consent the plugin keeps names WordPress's must-use
	 * directory on a network's main site, where the layer before WordPress
	 * needs it, and on no single site: a single site's consent keeps the
	 * fields it always had, is not written again for the field, and loses it
	 * when the site stops being a network. Written once, the same consent is
	 * not rewritten, and the settings line does not call it behind. Through
	 * php-cgi, where the sync runs. Falsify: name the directory on every
	 * site — every single site's consent is rewritten once for nothing;
	 * leave the field out of what the consent reads back — the settings line
	 * says on every request that the early layers judge by old switches.
	 */
	public function a6OnlyANetworksConsentNamesItsMustUseDirectory(): bool
	{
		$answer = json_decode($this->stage('network-consent', $this->cgiBinary()), true);
		
		return $answer === ['single' => [null, false], 'network' => [true, false, false], 'back' => [null, false]];
	}
	
	/**
	 * RULE: while a deactivation's mark is in the consent, a request's sync
	 * switches nothing on: younger than OFF_HOLD seconds, the database not
	 * asked, the consent stays off and marked, the must-use file goes and no
	 * writer is hooked at init; older, the database is asked once (on a
	 * network the network's list too, never another network's), and only a
	 * plugin it lists as active — by its main file, in any folder — switches
	 * the layers on and takes the mark out. A mark ahead of the clock asks
	 * the database. No mark: as before, the database never asked and the
	 * consent not rewritten. A database the check cannot reach reads as no
	 * mark: the layers follow the request's settings. A held request takes
	 * no lock on the consent, and an object in a stored list is never built.
	 * Through php-cgi, where the sync runs. Falsify: switch on whatever the
	 * mark — the requests that loaded the plugin before WordPress saved its
	 * active plugins write the consent on again; read this request's options
	 * — they predate the deactivation; ask the database without a mark —
	 * every request pays a query.
	 */
	public function aDeactivationsMarkHoldsTheEarlyLayersOffUntilTheDatabaseListsThePlugin(): bool
	{
		$answer = json_decode($this->stage('off-mark', $this->cgiBinary()), true);
		// the consent on, the mark there, the must-use file there, the writers hooked at init, the database's reads, a rewrite, the lock taken
		$on = [true, false, true, 3, 1, true, true];
		$held = [false, true, false, 0, 1, false, false];
		
		return $answer === ['none' => [true, false, true, 3, 0, false, false], 'young' => [false, true, false, 0, 0, false, false], 'inactive' => $held,
			'active' => $on, 'unreachable' => [true, false, true, 3, 0, true, true], 'renamed' => $on, 'lookalike' => $held, 'objects' => $held,
			'not-a-list' => $held, 'ahead' => $held, 'network' => [true, false, true, 3, 2, true, true], 'main-site' => $on,
			'other-network' => [false, true, false, 0, 2, false, false], 'single-site' => $held, 'woken' => false];
	}
	
	/**
	 * RULE: a request's sync reads the consent once when there is no mark
	 * and when a mark holds, and once more, under the lock, only where it
	 * writes. Through php-cgi, the store behind a wrapper that counts reads.
	 * Falsify: let the writer read the consent again on every request — the
	 * ordinary request pays a second read.
	 */
	public function aSyncReadsTheConsentOnceUnlessItWrites(): bool
	{
		return json_decode($this->stage('off-mark-reads', $this->cgiBinary()), true) === ['none' => 1, 'young' => 1, 'active' => 2];
	}
	
	/**
	 * RULE: where the stub's directory cannot be made and the sync only
	 * keeps the consent where the data lives, a deactivation's mark holds
	 * the same way: the consent is left off and marked and the must-use file
	 * goes until the database lists the plugin; without a mark the consent
	 * is written as before. Through php-cgi. Falsify: write the consent in
	 * that branch whatever the mark — the layers come back on there.
	 */
	public function aDeactivationsMarkHoldsWhereOnlyTheDataDirectoryCanBeWritten(): bool
	{
		$answer = json_decode($this->stage('off-mark-unwritable', $this->cgiBinary()), true);
		
		return $answer === ['none' => [true, false, true, 0, 0, false, false], 'young' => [false, true, false, 0, 0, false, false],
			'inactive' => [false, true, false, 0, 1, false, false], 'active' => [true, false, true, 0, 1, true, true], 'unreachable' => [true, false, true, 0, 0, true, true]];
	}
	
	/**
	 * RULE: a deactivation writes the off consent with its mark in the store
	 * the plugin keeps, then removes the must-use file; the activation takes
	 * the mark out there and leaves the boxes to the next request; a consent
	 * that cannot be read or written still leaves the must-use file removed.
	 * Falsify: remove the file only once the consent is written — a store
	 * that throws keeps the must-use stage judging after the deactivation;
	 * look for the consent anywhere else at activation — the mark stays.
	 */
	public function aDeactivationRemovesTheMustUseFileWhateverTheConsentDoes(): bool
	{
		$answer = json_decode($this->stage('deactivate', PHP_BINARY), true);
		
		return $answer === ['marked' => true, 'first' => false, 'cleared' => true, 'throwing' => false];
	}
	
	/**
	 * RULE: a deactivation's mark holds, the database not asked, from the
	 * second it was written to the last second below OFF_HOLD; from OFF_HOLD
	 * on, and for a mark ahead of the clock, the database decides: active,
	 * the mark is the one the request may clear, else it holds. No mark
	 * asks nothing. Falsify: count the hold from the next second — a request
	 * in the deactivation's own second asks the database; hold through
	 * OFF_HOLD itself — the silent reactivation waits a second more; hold a
	 * mark ahead of the clock — a clock set back keeps the layers off for
	 * as long.
	 */
	public function aMarkHoldsBelowTenSecondsAndTheDatabaseDecidesAfter(): bool
	{
		$asked = 0;
		$active = static function() use (&$asked): bool
		{
			$asked++;
			
			return true;
		};
		$inactive = static fn(): bool => false;
		$mark = [Prepend::OFF_AT => 1700000000];
		$answers = [
			Adapter::offMark(null, $active, 1700000000),
			Adapter::offMark(['detect' => true], $active, 1700000000),
			Adapter::offMark($mark, $active, 1700000000),
			Adapter::offMark($mark, $active, 1700000000 + Prepend::OFF_HOLD - 1),
		];
		$before = $asked;
		$answers[] = Adapter::offMark($mark, $active, 1700000000 + Prepend::OFF_HOLD);
		$answers[] = Adapter::offMark($mark, $inactive, 1700000000 + Prepend::OFF_HOLD);
		$answers[] = Adapter::offMark($mark, $active, 1700000000 - 1);
		$answers[] = Adapter::offMark($mark, $inactive, 1700000000 - 1);
		
		return $before === 0 && $asked === 2 && $answers === [0, 0, -1, -1, 1700000000, -1, 1700000000, -1];
	}
	
	/**
	 * RULE: the must-use file is written while the Shield judges and no
	 * mark holds, else removed; a file this request wrote goes again where
	 * the consent carries a mark by then that the request may not clear — a
	 * deactivation that wrote its mark and removed the file after the
	 * request's check — and stays where the mark is the one the request
	 * clears, or its check failed. A file found in place costs no read of
	 * the consent. Falsify: write the file on the check alone — after a
	 * deactivation under traffic the must-use file is back and nothing
	 * removes it; read the consent after every request — the ordinary
	 * request pays a read.
	 */
	public function aMustUseFileWrittenOverAFreshMarkGoesAgain(): bool
	{
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-mu-' . uniqid();
		$muDir = $dir . DIRECTORY_SEPARATOR . 'mu-plugins';
		mkdir($dir, 0700, true);
		$file = $muDir . DIRECTORY_SEPARATOR . Prepend::MU_PLUGIN;
		$on = ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'rules' => 'shield-cdcdcdcdcdcdcdcdcdcdcdcd.json'];
		$marked = ['detect' => false, 'enforce' => false, Prepend::OFF_AT => 1700000000] + $on;
		// the state the request meets, the must-use file there or not; whether the file is there after the request's step
		$step = static function(array $consent, bool $there, bool $judges, ?int $mark) use ($dir, $muDir, $file): bool
		{
			Prepend::writeConsent($dir, $consent, null);
			$there ? Prepend::ensureMuPlugin($dir, $muDir) : Prepend::removeMuPlugin($muDir);
			Adapter::syncMuPlugin($dir, $muDir, $judges, $mark);
			
			return is_file($file);
		};
		try
		{
			$seen = [
				$step($on, false, true, 0),
				$step($on, true, false, 0),
				$step($on, true, true, -1),
				$step($marked, false, true, 0),
				$step($marked, false, true, 1600000000),
				$step($marked, false, true, 1700000000),
				$step($marked, false, true, null),
				$step($marked, true, true, 0),
			];
		}
		finally
		{
			$this->remove($dir);
		}
		
		return $seen === [true, false, false, false, false, true, true, true];
	}
	
	/**
	 * RULE: where no store directory can be made or written under the
	 * content directory, the settings line says so: the layers before
	 * WordPress keep judging by the consent last written, or judge nothing;
	 * the must-use file an earlier sync wrote for that store is in place and
	 * is never said missing. Falsify: drop that line — the page says nothing
	 * while the early layers run on an old consent; check the must-use file
	 * against no store — the page says it is not in place.
	 */
	public function a9AStoreDirectoryNoOneCanWriteIsSaid(): bool
	{
		$answer = json_decode($this->stage('unwritable', PHP_BINARY), true);
		$status = (string)($answer['status'] ?? '');
		
		return ($answer['dir'] ?? null) === '' && str_contains($status, 'WARNING: no store directory can be written') && str_contains($status, 'is not in place') === false;
	}
	
	/**
	 * RULE: a kernel older than the adapter — php-library's, loaded first by
	 * another plugin, or this plugin's own mid-upgrade — has no rejudge(); a
	 * held request is then judged again with that kernel's judge(): refused
	 * once WordPress names an anonymous caller, observed when
	 * settled at shutdown. Falsify: call rejudge() whatever kernel is loaded
	 * — the Error is caught, and every held token-carrying REST or XML-RPC
	 * request goes uncounted, unreported and unrefused.
	 */
	public function aHeldRequestIsSettledByAnOlderKernelToo(): bool
	{
		$answer = json_decode($this->stage('older-kernel', PHP_BINARY), true);
		
		return $answer === ['rejudge' => false, 'held' => true, 'refused' => [[Verdict::KIND_BLOCK, 21]], 'settled' => [[Verdict::KIND_OBSERVE, 21]]];
	}
	
	/**
	 * RULE: a Prepend.php older than the adapter, met while an upgrade copies
	 * the plugin file by file, has claim() alone, answering its one report:
	 * the adapter sends it, once. Falsify: call claimAll() whatever Prepend
	 * is loaded — the Error is caught at plugins_loaded, and the layer's
	 * report and the request's tally are lost.
	 */
	public function anOlderPrependsOneReportReachesTheSender(): bool
	{
		$answer = json_decode($this->stage('older-prepend', PHP_BINARY), true);
		
		return $answer === ['claimAll' => false, 'sent' => [1, 0], 'said' => [[Verdict::KIND_OBSERVE, ['rule' => 8, 'layer' => 'prepend']]]];
	}
	
	/**
	 * RULE: the adapter reads either shape of the layer's claim — the list
	 * claimAll() answers, or the one report or null an older claim()
	 * answers — and leaves out what is no report. Falsify: read a single
	 * report as a list — its kind and message are taken for reports, and
	 * nothing is sent.
	 */
	public function theClaimIsReadInEitherShape(): bool
	{
		$first = [Verdict::KIND_OBSERVE, 'shield rule 8 observed GET /x.php', ['rule' => 8]];
		$second = [Verdict::KIND_OBSERVE, 'shield rule 9 observed GET /x.php', ['rule' => 9]];
		
		return Adapter::claimed(null) === [] && Adapter::claimed([]) === []
			&& Adapter::claimed($first) === [$first]
			&& Adapter::claimed([$first, $second]) === [$first, $second]
			&& Adapter::claimed([Verdict::KIND_OBSERVE, 'shield rule 8 observed GET /x.php']) === [[Verdict::KIND_OBSERVE, 'shield rule 8 observed GET /x.php', []]]
			&& Adapter::claimed([$first, 'junk', [7, 'x', []]]) === [$first];
	}
	
	public function plainRequestPasses(): bool
	{
		$plain = Facts::fromServer([
			'REQUEST_METHOD' => 'GET',
			'REQUEST_URI' => '/',
			'HTTP_USER_AGENT' => 'Mozilla/5.0',
			'REMOTE_ADDR' => '203.0.113.9',
		]);
		
		return $this->kernel->handle($plain, new Consent(true, true, false))->isPass();
	}
	
	public function killPassesEverythingAndPullsNothing(): bool
	{
		$kill = new Consent(true, true, true);
		
		return $this->kernel->handle($this->bot(), $kill)->reason === 'kill'
			&& $this->kernel->pull($kill) === Kernel::PULL_OFF
			&& $this->pulls === 0;
	}
	
	public function duePullIsConditionalGetAnsweredWith304(): bool
	{
		return $this->kernel->pull(new Consent(true, false, false), time() + Kernel::INTERVAL) === Kernel::PULL_UNCHANGED
			&& $this->pulls === 1;
	}
	
	public function rollupCarriesTheShieldHitsAndEvidenceAsTheirSections(): bool
	{
		$assembled = Rollup::assemble(29833333, Rollup::withExtra(['requests' => 3], static fn(int $minute): array => ['so:203' => 4, 'sb:203' => 1,
			'se:203' => 9, 'sm:203' => 5, 'sa:203' => 2], 29833333));
			
		return ($assembled['shield_observe'] ?? null) === ['203' => 4]
			&& ($assembled['shield_block'] ?? null) === ['203' => 1]
			&& ($assembled['shield_entry'] ?? null) === ['203' => 9] && ($assembled['shield_match'] ?? null) === ['203' => 5]
			&& ($assembled['shield_authed'] ?? null) === ['203' => 2];
	}
	
	/**
	 * RULE: the adapter answers unsafe_html with WordPress's post filter,
	 * reading only markup the filter takes out as unsafe — a script is, a
	 * bare `&`, a stray bracket and text written with entities are not —
	 * and the facts carry that answer. Falsify: compare wp_kses_post() with
	 * the value as it is — every `Tom & Jerry` in a field is refused.
	 */
	public function theAdapterAnswersUnsafeHtmlWithThePostFilter(): bool
	{
		$server = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-admin/admin-ajax.php', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded'];
		$caller = Adapter::caller($server, [], ['action' => 'fx_save'], false, false);
		$facts = Adapter::facts($server, [], ['action' => 'fx_save'], [], [], $caller, '203.0.113.9');
		
		return Adapter::htmlUnsafe('<script>alert(1)</script>') && Adapter::htmlUnsafe('Tom & Jerry') === false && Adapter::htmlUnsafe('5 > 3') === false
			&& Adapter::htmlUnsafe('x < y') === false && Adapter::htmlUnsafe('&lt;script&gt;') === false && Adapter::htmlUnsafe('<b>bold</b>') === false
			&& $facts->htmlUnsafe('<script>x</script>') === true && $facts->htmlUnsafe('a & b') === false;
	}
	
	/**
	 * RULE: the adapter hands the kernel PHP's $_REQUEST beside the query and
	 * the form — taken at plugins_loaded, before WordPress rebuilds it from
	 * the two — so a request: rule meets a value a cookie put there, on the
	 * facts it builds and on the request it judges. Falsify: judge without
	 * the bag — a handler that reads $_REQUEST at plugins_loaded gets the
	 * cookie's value past the rule.
	 */
	public function theAdapterHandsTheKernelTheRequestBag(): bool
	{
		wp_shim_reset();
		$server = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/?action=benign'];
		$get = ['action' => 'benign'];
		$cookies = ['action' => 'fx_delete'];
		$anonymous = ['authed' => false, 'user' => '', 'can' => null, 'nonce' => null, 'known' => true];
		$facts = Adapter::facts($server, $get, [], $cookies, [], $anonymous, '203.0.113.9', 'wp-json', $cookies);
		$path = sys_get_temp_dir() . '/shield-adapter-bag-' . uniqid() . '.json';
		$store = new Store($path, '', false);
		$store->write(Ruleset::fromPayload(['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => [['id' => 51, 'kind' => 'vpatch',
			'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'proven', 'expires_at' => null, 'who' => 'anyone',
			'conditions' => [['target' => 'request:action', 'test' => 'equals', 'value' => 'fx_delete']]]]], time(), platforms: Prepend::platforms())->toRecord(Kernel::sealKey('k')));
		$config = new class extends Config
		{
			public function __construct()
			{
			}
			
			public function shieldDetect(): bool
			{
				return true;
			}
			
			public function shieldEnforce(): bool
			{
				return true;
			}
			
			public function shieldKill(): bool
			{
				return false;
			}
		};
		$adapter = new Adapter($config, new Sender(new Config),
			new Kernel('https://codesafe.invalid', 'k', $store, static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''], platforms: Prepend::platforms()));
		try
		{
			$bag = $adapter->judgeRequest([$server, $get, [], $cookies, [], $cookies], $anonymous, '203.0.113.9', 'wp-json');
			$none = $adapter->judgeRequest([$server, $get, [], $cookies, []], $anonymous, '203.0.113.9', 'wp-json');
		}
		finally
		{
			unlink($path);
			wp_shim_reset();
		}
		
		return Kernel::values('request:action', $facts) === ['benign', 'fx_delete']
			&& $bag?->isBlock() === true && $none?->isPass() === true;
	}
	
	public function fragmentWithoutHitsCarriesNoShieldSections(): bool
	{
		return isset(Rollup::assemble(29833333, ['requests' => 3])['shield_observe']) === false;
	}
	
	// ---- helpers --------------------------------------------------------------
	
	protected function bot(): Facts
	{
		return Facts::fromServer([
			'REQUEST_METHOD' => 'GET',
			'REQUEST_URI' => '/',
			'HTTP_USER_AGENT' => 'python-requests/2.31',
			'REMOTE_ADDR' => '203.0.113.9',
		]);
	}
	
	/** two blocking vpatches in WordPress's module's words: 31 on a REST route, 32 on a shortcode's attribute */
	protected function moduleRules(): array
	{
		$vpatch = ['kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'block', 'expires_at' => null, 'who' => 'anyone'];
		
		return [
			['id' => 31, 'conditions' => [['target' => 'rest', 'test' => 'prefix', 'value' => '/fx/v1/'], ['target' => 'body:a', 'test' => 'equals', 'value' => 'evil']]]
				+ $vpatch,
			['id' => 32, 'conditions' => [['target' => 'body:content', 'decode' => ['shortcode:fx_box.title'], 'test' => 'contains', 'value' => '<script']]] + $vpatch,
		];
	}
	
	/**
	 * The exploit of each module rule as [server, form]: a POST to the REST
	 * route under this REST prefix, and a post whose shortcode carries a script
	 *
	 * @return list<array{array<string, string>, array<string, string>}>
	 */
	protected function moduleExploits(
		string $prefix,
	): array
	{
		$server = static fn(string $uri): array => ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => $uri, 'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
			'HTTP_USER_AGENT' => 'Mozilla/5.0', 'REMOTE_ADDR' => '203.0.113.9'];
		
		return [
			[$server('/' . $prefix . '/fx/v1/save'), ['a' => 'evil']],
			[$server('/wp-admin/admin-ajax.php'), ['action' => 'fx_save', 'content' => '[fx_box title="<script>alert(1)</script>"]']],
		];
	}
	
	protected function consolePath(): string
	{
		$path = getenv('OVOS_CONSOLE_PATH');
		if($path !== false && $path !== '')
		{
			return rtrim($path, '/\\');
		}
		
		// the checkout beside this one, under its name since the rename or before it
		$beside = __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR;
		
		return is_dir($beside . 'codesafe') ? $beside . 'codesafe' : $beside . 'console';
	}
	
	/**
	 * tests/files/adapter-stage.file.php in its $mode, run by $binary — the
	 * CLI, or php-cgi with no ini but the $ini settings; what it printed,
	 * the CGI headers left out
	 *
	 * @param list<string> $ini
	 */
	protected function stage(
		string $mode,
		string $binary,
		array $ini = [],
	): string
	{
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'adapter-stage.file.php';
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-adapter-stage-' . uniqid();
		mkdir($dir, 0700, true);
		$cgi = str_contains(basename($binary), 'cgi');
		$environment = ['OVOS_ADAPTER_STAGE' => (string)json_encode(['mode' => $mode, 'dir' => $dir])]
			+ ($cgi ? ['GATEWAY_INTERFACE' => 'CGI/1.1', 'SCRIPT_FILENAME' => $file, 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/x.php'] : []);
		// Windows' own libraries need it in any process
		if(getenv('SYSTEMROOT') !== false)
		{
			$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
		}
		$command = $cgi ? [$binary, '-n', '-d', 'cgi.force_redirect=0'] : [$binary, '-d', 'opcache.enable_cli=0', $file];
		foreach($ini as $setting)
		{
			array_splice($command, 2, 0, ['-d', $setting]);
		}
		$output = '';
		// stdin from the null device: php-cgi takes an inherited pipe for a FastCGI server and answers nothing
		$process = proc_open($command, [0 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $dir, $environment);
		if(is_resource($process))
		{
			$output = (string)stream_get_contents($pipes[1]) . (string)stream_get_contents($pipes[2]);
			fclose($pipes[1]);
			fclose($pipes[2]);
			proc_close($process);
		}
		// the store directory's guard files among them
		foreach(array_diff((array)scandir($dir), ['.', '..']) as $left)
		{
			unlink($dir . DIRECTORY_SEPARATOR . $left);
		}
		rmdir($dir);
		
		return $cgi ? (explode("\r\n\r\n", $output, 2)[1] ?? '') : $output;
	}
	
	/** a scratch directory with everything in it removed */
	protected function remove(
		string $path,
	): void
	{
		foreach(is_dir($path) ? (array)scandir($path) : [] as $entry)
		{
			if($entry !== '.' && $entry !== '..')
			{
				is_dir($path . DIRECTORY_SEPARATOR . $entry) ? $this->remove($path . DIRECTORY_SEPARATOR . $entry) : unlink($path . DIRECTORY_SEPARATOR . $entry);
			}
		}
		if(is_dir($path))
		{
			rmdir($path);
		}
	}
	
	/** php-cgi beside this PHP — the SAPI a site's plugins_loaded runs in; the test is skipped without one */
	protected function cgiBinary(): string
	{
		$dir = dirname(PHP_BINARY);
		// Windows ships php-cgi.exe beside php.exe; Debian's packages name it php-cgi8.x beside php8.x
		foreach([$dir . DIRECTORY_SEPARATOR . 'php-cgi.exe', $dir . DIRECTORY_SEPARATOR . str_replace('php', 'php-cgi', basename(PHP_BINARY)),
			$dir . DIRECTORY_SEPARATOR . 'php-cgi'] as $candidate)
		{
			if(is_file($candidate))
			{
				return $candidate;
			}
		}
		
		throw new SkipException('No php-cgi beside ' . PHP_BINARY . '.');
	}
}

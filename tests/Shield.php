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
use function array_column;
use function array_diff;
use function array_filter;
use function array_intersect_key;
use function array_map;
use function array_splice;
use function array_sum;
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
use function flock;
use function fopen;
use function function_exists;
use function get_option;
use function getenv;
use function http_build_query;
use function implode;
use function is_array;
use function is_dir;
use function is_file;
use function is_link;
use function is_resource;
use function is_string;
use function is_writable;
use function json_decode;
use function json_encode;
use function ksort;
use function md5;
use function mkdir;
use function preg_quote;
use function proc_close;
use function proc_open;
use function rawurldecode;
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
use const LOCK_EX;
use const LOCK_NB;
use const LOCK_UN;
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
	
	/** the kernel's pull side, which Kernel.php alone loads, and only for a pull */
	protected const string PULL = __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Kernel-pull.php';
	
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
	 * Both copies of each file are synced from the console's client-php/Shield.php,
	 * client-php/Shield-pull.php and client-php/Shield/Wordpress.php; the
	 * console's own suite holds php-library's copies to the sources, so equal
	 * here is equal to the source. The pull side is one of the pair: a copy
	 * missing on either side is no match
	 */
	public function kernelIsPhpLibrarysCopyByteForByte(): bool
	{
		$library = BASE_DIR . 'vendor/ovos/php-library/src/Codesafe/Shield/';
		if(is_file($library . 'Kernel.php') === false)
		{
			throw new SkipException('no php-library checkout at ' . $library);
		}
		
		return self::sameFile($library . 'Kernel.php', self::KERNEL) && self::sameFile($library . 'Kernel-pull.php', self::PULL)
			&& self::sameFile($library . 'Wordpress.php', self::MODULE);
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
		
		return self::sameFile($source, self::KERNEL) && self::sameFile($this->consolePath() . '/client-php/Shield-pull.php', self::PULL)
			&& self::sameFile($this->consolePath() . '/client-php/Shield/Wordpress.php', self::MODULE);
	}
	
	/**
	 * RULE: the test application installs the library and the module system
	 * from the branches the console installs them from, when a console
	 * checkout is at hand: the library copy the kernel is compared with
	 * (kernelIsPhpLibrarysCopyByteForByte()) is the one of the branch the
	 * kernel is released on. Falsify: leave the test application on another
	 * branch — its library holds another release's kernel, and the
	 * comparison fails where the tests run without a console beside them.
	 */
	public function theTestApplicationInstallsTheBranchesTheConsoleDoes(): bool
	{
		$console = $this->consolePath() . '/project/composer.json';
		if(is_file($console) === false)
		{
			throw new SkipException('no console checkout at ' . $console);
		}
		$wanted = self::branches($console);
		
		return is_string($wanted[0])
			&& is_string($wanted[1])
			&& self::branches(BASE_DIR . 'composer.json') === $wanted;
	}
	
	/**
	 * what a composer.json requires ovos/php-library and
	 * ovos/php-module-system as, null for one it does not require
	 *
	 * @return array{0: mixed, 1: mixed}
	 */
	protected static function branches(
		string $file,
	): array
	{
		$decoded = json_decode((string)file_get_contents($file), true);
		$require = is_array($decoded) ? (array)($decoded['require'] ?? []) : [];
		
		return [$require['ovos/php-library'] ?? null, $require['ovos/php-module-system'] ?? null];
	}
	
	/** whether both files are there and hold the same bytes */
	protected static function sameFile(
		string $one,
		string $other,
	): bool
	{
		return is_file($one) && is_file($other) && sha1_file($one) === sha1_file($other);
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
	 * RULE: a block the machine set that names edit_posts (rule 51) refuses
	 * at plugins_loaded whoever sends the request: an editor the login
	 * cookie signed in, by a form post from the site's own page, is refused
	 * as a subscriber is, and so is every other request — from another
	 * site's page, saying nothing of where it came from, a GET with or
	 * without a nonce, a link opened from a mail — as a person's block
	 * (rule 52) refuses. Nothing is stepped back: the record keeps none, and
	 * no report is tagged stepped. A step back is a button the editor
	 * presses afterwards (ShieldOffer). Falsify: let the judge step a block
	 * back for a user who holds the capability — the editor's post passes.
	 */
	public function aCapableEditorsOwnPostIsRefusedAtPluginsLoaded(): bool
	{
		wp_shim_reset();
		$path = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-step-' . uniqid() . '.json';
		$at = 1789990000;
		$rule = static fn(int $id, string $action, ?array $trial): array => ['id' => $id, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '',
			'mode' => 'proven', 'expires_at' => null, 'who' => 'anyone', 'conditions' => [['target' => 'query:action', 'test' => 'equals', 'value' => $action]]]
			+ ($trial === null ? [] : ['trial' => $trial]);
		(new Store($path, ''))->write(Ruleset::fromPayload(['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'harness', 'rules' => [
			$rule(51, 'fx_trial', ['at' => $at, 'can' => 'edit_posts']),
			$rule(52, 'fx_person', null),
		]], time(), platforms: Prepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$config = new class extends Config
		{
			public function __construct()
			{
			}
			
			public function enabled(): bool
			{
				return true;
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
		// one request at plugins_loaded, each with an adapter and a kernel of its own over the store: the verdict and the reports;
		// signed in with these capabilities unless null, the browser's Sec-Fetch-Site unless '', a form post unless another
		// method is named, and `_wpnonce` in the query where given
		$judged = static function(string $action, ?array $caps, string $site = 'same-origin', string $method = 'POST', string $nonce = '') use ($path, $config): array
		{
			$reports = [];
			$kernel = new Kernel('', '', new Store($path, ''), static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''],
				static function(string $kind, string $message, array $extra) use (&$reports): void
				{
					$reports[] = [$kind, $message, $extra];
				}, platforms: Prepend::platforms(), sealKey: Kernel::sealKey(self::KEY));
			$GLOBALS['wp']['logged_in'] = $caps !== null;
			$GLOBALS['wp']['user_id'] = $caps === null ? 0 : 8;
			$GLOBALS['wp']['current_caps'] = $caps ?? [];
			// signed in by the login cookie, as WordPress records a cookie it checked
			$GLOBALS['wp_rest_auth_cookie'] = $caps !== null ? true : null;
			$query = ['action' => $action] + ($nonce === '' ? [] : ['_wpnonce' => $nonce]);
			$server = ['REQUEST_METHOD' => $method, 'REQUEST_URI' => '/?' . http_build_query($query), 'HTTP_USER_AGENT' => 'Mozilla/5.0', 'REMOTE_ADDR' => '203.0.113.9']
				+ ($site === '' ? [] : ['HTTP_SEC_FETCH_SITE' => $site]);
			$verdict = (new Adapter($config, new Sender(new Config), $kernel))->judgeRequest([$server, $query, [], [], []],
				Adapter::caller($server, $query, [], $caps !== null, false), '203.0.113.9', 'wp-json');
			
			return [$verdict, $reports];
		};
		$kept = static fn(): array => array_column((new Store($path, ''))->read()['stepped'] ?? [], 'rule');
		try
		{
			$refused = [];
			$tagged = false;
			$GLOBALS['wp']['nonces'] = ['wp_rest' => 'n0nce'];
			foreach([['fx_trial', ['read']], ['fx_trial', ['edit_posts'], 'cross-site'], ['fx_trial', ['edit_posts'], ''],
				['fx_trial', ['edit_posts'], 'same-origin', 'GET'], ['fx_trial', ['edit_posts'], 'same-origin', 'GET', 'n0nce'],
				['fx_trial', ['edit_posts'], 'none', 'GET'], ['fx_person', ['edit_posts']], ['fx_trial', ['edit_posts']], ['fx_trial', null]] as $request)
			{
				[$verdict, $reports] = $judged(...$request);
				$refused[] = $verdict?->isBlock() === true ? (int)$verdict->rule['id'] : 0;
				$tagged = $tagged || array_filter($reports, static fn(array $report): bool => isset($report[2]['tags']) || isset($report[2]['stepped'])) !== [];
			}
			$untouched = $kept();
		}
		finally
		{
			if(is_file($path))
			{
				unlink($path);
			}
			wp_shim_reset();
		}
		
		return $refused === [51, 51, 51, 51, 51, 51, 52, 51, 51] && $untouched === [] && $tagged === false;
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
			foreach([$rules, $rules . Store::SECOND, $input, $script] as $path)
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
	 * it cannot check; with both files whole it refuses the exploit, the
	 * kernel's pull side (Kernel-pull.php) whole, missing or half written
	 * alike: a request judges off the kept record without loading it.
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
		$pull = (string)file_get_contents(self::PULL);
		// what the upgrade has copied of each kernel file: true whole, false nothing yet, a string the part written so far
		$states = [
			['Kernel.php' => true, 'Wordpress.php' => true, 'Kernel-pull.php' => true],
			['Kernel.php' => true, 'Wordpress.php' => false, 'Kernel-pull.php' => true],
			['Kernel.php' => false, 'Wordpress.php' => true, 'Kernel-pull.php' => true],
			['Kernel.php' => true, 'Wordpress.php' => substr($module, 0, (int)strpos($module, "'wordpress';")), 'Kernel-pull.php' => true],
			['Kernel.php' => true, 'Wordpress.php' => true, 'Kernel-pull.php' => false],
			['Kernel.php' => true, 'Wordpress.php' => true, 'Kernel-pull.php' => substr($pull, 0, (int)(strlen($pull) / 2))],
		];
		$files = ['Prepend.php', 'Adapter.php', 'Kernel.php', 'Wordpress.php', 'Kernel-pull.php'];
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
			foreach([$rules, $rules . Store::SECOND, $input, $script] as $path)
			{
				if(is_file($path))
				{
					unlink($path);
				}
			}
			rmdir($dir);
		}
		
		return $seen === ['ready 31 203.0.113.9', 'ready 31 203.0.113.9', 'not ready 0 203.0.113.9', 'not ready 0 203.0.113.9',
			'not ready 0 10.0.0.1', 'not ready 0 10.0.0.1', 'not ready 0 203.0.113.9', 'not ready 0 203.0.113.9',
			'ready 31 203.0.113.9', 'ready 31 203.0.113.9', 'ready 31 203.0.113.9', 'ready 31 203.0.113.9'];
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
	 * RULE: a quiet page never loads the spool: without APCu the Sender's
	 * flush learns there is none without its class, and how many reports a
	 * drain hands on is asked only where reports wait, where the one
	 * refusal is then handed on. In a process of its own without APCu,
	 * where no class is loaded before. Falsify: ask Spool::forSite() at
	 * every flush, or the drain's limit before the queue is known to hold
	 * anything — every page loads Spool.php.
	 */
	public function aQuietPageNeverLoadsTheSpool(): bool
	{
		$answer = (array)json_decode($this->stage('drain-quiet', PHP_BINARY, ['apc.enable_cli=0']), true);
		
		return $answer === ['apcu' => false, 'flushed' => false, 'quiet' => false, 'waiting' => true, 'handed' => 1];
	}
	
	/**
	 * RULE: a page drains the reports queued before WordPress once a second
	 * at most (DRAIN_EVERY): of two pages in one second only the first hands
	 * the queued refusal on, and the one queued after it waits for a later
	 * page. Through php-cgi; run again where the clock's second turned
	 * between the two pages. Falsify: drain without the interval — the
	 * second page hands its refusal on.
	 */
	public function aPageDrainsTheQueueOnceASecondAtMost(): bool
	{
		for($try = 0; $try < 3; $try++)
		{
			$answer = (array)json_decode($this->stage('drain-every', $this->cgiBinary()), true);
			$oneSecond = ($answer['seconds'][0] ?? 0) === ($answer['seconds'][1] ?? 1);
			if($oneSecond)
			{
				break;
			}
		}
		
		return Adapter::DRAIN_EVERY === 1 && $oneSecond && ($answer['handed'] ?? null) === [1, 1];
	}
	
	/**
	 * RULE: the queue's files that only a removal clears go at the end of a
	 * WP-Cron run alone, never at a page — a visitor's, an AJAX call, an
	 * admin's — where unlink() empties PHP's realpath cache and every slot
	 * would be opened and locked to tell. A WP-Cron run removes every empty
	 * slot, so a version rolled back to finds none. Two empty slots, 03 and
	 * 42, made again before each request. Through php-cgi. Falsify: tidy at
	 * every request's end — the front page removes them; tidy on wp-admin
	 * pages — the admin page opens and locks every slot, and 42 goes there;
	 * keep the 16 in WP-Cron — 03 stays there.
	 */
	public function theQueueIsTidiedOnlyWhereNoVisitorWaits(): bool
	{
		$answer = json_decode($this->stage('tidy-where', $this->cgiBinary()), true);
		
		return $answer === ['kept' => [[true, true], [true, true], [false, false], [true, true]]];
	}
	
	/**
	 * RULE: a request whose PHP prepends a stub of this plugin's notes it
	 * once (Adapter::STUB_SEEN), for the uninstall to keep that stub; a
	 * request with another program's prepend file, or none, notes nothing;
	 * where another pool's spelling of the stub is noted already, nothing is
	 * written. Through php-cgi. Falsify: note any prepend file — another
	 * program's keeps the stub at the uninstall; write it at every request —
	 * the second request writes again; write where the noted spelling
	 * differs — two pools write the option on every request in turn.
	 */
	public function aRequestNotesTheStubItsPhpPrepends(): bool
	{
		$cgi = $this->cgiBinary();
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-noted-' . uniqid();
		$stub = $dir . DIRECTORY_SEPARATOR . Adapter::DIR . DIRECTORY_SEPARATOR . Prepend::STUB;
		$other = $dir . DIRECTORY_SEPARATOR . 'wordfence-waf.php';
		mkdir(dirname($stub), 0700, true);
		file_put_contents($stub, "<?php\n");
		file_put_contents($other, "<?php\n");
		$answers = [];
		try
		{
			foreach([$stub, $other, ''] as $prepended)
			{
				$answers[] = json_decode($this->stage('note-stub', $cgi, $prepended === '' ? [] : ['auto_prepend_file=' . $prepended]), true)['noted'] ?? null;
			}
		}
		finally
		{
			unlink($stub);
			unlink($other);
			rmdir(dirname($stub));
			rmdir($dir);
		}
		
		$other = '/srv/other-pool/' . Adapter::DIR . '/' . Prepend::STUB;
		
		return $answers === [[[$stub, 1], [$stub, 1], [$other, 0]], [[null, 0], [null, 0], [$other, 0]], [[null, 0], [null, 0], [$other, 0]]];
	}
	
	/**
	 * RULE: the stub a request's PHP prepends is noted with the Shield off
	 * too, where the plugin builds no adapter at all: a site that switched
	 * the Shield off and keeps the prepend line in a front end's pool is
	 * known to the uninstall. Through php-cgi, the plugin booted as
	 * WordPress boots it. Falsify: note it in the adapter's judge alone —
	 * nothing is noted, and an uninstall from the dashboard deletes a stub
	 * the front end still prepends.
	 */
	public function aStubIsNotedWithTheShieldOff(): bool
	{
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-noted-off-' . uniqid();
		$stub = $dir . DIRECTORY_SEPARATOR . Adapter::DIR . DIRECTORY_SEPARATOR . Prepend::STUB;
		mkdir(dirname($stub), 0700, true);
		file_put_contents($stub, "<?php\n");
		try
		{
			// the site the plugin syncs its store under, outside the stage's own folder
			$answer = json_decode($this->stage('note-stub-off', $this->cgiBinary(), ['auto_prepend_file=' . $stub], ['site' => $dir . DIRECTORY_SEPARATOR . 'site']), true);
		}
		finally
		{
			$this->removed($dir);
		}
		
		return $answer === ['noted' => $stub, 'adapter' => false];
	}
	
	/**
	 * RULE: whether the web server hands out the store's files is asked of
	 * the site's own address in a WP-Cron run alone — never at a visitor's
	 * page or a wp-admin page — once a day, a time noted ahead of the clock
	 * counted as due: the consent and the ruleset by their addresses under
	 * the content folder, no redirect followed. The ruleset's JSON coming
	 * back is noted, and an administrator sees one notice naming it; a user
	 * without the capability none, and none once the server refuses.
	 * Through php-cgi and on the command line. Falsify: ask at every page's
	 * end — the front page asks; ask at every WP-Cron run — the second asks;
	 * count a time ahead as checked — the third asks nothing; show the
	 * notice to anyone — the user without the capability sees it; read the
	 * note by get_site_option() on a single site — the notice queries it.
	 */
	public function theStoreIsAskedForOverTheWebOnlyInWpCron(): bool
	{
		$cgi = json_decode($this->stage('exposure', $this->cgiBinary()), true);
		$cli = json_decode($this->stage('exposure', PHP_BINARY), true);
		// on a single site the notice reads the check's note among the autoloaded options, never by a query of its own
		$read = is_array($cgi) ? array_sum(array_column($cgi, 'read')) : -1;
		$base = 'https://site.example/wp-content/' . Adapter::DIR . '/';
		$both = [[$base . Prepend::CONSENT, 0], [$base . 'shield-cdcdcdcdcdcdcdcdcdcdcdcd.json', 0]];
		$notice = is_array($cgi) ? (string)($cgi[2]['notices'][0] ?? '') : '';
		$shapes = static fn(mixed $answers): array => array_map(static fn(array $answer): array => [$answer['asked'], $answer['noted'],
			array_map(static fn(string $text): bool => $text !== '', $answer['notices'])], is_array($answers) ? $answers : []);
		$expected = [
			[[], null, [false, false]],
			[[], null, [false, false]],
			[$both, ['shield-cdcdcdcdcdcdcdcdcdcdcdcd.json'], [true, false]],
			[[], ['shield-cdcdcdcdcdcdcdcdcdcdcdcd.json'], [true, false]],
			[$both, ['shield-cdcdcdcdcdcdcdcdcdcdcdcd.json'], [true, false]],
			[$both, [], [false, false]],
		];
		
		return $shapes($cgi) === $expected && $shapes($cli) === $expected && $read === 0
			&& str_contains($notice, 'shield-cdcdcdcdcdcdcdcdcdcdcdcd.json') && str_contains($notice, 'CODESAFE_STORE_DIR');
	}
	
	/**
	 * RULE: the store's address is the content folder's URL, else the site's,
	 * with the rest of its path, each part encoded; a store outside both has
	 * none. A file counts as handed out when it answers 200 with its own
	 * bytes: the consent's PHP exit (PHP does not run there), the ruleset's
	 * JSON (the folder's .htaccess is not read); an empty 200, a 403 or a
	 * 404 does not. Falsify: take any 200 — PHP's empty answer counts;
	 * look under the site's root first — a content folder of its own
	 * address is missed.
	 */
	public function aStoreFileCountsAsHandedOutByItsOwnBytes(): bool
	{
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-exposed-' . uniqid();
		$root = $dir . DIRECTORY_SEPARATOR . 'site';
		$content = $root . DIRECTORY_SEPARATOR . 'wp-content';
		$store = $content . DIRECTORY_SEPARATOR . 'ovos codesafe';
		$elsewhere = $dir . DIRECTORY_SEPARATOR . 'elsewhere';
		mkdir($store, 0700, true);
		mkdir($elsewhere, 0700, true);
		try
		{
			$bases = [[$content, 'https://cdn.example/content/'], [$root, 'https://site.example']];
			$urls = [Adapter::storeUrl($store, $bases), Adapter::storeUrl($store, [[$root, 'https://site.example']]), Adapter::storeUrl($elsewhere, $bases)];
			Prepend::writeConsent($store, ['detect' => true, 'enforce' => true, 'kill' => false, 'prefix' => '', 'root' => '', 'content' => '', 'plugins' => '',
				'uploads' => [], 'uploads_guard' => true, 'entries' => false, 'proxy_header' => '', 'proxies' => [], 'rest_prefix' => 'wp-json',
				'seal' => Kernel::sealKey(self::KEY), 'login_cookie' => '', 'rules' => 'shield-abababababababababababab.json']);
			$found = [];
			foreach([
				'php off' => [Prepend::CONSENT => [200, Prepend::GUARD . '{"detect":true}']],
				'htaccess ignored' => [Prepend::CONSENT => [200, ''], 'shield-abababababababababababab.json' => [200, '{"rules":[]}']],
				'denied' => [Prepend::CONSENT => [403, Prepend::GUARD], 'shield-abababababababababababab.json' => [403, '{']],
			] as $case => $answers)
			{
				$found[$case] = Adapter::exposedFiles($store, 'https://site.example/s', static fn(string $url): array => $answers[rawurldecode(basename($url))] ?? [404, '']);
			}
		}
		finally
		{
			foreach(array_diff(scandir($store) ?: [], ['.', '..']) as $name)
			{
				unlink($store . DIRECTORY_SEPARATOR . $name);
			}
			foreach([$store, $content, $root, $elsewhere, $dir] as $made)
			{
				rmdir($made);
			}
		}
		
		return $urls === ['https://cdn.example/content/ovos%20codesafe', 'https://site.example/wp-content/ovos%20codesafe', '']
			&& $found === ['php off' => [Prepend::CONSENT], 'htaccess ignored' => ['shield-abababababababababababab.json'], 'denied' => []];
	}
	
	/**
	 * RULE: a WP-Cron run on the command line (`php wp-cron.php`, WP-CLI),
	 * where no page drains, hands the reports queued before WordPress to the
	 * Sender, flushes it — its own shutdown flush ran before — and removes
	 * every empty slot; any other command does none of it. In a store that
	 * cannot lock, a page's drain hands nothing on and the WP-Cron run does.
	 * Falsify: return on the command line — the report waits for a page that
	 * may never come; skip the flush — it is handed on and never posted;
	 * let the page drain without the lock — it hands the report on.
	 */
	public function aCommandLineCronRunDrainsTheQueue(): bool
	{
		$answer = json_decode($this->stage('cli-cron', PHP_BINARY), true);
		
		return $answer === [['said' => 0], ['said' => 0, 'flushed' => 0, 'slots' => 1], ['said' => 1, 'flushed' => 1, 'slots' => 0]];
	}
	
	/**
	 * RULE: a steady front page keeps PHP's realpath cache whole: its sync,
	 * its judge, the drain that hands a waiting report on and the end of the
	 * request remove and rename nothing, a stub temp a dead writer left
	 * included, which only the end of a request that pulled removes. A path
	 * resolved before the page is still cached after each step. Through
	 * php-cgi. Falsify: drop the stub temps in the sync — the cache is
	 * emptied there; leave them past the pull — the earlier page's stays.
	 */
	public function aSteadyFrontPageKeepsTheRealpathCache(): bool
	{
		$answer = json_decode($this->stage('front-realpath', $this->cgiBinary()), true);
		
		return $answer === ['kept' => [true, true, true, true, true], 'handed' => 1, 'pruned' => true, 'left' => true];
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
	 * RULE: after a deactivation a request's sync switches the early layers
	 * on, the consent and the must-use file, unless its view of the active
	 * plugins is out of date: the lists it loaded name the plugin, by its
	 * main file in any folder, and the database's lists do not (on a
	 * network the network's list too, of its own network; on a single site
	 * never the network's). Behind a persistent object cache (where WordPress
	 * says there is one; without a drop-in it says nothing), also only
	 * where that cache's own copy does not name it, a list that is not
	 * autoloaded included, and the lists the request loaded are the ones it
	 * read first, though the cache keeps its fresh copy in their place.
	 * Wherever it cannot tell, the request writes
	 * as its settings say: lists that name no such plugin (a filter, a
	 * loader among the must-use plugins), lists or a database that cannot be
	 * read. The database is asked once for each write that would switch the
	 * layers on, and never where the layers are on already; an object in a
	 * stored list is never built. Through php-cgi, where the sync runs.
	 * Falsify: switch on as the settings say — the requests that loaded the
	 * plugin before WordPress saved its deactivation switch the layers on
	 * again; ask the request's own lists alone, or a persistent cache's copy
	 * read after its fresh one, or that cache's copy of the autoloaded
	 * options alone — the same; hold the layers off where the lists cannot
	 * be read — a site that loads the plugin another way keeps them off; ask
	 * the database on every request — every request pays a query.
	 */
	public function aRequestWhoseViewOfTheActivePluginsIsOutOfDateSwitchesNothingOn(): bool
	{
		$answer = json_decode($this->stage('switch-on', $this->cgiBinary()), true);
		// the consent on, the must-use file there, the database's reads
		$on = [true, true, 2];
		$off = [false, false, 2];
		
		return $answer === ['listed' => $on, 'saved' => $off, 'filter' => [true, true, 0], 'unreadable' => [true, true, 0], 'not-autoloaded' => $off,
			'failed' => $on, 'no-database' => [true, true, 0], 'not-a-list' => $on, 'objects' => $off, 'renamed' => $on, 'lookalike' => $off,
			'persistent-current' => [true, true, 0], 'persistent-saved' => $off, 'persistent-unreadable' => [true, true, 0], 'no-persistent-cache' => $off,
			'persistent-not-autoloaded' => $off, 'already-on' => [true, true, 0],
			'network' => [false, false, 4], 'network-listed' => [true, true, 4], 'network-site-list' => [false, false, 4], 'other-network' => [false, false, 4],
			'single-site' => $off,
			'single-site-cache' => [true, true, 0], 'woken' => false];
	}
	
	/**
	 * RULE: where the stub's directory cannot be made and the sync keeps the
	 * consent only where the data lives, a request whose view of the active
	 * plugins is out of date switches the consent on there neither; a
	 * current one, or one that loaded the plugin another way, does. Through
	 * php-cgi. Falsify: write the consent in that branch as the settings
	 * say — the layers come back on there after a deactivation.
	 */
	public function aRequestWhoseViewIsOutOfDateSwitchesNothingOnWhereOnlyTheDataDirectoryCanBeWritten(): bool
	{
		$answer = json_decode($this->stage('switch-on-unwritable', $this->cgiBinary()), true);
		
		return $answer === ['listed' => [true, false, 1], 'saved' => [false, false, 1], 'filter' => [true, false, 0]];
	}
	
	/**
	 * RULE: a request that switches nothing on costs what it always did: one
	 * read of the consent, no lock, no database; a settings change between
	 * two consents that are on, and a switch-off, read the file once more
	 * and take the lock to write it, the database still not asked; only a
	 * write that switches the layers on asks it, once for the must-use file
	 * and once for the consent. The three writers at init with nothing to
	 * change, or no consent to carry their field, read the file once each
	 * and take no lock. Through php-cgi, the store behind a wrapper that
	 * counts reads. Falsify: ask the database for every write — every
	 * settings change pays a query; take the lock or read again with nothing
	 * to write — every request pays for both, its writers at init too.
	 */
	public function aSyncPaysNothingMoreUnlessItSwitchesTheLayersOn(): bool
	{
		$answer = json_decode($this->stage('sync-cost', $this->cgiBinary()), true);
		// the writers: the consent's reads, the lock taken, the file changed or made, what the three answered
		$writers = static fn(int $reads): array => [$reads, false, false, [false, false, false]];
		
		// the consent's reads, the database's reads, the lock taken, the file changed
		return $answer === ['none' => [1, 0, false, false], 'settings' => [2, 0, true, true], 'off' => [2, 0, true, true], 'on' => [2, 2, true, true],
			'saved' => [2, 2, true, false], 'writers' => $writers(3), 'writers-no-consent' => $writers(0)];
	}
	
	/**
	 * RULE: where the must-use directory is there but the web server cannot
	 * write it, a request with the Shield on and no must-use file costs what
	 * it costs without the check of whether its view of the active plugins
	 * is out of date: the write fails as it always did, with no lock taken
	 * and no database query; where the directory can be written, the same
	 * request asks once under the lock and writes the file, or writes
	 * nothing where the database no longer lists the plugin, and leaves no
	 * temp file either way. Through php-cgi, the must-use directory behind a
	 * wrapper that can make it read-only. Falsify: ask before the file can
	 * be written — every request on such a site takes the lock and pays a
	 * query; drop the check — a request that loaded the plugin before a
	 * deactivation was saved writes the file back.
	 */
	public function aMustUseDirectoryThatCannotBeWrittenCostsNoLockAndNoQuery(): bool
	{
		$answer = json_decode($this->stage('mu-cost', $this->cgiBinary()), true);
		
		// the database's reads, the lock taken, the must-use file there, a temp left
		return $answer === ['unwritable' => [0, false, false, false], 'writable' => [1, true, true, false], 'saved' => [1, true, false, false]];
	}
	
	/**
	 * RULE: a deactivation writes the consent with every box off and then
	 * removes the must-use file, whatever the consent's write did; at the
	 * end of its request, where the database does not list the plugin, it
	 * switches both off once more after a request switched them on, and the
	 * must-use file goes only once a request that holds the consent's lock
	 * has written it; where the consent was removed and that request writes
	 * it on, the end writes it off once the request lets go; where the
	 * database still lists the plugin, both stay. Over a store whose
	 * consent throws at every read the must-use file goes all the same, only
	 * once a request that holds the lock has written it, and nothing throws.
	 * Falsify: remove the must-use file first — a request between the two
	 * writes the file back over the consent still on; remove it at the end
	 * without the lock — the file a request was writing comes back after
	 * the removal; look for a removed consent without the lock — the one a
	 * request was writing stays on; remove it only once the consent is
	 * written — a store that throws keeps the must-use stage judging after
	 * the deactivation.
	 */
	public function aDeactivationSwitchesTheLayersOffAndTheEndOfItsRequestAgain(): bool
	{
		$answer = json_decode($this->stage('deactivate', PHP_BINARY), true);
		
		// the hook: the consent on, the must-use file there, the file still there whenever the consent was read, the end hooked
		return $answer === ['hook' => [false, false, true, 1], 'saved' => [false, false], 'listed' => [true, true], 'held' => [false, false],
			'held-no-consent' => [false, false], 'throwing' => [false, false, false], 'throwing-held' => false];
	}
	
	/**
	 * RULE: where the web server cannot write the store directory, its files
	 * still the web server's, a deactivation still switches off the consent
	 * the early layers read there: it cannot be written whole, so it is
	 * written in place with every switch off, a consent that reads at once;
	 * the must-use file goes. Falsify: write the consent only where a store
	 * directory can be written — the early layers keep judging by the
	 * consent as it was, switches included; empty it — every request reads
	 * a consent that never decodes.
	 */
	public function aDeactivationSwitchesOffAConsentInAStoreThatCannotBeWritten(): bool
	{
		$answer = json_decode($this->stage('deactivate-readonly', PHP_BINARY), true);
		
		return is_array($answer) && $answer['store'] === '' && $answer['switches'] === [false, false, false] && $answer['size'] > 0 && $answer['mu'] === false;
	}
	
	/**
	 * RULE: where the deactivation and the uninstall run in one process (the
	 * hook, WordPress's save, uninstall.php, then the end of the request),
	 * the end of the request writes no consent and makes no lock file where
	 * the uninstall removed them, and still removes a must-use file a
	 * request wrote meanwhile. On a web server's request where nothing
	 * names the stub the directory goes; on the command line, as `wp plugin
	 * uninstall --deactivate` runs it, whose configuration says nothing of
	 * the web server's, the stub alone stays, inert, and WP-CLI is told
	 * which file and what to do. Through php-cgi and the command line.
	 * Falsify: write the consent off at the end whatever is there — a
	 * consent file comes back; take the lock for the must-use file all the
	 * same — its lock file comes back; skip the must-use file where the
	 * store is gone — it stays; keep the stub always — an inert stub tells
	 * of a line this site never had; read the command line's own
	 * configuration — the stub a front end prepends is deleted and every
	 * request fails; keep it without a word — nobody learns of the line.
	 */
	public function aDeactivationAndAnUninstallInOneProcessLeaveNothing(): bool
	{
		$fields = ['store' => 0, 'inert' => 0, 'mu' => 0, 'told' => 0];
		$web = array_intersect_key((array)json_decode($this->stage('deactivate-uninstall', $this->cgiBinary()), true), $fields);
		$cli = array_intersect_key((array)json_decode($this->stage('deactivate-uninstall', PHP_BINARY), true), $fields);
		
		return $web === ['store' => null, 'inert' => false, 'mu' => false, 'told' => []]
			&& $cli === ['store' => [Prepend::STUB], 'inert' => true, 'mu' => false, 'told' => [true]];
	}
	
	/**
	 * RULE: an uninstall, from the command line or the dashboard, keeps the
	 * stub, inert, where a configuration this request cannot see may name
	 * it: a request of the site noted its PHP prepending the stub (a front
	 * end's own pool or vhost), or the site's .user.ini names it; the note
	 * goes with the other options. Through php-cgi and the command line.
	 * Falsify: read this request's auto_prepend_file alone — the stub a
	 * front end prepends is deleted and its every request fails; leave the
	 * note behind — an option outlives the plugin.
	 */
	public function anUninstallKeepsTheStubWhereARequestOrTheSitesIniNamesIt(): bool
	{
		$kept = ['store' => [Prepend::STUB], 'inert' => true, 'noted' => false];
		$answers = [json_decode($this->stage('deactivate-uninstall', PHP_BINARY), true), json_decode($this->stage('deactivate-uninstall', $this->cgiBinary()), true)];
		
		return array_map(static fn(mixed $answer): array => array_intersect_key((array)$answer, ['noted' => 0, 'user-ini' => 0]), $answers)
			=== [['noted' => $kept, 'user-ini' => $kept], ['noted' => $kept, 'user-ini' => $kept]];
	}
	
	/**
	 * RULE: where no store directory can be named (no content directory, no
	 * CODESAFE_STORE_DIR), a deactivation still removes the must-use file an
	 * earlier sync wrote, and hooks nothing at the end of its request.
	 * Falsify: return before the must-use file where there is no store — the
	 * must-use stage keeps judging after the deactivation.
	 */
	public function aDeactivationWithNoStoreStillRemovesTheMustUseFile(): bool
	{
		$answer = json_decode($this->stage('deactivate-nostore', PHP_BINARY), true);
		
		return $answer === ['store' => ['', ''], 'mu' => [true, false], 'hooked' => 0];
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
	 * the adapter registers beside it and sends that report, once. Falsify:
	 * call claimAll() whatever Prepend is loaded — the Error is caught at
	 * plugins_loaded, and the layer's report and the request's tally are
	 * lost; or read Prepend::ADAPTER at register() — the plugin's start dies.
	 */
	public function anOlderPrependsOneReportReachesTheSender(): bool
	{
		$answer = json_decode($this->stage('older-prepend', PHP_BINARY), true);
		
		return $answer === ['claimAll' => false, 'registered' => true, 'sent' => [1, 0], 'said' => [[Verdict::KIND_OBSERVE, ['rule' => 8, 'layer' => 'prepend']]]];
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
	
	/**
	 * RULE: a due pull whose write the record's lock held off — another
	 * process holds it past the wait — counts as a failed pull: the next one
	 * waits RETRY, and the door is asked once. Falsify: count it as no
	 * failure — every request asks the door again while the lock is held.
	 */
	public function aPullTheRecordsLockHeldOffWaitsTheRetry(): bool
	{
		$lock = fopen($this->path . '.lock', 'c');
		$held = $lock !== false && flock($lock, LOCK_EX | LOCK_NB);
		try
		{
			$due = time() + Kernel::INTERVAL;
			$first = $this->kernel->pull(new Consent(true, false, false), $due);
			$second = $this->kernel->pull(new Consent(true, false, false), $due + 1);
		}
		finally
		{
			if($lock !== false)
			{
				flock($lock, LOCK_UN);
				fclose($lock);
			}
			unlink($this->path . '.lock');
		}
		
		return $held && $first === Kernel::PULL_LOCKED && $second === Kernel::PULL_SKIPPED && $this->pulls === 1;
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
	 * RULE: the hook's `sp:<id>` fields ride as the shield_spared section,
	 * the heartbeat's twin `sp:0` with them, and land in no other section; a
	 * hook without them (a kernel that does not count it) ships no
	 * shield_spared. Falsify: drop the `sp:` branch — the count goes nowhere
	 * and codesafe reads the site as one that does not count.
	 */
	public function rollupCarriesTheSparedCountAsItsOwnSection(): bool
	{
		$assembled = Rollup::assemble(29833333, Rollup::withExtra(['requests' => 3], static fn(int $minute): array => ['se:0' => 3, 'sp:0' => 3,
			'se:203' => 9, 'sm:203' => 2, 'sp:203' => 4], 29833333));
		$older = Rollup::assemble(29833333, Rollup::withExtra(['requests' => 3], static fn(int $minute): array => ['se:0' => 3,
			'se:203' => 9, 'sm:203' => 2], 29833333));
		
		return ($assembled['shield_spared'] ?? null) === [0 => 3, 203 => 4]
			&& ($assembled['shield_entry'] ?? null) === [0 => 3, 203 => 9] && ($assembled['shield_match'] ?? null) === [203 => 2]
			&& $assembled['status'] === [] && $assembled['routes'] === [] && $assembled['authed'] === [] && $assembled['requests'] === 3
			&& isset($older['shield_spared']) === false && ($older['shield_entry'] ?? null) === [0 => 3, 203 => 9];
	}
	
	/**
	 * RULE: a rule's spared requests leave as `sp:<id>`, the heartbeat's
	 * twin as `sp:0` beside `se:0`; a row without `spared` (an older kernel,
	 * another plugin's copy loaded first) sends no such field and raises no
	 * notice, and an outcome HIT_FIELDS does not name (a newer kernel's) is
	 * dropped. Falsify: leave `sp:` out of HIT_FIELDS — the site never sends
	 * the count and no rule earns its block by evidence.
	 */
	public function theSparedCountLeavesAsItsFieldAndAKernelWithoutItSendsNone(): bool
	{
		$counting = Adapter::hitFields([
			0 => ['observe' => 0, 'block' => 0, 'entry' => 7, 'match' => 0, 'authed' => 0, 'spared' => 7],
			6 => ['observe' => 0, 'block' => 0, 'entry' => 5, 'match' => 1, 'authed' => 0, 'spared' => 3],
			8 => ['observe' => 1, 'block' => 0, 'entry' => 2, 'match' => 0, 'authed' => 0, 'spared' => 0],
		]);
		ksort($counting);
		$older = Adapter::hitFields([
			0 => ['observe' => 0, 'block' => 0, 'entry' => 7, 'match' => 0, 'authed' => 0],
			6 => ['observe' => 0, 'block' => 0, 'entry' => 5, 'match' => 1, 'authed' => 0],
		]);
		ksort($older);
		$newer = Adapter::hitFields([6 => ['entry' => 5, 'spared' => 3, 'later' => 9]]);
		
		return $counting === ['se:0' => 7, 'se:6' => 5, 'se:8' => 2, 'sm:6' => 1, 'so:8' => 1, 'sp:0' => 7, 'sp:6' => 3]
			&& $older === ['se:0' => 7, 'se:6' => 5, 'sm:6' => 1]
			&& $newer === ['se:6' => 5, 'sp:6' => 3]
			&& Adapter::hitFields([]) === [];
	}
	
	/**
	 * RULE: a rule's requests held only on what the kernel could not read
	 * whole leave as `su:<id>` (HIT_FIELDS) and ride as the shield_unread
	 * section, in no other; a row without `unread` (a kernel that does not
	 * count it) sends no such field and its fragment no such section.
	 * Falsify: drop `su:` from HIT_FIELDS or its branch from the rollup — the
	 * count never reaches codesafe.
	 */
	public function theUnreadCountLeavesAsItsOwnSection(): bool
	{
		$row = ['observe' => 1, 'block' => 0, 'entry' => 1, 'match' => 0, 'authed' => 0, 'spared' => 0];
		$fields = Adapter::hitFields([7 => $row + ['unread' => 2]]);
		$older = Adapter::hitFields([7 => $row]);
		$minute = 29833333;
		// a fragment as the flush assembles it, the hook handing these fields
		$shipped = static fn(array $hits): array => Rollup::assemble($minute,
			Rollup::withExtra(['requests' => 3], static fn(): array => $hits, $minute));
		$assembled = $shipped($fields);
		$plain = $shipped($older);
		
		return $fields === ['so:7' => 1, 'se:7' => 1, 'su:7' => 2]
			&& $older === ['so:7' => 1, 'se:7' => 1]
			&& ($assembled['shield_unread'] ?? null) === [7 => 2]
			&& ($assembled['shield_entry'] ?? null) === [7 => 1]
			&& isset($assembled['shield_match']) === false
			&& isset($plain['shield_unread']) === false
			&& ($plain['shield_entry'] ?? null) === [7 => 1];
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
	 * CLI, or php-cgi with no ini but the $ini settings, $given handed on
	 * beside the mode; what it printed, the CGI headers left out
	 *
	 * @param list<string> $ini
	 * @param array<string, mixed> $given
	 */
	protected function stage(
		string $mode,
		string $binary,
		array $ini = [],
		array $given = [],
	): string
	{
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'adapter-stage.file.php';
		$dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-adapter-stage-' . uniqid();
		mkdir($dir, 0700, true);
		$cgi = str_contains(basename($binary), 'cgi');
		$environment = ['OVOS_ADAPTER_STAGE' => (string)json_encode(['mode' => $mode, 'dir' => $dir] + $given)]
			+ ($cgi ? ['GATEWAY_INTERFACE' => 'CGI/1.1', 'SCRIPT_FILENAME' => $file, 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/x.php'] : []);
		// Windows' own libraries need it in any process
		if(getenv('SYSTEMROOT') !== false)
		{
			$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
		}
		// no OPcache: on Windows a php-cgi runs the code another php-cgi alive at that moment cached, and code cached while other functions
		// were disabled calls the wrong ones
		$command = $cgi ? [$binary, '-n', '-d', 'cgi.force_redirect=0', '-d', 'opcache.enable=0'] : [$binary, '-d', 'opcache.enable_cli=0', $file];
		// each setting after the binary's own first one: before the script on the command line
		foreach($ini as $setting)
		{
			array_splice($command, $cgi ? 2 : 1, 0, ['-d', $setting]);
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
	
	/** $path removed with all it holds; a link is removed, never followed */
	protected function removed(
		string $path,
	): void
	{
		if(is_dir($path) && is_link($path) === false)
		{
			foreach(array_diff((array)scandir($path), ['.', '..']) as $name)
			{
				$this->removed($path . DIRECTORY_SEPARATOR . $name);
			}
			rmdir($path);
			
			return;
		}
		if(is_file($path) || is_link($path))
		{
			unlink($path);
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

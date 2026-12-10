<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Codesafe\Shield\Store;
use Ovos\Codesafe\Shield\Wordpress;
use Ovos\Test;
use Ovos\Test\Internal;

use function fclose;
use function getenv;
use function in_array;
use function intdiv;
use function is_dir;
use function is_resource;
use function json_decode;
use function json_encode;
use function mkdir;
use function preg_match;
use function proc_close;
use function proc_open;
use function rmdir;
use function scandir;
use function stream_get_contents;
use function strlen;
use function sys_get_temp_dir;
use function time;
use function uniqid;
use function unlink;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;
use const PHP_BINARY;
use const PHP_INT_MAX;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
// the kernel file holds Facts, Store and Ruleset beside Kernel: the adapter's require brings it
require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Adapter.php';

/**
 * The decoy a WordPress site shows (Adapter::robotsLine(), baitLine(),
 * baitStatus(), baitSignedIn()): the path in the robots answer for every
 * reader, and in a response header for a caller WordPress settled as no
 * one: the caller's own path where no cache keeps the answer, the robots
 * answer's path on a missing page. Tests\Shield\KernelDecoy in the
 * console's repository holds the derivation.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class ShieldDecoy extends Test
{
	/** the project key: the decoy's word is derived from it */
	public const string KEY = 'secret-key';
	
	protected const string WORD = 'b2bf7e993409f962';
	
	protected const string IP = '203.0.113.9';
	
	protected string $dir;
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		$this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-decoy-' . uniqid();
		mkdir($this->dir, 0700, true);
	}
	
	#[Internal]
	public function finalize(): void
	{
		wp_shim_reset();
		foreach(scandir($this->dir) ?: [] as $name)
		{
			if($name !== '.' && $name !== '..')
			{
				unlink($this->dir . DIRECTORY_SEPARATOR . $name);
			}
		}
		if(is_dir($this->dir))
		{
			rmdir($this->dir);
		}
	}
	
	/**
	 * RULE: a request by no one that is neither a GET nor a HEAD carries the
	 * decoy's header from the moment WordPress settled its caller:
	 * `X-Debug-Link: /_debug/<word><suffix>`, the suffix this hour's for the
	 * address the Sender reports, also where WordPress answers it 404. A page
	 * asked by GET carries none until its status says 400 or more
	 * (status_header), then the robots line's path, `/_debug/<word>`, the
	 * same for a caller at another address: a cache may keep a missing page
	 * and hand it to the next caller. It loses the header again when the
	 * status goes back below; the filter's value goes back as it came.
	 * Falsify: hand it at plugins_loaded whatever the method — every cached
	 * page shows the first caller's path to all the others; hand a missing
	 * page the caller's own path — a cached 404 does the same.
	 */
	public function aWriteCarriesTheCallersPathAMissingPageTheSharedOneAndAPageNone(): bool
	{
		$lines = $this->lines();
		$shared = 'X-Debug-Link: /_debug/' . self::WORD;
		$post = $this->adapter();
		$post->judgeRequest($this->request('POST', '/wp-comments-post.php'), self::anonymous(), self::IP, 'wp-json');
		$written = $post->bait();
		$post->baitStatus('HTTP/1.1 404 Not Found', 404);
		$page = $this->adapter();
		$page->judgeRequest($this->request('GET', '/a-page/'), self::anonymous(), self::IP, 'wp-json');
		$before = $page->bait();
		$kept = $page->baitStatus('HTTP/1.1 404 Not Found', 404);
		$missing = $page->bait();
		$page->baitStatus('HTTP/1.1 200 OK', '200');
		$other = $this->adapter();
		$other->judgeRequest($this->request('GET', '/a-page/'), self::anonymous(), '198.51.100.7', 'wp-json');
		$other->baitStatus('HTTP/1.1 404 Not Found', 404);
		
		return in_array($written, $lines, true)
			&& preg_match('~^X-Debug-Link: /_debug/[0-9a-f]{23}\z~', (string)$written) === 1
			&& $post->bait() === $written
			&& $before === null
			&& $kept === 'HTTP/1.1 404 Not Found'
			&& $missing === $shared
			&& $other->bait() === $shared
			&& $page->bait() === null
			&& $page->baitLine(500) === $shared
			&& $page->baitLine() === null;
	}
	
	/**
	 * RULE: the header goes only to a caller WordPress settled as no one: a
	 * signed-in caller gets none on any answer; one whose credentials
	 * WordPress has not read yet gets none while the request is held, and
	 * one once WordPress names no user for it; a request the Shield refuses
	 * gets none, also on the refusal's own status; and with detection off
	 * nothing is handed. Falsify: hand it before the caller is settled — a
	 * script signed in by an application password is shown a path whose
	 * touch lists its address.
	 */
	public function onlyACallerSettledAsNoOneIsHandedTheHeader(): bool
	{
		$lines = $this->lines();
		$member = $this->adapter();
		$signedIn = ['authed' => true, 'user' => 'user:5', 'can' => static fn(string $capability): bool => true, 'nonce' => null, 'known' => true];
		$member->judgeRequest($this->request('POST', '/wp-admin/admin-ajax.php'), $signedIn, self::IP, 'wp-json');
		$member->baitStatus('', 404);
		$token = $this->adapter();
		$unknown = ['known' => false] + self::anonymous();
		$held = $token->judgeRequest($this->request('POST', '/wp-json/wp/v2/posts'), $unknown, self::IP, 'wp-json');
		$token->baitStatus('', 401);
		$waiting = $token->bait();
		$token->judgeAgain(null, self::anonymous());
		$blocking = ['id' => 7, 'kind' => 'match', 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'uri', 'op' => 'contains',
			'value' => '/evil', 'ci' => true, 'mode' => 'block', 'expires_at' => null];
		$refused = $this->adapter([$blocking]);
		$verdict = $refused->judgeRequest($this->request('POST', '/evil'), self::anonymous(), self::IP, 'wp-json');
		$refused->baitStatus('', 403);
		$off = $this->adapter([], $this->config(detect: false));
		$off->judgeRequest($this->request('POST', '/x'), self::anonymous(), self::IP, 'wp-json');
		
		return $member->bait() === null
			&& $held === null
			&& $waiting === null
			&& in_array($token->bait(), $lines, true)
			&& $verdict?->isBlock() === true
			&& $refused->bait() === null
			&& $off->bait() === null;
	}
	
	/**
	 * RULE: an answer that turns into a redirect loses the header
	 * (wp_redirect, and status_header with a 3xx), and so does one on which
	 * the caller signs in (set_logged_in_cookie), for good: a later status
	 * hands none. The location goes back as it came. Falsify: keep it on a
	 * sign-in's answer — the person who just signed in carries a path whose
	 * touch lists them.
	 */
	public function aRedirectAndASignInTakeTheHeaderOff(): bool
	{
		$lines = $this->lines();
		$moved = $this->adapter();
		$moved->judgeRequest($this->request('POST', '/wp-comments-post.php'), self::anonymous(), self::IP, 'wp-json');
		$handed = $moved->bait();
		$location = $moved->baitStatus('https://site.example/a-page/#comment-5', 302);
		$afterRedirect = $moved->bait();
		$login = $this->adapter();
		$login->judgeRequest($this->request('POST', '/wp-login.php'), self::anonymous(), self::IP, 'wp-json');
		$offered = $login->bait();
		$login->baitSignedIn();
		$afterSignIn = $login->bait();
		$login->baitStatus('', 500);
		
		return in_array($handed, $lines, true)
			&& $location === 'https://site.example/a-page/#comment-5'
			&& $afterRedirect === null
			&& in_array($offered, $lines, true)
			&& $afterSignIn === null
			&& $login->bait() === null;
	}
	
	/**
	 * RULE: a request a layer before WordPress judged and passed is handed
	 * the header like any other once the adapter tallies it for the caller
	 * WordPress runs it as, a held one once WordPress names no user for it;
	 * and the adapter's next request starts without the one before it: held
	 * for its caller, it carries nothing on any status. Falsify: keep the
	 * settled caller across requests — a long-running process hands the
	 * next request a header for the caller before it.
	 */
	public function aRequestAnEarlierLayerPassedIsHandedTheHeaderToo(): bool
	{
		$lines = $this->lines();
		$adapter = $this->adapter();
		$adapter->tallyRequest($this->request('POST', '/xmlrpc.php'), self::anonymous(), self::IP, 'wp-json');
		$tallied = $adapter->bait();
		$unknown = ['known' => false] + self::anonymous();
		$adapter->tallyRequest($this->request('POST', '/wp-json/wp/v2/posts'), $unknown, '198.51.100.7', 'wp-json');
		$adapter->baitStatus('', 404);
		$held = [$adapter->bait(), $adapter->baitLine(404)];
		$adapter->judgeAgain(null, self::anonymous());
		
		return in_array($tallied, $lines, true)
			&& $held === [null, null]
			&& in_array($adapter->bait(), $this->lines('198.51.100.7'), true)
			&& in_array($adapter->bait(), $lines, true) === false;
	}
	
	/**
	 * RULE: the robots answer disallows the decoy's path for every reader in
	 * a group of its own after the text WordPress made, which stays byte
	 * for byte. With the Shield off, without a key, or for a value that is no
	 * text the answer goes back as it came. The line holds the word alone:
	 * no suffix, the same for every reader. Falsify: add it with the Shield
	 * off — a site whose owner switched the Shield off still shows a path
	 * that no rule watches.
	 */
	public function theRobotsAnswerDisallowsTheDecoysPath(): bool
	{
		$made = "User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\n\nSitemap: https://site.example/wp-sitemap.xml\n";
		$group = "\nUser-agent: *\nDisallow: /_debug/" . self::WORD . "\n";
		$adapter = $this->adapter();
		$atRoot = $adapter->robotsLine($made);
		$unended = $adapter->robotsLine('Disallow: /x');
		$off = $this->adapter([], $this->config(detect: false))->robotsLine($made);
		$killed = $this->adapter([], $this->config(kill: true))->robotsLine($made);
		$keyless = $this->adapter([], $this->config(key: ''))->robotsLine($made);
		
		return $atRoot === $made . $group
			&& $unended === 'Disallow: /x' . $group
			&& $off === $made
			&& $killed === $made
			&& $keyless === $made
			&& $adapter->robotsLine(false) === false
			&& $adapter->robotsLine(null) === null;
	}
	
	/**
	 * RULE: a site served under a folder shows the decoy under that folder,
	 * in the robots answer and in the header alike: the address WordPress
	 * gives as the site's home, without its closing slash. Falsify: show the
	 * path at the host's root — the touch reaches another site of the host,
	 * or none, and this site's rule never sees it.
	 */
	public function aSiteUnderAFolderShowsTheDecoyUnderIt(): bool
	{
		$answer = $this->stage('decoy-folder');
		$word = (string)($answer['word'] ?? '');
		
		return strlen($word) === 16
			&& ($answer['robots'] ?? '') === "User-agent: *\n\nUser-agent: *\nDisallow: /blog/_debug/" . $word . "\n"
			&& preg_match('~^X-Debug-Link: /blog/_debug/' . $word . '[0-9a-f]{7}\z~', (string)($answer['header'] ?? '')) === 1;
	}
	
	/**
	 * RULE: the adapter hooks the robots answer and the answer's status
	 * behind every other callback (PHP_INT_MAX), so the line stands under
	 * whatever another plugin made of the text, and the header follows the
	 * status the answer ends with; the status and the location reach it with
	 * the filter's value. Falsify: hook status_header with one argument —
	 * the status never arrives, and a missing page carries no header.
	 */
	public function theDecoysHooksAreRegistered(): bool
	{
		$adapter = $this->adapter();
		$adapter->register();
		$hooked = $GLOBALS['wp']['hooked'];
		
		return in_array(['robots_txt', [$adapter, 'robotsLine'], PHP_INT_MAX, 1], $hooked, true)
			&& in_array(['status_header', [$adapter, 'baitStatus'], PHP_INT_MAX, 2], $hooked, true)
			&& in_array(['wp_redirect', [$adapter, 'baitStatus'], PHP_INT_MAX, 2], $hooked, true)
			&& in_array(['set_logged_in_cookie', [$adapter, 'baitSignedIn'], 10, 1], $hooked, true);
	}
	
	/** tests/files/adapter-stage.file.php in a process of its own, in mode $mode: its output decoded */
	protected function stage(
		string $mode,
	): mixed
	{
		$file = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'adapter-stage.file.php';
		$environment = ['OVOS_ADAPTER_STAGE' => (string)json_encode(['mode' => $mode, 'dir' => $this->dir])];
		// Windows' own libraries need it in any process
		if(getenv('SYSTEMROOT') !== false)
		{
			$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
		}
		$pipes = [];
		$streams = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
		$command = [PHP_BINARY, '-d', 'opcache.enable_cli=0', $file];
		$process = proc_open($command, $streams, $pipes, $this->dir, $environment);
		if(is_resource($process) === false)
		{
			return null;
		}
		$output = (string)stream_get_contents($pipes[1]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		proc_close($process);
		
		return json_decode($output, true);
	}
	
	/** the header lines for $ip in the hour the test began and the one after, should it end past the hour */
	protected function lines(
		string $ip = self::IP,
	): array
	{
		$lines = [];
		foreach([time(), time() + 3600] as $at)
		{
			$suffix = Kernel::decoySuffix(self::KEY, $ip, intdiv($at, 3600) * 3600);
			$lines[] = 'X-Debug-Link: /_debug/' . self::WORD . $suffix;
		}
		
		return $lines;
	}
	
	/** a request as plugins_loaded reads one: the server parameters, the query, the form, the cookies and the uploads */
	protected function request(
		string $method,
		string $uri,
	): array
	{
		$server = ['REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri, 'HTTP_USER_AGENT' => 'fx-decoy/1.0', 'REMOTE_ADDR' => self::IP];
		
		return [$server, [], [], [], []];
	}
	
	/** the caller WordPress runs a request as when no one is signed in */
	protected static function anonymous(): array
	{
		return ['authed' => false, 'user' => '', 'can' => static fn(string $capability): bool => false, 'nonce' => null, 'known' => true];
	}
	
	/** an adapter whose kernel holds the configuration's key and judges with these rules */
	protected function adapter(
		array $rules = [],
		?Config $config = null,
	): Adapter
	{
		$config ??= $this->config();
		$store = new Store($this->dir . DIRECTORY_SEPARATOR . 'shield-' . uniqid() . '.json', 'shield-decoy-' . uniqid());
		$payload = ['contract' => 1, 'dialect' => 're2-2026', 'project' => 'harness', 'rules' => $rules];
		$ruleset = Ruleset::fromPayload($payload, time(), platforms: [new Wordpress]);
		$store->write($ruleset->toRecord(Kernel::sealKey($config->apiKey())));
		$kernel = new Kernel(
			'',
			$config->apiKey(),
			$store,
			static fn(): array => ['status' => 0, 'headers' => [], 'body' => ''],
			static function(): void
			{
			},
			platforms: [new Wordpress],
		);
		
		return new Adapter($config, new Sender(new Config), $kernel);
	}
	
	/** the plugin's switch, its key and the site owner's three, as given */
	protected function config(
		string $key = self::KEY,
		bool $detect = true,
		bool $kill = false,
	): Config
	{
		return new class($key, $detect, $kill) extends Config
		{
			public function __construct(
				public string $key,
				public bool $detects,
				public bool $killed,
			)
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
				return $this->key;
			}
			
			public function shieldDetect(): bool
			{
				return $this->detects;
			}
			
			public function shieldEnforce(): bool
			{
				return true;
			}
			
			public function shieldKill(): bool
			{
				return $this->killed;
			}
		};
	}
}

<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Code as PluginCode;
use Ovos\Codesafe\Config;
use Ovos\Codesafe\Flagged as PluginFlagged;
use Ovos\Codesafe\Hello;
use Ovos\Codesafe\Plugin;
use Ovos\Codesafe\ScanRunner as PluginScanRunner;
use Ovos\Codesafe\Secrets;
use Ovos\Codesafe\Sender;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;
use Ovos\Test\Internal;
use RuntimeException;
use Tests\Files\TestFlagged;
use Tests\Files\TestFlaggedConfig;

use function array_column;
use function array_fill;
use function array_keys;
use function array_map;
use function base64_decode;
use function clearstatcache;
use function count;
use function define;
use function defined;
use function dirname;
use function exec;
use function explode;
use function file_get_contents;
use function file_put_contents;
use function getenv;
use function gzdecode;
use function hash;
use function implode;
use function in_array;
use function is_dir;
use function is_file;
use function is_link;
use function is_string;
use function json_decode;
use function json_encode;
use function mkdir;
use function ob_get_clean;
use function ob_start;
use function preg_match;
use function preg_match_all;
use function realpath;
use function rmdir;
use function scandir;
use function str_contains;
use function str_repeat;
use function str_replace;
use function strlen;
use function strpos;
use function symlink;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'TestFlagged.file.php';

/**
 * A flagged file sent when codesafe asks for it (Flagged): which asks are
 * heard, what is sent and what stays, and the one post that answers.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class Flagged extends Test
{
	protected const string URL = 'https://codesafe.invalid';
	
	/** a database password as wp-config.php would define it */
	protected const string SECRET = 'zz-Flagged-Db-Password-91';
	
	/** a value too short to mask */
	protected const string SHORT = 'zz-7ch';
	
	protected const string SHELL = "<?php @eval(\$_POST['zz']);\n";
	
	protected const string PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----\n";
	
	protected string $tree = '';
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		PluginScanRunner::onFlagged(null);
		defined('TESTS_FLAGGED_SECRET') || define('TESTS_FLAGGED_SECRET', self::SECRET);
		defined('TESTS_FLAGGED_SHORT') || define('TESTS_FLAGGED_SHORT', self::SHORT);
		defined('TESTS_FLAGGED_FALSE') || define('TESTS_FLAGGED_FALSE', false);
		$this->tree = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-flagged-' . uniqid();
		$this->put('root/wp-content/uploads/2026/09/x.php', self::SHELL);
	}
	
	#[Internal]
	public function finalize(): void
	{
		PluginScanRunner::onFlagged(null);
		
		if($this->tree !== '')
		{
			$this->remove($this->tree);
			$this->tree = '';
		}
	}
	
	/**
	 * RULE: an ask is an area that holds files and a relative path whose
	 * every step can be a file's name; one answer's first ASKS are heard, a
	 * place once, and ASKS a request at most.
	 * Falsify: take the path as it came — `../../wp-config.php` is read
	 * from outside the area.
	 */
	public function anAskIsHeardOnlyWhereItNamesAFileInsideAnArea(): bool
	{
		$forms = [
			'a file' => ['area' => 'uploads', 'path' => '2026/09/x.php'],
			'the longest path' => ['area' => 'core', 'path' => str_repeat('a', PluginFlagged::PATH_BYTES)],
			'the database' => ['area' => 'database', 'path' => 'options/siteurl'],
			'an area of no report' => ['area' => 'mu', 'path' => 'a.php'],
			'no area' => ['path' => 'a.php'],
			'no path' => ['area' => 'uploads'],
			'an empty path' => ['area' => 'uploads', 'path' => ''],
			'a path that climbs' => ['area' => 'uploads', 'path' => '../../wp-config.php'],
			'a climb inside' => ['area' => 'uploads', 'path' => 'a/../../b.php'],
			'a path from the root' => ['area' => 'root', 'path' => '/etc/passwd'],
			'an empty step' => ['area' => 'uploads', 'path' => 'a//b.php'],
			'a backslash' => ['area' => 'uploads', 'path' => 'a\\..\\b.php'],
			'a control character' => ['area' => 'uploads', 'path' => "a\x00.php"],
			'a path too long' => ['area' => 'core', 'path' => str_repeat('a', PluginFlagged::PATH_BYTES + 1)],
			'a number' => ['area' => 'uploads', 'path' => 7],
			'a word' => 'uploads:2026/09/x.php',
		];
		$heard = array_map(static fn(mixed $entry): bool => PluginFlagged::ask($entry) !== null, $forms);
		$flagged = $this->flagged();
		$many = [];
		
		foreach(['a', 'a', 'b', '../c', 'd', 'e', 'f', 'g'] as $name)
		{
			$many[] = ['area' => 'uploads', 'path' => $name . '.php', 'more' => 'dropped'];
		}
		
		$flagged->hear($many);
		$first = $flagged->asked();
		$flagged->hear('no list');
		$keyed = ['uploads' => ['area' => 'uploads', 'path' => 'h.php'], ['area' => 'uploads', 'path' => 'i.php']];
		$flagged->hear($keyed);
		$second = $flagged->asked();
		$flagged->hear([['area' => 'uploads', 'path' => 'j.php'], ['area' => 'uploads', 'path' => 'k.php']]);
		$third = $flagged->asked();
		
		return array_keys($heard, true, true) === ['a file', 'the longest path']
			&& PluginFlagged::ask($forms['a file']) === ['area' => 'uploads', 'path' => '2026/09/x.php']
			&& array_column($first, 'path') === ['a.php', 'b.php', 'd.php']
			&& array_keys($first[0]) === ['area', 'path']
			&& array_column($second, 'path') === ['a.php', 'b.php', 'd.php', 'h.php', 'i.php']
			&& $third === $second
			&& PluginFlagged::ASKS === 5;
	}
	
	/**
	 * RULE: a file asked for is sent as its bytes, gzipped where PHP can,
	 * with the hash of what is sent; a value of wp-config.php's secrets or
	 * the site's codesafe key that the file spells out is masked, a value
	 * under SECRET_BYTES is not. A file of FILE_BYTES is sent.
	 * Falsify: send the bytes as they are — a script that copied the
	 * database password carries it to codesafe and on to a model.
	 */
	public function aFileIsSentWithItsHashAndTheSitesSecretsMasked(): bool
	{
		$key = str_repeat('a', 64);
		$bytes = "<?php // " . self::SECRET . "\n\$k = '" . $key . "'; \$s = '" . self::SHORT . "'; // "
			. self::SECRET . "\n";
		$masked = str_replace([self::SECRET, $key], PluginFlagged::MASK, $bytes);
		$this->put('root/wp-content/uploads/2026/09/copied.php', $bytes);
		$this->put('root/wp-includes/version.php', "<?php\n\$wp_version = '7.1';\n");
		$this->put('root/wp-content/plugins/akismet/akismet.php', str_repeat('b', PluginFlagged::FILE_BYTES));
		$asks = [
			['area' => 'uploads', 'path' => '2026/09/copied.php'],
			['area' => 'core', 'path' => 'wp-includes/version.php'],
			['area' => 'plugins', 'path' => 'akismet/akismet.php'],
			['area' => 'root', 'path' => 'wp-includes/version.php'],
			['area' => 'content', 'path' => 'uploads/2026/09/x.php'],
		];
		$flagged = $this->flagged();
		$post = $flagged->answer($asks);
		$plain = $this->flagged();
		$plain->hasZlib = false;
		$raw = $plain->answer([$asks[0]])['files'][0];
		$unpacked = static fn(array $file): string => (string)gzdecode((string)base64_decode($file['gz'], true));
		$sent = array_map($unpacked, $post['files']);
		$hashes = array_map(static fn(string $text): string => hash('sha256', $text), $sent);
		
		return $post['platform'] === 'wordpress'
			&& $post['client'] === 'wordpress/' . Plugin::VERSION
			&& $post['withheld'] === []
			&& array_keys($post) === ['platform', 'client', 'files', 'withheld']
			&& array_map(array_keys(...), $post['files']) === array_fill(0, 5, ['area', 'path', 'sha256', 'gz'])
			&& array_column($post['files'], 'path') === array_column($asks, 'path')
			&& array_column($post['files'], 'area') === array_column($asks, 'area')
			&& $sent[0] === $masked
			&& str_contains($masked, self::SECRET) === false
			&& str_contains($masked, $key) === false
			&& str_contains($masked, self::SHORT)
			&& $sent[1] === "<?php\n\$wp_version = '7.1';\n"
			&& strlen($sent[2]) === PluginFlagged::FILE_BYTES
			&& $sent[3] === $sent[1]
			&& $sent[4] === self::SHELL
			&& array_column($post['files'], 'sha256') === $hashes
			&& array_keys($raw) === ['area', 'path', 'sha256', 'raw']
			&& base64_decode($raw['raw'], true) === $masked
			&& $raw['sha256'] === $hashes[0]
			&& $flagged->masks() === [$key, self::SECRET]
			&& PluginFlagged::masked('ab abcd', ['ab', 'abcd']) === PluginFlagged::MASK . ' ' . PluginFlagged::MASK;
	}
	
	/**
	 * RULE: a file with a credential's name, a copy of one, a copy of
	 * WordPress's configuration under any name, a database's dump, a log, an
	 * archive, a file in a folder of credentials or of a repository, or one
	 * with a private key in its bytes stays, and so does one larger than
	 * FILE_BYTES; a file PHP cannot read is answered as unreadable, and one
	 * that is gone, emptied, a folder, or reached through a link as gone.
	 * Each is answered with its word and none of its bytes. A script hidden
	 * behind a dot, or one that wears a dump's name in front of `.php`, is
	 * no credential and is sent.
	 * Falsify: withhold by the bytes alone — wp-config.php leaves the site.
	 */
	public function whatMustStayOnTheSiteStaysAndIsAnsweredWithItsWord(): bool
	{
		$outside = $this->tree . DIRECTORY_SEPARATOR . 'outside';
		$this->put('outside/passwd.php', '<?php // outside the areas');
		$uploads = $this->tree . '/root/wp-content/uploads/';
		$stays = [
			'uploads:wp-config.php' => PluginFlagged::SENSITIVE,
			'uploads:backup/.env' => PluginFlagged::SENSITIVE,
			'uploads:backup/.ENV.local' => PluginFlagged::SENSITIVE,
			'uploads:.id_rsa' => PluginFlagged::SENSITIVE,
			'uploads:.npmrc' => PluginFlagged::SENSITIVE,
			'uploads:.NPMRC' => PluginFlagged::SENSITIVE,
			'content:.ssh/known.php' => PluginFlagged::SENSITIVE,
			'content:.SSH/known.php' => PluginFlagged::SENSITIVE,
			'content:secrets/a.php' => PluginFlagged::SENSITIVE,
			'content:.Secrets/a.php' => PluginFlagged::SENSITIVE,
			'uploads:key.php' => PluginFlagged::SENSITIVE,
			// a copy holds the credentials of its day, which no mask knows
			'uploads:wp-config.php.bak' => PluginFlagged::SENSITIVE,
			'uploads:wp-config.old' => PluginFlagged::SENSITIVE,
			'uploads:.wp-config.php.swp' => PluginFlagged::SENSITIVE,
			'uploads:old-WP-Config.php' => PluginFlagged::SENSITIVE,
			'uploads:config.php.bak' => PluginFlagged::SENSITIVE,
			'uploads:settings.php.old.1' => PluginFlagged::SENSITIVE,
			'uploads:id_rsa.1' => PluginFlagged::SENSITIVE,
			// a site's data whole
			'uploads:dump.sql' => PluginFlagged::SENSITIVE,
			'uploads:backup.SQL.gz' => PluginFlagged::SENSITIVE,
			'uploads:dump.sql.zst' => PluginFlagged::SENSITIVE,
			'uploads:site.zip' => PluginFlagged::SENSITIVE,
			'uploads:debug.log' => PluginFlagged::SENSITIVE,
			'uploads:php-errors.LOG.1' => PluginFlagged::SENSITIVE,
			'uploads:dump.sql.bak' => PluginFlagged::SENSITIVE,
			'content:.git/config' => PluginFlagged::SENSITIVE,
			'content:.SVN/entries' => PluginFlagged::SENSITIVE,
			'uploads:large.php' => PluginFlagged::TOO_LARGE,
			'uploads:locked.php' => PluginFlagged::UNREADABLE,
			'uploads:missing.php' => PluginFlagged::GONE,
			'uploads:emptied.php' => PluginFlagged::GONE,
			'uploads:2026' => PluginFlagged::GONE,
			'database:options/siteurl' => PluginFlagged::GONE,
		];
		$sent = ['uploads:.x.php', 'content:.cache/x.php', 'content:config/a.php', 'uploads:env.txt',
			'uploads:x.sql.php', 'uploads:site.zip.php', 'uploads:x.php.bak', 'content:git/x.php', 'uploads:log.php'];
		
		foreach([...array_keys($stays), ...$sent] as $place)
		{
			[$area, $path] = explode(':', $place, 2);
			$base = $area === 'uploads' ? 'root/wp-content/uploads/' : 'root/wp-content/';
			$bytes = match($path)
			{
				'key.php' => "<?php /*\n" . self::PRIVATE_KEY . '*/',
				'large.php' => str_repeat('a', PluginFlagged::FILE_BYTES + 1),
				'emptied.php' => '',
				default => self::SHELL,
			};
			
			if(in_array($path, ['missing.php', '2026', 'options/siteurl'], true) === false)
			{
				$this->put($base . $path, $bytes);
			}
		}
		
		// a file and a folder that are links out of the area
		if(@symlink($outside . DIRECTORY_SEPARATOR . 'passwd.php', $uploads . 'linked.php'))
		{
			$stays['uploads:linked.php'] = PluginFlagged::GONE;
		}
		
		if($this->link($outside, $uploads . 'out'))
		{
			$stays['uploads:out/passwd.php'] = PluginFlagged::GONE;
		}
		
		$asks = [];
		
		foreach([...array_keys($stays), ...$sent] as $place)
		{
			[$area, $path] = explode(':', $place, 2);
			$asks[] = ['area' => $area, 'path' => $path];
		}
		
		$flagged = $this->flagged();
		$flagged->locked = ['locked.php'];
		$post = $flagged->answer($asks);
		$words = [];
		
		foreach($post['withheld'] as $one)
		{
			$words[$one['area'] . ':' . $one['path']] = $one['why'];
		}
		
		$read = array_map(static fn(array $file): string => $file['area'] . ':' . $file['path'], $post['files']);
		$json = (string)json_encode($post);
		
		return $words === $stays
			&& $read === $sent
			&& count($stays) >= 33
			&& array_keys($post['withheld'][0]) === ['area', 'path', 'why']
			&& str_contains($json, 'PRIVATE KEY') === false
			&& str_contains($json, 'outside the areas') === false
			&& PluginFlagged::kept('a/b/c.php') === false
			&& PluginFlagged::kept('certs/a.php')
			&& PluginFlagged::kept('a/.aws/config.php')
			&& PluginFlagged::kept('a/.gnupg/x')
			&& PluginFlagged::kept('.git-credentials')
			&& PluginFlagged::kept('.htaccess') === false
			&& PluginFlagged::kept('secret.php') === false;
	}
	
	/**
	 * RULE: every name the scan takes for a file that holds secrets
	 * (Secrets::kind()) is a name that stays, so the finding the scan sends
	 * never leads to the file being sent. Falsify: a dump's ending the name
	 * rule does not know — the scan reports dump.sql.zst, codesafe asks for
	 * what was found there, and the dump is handed over.
	 */
	public function aNameTheScanTakesForASecretsFileStays(): bool
	{
		$names = ['.env', '.env.local', '.env.production.bak', 'wp-config.php.bak', 'wp-config.old', 'wp-config.txt',
			'.wp-config.php.swp', 'wp-config.php~', 'WP-CONFIG.BAK', 'dump.sql', 'db.sql.gz', 'db.sql.bz2', 'db.sql.xz',
			'db.sql.zst', 'db.sql.zip', 'db.sql.7z'];
		$stay = 0;
		foreach($names as $name)
		{
			// a name the scan does not take would prove nothing here
			if(Secrets::kind($name, true) === null || PluginFlagged::kept('backup/' . $name) === false)
			{
				return false;
			}
			$stay++;
		}
		
		return $stay === 16;
	}
	
	/**
	 * RULE: the answer to a files report that was taken is heard, and at
	 * the end of the request the visitor is let go, the files are read and
	 * one post answers at the flagged door with the site's key, never
	 * following a redirect; then the asks are over. A report that was not
	 * taken, an answer that is no JSON or names no file, hands on nothing,
	 * and a listener that throws leaves the report's status as it is.
	 * Falsify: read the files where the answer is heard — the scan's lock
	 * is held, and the person who pressed Scan now waits, while they are
	 * read and posted.
	 */
	public function theAnswerToAFilesReportIsHeardAndAnsweredInOnePost(): bool
	{
		$config = $this->config();
		$flagged = $this->flagged($config);
		PluginScanRunner::onFlagged([$flagged, 'hear']);
		$wanted = [['area' => 'uploads', 'path' => '2026/09/x.php'], ['area' => 'uploads', 'path' => 'missing.php']];
		$answered = ['success' => true, 'accepted' => 1, 'flagged_wanted' => $wanted];
		$GLOBALS['wp']['post_body'] = (string)json_encode($answered);
		$status = PluginScanRunner::post($config, ['platform' => 'wordpress', 'findings' => []]);
		$heard = $flagged->asked();
		$before = [count($GLOBALS['wp']['posted']), $flagged->events];
		$flagged->work();
		$posted = $GLOBALS['wp']['posted'];
		$events = $flagged->events;
		$flagged->work();
		$again = count($GLOBALS['wp']['posted']);
		[$url, $args] = $posted[1] ?? ['', []];
		$body = json_decode((string)($args['body'] ?? ''), true);
		$full = (string)realpath($this->tree . '/root/wp-content/uploads/2026/09/x.php');
		// what hands nothing on
		$silent = [];
		
		$naming = $GLOBALS['wp']['post_body'];
		$answers = [[202, 'not json'], [202, '{"success":true}'], [202, '[]'], [200, $naming], [500, $naming], [0, '']];
		
		foreach($answers as [$code, $answer])
		{
			$other = $this->flagged($config);
			PluginScanRunner::onFlagged([$other, 'hear']);
			$GLOBALS['wp']['post_status'] = $code;
			$GLOBALS['wp']['post_body'] = $answer;
			$said = PluginScanRunner::post($config, ['platform' => 'wordpress']);
			$silent[] = $said === $code && $other->asked() === [];
		}
		
		$GLOBALS['wp']['post_status'] = 202;
		$GLOBALS['wp']['post_body'] = (string)json_encode(['flagged_wanted' => $wanted]);
		PluginScanRunner::onFlagged(static function(mixed $wanted): void
		{
			throw new RuntimeException('the listener throws');
		});
		$thrown = PluginScanRunner::post($config, ['platform' => 'wordpress']);
		$calls = 0;
		PluginScanRunner::onFlagged(static function(mixed $wanted) use (&$calls): void
		{
			$calls++;
		});
		PluginScanRunner::post($config, ['platform' => 'wordpress']);
		PluginScanRunner::onFlagged(null);
		$nobody = PluginScanRunner::post($config, ['platform' => 'wordpress']);
		
		return $status === 202
			&& $heard === $wanted
			&& $before === [1, []]
			&& count($posted) === 2
			&& $again === 2
			&& $posted[0][0] === self::URL . '/api/v1/ingest/files'
			&& $posted[0][1]['limit_response_size'] === 65536
			&& $url === self::URL . '/api/v1/ingest/flagged'
			&& $args['redirection'] === 0
			&& $args['headers']['X-Codesafe-Key'] === $config->apiKey()
			&& $args['headers']['Content-Type'] === 'application/json'
			&& $events === ['release', 'roots', 'read ' . $full, 'post']
			&& array_column($body['files'], 'path') === ['2026/09/x.php']
			&& $body['withheld'] === [['area' => 'uploads', 'path' => 'missing.php', 'why' => PluginFlagged::GONE]]
			&& $silent === [true, true, true, true, true, true]
			&& $thrown === 202
			&& $nobody === 202
			&& $calls === 1;
	}
	
	/**
	 * RULE: with CODESAFE_CODE false every place is answered `off` and no
	 * file is read; with the plugin off, without a codesafe to post to, or
	 * on the command line nothing is posted at all; the hello says the
	 * word as the switch stands.
	 * Falsify: answer nothing with the constant false — codesafe names the
	 * same files in every answer, and its rows never say why no reading
	 * comes.
	 */
	public function withTheConstantFalseNoFileLeavesAndTheSiteSaysSo(): bool
	{
		$asks = [['area' => 'uploads', 'path' => '2026/09/x.php']];
		$off = $this->config();
		$off->constant = 'TESTS_FLAGGED_FALSE';
		$flagged = $this->flagged($off);
		$flagged->hear($asks);
		$flagged->work();
		$body = json_decode((string)($GLOBALS['wp']['posted'][0][1]['body'] ?? ''), true);
		$events = $flagged->events;
		$quiet = [];
		
		foreach([['enabled' => false], ['url' => ''], ['api_key' => '']] as $settings)
		{
			$GLOBALS['wp']['posted'] = [];
			$silent = $this->flagged($this->config($settings));
			$silent->hear($asks);
			$silent->work();
			$quiet[] = $GLOBALS['wp']['posted'] === []
				&& $silent->events === []
				&& $silent->isEnabled() === false
				&& $silent->asked() === [];
		}
		
		$cli = $this->flagged($this->config());
		$cli->onWeb = false;
		$cli->hear($asks);
		$cli->work();
		// a site that sends no inventory still scans
		$on = $this->config(['inventory' => false]);
		$said = (new Hello($on, new Sender($on)))->features();
		$unsaid = (new Hello($off, new Sender($off)))->features();
		
		return $flagged->isEnabled() === false
			&& $off->flagged() === false
			&& $on->flagged()
			&& $this->flagged($on)->isEnabled()
			&& $body['files'] === []
			&& $body['withheld'] === [$asks[0] + ['why' => PluginFlagged::OFF]]
			&& $events === ['release', 'post']
			&& $quiet === [true, true, true]
			&& $GLOBALS['wp']['posted'] === []
			&& $cli->events === []
			&& $said['flagged'] === true
			&& $unsaid['flagged'] === false
			&& $on->inventory() === false
			&& $on->code() === false
			&& $this->config()->code();
	}
	
	/**
	 * RULE: a post stays within POST_BYTES: the last files are left out
	 * until it fits, their places with them, so codesafe names them again;
	 * the words for what stays are always said, and a post with nothing in
	 * it is not made.
	 * Falsify: post whatever was packed — codesafe refuses the whole post
	 * as too large, and five readings are lost for one large file.
	 */
	public function aPostStaysWithinItsBound(): bool
	{
		$file = static fn(string $path, int $bytes): array => [
			'area' => 'uploads',
			'path' => $path,
			'sha256' => '',
			'raw' => str_repeat('a', $bytes),
		];
		$withheld = [['area' => 'uploads', 'path' => 'gone.php', 'why' => PluginFlagged::GONE]];
		$post = ['platform' => 'wordpress', 'client' => 'wordpress/0', 'files' => [], 'withheld' => []];
		$fits = PluginFlagged::fitted(['files' => [$file('a', 200000), $file('b', 200000)]] + $post);
		$three = [$file('a', 200000), $file('b', 200000), $file('c', 200000)];
		$over = PluginFlagged::fitted(['files' => $three, 'withheld' => $withheld] + $post);
		$large = [$file('a', PluginFlagged::POST_BYTES)];
		$words = PluginFlagged::fitted(['files' => $large, 'withheld' => $withheld] + $post);
		$kept = json_decode((string)$over, true);
		
		return is_string($fits)
			&& array_column(json_decode($fits, true)['files'], 'path') === ['a', 'b']
			&& array_column($kept['files'], 'path') === ['a', 'b']
			&& $kept['withheld'] === $withheld
			&& strlen((string)$over) <= PluginFlagged::POST_BYTES
			&& json_decode((string)$words, true)['files'] === []
			&& json_decode((string)$words, true)['withheld'] === $withheld
			&& PluginFlagged::fitted(['files' => [$file('a', PluginFlagged::POST_BYTES)]] + $post) === null
			&& PluginFlagged::fitted($post) === null;
	}
	
	/**
	 * RULE: the bounds, the reason words, the names that stay and the door
	 * are codesafe's own, compared with the console's source when a
	 * checkout that has them is at hand.
	 * Falsify: send 128 KB — codesafe refuses every file past its 64.
	 */
	public function theBoundsAndTheNamesAreTheConsolesOwn(): bool
	{
		$console = $this->consolePath() . '/project/';
		$reading = $console . 'libraries/Codesafe/Security/Files/Reading.php';
		$payload = $console . 'libraries/Codesafe/Ingest/FlaggedPayload.php';
		
		if(is_file($reading) === false || is_file($payload) === false)
		{
			throw new SkipException('no console checkout that reads flagged files at ' . $console);
		}
		
		$plugin = dirname(__DIR__) . '/src/Flagged.php';
		$words = [];
		
		foreach(['GONE', 'TOO_LARGE', 'SENSITIVE', 'UNREADABLE', 'OFF'] as $name)
		{
			$word = self::literals($plugin, $name);
			$words[] = $word === self::literals($reading, 'WHY_' . $name) && $word !== '';
		}
		
		$door = (string)file_get_contents($console . 'application/controllers/Api/V1/Ingest.php');
		
		return self::literals($plugin, 'KEPT_DIRECTORIES') === self::literals($reading, 'KEPT_DIRECTORIES')
			&& self::literals($plugin, 'KEPT_NAMES') === self::literals($reading, 'KEPT_NAMES')
			&& strlen(self::literals($plugin, 'KEPT_NAMES')) > 40
			&& self::literals($plugin, 'KEPT_WORD') === self::literals($reading, 'KEPT_WORD')
			&& self::literals($plugin, 'KEPT_WORD') === "'" . PluginFlagged::KEPT_WORD . "'"
			&& self::literals($plugin, 'COPY_ENDING') === self::literals($reading, 'COPY_ENDING')
			&& strlen(self::literals($plugin, 'COPY_ENDING')) > 40
			&& self::literals($plugin, 'KEPT_ENDING') === self::literals($reading, 'KEPT_ENDING')
			&& strlen(self::literals($plugin, 'KEPT_ENDING')) > 40
			&& self::number($reading, 'FILE_BYTES') === PluginFlagged::FILE_BYTES
			&& self::number($reading, 'NAMED_MAX') === PluginFlagged::ASKS
			&& self::number($payload, 'BODY_MAX') === PluginFlagged::POST_BYTES
			&& self::literals($payload, 'PLATFORMS') === "'" . PluginFlagged::PLATFORM . "'"
			&& $words === [true, true, true, true, true]
			&& str_contains($door, 'public function flagged(): Response')
			&& PluginFlagged::DOOR === '/api/v1/ingest/flagged'
			&& self::literals($console . 'libraries/Codesafe/Registry/Features.php', 'FLAGGED') === "'flagged'";
	}
	
	/**
	 * RULE: the plugin starts it where the class's file is there, after
	 * the scan's and the watch's handlers, whose reports it answers; it
	 * hears through the scan's post and works at shutdown behind a Guard.
	 * Falsify: register it before the scan — its handler runs first and
	 * finds no ask.
	 */
	public function thePluginStartsItAfterTheScanAndTheWatch(): bool
	{
		$plugin = (string)file_get_contents(dirname(__DIR__) . '/src/Plugin.php');
		$source = (string)file_get_contents(dirname(__DIR__) . '/src/Flagged.php');
		$scan = strpos($plugin, '$scan->register();');
		$watch = strpos($plugin, '$entries->register();');
		$guard = strpos($plugin, 'if(class_exists(Flagged::class))');
		$started = strpos($plugin, '(new Flagged($this->config))->register();');
		
		return $scan !== false
			&& $watch !== false
			&& $guard !== false
			&& $started !== false
			&& $scan < $watch
			&& $watch < $guard
			&& $guard < $started
			&& $started - $guard < 60
			&& str_contains($source, "ScanRunner::onFlagged([\$this, 'hear']);")
			&& str_contains($source, "register_shutdown_function(self::behindGuard([\$this, 'work']));")
			&& (new PluginFlagged(new Config)) instanceof PluginFlagged
			&& PluginCode::inside((string)realpath($this->tree . '/root'), 'wp-content/uploads/2026/09/x.php') !== null;
	}
	
	protected function flagged(
		?Config $config = null,
	): TestFlagged
	{
		$flagged = new TestFlagged($config ?? $this->config());
		$content = $this->tree . '/root/wp-content';
		$flagged->areas = [
			'root' => $this->tree . '/root',
			'content' => $content,
			'plugins' => $content . '/plugins',
			'mu' => $content . '/mu-plugins',
			'themes' => $content . '/themes',
			'uploads' => $content . '/uploads',
		];
		
		return $flagged;
	}
	
	protected function config(
		array $settings = [],
	): TestFlaggedConfig
	{
		$connected = ['enabled' => true, 'url' => self::URL, 'api_key' => str_repeat('a', 64)];
		$GLOBALS['wp']['options'][Config::OPTION] = $settings + $connected;
		
		return new TestFlaggedConfig;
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
	
	/** a link at $link to the folder $target: a symbolic link, or on Windows a junction; whether it was made */
	protected function link(
		string $target,
		string $link,
	): bool
	{
		if(@symlink($target, $link))
		{
			return true;
		}
		
		if(DIRECTORY_SEPARATOR !== '\\')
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
		
		@rmdir($path);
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
	
	/** the string literals of one class constant's value in a PHP source, joined */
	protected static function literals(
		string $file,
		string $name,
	): string
	{
		$source = (string)file_get_contents($file);
		
		if(preg_match('~\bconst\s+(?:array\s+|string\s+)?' . $name . '\s*=(.*?);\s*\n~s', $source, $match) !== 1)
		{
			return '';
		}
		
		preg_match_all("~'(?:[^'\\\\]|\\\\.)*'~", $match[1], $found);
		
		return implode('|', $found[0]);
	}
	
	/** one class constant's value in a PHP source where it is a number, -1 where it is none */
	protected static function number(
		string $file,
		string $name,
	): int
	{
		$source = (string)file_get_contents($file);
		
		$found = preg_match('~\bconst\s+(?:int\s+)?' . $name . '\s*=\s*(\d+)\s*;~', $source, $match);
		
		return $found === 1 ? (int)$match[1] : -1;
	}
}

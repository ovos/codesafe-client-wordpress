<?php
declare(strict_types=1);

namespace Ovos\Codesafe;

use function apply_filters;
use function basename;
use function hash_equals;
use function hash_hmac;
use function intdiv;
use function is_string;
use function is_wp_error;
use function preg_match;
use function sprintf;
use function substr;
use function time;
use function wp_remote_get;
use function wp_remote_retrieve_body;
use function wp_remote_retrieve_response_code;

/**
 * Files that hold secrets inside the folders the web server hands out:
 * which names the integrity scan notes, and whether the site hands one
 * out, asked of the site's own address.
 *
 * Handed out means the answer's bytes are the file's own first bytes. A
 * status alone says nothing: a site may answer any address with a page.
 */
class Secrets
{
	/** the site hands the file out */
	public const DETECTOR_SERVED = 'secret_exposed';
	
	/** the file is there, and the site kept it to itself or gave no answer */
	public const DETECTOR_KEPT = 'secret_in_webroot';
	
	public const KIND_ENV = 'env';
	
	public const KIND_CONFIG = 'config';
	
	public const KIND_DUMP = 'dump';
	
	public const KIND_REPOSITORY = 'repository';
	
	/** each kind as a finding's detail names it */
	public const WORDS = [
		self::KIND_ENV => 'an environment file',
		self::KIND_CONFIG => 'a copy of the WordPress config',
		self::KIND_DUMP => 'a database dump',
		self::KIND_REPOSITORY => 'a repository\'s folder',
	];
	
	/** the places a pass notes at most */
	public const MAX = 20;
	
	/** the bytes compared; the answer is cut there too */
	public const HEAD_BYTES = 512;
	
	/** seconds one request may take */
	public const TIMEOUT = 3;
	
	/** the header the scan's own request carries, so the site tells it from a visitor's */
	public const HEADER = 'X-Ovos-Codesafe-Scan';
	
	/** the same header as PHP names it in a request */
	protected const HEADER_SERVER = 'HTTP_X_OVOS_CODESAFE_SCAN';
	
	/** what the header's value signs, beside the minute */
	protected const SIGNED = 'ovos-codesafe-scan';
	
	/** the file of a repository's folder that is asked for: the first that is there */
	public const REPOSITORY_FILES = [
		'.git' => ['config', 'HEAD'],
		'.svn' => ['wc.db', 'entries'],
		'.hg' => ['requires', 'hgrc'],
	];
	
	protected const ENV = '~^\.env(?:\.[\w.-]+)?$~i';
	
	/** the copies of an environment file that ship without values */
	protected const ENV_EXAMPLE = '~\.(?:example|sample|dist|template|tpl|defaults?)$~i';
	
	/** wp-config under another name; the sample ships with WordPress */
	protected const CONFIG = '#^\.?wp-config(?!-sample)[\w.~-]*$#i';
	
	/** a last extension PHP runs: such a file is run, not handed out */
	protected const RUNS = '~\.ph(?:p\d?|tml|ar)$~i';
	
	protected const DUMP = '~\.sql(?:\.(?:gz|bz2|xz|zst|zip|7z))?$~i';
	
	protected const DUMP_PLAIN = '~\.sql$~i';
	
	/** a dump tool's own first lines */
	protected const DUMP_HEAD = '~^(?:--|#|/\*)[^\n]{0,120}\b(?:dump|backup|export)\b~mi';
	
	/**
	 * The kind of secrets file a name says, null for none
	 *
	 * @param bool $dumps whether a database dump is looked for where the file stands
	 */
	public static function kind(
		string $name,
		bool $dumps,
	): ?string
	{
		if(preg_match(self::ENV, $name) === 1)
		{
			return preg_match(self::ENV_EXAMPLE, $name) === 1 ? null : self::KIND_ENV;
		}
		
		if(preg_match(self::CONFIG, $name) === 1)
		{
			return preg_match(self::RUNS, $name) === 1 ? null : self::KIND_CONFIG;
		}
		
		return $dumps && preg_match(self::DUMP, $name) === 1 ? self::KIND_DUMP : null;
	}
	
	/**
	 * Whether a dump by its name is one by its content too. A compressed
	 * one is taken by its name; a plain one needs a dump tool's first
	 * lines, since a package ships its schema under the same extension
	 */
	public static function dumped(
		string $name,
		string $head,
	): bool
	{
		return preg_match(self::DUMP_PLAIN, $name) !== 1 || preg_match(self::DUMP_HEAD, $head) === 1;
	}
	
	/** whether an answer is the file: a 2xx whose bytes are the file's own first ones */
	public static function handedOut(
		?string $head,
		int $status,
		string $body,
	): bool
	{
		return $head !== ''
			&& $status >= 200
			&& $status < 300
			&& substr($body, 0, self::HEAD_BYTES) === $head;
	}
	
	/**
	 * A finding's detail: the kind and what the site did when asked
	 *
	 * @param string $file the file that was asked for
	 * @param int $status the answer's status, 0 for none
	 */
	public static function detail(
		string $kind,
		string $file,
		bool $served,
		int $status,
	): string
	{
		$what = self::WORDS[$kind] ?? '';
		$part = $kind === self::KIND_REPOSITORY ? 'its ' . basename($file) : 'it';
		
		if($served)
		{
			return sprintf('%s: the site hands %s out when asked', $what, $part);
		}
		
		$said = match(true)
		{
			$status === 0 => 'gave no answer',
			$status >= 200 && $status < 300 => 'answered with something else',
			default => 'answered ' . $status,
		};
		
		return sprintf('%s inside the web root: the site %s when asked for %s', $what, $said, $part);
	}
	
	/**
	 * The header's value for this minute, or for the one $back before:
	 * signed with the site's key, so only this site makes one. '' without
	 * a key, when nothing is reported either
	 */
	public static function token(
		string $secret,
		int $back = 0,
	): string
	{
		if($secret === '')
		{
			return '';
		}
		
		$minute = intdiv(time(), 60) - $back;
		
		return hash_hmac('sha256', self::SIGNED . '|' . $minute, $secret);
	}
	
	/**
	 * Whether the request being answered is the scan's own: its header
	 * carries this minute's value or the last one's, since a request may
	 * cross a minute's end
	 */
	public static function own(
		string $secret,
	): bool
	{
		$sent = $_SERVER[self::HEADER_SERVER] ?? '';
		$now = self::token($secret);
		
		if(is_string($sent) === false || $sent === '')
		{
			return false;
		}
		
		return hash_equals($now, $sent) || hash_equals(self::token($secret, 1), $sent);
	}
	
	/**
	 * One request to the site's own address
	 *
	 * @param string $token the value of the scan's own header (token()), '' for none
	 * @return array{0: int, 1: string} the status, 0 for no answer, and the answer's first bytes
	 */
	public function ask(
		string $url,
		string $token = '',
	): array
	{
		// a certificate a loopback cannot check is checked as WordPress's own loopbacks are
		$verify = (bool)apply_filters('https_local_ssl_verify', false);
		// the file's bytes as they are: a compressed answer cut short does not decode
		$headers = ['Accept-Encoding' => 'identity'];
		
		if($token !== '')
		{
			$headers[self::HEADER] = $token;
		}
		
		$response = wp_remote_get($url, [
			'timeout' => self::TIMEOUT,
			'redirection' => 0,
			'limit_response_size' => self::HEAD_BYTES,
			'sslverify' => $verify,
			'headers' => $headers,
		]);
		
		if(is_wp_error($response))
		{
			return [0, ''];
		}
		
		return [(int)wp_remote_retrieve_response_code($response), (string)wp_remote_retrieve_body($response)];
	}
}

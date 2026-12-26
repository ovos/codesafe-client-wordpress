<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Body;
use Ovos\Codesafe\Config;
use Ovos\Codesafe\Redactor;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Test;
use Ovos\Test\Internal;
use ReflectionMethod;
use Tests\Files\WireSender;

use function http_build_query;
use function is_string;
use function json_decode;
use function str_contains;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'WireSender.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Adapter.php';

/**
 * H3 of the 2026-10-03 security audit: what the request bags carry. The reset
 * link's `key` was dropped from the uri and sent whole in request.get; card
 * fields and an IBAN had no rule at all; wp-login's `log` went out as typed.
 * Each claim is driven through the plugin's real request path (WireSender)
 * or the Redactor itself.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class Redaction extends Test
{
	protected const string RESET_KEY = 'Zx9ResetKeyQq20chars';
	
	protected const string RP_KEY = 'Rp9PostedResetKeyWw';
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
	}
	
	/**
	 * In a request bag the query names drop by EXACT name — the reset link's
	 * key, an OAuth code, a signature, an OTP — while names that only contain
	 * them stay readable; an `extra` bag (no request flag) is as before
	 */
	public function requestBagsDropTheQueryNamesByExactName(): bool
	{
		$bag = ['action' => 'rp', 'key' => self::RESET_KEY, 'Code' => '4/0Ab', 'sig' => 's', 'otp' => '123456', 'pin' => '0000',
			'hash' => 'h', 'auth' => 'a', 'content_hash' => 'c0ffee', 'pinned' => '1', 'coupon_code' => 'SAVE10',
			'meta' => ['key' => 'colour']];
		$scrubbed = Redactor::scrub($bag, identities: false, request: true);
		$extra = Redactor::scrub($bag);
		
		foreach(['key', 'Code', 'sig', 'otp', 'pin', 'hash', 'auth'] as $name)
		{
			if($scrubbed[$name] !== '[redacted]')
			{
				return false;
			}
		}
		
		return $scrubbed['action'] === 'rp'
			&& $scrubbed['content_hash'] === 'c0ffee'
			&& $scrubbed['pinned'] === '1'
			&& $scrubbed['coupon_code'] === 'SAVE10'
			&& $scrubbed['meta']['key'] === '[redacted]'
			&& $extra['key'] === self::RESET_KEY;
	}
	
	/**
	 * The payment and reset fields in the spellings gateways post them in are
	 * secret everywhere — and the words that merely resemble them are not
	 */
	public function paymentAndResetFieldsAreSecretAndTheirLookalikesAreNot(): bool
	{
		$secret = ['rp_key', 'rp-key', 'card_number', 'cardnumber', 'wc-stripe-card-number', 'x_card_num', 'x_card_code', 'ccnum',
			'cc-number', 'cc_no', 'cvv', 'cvv2', 'CVC', 'card_cvc', 'paypal_pro-card-cvc', 'csc', 'ccv', 'card-expiry', 'card_exp',
			'security_code', 'account_number', 'bank_account_no', 'acctnum', 'iban', 'sepa_iban', 'IBAN'];
		$ordinary = ['caribbean', 'account_notes', 'account_type', 'card_title', 'cc_email', 'cscart_id', 'library', 'discard',
			'card_export', 'pinned', 'description', 'account'];
		
		foreach($secret as $name)
		{
			if(Redactor::isSecretName($name) === false
				|| Redactor::scrub([$name => '4111111111111111'])[$name] !== '[redacted]'
				|| str_contains(Redactor::scrubText('{"' . $name . '": "4111 1111 1111 1111"}'), '4111') === true)
			{
				return false;
			}
		}
		foreach($ordinary as $name)
		{
			if(Redactor::isSecretName($name) === true)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * The credentials beside password and token are secret everywhere too —
	 * a passphrase, an API key written without a separator, a credential, a
	 * private, access, consumer (WooCommerce's ck_), licence, encryption or
	 * signing key, a second factor's one-time and backup codes (the Two-Factor
	 * plugin's `authcode` on wp-login.php?action=validate_2fa), a CSRF value,
	 * a session id, a bare `auth` — and the words that merely contain the
	 * letters stay readable. Falsify: drop the names — a backup code posted
	 * during a notice on wp-login reaches codesafe whole.
	 */
	public function theOtherCredentialNamesAreSecretToo(): bool
	{
		$secret = ['passphrase', 'apikey', 'credentials', 'private_key', 'access_key', 'consumer_key', 'license_key', 'licence-key',
			'encryption_key', 'signing_key', 'mfa_code', 'otp_code', 'totp', '2fa', 'backup_code', 'authcode', 'auth_code', '_csrf',
			'xsrf', 'session_id', 'PHPSESSID', 'auth', 'x-auth', 'wp-2fa-totp-code'];
		$ordinary = ['otpaper', 'credit', 'licensee', 'encryption', 'backup', 'author', 'authority', 'session', 'sessions_count', 'e02fa5'];
		
		foreach($secret as $name)
		{
			if(Redactor::isSecretName($name) === false
				|| Redactor::scrub([$name => 'S3cretV4lue'], request: true)[$name] !== '[redacted]'
				|| str_contains(Redactor::scrubText($name . '=S3cretV4lue&x=1'), 'S3cretV4lue'))
			{
				return false;
			}
		}
		foreach($ordinary as $name)
		{
			if(Redactor::isSecretName($name))
			{
				return false;
			}
		}
		// a build hash carries `2fa` among hex digits: a stack line keeps its line and column
		$frame = 'at render (https://shop.test/js/app.e02fa5.js:2:5390)';
		
		return Redactor::scrubText($frame) === $frame;
	}
	
	/**
	 * RULE: behind a credential's name a path's segment made of a route's own
	 * words alone stays (a part between `-`, `_` and `.`, a hump of camelCase,
	 * an API version, whatever the case), so a sign-in route is reported by its
	 * name. Falsify: redact every segment there — /auth/login reads
	 * /auth/[redacted], which no rule on that path matches.
	 */
	public function aRoutesOwnWordBehindACredentialsNameStays(): bool
	{
		$kept = ['/auth/login', '/auth/logout', '/api/auth/signin', '/auth/sign_in', '/api/auth/forgot-password',
			'/auth/refreshToken', '/auth/v1/token', '/auth/v12/login', '/auth/login.php', '/api/token/refresh',
			'/2fa/verify', '/wp-json/jwt-auth/v1/token', '/wp-json/jwt-auth/v1/token/validate', '/Auth/LOGIN',
			'/auth/SignIn', '/auth/jwt/refresh/abc123', 'https://site.test/auth/login'];
		foreach($kept as $path)
		{
			if(Redactor::scrubPath($path) !== $path)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * RULE: any other segment behind a credential's name reads `[redacted]`:
	 * one part that is no route word is enough, a segment of separators alone
	 * holds no word, and the word that stays is read as a name in its turn.
	 * Falsify: keep every segment of letters — a token of letters is sent.
	 */
	public function anyOtherSegmentBehindACredentialsNameIsRedacted(): bool
	{
		$taken = [
			'/token/abc123' => '/token/[redacted]',
			'/api_key/xyz789' => '/api_key/[redacted]',
			'/auth/abc123' => '/auth/[redacted]',
			'/auth/qkzvbnmw' => '/auth/[redacted]',
			'/auth/login-abc123' => '/auth/[redacted]',
			'/auth/abc123-login' => '/auth/[redacted]',
			'/auth/loginX9' => '/auth/[redacted]',
			'/auth/v123' => '/auth/[redacted]',
			'/auth/-' => '/auth/[redacted]',
			'/otp/123456' => '/otp/[redacted]',
			'/auth/token/abc123' => '/auth/token/[redacted]',
			'/wp-json/jwt-auth/v1/token/abc123' => '/wp-json/jwt-auth/v1/token/[redacted]',
		];
		
		return $this->scrubsTo($taken);
	}
	
	/**
	 * RULE: behind the name of a password, a secret or a credential no word
	 * stays, a route's own neither: a person makes such a value up, so any word
	 * may be one. Falsify: drop one of MADE_UP_NAMES — a password that is a
	 * word is sent.
	 */
	public function noWordStaysBehindANameWhoseValueAPersonMakesUp(): bool
	{
		$taken = [
			'/password/login' => '/password/[redacted]',
			'/users/password/new' => '/users/password/[redacted]',
			'/user_pass/reset' => '/user_pass/[redacted]',
			'/pwd/reset' => '/pwd/[redacted]',
			'/secret/reset' => '/secret/[redacted]',
			'/credentials/login' => '/credentials/[redacted]',
			'/PASSWORD/login' => '/PASSWORD/[redacted]',
			// the word that stays behind `auth` is such a name itself
			'/auth/password/reset' => '/auth/password/[redacted]',
		];
		
		return $this->scrubsTo($taken);
	}
	
	/**
	 * RULE: a report's uri and a drained report's name the sign-in route
	 * behind a credential's name, and the value behind such a name is not in
	 * them. Falsify: redact the route's word — both read /api/auth/[redacted].
	 */
	public function aReportNamesTheSigninRouteBehindACredentialsName(): bool
	{
		$route = '/api/auth/login';
		$wire = $this->wire($route, [], ['log' => 'anna', 'pwd' => 'Sommer 2026']);
		$context = json_decode($wire, true)[0]['context'] ?? [];
		$drained = Adapter::drained(['uri' => $route]);
		$valued = Adapter::drained(['uri' => '/api/auth/token/abc123']);
		
		return ($context['uri'] ?? '') === $route
			&& ($drained['uri'] ?? '') === $route
			&& ($valued['uri'] ?? '') === '/api/auth/token/[redacted]';
	}
	
	/**
	 * The reset form, as wp-login.php receives it: the key in the query and
	 * rp_key in the post leave nowhere in the JSON. The login name in the
	 * bags travels as typed: codesafe masks it on arrival and keeps the
	 * original in its identity vault for an audited REVEAL (codesafe
	 * reveal-everything §2) — masked here, it could never be revealed.
	 * Without the key it is no takeover
	 */
	public function theResetRequestCarriesNoKeyAndTheLoginForTheVault(): bool
	{
		$wire = $this->wire('/wp-login.php?action=rp&key=' . self::RESET_KEY . '&login=marcin',
			['action' => 'rp', 'key' => self::RESET_KEY, 'login' => 'marcin'],
			['rp_key' => self::RP_KEY, 'pass1' => 'Sommer 2026', 'log' => 'mg', 'user_login' => 'marcin', 'wp-submit' => 'Save']);
		$request = json_decode($wire, true)[0]['context']['request'] ?? [];
		
		return str_contains($wire, self::RESET_KEY) === false
			&& str_contains($wire, self::RP_KEY) === false
			&& ($request['get']['key'] ?? '') === '[redacted]'
			&& ($request['get']['login'] ?? '') === 'marcin'
			&& ($request['post']['rp_key'] ?? '') === '[redacted]'
			&& ($request['post']['pass1'] ?? '') === '[redacted]'
			&& ($request['post']['log'] ?? '') === 'mg'
			&& ($request['post']['user_login'] ?? '') === 'marcin'
			&& ($request['post']['wp-submit'] ?? '') === 'Save';
	}
	
	/**
	 * Off a credential route the request keeps its people for codesafe to
	 * mask and keep (reveal-everything), exactly as on one
	 */
	public function offACredentialRouteTheNamesTravelForTheConsoleToMask(): bool
	{
		$wire = $this->wire('/?wc-ajax=checkout', ['wc-ajax' => 'checkout'], ['username' => 'marcin', 'billing_email' => 'anna@example.com']);
		$request = json_decode($wire, true)[0]['context']['request'] ?? [];
		
		return ($request['post']['username'] ?? '') === 'marcin'
			&& ($request['post']['billing_email'] ?? '') === 'anna@example.com';
	}
	
	/**
	 * A report the prepend layer queued gets the same request.get rule on its
	 * drain — the login name too, which travels for the vault since 1.0.6
	 * (codesafe docs/plans/identity-round-2026-10.md)
	 */
	public function aDrainedReportsRequestGetFollowsTheSameRule(): bool
	{
		$drained = Adapter::drained(['uri' => '/wp-login.php?action=rp&key=' . self::RESET_KEY . '&login=marcin&code=abc']);
		
		return ($drained['request']['get']['key'] ?? '') === '[redacted]'
			&& ($drained['request']['get']['code'] ?? '') === '[redacted]'
			&& ($drained['request']['get']['login'] ?? '') === 'marcin'
			&& ($drained['request']['get']['action'] ?? '') === 'rp';
	}
	
	/**
	 * RULE: a body whose structure holds bytes that are no valid UTF-8 is
	 * kept, those bytes read as U+FFFD. Falsify: encode it without
	 * JSON_INVALID_UTF8_SUBSTITUTE — json_encode() fails and the whole body
	 * is dropped.
	 */
	public function aBodyWithBytesNoUtf8IsKept(): bool
	{
		$encoded = (new ReflectionMethod(Body::class, 'encode'))->invoke(null, ['note' => "kept \xC3", 'n' => 1]);
		
		return is_string($encoded) && json_decode($encoded, true) === ['note' => "kept \u{FFFD}", 'n' => 1];
	}
	
	/**
	 * Whether scrubPath() answers each path as given, and leaves its own answer
	 * as it is
	 *
	 * @param array<string, string> $paths
	 */
	protected function scrubsTo(
		array $paths,
	): bool
	{
		foreach($paths as $path => $sent)
		{
			if(Redactor::scrubPath($path) !== $sent || Redactor::scrubPath($sent) !== $sent)
			{
				return false;
			}
		}
		
		return true;
	}
	
	/**
	 * The error JSON the plugin would post for a request with this uri, query
	 * and form fields — the superglobals put back as they were
	 */
	protected function wire(
		string $uri,
		array $get,
		array $post,
	): string
	{
		$saved = [$_SERVER, $_POST, $_GET];
		$GLOBALS['wp']['options']['ovos_codesafe'] = [
			'enabled' => true,
			'url' => 'https://console.invalid',
			'api_key' => 'harness-key',
			'request_body' => 'structure',
		];
		$_SERVER = [
			'REQUEST_METHOD' => 'POST',
			'REQUEST_URI' => $uri,
			'HTTP_HOST' => 'site.test',
			'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
			'REMOTE_ADDR' => '203.0.113.9',
		];
		$_GET = $get;
		$_POST = $post;
		
		try
		{
			return (new WireSender(new Config(), http_build_query($post)))->wire();
		}
		finally
		{
			[$_SERVER, $_POST, $_GET] = $saved;
		}
	}
}

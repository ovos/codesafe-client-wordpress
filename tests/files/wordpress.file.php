<?php
declare(strict_types=1);

/**
 * The WordPress surface the plugin's tests drive it through, just enough.
 *
 * ONE file for every test class: these are global functions, a process
 * defines each once, and the harness runs every class in one process. What a
 * shim answers is read off $GLOBALS['wp'], which a test resets in prepare()
 * through wp_shim_reset().
 *
 * Under tests/files/, so the runner never takes it for a test.
 */

use Ovos\Codesafe\Guard;

const HOUR_IN_SECONDS = 3600;

const DAY_IN_SECONDS = 86400;

// what $wpdb->get_results() is asked to answer with: rows as associative arrays
const ARRAY_A = 'ARRAY_A';

function wp_shim_reset(): void
{
	$GLOBALS['wp_filter'] = [];
	$GLOBALS['wp_version'] = '6.8';
	$GLOBALS['wp'] = [
		// the Updater's GitHub API answer, and the transient it caches it in
		'api' => null,
		// wp_remote_get(): every [url, args] asked for
		'got' => [],
		// how WordPress's curl transport makes a request (wp_shim_exchange()): `to` the loopback address its host stands for ('': nothing
		// is sent), `ask` another URL asked in its place; null: another transport, no handle
		'curl_info' => null,
		// the same for one URL alone
		'curl_by_url' => [],
		// what other code does around a request, by hook: pre_http_request, http_api_debug, http_response
		'http_hooks' => [],
		// WP_HTTP_Proxy: whether a proxy is configured, and the hosts asked directly all the same
		'proxy' => false,
		'proxy_bypass' => [],
		// remove_action(): every [name, callback] taken off
		'unhooked' => [],
		// what wp_remote_get() answers anything but a signature: its status and headers
		'get_status' => 200,
		'get_headers' => [],
		// what wp_remote_get() answers one URL: a response, or a WP_Error
		'get_by_url' => [],
		'transient' => null,
		// every transient by name, beside the one above (the Updater's tests read that)
		'transients' => [],
		// how often each transient was read and written, by name
		'transient_reads' => [],
		'transient_writes' => [],
		// multisite: whether this is a network, whether the current site is its main
		// one, the user's id (is_super_admin), and the main site's options
		'multisite' => false,
		'main_site' => true,
		// is_main_network(): whether the current network is the installation's first
		'main_network' => true,
		// get_current_blog_id(): the site this request runs on
		'blog_id' => 1,
		// wp_get_upload_dir()'s basedir: '' answers as a site without the function did
		'upload_basedir' => '',
		'user_id' => 0,
		'main_options' => [],
		// content_url() and site_url(): '' answers as a site whose addresses the store is not under
		'content_url' => '',
		'site_url' => '',
		// the addresses of the uploads, plugin and theme folders
		'upload_baseurl' => '',
		'plugins_url' => '',
		'theme_root_uri' => '',
		// .sig and zip downloads, by URL
		'sig_by_url' => [],
		'sig_status' => 200,
		'zip_by_url' => [],
		'downloaded' => [],
		// the Sender's settings
		'options' => [],
		// update_option() and update_site_option(): the names whose write is refused, as a read-only database or a filter that keeps the
		// stored value (pre_update_option) refuses it
		'kept_back' => [],
		// apply_filters() callbacks, by hook name
		'filters' => [],
		// add_filter() and add_action() calls in order: [hook, callback, priority, accepted args] — recorded, never run; the callback a
		// Guard wraps, so a test finds it by its name
		'hooked' => [],
		// the same calls as WordPress is handed them, [hook, callback], a Guard as it is, and the hooks handed a callback without one
		'handed' => [],
		'unguarded' => [],
		// the accounts get_user_by() and get_userdata() find: login => [ID, email, capabilities], and optionally the display name and the roles
		'users' => [],
		// the ids is_super_admin() answers true for
		'super_admins' => [],
		// the roles get_role() finds: name => [capability => granted]
		'roles' => [],
		// wp_remote_post(): every [url, args] posted, the status it answers (0 = unreachable) and its body
		'posted' => [],
		'post_status' => 202,
		'post_body' => '',
		// add_settings_error(): the notices the settings page shows, by code
		'settings_errors' => [],
		// application passwords: switched on, in use on the network, the users they are
		// refused to, each user's by id, and a throw for a store that cannot be read
		'app_passwords_available' => true,
		'app_passwords_in_use' => true,
		'app_passwords_refused' => [],
		'app_passwords' => [],
		'app_passwords_throw' => false,
		// wp_verify_nonce(): the valid nonce per action; current_user_can(): the current user's capabilities
		'nonces' => [],
		'current_caps' => [],
		// the network's options while 'multisite' is on (a single site keeps them in 'options'),
		// the site transients by name, and what WordPress's updater says it may do
		'site_options' => [],
		'site_transients' => [],
		'file_mods' => true,
		'updater_disabled' => false,
		'vcs' => false,
		// did_action() by hook, wp_doing_cron(), is_admin(), and _get_cron_array(): timestamp => hook => events
		'did' => [],
		'doing_cron' => false,
		'admin' => false,
		'cron' => [],
		// is_404(), wp_doing_ajax(), is_user_logged_in(), and the namespaces rest_get_server() registered
		'is_404' => false,
		'doing_ajax' => false,
		'logged_in' => false,
		'rest_namespaces' => [],
		// WP_REST_Server::get_routes(): route => its handlers
		'rest_routes' => [],
		// wp_is_serving_rest_request(): whether WordPress serves a REST request now (rest_api_loaded() has run)
		'serving_rest' => false,
		// a network's sites: the ids get_sites() finds, every args it was asked with,
		// and get_blog_option() by site id (before main_options)
		'sites' => [],
		'sites_asked' => [],
		'blog_options' => [],
		// get_user_meta(): user id => meta key => value
		'user_meta' => [],
		// __(): the translation of a text, by the text
		'translations' => [],
		// wp_validate_auth_cookie(): every [cookie, scheme] it was asked; `cookie_user`, set by a test, is the user the login
		// cookie names (false for no one), else the current user is
		'cookie_checks' => [],
	];
	// WordPress's own: whether the login cookie settled the current user (rest_cookie_collect_status())
	unset($GLOBALS['wp_rest_auth_cookie'], $GLOBALS['pagenow']);
	// the hooks' callbacks as WordPress keeps them (WP_Hook::$callbacks), by hook name
	$GLOBALS['wp_filter'] = [];
}

wp_shim_reset();

class WP_Error
{
	public function __construct(
		public string $code = '',
		public string $message = '',
		public mixed $data = '',
	)
	{
	}
	
	public function get_error_message(): string
	{
		return $this->message;
	}
}

class WP_User
{
	public function __construct(
		public int $ID = 0,
		public string $user_login = '',
		public string $user_email = '',
		/** the capabilities user_can() grants, by name */
		public array $caps = [],
		public string $display_name = '',
		/** the user's roles on the site, by slug */
		public array $roles = [],
	)
	{
	}
}

function get_user_by(
	string $field,
	string $value,
): WP_User|false
{
	foreach($GLOBALS['wp']['users'] as $login => $account)
	{
		if(($field === 'login' && $login === $value) || ($field === 'email' && $account[1] === $value))
		{
			return wp_shim_user($login, $account);
		}
	}
	
	return false;
}

/** an account of the shim's users as WordPress builds it: [ID, email, capabilities], and where given the display name and the roles */
function wp_shim_user(
	string $login,
	array $account,
): WP_User
{
	return new WP_User($account[0], $login, $account[1], $account[2], $account[3] ?? $login, $account[4] ?? []);
}

/** the account of id $id, false for none */
function get_userdata(
	int $id,
): WP_User|false
{
	foreach($GLOBALS['wp']['users'] as $login => $account)
	{
		if($account[0] === $id)
		{
			return wp_shim_user($login, $account);
		}
	}
	
	return false;
}

/** a user's capability, the user given as the account or its id; an id no account has holds none */
function user_can(
	WP_User|int $user,
	string $capability,
): bool
{
	$user = is_int($user) ? get_userdata($user) : $user;
	// a site of the network may give the user other capabilities: blog_caps[site id][login]
	$caps = $user === false ? [] : $GLOBALS['wp']['blog_caps'][$GLOBALS['wp']['blog_id'] ?? 1][$user->user_login] ?? $user->caps;
	
	return in_array($capability, $caps, true);
}

class WP_Role
{
	public function __construct(
		public string $name = '',
		/** capability => granted, as core keeps a role's */
		public array $capabilities = [],
	)
	{
	}
	
	public function has_cap(
		string $cap,
	): bool
	{
		return empty($this->capabilities[$cap]) === false;
	}
}

function get_role(
	string $role,
): ?WP_Role
{
	$capabilities = $GLOBALS['wp']['roles'][$role] ?? null;
	
	return $capabilities === null ? null : new WP_Role($role, $capabilities);
}

function is_super_admin(
	int $userId = 0,
): bool
{
	return in_array($userId === 0 ? $GLOBALS['wp']['user_id'] : $userId, $GLOBALS['wp']['super_admins'], true);
}

function add_filter(
	mixed ...$arguments,
): void
{
	wp_shim_hook($arguments);
}

function add_action(
	mixed ...$arguments,
): void
{
	wp_shim_hook($arguments);
}

function remove_action(
	string $name,
	mixed $callback,
	int $priority = 10,
): bool
{
	$GLOBALS['wp']['unhooked'][] = [$name, $callback];
	// hooked and handed grow together: the same place in both
	$at = array_search([$name, $callback], $GLOBALS['wp']['handed'], true);
	if($at === false)
	{
		return false;
	}
	array_splice($GLOBALS['wp']['handed'], $at, 1);
	array_splice($GLOBALS['wp']['hooked'], $at, 1);
	$registry = $GLOBALS['wp_filter'][$name] ?? null;
	foreach($registry?->callbacks[$priority] ?? [] as $place => $held)
	{
		if($held === $callback)
		{
			unset($registry->callbacks[$priority][$place]);
			break;
		}
	}
	
	return true;
}

class WP_HTTP_Proxy
{
	public function is_enabled(): bool
	{
		return $GLOBALS['wp']['proxy'];
	}
	
	public function send_through_proxy(
		string $url,
	): bool
	{
		return in_array((string)parse_url($url, PHP_URL_HOST), $GLOBALS['wp']['proxy_bypass'], true) === false;
	}
}

// add_filter() and add_action() recorded (wp_shim_reset(): hooked, handed, unguarded)
function wp_shim_hook(
	array $arguments,
): void
{
	$callback = $arguments[1] ?? null;
	$GLOBALS['wp']['hooked'][] = [$arguments[0] ?? '', $callback instanceof Guard ? $callback->callback : $callback, $arguments[2] ?? 10, $arguments[3] ?? 1];
	$GLOBALS['wp']['handed'][] = [$arguments[0] ?? '', $callback];
	// WordPress's own registry, as far as the plugin reads it: the callbacks of a hook by priority
	if(is_array($GLOBALS['wp_filter'] ?? null))
	{
		$GLOBALS['wp_filter'][$arguments[0] ?? '']??= (object)['callbacks' => []];
		$GLOBALS['wp_filter'][$arguments[0] ?? '']->callbacks[$arguments[2] ?? 10][] = $callback;
	}
	if($callback instanceof Guard === false)
	{
		$GLOBALS['wp']['unguarded'][] = $arguments[0] ?? '';
	}
}

// whether anything was hooked by that name, as add_action() recorded it
function has_action(
	string $hook,
	mixed $callback = false,
): bool
{
	foreach($GLOBALS['wp']['hooked'] as [$name])
	{
		if($name === $hook)
		{
			return true;
		}
	}
	
	return false;
}

// whether a callback is registered under the hook: one apply_filters() runs, or one add_filter() recorded
function has_filter(
	string $hook,
	mixed $callback = false,
): bool
{
	if(($GLOBALS['wp']['filters'][$hook] ?? []) !== [])
	{
		return true;
	}
	
	return has_action($hook);
}

function did_action(
	string $hook,
): int
{
	return $GLOBALS['wp']['did'][$hook] ?? 0;
}

function wp_doing_cron(): bool
{
	return $GLOBALS['wp']['doing_cron'];
}

function is_admin(): bool
{
	return $GLOBALS['wp']['admin'];
}

function content_url(): string
{
	return $GLOBALS['wp']['content_url'];
}

function site_url(): string
{
	return $GLOBALS['wp']['site_url'];
}

function _get_cron_array(): array
{
	return $GLOBALS['wp']['cron'];
}

function __(
	string $text,
	string $domain = '',
): string
{
	return $GLOBALS['wp']['translations'][$text] ?? $text;
}

// the form for $number, translated where 'translations' holds it
function _n(
	string $single,
	string $plural,
	int $number,
	string $domain = '',
): string
{
	$form = $number === 1 ? $single : $plural;
	
	return $GLOBALS['wp']['translations'][$form] ?? $form;
}

function wp_date(
	string $format,
	?int $timestamp = null,
): string
{
	return date($format, $timestamp ?? time());
}

function human_time_diff(
	int $from,
	int $to = 0,
): string
{
	return max(1, intdiv(abs(($to === 0 ? time() : $to) - $from), 60)) . ' mins';
}

function plugin_basename(
	string $file,
): string
{
	return 'ovos-codesafe/ovos-codesafe.php';
}

function get_transient(
	string $key,
): mixed
{
	$GLOBALS['wp']['transient_reads'][$key] = ($GLOBALS['wp']['transient_reads'][$key] ?? 0) + 1;
	
	return array_key_exists($key, $GLOBALS['wp']['transients'])
		? $GLOBALS['wp']['transients'][$key]
		: $GLOBALS['wp']['transient'];
}

function set_transient(
	string $key,
	mixed $value,
	int $ttl,
): bool
{
	$GLOBALS['wp']['transient_writes'][$key] = ($GLOBALS['wp']['transient_writes'][$key] ?? 0) + 1;
	$GLOBALS['wp']['transient'] = $value;
	$GLOBALS['wp']['transients'][$key] = $value;
	
	return true;
}

function delete_transient(
	string $key,
): bool
{
	unset($GLOBALS['wp']['transients'][$key]);
	
	return true;
}

/** an object cache entry dropped: the shim keeps none, so each call is only recorded */
function wp_cache_delete(
	int|string $key,
	string $group = '',
): bool
{
	$GLOBALS['wp']['cache_deleted'][] = [$key, $group];
	
	return true;
}

function delete_option(
	string $name,
): bool
{
	unset($GLOBALS['wp']['options'][$name], $GLOBALS['wp']['autoload'][$name]);
	
	return true;
}

function is_multisite(): bool
{
	return $GLOBALS['wp']['multisite'];
}

/** core's check of a URL the server is to fetch, the part the tests lean on: no private or reserved address, core's three ports */
function wp_http_validate_url(
	string $url,
): string|false
{
	$parts = parse_url($url);
	$host = strtolower((string)($parts['host'] ?? ''));
	$address = $host === 'localhost' ? '127.0.0.1' : trim($host, '[]');
	if($host === '' || (filter_var($address, FILTER_VALIDATE_IP) !== false
		&& filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false))
	{
		return false;
	}
	
	return isset($parts['port']) === false || in_array($parts['port'], [80, 443, 8080], true) ? $url : false;
}

/** the settings API's word to the page: kept by code, as the page lists them */
function add_settings_error(
	string $setting,
	string $code,
	string $message,
	string $type = 'error',
): void
{
	$GLOBALS['wp']['settings_errors'][$code] = $message;
}

function is_main_site(): bool
{
	return $GLOBALS['wp']['main_site'];
}

function is_main_network(): bool
{
	return $GLOBALS['wp']['main_network'];
}

/** the upload directory as WordPress resolves it, without making it */
function wp_get_upload_dir(): array
{
	return ['basedir' => $GLOBALS['wp']['upload_basedir'], 'baseurl' => $GLOBALS['wp']['upload_baseurl'], 'error' => false];
}

function plugins_url(): string
{
	return $GLOBALS['wp']['plugins_url'];
}

function get_theme_root_uri(): string
{
	return $GLOBALS['wp']['theme_root_uri'];
}

function get_main_site_id(): int
{
	return 1;
}

function get_blog_option(
	int $id,
	string $name,
	mixed $default = false,
): mixed
{
	return $GLOBALS['wp']['blog_options'][$id][$name] ?? $GLOBALS['wp']['main_options'][$name] ?? $default;
}

function get_current_blog_id(): int
{
	return $GLOBALS['wp']['blog_id'];
}

/** another site of the network as the current one, until restore_current_blog(): each switch noted */
function switch_to_blog(
	int $id,
): bool
{
	$GLOBALS['wp']['switched'][] = $id;
	$GLOBALS['wp']['blog_stack'][] = $GLOBALS['wp']['blog_id'];
	$GLOBALS['wp']['blog_id'] = $id;
	
	return true;
}

function restore_current_blog(): bool
{
	$GLOBALS['wp']['blog_id'] = array_pop($GLOBALS['wp']['blog_stack']) ?? $GLOBALS['wp']['blog_id'];
	
	return true;
}

/** the network's site ids, cut to `number` as core cuts them (0 = every site) */
function get_sites(
	array $args = [],
): array
{
	$GLOBALS['wp']['sites_asked'][] = $args;
	$number = (int)($args['number'] ?? 100);
	
	return $number > 0 ? array_slice($GLOBALS['wp']['sites'], 0, $number) : $GLOBALS['wp']['sites'];
}

function is_wp_error(
	mixed $value,
): bool
{
	return $value instanceof WP_Error;
}

function wp_remote_retrieve_response_code(
	array $response,
): int
{
	return $response['code'];
}

function wp_remote_retrieve_body(
	array $response,
): string
{
	return $response['body'];
}

function wp_remote_get(
	string $url,
	array $args,
): mixed
{
	if(str_ends_with($url, '.sig'))
	{
		return array_key_exists($url, $GLOBALS['wp']['sig_by_url'])
			? ['code' => $GLOBALS['wp']['sig_status'], 'body' => $GLOBALS['wp']['sig_by_url'][$url]]
			: ['code' => 404, 'body' => 'Not Found'];
	}
	
	$GLOBALS['wp']['got'][] = [$url, $args];
	if(array_key_exists($url, $GLOBALS['wp']['get_by_url']))
	{
		return $GLOBALS['wp']['get_by_url'][$url];
	}
	foreach($GLOBALS['wp']['http_hooks']['pre_http_request'] ?? [] as $callback)
	{
		$callback(false, $args, $url);
	}
	$how = $GLOBALS['wp']['curl_by_url'][$url] ?? $GLOBALS['wp']['curl_info'];
	if($how !== null)
	{
		wp_shim_exchange($url, $args, $how);
	}
	$response = ['code' => $GLOBALS['wp']['get_status'], 'headers' => $GLOBALS['wp']['get_headers'], 'body' => json_encode($GLOBALS['wp']['api'])];
	foreach($GLOBALS['wp']['http_hooks']['http_api_debug'] ?? [] as $callback)
	{
		$callback($response, 'response', 'WpOrg\\Requests\\Requests', $args, $url);
	}
	foreach($GLOBALS['wp']['http_hooks']['http_response'] ?? [] as $callback)
	{
		$callback($response, $args, $url);
	}
	
	return $response;
}

// A listener of the stand-in's on a loopback address, made once: the port it took. It answers every request 200
// (wp_shim_exchange()), so curl's account of a request made to it is curl's own
function wp_shim_listen(
	string $address,
): int
{
	static $servers = [];
	$servers[$address]??= stream_socket_server('tcp://' . $address . ':0');
	$GLOBALS['wp_shim_servers'] = $servers;
	
	return (int)substr(strrchr((string)stream_socket_get_name($servers[$address], false), ':'), 1);
}

// WordPress's curl transport for one request: the handle goes to http_api_curl before the request is sent, then
// the request is made for real to the stand-in's own listeners, the URL's host standing for the address $how names
function wp_shim_exchange(
	string $url,
	array $args,
	array $how,
): void
{
	$handle = curl_init();
	$asked = (string)($how['ask'] ?? $url);
	$parts = parse_url($asked);
	curl_setopt_array($handle, [
		CURLOPT_URL => $asked,
		CURLOPT_RETURNTRANSFER => true,
		CURLOPT_TIMEOUT => 5,
		CURLOPT_PROXY => '',
		CURLOPT_RESOLVE => [($parts['host'] ?? '') . ':' . ($parts['port'] ?? 80) . ':' . ($how['to'] ?? '')],
	]);
	foreach($GLOBALS['wp']['handed'] as [$name, $callback])
	{
		if($name === 'http_api_curl')
		{
			$callback($handle, $args, $url);
		}
	}
	if(($how['to'] ?? '') === '')
	{
		return;
	}
	$multi = curl_multi_init();
	curl_multi_add_handle($multi, $handle);
	$open = [];
	$until = microtime(true) + 5;
	do
	{
		curl_multi_exec($multi, $running);
		$read = array_merge(array_values($GLOBALS['wp_shim_servers'] ?? []), $open);
		$write = $except = null;
		if($read !== [] && stream_select($read, $write, $except, 0, 2000) > 0)
		{
			foreach($read as $stream)
			{
				if(in_array($stream, $open, true) === false)
				{
					$open[] = stream_socket_accept($stream, 0);
					continue;
				}
				// the request's head is in: answered, and the connection closed
				if(str_contains((string)fread($stream, 8192), "\r\n\r\n"))
				{
					fwrite($stream, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
				}
				fclose($stream);
				array_splice($open, (int)array_search($stream, $open, true), 1);
			}
		}
	}
	while($running > 0 && microtime(true) < $until);
	curl_multi_remove_handle($multi, $handle);
}

function wp_remote_retrieve_headers(
	array $response,
): array
{
	return $response['headers'] ?? [];
}

function download_url(
	string $url,
): mixed
{
	if(array_key_exists($url, $GLOBALS['wp']['zip_by_url']) === false)
	{
		return new WP_Error('http_404', 'not found');
	}
	
	$path = tempnam(sys_get_temp_dir(), 'upd');
	file_put_contents($path, $GLOBALS['wp']['zip_by_url'][$url]);
	$GLOBALS['wp']['downloaded'][] = $path;
	
	return $path;
}

function get_option(
	string $name,
	mixed $default = false,
): mixed
{
	// how often each was asked for, for the tests that count the database's work (a missing option is a query in core)
	$GLOBALS['wp']['option_reads'][$name] = ($GLOBALS['wp']['option_reads'][$name] ?? 0) + 1;
	if(isset($GLOBALS['wp']['options'][$name]) === false)
	{
		return $default;
	}
	
	// core's own: a stored value passes option_<name>, where WP_HOME and WP_SITEURL replace it (_config_wp_home())
	return apply_filters('option_' . $name, $GLOBALS['wp']['options'][$name], $name);
}

/**
 * core's: the autoloaded options as stored, no option_<name> filter applied;
 * an option update_option() wrote with autoload off is not among them, as in
 * core, where reading it is a query of its own
 */
function wp_load_alloptions(
	bool $force = false,
): array
{
	$off = array_keys(array_filter($GLOBALS['wp']['autoload'] ?? [], static fn(mixed $autoload): bool => in_array($autoload, [false, 'off', 'no'], true)));
	
	return array_diff_key($GLOBALS['wp']['options'], array_flip($off));
}

function add_option(
	string $name,
	mixed $value = '',
): bool
{
	if(array_key_exists($name, $GLOBALS['wp']['options']))
	{
		return false;
	}
	$GLOBALS['wp']['options'][$name] = $value;
	
	return true;
}

function update_option(
	string $name,
	mixed $value,
	mixed $autoload = null,
): bool
{
	if(in_array($name, $GLOBALS['wp']['kept_back'] ?? [], true))
	{
		return false;
	}
	$GLOBALS['wp']['options'][$name] = $value;
	$GLOBALS['wp']['writes'][$name] = ($GLOBALS['wp']['writes'][$name] ?? 0) + 1;
	// core keeps an option's autoload as last given; none given keeps it as it was
	if($autoload !== null)
	{
		$GLOBALS['wp']['autoload'][$name] = $autoload;
	}
	
	return true;
}

function wp_remote_post(
	string $url,
	array $args,
): mixed
{
	$GLOBALS['wp']['posted'][] = [$url, $args];
	
	return $GLOBALS['wp']['post_status'] === 0
		? new WP_Error('http_request_failed', 'unreachable')
		: ['code' => $GLOBALS['wp']['post_status'], 'body' => $GLOBALS['wp']['post_body']];
}

/** a bare `&` as an entity, as WordPress writes it */
function wp_kses_normalize_entities(
	string $content,
	string $context = 'html',
): string
{
	return (string)preg_replace('/&(?![A-Za-z][A-Za-z0-9]{1,31};|#[0-9]{1,7};|#x[0-9A-Fa-f]{1,6};)/', '&amp;', $content);
}

/** the post filter's two moves the tests lean on: a script taken out, a stray bracket written as an entity */
function wp_kses_post(
	mixed $data,
): string
{
	$data = (string)preg_replace('~<script\b[^>]*>.*?</script>~is', '', wp_kses_normalize_entities((string)$data));
	
	return (string)preg_replace(['~<(?![A-Za-z/])~', '~(?<=\s)>~'], ['&lt;', '&gt;'], $data);
}

function apply_filters(
	string $name,
	mixed $value,
	mixed ...$arguments,
): mixed
{
	foreach($GLOBALS['wp']['filters'][$name] ?? [] as $callback)
	{
		$value = $callback($value, ...$arguments);
	}
	
	return $value;
}

function wp_unslash(
	mixed $value,
): mixed
{
	return is_array($value)
		? array_map('wp_unslash', $value)
		: (is_string($value) ? stripslashes($value) : $value);
}

/** core's: PHP's parse_url() */
function wp_parse_url(
	string $url,
	int $component = -1,
): mixed
{
	return parse_url($url, $component);
}

// the real one's damage, restated: tags out, whitespace collapsed, and every
// percent-encoded octet REMOVED (wp-includes/formatting.php
// _sanitize_text_fields) — the reason the plugin reads its report URLs raw
function sanitize_text_field(
	string $value,
): string
{
	$value = trim((string)preg_replace('/[\r\n\t ]+/', ' ', strip_tags($value)));
	$found = false;
	while(preg_match('/%[a-f0-9]{2}/i', $value, $match) === 1)
	{
		$value = str_replace($match[0], '', $value);
		$found = true;
	}
	
	return $found ? trim((string)preg_replace('/ +/', ' ', $value)) : $value;
}

/** core's esc_url() with a protocol list: a scheme outside it empties the URL */
function esc_url_raw(
	string $url,
	?array $protocols = null,
): string
{
	return $protocols === null || in_array(strtolower((string)parse_url($url, PHP_URL_SCHEME)), $protocols, true) ? $url : '';
}

function wp_get_environment_type(): string
{
	return 'production';
}

/** 6.8's surface: the hash a test stores is a plain sha256 of the password */
class WP_Application_Passwords
{
	public static function is_in_use(): bool
	{
		return $GLOBALS['wp']['app_passwords_in_use'];
	}
	
	public static function get_user_application_passwords(
		int $userId,
	): array
	{
		if($GLOBALS['wp']['app_passwords_throw'])
		{
			throw new RuntimeException('the user meta cannot be read');
		}
		
		return $GLOBALS['wp']['app_passwords'][$userId] ?? [];
	}
	
	public static function check_password(
		string $password,
		string $hash,
	): bool
	{
		return hash_equals($hash, hash('sha256', $password));
	}
}

function wp_is_application_passwords_available(): bool
{
	return $GLOBALS['wp']['app_passwords_available'];
}

function wp_is_application_passwords_available_for_user(
	WP_User $user,
): bool
{
	return $GLOBALS['wp']['app_passwords_available'] && in_array($user->ID, $GLOBALS['wp']['app_passwords_refused'], true) === false;
}

function is_email(
	string $email,
): string|false
{
	return filter_var($email, FILTER_VALIDATE_EMAIL) === false ? false : $email;
}

// the valid nonce per action; a stage that makes nonces as WordPress does checks them its own way ('verify_nonce')
function wp_verify_nonce(
	mixed $nonce,
	string|int $action = -1,
): int|false
{
	if(isset($GLOBALS['wp']['verify_nonce']))
	{
		return ($GLOBALS['wp']['verify_nonce'])($nonce, $action);
	}
	
	return is_string($nonce) && $nonce !== '' && ($GLOBALS['wp']['nonces'][$action] ?? null) === $nonce ? 1 : false;
}

function current_user_can(
	string $capability,
): bool
{
	return in_array($capability, $GLOBALS['wp']['current_caps'], true);
}

function rest_get_url_prefix(): string
{
	return apply_filters('rest_url_prefix', 'wp-json');
}

/** the REST server: its registered namespaces and routes, from the shim's state */
class WP_REST_Server
{
	public function get_namespaces(): array
	{
		return $GLOBALS['wp']['rest_namespaces'];
	}
	
	/** each route's handlers, as register_rest_route() keeps them: `methods` and `permission_callback` */
	public function get_routes(): array
	{
		return $GLOBALS['wp']['rest_routes'];
	}
}

function rest_get_server(): WP_REST_Server
{
	return new WP_REST_Server();
}

/** a REST response: its data, its status, its headers, and the route and handler WordPress matched it to */
class WP_REST_Response
{
	/** @var array<string, string> */
	protected array $headers = [];
	
	protected string $matchedRoute = '';
	
	public function __construct(
		protected mixed $data = null,
		protected int $status = 200,
	)
	{
	}
	
	public function get_status(): int
	{
		return $this->status;
	}
	
	public function get_data(): mixed
	{
		return $this->data;
	}
	
	public function header(
		string $key,
		string $value,
		bool $replace = true,
	): void
	{
		$this->headers[$key] = $replace || isset($this->headers[$key]) === false ? $value : $this->headers[$key] . ', ' . $value;
	}
	
	/** @return array<string, string> */
	public function get_headers(): array
	{
		return $this->headers;
	}
	
	public function set_matched_route(
		string $route,
	): void
	{
		$this->matchedRoute = $route;
	}
	
	public function get_matched_route(): string
	{
		return $this->matchedRoute;
	}
}

/** WordPress's own rest_post_dispatch callback at 10: the matched route's methods its permission callbacks allow, as the Allow header */
function rest_send_allow_header(
	WP_REST_Response $response,
	WP_REST_Server $server,
	WP_REST_Request $request,
): WP_REST_Response
{
	$matched = $response->get_matched_route();
	if($matched === '')
	{
		return $response;
	}
	$allowed = [];
	foreach($server->get_routes()[$matched] ?? [] as $handler)
	{
		foreach($handler['methods'] as $method => $value)
		{
			$allowed[$method] = empty($handler['permission_callback']) || call_user_func($handler['permission_callback'], $request) === true;
		}
	}
	$allowed = array_filter($allowed);
	if($allowed !== [])
	{
		$response->header('Allow', implode(', ', array_map('strtoupper', array_keys($allowed))));
	}
	
	return $response;
}

/** the headers WordPress sends to keep a response out of every cache, Last-Modified taken out */
function wp_get_nocache_headers(): array
{
	$headers = (array)apply_filters('nocache_headers', ['Expires' => 'Wed, 11 Jan 1984 05:00:00 GMT', 'Cache-Control' => 'no-cache, must-revalidate, max-age=0, no-store, private']);
	$headers['Last-Modified'] = false;
	
	return $headers;
}

/** a REST request as WordPress dispatches it: its method, the route it matched, its parameters, headers and body */
class WP_REST_Request
{
	/**
	 * @param array<string, mixed> $query
	 * @param array<string, mixed> $form
	 * @param array<string, string|list<string>> $headers by their names as sent
	 * @param array<string, mixed> $sanitized each parameter the route's sanitize callback rewrote, by name: WordPress keeps
	 *     it in its parsed copies (sanitize_params(), before rest_request_before_callbacks), never in the body
	 */
	public function __construct(
		protected string $method = 'GET',
		protected string $route = '/',
		protected array $query = [],
		protected array $form = [],
		protected array $headers = [],
		protected string $body = '',
		protected array $sanitized = [],
	)
	{
	}
	
	public function get_route(): string
	{
		return $this->route;
	}
	
	public function get_method(): string
	{
		return $this->method;
	}
	
	public function get_query_params(): array
	{
		return $this->sanitizedOf($this->query);
	}
	
	public function get_body_params(): array
	{
		return $this->sanitizedOf($this->form);
	}
	
	/** a parsed copy as the route's sanitize callbacks left it */
	protected function sanitizedOf(
		array $params,
	): array
	{
		return array_intersect_key($this->sanitized, $params) + $params;
	}
	
	/** each header by its name as WordPress keeps it, lower case with `_` for `-`, its values a list */
	public function get_headers(): array
	{
		$named = [];
		foreach($this->headers as $name => $values)
		{
			$named[strtolower(str_replace('-', '_', (string)$name))] = (array)$values;
		}
		
		return $named;
	}
	
	public function get_body(): string
	{
		return $this->body;
	}
	
	/** the body decoded where its Content-Type is JSON, as WordPress parses it and the route's sanitize callbacks left it; null otherwise */
	public function get_json_params(): ?array
	{
		$type = strtolower((string)($this->get_headers()['content_type'][0] ?? ''));
		$json = str_contains($type, 'json') ? json_decode($this->body, true) : null;
		
		return is_array($json) ? $this->sanitizedOf($json) : null;
	}
}

function is_404(): bool
{
	return $GLOBALS['wp']['is_404'];
}

function wp_doing_ajax(): bool
{
	return $GLOBALS['wp']['doing_ajax'];
}

// the login cookie's user, else a determine_current_user filter's (a token plugin's), asked on every call:
// WordPress caches the answer, and clears a cached user 0 before it authenticates a REST request
function is_user_logged_in(): bool
{
	return $GLOBALS['wp']['logged_in'] || (int)apply_filters('determine_current_user', false) > 0;
}

// the current user's id, 0 for no one: user_id while the login cookie signs them in, else a determine_current_user filter's
function get_current_user_id(): int
{
	if($GLOBALS['wp']['logged_in'])
	{
		return (int)$GLOBALS['wp']['user_id'];
	}
	
	return max(0, (int)apply_filters('determine_current_user', false));
}

function wp_is_serving_rest_request(): bool
{
	return $GLOBALS['wp']['serving_rest'];
}

/** the site's name and the core version, the two the plugin reads */
function get_bloginfo(
	string $show = '',
): string
{
	return $show === 'version' ? (string)$GLOBALS['wp_version'] : 'Test site';
}

/** the site's locale: en_US unless a test sets `locale` */
function get_locale(): string
{
	return (string)($GLOBALS['wp']['locale'] ?? 'en_US');
}

/** a site option: the network's on a multisite network, else the site's own option, as core keeps it */
function get_site_option(
	string $name,
	mixed $default = false,
): mixed
{
	// how often each was read, for the tests that count the database's work
	$GLOBALS['wp']['reads'][$name] = ($GLOBALS['wp']['reads'][$name] ?? 0) + 1;
	
	return $GLOBALS['wp']['multisite']
		? ($GLOBALS['wp']['site_options'][$name] ?? $default)
		: ($GLOBALS['wp']['options'][$name] ?? $default);
}

/**
 * The login cookie's check: the user `cookie_user` names, else the current
 * user, false for no one; each call recorded, and its word left in
 * $wp_rest_auth_cookie as core's rest_cookie_collect_status() leaves it
 */
function wp_validate_auth_cookie(
	string $cookie = '',
	string $scheme = '',
): int|false
{
	$GLOBALS['wp']['cookie_checks'][] = [$cookie, $scheme];
	$user = array_key_exists('cookie_user', $GLOBALS['wp']) ? $GLOBALS['wp']['cookie_user'] : ((int)$GLOBALS['wp']['user_id'] ?: false);
	$GLOBALS['wp_rest_auth_cookie'] = $user === false ? 'bad_hash' : true;
	
	return $user;
}

function update_site_option(
	string $name,
	mixed $value,
): bool
{
	if(in_array($name, $GLOBALS['wp']['kept_back'] ?? [], true))
	{
		return false;
	}
	if($GLOBALS['wp']['multisite'])
	{
		$GLOBALS['wp']['site_options'][$name] = $value;
	}
	else
	{
		$GLOBALS['wp']['options'][$name] = $value;
	}
	
	return true;
}

/** a site option gone: the network's on a multisite network, else the site's */
function delete_site_option(
	string $name,
): bool
{
	if($GLOBALS['wp']['multisite'])
	{
		unset($GLOBALS['wp']['site_options'][$name]);
	}
	else
	{
		unset($GLOBALS['wp']['options'][$name]);
	}
	
	return true;
}

function get_site_transient(
	string $name,
): mixed
{
	return $GLOBALS['wp']['site_transients'][$name] ?? false;
}

/** DISALLOW_FILE_MODS, as core answers it */
function wp_is_file_mod_allowed(
	string $context,
): bool
{
	return (bool)apply_filters('file_mod_allowed', $GLOBALS['wp']['file_mods'], $context);
}

/** core's: the updater not disabled, then the type's own filter */
function wp_is_auto_update_enabled_for_type(
	string $type,
): bool
{
	$enabled = (new WP_Automatic_Updater())->is_disabled() === false;
	
	return match($type)
	{
		'plugin' => (bool)apply_filters('plugins_auto_update_enabled', $enabled),
		'theme' => (bool)apply_filters('themes_auto_update_enabled', $enabled),
		default => false,
	};
}

/** core's: the auto_update_{type} filter's verdict, null when no filter decides */
function wp_is_auto_update_forced_for_item(
	string $type,
	mixed $update,
	object $item,
): mixed
{
	return apply_filters('auto_update_' . $type, $update, $item);
}

/** the updater's two answers the plugin reads, from the shim's state */
class WP_Automatic_Updater
{
	public function is_disabled(): bool
	{
		return wp_is_file_mod_allowed('automatic_updater') === false
			|| (bool)apply_filters('automatic_updater_disabled', $GLOBALS['wp']['updater_disabled']);
	}
	
	public function is_vcs_checkout(
		string $context,
	): bool
	{
		return (bool)apply_filters('automatic_updates_is_vcs_checkout', $GLOBALS['wp']['vcs'], $context);
	}
}

/** a user's meta from the shim's state; $single answers the value itself, '' when there is none, as core does */
function get_user_meta(
	int $userId,
	string $key = '',
	bool $single = false,
): mixed
{
	$value = $GLOBALS['wp']['user_meta'][$userId][$key] ?? null;
	
	if($single)
	{
		return $value ?? '';
	}
	
	return $value === null ? [] : [$value];
}

/** core's session store, the part verify() runs: the session_token_manager filter names the class */
abstract class WP_Session_Tokens
{
	protected function __construct(
		protected int $user_id,
	)
	{
	}
	
	final public static function get_instance(
		int $user_id,
	): WP_Session_Tokens
	{
		$manager = apply_filters('session_token_manager', 'WP_User_Meta_Session_Tokens');
		
		return new $manager($user_id);
	}
	
	/** a token is a session when its sha256 is the key of one not expired yet */
	final public function verify(
		string $token,
	): bool
	{
		return (bool)$this->get_session(hash('sha256', $token));
	}
	
	final protected function is_still_valid(
		array $session,
	): bool
	{
		return $session['expiration'] >= time();
	}
	
	abstract protected function get_session(
		string $verifier,
	): ?array;
}

/** core's default store: the sessions in the user meta session_tokens, a bare integer read as an expiration */
class WP_User_Meta_Session_Tokens extends WP_Session_Tokens
{
	protected function get_sessions(): array
	{
		$sessions = get_user_meta($this->user_id, 'session_tokens', true);
		if(is_array($sessions) === false)
		{
			return [];
		}
		$sessions = array_map(static fn(mixed $session): mixed => is_int($session) ? ['expiration' => $session] : $session, $sessions);
		
		return array_filter($sessions, [$this, 'is_still_valid']);
	}
	
	protected function get_session(
		string $verifier,
	): ?array
	{
		return $this->get_sessions()[$verifier] ?? null;
	}
}

function wp_get_current_user(): WP_User
{
	return new WP_User((int)$GLOBALS['wp']['user_id'], '', '', $GLOBALS['wp']['current_caps']);
}

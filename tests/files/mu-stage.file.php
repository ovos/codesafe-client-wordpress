<?php
declare(strict_types=1);

/**
 * WordPress up to its must-use plugins, for Tests\ShieldLoginCookie through
 * php-cgi: the shim's functions and classes, the state the test wrote
 * (CODESAFE_MU_STATE: the site options, the user meta, the users table,
 * wp-config's constants, the site root, the mu-plugin; where given, whether
 * it is a network, its options, whether this is its main site, and the
 * options whose read throws), a
 * users table behind $wpdb, ABSPATH, then the mu-plugin; where the state
 * gives `loaded`, plugins_loaded then runs every callback hooked there, by
 * priority, with the user WordPress holds by then (`logged_in`, `user_id`,
 * `caps`, `auth_cookie`, `nonces`) and, where `adapter` says so, the
 * plugin's adapter's word that it hooked itself (Prepend::ADAPTER). What
 * the request leaves for the plugins is printed: whether an early layer
 * judged and passed it (Prepend::JUDGED), stashed a verdict
 * (Prepend::MARK), that verdict, the reports stashed with it, how many
 * times the users table was read, and whether plugins_loaded ran.
 *
 * Under tests/files/, so the runner never takes it for a test.
 */
$state = json_decode((string)file_get_contents((string)getenv('CODESAFE_MU_STATE')), true);
require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
$GLOBALS['wp']['options'] = $state['options'];
$GLOBALS['wp']['user_meta'] = $state['user_meta'];
// a network, where the state says so, its options, and whether this is its main site
$GLOBALS['wp']['multisite'] = $state['multisite'] ?? false;
$GLOBALS['wp']['site_options'] = $state['site_options'] ?? [];
$GLOBALS['wp']['main_site'] = $state['main_site'] ?? true;
// an option whose read throws, as a filter on it may
foreach($state['throwing'] ?? [] as $name)
{
	$GLOBALS['wp']['filters']['option_' . $name][] = static fn(): never => throw new RuntimeException('unreadable option ' . $name);
}
foreach($state['constants'] as $name => $value)
{
	define($name, $value);
}
// the users table as the check reads it: a prepared lookup by login
$GLOBALS['wpdb'] = new class($state['users'])
{
	public string $users = 'wp_users';
	
	public string $last_error = '';
	
	public int $queries = 0;
	
	public function __construct(
		protected array $rows,
	)
	{
	}
	
	public function prepare(
		string $query,
		mixed ...$arguments,
	): array
	{
		return [$query, $arguments];
	}
	
	public function get_row(
		array $prepared,
	): ?object
	{
		$this->queries++;
		$row = $this->rows[$prepared[1][0] ?? ''] ?? null;
		
		return $row === null ? null : (object)['ID' => (string)$row[0], 'user_pass' => $row[1]];
	}
};
define('ABSPATH', $state['root'] . '/');
include $state['mu_plugin'];
if(isset($state['loaded']))
{
	$loaded = $state['loaded'];
	$GLOBALS['wp']['logged_in'] = $loaded['logged_in'] ?? false;
	$GLOBALS['wp']['user_id'] = $loaded['user_id'] ?? 0;
	$GLOBALS['wp']['current_caps'] = $loaded['caps'] ?? [];
	$GLOBALS['wp']['nonces'] = $loaded['nonces'] ?? [];
	if(isset($loaded['auth_cookie']))
	{
		$GLOBALS['wp_rest_auth_cookie'] = $loaded['auth_cookie'];
	}
	if($loaded['adapter'] ?? false)
	{
		define('CODESAFE_SHIELD_ADAPTER', true);
	}
	// as WP_Hook runs them: by priority, in the order hooked within one
	$hooked = array_values(array_filter($GLOBALS['wp']['hooked'], static fn(array $hook): bool => $hook[0] === 'plugins_loaded'));
	usort($hooked, static fn(array $one, array $other): int => $one[2] <=> $other[2]);
	foreach($hooked as $hook)
	{
		($hook[1])();
	}
}
$stash = $GLOBALS['ovos_codesafe_shield_prepend'] ?? null;
echo json_encode([
	'plugins' => true,
	'judged' => defined('CODESAFE_SHIELD_JUDGED'),
	'mark' => defined('CODESAFE_SHIELD_PREPENDED'),
	'stash' => is_array($stash) ? $stash['verdict']->outcome : null,
	'reports' => is_array($stash) ? count($stash['reports'] ?? []) : 0,
	'queries' => $GLOBALS['wpdb']->queries,
] + (isset($state['loaded']) ? ['loaded' => true] : []));

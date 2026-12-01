<?php
declare(strict_types=1);

/**
 * WordPress up to its must-use plugins, for Tests\ShieldLoginCookie through
 * php-cgi: the shim's functions and classes, the state the test wrote
 * (CODESAFE_MU_STATE: the site options, the user meta, the users table,
 * wp-config's constants, the site root, the mu-plugin; where given, whether
 * it is a network, its options, whether this is its main site, and the
 * options whose read throws), a users table behind $wpdb with the site's
 * table prefix, ABSPATH, then the mu-plugin. What the request leaves for
 * plugins_loaded is printed: whether an early layer judged and passed it
 * (Prepend::JUDGED), stashed a verdict (Prepend::MARK), that verdict, the
 * reports stashed with it, and how many times the users table was read.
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
	
	// a single site's table prefix
	public function get_blog_prefix(): string
	{
		return 'wp_';
	}
	
	// a user's login by their id, as the must-use stage asks it on a network
	public function get_var(
		array $prepared,
	): ?string
	{
		$this->queries++;
		foreach($this->rows as $login => $row)
		{
			if($row[0] === ($prepared[1][0] ?? null))
			{
				return (string)$login;
			}
		}
		
		return null;
	}
};
define('ABSPATH', $state['root'] . '/');
include $state['mu_plugin'];
$stash = $GLOBALS['ovos_codesafe_shield_prepend'] ?? null;
echo json_encode([
	'plugins' => true,
	'judged' => defined('CODESAFE_SHIELD_JUDGED'),
	'mark' => defined('CODESAFE_SHIELD_PREPENDED'),
	'stash' => is_array($stash) ? $stash['verdict']->outcome : null,
	'reports' => is_array($stash) ? count($stash['reports'] ?? []) : 0,
	'queries' => $GLOBALS['wpdb']->queries,
]);

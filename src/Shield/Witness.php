<?php
declare(strict_types=1);

namespace Ovos\Codesafe\Shield;

use Closure;
use Ovos\Codesafe\Guard;
use Throwable;

use function add_action;
use function add_filter;
use function class_exists;
use function function_exists;
use function get_role;
use function headers_list;
use function is_numeric;
use function is_string;
use function ob_start;
use function preg_match;
use function stripos;
use function user_can;

use const PHP_INT_MAX;
use const PHP_OUTPUT_HANDLER_CLEAN;

/**
 * WordPress's witnesses of one armed request (Kernel::arm()): what the site
 * did with it, told to the request's Armed. Every callback only watches: a
 * filter hands its value back as it came, the output handler hands every
 * piece on unchanged and at once, and nothing here throws into WordPress.
 * Only the witnesses the request's marks can explain are hooked at all
 * (Armed::wants())
 */
class Witness
{
	/** a role that holds one of these runs the site */
	public const ADMIN_CAPS = ['manage_options', 'promote_users', 'edit_users', 'activate_plugins'];
	
	/** each piece of output is handed on as it is written: no answer waits for this buffer */
	protected const PIECE = 1;
	
	protected ?Armed $armed;
	
	/** whether the output handler was started, so the answer is read at the end */
	protected bool $hears = false;
	
	/**
	 * @param Closure(Armed): void $land reports what the witnesses saw (Kernel::landed())
	 */
	public function __construct(
		Armed $armed,
		protected Closure $land,
	)
	{
		$this->armed = $armed;
	}
	
	/** the hooks of the witnesses this request wants, and the shutdown that reports them */
	public function watch(): void
	{
		$armed = $this->armed;
		if($armed === null || function_exists('add_filter') === false || function_exists('add_action') === false)
		{
			return;
		}
		if($armed->wants(Armed::DATABASE))
		{
			add_filter('query', self::behindGuard([$this, 'sawQuery']), PHP_INT_MAX);
		}
		if($armed->wants(Armed::FETCH))
		{
			add_filter('pre_http_request', self::behindGuard([$this, 'sawFetch']), PHP_INT_MAX, 3);
		}
		add_action('user_register', self::behindGuard([$this, 'sawUser']), PHP_INT_MAX);
		add_action('set_user_role', self::behindGuard([$this, 'sawRole']), PHP_INT_MAX, 3);
		add_action('add_user_role', self::behindGuard([$this, 'sawRole']), PHP_INT_MAX, 2);
		add_action('update_option_users_can_register', self::behindGuard([$this, 'sawSignUp']), PHP_INT_MAX, 2);
		add_action('update_option_default_role', self::behindGuard([$this, 'sawDefaultRole']), PHP_INT_MAX, 2);
		if($armed->wants(Armed::CONTENT))
		{
			$this->hears = ob_start([$this, 'sawOutput'], self::PIECE);
		}
		// behind WordPress's own flush of every buffer, before the sender's
		add_action('shutdown', self::behindGuard([$this, 'close']), PHP_INT_MAX);
	}
	
	/** query: a statement on its way to the database; goes back unchanged */
	public function sawQuery(
		mixed $query = '',
	): mixed
	{
		try
		{
			if(is_string($query))
			{
				$this->armed?->statement($query);
			}
		}
		catch(Throwable)
		{
			// a witness never breaks a query
		}
		
		return $query;
	}
	
	/**
	 * pre_http_request: a URL the site is about to ask for, unless a callback
	 * answered in its place; goes back unchanged
	 */
	public function sawFetch(
		mixed $pre = false,
		mixed $args = [],
		mixed $url = '',
	): mixed
	{
		try
		{
			if($pre === false && is_string($url))
			{
				$this->armed?->fetched($url);
			}
		}
		catch(Throwable)
		{
			// a witness never breaks a fetch
		}
		
		return $pre;
	}
	
	/** user_register: a new user who runs the site */
	public function sawUser(
		mixed $userId = 0,
	): void
	{
		try
		{
			$known = is_numeric($userId) && function_exists('user_can');
			if($known && self::runsSite(fn(string $cap): bool => user_can((int)$userId, $cap)))
			{
				$this->armed?->user(Armed::ADMIN_CREATED);
			}
		}
		catch(Throwable)
		{
			// a witness never breaks a registration
		}
	}
	
	/**
	 * set_user_role and add_user_role: a user that existed was given a role
	 * that runs the site. A new user's first role is user_register's to say
	 */
	public function sawRole(
		mixed $userId = 0,
		mixed $role = '',
		mixed $oldRoles = null,
	): void
	{
		try
		{
			if($oldRoles !== [] && self::roleRuns($role))
			{
				$this->armed?->user(Armed::ROLE_RAISED);
			}
		}
		catch(Throwable)
		{
			// a witness never breaks a role change
		}
	}
	
	/** update_option_users_can_register: sign-up was switched on */
	public function sawSignUp(
		mixed $old = null,
		mixed $value = null,
	): void
	{
		try
		{
			if((bool)$value && (bool)$old === false)
			{
				$this->armed?->user(Armed::REGISTRATION_OPENED);
			}
		}
		catch(Throwable)
		{
			// a witness never breaks a saved option
		}
	}
	
	/** update_option_default_role: who signs up from now on runs the site */
	public function sawDefaultRole(
		mixed $old = null,
		mixed $value = null,
	): void
	{
		try
		{
			if(self::roleRuns($value) && self::roleRuns($old) === false)
			{
				$this->armed?->user(Armed::DEFAULT_ROLE_RAISED);
			}
		}
		catch(Throwable)
		{
			// a witness never breaks a saved option
		}
	}
	
	/**
	 * The output handler: a piece of the answer on its way out, handed on as
	 * it came. A piece the site throws away is not part of the answer
	 */
	public function sawOutput(
		string $piece,
		int $phase = 0,
	): string
	{
		try
		{
			if(($phase & PHP_OUTPUT_HANDLER_CLEAN) === 0)
			{
				$this->armed?->heard($piece);
			}
		}
		catch(Throwable)
		{
			// a witness never breaks the answer
		}
		
		return $piece;
	}
	
	/** shutdown: the answer is read, the time taken, and what the witnesses saw is reported, once */
	public function close(): void
	{
		try
		{
			$armed = $this->armed;
			$this->armed = null;
			if($armed === null)
			{
				return;
			}
			if($this->hears)
			{
				$armed->answered(self::answersHtml());
			}
			$armed->took();
			if($armed->spoke())
			{
				($this->land)($armed);
			}
		}
		catch(Throwable)
		{
			// never break the host site
		}
	}
	
	/** whether a role of this name holds a capability that runs the site */
	protected static function roleRuns(
		mixed $role,
	): bool
	{
		$held = is_string($role) && $role !== '' && function_exists('get_role') ? get_role($role) : null;
		
		return $held !== null && self::runsSite(fn(string $cap): bool => $held->has_cap($cap));
	}
	
	/**
	 * @param Closure(string): bool $can whether a capability is held
	 */
	protected static function runsSite(
		Closure $can,
	): bool
	{
		foreach(self::ADMIN_CAPS as $cap)
		{
			if($can($cap))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/** whether the answer goes out as HTML: its Content-Type says so, or names nothing and PHP's default stands */
	protected static function answersHtml(): bool
	{
		foreach(headers_list() as $line)
		{
			if(preg_match('~^content-type:(.*)$~i', $line, $found) === 1)
			{
				return stripos($found[1], 'html') !== false;
			}
		}
		
		return true;
	}
	
	/** a callback behind the plugin's guard, where that class is loaded */
	protected static function behindGuard(
		callable $callback,
	): callable
	{
		return class_exists(Guard::class) ? new Guard($callback) : $callback;
	}
}

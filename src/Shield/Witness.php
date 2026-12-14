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
use function ini_get;
use function intdiv;
use function is_numeric;
use function is_string;
use function memory_get_usage;
use function ob_get_contents;
use function ob_get_length;
use function ob_get_level;
use function preg_match;
use function stripos;
use function strtolower;
use function user_can;

use const PHP_INT_MAX;
use const PHP_INT_MIN;

/**
 * WordPress's witnesses of one armed request (Kernel::arm()): what the site
 * did with it, told to the request's Armed. Every callback only watches: a
 * filter hands its value back as it came, the answer is read from the
 * site's own buffer and no buffer is opened, closed or changed, and
 * nothing here throws into WordPress.
 * Only the witnesses the request's marks can explain are hooked at all
 * (Armed::wants())
 */
class Witness
{
	/** a role that holds one of these runs the site */
	public const ADMIN_CAPS = ['manage_options', 'promote_users', 'edit_users', 'activate_plugins'];
	
	/**
	 * The longest buffer the look reads. PHP hands a buffer only whole, as a
	 * copy, so a longer one is not read at all; of what is read the kernel
	 * keeps Armed::ANSWER_MAX bytes
	 */
	public const HELD_MAX = 1048576;
	
	/** the memory that stays free beside the copy, or the buffer is not read */
	public const SPARE = 4194304;
	
	/**
	 * A memory limit PHP takes whole and without a word: digits with no
	 * leading zero, K, M, G or nothing behind them, blanks around either
	 */
	public const LIMIT = '~^[\x09-\x0d\x20]*([1-9][0-9]{0,17})[\x09-\x0d\x20]*([KkMmGg]?)[\x09-\x0d\x20]*$~D';
	
	/** what limitOf() gives for a limit that is none */
	public const NO_LIMIT = -1;
	
	/** the bytes a limit's letter stands for */
	public const UNITS = ['' => 1, 'k' => 1024, 'm' => 1048576, 'g' => 1073741824];
	
	/**
	 * The first shutdown hook: before WordPress flushes the buffers
	 * (wp_ob_end_flush_all, priority 1) and before a plugin's own shutdown
	 * hook lets its page go, after which only a tail is left to read
	 */
	public const LOOK_PRIORITY = PHP_INT_MIN;
	
	protected ?Armed $armed;
	
	/** whether the answer's content is wanted, so the shutdown reads what the look kept */
	protected bool $hears = false;
	
	/** whether the look ran: the same bytes read twice would join into text no answer held */
	protected bool $looked = false;
	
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
			$this->hears = true;
			add_action('shutdown', self::behindGuard([$this, 'look']), self::LOOK_PRIORITY);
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
	 * shutdown, before anything else of it: what the site's own top buffer
	 * still holds is read, once. Only reads: a site's code that counts,
	 * clears or closes its buffers must find them as they are without the
	 * plugin, so no buffer is opened here and none is touched. What was sent
	 * before this is not read, and nothing is said of it
	 */
	public function look(): void
	{
		try
		{
			$armed = $this->armed;
			if($armed === null || $this->looked)
			{
				return;
			}
			$this->looked = true;
			$length = ob_get_level() > 0 ? ob_get_length() : false;
			$unread = $length === false
				|| $length === 0
				|| $length > self::HELD_MAX
				|| self::roomFor($length) === false;
			if($unread)
			{
				return;
			}
			$held = ob_get_contents();
			if(is_string($held))
			{
				$armed->heard($held);
			}
		}
		catch(Throwable)
		{
			// a witness never breaks the answer
		}
	}
	
	/** shutdown: what the look kept is read, the time taken, and what the witnesses saw is reported, once */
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
	
	/**
	 * Whether PHP's memory limit leaves room for a copy of $length bytes, what
	 * the kernel keeps of it, and SPARE beside them: a limit met at the
	 * shutdown is a fatal error in the site's answer. No room where the
	 * limit cannot be told (limitOf())
	 */
	protected static function roomFor(
		int $length,
	): bool
	{
		$limit = self::limitOf((string)ini_get('memory_limit'));
		if($limit === null)
		{
			return false;
		}
		
		return $limit === self::NO_LIMIT || memory_get_usage(true) + 2 * $length + self::SPARE <= $limit;
	}
	
	/**
	 * A memory limit as php.ini writes it, in bytes: NO_LIMIT for -1, null
	 * for a spelling PHP does not take whole (a fraction, another letter, a
	 * sign, a leading zero, nothing) or that passes an integer. Read by a
	 * pattern: PHP's own reader of a quantity raises a warning on such a
	 * spelling, and that warning would stand in the site's answer or its log
	 */
	public static function limitOf(
		string $written,
	): ?int
	{
		if(preg_match('~^[\x09-\x0d\x20]*-1[\x09-\x0d\x20]*$~D', $written) === 1)
		{
			return self::NO_LIMIT;
		}
		if(preg_match(self::LIMIT, $written, $found) !== 1)
		{
			return null;
		}
		$unit = self::UNITS[strtolower($found[2])];
		$number = (int)$found[1];
		
		return $number > intdiv(PHP_INT_MAX, $unit) ? null : $number * $unit;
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

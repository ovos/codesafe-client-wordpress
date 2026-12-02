<?php
declare(strict_types=1);

namespace Ovos\Codesafe;

use Error;

use function method_exists;

/**
 * A callback the plugin hands WordPress (an action, a filter, a page) or
 * PHP's shutdown, guarded: where it meets a class of the plugin that is no
 * longer there (Plugin::lostClass(): an update removed the plugin's folder
 * under this request) it ends alone, with one line in PHP's log for the
 * request (Plugin::lost()), and a filter hands on the value it was given.
 * Any other error is thrown as the callback threw it.
 *
 * A class of its own, never a method of Plugin: a file of this version that
 * a request loads after an update swapped the folder may meet the Plugin
 * class of the version it began with.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
final class Guard
{
	/** @var callable what WordPress or PHP's shutdown runs through this guard */
	public readonly mixed $callback;
	
	public function __construct(
		callable $callback,
	)
	{
		$this->callback = $callback;
	}
	
	public function __invoke(
		mixed ...$arguments,
	): mixed
	{
		try
		{
			return ($this->callback)(...$arguments);
		}
		catch(Error $error)
		{
			// a Plugin class of a version before the guard (the request began on it) has neither: its error stands as it came
			if(method_exists(Plugin::class, 'lost') === false || Plugin::lostClass($error) === false)
			{
				throw $error;
			}
			Plugin::lost($error);
			
			// a filter's value as it came; what an action returns is never read
			return $arguments[0] ?? null;
		}
	}
}

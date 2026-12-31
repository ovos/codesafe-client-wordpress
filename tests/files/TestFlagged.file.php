<?php
declare(strict_types=1);

namespace Tests\Files;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Flagged;

use function basename;
use function in_array;

/**
 * Flagged with its seams open: where the areas are, whether this is a web
 * request, whether PHP can gzip, and what a request did in which order
 */
class TestFlagged extends Flagged
{
	/** the constants a test defines stand for wp-config.php's: one long enough, one too short, one not defined */
	public const SECRETS = ['TESTS_FLAGGED_SECRET', 'TESTS_FLAGGED_SHORT', 'TESTS_FLAGGED_UNDEFINED'];
	
	public bool $onWeb = true;
	
	public bool $hasZlib = true;
	
	/** @var array<string, string> the area roots, as Scan::roots() names them */
	public array $areas = [];
	
	/** @var list<string> `release`, `read <path>` and `post`, in order */
	public array $events = [];
	
	/** @var list<string> the file names PHP cannot read */
	public array $locked = [];
	
	/** @return list<array{area: string, path: string}> the places heard in this request */
	public function asked(): array
	{
		return $this->asks;
	}
	
	/** @return list<string> the values masked */
	public function masks(): array
	{
		return $this->secrets();
	}
	
	protected function web(): bool
	{
		return $this->onWeb;
	}
	
	protected function zlib(): bool
	{
		return $this->hasZlib;
	}
	
	protected function roots(): array
	{
		$this->events[] = 'roots';
		
		return $this->areas;
	}
	
	protected function release(): void
	{
		$this->events[] = 'release';
	}
	
	protected function read(
		string $full,
	): ?string
	{
		$this->events[] = 'read ' . $full;
		
		return in_array(basename($full), $this->locked, true) ? null : parent::read($full);
	}
	
	protected function transmit(
		string $url,
		string $json,
	): void
	{
		$this->events[] = 'post';
		
		parent::transmit($url, $json);
	}
}

/** a Config whose CODESAFE_CODE is the constant a test names */
class TestFlaggedConfig extends Config
{
	public string $constant = '';
	
	public function constantName(
		string $key,
	): string
	{
		return $key === 'code' && $this->constant !== '' ? $this->constant : parent::constantName($key);
	}
}

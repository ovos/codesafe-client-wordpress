<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Spool;
use Ovos\Test;
use Ovos\Test\Internal;
use Ovos\Test\Exception\SkipException;

use function apcu_enabled;
use function array_column;
use function array_fill;
use function array_map;
use function array_merge;
use function array_shift;
use function count;
use function function_exists;
use function is_array;
use function json_decode;
use function json_encode;
use function range;
use function str_repeat;
use function strlen;
use function time;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress-extra.file.php';

/**
 * Sender::flush(): every queued event leaves, in batches codesafe takes —
 * 50 events and 256 KB at most, as codesafe refuses a bigger one whole — a
 * bounded number of them posted per flush. What is not posted waits in the
 * spool for a later request, or is counted where a budget's excess is, so
 * codesafe hears how many. The transport is scripted through transmit();
 * nothing is posted.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class SenderFlush extends Test
{
	protected const PREFIX = 'zz-sender-flush-test:';
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		if(function_exists('apcu_enabled') && apcu_enabled())
		{
			(new Spool(self::PREFIX))->clear();
		}
	}
	
	#[Internal]
	public function deconstruct(): void
	{
		if(function_exists('apcu_enabled') && apcu_enabled())
		{
			(new Spool(self::PREFIX))->clear();
		}
	}
	
	/**
	 * RULE: a flush sends every event it holds, in its order, 50 to a batch.
	 * Falsify: stop at the first batch — 70 of 120 never leave.
	 */
	public function everyQueuedEventLeavesInBatchesOfFifty(): bool
	{
		$sender = $this->sender();
		$sender->queueBlocks(120);
		$sender->flush();
		
		return $this->sizes($sender->posted) === [50, 50, 20]
			&& $this->sent($sender->posted) === self::blocks(0, 119);
	}
	
	/**
	 * RULE: a batch over codesafe's 256 KB body goes in halves, each within
	 * it; nothing of it is cut, and one event over it goes alone. Falsify:
	 * keep the first half alone — 25 of the 50 never leave; halve a single
	 * event — the flush never ends.
	 */
	public function b18ABatchOverTheBodyCapGoesInHalves(): bool
	{
		$sender = $this->sender();
		$sender->queueBlocks(50, 8000);
		$sender->flush();
		$alone = $this->sender();
		$alone->queueBlocks(1, 300000);
		$alone->flush();
		
		return $this->sizes($sender->posted) === [25, 25]
			&& $this->sent($sender->posted) === self::blocks(0, 49)
			&& strlen($sender->posted[0]) <= 262144 && strlen($sender->posted[1]) <= 262144
			&& $this->sizes($alone->posted) === [1] && strlen($alone->posted[0]) > 262144;
	}
	
	/**
	 * RULE: a flush posts four batches at most once the visitor has the page
	 * (or from the CLI), one while the visitor's connection waits for it;
	 * a batch past the bound waits in the spool, halved until each part fits
	 * it, and goes with a later request's post. Falsify: post past the
	 * bound — the fifth batch is posted, or a second while the visitor
	 * waits; drop what is past it — the spool is empty; keep it whole — the
	 * spool refuses it.
	 */
	public function b4PastItsBoundABatchWaitsInTheSpool(): bool
	{
		$spool = $this->spool();
		$released = $this->sender(spooled: true);
		$released->queueBlocks(200);
		$released->queueBlocks(50, 1500);
		$released->flush();
		$kept = [(string)$spool->take(), (string)$spool->take(), $spool->take()];
		$cli = $this->sender(released: false, cli: true);
		$cli->queueBlocks(200);
		$cli->flush();
		$waiting = $this->sender(released: false, spooled: true);
		$waiting->queueBlocks(150);
		$waiting->flush();
		$held = [(string)$spool->take(), (string)$spool->take()];
		
		return $this->sizes($released->posted) === [50, 50, 50, 50]
			&& $this->sent([$kept[0], $kept[1]]) === self::blocks(200, 249)
			&& $this->sizes([$kept[0], $kept[1]]) === [25, 25]
			&& $kept[2] === null
			&& $this->sizes($cli->posted) === [50, 50, 50, 50]
			&& $this->sizes($waiting->posted) === [50]
			&& $this->sent($held) === self::blocks(50, 149)
			&& $spool->size() === 0;
	}
	
	/**
	 * RULE: where nothing can keep a batch past the bound (no APCu), its
	 * security events are counted in their kind's window, as a budget's
	 * excess is, and codesafe hears how many in one summary event.
	 * Falsify: drop them uncounted — the window says nothing.
	 */
	public function pastItsBoundAndUnkeptABatchIsCounted(): bool
	{
		$sender = $this->sender();
		$sender->queueBlocks(230);
		$sender->flush();
		
		return $this->sizes($sender->posted) === [50, 50, 50, 50]
			&& $this->over('shield_block') === 30;
	}
	
	/**
	 * RULE: once codesafe has not taken a batch, this flush posts no other:
	 * without APCu every further post would wait for the same answer. The
	 * batch and the rest are kept, or counted where nothing keeps them.
	 * Falsify: post on after the refusal — the second batch is posted.
	 */
	public function onceABatchIsNotTakenTheRestAreNotPosted(): bool
	{
		$counted = $this->sender(answers: [[503, true], [503, true]]);
		$counted->queueBlocks(150);
		$counted->flush();
		$spool = $this->spool();
		$kept = $this->sender(spooled: true, answers: [[503, true], [503, true]]);
		$kept->queueBlocks(150);
		$kept->flush();
		$order = [(string)$spool->take(), (string)$spool->take(), (string)$spool->take()];
		
		return $this->sizes($counted->posted) === [50, 50] && $counted->paused === 1
			&& $this->over('shield_block') === 150
			&& $this->sizes($kept->posted) === [50, 50]
			&& $this->sent($order) === self::blocks(0, 149);
	}
	
	/**
	 * RULE: while the spool holds the posts back, a batch is kept without a
	 * post, halved until each part fits the spool, never lost for its size.
	 * Falsify: keep it whole — the spool refuses it and it is gone.
	 */
	public function b19WhileThePostsAreHeldBackABatchIsKeptInParts(): bool
	{
		$spool = $this->spool();
		$spool->backOff();
		$sender = $this->sender(spooled: true);
		$sender->queueBlocks(50, 1500);
		$sender->flush();
		$parts = [(string)$spool->take(), (string)$spool->take()];
		
		return $sender->posted === []
			&& $this->sizes($parts) === [25, 25]
			&& $this->sent($parts) === self::blocks(0, 49);
	}
	
	/**
	 * RULE: the visitor's connection is released once a request — PHP's
	 * fastcgi_finish_request() answers false to a second call — so every
	 * batch keeps its one retry. Falsify: ask at each batch — the second
	 * batch reads as unreleased and is never posted again.
	 */
	public function everyBatchKeepsItsRetry(): bool
	{
		$sender = $this->sender(answers: [[202, true], [0, false], [202, true]]);
		$sender->queueBlocks(100);
		$sender->flush();
		
		return $this->sizes($sender->posted) === [50, 50, 50]
			&& $this->sent([$sender->posted[0], $sender->posted[2]]) === self::blocks(0, 99)
			&& $sender->posted[1] === $sender->posted[2]
			&& $sender->paused === 1
			&& $sender->releases === 1;
	}
	
	/**
	 * RULE: a flush takes one kept batch along, at most, whatever it posts.
	 * Falsify: take one along after every batch — the second kept batch is
	 * posted too.
	 */
	public function oneKeptBatchRidesAlongPerFlush(): bool
	{
		$spool = $this->spool();
		$spool->keep('["kept one"]');
		$spool->keep('["kept two"]');
		$sender = $this->sender(spooled: true);
		$sender->queueBlocks(100);
		$sender->flush();
		
		return count($sender->posted) === 3
			&& $sender->posted[1] === '["kept one"]'
			&& $this->sizes([$sender->posted[0], $sender->posted[2]]) === [50, 50]
			&& $spool->take() === '["kept two"]';
	}
	
	/**
	 * RULE: a kept batch older than Spool::TTL is not posted: the spool passes
	 * it over and its security events are counted in their kinds' window, as
	 * an evicted batch's are, so codesafe hears how many. Falsify: post it —
	 * a batch goes out past the hour the spool keeps one for; drop it
	 * unsaid — codesafe never hears of those refusals.
	 */
	public function aKeptBatchPastItsHourIsCountedNotPosted(): bool
	{
		$spool = $this->spool();
		$spool->keep((string)json_encode(array_fill(0, 3, ['events' => [['className' => 'shield_block', 'message' => 'old']]])));
		$later = new class(self::PREFIX) extends Spool
		{
			protected function now(): int
			{
				return time() + Spool::TTL + 1;
			}
		};
		$sender = $this->sender(released: false, spool: $later);
		$sender->queueBlocks(2);
		$sender->flush();
		
		return count($sender->posted) === 1 && $this->sent($sender->posted) === self::blocks(0, 1)
			&& $this->over('shield_block') === 3 && $spool->size() === 0;
	}
	
	/**
	 * RULE: while the posts are held back, a visitor's flush posts nothing and
	 * the spool keeps its order: the batch kept earlier goes first when the
	 * posts resume. Falsify: take the oldest batch while held back — it is
	 * kept again behind the request's own.
	 */
	public function b2WhileHeldBackTheSpoolKeepsItsOrder(): bool
	{
		$spool = $this->spool();
		$spool->keep('["kept one"]');
		$spool->backOff();
		$waiting = $this->sender(released: false, spooled: true);
		$waiting->queueBlocks(5);
		$waiting->flush();
		
		return $waiting->posted === [] && $spool->take() === '["kept one"]' && $this->sent([(string)$spool->take()]) === self::blocks(0, 4);
	}
	
	/**
	 * RULE: a batch the spool gives up to keep a newer one — past
	 * MAX_BATCHES — has its security events counted in their kinds' window,
	 * as a batch the spool cannot keep has. Falsify: let it go uncounted — an
	 * outage longer than ten batches loses its oldest refusals without a
	 * word to codesafe.
	 */
	public function b20ABatchTheSpoolEvictsIsCounted(): bool
	{
		$spool = $this->spool();
		$old = (string)json_encode(array_fill(0, 3, ['events' => [['className' => 'shield_block', 'message' => 'old']]]));
		for($kept = 0; $kept < Spool::MAX_BATCHES; $kept++)
		{
			$spool->keep($old);
		}
		$spool->backOff();
		$sender = $this->sender(spooled: true);
		$sender->queueBlocks(5);
		$sender->flush();
		
		return $sender->posted === [] && $this->over('shield_block') === 3 && $spool->size() === Spool::MAX_BATCHES;
	}
	
	/**
	 * RULE: a refusal reported while the queue is full is counted in its
	 * kind's window, never dropped unseen. Falsify: return at the full queue
	 * before counting — the window says nothing of it.
	 */
	public function b9AFullQueueCountsTheRefusalItCannotHold(): bool
	{
		$sender = $this->sender();
		for($index = 0; $index < 101; $index++)
		{
			$sender->reportRefusal('privileged_action', 'option changed: ' . $index);
		}
		$sender->flush();
		
		return $this->sizes($sender->posted) === [50, 50]
			&& $this->over('privileged_action') === 1;
	}
	
	/**
	 * A connected sender on the web branch whose transport answers $answers
	 * in turn ([status, sent], 202 once they run out) and keeps every batch
	 * it posts; its release answers as PHP's does, once; its spool $spool,
	 * the fixture's, or none
	 *
	 * @param list<array{int, bool}> $answers
	 */
	protected function sender(
		bool $released = true,
		bool $spooled = false,
		bool $cli = false,
		array $answers = [],
		?Spool $spool = null,
	): object
	{
		$GLOBALS['wp']['options'][Config::OPTION] = [
			'enabled' => true,
			'url' => 'https://console.example.test',
			'api_key' => 'key0000000000000000000000000000000000000',
			'security_events' => true,
		] + Config::DEFAULTS;
		
		return new class(new Config, $released, $spool ?? ($spooled ? $this->spool() : null), $cli, $answers) extends Sender
		{
			/** @var list<string> every batch posted, in order */
			public array $posted = [];
			
			/** how often the visitor's connection was asked to be released */
			public int $releases = 0;
			
			public int $paused = 0;
			
			protected int $queued = 0;
			
			public function __construct(
				Config $config,
				protected bool $releasable,
				protected ?Spool $fixture,
				protected bool $cli,
				protected array $answers,
			)
			{
				parent::__construct($config);
			}
			
			/** $count Shield blocks queued as the drain queues them, numbered on, each with $pad bytes of extra */
			public function queueBlocks(
				int $count,
				int $pad = 0,
			): void
			{
				for($index = 0; $index < $count; $index++)
				{
					$this->queue[] = $this->securityPayload('shield_block', 'shield rule 7 refused POST /x/' . $this->queued++,
						$pad > 0 ? ['pad' => str_repeat('p', $pad)] : [], [], null);
				}
			}
			
			/** fastcgi_finish_request() as PHP answers it: true at the first call alone */
			protected function release(): bool
			{
				$this->releases++;
				
				return $this->releasable && $this->releases === 1;
			}
			
			protected function isCli(): bool
			{
				return $this->cli;
			}
			
			protected function pause(): void
			{
				$this->paused++;
			}
			
			protected function spool(): ?Spool
			{
				return $this->fixture;
			}
			
			protected function transmit(
				string $json,
			): array
			{
				$this->posted[] = $json;
				
				return array_shift($this->answers) ?? [202, true];
			}
		};
	}
	
	/** the fixture's spool, empty; the test is skipped without APCu */
	protected function spool(): Spool
	{
		if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
		{
			throw new SkipException('APCu unavailable');
		}
		
		return new Spool(self::PREFIX);
	}
	
	/** the messages of a batch, in its order */
	protected function messages(
		string $json,
	): array
	{
		$events = json_decode($json, true);
		
		return is_array($events) ? array_column(array_column(array_column($events, 'events'), 0), 'message') : [];
	}
	
	/**
	 * @param list<string> $batches
	 * @return list<int> how many events each batch holds
	 */
	protected function sizes(
		array $batches,
	): array
	{
		return array_map(fn(string $json): int => count($this->messages($json)), $batches);
	}
	
	/**
	 * @param list<string> $batches
	 * @return list<string> every message the batches hold, in their order
	 */
	protected function sent(
		array $batches,
	): array
	{
		return array_merge([], ...array_map($this->messages(...), $batches));
	}
	
	/** the count a kind's security window holds of the events not sent */
	protected function over(
		string $kind,
	): ?int
	{
		return $GLOBALS['wp']['transients']['ovos_codesafe_security_rate'][$kind]['over'] ?? null;
	}
	
	/** a kept batch as the spool holds one: a Shield block for each message, in order */
	protected static function batch(
		string ...$messages,
	): string
	{
		return (string)json_encode(array_map(static fn(string $message): array => ['events' => [['className' => 'shield_block', 'message' => $message]]], $messages));
	}
	
	/** @return list<string> the messages of the blocks numbered $from to $to */
	protected static function blocks(
		int $from,
		int $to,
	): array
	{
		return array_map(static fn(int $index): string => 'shield rule 7 refused POST /x/' . $index, range($from, $to));
	}
}

<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Spool;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;
use Ovos\Test\Internal;
use ReflectionFunction;
use RuntimeException;
use Tests\Files\V103\Spool as V103Spool;

use function abs;
use function apcu_enabled;
use function array_column;
use function array_fill;
use function array_keys;
use function array_map;
use function array_merge;
use function array_shift;
use function basename;
use function count;
use function dirname;
use function escapeshellarg;
use function explode;
use function fclose;
use function file_get_contents;
use function function_exists;
use function getenv;
use function implode;
use function is_array;
use function is_callable;
use function is_file;
use function is_resource;
use function json_decode;
use function json_encode;
use function php_ini_loaded_file;
use function preg_match_all;
use function proc_close;
use function proc_open;
use function range;
use function shell_exec;
use function str_contains;
use function str_repeat;
use function str_replace;
use function stream_get_contents;
use function sys_get_temp_dir;
use function time;
use function trim;
use function var_export;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;
use const PHP_BINARY;
use const PHP_OS_FAMILY;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress-extra.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'spool-v103.file.php';

/**
 * How reports reach codesafe, one test per situation of the delivery table:
 * what a request posts, what an answer does, what is kept and what is
 * counted. The transport is scripted through transmit(); nothing is posted.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class SenderDelivery extends Test
{
	protected const PREFIX = 'zz-sender-delivery-test:';
	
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
	 * RULE: one batch's post fails alone: a post that throws is an unknown
	 * outcome, never sent again, and the batches after it are kept, not
	 * lost. Falsify: one try around every batch — the throw ends the flush
	 * and the two later batches are gone.
	 */
	public function boundary22APostThatThrowsKeepsTheRest(): bool
	{
		$spool = $this->spool();
		$sender = $this->sender(spooled: true, answers: [static fn(): array => throw new RuntimeException('transport')]);
		$sender->queueBlocks(150);
		$sender->flush();
		$kept = [(string)$spool->take(), (string)$spool->take(), $spool->take()];
		
		return count($sender->posted) === 1
			&& $this->sent([$kept[0], $kept[1]]) === self::blocks(50, 149)
			&& $kept[2] === null;
	}
	
	/**
	 * RULE: a spool call that throws makes the spool none for the request:
	 * what would have been kept is counted, and the flush goes on. Falsify:
	 * let the spool's throw out — the batches past the bound are neither
	 * kept nor counted.
	 */
	public function boundary22AFailingSpoolIsNoSpool(): bool
	{
		$this->spool();
		$broken = new class(self::PREFIX) extends Spool
		{
			public function keep(
				string $json,
				?array &$evicted = null,
				?int $at = null,
			): bool
			{
				throw new RuntimeException('apcu');
			}
		};
		$sender = $this->sender(spool: $broken);
		$sender->queueBlocks(230);
		$sender->flush();
		
		return count($sender->posted) === 4
			&& $this->over('shield_block') === 30;
	}
	
	/**
	 * RULE: a release call that throws released nobody: the visitor waits,
	 * so the flush posts one batch and keeps the rest. Falsify: let the
	 * release's throw out — nothing is posted at all.
	 */
	public function boundary22AReleaseThatThrowsMeansTheVisitorWaits(): bool
	{
		$spool = $this->spool();
		$sender = $this->sender(spooled: true, releaseThrows: true);
		$sender->queueBlocks(60);
		$sender->flush();
		
		return count($sender->posted) === 1
			&& $this->sizes($sender->posted) === [50]
			&& $this->sent([(string)$spool->take()]) === self::blocks(50, 59);
	}
	
	/**
	 * RULE: where no pause can be made (no usleep()) a batch codesafe
	 * certainly did not take is not retried at once: it is kept, and the
	 * posts back off. Falsify: retry without the pause — the batch is posted
	 * twice in the same instant.
	 */
	public function b13WithoutUsleepTheBatchIsKeptNotRetried(): bool
	{
		$spool = $this->spool();
		$sender = $this->sender(spooled: true, answers: [[503, true], [503, true]], pauses: false);
		$sender->queueBlocks(10);
		$sender->flush();
		
		return count($sender->posted) === 1 && $sender->paused === 0
			&& $this->sent([(string)$spool->take()]) === self::blocks(0, 9)
			&& $spool->backingOff();
	}
	
	/**
	 * RULE: an older version and this one share the spool both ways: a slot
	 * holds the bare batch v1.0.3 reads, its time in a key beside it, so
	 * v1.0.3 takes this version's batches and this version takes v1.0.3's.
	 * Falsify: keep `[time, batch]` in the slot — v1.0.3's take() deletes it
	 * and hands back nothing.
	 */
	public function b23OldAndNewShareTheSpoolBothWays(): bool
	{
		$new = $this->spool();
		$old = new V103Spool(self::PREFIX);
		$new->keep('["kept by the new"]');
		$old->keep('["kept by the old"]');
		$taken = [$old->take(), $new->take(), $new->take(), $old->take()];
		
		return $taken === ['["kept by the new"]', '["kept by the old"]', null, null];
	}
	
	/**
	 * RULE: where the visitor waits, a request with no events of its own
	 * posts nothing, kept batches or not, and a request with nothing to post
	 * never asks the release. Falsify: post a kept batch on a plain page —
	 * every plain page waits up to a second; ask the release first — every
	 * plain page's connection is finished by the plugin.
	 */
	public function b1APlainPageWhereTheVisitorWaitsPostsNothing(): bool
	{
		$spool = $this->spool();
		$spool->keep(self::batch('kept 1'));
		$waiting = $this->sender(released: false, spooled: true);
		$waiting->flush();
		$spool->clear();
		$empty = $this->sender(spooled: true);
		$empty->flush();
		
		return $waiting->posted === [] && $empty->posted === [] && $empty->releases === 0;
	}
	
	/**
	 * RULE: released, a request with no events of its own posts one kept
	 * batch, the oldest, byte for byte, once a request; nothing switched
	 * off, nothing while the posts back off. Falsify: decode and encode it
	 * again — the body differs; one a flush — the second flush posts too.
	 */
	public function b1aAReleasedRequestWithoutEventsPostsOneKeptBatch(): bool
	{
		$spool = $this->spool();
		$first = '[{"events":[{"className":"shield_block","message":"kept 1"}],"x":1.0}]';
		$spool->keep($first);
		$spool->keep(self::batch('kept 2'));
		$spool->keep(self::batch('kept 3'));
		$released = $this->sender(spooled: true);
		$released->flush();
		$released->flush();
		$off = $this->sender(spooled: true);
		$GLOBALS['wp']['options'][Config::OPTION]['enabled'] = false;
		$off->flush();
		$GLOBALS['wp']['options'][Config::OPTION]['enabled'] = true;
		$spool->backOff();
		$held = $this->sender(spooled: true);
		$held->flush();
		
		return $released->posted === [$first] && $off->posted === [] && $held->posted === [] && $spool->size() === 2;
	}
	
	/**
	 * RULE: where the visitor waits each flush posts its own one batch, a
	 * later flush of the request too (an executed-file finding); after a
	 * batch codesafe certainly did not take, with a spool, a later flush's
	 * batch is kept instead. Falsify: one post a request — the later
	 * flush's finding waits for the next request with events.
	 */
	public function b5ALaterFlushPostsItsOneBatch(): bool
	{
		$spool = $this->spool();
		$sender = $this->sender(released: false, spooled: true);
		$sender->queueBlocks(5);
		$sender->flush();
		$sender->queueBlocks(5);
		$sender->flush();
		$refused = $this->sender(released: false, spooled: true, answers: [[503, true]]);
		$refused->queueBlocks(5);
		$refused->flush();
		$refused->queueBlocks(5);
		$refused->flush();
		$spool->clear();
		
		return count($sender->posted) === 2 && $this->sent($sender->posted) === self::blocks(0, 9)
			&& count($refused->posted) === 1;
	}
	
	/**
	 * RULE: once a post of the request's own was taken, one kept batch
	 * follows alone, the oldest, also where the visitor waits; never this
	 * flush's own overflow. Falsify: merge it into the request's post — the
	 * kept events ride in the request's body; no carry where the visitor
	 * waits — a backlog never drains on mod_php.
	 */
	public function b8AfterATakenPostOneKeptBatchFollows(): bool
	{
		$spool = $this->spool();
		$spool->keep(self::batch('kept 1'));
		$spool->keep(self::batch('kept 2'));
		$waiting = $this->sender(released: false, spooled: true);
		$waiting->queueBlocks(60);
		$waiting->flush();
		$order = [(string)$spool->take(), (string)$spool->take(), $spool->take()];
		
		return count($waiting->posted) === 2 && $this->sent([$waiting->posted[0]]) === self::blocks(0, 49)
			&& $waiting->posted[1] === self::batch('kept 1')
			&& $this->sent([$order[0]]) === ['kept 2'] && $this->sent([$order[1]]) === self::blocks(50, 59) && $order[2] === null;
	}
	
	/**
	 * RULE: an unknown outcome (a 500, a lost answer) is taken as delivered:
	 * that batch is not kept, the request posts nothing more, the rest is
	 * kept and the posts back off. Falsify: post on — four timeouts in one
	 * flush; no backoff — every waiting visitor pays the timeout.
	 */
	public function b11AnUnknownOutcomeStopsTheRequestAndBacksOff(): bool
	{
		$spool = $this->spool();
		$sender = $this->sender(spooled: true, answers: [[500, true]]);
		$sender->queueBlocks(150);
		$sender->flush();
		$backing = $spool->backingOff();
		$kept = [(string)$spool->take(), (string)$spool->take(), $spool->take()];
		
		return count($sender->posted) === 1 && $backing
			&& $this->sent([$kept[0], $kept[1]]) === self::blocks(50, 149) && $kept[2] === null;
	}
	
	/**
	 * RULE: without a spool an unknown outcome still ends the flush's posts:
	 * nothing backs off, so the request itself holds, and the batches after
	 * it are counted, not posted. Falsify: let the unknown outcome back off
	 * alone — without a spool nothing holds and the flush posts on, a
	 * timeout a batch.
	 */
	public function b11WithoutASpoolAnUnknownOutcomeEndsTheFlushsPosts(): bool
	{
		$sender = $this->sender(answers: [[500, true]]);
		$sender->queueBlocks(150);
		$sender->flush();
		
		return count($sender->posted) === 1 && $this->over('shield_block') === 100;
	}
	
	/**
	 * RULE: a released flush starts no post past two seconds of posting: the
	 * rest is kept. Read off a clock that moves 0.9 s a post, never the
	 * machine's. Falsify: no time bound — the fourth body is posted at 2.7 s.
	 */
	public function b6AReleasedFlushStopsPostingAfterTwoSeconds(): bool
	{
		$spool = $this->spool();
		$sender = $this->sender(spooled: true, step: 0.9);
		$sender->queueBlocks(200);
		$sender->flush();
		
		return count($sender->posted) === 3 && $this->sent([(string)$spool->take()]) === self::blocks(150, 199) && $spool->take() === null;
	}
	
	/**
	 * RULE: a released flush starts its one retry only where the retry,
	 * after its pause, starts within two seconds of posting; past them the
	 * batch is not paused for, and is kept or counted. Read off a clock that
	 * moves 0.5 s, then 1.2 s, a post, never the machine's. Falsify: ask the
	 * bound as the pause begins — the late retry starts at 2.2 s, and the
	 * flush holds its worker four seconds, not three.
	 */
	public function b6ARetryStartsWithinTwoSecondsOfPostingOrNotAtAll(): bool
	{
		$early = $this->sender(answers: [[503, true]], step: 0.5);
		$early->queueBlocks(10);
		$early->flush();
		$late = $this->sender(answers: [[503, true]], step: 1.2);
		$late->queueBlocks(10);
		$late->flush();
		
		return count($early->posted) === 2 && $early->paused === 1
			&& count($late->posted) === 1 && $late->paused === 0 && $this->over('shield_block') === 10;
	}
	
	/**
	 * RULE: WordPress's cron is released whatever the release answers: it
	 * posts as a released request does; under ALTERNATE_WP_CRON it is not.
	 * The constants are read in a process of their own. Falsify: read cron
	 * off the release's answer — wp-cron.php reads as a waiting visitor.
	 */
	public function b26CronIsReleasedUnlessAlternate(): bool
	{
		$cron = $this->sender(released: false, spooled: true, cron: true);
		$cron->queueBlocks(100);
		$cron->flush();
		$this->spool()->clear();
		$sender = __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Sender.php';
		$read = static fn(string $defines): string => (string)shell_exec(escapeshellarg(PHP_BINARY) . ' -n -r '
			. escapeshellarg('require ' . var_export($sender, true) . '; ' . $defines . " echo Ovos\\Codesafe\\Sender::cron() ? 'yes' : 'no';"));
		
		return count($cron->posted) === 2
			&& $read("define('DOING_CRON', true);") === 'yes'
			&& $read("define('DOING_CRON', true); define('ALTERNATE_WP_CRON', true);") === 'no'
			&& $read('') === 'no';
	}
	
	/**
	 * RULE: a batch codesafe refuses for good (a 4xx but 429) is never sent
	 * again and its security events are counted. Falsify: drop it uncounted
	 * — codesafe never hears of those refusals.
	 */
	public function b12ARefusedBatchIsCounted(): bool
	{
		$sender = $this->sender(answers: [[400, true]]);
		$sender->queueBlocks(7);
		$sender->flush();
		
		return count($sender->posted) === 1 && $this->over('shield_block') === 7;
	}
	
	/**
	 * RULE: a kept batch certainly not taken on its way out goes back into
	 * the spool with the time it was first kept, and the posts back off.
	 * Falsify: keep it again as new — it gets a fresh hour.
	 */
	public function b14AKeptBatchNotTakenKeepsItsFirstTime(): bool
	{
		$past = new class(self::PREFIX) extends Spool
		{
			public int $clock = 0;
			
			protected function now(): int
			{
				return $this->clock;
			}
		};
		$this->spool();
		$past->clock = time() - 1800;
		$past->keep(self::batch('kept 1'));
		$past->clock = time();
		$sender = $this->sender(released: false, spool: $past, answers: [[202, true], [503, true]]);
		$sender->queueBlocks(1);
		$sender->flush();
		$at = null;
		$again = $past->take($expired, $at);
		
		return count($sender->posted) === 2 && $again === self::batch('kept 1') && $at !== null && abs($at - (time() - 1800)) <= 2;
	}
	
	/**
	 * RULE: a kept batch past its hour is never posted: it is counted when
	 * met, also on the released carry path with nothing of its own. Falsify:
	 * post it, or pass it uncounted.
	 */
	public function b21AnExpiredBatchIsCountedOnTheReleasedCarryPath(): bool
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
		$sender = $this->sender(spool: $later);
		$sender->flush();
		
		return $sender->posted === [] && $this->over('shield_block') === 3 && $spool->size() === 0;
	}
	
	/**
	 * RULE: a summary event that is itself dropped counts the events it
	 * stood for and itself. Falsify: count it as one — the flood it
	 * summarised is lost.
	 */
	public function b28ADroppedSummaryCountsWhatItStoodFor(): bool
	{
		$sender = $this->sender(answers: [[400, true]]);
		$sender->queueSummary('shield_block', 41);
		$sender->flush();
		
		return $this->over('shield_block') === 42;
	}
	
	/**
	 * RULE: where the visitor waits, one to fifty events of the request go
	 * in one body and one post, nothing kept. Falsify: hold the request's
	 * own batch back where the visitor waits — nothing is posted and the
	 * events wait for another request.
	 */
	public function b3WhereTheVisitorWaitsUpToFiftyEventsAreOnePost(): bool
	{
		$spool = $this->spool();
		$sender = $this->sender(released: false, spooled: true);
		$sender->queueBlocks(30);
		$sender->flush();
		
		return count($sender->posted) === 1 && $this->sent($sender->posted) === self::blocks(0, 29) && $spool->size() === 0;
	}
	
	/**
	 * RULE: on the CLI a flush posts up to four bodies with no pause and no
	 * retry; past them, with no spool, the security events are counted.
	 * Falsify: retry on the CLI — a batch codesafe did not take is posted
	 * twice after a pause; post past four — the fifth body goes.
	 */
	public function b7TheCliPostsFourBodiesWithoutPauseOrRetry(): bool
	{
		$cli = $this->sender(released: false, cli: true);
		$cli->queueBlocks(230);
		$cli->flush();
		$refused = $this->sender(released: false, cli: true, answers: [[503, true]]);
		$refused->queueBlocks(10);
		$refused->flush();
		
		return $this->sizes($cli->posted) === [50, 50, 50, 50] && $cli->paused === 0
			&& count($refused->posted) === 1 && $refused->paused === 0
			&& $this->over('shield_block') === 40;
	}
	
	/**
	 * RULE: without a spool nothing is kept and nothing backs off: a stop
	 * after a batch codesafe did not take, or after an unknown outcome,
	 * lasts the flush only, and a later flush of the request posts its own
	 * batch; the security events that were not posted are counted. Falsify:
	 * hold the request back after the first failure without a spool — the
	 * later flush's events are counted, never posted.
	 */
	public function b17WithoutASpoolEveryFlushPostsAndNothingIsKept(): bool
	{
		$refused = $this->sender(released: false, answers: [[503, true], [202, true]]);
		$refused->queueBlocks(5);
		$refused->flush();
		$refused->queueBlocks(5);
		$refused->flush();
		$unknown = $this->sender(released: false, answers: [[500, true], [202, true]]);
		$unknown->queueBlocks(5);
		$unknown->flush();
		$unknown->queueBlocks(5);
		$unknown->flush();
		
		return count($refused->posted) === 2 && $this->sent([$refused->posted[1]]) === self::blocks(5, 9)
			&& count($unknown->posted) === 2 && $this->sent([$unknown->posted[1]]) === self::blocks(5, 9)
			&& $this->over('shield_block') === 5;
	}
	
	/**
	 * RULE: a release that answers false at the flush, though one exists
	 * (someone else finished the request, as wp-cron.php does inside a
	 * visitor's request), is a waiting visitor: one post, the rest of what
	 * was drained kept in order; without a spool, counted. Falsify: read the
	 * release's presence instead of its answer — four posts while the
	 * visitor waits.
	 */
	public function b27AReleaseThatAnswersFalseIsAWaitingVisitor(): bool
	{
		$spool = $this->spool();
		$kept = $this->sender(released: false, spooled: true);
		$kept->queueBlocks(100);
		$kept->flush();
		$taken = (string)$spool->take();
		$counted = $this->sender(released: false);
		$counted->queueBlocks(100);
		$counted->flush();
		
		return $kept->releases === 1 && count($kept->posted) === 1 && $this->sent([$taken]) === self::blocks(50, 99) && $spool->take() === null
			&& count($counted->posted) === 1 && $this->over('shield_block') === 50;
	}
	
	/**
	 * RULE: any function the Sender or the spool imports may be missing.
	 * Generated from the `use function` lines of src/Sender.php and
	 * src/Spool.php: each internal one disabled in turn, one request's work
	 * runs through php-cgi (tests/files/sender-call.file.php): the handlers
	 * registered, events captured, a flush whose posts are kept, a flush
	 * that carries a kept batch, a flush through the real transport. No step
	 * lets a throw out. Falsify: call set_error_handler() unguarded in
	 * register() — that case throws at the plugin's load.
	 */
	public function a1EveryFunctionTheSenderImportsMayBeMissing(): bool
	{
		$cgi = $this->cgiBinary();
		$functions = [];
		foreach(['Sender.php', 'Spool.php'] as $file)
		{
			preg_match_all('~^use function ([a-z0-9_]+);$~m', (string)file_get_contents(__DIR__ . '/../src/' . $file), $matches);
			foreach($matches[1] as $function)
			{
				// WordPress's own functions are the host's, not PHP's: only an internal one can be disabled
				if(function_exists($function) && (new ReflectionFunction($function))->isInternal())
				{
					$functions[$function] = true;
				}
			}
		}
		$failed = [];
		foreach(array_keys($functions) as $function)
		{
			$printed = $this->runSender($cgi, $function);
			if(str_contains($printed, 'flush wire ok') === false || str_contains($printed, ' threw') || str_contains($printed, 'Fatal error'))
			{
				$failed[] = $function . ': ' . trim(explode("\r\n\r\n", $printed, 2)[1] ?? $printed);
			}
		}
		
		// the cases that failed, named in the run's table
		return count($functions) > 40 && ($failed === [] ?: throw new RuntimeException(implode('; ', $failed)));
	}
	
	/**
	 * tests/files/sender-call.file.php through php-cgi with $disabled switched
	 * off, with this PHP's own configuration (its extensions: APCu, curl):
	 * what it printed
	 */
	protected function runSender(
		string $cgi,
		string $disabled,
	): string
	{
		$script = __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'sender-call.file.php';
		$environment = ['GATEWAY_INTERFACE' => 'CGI/1.1', 'SCRIPT_FILENAME' => $script, 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/',
			'REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => 'Mozilla/5.0'];
		// Windows' own libraries need it in any process
		if(getenv('SYSTEMROOT') !== false)
		{
			$environment['SYSTEMROOT'] = (string)getenv('SYSTEMROOT');
		}
		$ini = php_ini_loaded_file();
		$command = [$cgi, ...($ini === false ? [] : ['-c', $ini]), '-d', 'cgi.force_redirect=0', '-d', 'display_errors=1', '-d', 'opcache.enable=0',
			'-d', 'auto_prepend_file=', '-d', 'disable_functions=' . $disabled];
		// stdin from the null device: php-cgi takes an inherited pipe for a FastCGI server and answers nothing
		$process = proc_open($command, [0 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes,
			sys_get_temp_dir(), $environment);
		if(is_resource($process) === false)
		{
			return '';
		}
		$output = (string)stream_get_contents($pipes[1]) . (string)stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		proc_close($process);
		
		return $output;
	}
	
	/** php-cgi beside this PHP; the test is skipped without one */
	protected function cgiBinary(): string
	{
		$dir = dirname(PHP_BINARY);
		// Windows ships php-cgi.exe beside php.exe; Debian's packages name it php-cgi8.x beside php8.x
		foreach([$dir . DIRECTORY_SEPARATOR . 'php-cgi.exe', $dir . DIRECTORY_SEPARATOR . str_replace('php', 'php-cgi', basename(PHP_BINARY)),
			$dir . DIRECTORY_SEPARATOR . 'php-cgi'] as $candidate)
		{
			if(is_file($candidate))
			{
				return $candidate;
			}
		}
		
		throw new SkipException('No php-cgi beside ' . PHP_BINARY . '.');
	}
	
	/**
	 * A connected sender on the web branch whose transport answers $answers
	 * in turn ([status, sent], or a callable that answers or throws; 202 once
	 * they run out) and keeps every batch it posts; its release answers as
	 * PHP's does, once, or throws; its spool $spool, the fixture's, or none
	 *
	 * @param list<array{int, bool}|callable> $answers
	 */
	protected function sender(
		bool $released = true,
		bool $spooled = false,
		bool $cli = false,
		array $answers = [],
		?Spool $spool = null,
		bool $releaseThrows = false,
		bool $pauses = true,
		float $step = 0.0,
		bool $cron = false,
	): object
	{
		$GLOBALS['wp']['options'][Config::OPTION] = [
			'enabled' => true,
			'url' => 'https://console.example.test',
			'api_key' => 'key0000000000000000000000000000000000000',
			'security_events' => true,
		] + Config::DEFAULTS;
		
		return new class(new Config, $released, $spool ?? ($spooled ? $this->spool() : null), $cli, $answers, $releaseThrows, $pauses, $step, $cron) extends Sender
		{
			/** @var list<string> every batch posted, in order */
			public array $posted = [];
			
			/** how often the visitor's connection was asked to be released */
			public int $releases = 0;
			
			public int $paused = 0;
			
			protected int $queued = 0;
			
			/** the test's clock, seconds: each post moves it by $step */
			protected float $now = 1000.0;
			
			public function __construct(
				Config $config,
				protected bool $releasable,
				protected ?Spool $fixture,
				protected bool $cli,
				protected array $answers,
				protected bool $releaseThrows,
				protected bool $pauses,
				protected float $step,
				protected bool $cron,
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
			
			/** one summary event of $kind as the budgets write it, standing for $suppressed more */
			public function queueSummary(
				string $kind,
				int $suppressed,
			): void
			{
				$this->queue[] = $this->securityPayload($kind, 'summary', ['summary' => true, 'suppressed' => $suppressed, 'sent' => 0, 'window' => 60], [], null);
			}
			
			/** fastcgi_finish_request() as PHP answers it: true at the first call alone */
			protected function release(): bool
			{
				$this->releases++;
				if($this->releaseThrows)
				{
					throw new RuntimeException('release');
				}
				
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
			
			protected function clock(): float
			{
				return $this->now;
			}
			
			protected function cronRuns(): bool
			{
				return $this->cron;
			}
			
			/** usleep() there, or disabled */
			protected function canPause(): bool
			{
				return $this->pauses;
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
				$this->now+= $this->step;
				$answer = array_shift($this->answers) ?? [202, true];
				
				return is_callable($answer) ? $answer() : $answer;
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

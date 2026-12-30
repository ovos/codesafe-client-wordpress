<?php
declare(strict_types=1);

namespace Tests;

use APCUIterator;
use Ovos\Codesafe\Config;
use Ovos\Codesafe\Plugin;
use Ovos\Codesafe\Rollup as CodesafeRollup;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;

use function add_action;
use function apcu_delete;
use function apcu_fetch;
use function apcu_store;
use function array_fill;
use function array_map;
use function count;
use function gethostname;
use function get_option;
use function intdiv;
use function preg_quote;
use function str_repeat;
use function strlen;
use function substr;
use function time;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress-extra.file.php';

/**
 * The duration histogram the rollup ships: the coarse bucket every sender
 * shares, and bucket 0's split (codesafe's D5) — nearly every request lands
 * in bucket 0 (≤ 25 ms), where codesafe's percentiles read 12.5 / 23.8 ms
 * whatever the site does, so a duration there also counts into ≤ 5, ≤ 10 or
 * ≤ 25 ms and ships as durations_fine. codesafe drops a split that does not
 * add up to its key's bucket 0, never the fragment.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class Rollup extends Test
{
	/**
	 * RULE: the bounds are the wire contract, and a duration in bucket 0 also
	 * counts into its part of the split — pinned AT the bounds — in the
	 * __total headline and in the route's own split, beside the coarse
	 * bucket; past bucket 0 there is no split.
	 */
	public function bucketZeroSplitsIntoThreeParts(): bool
	{
		return CodesafeRollup::DURATION_BOUNDS === [25, 50, 100, 200, 400, 800, 1600, 3200, 6400, 12800, 30000]
			&& CodesafeRollup::DURATION_SPLIT === [5, 10]
			&& CodesafeRollup::DURATION_FINE_PARTS === 3
			&& CodesafeRollup::bucketFor(25.0) === 0
			&& CodesafeRollup::bucketFor(25.1) === 1
			&& CodesafeRollup::splitFor(0.0) === 0
			&& CodesafeRollup::splitFor(5.0) === 0
			&& CodesafeRollup::splitFor(5.1) === 1
			&& CodesafeRollup::splitFor(10.0) === 1
			&& CodesafeRollup::splitFor(10.1) === 2
			&& CodesafeRollup::splitFor(25.0) === 2
			&& CodesafeRollup::splitFor(25.1) === null
			&& CodesafeRollup::durationFields('/admin/ajax', 7.0) === ['dt:0', 'd:/admin/ajax:0', 'dtf:1', 'df:/admin/ajax:1']
			&& CodesafeRollup::durationFields('/feed', 30.0) === ['dt:1', 'd:/feed:1'];
	}
	
	/**
	 * RULE: dtf:/df: counters assemble into three-int splits under
	 * durations_fine — the route split on the LAST colon — and only beside
	 * the vector they split: no __total headline, no durations and no
	 * split; a route whose vector was evicted ships no split of its own.
	 * Falsify: drop the intersection — `/gone` ships a split of a vector the
	 * fragment does not carry.
	 */
	public function theSplitAssemblesBesideTheVectorItSplits(): bool
	{
		$payload = CodesafeRollup::assemble(29248320, [
			'requests' => 4,
			'dt:0' => 3,
			'dt:2' => 1,
			'd:/rest:0' => 2,
			'd:/search:0' => 1,
			'd:/search:2' => 1,
			'dtf:0' => 2,
			'dtf:2' => 1,
			'df:/rest:0' => 1,
			'df:/rest:2' => 1,
			'df:/search:0' => 1,
			'df:/gone:1' => 1,
		]);
		
		$evicted = CodesafeRollup::assemble(29248320, [
			'requests' => 1,
			'd:/search:0' => 1,
			'dtf:0' => 1,
			'df:/search:0' => 1,
		]);
		
		return ($payload['durations_fine'] ?? null) === [
				'/rest' => [1, 0, 1],
				'/search' => [1, 0, 0],
				'__total' => [2, 0, 1],
			]
			&& ($payload['durations']['__total'] ?? null) === [3, 0, 1, ...array_fill(0, CodesafeRollup::DURATION_BUCKETS - 3, 0)]
			&& isset($evicted['durations']) === false
			&& isset($evicted['durations_fine']) === false;
	}
	
	/**
	 * RULE: codesafe's own 403 — its JSON failure — is the project's rollups
	 * switch off: the site goes quiet for the hour, and the option keeps
	 * since when, written once per spell so the settings page names the
	 * first refusal; an accepted fragment ends the spell; a firewall's HTML
	 * 403 and any other answer change nothing; a changed URL or key ends the
	 * spell at once. Falsify: write the option on every 403 — the time moves
	 * with each hourly ask; drop the JSON check — a WAF page silences the site.
	 */
	public function aRefusalQuietsTheSiteAndAnAcceptedFragmentEndsIt(): bool
	{
		$this->needsApcu();
		$rollup = $this->rollup();
		$now = 1_790_000_000;
		$refusal = '{"success":false,"error":"rollups disabled for this project"}';
		
		$before = $rollup->refused();
		$unanswered = $rollup->heard(500, '', $now) === false
			&& $rollup->heard(403, '<html><body>Forbidden by the firewall</body></html>', $now) === false
			&& $rollup->refused() === false
			&& get_option(CodesafeRollup::OPTION_REFUSED, false) === false;
		$refused = $rollup->heard(403, $refusal, $now)
			&& $rollup->refused()
			&& get_option(CodesafeRollup::OPTION_REFUSED, false) === $now;
		$rollup->heard(403, $refusal, $now + 3600);
		$kept = get_option(CodesafeRollup::OPTION_REFUSED, false) === $now;
		$rollup->heard(202, '{"success":true}', $now + 7200);
		$ended = get_option(CodesafeRollup::OPTION_REFUSED, false) === false;
		$rollup->heard(403, $refusal, $now + 9000);
		$rollup->forgetRefusal();
		$forgotten = $rollup->refused() === false && get_option(CodesafeRollup::OPTION_REFUSED, false) === false;
		
		return $before === false && $unanswered && $refused && $kept && $ended && $forgotten;
	}
	
	/**
	 * RULE: a refused site counts nothing — not even this request — and one
	 * not refused counts it. Falsify: drop the refused() check in observe()
	 * — the refused site keeps counting into APCu every request.
	 */
	public function aRefusedSiteCountsNothing(): bool
	{
		$this->needsApcu();
		$rollup = $this->rollup();
		$minute = intdiv(time(), 60);
		
		$rollup->heard(403, '{"success":false}');
		$rollup->observe();
		$quiet = $rollup->counted($minute) === 0;
		$rollup->forgetRefusal();
		$rollup->observe();
		$counted = $rollup->counted($minute) === 1;
		$rollup->clear();
		
		return $quiet && $counted;
	}
	
	/**
	 * RULE: the flush stops at the first refusal — one POST, not one per
	 * waiting minute. Falsify: drop the break — both minutes are posted to a
	 * project that said no.
	 */
	public function theFlushStopsAtTheFirstRefusal(): bool
	{
		$this->needsApcu();
		$rollup = $this->rollup(refuse: true);
		$minute = intdiv(time(), 60);
		$rollup->seed($minute - 3);
		$rollup->seed($minute - 2);
		
		$rollup->flushNow($minute);
		$sent = $rollup->sent;
		$rollup->clear();
		
		return count($sent) === 1 && $sent[0]['minute'] === $minute - 3;
	}
	
	/**
	 * RULE: a seq that starts over takes a new instance. Under apc.ttl APCu
	 * may drop the seq counter, which is only ever incremented, while the
	 * instance, read on every flush, survives: the old instance with a seq
	 * from 1 again repeats pairs codesafe has seen, and a codesafe that
	 * dedups on (instance, seq) drops each fragment as a retry. Falsify: take
	 * the instance before the seq — the third fragment ships the first one's
	 * instance with seq 1 again.
	 */
	public function aSeqThatStartsOverTakesANewInstance(): bool
	{
		$this->needsApcu();
		$rollup = $this->rollup();
		$minute = intdiv(time(), 60);
		foreach([0, 1, 2] as $step)
		{
			if($step === 2)
			{
				$rollup->dropSeq();
			}
			$rollup->seed($minute + $step - 1);
			$rollup->flushNow($minute + $step);
		}
		$sent = array_map(static fn(array $payload): array => [$payload['instance'], $payload['seq']], $rollup->sent);
		$rollup->clear();
		
		return count($sent) === 3
			&& $sent[0][1] === 1 && $sent[1] === [$sent[0][0], 2]
			&& $sent[2][1] === 1 && $sent[2][0] !== $sent[0][0];
	}
	
	/**
	 * RULE: a fragment names what sent it in the word every report says,
	 * beside the machine it was counted on, so codesafe knows which client a
	 * server runs before any error arrives. Falsify: ship no client.
	 */
	public function aFragmentNamesItsSender(): bool
	{
		$this->needsApcu();
		$rollup = $this->rollup();
		$minute = intdiv(time(), 60);
		$rollup->seed($minute - 1);
		$rollup->flushNow($minute);
		$fragment = $rollup->sent[0] ?? [];
		$rollup->clear();
		
		return ($fragment['client'] ?? null) === 'wordpress/' . Plugin::VERSION
			&& ($fragment['host'] ?? null) === CodesafeRollup::hostName((string)gethostname());
	}
	
	/**
	 * RULE: a watermark past the minute being counted was never written by a
	 * flush, which marks the minute before its own: the complete minutes are
	 * shipped and the watermark set right. One at the minute before holds
	 * them, and so does one at this minute, a request that started a minute
	 * earlier and ends after a flush.
	 * Falsify: trust the watermark — one stored a million minutes out keeps
	 * every minute from shipping until it ages out unsent.
	 */
	public function aWatermarkFromTheFutureFlushes(): bool
	{
		$this->needsApcu();
		$rollup = $this->rollup();
		$minute = intdiv(time(), 60);
		$rollup->seed($minute - 2);
		$rollup->mark($minute - 1);
		$rollup->crossNow($minute);
		$quiet = $rollup->sent === [];
		$rollup->mark($minute);
		$rollup->crossNow($minute);
		$late = $rollup->sent === [];
		$rollup->mark($minute + 1_000_000);
		$rollup->crossNow($minute);
		$sent = $rollup->sent;
		$mark = $rollup->watermark();
		$rollup->clear();
		
		return $quiet && $late
			&& count($sent) === 1 && $sent[0]['minute'] === $minute - 2
			&& $mark === $minute - 1;
	}
	
	/**
	 * RULE: an answered REST request counts under the longest namespace the
	 * site registered that its route falls under — the namespace itself or a
	 * path below it, matched whatever its case and counted lowercase — and
	 * under `/rest` for the index, a route no namespace holds, a namespace
	 * that only shares a prefix, or one outside the token shape. Falsify:
	 * let the shortest namespace win — wc/store/v1 counts as wc; test the
	 * prefix without its slash — /wp/v2x counts as wp/v2; a token without
	 * `/` — every namespace with a version counts as /rest.
	 */
	public function theRouteOfAnAnsweredRestRequestIsItsRegisteredNamespace(): bool
	{
		$registered = ['wp/v2', 'foo/v1'];
		$long = str_repeat('n', 62) . '/v1';
		
		return CodesafeRollup::restRouteName('/wp/v2/posts', $registered) === '/rest/wp/v2'
			&& CodesafeRollup::restRouteName('/foo/v1', $registered) === '/rest/foo/v1'
			&& CodesafeRollup::restRouteName('/', $registered) === '/rest'
			&& CodesafeRollup::restRouteName('/nothing/v1/x', $registered) === '/rest'
			&& CodesafeRollup::restRouteName('/wp/v2x/y', ['wp/v2']) === '/rest'
			&& CodesafeRollup::restRouteName('/WP/V2/posts', ['WP/V2']) === '/rest/wp/v2'
			&& CodesafeRollup::restRouteName('/bad name/v1/x', ['bad name/v1']) === '/rest'
			&& CodesafeRollup::restRouteName('/wc/store/v1/cart', ['wc', 'wc/store/v1']) === '/rest/wc/store/v1'
			&& CodesafeRollup::restRouteName('/wc/store/v1/cart', ['wc/store/v1', 'wc']) === '/rest/wc/store/v1'
			&& strlen($long) === 65
			&& CodesafeRollup::restRouteName('/' . $long . '/x', [$long]) === '/rest';
	}
	
	/**
	 * RULE: an admin-ajax request counts under its action when a handler
	 * answers it for the caller, lowercased; one nothing handles that core
	 * refused with 400 matched nothing this site serves — __unmatched, an
	 * empty action too; anything else, or an action outside the token
	 * shape, counts as `/admin/ajax`. Falsify: count an unhandled 400 under
	 * `/admin/ajax` — the probe signal is lost; keep the action's case.
	 */
	public function theRouteOfAnAjaxRequestIsItsRegisteredAction(): bool
	{
		return CodesafeRollup::ajaxRouteName('zz_upload', true, 200) === '/admin/ajax/zz_upload'
			&& CodesafeRollup::ajaxRouteName('My Action', true, 200) === '/admin/ajax'
			&& CodesafeRollup::ajaxRouteName('zz', false, 400) === '__unmatched'
			&& CodesafeRollup::ajaxRouteName('zz', false, 200) === '/admin/ajax'
			&& CodesafeRollup::ajaxRouteName('', false, 400) === '__unmatched'
			&& CodesafeRollup::ajaxRouteName('ZZ', true, 200) === '/admin/ajax/zz'
			&& CodesafeRollup::ajaxRouteName(str_repeat('a', 65), true, 200) === '/admin/ajax';
	}
	
	/**
	 * RULE: the route of a REST request is read off its route and the
	 * server's namespaces, of an admin-ajax request off its action and who
	 * handles it for this caller — a nopriv handler answers an anonymous
	 * caller only — and a 404 is __unmatched whatever either says. Another
	 * endpoint that defines DOING_AJAX (WooCommerce's wc-ajax) counts in the
	 * family, its 400 no miss. Falsify: leave the REST branch at `/rest`; let
	 * the ajax branch ignore the handler or the caller; drop the pagenow
	 * guard — wc-ajax's 400 reads __unmatched.
	 */
	public function routeForReadsTheRestAndAjaxSurfaces(): bool
	{
		$rollup = $this->rollup();
		$rollup->rest = true;
		$rollup->route = '/wp/v2/posts';
		$rollup->namespaces = ['wp/v2'];
		$rest = $rollup->routeNow(200);
		$missed = $rollup->routeNow(404);
		$rollup->rest = false;
		$rollup->ajax = true;
		$GLOBALS['pagenow'] = 'index.php';
		$_REQUEST = ['action' => 'zz'];
		$elsewhere = $rollup->routeNow(400);
		$GLOBALS['pagenow'] = 'admin-ajax.php';
		$unhandled = $rollup->routeNow(400);
		add_action('wp_ajax_nopriv_zz', 'strlen');
		$anonymous = $rollup->routeNow(400);
		$GLOBALS['pagenow'] = 'index.php';
		$handledElsewhere = $rollup->routeNow(200);
		$GLOBALS['pagenow'] = 'admin-ajax.php';
		$rollup->signedIn = true;
		$signedIn = $rollup->routeNow(400);
		$_REQUEST = [];
		unset($GLOBALS['pagenow']);
		
		return $rest === '/rest/wp/v2'
			&& $missed === '__unmatched'
			&& $elsewhere === '/admin/ajax'
			&& $unhandled === '__unmatched'
			&& $anonymous === '/admin/ajax/zz'
			&& $handledElsewhere === '/admin/ajax'
			&& $signedIn === '__unmatched';
	}
	
	/**
	 * RULE: a token that ends in a line break is no token: `$` lets one
	 * through, `\z` does not. Falsify: anchor with `$` — an ajax action, a
	 * REST namespace or a post type registered with a trailing "\n" carries
	 * it into a field name.
	 */
	public function aTokenWithATrailingLineBreakIsRefused(): bool
	{
		$rollup = $this->rollup();
		$GLOBALS['wp']['did']['wp'] = 1;
		$GLOBALS['wp']['query'] = ['singular' => true, 'post_type' => "page\n"];
		
		return CodesafeRollup::actionToken("zz\n") === ''
			&& CodesafeRollup::namespaceToken("wp/v2\n") === ''
			&& CodesafeRollup::ajaxRouteName("zz\n", true, 200) === '/admin/ajax'
			&& CodesafeRollup::restRouteName("/wp/v2\n", ["wp/v2\n"]) === '/rest'
			&& $rollup->route(200) === '/singular/post';
	}
	
	/**
	 * RULE: a route token takes no address characters: an `@` in an ajax
	 * action, a REST namespace, a post type or a taxonomy, and a `.` in an
	 * action, make the name the family's or the generic word. Falsify: let any
	 * of the charsets take `@` — `user@example.com` rides a field name.
	 */
	public function aRouteTokenTakesNoAddressCharacters(): bool
	{
		$rollup = $this->rollup();
		$GLOBALS['wp']['did']['wp'] = 1;
		$named = static function(array $query) use ($rollup): string
		{
			$GLOBALS['wp']['query'] = $query;
			
			return $rollup->route(200);
		};
		
		return CodesafeRollup::ajaxRouteName('user@example.com', true, 200) === '/admin/ajax'
			&& CodesafeRollup::ajaxRouteName('zz.php', true, 200) === '/admin/ajax'
			&& CodesafeRollup::restRouteName('/user@example.com/v1/x', ['user@example.com/v1']) === '/rest'
			&& $named(['singular' => true, 'post_type' => 'user@example']) === '/singular/post'
			&& $named(['tax' => true, 'queried' => (object)['taxonomy' => 'user@example']]) === '/archive/term';
	}
	
	/**
	 * RULE: a front-end request is named by the query WordPress resolved, in
	 * core's template-loader order — a feed or a search before the front-page
	 * and home flags they can carry — and in WordPress's words, never the
	 * request's: not the search term, not the author's login, not the URI. A
	 * post type or taxonomy is named only in the route-token shape, a post
	 * type archive only for a registered type (core keeps the query var to
	 * registered ones; this does not rely on it); anything doubtful takes the
	 * generic word. Falsify: name the search term or the author — a visitor's
	 * words reach a field name; let token() answer its input — `Bad Type`
	 * does; append the URI in route(); drop post_type_exists() —
	 * `/archive/secret-token-123`.
	 */
	public function routeForNamesTheFrontEndByTheResolvedQuery(): bool
	{
		$saved = $_SERVER['REQUEST_URI'] ?? null;
		$_SERVER['REQUEST_URI'] = '/?s=user%40example.com&author_name=admin';
		$rollup = $this->rollup();
		$GLOBALS['wp']['did']['wp'] = 1;
		$named = static function(array $query) use ($rollup): string
		{
			$GLOBALS['wp']['query'] = $query;
			
			return $rollup->route(200);
		};
		$types = ['post', 'page', 'attachment', 'book'];
		
		try
		{
			$routes = [
				$named(['feed' => true, 'search' => true, 'home' => true]),
				$named(['search' => true, 'front_page' => true, 'vars' => ['s' => 'user@example.com']]),
				$named(['front_page' => true, 'home' => true]),
				$named(['home' => true]),
				$named(['singular' => true, 'post_type' => 'book']),
				$named(['singular' => true]),
				$named(['singular' => true, 'post_type' => 'Bad Type']),
				$named(['category' => true, 'archive' => true]),
				$named(['tag' => true, 'archive' => true]),
				$named(['author' => true, 'archive' => true, 'vars' => ['author_name' => 'admin', 'author' => 1]]),
				$named(['date' => true, 'archive' => true]),
				$named(['post_type_archive' => true, 'archive' => true, 'vars' => ['post_type' => 'book'], 'post_types' => $types]),
				$named(['post_type_archive' => true, 'archive' => true, 'vars' => ['post_type' => ['book', 'page']], 'post_types' => $types]),
				$named(['post_type_archive' => true, 'archive' => true, 'vars' => ['post_type' => 'secret-token-123'], 'post_types' => $types]),
				$named(['tax' => true, 'archive' => true, 'queried' => (object)['taxonomy' => 'genre']]),
				$named(['archive' => true]),
				$named([]),
			];
		}
		finally
		{
			if($saved === null)
			{
				unset($_SERVER['REQUEST_URI']);
			}
			else
			{
				$_SERVER['REQUEST_URI'] = $saved;
			}
		}
		
		return $routes === [
			'/feed',
			'/search',
			'/front-page',
			'/home',
			'/singular/book',
			'/singular/post',
			'/singular/post',
			'/archive/category',
			'/archive/tag',
			'/archive/author',
			'/archive/date',
			'/archive/book',
			'/archive/book',
			'/archive/post',
			'/archive/genre',
			'/archive',
			'__other',
		];
	}
	
	/**
	 * RULE: the sender asks the rollup for a request's route name through a
	 * public method that answers what the rollup counts the request under — a
	 * 404 is __unmatched, a REST request its namespace. Falsify: remove the
	 * method, or let it skip the status — a 404 reads as the namespace.
	 */
	public function theRouteNameIsPublicForTheSender(): bool
	{
		$rollup = $this->rollup();
		$rollup->rest = true;
		$rollup->route = '/wp/v2/posts';
		$rollup->namespaces = ['wp/v2'];
		
		return $rollup->route(200) === '/rest/wp/v2'
			&& $rollup->route(404) === '__unmatched'
			&& $rollup->route(false) === '/rest/wp/v2'
			&& $rollup->route(200) === $rollup->routeNow(200);
	}
	
	/**
	 * RULE: at most ROUTE_NAMES_MAX distinct REST namespace and ajax action
	 * routes count in one minute, the rest under their family; a name
	 * already counted keeps counting without taking another place; the
	 * fixed vocabulary is never capped. Falsify: cap every route — the 41st
	 * post type folds; drop the apcu_exists() test — a second hit takes a
	 * place; write `>=` — the 40th name folds.
	 */
	public function distinctRouteNamesAreCappedPerMinute(): bool
	{
		$this->needsApcu();
		$rollup = $this->rollup();
		$minute = 29_000_000;
		
		for($i = 1; $i <= CodesafeRollup::ROUTE_NAMES_MAX + 1; $i++)
		{
			$rollup->countNow($minute, 200, '/admin/ajax/a' . $i);
		}
		$names = $rollup->fields($minute);
		$rollup->countNow($minute, 200, '/admin/ajax/a1');
		$again = $rollup->fields($minute);
		for($i = 1; $i <= CodesafeRollup::ROUTE_NAMES_MAX + 1; $i++)
		{
			$rollup->countNow($minute, 200, '/singular/t' . $i);
		}
		$rollup->countNow($minute, 200, '/rest/x/v1');
		$fixed = $rollup->fields($minute);
		$rollup->clear();
		
		return CodesafeRollup::ROUTE_NAMES_MAX === 40
			&& ($names['r:/admin/ajax/a1'] ?? 0) === 1
			&& ($names['r:/admin/ajax/a40'] ?? 0) === 1
			&& isset($names['r:/admin/ajax/a41']) === false
			&& ($names['r:/admin/ajax'] ?? 0) === 1
			&& ($names['rn'] ?? 0) === 41
			&& ($again['r:/admin/ajax/a1'] ?? 0) === 2
			&& ($again['rn'] ?? 0) === 41
			&& ($fixed['r:/singular/t41'] ?? 0) === 1
			&& ($fixed['r:/rest'] ?? 0) === 1
			&& isset($fixed['r:/rest/x/v1']) === false
			&& isset(CodesafeRollup::assemble($minute, $fixed)['rn']) === false;
	}
	
	/** APCu holds the counters and the refusal; without it these rules are moot */
	protected function needsApcu(): void
	{
		if(CodesafeRollup::hasApcu() === false)
		{
			throw new SkipException('APCu is not enabled for this SAPI (apc.enable_cli).');
		}
	}
	
	/**
	 * A connected Rollup on a site of its own (its APCu prefix), driven as a
	 * web request, whose send() records the fragment instead of posting it
	 * and answers a refusal when asked to
	 */
	protected function rollup(
		bool $refuse = false,
	): CodesafeRollup
	{
		wp_shim_reset();
		$GLOBALS['wp']['options']['home'] = 'https://zz-rollup-test.example';
		$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://codesafe.example', 'api_key' => 'k'];
		$rollup = new class(new Config, $refuse) extends CodesafeRollup
		{
			/** @var list<array<string, mixed>> */
			public array $sent = [];
			
			/** the surfaces routeFor() reads: a REST request, its route and the server's namespaces, an ajax one, the caller */
			public bool $rest = false;
			
			public string $route = '/';
			
			public array $namespaces = [];
			
			public bool $ajax = false;
			
			public bool $signedIn = false;
			
			public function __construct(
				Config $config,
				protected bool $refuse,
			)
			{
				parent::__construct($config);
			}
			
			/** the requests counted in a minute */
			public function counted(
				int $minute,
			): int
			{
				return (int)apcu_fetch($this->prefix() . $minute . ':requests');
			}
			
			/** a complete minute waiting to be shipped */
			public function seed(
				int $minute,
			): void
			{
				apcu_store($this->prefix() . $minute . ':requests', 1, 3600);
			}
			
			public function flushNow(
				int $minute,
			): void
			{
				$this->flush($minute);
			}
			
			/** a request counted in $minute crossing the boundary: the watermark decides */
			public function crossNow(
				int $minute,
			): void
			{
				$this->maybeFlush($minute);
			}
			
			/** the watermark as the store holds it */
			public function mark(
				int $flushed,
			): void
			{
				apcu_store($this->prefix() . 'flushed', $flushed);
			}
			
			public function watermark(): mixed
			{
				return apcu_fetch($this->prefix() . 'flushed');
			}
			
			/** what an idle eviction does: the seq counter gone, the instance kept */
			public function dropSeq(): void
			{
				apcu_delete($this->prefix() . 'seq');
			}
			
			public function routeNow(
				int|false $status,
			): string
			{
				return $this->routeFor($status);
			}
			
			/** one GET request counted into a minute */
			public function countNow(
				int $minute,
				int|false $status,
				string $route,
			): void
			{
				$this->count($minute, $status, 'GET', $route, null);
			}
			
			/**
			 * A minute's counters by field
			 *
			 * @return array<string, int>
			 */
			public function fields(
				int $minute,
			): array
			{
				$prefix = $this->prefix() . $minute . ':';
				$fields = [];
				
				foreach(new APCUIterator('~^' . preg_quote($prefix, '~') . '~') as $entry)
				{
					$fields[substr((string)$entry['key'], strlen($prefix))] = (int)$entry['value'];
				}
				
				return $fields;
			}
			
			protected function isRest(): bool
			{
				return $this->rest;
			}
			
			protected function isAjax(): bool
			{
				return $this->ajax;
			}
			
			protected function restRoute(): string
			{
				return $this->route;
			}
			
			protected function namespaces(): array
			{
				return $this->namespaces;
			}
			
			protected function signedIn(): bool
			{
				return $this->signedIn;
			}
			
			/** every key under this site's prefix gone */
			public function clear(): void
			{
				foreach(new APCUIterator('~^' . preg_quote($this->prefix(), '~') . '~') as $entry)
				{
					apcu_delete((string)$entry['key']);
				}
			}
			
			protected function isCli(): bool
			{
				return false;
			}
			
			protected function send(
				array $payload,
			): bool
			{
				$this->sent[] = $payload;
				
				return $this->refuse;
			}
		};
		$rollup->clear();
		
		return $rollup;
	}
}

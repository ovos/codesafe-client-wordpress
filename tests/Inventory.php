<?php
declare(strict_types=1);

namespace Tests;

use Closure;
use Ovos\Codesafe\Config;
use Ovos\Codesafe\Inventory as PluginInventory;
use Ovos\Codesafe\Sender;
use Ovos\Test;
use Ovos\Codesafe\CoreUpdate;
use Ovos\Test\Internal;
use Error;
use ReflectionClassConstant;
use Tests\Files\TestCoreUpdate;

use function array_column;
use function array_diff;
use function array_diff_key;
use function array_key_exists;
use function count;
use function dirname;
use function file_put_contents;
use function in_array;
use function is_dir;
use function json_decode;
use function json_encode;
use function mkdir;
use function rmdir;
use function scandir;
use function str_repeat;
use function str_starts_with;
use function sys_get_temp_dir;
use function time;
use function touch;
use function uniqid;
use function unlink;
use function wp_date;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'TestCoreUpdate.file.php';

/**
 * The inventory beside what is installed: the newest version WordPress's own
 * update check knows per plugin and theme, whether WordPress auto-updates it
 * and whether a filter forces that, and whether the site can auto-update at
 * all — and codesafe's answer turning auto-update on for what it names and
 * off for what an operator switches off, in the site option WordPress's
 * updater reads, that entry alone. A changed software
 * version on an answer sends the inventory again.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class Inventory extends Test
{
	protected const string CF7 = 'contact-form-7/wp-contact-form-7.php';
	
	protected const string AKISMET = 'akismet/akismet.php';
	
	protected const string HELLO = 'hello.php';
	
	protected const string OPTION = 'ovos_codesafe_inventory';
	
	protected const string DIRTY = 'ovos_codesafe_inventory_dirty';
	
	/** the plugin and theme folders site() builds, removed after each test */
	protected string $tree = '';
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
	}
	
	#[Internal]
	public function finalize(): void
	{
		if($this->tree !== '')
		{
			$this->remove($this->tree);
			$this->tree = '';
		}
	}
	
	/**
	 * RULE: `latest` is the version the update check offers, the installed one
	 * when the check found it current, nothing when the check never saw it —
	 * plugins as objects, themes as arrays, the way WordPress stores them; a
	 * mu-plugin carries none of the update keys. Falsify: read `response` only —
	 * Akismet, known current, goes out as unknown.
	 */
	public function theLatestVersionIsWhatWordPressKnows(): bool
	{
		$this->updateData();
		$items = $this->items($this->inventory()->gather());
		
		return ($items['plugin|contact-form-7']['latest'] ?? null) === '5.9.8'
			&& ($items['plugin|akismet']['latest'] ?? null) === '5.3'
			&& isset($items['plugin|hello']['latest']) === false
			&& ($items['theme|twentytwentyfour']['latest'] ?? null) === '1.3'
			&& ($items['theme|astra']['latest'] ?? null) === '4.6'
			&& isset($items['mu-plugin|ovos-codesafe-shield']['latest']) === false
			&& isset($items['mu-plugin|ovos-codesafe-shield']['auto_update']) === false
			&& ($items['plugin|contact-form-7']['version'] ?? null) === '5.7';
	}
	
	/**
	 * RULE: `auto_update` is the item on WordPress's site option, `forced` the
	 * auto_update_{type} filter's verdict asked with the screens' payload
	 * (the plugin file under `plugin`, the stylesheet under `theme`), left out
	 * when no filter decides. Falsify: report `forced` as false when the filter
	 * says nothing — every plugin reads as locked off.
	 */
	public function autoUpdateAndForcedAreWhatTheScreensShow(): bool
	{
		$GLOBALS['wp']['options']['auto_update_plugins'] = [self::AKISMET];
		$GLOBALS['wp']['options']['auto_update_themes'] = ['astra'];
		$GLOBALS['wp']['filters']['auto_update_plugin'] = [static fn(mixed $update, object $item): mixed => $item->plugin === self::HELLO ? true : $update];
		$GLOBALS['wp']['filters']['auto_update_theme'] = [static fn(mixed $update, object $item): mixed => $item->theme === 'twentytwentyfour' ? false : $update];
		$items = $this->items($this->inventory()->gather());
		
		return ($items['plugin|akismet']['auto_update'] ?? null) === true
			&& ($items['plugin|contact-form-7']['auto_update'] ?? null) === false
			&& ($items['plugin|hello']['forced'] ?? null) === true
			&& isset($items['plugin|contact-form-7']['forced']) === false
			&& ($items['theme|twentytwentyfour']['forced'] ?? null) === false
			&& ($items['theme|astra']['auto_update'] ?? null) === true
			&& isset($items['theme|astra']['forced']) === false;
	}
	
	/**
	 * RULE: the updates block names the FIRST reason WordPress cannot
	 * auto-update — DISALLOW_FILE_MODS, then the updater switched off, then
	 * the plugins filter, then a version-controlled directory — and says when
	 * WordPress last checked. Falsify: ask VCS first — a site with
	 * DISALLOW_FILE_MODS in a git checkout reads as "vcs".
	 */
	public function theUpdatesBlockNamesTheFirstReason(): bool
	{
		$this->updateData();
		$inventory = $this->inventory();
		$open = $inventory->gather()['updates'];
		$GLOBALS['wp']['vcs'] = true;
		$vcs = $inventory->gather()['updates']['blocked_by'];
		$GLOBALS['wp']['filters']['plugins_auto_update_enabled'] = [static fn(): bool => false];
		$filter = $inventory->gather()['updates']['blocked_by'];
		$GLOBALS['wp']['updater_disabled'] = true;
		$disabled = $inventory->gather()['updates']['blocked_by'];
		$GLOBALS['wp']['file_mods'] = false;
		$closed = $inventory->gather()['updates'];
		
		return array_diff_key($open, ['core' => 1]) === ['allowed' => true, 'blocked_by' => '', 'checked_at' => 1_790_000_000]
			&& isset($open['core']['policy'])
			&& $vcs === 'vcs'
			&& $filter === 'filter'
			&& $disabled === 'updater_disabled'
			&& $closed['allowed'] === false && $closed['blocked_by'] === 'file_mods';
	}
	
	/**
	 * RULE: `core_latest` is the `current` of the first entry of the core check
	 * offering an upgrade — wherever it stands — else the installed version
	 * when an entry says core is the latest (not that entry's own `current`).
	 * Falsify: take the first entry whatever it says — the `latest` entry in
	 * front hides the upgrade; or take a `latest` entry's `current` — 6.8-x
	 * goes out for the installed 6.8.
	 */
	public function coreLatestIsTheUpgradeOfferedElseTheInstalledCore(): bool
	{
		$offered = $this->coreLatest([(object)['response' => 'latest', 'current' => '6.8-x'],
			(object)['response' => 'upgrade', 'current' => '6.8.3'], (object)['response' => 'upgrade', 'current' => '6.9']]);
		$current = $this->coreLatest([(object)['response' => 'autoupdate', 'current' => '6.8.1'],
			(object)['response' => 'latest', 'current' => '6.8-x']]);
		
		return $offered === '6.8.3' && $current === '6.8';
	}
	
	/**
	 * RULE: no core check, an empty one, or one that offers neither an upgrade
	 * nor says core is the latest (development builds, auto-update entries
	 * only) leaves `core_latest` out — never a guess. Falsify: fall back to the
	 * installed version — a site that never checked reads as up to date.
	 */
	public function coreLatestIsLeftOutWhenTheCheckSaysNothing(): bool
	{
		$missing = $this->inventory()->gather()['updates'];
		
		return array_key_exists('core_latest', $missing) === false
			&& $this->coreLatest([]) === null
			&& $this->coreLatest([(object)['response' => 'development', 'current' => '6.9-beta1'],
				(object)['response' => 'autoupdate', 'current' => '6.8.1']]) === null;
	}
	
	/**
	 * RULE: a version the core check names that does not fit the shape — a
	 * character outside [0-9A-Za-z._-], a word for a number, past 32
	 * characters — leaves `core_latest` out instead of going out trimmed.
	 * Falsify: send self::version() of it — "6.9<b>" goes out as "6.9b".
	 */
	public function aMalformedCoreVersionIsLeftOut(): bool
	{
		return $this->coreLatest([(object)['response' => 'upgrade', 'current' => '6.9<b>']]) === null
			&& $this->coreLatest([(object)['response' => 'upgrade', 'current' => 'nightly']]) === null
			&& $this->coreLatest([(object)['response' => 'upgrade', 'current' => '6.' . str_repeat('9', 40)]]) === null
			&& $this->coreLatest([(object)['response' => 'upgrade', 'current' => '7.0']]) === '7.0';
	}
	
	/**
	 * RULE: the typed list wins over the older one; it names plugins and
	 * themes, each switched on in the site option WordPress's updater reads,
	 * next to what is already there, with one audit line naming why; an
	 * unknown reason or an item not installed is dropped; a second answer adds
	 * nothing. Falsify: also take `auto_update` beside the typed list —
	 * Akismet is switched on though the typed list does not name it.
	 */
	public function theTypedListSwitchesOnPluginsAndThemesAndSaysWhy(): bool
	{
		$GLOBALS['wp']['options']['auto_update_plugins'] = ['some/other.php'];
		$inventory = $this->inventory();
		$answer = (string)json_encode([
			'accepted' => 1,
			'auto_update' => ['akismet'],
			'auto_update_items' => [
				['type' => 'plugin', 'slug' => 'contact-form-7', 'reason' => 'requested'],
				['type' => 'theme', 'slug' => 'twentytwentyfour', 'reason' => 'both'],
				['type' => 'plugin', 'slug' => 'hello', 'reason' => 'probed'],
				['type' => 'plugin', 'slug' => 'not-installed', 'reason' => 'requested'],
				['type' => 'plugin', 'slug' => 'akismet', 'reason' => 'because'],
				['type' => 'mu-plugin', 'slug' => 'ovos-codesafe-shield', 'reason' => 'requested'],
			],
		]);
		
		$inventory->applyAnswer($answer);
		$first = $inventory->sender->said;
		$inventory->applyAnswer($answer);
		
		return $GLOBALS['wp']['options']['auto_update_plugins'] === ['some/other.php', self::CF7, self::HELLO]
			&& $GLOBALS['wp']['options']['auto_update_themes'] === ['twentytwentyfour']
			&& array_column($first, 1) === [
				'auto-update enabled for contact-form-7 (requested by an operator in codesafe)',
				'auto-update enabled for hello (vulnerable and probed, per codesafe)',
				'auto-update enabled for theme twentytwentyfour (requested in codesafe; vulnerable and probed)',
			]
			&& $first[0][0] === 'privileged_action'
			&& $first[0][2] === ['action' => 'auto_update_enabled', 'type' => 'plugin', 'reason' => 'requested']
			// codesafe's word, never the visitor's request it happened to run on
			&& array_column($first, 3) === [Sender::withoutRequest(), Sender::withoutRequest(), Sender::withoutRequest()]
			&& count($inventory->sender->said) === 3
			&& $inventory->sender->flushed === 1;
	}
	
	/**
	 * RULE: an answer from a codesafe without the typed list still switches on
	 * the plugins it names as probed — plugins only; with the site's box off
	 * nothing is switched on. Falsify: read themes from the older list — the
	 * active theme named by slug is switched on.
	 */
	public function theOlderListStillNamesPluginsOnly(): bool
	{
		$inventory = $this->inventory();
		$inventory->applyAnswer('{"accepted":1,"auto_update":["akismet","astra"]}');
		$off = $this->inventory(['auto_update_vulnerable' => false]);
		$GLOBALS['wp']['options']['auto_update_plugins'] = [];
		$off->applyAnswer('{"accepted":1,"auto_update":["akismet"]}');
		
		return $inventory->sender->said !== []
			&& array_column($inventory->sender->said, 1) === ['auto-update enabled for akismet (vulnerable and probed, per codesafe)']
			&& isset($GLOBALS['wp']['options']['auto_update_themes']) === false
			&& $GLOBALS['wp']['options']['auto_update_plugins'] === []
			&& $off->sender->said === [];
	}
	
	/**
	 * RULE: a software version other than the one the last inventory answer
	 * carried marks the inventory, an equal or empty one does not; the send
	 * that follows remembers the answer's version, or — when a 2xx names none
	 * (codesafe held no version yet when it answered) or codesafe refused the
	 * report for good — the version that asked for it, so it cannot ask again.
	 * Falsify: remember only the answer's version — a refused report is sent
	 * again on every answer the site hears.
	 */
	public function aChangedSoftwareVersionSendsTheInventoryAgain(): bool
	{
		$inventory = $this->inventory();
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => '', 'ts' => time(), 'software' => 'v1'];
		
		$empty = $inventory->nudge('');
		$same = $inventory->nudge('v1');
		$quiet = ($GLOBALS['wp']['options'][self::DIRTY] ?? null) === null;
		$changed = $inventory->nudge('v2');
		$marked = ($GLOBALS['wp']['options'][self::DIRTY] ?? null) === 'v2';
		
		$inventory->answer = '{"accepted":1,"software":"v3"}';
		$inventory->maybeSend();
		$answered = $GLOBALS['wp']['options'][self::OPTION]['software'] === 'v3' && isset($GLOBALS['wp']['options'][self::DIRTY]) === false;
		$inventory->maybeSend();
		$once = count($inventory->sent) === 1;
		
		$inventory->nudge('v4');
		$inventory->answer = '{"accepted":1}';
		$inventory->maybeSend();
		$settled = $GLOBALS['wp']['options'][self::OPTION]['software'] === 'v4' && $inventory->nudge('v4') === false;
		
		$inventory->nudge('v5');
		$inventory->status = 403;
		$inventory->answer = '{"success":false,"error":"inventory reports are switched off"}';
		$inventory->maybeSend();
		$refused = $GLOBALS['wp']['options'][self::OPTION]['software'] === 'v5' && $inventory->nudge('v5') === false;
		
		return $empty === false && $same === false && $quiet && $changed && $marked
			&& $answered && $once && $settled && $refused;
	}
	
	/**
	 * RULE: a send codesafe did not answer — a 503 with its JSON body, a
	 * timeout — settles nothing: the version is not marked again within its
	 * backoff (15 minutes, then 30) on every answer the site hears, the send
	 * waits out its pause, and an answered send settles the version and ends
	 * the backoff. Falsify: settle on any body — a 503 page parks the pick
	 * until tomorrow's heartbeat; or drop the backoff in nudge() — a slow
	 * door's version is written again on every answer.
	 */
	public function aSendCodesafeDidNotAnswerBacksOff(): bool
	{
		$inventory = $this->inventory();
		$t = time();
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => '', 'ts' => $t, 'software' => 'v1'];
		
		$inventory->nudge('v2');
		$inventory->status = 503;
		$inventory->answer = '{"success":false,"error":"ingestion unavailable"}';
		$inventory->maybeSend($t);
		$state = $GLOBALS['wp']['options'][self::OPTION];
		$unsettled = $state['software'] === 'v1' && $state['tried'] === 'v2' && $state['fails'] === 1;
		
		// the same version heard again within the window marks nothing, and the pause holds the kept flag
		$waits = $inventory->nudge('v2') === false;
		$inventory->maybeSend($t);
		$quiet = count($inventory->sent) === 1;
		$after = $inventory->nudge('v2', $state['tried_at'] + 901);
		
		$inventory->status = 0;
		$inventory->answer = '';
		$inventory->maybeSend($t + 60);
		$state = $GLOBALS['wp']['options'][self::OPTION];
		$doubled = $state['fails'] === 2
			&& $inventory->nudge('v2', $state['tried_at'] + 901) === false
			&& $inventory->nudge('v2', $state['tried_at'] + 1801);
		
		$inventory->status = 202;
		$inventory->answer = '{"accepted":1}';
		$inventory->maybeSend($t + 360);
		$state = $GLOBALS['wp']['options'][self::OPTION];
		$reset = $state['software'] === 'v2' && isset($state['tried']) === false && isset($state['fails']) === false;
		
		return $unsettled && $waits && $quiet && $after && $doubled && $reset && count($inventory->sent) === 3;
	}
	
	/**
	 * RULE: a time in the inventory's state ahead of the clock was planted:
	 * a last send dated ahead makes the heartbeat due, a tried send dated
	 * ahead ends its backoff. An ordinary last send an hour old, and a backoff
	 * that started a minute ago, still hold.
	 * Falsify: drop either check — a state dated ten years out silences the
	 * daily inventory, or an operator's auto-update pick, for ten years.
	 */
	public function aStateDatedAheadOfTheClockIsDue(): bool
	{
		$inventory = $this->inventory();
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => '', 'ts' => time() - 3600, 'software' => 'v1'];
		$inventory->maybeSend();
		$quiet = $inventory->sent === [];
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => '', 'ts' => time() + 315_360_000, 'software' => 'v1'];
		$inventory->maybeSend();
		$heartbeat = count($inventory->sent) === 1;
		
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => '', 'ts' => time(), 'software' => 'v1',
			'tried' => 'v2', 'tried_at' => time() - 60, 'fails' => 1];
		$backsOff = $inventory->nudge('v2') === false;
		$GLOBALS['wp']['options'][self::OPTION]['tried_at'] = time() + 315_360_000;
		$planted = $inventory->nudge('v2');
		
		return $quiet && $heartbeat && $backsOff && $planted;
	}
	
	/**
	 * RULE: a 2xx and a definitive refusal (400, 401, 403, 404, 422) settle the
	 * version that asked; a 5xx, a 429 or nothing at all count an unanswered
	 * send; a send for a change hook keeps a running backoff until one is
	 * answered; the window doubles from 15 minutes and stops at a day.
	 * Falsify: count a 429 as answered — a rate-limited door settles the pick.
	 */
	public function onlyAnAnsweredSendSettlesAndTheWindowDoubles(): bool
	{
		$state = ['software' => 'v1'];
		$answered = [];
		foreach([200, 202, 400, 401, 403, 404, 422, 429, 500, 502, 503, 0] as $status)
		{
			$answered[$status] = PluginInventory::settle($state, 'v2', $status, '', 1_000) === ['software' => 'v2'];
		}
		$running = ['software' => 'v1', 'tried' => 'v2', 'tried_at' => 1_000, 'fails' => 3];
		
		return $answered === [200 => true, 202 => true, 400 => true, 401 => true, 403 => true, 404 => true, 422 => true,
				429 => false, 500 => false, 502 => false, 503 => false, 0 => false]
			&& PluginInventory::settle($running, '', 503, '', 2_000) === $running
			&& PluginInventory::settle($running, '', 202, '', 2_000) === ['software' => 'v1']
			&& PluginInventory::settle($running, 'v2', 503, '', 2_000) === ['software' => 'v1', 'tried' => 'v2', 'tried_at' => 2_000, 'fails' => 4]
			&& PluginInventory::settle($state, 'v2', 202, '{"software":"v9"}', 1_000) === ['software' => 'v9']
			&& PluginInventory::backoff(1) === 900
			&& PluginInventory::backoff(2) === 1800
			&& PluginInventory::backoff(3) === 3600
			&& PluginInventory::backoff(7) === 57600
			&& PluginInventory::backoff(8) === 86400
			&& PluginInventory::backoff(60) === 86400;
	}
	
	/**
	 * RULE: a send codesafe did not answer keeps the flag and stamps no
	 * heartbeat; the first request after a pause of 1, 5, 15 minutes, then an
	 * hour, tries again, never one before; an answered send clears the flag,
	 * stamps the heartbeat and ends the pauses. An unanswered heartbeat
	 * waits its pause too, and a pause dated past the longest was planted and
	 * holds nothing.
	 * Falsify: stamp the heartbeat on any send — a lost report waits a day;
	 * clear the flag on any send — the change is lost; drop the pause — every
	 * request asks a codesafe that is down; or a pause that never grows.
	 */
	public function aFailedSendIsTriedAgainAfterAPause(): bool
	{
		$inventory = $this->inventory();
		$t = time();
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => 'h0', 'ts' => $t - 3600, 'software' => 'v1'];
		$GLOBALS['wp']['options'][self::DIRTY] = 1;
		$inventory->status = 503;
		$inventory->maybeSend($t);
		$state = $GLOBALS['wp']['options'][self::OPTION];
		$kept = ($GLOBALS['wp']['options'][self::DIRTY] ?? null) === 1 && $state['ts'] === $t - 3600 && $state['hash'] === 'h0'
			&& $state['retries'] === 1 && $state['retry_at'] === $t + 60 && $state['failed'] === 503;
		
		// one try per pause, a second early nothing
		$steps = [];
		$at = $t;
		foreach([60, 300, 900, 3600, 3600] as $pause)
		{
			$before = count($inventory->sent);
			$inventory->maybeSend($at + $pause - 1);
			$early = count($inventory->sent) === $before;
			$at += $pause;
			$inventory->maybeSend($at);
			$steps[] = $early && count($inventory->sent) === $before + 1;
		}
		$state = $GLOBALS['wp']['options'][self::OPTION];
		$stillDue = ($GLOBALS['wp']['options'][self::DIRTY] ?? null) === 1 && $state['ts'] === $t - 3600 && $state['retries'] === 6;
		
		$inventory->status = 202;
		$inventory->maybeSend($at + 3600);
		$state = $GLOBALS['wp']['options'][self::OPTION];
		$answered = isset($GLOBALS['wp']['options'][self::DIRTY]) === false && $state['ts'] === $at + 3600
			&& array_diff_key(['retries' => 1, 'retry_at' => 1, 'failed' => 1, 'error' => 1], $state) === ['retries' => 1, 'retry_at' => 1, 'failed' => 1, 'error' => 1];
		
		// a heartbeat nothing answered: kept due, tried after its pause, not on every request
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => '', 'ts' => $t - 86_401, 'software' => 'v1'];
		$inventory->status = 0;
		$inventory->error = 'Connection timed out after 300 milliseconds';
		$before = count($inventory->sent);
		$inventory->maybeSend($t);
		$inventory->maybeSend($t + 30);
		$state = $GLOBALS['wp']['options'][self::OPTION];
		$heartbeat = count($inventory->sent) === $before + 1 && $state['ts'] === $t - 86_401
			&& $state['failed'] === 0 && $state['error'] === 'Connection timed out after 300 milliseconds';
		$inventory->maybeSend($t + 60);
		$heartbeat = $heartbeat && count($inventory->sent) === $before + 2;
		
		$GLOBALS['wp']['options'][self::OPTION]['retry_at'] = $t + 315_360_000;
		$inventory->maybeSend($t + 61);
		$planted = count($inventory->sent) === $before + 3;
		
		return $kept && $steps === [true, true, true, true, true] && $stillDue && $answered && $heartbeat && $planted
			&& [PluginInventory::pause(0), PluginInventory::pause(1), PluginInventory::pause(2), PluginInventory::pause(3),
				PluginInventory::pause(4), PluginInventory::pause(9)] === [60, 60, 300, 900, 3600, 3600];
	}
	
	/**
	 * RULE: the look at the folders writes its own two fields onto the state
	 * as stored when it writes, never onto the copy its request read before
	 * the look: a send another request settled meanwhile — its pause gone,
	 * its heartbeat stamped — stays settled. Falsify: write the state as
	 * read — the next send waits a pause it did not need, and the settings
	 * line says it is retrying.
	 */
	public function theLookKeepsWhatAnotherRequestSettledMeanwhile(): bool
	{
		$inventory = $this->inventory();
		$t = time();
		// this request read the state while another's send was out: its try noted, the heartbeat due
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => 'h1', 'ts' => $t - 90_000, 'software' => 'v1', 'retries' => 1, 'retry_at' => $t + 60,
			'disk_at' => $t - 400];
		// that send answered meanwhile
		$settled = ['hash' => 'h2', 'ts' => $t - 5, 'software' => 'v1', 'disk_at' => $t - 400];
		$inventory->meanwhile = static function() use ($settled): void
		{
			$GLOBALS['wp']['options'][self::OPTION] = $settled;
		};
		$inventory->maybeSend($t);
		$state = $GLOBALS['wp']['options'][self::OPTION];
		
		return $inventory->sent === [] && $state === ['disk' => PluginInventory::signature([], []), 'disk_at' => $t] + $settled
			&& in_array([self::OPTION, 'options'], $GLOBALS['wp']['cache_deleted'] ?? [], true);
	}
	
	/**
	 * RULE: the try is noted before the report is gathered and sent, so a
	 * request that dies mid-send leaves its pause behind and the next request
	 * does not try again at once.
	 * Falsify: note the try only after the send — a send that kills its
	 * request is tried again by every request.
	 */
	public function theTryIsNotedBeforeTheSend(): bool
	{
		$inventory = $this->inventory();
		$t = time();
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => '', 'ts' => $t, 'software' => 'v1'];
		$GLOBALS['wp']['options'][self::DIRTY] = 1;
		
		$inventory->dies = true;
		$inventory->maybeSend($t);
		$state = $GLOBALS['wp']['options'][self::OPTION];
		$noted = $state['retries'] === 1 && $state['retry_at'] === $t + 60 && ($GLOBALS['wp']['options'][self::DIRTY] ?? null) === 1;
		
		$inventory->dies = false;
		$inventory->maybeSend($t + 30);
		$waits = count($inventory->sent) === 1;
		$inventory->maybeSend($t + 60);
		
		return $noted && $waits && count($inventory->sent) === 2 && isset($GLOBALS['wp']['options'][self::DIRTY]) === false;
	}
	
	/**
	 * RULE: without curl the report goes through WordPress's own HTTP API to
	 * codesafe's inventory URL with both key headers, as JSON, bounded to a
	 * second, TLS verified and following no redirect — the key never reaches
	 * another host; its answer settles the send as curl's does, and the error
	 * WordPress returns when nothing comes back is kept for the settings line.
	 * Falsify: drop the fallback — a server without curl never reports; or
	 * follow redirects — a 301 carries the key to the host it names.
	 */
	public function withoutCurlWordPressSendsItAndFollowsNoRedirect(): bool
	{
		$inventory = $this->inventory();
		$inventory->wire = true;
		$inventory->hasCurl = false;
		$t = time();
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => '', 'ts' => $t, 'software' => 'v1'];
		$GLOBALS['wp']['options'][self::DIRTY] = 1;
		$GLOBALS['wp']['post_status'] = 202;
		$GLOBALS['wp']['post_body'] = '{"accepted":1,"software":"v7"}';
		
		$inventory->maybeSend($t);
		[$url, $args] = $GLOBALS['wp']['posted'][0] ?? ['', []];
		$key = str_repeat('a', 64);
		$posted = count($GLOBALS['wp']['posted']) === 1 && $url === 'https://codesafe.invalid/api/v1/ingest/inventory'
			&& ($args['redirection'] ?? null) === 0 && ($args['timeout'] ?? null) === 1 && ($args['sslverify'] ?? null) === true
			&& ($args['headers'] ?? null) === ['Content-Type' => 'application/json', 'X-Codesafe-Key' => $key, 'X-Console-Key' => $key]
			&& (json_decode((string)($args['body'] ?? ''), true)['type'] ?? null) === 'inventory';
		$settled = $GLOBALS['wp']['options'][self::OPTION]['software'] === 'v7' && $GLOBALS['wp']['options'][self::OPTION]['ts'] === $t
			&& isset($GLOBALS['wp']['options'][self::DIRTY]) === false;
		
		// nothing reaches codesafe: WordPress's own words are kept
		$GLOBALS['wp']['post_status'] = 0;
		$GLOBALS['wp']['options'][self::DIRTY] = 1;
		$inventory->maybeSend($t + 1);
		$state = $GLOBALS['wp']['options'][self::OPTION];
		$failed = count($GLOBALS['wp']['posted']) === 2 && $state['failed'] === 0 && $state['error'] === 'unreachable'
			&& $state['retries'] === 1 && $state['ts'] === $t;
		
		return $posted && $settled && $failed;
	}
	
	/**
	 * RULE: files changed past WordPress mark the list: every five minutes the
	 * shutdown looks at the plugin and theme folders — the names in them and
	 * each one's time, one level deep — and at the active plugins' main files
	 * and the active theme's style.css; a look other than the last sends the
	 * inventory. The first look marks nothing, and between looks nothing is
	 * read. A file changed in place below the first level, or the main file
	 * of a plugin that is not active, is not seen.
	 * Falsify: mark on the first look — every site sends right after the
	 * update; look on every request; leave out the active main files — a
	 * version copied over in place waits for the heartbeat; walk the plugin
	 * folders — a request pays a stat per file.
	 */
	public function filesChangedPastWordPressMarkTheList(): bool
	{
		$inventory = $this->inventory();
		$inventory->folders = $this->site();
		$t = time();
		$GLOBALS['wp']['options']['active_plugins'] = [self::AKISMET];
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => '', 'ts' => $t, 'software' => 'v1'];
		
		$inventory->maybeSend($t);
		$first = $inventory->sent === [] && isset($GLOBALS['wp']['options'][self::OPTION]['disk'])
			&& isset($GLOBALS['wp']['options'][self::DIRTY]) === false;
		
		// a plugin copied in by hand: not read before five minutes, sent at the look after them
		mkdir($this->tree . '/plugins/wordfence');
		$inventory->maybeSend($t + 299);
		$between = $inventory->sent === [] && isset($GLOBALS['wp']['options'][self::DIRTY]) === false;
		$inventory->maybeSend($t + 300);
		$added = count($inventory->sent) === 1;
		
		// an active plugin's main file copied over in place
		touch($this->tree . '/plugins/' . self::AKISMET, $t - 100);
		$inventory->maybeSend($t + 600);
		$main = count($inventory->sent) === 2;
		
		// the active theme's style.css copied over in place
		touch($this->tree . '/themes/astra/style.css', $t - 100);
		$inventory->maybeSend($t + 900);
		$theme = count($inventory->sent) === 3;
		
		// below the first level, and an inactive plugin's main file: not read
		touch($this->tree . '/plugins/akismet/readme.txt', $t - 50);
		touch($this->tree . '/plugins/' . self::CF7, $t - 50);
		$inventory->maybeSend($t + 1200);
		$unseen = count($inventory->sent) === 3;
		
		return $first && $between && $added && $main && $theme && $unseen;
	}
	
	/**
	 * RULE: the folders' look lists directories, so it runs only once the
	 * visitor is let go: a request PHP cannot let go leaves a due look to the
	 * next one that can, WordPress's cron at the latest, and a send without
	 * curl waits likewise — WordPress's transport may wait ten seconds to
	 * connect; with curl, its waits bounded, the send goes as it always did.
	 * On a single site the network's plugin list is not asked for; on a
	 * network it is. Falsify: look before the release — the visitor waits
	 * for the listing; look where nothing can be released — every fifth
	 * minute a visitor pays it; send without curl anyway — a visitor waits
	 * for the connect; ask for the network's list everywhere — a single
	 * site pays a query a look.
	 */
	public function theLookAndASendWithoutCurlWaitForARequestLetGo(): bool
	{
		$inventory = $this->inventory();
		$inventory->folders = $this->site();
		$t = time();
		$GLOBALS['wp']['options']['active_plugins'] = [self::AKISMET];
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => '', 'ts' => $t, 'software' => 'v1'];
		$GLOBALS['wp']['options'][self::DIRTY] = 1;
		$inventory->canRelease = false;
		$inventory->hasCurl = false;
		$inventory->maybeSend($t);
		$held = $inventory->looks === [] && $inventory->sent === [] && $inventory->releases === 0
			&& isset($GLOBALS['wp']['options'][self::OPTION]['disk']) === false;
		$inventory->hasCurl = true;
		$inventory->maybeSend($t + 1);
		$curl = count($inventory->sent) === 1 && $inventory->looks === [];
		
		// a request PHP lets go: the look after the release, the network's list not asked; then a send without curl
		$inventory->canRelease = true;
		$inventory->hasCurl = false;
		$inventory->releases = 0;
		$GLOBALS['wp']['reads'] = [];
		$inventory->maybeSend($t + 400);
		$released = $inventory->looks === [1] && $inventory->releases === 1 && count($inventory->sent) === 1
			&& isset($GLOBALS['wp']['reads']['active_sitewide_plugins']) === false;
		$GLOBALS['wp']['options'][self::DIRTY] = 1;
		$inventory->maybeSend($t + 401);
		$released = $released && count($inventory->sent) === 2;
		
		// on a network the network's list is read
		$GLOBALS['wp']['multisite'] = true;
		$GLOBALS['wp']['reads'] = [];
		try
		{
			$inventory->maybeSend($t + 800);
			$network = count($inventory->looks) === 2 && ($GLOBALS['wp']['reads']['active_sitewide_plugins'] ?? 0) === 1;
		}
		finally
		{
			$GLOBALS['wp']['multisite'] = false;
		}
		
		return $held && $curl && $released && $network;
	}
	
	/**
	 * RULE: a send takes the folders' look along: a change a hook already
	 * sent is not sent again by the next look, and a change copied in right
	 * after a send is seen by the next look.
	 * Falsify: keep the watch's older look — every update through WordPress
	 * is sent twice; or keep no look with the send — the next look is a
	 * first one and marks nothing.
	 */
	public function aSendTakesTheLookAlong(): bool
	{
		$inventory = $this->inventory();
		$inventory->folders = $this->site();
		$t = time();
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => '', 'ts' => $t, 'software' => 'v1'];
		$inventory->maybeSend($t);
		
		// an install through WordPress: its hook marks the list, and the folders change with it
		mkdir($this->tree . '/plugins/wordfence');
		$GLOBALS['wp']['options'][self::DIRTY] = 1;
		$inventory->maybeSend($t + 10);
		$inventory->maybeSend($t + 320);
		$once = count($inventory->sent) === 1;
		
		// a hook's send, then a plugin copied in by hand before the next look
		$GLOBALS['wp']['options'][self::DIRTY] = 1;
		$inventory->maybeSend($t + 330);
		mkdir($this->tree . '/plugins/jetpack');
		$inventory->maybeSend($t + 640);
		
		return $once && count($inventory->sent) === 3;
	}
	
	/**
	 * RULE: the settings line says why the list is not sent, when codesafe
	 * last answered it, or — while sends go unanswered — since when, how many
	 * tries in a row ("1 try" for one), what the last one met (codesafe's status, or the
	 * transport's words) and when the next request tries again, and that
	 * WordPress's HTTP API sends it on a server without curl.
	 * Falsify: say nothing of an unanswered send — the owner reads a
	 * working inventory while codesafe hears nothing.
	 */
	public function theSettingsLineSaysWhatTheSendsMet(): bool
	{
		$off = $this->inventory(['enabled' => false])->status();
		$constant = $this->inventory(['inventory' => false])->status();
		$inventory = $this->inventory();
		$inventory->hasCurl = true;
		$fresh = $inventory->status();
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => '', 'ts' => 1_790_000_000, 'software' => 'v1'];
		$answered = $inventory->status();
		
		$GLOBALS['wp']['options'][self::OPTION] += ['retries' => 2, 'retry_at' => 1_790_000_900, 'failed' => 503, 'error' => ''];
		$http = $inventory->status();
		
		$inventory->hasCurl = false;
		$GLOBALS['wp']['options'][self::OPTION] = ['hash' => '', 'ts' => 0, 'software' => '', 'retries' => 3,
			'retry_at' => 1_790_000_900, 'failed' => 0, 'error' => 'User has blocked requests through HTTP.'];
		$neither = $inventory->status();
		$GLOBALS['wp']['options'][self::OPTION]['retries'] = 1;
		$once = $inventory->status();
		$next = wp_date('Y-m-d H:i', 1_790_000_900);
		
		return str_starts_with($off, 'off — ') && str_starts_with($constant, 'not sent from here — ')
			&& $fresh === 'not sent yet — it goes at the end of the next page request.'
			&& $answered === 'last answered by codesafe ' . wp_date('Y-m-d H:i', 1_790_000_000)
				. '; sent again when the installed software changes, and at least once a day.'
			&& $http === 'WARNING: codesafe has not answered the list since ' . wp_date('Y-m-d H:i', 1_790_000_000)
				. ' — 2 tries in a row, the last one: codesafe answered HTTP 503. The first request after ' . $next . ' tries again.'
			&& $neither === 'WARNING: codesafe has not answered the list yet — 3 tries in a row, the last one: User has blocked requests through HTTP.'
				. ' The first request after ' . $next . ' tries again. This server\'s PHP has no curl, so WordPress\' own HTTP API sends the list.'
			&& str_starts_with($once, 'WARNING: codesafe has not answered the list yet — 1 try, the last one: ');
	}
	
	/**
	 * RULE: a switch-on marks the inventory again AFTER the send cleared the
	 * flag, so the next request tells codesafe it took; a change hook keeps a
	 * version a nudge left in the flag. Falsify: clear the flag after apply()
	 * — the confirmation waits a day.
	 */
	public function aSwitchOnIsReportedByTheNextInventory(): bool
	{
		$inventory = $this->inventory();
		$GLOBALS['wp']['options'][self::DIRTY] = 1;
		$inventory->answer = '{"accepted":1,"auto_update_items":[{"type":"plugin","slug":"akismet","reason":"requested"}]}';
		$inventory->maybeSend();
		$again = ($GLOBALS['wp']['options'][self::DIRTY] ?? null) === 1;
		
		$GLOBALS['wp']['options'][self::DIRTY] = 'v7';
		$inventory->markDirty();
		
		return $again && $GLOBALS['wp']['options'][self::DIRTY] === 'v7';
	}
	
	/**
	 * RULE: the auto-update choices — added or updated, the site's or the
	 * network's — and a stored update check mark the inventory. Falsify: drop
	 * the add_ hooks — a site's first auto-update toggle never reaches codesafe.
	 */
	public function theAutoUpdateChoicesAndTheUpdateCheckMarkTheInventory(): bool
	{
		$hooks = (array)(new ReflectionClassConstant(PluginInventory::class, 'CHANGE_HOOKS'))->getValue();
		$wanted = [
			'add_option_auto_update_plugins', 'update_option_auto_update_plugins',
			'add_option_auto_update_themes', 'update_option_auto_update_themes',
			'add_site_option_auto_update_plugins', 'update_site_option_auto_update_plugins',
			'add_site_option_auto_update_themes', 'update_site_option_auto_update_themes',
			'set_site_transient_update_plugins', 'set_site_transient_update_themes', 'set_site_transient_update_core',
			'upgrader_process_complete', 'activated_plugin',
		];
		
		return array_diff($wanted, $hooks) === [] && in_array('switch_theme', $hooks, true);
	}
	
	/**
	 * RULE: the typed list may name core — `core|wordpress`, no other slug —
	 * and the switch-on is the site's call made by CoreUpdate: under
	 * WP_AUTO_UPDATE_CORE false the flag is kept and the audit line says the
	 * constant was overridden, minor releases only; the inventory goes again.
	 * Falsify: drop the core entry in wanted() — an operator's pick for core
	 * never reaches the site.
	 */
	public function theAnswerNamesCoreAndTheSwitchOnSaysSo(): bool
	{
		$wanted = PluginInventory::wanted(['auto_update_items' => [
			['type' => 'core', 'slug' => 'wordpress', 'reason' => 'requested'],
			['type' => 'core', 'slug' => 'drupal', 'reason' => 'requested'],
			['type' => 'core', 'slug' => 'wordpress', 'reason' => 'because'],
		]]);
		$GLOBALS['wp']['options']['auto_update_core_minor'] = 'disabled';
		$inventory = $this->inventory();
		$inventory->testCore = new TestCoreUpdate(new Config);
		$inventory->testCore->constantValue = false;
		$inventory->applyAnswer('{"accepted":1,"auto_update_items":[{"type":"core","slug":"wordpress","reason":"requested"}]}');
		$overridden = $inventory->sender->said;
		$flag = $GLOBALS['wp']['options']['ovos_codesafe_core_auto_update'] ?? [];
		$dirty = $GLOBALS['wp']['options'][self::DIRTY] ?? null;
		
		$GLOBALS['wp']['options']['auto_update_core_minor'] = 'disabled';
		unset($GLOBALS['wp']['options']['ovos_codesafe_core_auto_update']);
		$plain = $this->inventory();
		$plain->applyAnswer('{"accepted":1,"auto_update_items":[{"type":"core","slug":"wordpress","reason":"probed"}]}');
		
		return $wanted === ['core|wordpress' => 'requested']
			&& array_column($overridden, 1) === ['auto-update enabled for WordPress core, minor releases (requested by an operator in codesafe)'
				. ' — WP_AUTO_UPDATE_CORE is false on this site, overridden for minor releases only']
			&& $overridden[0][2] === ['action' => 'auto_update_enabled', 'type' => 'core', 'reason' => 'requested', 'override' => true]
			&& $overridden[0][3] === Sender::withoutRequest()
			&& ($flag['reason'] ?? null) === 'requested'
			&& $dirty === 1
			&& array_column($plain->sender->said, 1) === ['auto-update enabled for WordPress core, minor releases (vulnerable and probed, per codesafe)']
			&& $plain->sender->said[0][2]['override'] === false
			&& isset($GLOBALS['wp']['options']['ovos_codesafe_core_auto_update']) === false
			&& $GLOBALS['wp']['options']['auto_update_core_minor'] === 'enabled';
	}
	
	/**
	 * RULE: an operator's TURN OFF (`auto_update_off`) takes exactly the named
	 * plugin and theme out of WordPress's lists — every other entry stays —
	 * reports each as a privileged_action and marks the inventory so the next
	 * request confirms; an entry off the rules (a mu-plugin, another core, a
	 * slug off its shape) is dropped, and an item that is not on changes
	 * nothing. Falsify: write the list back without the site's other entries —
	 * the admin's own choices go with the named one.
	 */
	public function turnOffTakesOutTheNamedItemAlone(): bool
	{
		$GLOBALS['wp']['options']['auto_update_plugins'] = ['some/other.php', self::CF7, self::AKISMET];
		$GLOBALS['wp']['options']['auto_update_themes'] = ['twentytwentyfour', 'astra'];
		// codesafe switched these two on: its own to take back
		$GLOBALS['wp']['options'][PluginInventory::OURS] = ['plugin' => [self::CF7], 'theme' => ['twentytwentyfour']];
		$unwanted = PluginInventory::unwanted(['auto_update_off' => [
			['type' => 'plugin', 'slug' => 'contact-form-7'],
			['type' => 'theme', 'slug' => 'twentytwentyfour'],
			['type' => 'core', 'slug' => 'wordpress'],
			['type' => 'mu-plugin', 'slug' => 'ovos-codesafe-shield'],
			['type' => 'core', 'slug' => 'drupal'],
			['type' => 'plugin', 'slug' => 'Not A Slug'],
		]]);
		$inventory = $this->inventory();
		$inventory->applyAnswer((string)json_encode(['accepted' => 1, 'auto_update_off' => [
			['type' => 'plugin', 'slug' => 'contact-form-7'],
			['type' => 'theme', 'slug' => 'twentytwentyfour'],
			['type' => 'plugin', 'slug' => 'hello'],
			['type' => 'mu-plugin', 'slug' => 'ovos-codesafe-shield'],
		]]));
		
		return $unwanted === ['plugin|contact-form-7' => true, 'theme|twentytwentyfour' => true, 'core|wordpress' => true]
			&& $GLOBALS['wp']['options']['auto_update_plugins'] === ['some/other.php', self::AKISMET]
			&& $GLOBALS['wp']['options']['auto_update_themes'] === ['astra']
			&& array_column($inventory->sender->said, 1) === [
				'auto-update disabled for contact-form-7 (switched off by an operator in codesafe)',
				'auto-update disabled for theme twentytwentyfour (switched off by an operator in codesafe)',
			]
			&& $inventory->sender->said[0][0] === 'privileged_action'
			&& $inventory->sender->said[1][2] === ['action' => 'auto_update_disabled', 'type' => 'theme']
			&& array_column($inventory->sender->said, 3) === [Sender::withoutRequest(), Sender::withoutRequest()]
			&& ($GLOBALS['wp']['options'][self::DIRTY] ?? null) === 1
			&& $inventory->sender->flushed === 1;
	}
	
	/**
	 * RULE: codesafe takes back only what codesafe switched on: a switch-on
	 * is remembered, and a TURN OFF of an entry the site's owner put on the
	 * list changes nothing and says nothing, while one codesafe put there
	 * leaves it and the record. Falsify: take any named entry out — a
	 * codesafe, or whoever holds it, switches off the automatic update an
	 * owner set for a vulnerable plugin and keeps it exploitable.
	 */
	public function turnOffTakesBackOnlyCodesafesOwnSwitchOn(): bool
	{
		$GLOBALS['wp']['options']['auto_update_plugins'] = [self::AKISMET];
		$on = $this->inventory();
		$on->applyAnswer('{"accepted":1,"auto_update_items":[{"type":"plugin","slug":"contact-form-7","reason":"requested"}]}');
		$recorded = $GLOBALS['wp']['options'][PluginInventory::OURS] ?? null;
		$off = $this->inventory();
		$off->applyAnswer('{"accepted":1,"auto_update_off":[{"type":"plugin","slug":"contact-form-7"},{"type":"plugin","slug":"akismet"}]}');
		
		return $recorded === ['plugin' => [self::CF7]]
			&& $GLOBALS['wp']['options']['auto_update_plugins'] === [self::AKISMET]
			&& array_column($off->sender->said, 1) === ['auto-update disabled for contact-form-7 (switched off by an operator in codesafe)']
			&& ($GLOBALS['wp']['options'][PluginInventory::OURS] ?? null) === ['plugin' => []];
	}
	
	/**
	 * RULE: TURN OFF for core withdraws codesafe's kept switch-on and nothing
	 * else — WordPress's own minor switch keeps its value; with nothing kept
	 * there is nothing to withdraw or say. Falsify: also write
	 * auto_update_core_minor `disabled` — codesafe would switch off
	 * WordPress's own security releases.
	 */
	public function coreOffWithdrawsTheOverrideAndNothingElse(): bool
	{
		$GLOBALS['wp']['options']['auto_update_core_minor'] = 'enabled';
		$GLOBALS['wp']['options'][CoreUpdate::OPTION] = ['at' => 1_790_000_000, 'reason' => 'requested'];
		$inventory = $this->inventory();
		$inventory->applyAnswer('{"accepted":1,"auto_update_off":[{"type":"core","slug":"wordpress"}]}');
		$said = $inventory->sender->said;
		$again = $this->inventory();
		$again->applyAnswer('{"accepted":1,"auto_update_off":[{"type":"core","slug":"wordpress"}]}');
		
		return isset($GLOBALS['wp']['options'][CoreUpdate::OPTION]) === false
			&& $GLOBALS['wp']['options']['auto_update_core_minor'] === 'enabled'
			&& array_column($said, 1) === ['auto-update disabled for WordPress core, minor releases — codesafe\'s override withdrawn']
			&& $said[0][2] === ['action' => 'auto_update_disabled', 'type' => 'core']
			&& $said[0][3] === Sender::withoutRequest()
			&& $again->sender->said === [];
	}
	
	/**
	 * RULE: an item codesafe names in both lists ends off — never switched on
	 * only to be switched off in the same answer — whether it was on before or
	 * not; the rest of the answer applies. Falsify: drop the exclusion —
	 * Contact Form 7 is switched on and off again, two audit lines for nothing.
	 */
	public function anItemNamedOnAndOffEndsOff(): bool
	{
		$both = '{"accepted":1,"auto_update_items":[{"type":"plugin","slug":"contact-form-7","reason":"requested"},'
			. '{"type":"plugin","slug":"hello","reason":"requested"}],'
			. '"auto_update_off":[{"type":"plugin","slug":"contact-form-7"}]}';
		$GLOBALS['wp']['options']['auto_update_plugins'] = [];
		$wasOff = $this->inventory();
		$wasOff->applyAnswer($both);
		$fromOff = $GLOBALS['wp']['options']['auto_update_plugins'];
		$GLOBALS['wp']['options']['auto_update_plugins'] = [self::CF7];
		$GLOBALS['wp']['options'][PluginInventory::OURS] = ['plugin' => [self::CF7]];
		$wasOn = $this->inventory();
		$wasOn->applyAnswer($both);
		
		return $fromOff === [self::HELLO]
			&& array_column($wasOff->sender->said, 1) === ['auto-update enabled for hello (requested by an operator in codesafe)']
			&& $GLOBALS['wp']['options']['auto_update_plugins'] === [self::HELLO]
			&& array_column($wasOn->sender->said, 1) === [
				'auto-update enabled for hello (requested by an operator in codesafe)',
				'auto-update disabled for contact-form-7 (switched off by an operator in codesafe)',
			];
	}
	
	/**
	 * RULE: with the site's box unticked codesafe switches nothing on and
	 * nothing off — core's kept switch-on stays too — and says nothing.
	 * Falsify: drop the box's check — Contact Form 7 leaves the list and core's
	 * switch-on goes.
	 */
	public function withTheBoxOffNeitherOnNorOffApplies(): bool
	{
		$GLOBALS['wp']['options']['auto_update_plugins'] = [self::CF7];
		$GLOBALS['wp']['options'][CoreUpdate::OPTION] = ['at' => 1_790_000_000, 'reason' => 'requested'];
		$inventory = $this->inventory(['auto_update_vulnerable' => false]);
		$inventory->applyAnswer('{"accepted":1,"auto_update_items":[{"type":"plugin","slug":"hello","reason":"requested"}],'
			. '"auto_update_off":[{"type":"plugin","slug":"contact-form-7"},{"type":"core","slug":"wordpress"}]}');
		
		return $GLOBALS['wp']['options']['auto_update_plugins'] === [self::CF7]
			&& isset($GLOBALS['wp']['options'][CoreUpdate::OPTION])
			&& $inventory->sender->said === []
			&& isset($GLOBALS['wp']['options'][self::DIRTY]) === false;
	}
	
	/**
	 * RULE: `source` says where an item's updates come from — wordpress.org
	 * when the check's entry says so (its id, url or package), else the host
	 * of the Update URI header, else the entry's own server; nothing when
	 * nothing says, or the header is `false`; a host off the shape is no host.
	 * Falsify: read the header before the entry — a wordpress.org plugin with
	 * a stray header reads as commercial.
	 */
	public function theSourceIsWhereUpdatesComeFrom(): bool
	{
		return PluginInventory::source((object)['id' => 'w.org/plugins/akismet'], 'https://vendor.example/x') === 'wordpress.org'
			&& PluginInventory::source(['url' => 'https://wordpress.org/themes/astra/'], '') === 'wordpress.org'
			&& PluginInventory::source((object)['package' => 'https://downloads.wordpress.org/plugin/x.zip'], '') === 'wordpress.org'
			&& PluginInventory::source(null, 'https://Updates.Vendor.example/check') === 'updates.vendor.example'
			&& PluginInventory::source(null, 'vendor.example/plugin') === 'vendor.example'
			&& PluginInventory::source((object)['package' => 'https://dl.vendor.io/get?key=1'], '') === 'dl.vendor.io'
			&& PluginInventory::source(null, 'false') === ''
			&& PluginInventory::source(null, '') === ''
			&& PluginInventory::source(null, 'https://exa mple/x') === '';
	}
	
	/**
	 * RULE: the report carries `source` per plugin and theme, and `package`
	 * false only for an update offered without a download — WordPress cannot
	 * install that by itself (commonly a licence not active); never for an
	 * item the check found current, never for a mu-plugin. Falsify: send
	 * `package` false for every missing package — a current plugin reads as
	 * locked behind a licence.
	 */
	public function theReportSaysWhereUpdatesComeFromAndWhatCannotInstall(): bool
	{
		$this->updateData();
		$GLOBALS['wp']['site_transients']['update_plugins']->response['pro/pro.php'] = (object)['slug' => 'pro', 'plugin' => 'pro/pro.php',
			'new_version' => '3.1', 'url' => 'https://pro.example/', 'package' => ''];
		$GLOBALS['wp']['site_transients']['update_plugins']->no_update['quiet/quiet.php'] = (object)['slug' => 'quiet', 'plugin' => 'quiet/quiet.php',
			'new_version' => '1.0', 'package' => ''];
		$inventory = $this->inventory();
		$inventory->installed = [
			self::CF7 => ['Name' => 'Contact Form 7', 'Version' => '5.7'],
			'pro/pro.php' => ['Name' => 'Pro', 'Version' => '3.0', 'UpdateURI' => 'https://updates.pro.example/'],
			'quiet/quiet.php' => ['Name' => 'Quiet', 'Version' => '1.0', 'UpdateURI' => 'https://quiet.example/'],
			'mine/mine.php' => ['Name' => 'Mine', 'Version' => '0.1', 'UpdateURI' => 'false'],
		];
		$items = $this->items($inventory->gather());
		
		return ($items['plugin|contact-form-7']['source'] ?? null) === 'wordpress.org'
			&& isset($items['plugin|contact-form-7']['package']) === false
			&& ($items['plugin|pro']['source'] ?? null) === 'updates.pro.example'
			&& ($items['plugin|pro']['package'] ?? null) === false
			&& ($items['plugin|quiet']['source'] ?? null) === 'quiet.example'
			&& isset($items['plugin|quiet']['package']) === false
			&& isset($items['plugin|mine']['source']) === false
			&& ($items['theme|twentytwentyfour']['source'] ?? null) === 'wordpress.org'
			&& isset($items['mu-plugin|ovos-codesafe-shield']['source']) === false;
	}
	
	/**
	 * RULE: the report names the environment the site reports under — the
	 * setting, else WordPress's own environment type — so codesafe keeps a
	 * developer's copy on the production key apart from production. Falsify:
	 * leave it out — every copy's inventory replaces production's.
	 */
	public function theReportNamesItsEnvironment(): bool
	{
		$production = $this->inventory()->gather();
		$staging = $this->inventory(['environment' => 'staging'])->gather();
		
		return ($production['environment'] ?? null) === 'production'
			&& ($staging['environment'] ?? null) === 'staging';
	}
	
	/** WordPress's last update check, as it stores plugins (objects) and themes (arrays) */
	protected function updateData(): void
	{
		$GLOBALS['wp']['site_transients']['update_plugins'] = (object)[
			'last_checked' => 1_790_000_000,
			'checked' => [self::CF7 => '5.7', self::AKISMET => '5.3', self::HELLO => '1.7.2'],
			'response' => [self::CF7 => (object)['id' => 'w.org/plugins/contact-form-7', 'slug' => 'contact-form-7', 'plugin' => self::CF7,
				'new_version' => '5.9.8', 'package' => 'https://downloads.wordpress.org/plugin/contact-form-7.5.9.8.zip']],
			'no_update' => [self::AKISMET => (object)['id' => 'w.org/plugins/akismet', 'slug' => 'akismet', 'plugin' => self::AKISMET, 'new_version' => '5.3']],
		];
		$GLOBALS['wp']['site_transients']['update_themes'] = (object)[
			'last_checked' => 1_790_000_100,
			'response' => ['twentytwentyfour' => ['theme' => 'twentytwentyfour', 'new_version' => '1.3',
				'url' => 'https://wordpress.org/themes/twentytwentyfour/', 'package' => 'https://downloads.wordpress.org/theme/twentytwentyfour.1.3.zip']],
			'no_update' => ['astra' => ['theme' => 'astra', 'new_version' => '4.6', 'url' => 'https://wordpress.org/themes/astra/']],
		];
	}
	
	/**
	 * `core_latest` of a gather over a core check holding these offers — the
	 * installed core is the shim's 6.8 — null when the report leaves it out
	 *
	 * @param list<object> $offers
	 */
	protected function coreLatest(
		array $offers,
	): ?string
	{
		$GLOBALS['wp']['site_transients']['update_core'] = (object)['updates' => $offers, 'version_checked' => '6.8', 'last_checked' => 1_790_000_000];
		
		return $this->inventory()->gather()['updates']['core_latest'] ?? null;
	}
	
	/**
	 * A site on disk: Akismet and Contact Form 7 in folders (Akismet with a
	 * readme beside its main file), Hello Dolly as one file and the Astra
	 * theme, every entry dated two hours back — the folders by type
	 *
	 * @return array<string, string>
	 */
	protected function site(): array
	{
		$this->tree = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-inventory-' . uniqid();
		$files = ['plugins/' . self::AKISMET, 'plugins/akismet/readme.txt', 'plugins/' . self::CF7, 'plugins/' . self::HELLO,
			'themes/astra/style.css'];
		foreach($files as $file)
		{
			$path = $this->tree . '/' . $file;
			if(is_dir(dirname($path)) === false)
			{
				mkdir(dirname($path), 0700, true);
			}
			file_put_contents($path, '<?php');
		}
		
		// the files first: a folder's time is set after what is written into it
		$base = time() - 7200;
		foreach([...$files, 'plugins/akismet', 'plugins/contact-form-7', 'themes/astra'] as $entry)
		{
			touch($this->tree . '/' . $entry, $base);
		}
		
		return ['plugin' => $this->tree . '/plugins', 'theme' => $this->tree . '/themes'];
	}
	
	/** a file, or a folder with everything in it */
	protected function remove(
		string $path,
	): void
	{
		if(is_dir($path) === false)
		{
			unlink($path);
			
			return;
		}
		foreach(scandir($path) ?: [] as $name)
		{
			if($name !== '.' && $name !== '..')
			{
				$this->remove($path . '/' . $name);
			}
		}
		rmdir($path);
	}
	
	/**
	 * The report's items by type|slug
	 *
	 * @return array<string, array<string, mixed>>
	 */
	protected function items(
		array $report,
	): array
	{
		$items = [];
		foreach($report['items'] as $item)
		{
			$items[$item['type'] . '|' . $item['slug']] = $item;
		}
		
		return $items;
	}
	
	/**
	 * An inventory over a fixed site — Contact Form 7 and Akismet in
	 * directories, Hello Dolly as one file, a mu-plugin, two themes with Astra
	 * active — connected, whose send() answers what the test set, beside a
	 * Sender that keeps the audit lines
	 */
	protected function inventory(
		array $settings = [],
	): PluginInventory
	{
		$GLOBALS['wp']['options'][Config::OPTION] = $settings + ['enabled' => true, 'url' => 'https://codesafe.invalid',
			'api_key' => str_repeat('a', 64)];
		$sender = new class extends Sender
		{
			/** @var list<array{0: string, 1: string, 2: array, 3: array}> */
			public array $said = [];
			
			public int $flushed = 0;
			
			public function __construct()
			{
			}
			
			public function reportRefusal(
				string $kind,
				string $message = '',
				array $extra = [],
				array $context = [],
				?int $priority = null,
			): void
			{
				$this->said[] = [$kind, $message, $extra, $context];
			}
			
			public function flush(): void
			{
				$this->flushed++;
			}
		};
		
		return new class(new Config, $sender) extends PluginInventory
		{
			/** what send() answers: the body, and its status (0 = nothing came back) */
			public string $answer = '';
			
			/** the installed plugins when a test sets them, file => headers */
			public ?array $installed = null;
			
			/** core's automatic updates under a WP_AUTO_UPDATE_CORE the test sets */
			public ?TestCoreUpdate $testCore = null;
			
			public int $status = 202;
			
			/** what the transport said when nothing came back */
			public string $error = '';
			
			/** send() goes out through the plugin's own transport, WordPress's HTTP API being the shim's */
			public bool $wire = false;
			
			/** whether this server has curl, null for the real answer */
			public ?bool $hasCurl = null;
			
			/** the folders the watch looks into, by type */
			public array $folders = [];
			
			/** the send kills its request: send() throws */
			public bool $dies = false;
			
			/** what another request does while this one looks at the folders: run once, at the look */
			public ?Closure $meanwhile = null;
			
			/** @var list<array> what was sent */
			public array $sent = [];
			
			/** whether PHP can let this request's visitor go */
			public bool $canRelease = true;
			
			/** the visitor releases asked for so far */
			public int $releases = 0;
			
			/** @var list<int> at each look at the folders, the releases asked for before it */
			public array $looks = [];
			
			public function __construct(
				Config $config,
				public ?Sender $sender = null,
			)
			{
				parent::__construct($config, $sender);
			}
			
			public function applyAnswer(
				string $body,
			): void
			{
				$this->apply($body);
			}
			
			protected function core(): CoreUpdate
			{
				return $this->testCore ?? parent::core();
			}
			
			protected function plugins(): array
			{
				return $this->installed ?? [
					'contact-form-7/wp-contact-form-7.php' => ['Name' => 'Contact Form 7', 'Version' => '5.7'],
					'akismet/akismet.php' => ['Name' => 'Akismet', 'Version' => '5.3'],
					'hello.php' => ['Name' => 'Hello Dolly', 'Version' => '1.7.2'],
				];
			}
			
			protected function muPlugins(): array
			{
				return ['ovos-codesafe-shield.php' => ['Name' => 'ovos codesafe Shield', 'Version' => '1.0.0']];
			}
			
			protected function themes(): array
			{
				return [
					'twentytwentyfour' => ['Name' => 'Twenty Twenty-Four', 'Version' => '1.2'],
					'astra' => ['Name' => 'Astra', 'Version' => '4.6'],
				];
			}
			
			protected function currentTheme(): string
			{
				return 'astra';
			}
			
			protected function curl(): bool
			{
				return $this->hasCurl ?? parent::curl();
			}
			
			protected function releasable(): bool
			{
				return $this->canRelease;
			}
			
			protected function release(): void
			{
				$this->releases++;
				parent::release();
			}
			
			protected function watch(
				array $state,
				int $now,
			): array
			{
				$this->looks[] = $this->releases;
				
				return parent::watch($state, $now);
			}
			
			protected function roots(): array
			{
				$meanwhile = $this->meanwhile;
				$this->meanwhile = null;
				if($meanwhile !== null)
				{
					$meanwhile();
				}
				
				return $this->folders;
			}
			
			protected function send(
				array $payload,
			): array
			{
				$this->sent[] = $payload;
				if($this->dies)
				{
					throw new Error('the request died mid-send');
				}
				if($this->wire)
				{
					return parent::send($payload);
				}
				
				return ['status' => $this->status, 'body' => $this->answer, 'error' => $this->error];
			}
		};
	}
}

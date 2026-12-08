<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Sender;
use Ovos\Codesafe\Shield\Adapter;
use Ovos\Codesafe\Shield\Facts;
use Ovos\Codesafe\Shield\Kernel;
use Ovos\Codesafe\Shield\Prepend;
use Ovos\Codesafe\Shield\Ruleset;
use Ovos\Test;
use Ovos\Test\Exception\SkipException;
use Ovos\Test\Internal;

use function apcu_enabled;
use function count;
use function file_get_contents;
use function file_put_contents;
use function function_exists;
use function implode;
use function is_dir;
use function is_file;
use function json_encode;
use function mkdir;
use function rmdir;
use function scandir;
use function sprintf;
use function str_contains;
use function str_repeat;
use function str_replace;
use function strtoupper;
use function sys_get_temp_dir;
use function time;
use function uniqid;
use function unlink;
use function var_export;
use function wp_shim_reset;

use const DIRECTORY_SEPARATOR;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';
// the kernel file holds Ruleset and Store beside Kernel, so no class-per-file
// autoloader finds them: the layer's own require brings it
require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Prepend.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'Shield' . DIRECTORY_SEPARATOR . 'Adapter.php';

/**
 * The sealed store across the plugin's two layers: the adapter pulls the
 * ruleset with the project key and its kernel seals the record under
 * Kernel::sealKey() of that key; the prepend layer, which holds no API key,
 * reads the record with the seal key the adapter writes into the consent and
 * with the same platform modules. A record nobody sealed under that key is
 * judged by neither layer, and the settings page never calls it live.
 *
 * The adapter's store is APCu here (no WP_CONTENT_DIR in the test process),
 * under a prefix of its own per test, the home URL's hash; the layer reads
 * the same entry through the prefix the consent carries.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class ShieldSeal extends Test
{
	/** project keys in codesafe's shape, 64 hex like a seal key: the consent file holds the seal key, never one of these */
	protected const string KEY = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
	
	protected const string OTHER_KEY = '0f9e8d7c6b5a49382716f5e4d3c2b1a00f9e8d7c6b5a49382716f5e4d3c2b1a0';
	
	protected const string BOT = 'zz-seal-bot/1.0';
	
	protected const array RULE = ['id' => 7, 'origin' => 'manual', 'finding' => '', 'cve' => '', 'field' => 'ua', 'op' => 'contains',
		'value' => 'zz-seal-bot', 'ci' => true, 'mode' => 'block', 'expires_at' => null];
	
	protected string $dir;
	
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		$this->dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-seal-' . uniqid();
		mkdir($this->dir, 0700, true);
		// the adapter's APCu prefix is the home URL's hash: one of its own per test
		$GLOBALS['wp']['options']['home'] = 'https://seal-' . uniqid() . '.invalid';
		$this->connect(self::KEY);
	}
	
	#[Internal]
	public function finalize(): void
	{
		wp_shim_reset();
		if(is_dir($this->dir) === false)
		{
			return;
		}
		foreach(scandir($this->dir) ?: [] as $name)
		{
			if($name !== '.' && $name !== '..')
			{
				unlink($this->dir . DIRECTORY_SEPARATOR . $name);
			}
		}
		rmdir($this->dir);
	}
	
	/**
	 * RULE: the prepend layer judges the ruleset the adapter's own kernel
	 * pulled: the record is sealed under Kernel::sealKey() of the project key,
	 * the consent the adapter writes carries that seal key, and the layer
	 * reads with the adapter's platform modules. Falsify: build the layer's
	 * kernel without the consent's seal key — it reads no store and the
	 * exploit reaches WordPress; build it with other modules, or leave the
	 * seal out of the consent — the adapter's record is refused the same way.
	 */
	public function theLayerJudgesTheRecordTheAdapterSealed(): bool
	{
		$adapter = $this->adapter();
		$this->door([self::RULE]);
		$pulled = $adapter->kernel()->pull($adapter->consent());
		Prepend::writeConsent($this->dir, Adapter::consentOf(new Config()));
		$judged = Prepend::judge($this->dir, $this->bot());
		
		return $pulled === Kernel::PULL_FRESH
			&& ($judged['verdict'] ?? null)?->isBlock() === true && $judged['verdict']->rule['id'] === 7;
	}
	
	/**
	 * RULE: a record not sealed under the project key — planted without a
	 * seal, or sealed under another key — is judged by neither layer, while
	 * the same rules sealed under the key are judged by both. Falsify: read
	 * the record without the seal check — the planted rules decide in both
	 * layers; build the layer's kernel without the seal key — the sealed
	 * rules are not judged before WordPress.
	 */
	public function aRecordNotSealedUnderTheKeyIsJudgedByNeitherLayer(): bool
	{
		Prepend::writeConsent($this->dir, Adapter::consentOf(new Config()));
		$ruleset = $this->ruleset([self::RULE]);
		$unsealed = $ruleset->toRecord(Kernel::sealKey(self::KEY));
		unset($unsealed['seal']);
		$judged = [];
		foreach([$unsealed, $ruleset->toRecord(Kernel::sealKey(self::OTHER_KEY)), $ruleset->toRecord(Kernel::sealKey(self::KEY))] as $record)
		{
			$this->adapter()->kernel()->store()->write($record);
			$judged[] = [Prepend::judge($this->dir, $this->bot()) !== null, $this->adapterBlocks()];
		}
		
		return $judged === [[false, false], [false, false], [true, true]];
	}
	
	/**
	 * RULE: the consent carries Kernel::sealKey() of the project key and never
	 * the key: rewritten when the key changes (a settings save, a Connect, a
	 * constant: syncPrepend() compares on every request), left alone while it
	 * does not, '' while the site is not connected, and kept by the REST
	 * prefix's own write at init. Falsify: write the API key — it lies in a
	 * file under wp-content; leave the seal out of the comparison — a new key
	 * never reaches the layer, which then refuses every record the adapter
	 * seals under it.
	 */
	public function aKeyChangeRewritesTheSealInTheConsent(): bool
	{
		$path = $this->dir . DIRECTORY_SEPARATOR . Prepend::CONSENT;
		$first = Prepend::writeConsent($this->dir, Adapter::consentOf(new Config()));
		$sealed = Prepend::consent($this->dir)['seal'] ?? null;
		$files = (string)file_get_contents($path);
		$same = Prepend::writeConsent($this->dir, Adapter::consentOf(new Config()));
		$this->connect(self::OTHER_KEY);
		$changed = Prepend::writeConsent($this->dir, Adapter::consentOf(new Config()));
		$files .= (string)file_get_contents($path);
		$prefixed = Prepend::writeRestPrefix($this->dir, 'api');
		$resealed = Prepend::consent($this->dir)['seal'] ?? null;
		$this->connect('');
		$cleared = Prepend::writeConsent($this->dir, Adapter::consentOf(new Config()));
		
		return $first && $sealed === Kernel::sealKey(self::KEY)
			&& $same === false
			&& $changed && $prefixed && $resealed === Kernel::sealKey(self::OTHER_KEY)
			&& $cleared && (Prepend::consent($this->dir)['seal'] ?? null) === ''
			&& str_contains($files, self::KEY) === false && str_contains($files, self::OTHER_KEY) === false;
	}
	
	/**
	 * RULE: a consent the previous version wrote has no seal: it reads as ''
	 * (as does a seal off its shape), and the layer judges nothing and does not
	 * fail, whether it reads the file or is handed the old consent; once the
	 * adapter rewrote the consent, the layer judges. Falsify: read the seal
	 * without its default — the old file fails the layer; take any string — a
	 * hand-edited value reaches the kernel.
	 */
	public function anOldConsentWithoutASealJudgesNothingAndDoesNotFail(): bool
	{
		$adapter = $this->adapter();
		$this->door([self::RULE]);
		$adapter->kernel()->pull($adapter->consent());
		$current = Adapter::consentOf(new Config());
		$old = $current + ['rules' => 'shield-abababababababababababab.json', 'rest_prefix' => 'wp-json'];
		unset($old['seal']);
		$path = $this->dir . DIRECTORY_SEPARATOR . Prepend::CONSENT;
		Prepend::write($path, $old + ['written_at' => time()]);
		$read = Prepend::consent($this->dir);
		$judged = Prepend::judge($this->dir, $this->bot());
		$handed = Prepend::judge($this->dir, $this->bot(), consent: $old);
		$shapes = [];
		foreach([123, 'abc', strtoupper(Kernel::sealKey(self::KEY)), Kernel::sealKey(self::KEY) . '0', ['x']] as $seal)
		{
			Prepend::write($path, ['seal' => $seal] + $old);
			$shapes[] = Prepend::consent($this->dir)['seal'] ?? null;
		}
		$rewritten = Prepend::writeConsent($this->dir, $current);
		$after = Prepend::judge($this->dir, $this->bot());
		
		return ($read['seal'] ?? null) === '' && $judged === null && $handed === null
			&& $shapes === ['', '', '', '', '']
			&& $rewritten === true && ($after['verdict'] ?? null)?->isBlock() === true;
	}
	
	/**
	 * RULE: the settings page's Shield line reads the store as the kernel
	 * judges by it: a record not sealed under the site's key, and the
	 * stand-in the pull writes in its place while the door does not answer,
	 * are no live rules; the record sealed under the key is. Falsify: count
	 * the raw record's rules — a planted ruleset shows as live while nothing
	 * judges by it, an empty one as "0 rules live".
	 */
	public function statusNeverCallsARecordNotSealedUnderTheKeyLive(): bool
	{
		$ruleset = $this->ruleset([self::RULE, ['id' => 8, 'value' => 'zz-other-bot', 'mode' => 'observe'] + self::RULE]);
		$store = $this->adapter()->kernel()->store();
		$store->write($ruleset->toRecord(Kernel::sealKey(self::OTHER_KEY)));
		$planted = $this->adapter()->status();
		$GLOBALS['wp']['get_status'] = 503;
		$adapter = $this->adapter();
		$pulled = $adapter->kernel()->pull($adapter->consent());
		$standIn = $this->adapter()->status();
		$store->write($ruleset->toRecord(Kernel::sealKey(self::KEY)));
		$sealed = $this->adapter()->status();
		
		return str_contains($planted, 'live') === false && str_contains($planted, 'not sealed under this site')
			&& $pulled === Kernel::PULL_FAILED && str_contains($standIn, 'live') === false && str_contains($standIn, 'not sealed under this site')
			&& str_contains($sealed, '2 rules live, 1 of them set to BLOCK');
	}
	
	/**
	 * RULE: a consent file the plugin could not rewrite (root-owned, a
	 * read-only filesystem) is said on the settings page's Shield line: one
	 * still sealed for the key before a rotation — the early layers read no
	 * rules — and one whose switches lag behind the page's; a current one
	 * adds nothing. Falsify: read status() off the store alone — the line
	 * says the rules are live while the layers before WordPress judge by no
	 * rules, or by a blocking box the owner unticked.
	 */
	public function aConsentThePluginCouldNotRewriteIsSaidOnTheShieldLine(): bool
	{
		$store = $this->adapter()->kernel()->store();
		$store->write($this->ruleset([self::RULE])->toRecord(Kernel::sealKey(self::KEY)));
		$current = Adapter::consentOf(new Config());
		Prepend::writeConsent($this->dir, $current);
		$fresh = $this->adapter()->status($this->dir);
		// the key rotated: the store is sealed again under the new key, the consent file stays as it was
		$this->connect(self::OTHER_KEY);
		$store->write($this->ruleset([self::RULE])->toRecord(Kernel::sealKey(self::OTHER_KEY)));
		$rotated = $this->adapter()->status($this->dir);
		// the key is current, the blocking box is not
		Prepend::writeConsent($this->dir, ['enforce' => false] + Adapter::consentOf(new Config()));
		$lagging = $this->adapter()->status($this->dir);
		
		return str_contains($fresh, '1 rule live') && str_contains($fresh, 'WARNING') === false
			&& str_contains($rotated, '1 rule live') && str_contains($rotated, 'WARNING')
			&& str_contains($rotated, 'cannot read the rules') && str_contains($rotated, $this->dir)
			&& str_contains($lagging, 'WARNING') && str_contains($lagging, 'cannot read the rules') === false
			&& str_contains($lagging, $this->dir);
	}
	
	/**
	 * RULE: where the Shield is switched off on the site and the consent
	 * file still says it is on — the plugin could not rewrite it — the
	 * settings page's Shield line says which layer before the plugins still
	 * judges, and names the file: the stub PHP prepends, which knows the
	 * file alone, under every switch; the must-use file under every switch
	 * but the kill constant, which it reads itself. Nothing where no such
	 * layer runs, or the file says off. Falsify: say "nothing is matched"
	 * and no more — the owner who switched the Shield off reads that it is
	 * off while a layer keeps refusing visitors.
	 */
	public function aLayerThatStillJudgesWhileTheShieldIsOffIsSaid(): bool
	{
		$mu = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-mu-' . uniqid();
		mkdir($mu, 0700, true);
		$file = $mu . DIRECTORY_SEPARATOR . Prepend::MU_PLUGIN;
		$consent = $this->dir . DIRECTORY_SEPARATOR . Prepend::CONSENT;
		$on = Adapter::consentOf(new Config());
		$status = fn(): string => (new Adapter(new Config(), new Sender(new Config())))->status($this->dir, $mu);
		// the settings as the page saved them, with $with changed
		$settings = static function(array $with): void
		{
			$GLOBALS['wp']['options'][Config::OPTION] = $with + $GLOBALS['wp']['options'][Config::OPTION];
		};
		try
		{
			Prepend::writeConsent($this->dir, $on);
			$stub = [
				Adapter::stillJudged($this->dir, '', 'active', true),
				Adapter::stillJudged($this->dir, '', 'legacy', false),
			];
			$none = [
				Adapter::stillJudged($this->dir, '', 'inactive', true),
				Adapter::stillJudged($this->dir, $mu, 'inactive', false),
				Adapter::stillJudged('', $mu, 'active', false),
			];
			Prepend::ensureMuPlugin($this->dir, $mu);
			// the must-use file reads the kill constant itself
			$none[] = Adapter::stillJudged($this->dir, $mu, 'inactive', true);
			$layers = Adapter::stillJudged($this->dir, $mu, 'inactive', false);
			$said = [];
			foreach([['shield_kill' => true], ['shield_detect' => false], ['api_key' => '']] as $with)
			{
				$kept = $GLOBALS['wp']['options'][Config::OPTION];
				$settings($with);
				$said[] = $status();
				$GLOBALS['wp']['options'][Config::OPTION] = $kept;
			}
			// the file says off: by the kill switch, then by detection
			$settings(['shield_detect' => false]);
			$quiet = [];
			foreach([['kill' => true] + $on, ['detect' => false] + $on] as $written)
			{
				Prepend::writeConsent($this->dir, $written);
				$quiet[] = Adapter::stillJudged($this->dir, $mu, 'active', false);
				$quiet[] = $status();
			}
		}
		finally
		{
			if(is_file($file))
			{
				unlink($file);
			}
			rmdir($mu);
		}
		$warned = static fn(string $line, string $who): bool => str_contains($line, 'WARNING')
			&& str_contains($line, $who)
			&& str_contains($line, $consent);
			
		return $on['detect'] === true && $on['kill'] === false
			&& $warned($stub[0], 'it still judges') && $warned($stub[1], 'it still judges')
			&& $none === ['', '', '', '']
			&& $warned($layers, 'they still judge')
			&& str_contains($said[0], 'CODESAFE_SHIELD_KILL is set') && str_contains($said[0], 'WARNING') === false
			&& str_contains($said[1], 'CODESAFE_SHIELD_DETECT') && $warned($said[1], 'they still judge')
			&& str_contains($said[2], 'URL and API key') && $warned($said[2], 'they still judge')
			&& str_contains(implode('', $quiet), 'WARNING') === false
			&& str_contains($quiet[1], 'CODESAFE_SHIELD_DETECT');
	}
	
	/**
	 * RULE: the settings page's Shield line says when the early layers judge
	 * nothing for the store: a consent file that is there and does not read.
	 * Falsify: say
	 * nothing of a consent that reads as none — the page says the rules are
	 * live while the early layers judge nothing.
	 */
	public function a9AConsentTheEarlyLayersCannotReadIsSaid(): bool
	{
		$store = $this->adapter()->kernel()->store();
		$store->write($this->ruleset([self::RULE])->toRecord(Kernel::sealKey(self::KEY)));
		file_put_contents($this->dir . DIRECTORY_SEPARATOR . Prepend::CONSENT, Prepend::GUARD . '{"detect":tr');
		$unreadable = $this->adapter()->status($this->dir);
		
		return str_contains($unreadable, 'cannot read their consent file') && str_contains($unreadable, $this->dir);
	}
	
	/**
	 * RULE: where neither layer before the plugins runs — the must-use file
	 * is not in place as the plugin writes it for this store, and no
	 * auto_prepend_file runs its stub — the settings page's Shield line says
	 * that wp-activate.php, which WordPress serves without loading a plugin,
	 * is judged by nothing, and names the file; with the file in place, or
	 * the prepend running this plugin's stub or its earlier one, it says
	 * nothing, nor where no must-use directory is known. Falsify: ask for
	 * the file alone — the line warns where the prepend judges; take any
	 * file by that name — another plugin's file, an earlier version of the
	 * plugin's, one that loads the plugin from another folder or one
	 * written for another store silences it; leave it out of status() — the
	 * line never says it.
	 */
	public function theShieldLineSaysWhenNoLayerJudgesThePagesWithoutPlugins(): bool
	{
		$this->adapter()->kernel()->store()->write($this->ruleset([self::RULE])->toRecord(Kernel::sealKey(self::KEY)));
		$mu = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ovos-shield-mu-' . uniqid();
		mkdir($mu, 0700, true);
		$file = $mu . DIRECTORY_SEPARATOR . Prepend::MU_PLUGIN;
		try
		{
			$missing = $this->adapter()->status($this->dir, $mu);
			$prepended = [Adapter::earlyLine($this->dir, $mu, 'active'), Adapter::earlyLine($this->dir, $mu, 'legacy'), Adapter::earlyLine($this->dir, '', 'inactive')];
			$another = Adapter::earlyLine($this->dir, $mu, 'other');
			file_put_contents($file, "<?php\n// another plugin's file by this name\n");
			$foreign = $this->adapter()->status($this->dir, $mu);
			unlink($file);
			Prepend::ensureMuPlugin($this->dir . '-elsewhere', $mu);
			$elsewhere = $this->adapter()->status($this->dir, $mu);
			$current = Prepend::muPluginText(Prepend::source(), var_export($this->dir, true));
			file_put_contents($file, str_replace(sprintf('%s v%d', Prepend::MU_MARKER, Prepend::MU_VERSION), Prepend::MU_MARKER . ' v0', $current));
			$earlier = Adapter::earlyLine($this->dir, $mu, 'inactive');
			file_put_contents($file, Prepend::muPluginText('/srv/moved/ovos-codesafe/src/Shield/Prepend.php', var_export($this->dir, true)));
			$moved = Adapter::earlyLine($this->dir, $mu, 'inactive');
			unlink($file);
			Prepend::ensureMuPlugin($this->dir, $mu);
			$inPlace = $this->adapter()->status($this->dir, $mu);
		}
		finally
		{
			if(is_file($file))
			{
				unlink($file);
			}
			rmdir($mu);
		}
		$unjudged = static fn(string $line): bool => str_contains($line, 'wp-activate.php') && str_contains($line, $file);
		
		return str_contains($missing, '1 rule live') && $unjudged($missing)
			&& $prepended === ['', '', ''] && $unjudged($another)
			&& $unjudged($foreign) && $unjudged($elsewhere) && $unjudged($earlier) && $unjudged($moved)
			&& str_contains($inPlace, '1 rule live') && str_contains($inPlace, 'wp-activate.php') === false;
	}
	
	/**
	 * RULE: a request the early layer cannot read the store for — none yet,
	 * or a consent sealed for another key — is left to the adapter whole: not
	 * marked judged, so plugins_loaded judges it instead of only tallying,
	 * and no pull is forced, so a stale consent does not make every request
	 * ask codesafe. Falsify: judge it with no ruleset — the request is marked
	 * judged and passes both layers, and the kernel forces a pull each time.
	 */
	public function aRequestTheLayerCannotReadTheStoreForIsLeftToTheAdapter(): bool
	{
		$adapter = $this->adapter();
		$this->door([self::RULE]);
		$adapter->kernel()->pull($adapter->consent());
		Prepend::writeConsent($this->dir, ['seal' => Kernel::sealKey(self::OTHER_KEY)] + Adapter::consentOf(new Config()));
		$ran = null;
		$judged = Prepend::judge($this->dir, $this->bot(), [], [], null, null, $ran);
		$mu = null;
		Prepend::judge($this->dir, $this->bot(), [], [], null, null, $mu, wordpress: true);
		
		return $judged === null && $ran === false && $mu === false
			&& $this->adapter()->kernel()->store()->pullForced() === false
			&& $this->adapterBlocks();
	}
	
	/**
	 * RULE: a step back an editor confirms through the adapter's own kernel
	 * is sealed into its record under the project key, and the layer before
	 * WordPress reads it with the seal key the consent carries: a block the
	 * machine set on the front page (rule 9) refuses the bot in the layer and
	 * the editor's own request at plugins_loaded, which keeps an offer for
	 * the editor's browser session the adapter vouched for; at the kernel, a
	 * subscriber's confirmation of that
	 * offer changes nothing, and once the editor, who may edit posts,
	 * confirms it the layer only observes the bot. Falsify: write the step
	 * back without sealing it, or under another key — the layer reads no
	 * record and leaves every request to the adapter.
	 */
	public function aStepBackAnEditorConfirmedIsReadByTheLayerUnderTheConsentsSeal(): bool
	{
		$machine = ['id' => 9, 'kind' => 'vpatch', 'origin' => 'finding', 'finding' => '', 'cve' => '', 'mode' => 'block', 'expires_at' => null, 'who' => 'anyone',
			'trial' => ['at' => 1789990000, 'can' => 'edit_posts'], 'conditions' => [['target' => 'path', 'test' => 'equals', 'value' => '/']]];
		$adapter = $this->adapter();
		$this->door([$machine]);
		$pulled = $adapter->kernel()->pull($adapter->consent());
		Prepend::writeConsent($this->dir, Adapter::consentOf(new Config()));
		// the layer's word on the bot: 9 refused, -9 observed, 0 left to the adapter
		$layer = function(): int
		{
			$verdict = Prepend::judge($this->dir, $this->bot())['verdict'] ?? null;
			
			return $verdict === null ? 0 : ($verdict->isBlock() ? 1 : -1) * (int)$verdict->rule['id'];
		};
		// plugins_loaded, signed in by the login cookie with these capabilities, the request posted from the site's own page in one
		// browser session: the facts the adapter hands its kernel
		$signedIn = function(array $caps): Facts
		{
			$GLOBALS['wp']['logged_in'] = true;
			$GLOBALS['wp']['user_id'] = 8;
			$GLOBALS['wp']['current_caps'] = $caps;
			// signed in by the login cookie, as WordPress records a cookie it checked
			$GLOBALS['wp_rest_auth_cookie'] = true;
			$server = ['REQUEST_METHOD' => 'POST', 'HTTP_SEC_FETCH_SITE' => 'same-origin', 'HTTP_SEC_FETCH_MODE' => 'navigate', 'HTTP_SEC_FETCH_DEST' => 'document'] + $this->bot();
			
			return Adapter::facts($server, [], [], [], [], Adapter::caller($server, [], [], true, false), '203.0.113.9', who: str_repeat('a', 64));
		};
		try
		{
			$before = $layer();
			$adapter->kernel()->vouch(str_repeat('a', 64));
			$refused = $adapter->kernel()->judge($signedIn(['edit_posts']), $adapter->consent());
			$offered = $adapter->kernel()->offersFor(str_repeat('a', 64));
			$subscriber = $adapter->kernel()->stepBack(9, 1789990000, $signedIn(['read']));
			$between = $layer();
			$editor = $adapter->kernel()->stepBack(9, 1789990000, $signedIn(['edit_posts']));
			$after = $layer();
		}
		finally
		{
			// the adapter's record outside the store directory: no WP_CONTENT_DIR in the test process
			if(is_file($adapter->file()))
			{
				unlink($adapter->file());
			}
		}
		
		return $pulled === Kernel::PULL_FRESH && $before === 9 && $refused->isBlock() && count($offered) === 1
			&& $subscriber === false && $between === 9 && $editor && $after === -9;
	}
	
	/**
	 * RULE: the settings page's Shield line counts a rule an administrator
	 * stopped here apart: not among those set to BLOCK, said in its own
	 * sentence, and only while the step back holds — once codesafe decides
	 * on the rule again (a new trial second), it is set to BLOCK again, no
	 * sentence names it, and the line says that an administrator may stop
	 * it here, and that a rule refusing admin-post.php leaves that offer
	 * unanswered; on a network, that a network administrator may stop it on
	 * every site. Falsify: count the stored modes — the settings page says a
	 * rule blocks that refuses no one on this site.
	 */
	public function statusSaysARuleSteppedBackHereApart(): bool
	{
		$trial = ['at' => 1789990000, 'can' => 'edit_posts'];
		$ruleset = $this->ruleset([self::RULE + ['trial' => $trial], ['id' => 8, 'value' => 'zz-other-bot', 'mode' => 'block'] + self::RULE]);
		$store = $this->adapter()->kernel()->store();
		$record = $ruleset->toRecord(Kernel::sealKey(self::KEY));
		$record['stepped'] = [['rule' => (int)self::RULE['id'], 'at' => $trial['at'], 'since' => time()]];
		$record['seal'] = Ruleset::seal($record, Kernel::sealKey(self::KEY));
		$store->write($record);
		$stepped = $this->adapter()->status();
		// codesafe decided on the rule again: the step back no longer holds
		$renewed = $this->ruleset([self::RULE + ['trial' => ['at' => $trial['at'] + 60] + $trial], ['id' => 8, 'value' => 'zz-other-bot', 'mode' => 'block'] + self::RULE]);
		$record = $renewed->toRecord(Kernel::sealKey(self::KEY));
		$record['stepped'] = [['rule' => (int)self::RULE['id'], 'at' => $trial['at'], 'since' => time()]];
		$record['seal'] = Ruleset::seal($record, Kernel::sealKey(self::KEY));
		$store->write($record);
		$decided = $this->adapter()->status();
		$GLOBALS['wp']['multisite'] = true;
		try
		{
			$network = $this->adapter()->status();
		}
		finally
		{
			$GLOBALS['wp']['multisite'] = false;
		}
		
		return str_contains($stepped, '2 rules live, 1 of them set to BLOCK')
			&& str_contains($stepped, '1 stopped here by an administrator who confirmed it: it only reports on this site for 30 days from the stop, or until codesafe sets it again.')
			&& str_contains($stepped, 'may stop blocking') === false
			&& str_contains($decided, '2 rules live, 2 of them set to BLOCK') && str_contains($decided, 'stopped here') === false
			&& str_contains($decided, '1 of them an administrator may stop blocking here: when it refuses a request from the browser of a user who writes here, an admin notice shows it to those who may switch plugins off,')
			&& str_contains($decided, 'a rule that refuses that page leaves the offer unanswered.')
			&& str_contains($network, '1 of them a network administrator may stop blocking on every site of this network:');
	}
	
	/**
	 * RULE: without a usable ruleset the Shield line says why and when
	 * codesafe is asked again: before any pull, that the first request
	 * pulls it; once a pull failed — no record, or the stand-in for a record
	 * not sealed under the key — that codesafe has not answered, that
	 * nothing is blocked now and that it is asked again every minute, as
	 * the kernel retries; the stand-in codesafe's refusal of the key leaves,
	 * every five minutes, as the interval applies. Falsify: say the interval
	 * while a pull failed — the administrator waits five minutes for what
	 * comes in one, unaware that nothing is blocked.
	 */
	public function statusSaysWhenCodesafeIsAskedAgainWhileNoRulesetIsHeld(): bool
	{
		$empty = $this->adapter()->status();
		$GLOBALS['wp']['get_status'] = 503;
		$adapter = $this->adapter();
		$down = $adapter->kernel()->pull($adapter->consent());
		$waiting = $this->adapter()->status();
		// a record sealed under another key: the stand-in the pull writes in its place while codesafe does not answer
		$store = $this->adapter()->kernel()->store();
		$store->pullFailed(0);
		$store->write($this->ruleset([self::RULE])->toRecord(Kernel::sealKey(self::OTHER_KEY)));
		$adapter = $this->adapter();
		$replacing = $adapter->kernel()->pull($adapter->consent());
		$standIn = $this->adapter()->status();
		// the same stand-in without a pull that failed, as codesafe's 401 to this key leaves it; a store that remembers no failure of its own
		$this->adapter()->kernel()->store()->pullFailed(0);
		$refused = $this->adapter()->status();
		$minute = ': nothing is blocked now; it is asked again every minute.';
		
		return str_contains($empty, 'no ruleset yet — the first request after saving pulls it from codesafe (then every five minutes).')
			&& $down === Kernel::PULL_FAILED && str_contains($waiting, 'no ruleset — codesafe has not answered the pull (last asked ')
			&& str_contains($waiting, ' ago)' . $minute) && str_contains($waiting, 'five minutes') === false
			&& $replacing === Kernel::PULL_FAILED && str_contains($standIn, 'not sealed under this site')
			&& str_contains($standIn, 'has not answered the pull that replaces it yet' . $minute) && str_contains($standIn, 'five minutes') === false
			&& str_contains($refused, 'API key at the last pull (a key rotated, or its project switched off or deleted): nothing is blocked now; it is asked again every five minutes.');
	}
	
	/**
	 * RULE: a block an administrator stopped here that refuses again under
	 * the very decision it was stopped under — the record that kept the step
	 * back replaced, lost or pulled whole, and codesafe still serving the
	 * block — is named on the Shield line, with what to do; not while the
	 * record keeps the step back, nor once codesafe serves the rule to
	 * observe or decides on it again. On a network, a network administrator
	 * stopped it. Falsify: read the record alone — the block the
	 * administrator stopped refuses again and the settings page says
	 * nothing; or name every block stopped once — a new decision of
	 * codesafe reads as a lost step back.
	 */
	public function statusSaysABlockStoppedHereRefusesAgainOnceItsRecordWasReplaced(): bool
	{
		$trial = ['at' => 1789990000, 'can' => 'edit_posts'];
		$other = ['id' => 8, 'value' => 'zz-other-bot'] + self::RULE;
		$write = function(array $rules, array $stepped = []): void
		{
			$record = $this->ruleset($rules)->toRecord(Kernel::sealKey(self::KEY));
			$record['stepped'] = $stepped;
			$record['seal'] = Ruleset::seal($record, Kernel::sealKey(self::KEY));
			$this->adapter()->kernel()->store()->write($record);
		};
		$GLOBALS['wp']['options'][Adapter::STEPPED] = [7 => $trial['at'], 8 => $trial['at']];
		// pulled anew after the record was lost: both blocks as codesafe serves them, no step back
		$write([self::RULE + ['trial' => $trial], $other + ['trial' => $trial]]);
		$lost = $this->adapter()->status();
		$write([self::RULE + ['trial' => $trial], $other + ['trial' => $trial]], [['rule' => 7, 'at' => $trial['at'], 'since' => time()],
			['rule' => 8, 'at' => $trial['at'], 'since' => time()]]);
		$kept = $this->adapter()->status();
		// codesafe, told at the press, serves rule 7 to observe; rule 8 under a new decision
		$write([['mode' => 'observe', 'trial' => $trial] + self::RULE, $other + ['trial' => ['at' => $trial['at'] + 60] + $trial]]);
		$served = $this->adapter()->status();
		$GLOBALS['wp']['multisite'] = true;
		try
		{
			$GLOBALS['wp']['site_options'][Adapter::STEPPED] = [7 => $trial['at']];
			$write([self::RULE + ['trial' => $trial], $other + ['trial' => $trial]]);
			$network = $this->adapter()->status();
		}
		finally
		{
			$GLOBALS['wp']['multisite'] = false;
		}
		
		return str_contains($lost, 'Rules 7, 8, which administrators stopped here, block again: the stops ended (a stop lasts 30 days) or the record that kept them was replaced, and codesafe still serves those blocks. Stop each again from its next refusal, or in codesafe.')
			&& str_contains($kept, '2 stopped here by administrators who confirmed them') && str_contains($kept, 'again:') === false
			&& str_contains($served, 'again:') === false
			&& str_contains($network, 'Rule 7, which a network administrator stopped, blocks again: the stop ended (a stop lasts 30 days) or the record that kept it was replaced, and codesafe still serves that block. Stop it again from its next refusal, or in codesafe.');
	}
	
	/**
	 * RULE: a stop ends Ruleset::STEP_LIFE after it was written, its record
	 * kept whole: the next pull drops the step back, the block refuses again
	 * under the very decision it was stopped under, and the Shield line
	 * names it, the stop's end among the causes; a younger stop holds
	 * through the same pull, counted apart, and no block is named. Falsify:
	 * carry a step back whatever its age — a stop holds for good and the
	 * line never names the block; or keep the old sentence — the line names
	 * a replaced record the site never saw.
	 */
	public function statusSaysABlockStoppedHereRefusesAgainOnceItsStopEnded(): bool
	{
		$trial = ['at' => 1789990000, 'can' => 'edit_posts'];
		$rules = [self::RULE + ['trial' => $trial]];
		$GLOBALS['wp']['options'][Adapter::STEPPED] = [7 => $trial['at']];
		// a record stopped at $since, then the pull that brings the same block under the same decision
		$pulled = function(int $since) use ($rules, $trial): array
		{
			$record = $this->ruleset($rules)->toRecord(Kernel::sealKey(self::KEY));
			$record['stepped'] = [['rule' => 7, 'at' => $trial['at'], 'since' => $since]];
			$record['seal'] = Ruleset::seal($record, Kernel::sealKey(self::KEY));
			$this->adapter()->kernel()->store()->write($record);
			$this->door($rules);
			$adapter = $this->adapter();
			$result = $adapter->kernel()->pull($adapter->consent(), force: true);
			
			return [$result, $this->adapter()->status()];
		};
		[$youngPull, $young] = $pulled(time() - Ruleset::STEP_LIFE + 3600);
		[$agedPull, $aged] = $pulled(time() - Ruleset::STEP_LIFE - 60);
		
		return $youngPull === Kernel::PULL_FRESH && $agedPull === Kernel::PULL_FRESH
			&& str_contains($young, '1 stopped here by an administrator who confirmed it: it only reports on this site for 30 days from the stop, or until codesafe sets it again.')
			&& str_contains($young, 'again:') === false
			&& str_contains($aged, 'stopped here by an administrator who confirmed it') === false
			&& str_contains($aged, 'Rule 7, which an administrator stopped here, blocks again: the stop ended (a stop lasts 30 days) or the record that kept it was replaced, and codesafe still serves that block. Stop it again from its next refusal, or in codesafe.');
	}
	
	/**
	 * RULE: the Shield line says how long ago the ruleset was pulled in the
	 * plugin's own words — whole seconds, minutes, hours or days, one or
	 * many — so a site's language translates the sentence whole, never a
	 * duration of WordPress's own inside the plugin's English. Falsify: ask
	 * human_time_diff() — the line says "3 mins" inside the sentence.
	 */
	public function theStatusSaysHowLongAgoInThePluginsOwnWords(): bool
	{
		$store = $this->adapter()->kernel()->store();
		$store->write(Ruleset::fromPayload(['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'harness', 'rules' => [self::RULE]],
			time() - 180, platforms: Prepend::platforms())->toRecord(Kernel::sealKey(self::KEY)));
		$english = $this->adapter()->status();
		$GLOBALS['wp']['translations'] = ['pulled %1$s (%2$s ago)' => 'geholt %1$s (vor %2$s)', '%d minutes' => '%d Minuten'];
		$translated = $this->adapter()->status();
		$GLOBALS['wp']['translations'] = [];
		if(is_file($this->adapter()->file()))
		{
			unlink($this->adapter()->file());
		}
		$words = [Adapter::ago(0), Adapter::ago(1), Adapter::ago(59), Adapter::ago(60), Adapter::ago(119), Adapter::ago(3599), Adapter::ago(3600), Adapter::ago(7200),
			Adapter::ago(86399), Adapter::ago(86400), Adapter::ago(172800), Adapter::ago(-5)];
		
		return str_contains($english, '(3 minutes ago)') && str_contains($english, 'mins') === false && str_contains($translated, '(vor 3 Minuten)')
			&& $words === ['0 seconds', '1 second', '59 seconds', '1 minute', '1 minute', '59 minutes', '1 hour', '2 hours', '23 hours', '1 day', '2 days', '0 seconds'];
	}
	
	/**
	 * RULE: the Shield line says when the record file does not read under
	 * this site's key — damaged, written under another key, gone — while the
	 * copy in memory does and judges: the rules are still counted from that
	 * copy, and the sentence says the next pull writes the file again. A good
	 * file says nothing of it. Falsify: read the status from memory alone —
	 * a damaged file goes unseen until memory is emptied and every early
	 * layer judges nothing.
	 */
	public function theStatusSaysWhenTheRecordFileDoesNotReadWhileMemoryDoes(): bool
	{
		$adapter = $this->adapter();
		$file = $adapter->file();
		$adapter->kernel()->store()->write($this->ruleset([self::RULE])->toRecord(Kernel::sealKey(self::KEY)));
		$sentence = 'The record file on disk does not read under this site\'s key: the copy in memory judges until the next pull writes the file again';
		try
		{
			$good = $this->adapter()->status();
			file_put_contents($file, '{"rules": [');
			$damaged = $this->adapter()->status();
			file_put_contents($file, (string)json_encode($this->ruleset([self::RULE])->toRecord(Kernel::sealKey(self::OTHER_KEY))));
			$foreign = $this->adapter()->status();
			unlink($file);
			$gone = $this->adapter()->status();
		}
		finally
		{
			if(is_file($file))
			{
				unlink($file);
			}
		}
		
		return str_contains($good, '1 rule live') && str_contains($good, $sentence) === false
			&& str_contains($damaged, '1 rule live') && str_contains($damaged, $sentence)
			&& str_contains($foreign, $sentence) && str_contains($gone, $sentence);
	}
	
	// ---- helpers --------------------------------------------------------------
	
	/** the site's settings as the settings page saves them, connected under $key ('' for none) */
	protected function connect(
		string $key,
	): void
	{
		$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'https://codesafe.invalid', 'api_key' => $key,
			'shield_detect' => true, 'shield_enforce' => true];
	}
	
	/** the adapter as the plugin builds it, its kernel's store on APCu; a fresh one reads the store again */
	protected function adapter(): Adapter
	{
		if(function_exists('apcu_enabled') === false || apcu_enabled() === false)
		{
			throw new SkipException('APCu is not enabled for this SAPI (apc.enable_cli).');
		}
		
		return new Adapter(new Config(), new Sender(new Config()));
	}
	
	/** what codesafe's door answers the pull: these rules, 200 */
	protected function door(
		array $rules,
	): void
	{
		$GLOBALS['wp']['get_status'] = 200;
		$GLOBALS['wp']['get_headers'] = [];
		$GLOBALS['wp']['api'] = ['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'harness', 'rules' => $rules];
	}
	
	/** the rules as the adapter's kernel keeps them: pulled with WordPress's module */
	protected function ruleset(
		array $rules,
	): Ruleset
	{
		return Ruleset::fromPayload(['contract' => Ruleset::CONTRACT, 'dialect' => Ruleset::DIALECT, 'project' => 'harness', 'rules' => $rules],
			time(), platforms: Prepend::platforms());
	}
	
	/** the bot's request to the front page, anonymous */
	protected function bot(): array
	{
		return ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'HTTP_USER_AGENT' => self::BOT, 'REMOTE_ADDR' => '203.0.113.9'];
	}
	
	/** whether the adapter's own judge at plugins_loaded refuses the bot's request */
	protected function adapterBlocks(): bool
	{
		$anonymous = ['authed' => false, 'user' => '', 'can' => null, 'nonce' => null, 'known' => true];
		
		return $this->adapter()->judgeRequest([$this->bot(), [], [], [], []], $anonymous, '203.0.113.9', 'wp-json')?->isBlock() === true;
	}
}

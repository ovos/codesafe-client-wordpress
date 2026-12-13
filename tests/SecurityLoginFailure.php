<?php
declare(strict_types=1);

namespace Tests;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Security;
use Ovos\Codesafe\Sender;
use Ovos\Test;
use Ovos\Test\Internal;

use function count;
use function md5;
use function str_ends_with;
use function strtolower;

use const DIRECTORY_SEPARATOR;

require_once __DIR__ . DIRECTORY_SEPARATOR . 'files' . DIRECTORY_SEPARATOR . 'wordpress.file.php';

/**
 * Security::reportLoginFailed and the account it names (codesafe
 * docs/plans/sender-security-priority.md): a failed login on an existing
 * account carries the account as context.userId, so codesafe groups each
 * account's failures as one issue and can count many accounts refused at
 * once; an administrator's is raised to WARNING; a name no account carries
 * stays nameless at the kind's default.
 *
 * @author Marcin Gil <mg@ovos.at>
 */
class SecurityLoginFailure extends Test
{
	#[Internal]
	public function prepare(): void
	{
		wp_shim_reset();
		$GLOBALS['wp']['users'] = [
			'editor' => [7, 'editor@example.com', ['edit_posts']],
			'owner' => [1, 'owner@example.com', ['edit_posts', 'manage_options']],
			'network' => [2, 'network@example.com', ['edit_posts']],
		];
		$GLOBALS['wp']['super_admins'] = [2];
	}
	
	/** a sender with security events on whose queue the test can read */
	protected function sender(): object
	{
		$config = new class extends Config
		{
			public function securityEvents(): bool
			{
				return true;
			}
		};
		
		return new class($config) extends Sender
		{
			public function queued(): array
			{
				return $this->queue;
			}
		};
	}
	
	public function anAdministratorsFailureIsWarningAndNamesTheAccount(): bool
	{
		$sender = $this->sender();
		$security = new Security($sender);
		$security->reportLoginFailed('owner');
		// a multisite super admin runs the site too, whatever the site's roles say
		$security->reportLoginFailed('network');
		// wp-login takes an e-mail in the name field as well
		$security->reportLoginFailed('owner@example.com');
		[$owner, $network, $byEmail] = $sender->queued();
		
		return $owner['priority'] === 4
			&& ($owner['context']['userId'] ?? '') === '1'
			&& $owner['events'][0]['className'] === 'auth_failure'
			&& $network['priority'] === 4
			&& ($network['context']['userId'] ?? '') === '2'
			&& $byEmail['priority'] === 4
			&& ($byEmail['context']['userId'] ?? '') === '1';
	}
	
	public function anOrdinaryAccountIsNamedAtTheDefault(): bool
	{
		$sender = $this->sender();
		(new Security($sender))->reportLoginFailed('editor');
		[$editor] = $sender->queued();
		
		return $editor['priority'] === 6
			&& ($editor['context']['userId'] ?? '') === '7';
	}
	
	public function aNameNoAccountCarriesStaysNameless(): bool
	{
		$sender = $this->sender();
		$security = new Security($sender);
		$security->reportLoginFailed('admin');
		$security->reportLoginFailed('nobody@example.com');
		$security->reportLoginFailed('');
		$queued = $sender->queued();
		
		foreach($queued as $payload)
		{
			if($payload['priority'] !== 6 || isset($payload['context']['userId']))
			{
				return false;
			}
		}
		
		return count($queued) === 3;
	}
	
	/**
	 * RULE: the count a login after failures carries (extra.failures) is the
	 * account's own. Five names mistyped once each from one address, then a
	 * login of an account nobody mistyped: reported, with a count of 0 and
	 * both counts in its line. Falsify: carry the larger of the account's and
	 * the address's count — a school's sixth pupil logs in "after 5
	 * failures", which codesafe pages as an account takeover.
	 */
	public function aLoginAfterOthersFailuresCountsNoneOfItsOwn(): bool
	{
		$sender = $this->sender();
		$security = new Security($sender);
		$others = ['anna', 'ben', 'cleo', 'dana', 'emil'];
		$login = $this->loginFrom('203.0.113.5', $security, $sender, $others, 'editor');
		
		return $login !== null
			&& ($login['extra']['failures'] ?? null) === 0
			&& str_ends_with($login['message'], ' after recent failures (account: 0, address: 5)');
	}
	
	/**
	 * RULE: an account's own failures are counted whatever address they came
	 * from, and they are what its login carries: five on the account, then
	 * its login, is a login after 5 failures
	 */
	public function aLoginAfterItsOwnFailuresCountsThem(): bool
	{
		$sender = $this->sender();
		$security = new Security($sender);
		$this->loginFrom('203.0.113.6', $security, $sender, ['editor', 'editor'], null);
		$login = $this->loginFrom('203.0.113.7', $security, $sender, ['editor', 'editor', 'editor'], 'editor');
		
		return $login !== null
			&& ($login['extra']['failures'] ?? null) === 5
			&& str_ends_with($login['message'], ' after recent failures (account: 5, address: 3)');
	}
	
	/**
	 * The failed logins of $names from one address, then, with $login, that
	 * name's login from it: the auth_success payload it queued, null when
	 * none was
	 *
	 * @param list<string> $names
	 */
	protected function loginFrom(
		string $address,
		Security $security,
		object $sender,
		array $names,
		?string $login,
	): ?array
	{
		$before = $_SERVER['REMOTE_ADDR'] ?? null;
		$_SERVER['REMOTE_ADDR'] = $address;
		// a counter never written reads as none: the shim answers an unknown
		// transient with its last write, so each counter starts at 0 here,
		// under the key Security::failureKey() gives it
		$counters = [['ip', $address], ['user', (string)$login]];
		foreach($names as $name)
		{
			$counters[] = ['user', $name];
		}
		foreach($counters as [$scope, $subject])
		{
			$key = 'ovos_codesafe_authfail_' . $scope . '_' . md5(strtolower($subject));
			$GLOBALS['wp']['transients'][$key] ??= 0;
		}
		try
		{
			foreach($names as $name)
			{
				$security->reportLoginFailed($name);
			}
			if($login !== null)
			{
				$security->reportLoginAfterFailures($login);
			}
		}
		finally
		{
			if($before === null)
			{
				unset($_SERVER['REMOTE_ADDR']);
			}
			else
			{
				$_SERVER['REMOTE_ADDR'] = $before;
			}
		}
		foreach($sender->queued() as $payload)
		{
			if(($payload['events'][0]['className'] ?? '') === 'auth_success')
			{
				return $payload;
			}
		}
		
		return null;
	}
}

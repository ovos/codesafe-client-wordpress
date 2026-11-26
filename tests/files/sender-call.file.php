<?php
declare(strict_types=1);

/**
 * The Sender's and the spool's work on one request, run by
 * tests/SenderDelivery.php through php-cgi with a function disabled: the
 * handlers registered, an error, a 404 and sixty refusals captured, a flush
 * whose posts codesafe certainly did not take (kept), then, the backoff
 * gone, a flush whose post is taken and carries a kept batch, a word told
 * to a named console at once, and a flush through the real transport to a port nobody listens on. Prints one line a
 * step, `<step> threw` where a step let a throw out. Its own work uses
 * functions neither file under test imports, so a disabled function is met
 * inside the Sender or the spool alone. Under tests/files/, so the runner
 * never takes it for a test.
 */

namespace Tests\Files;

use Ovos\Codesafe\Config;
use Ovos\Codesafe\Sender;
use Throwable;

use function basename;
use function scandir;
use function spl_autoload_register;

use const DIRECTORY_SEPARATOR;

$src = __DIR__ . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR;
require __DIR__ . DIRECTORY_SEPARATOR . 'wordpress.file.php';
// the plugin's classes by name, mapped with functions neither file under test imports
$classes = [];
foreach(['' => '', 'Shield\\' => 'Shield' . DIRECTORY_SEPARATOR] as $space => $dir)
{
	foreach(scandir($src . $dir) ?: [] as $file)
	{
		$classes['Ovos\\Codesafe\\' . $space . basename($file, '.php')] = $src . $dir . $file;
	}
}
spl_autoload_register(static function(string $class) use ($classes): void
{
	if(isset($classes[$class]))
	{
		require_once $classes[$class];
	}
});

/** a sender whose transport answers in turn and whose visitor is released, as php-fpm releases one */
final class ScriptedSender extends Sender
{
	/** @param list<int> $answers */
	public function __construct(
		Config $config,
		protected array $answers,
	)
	{
		parent::__construct($config);
	}
	
	protected function release(): bool
	{
		return true;
	}
	
	protected function transmit(
		string $json,
	): array
	{
		$status = $this->answers === [] ? 202 : $this->answers[0];
		$rest = [];
		foreach($this->answers as $index => $answer)
		{
			if($index > 0)
			{
				$rest[] = $answer;
			}
		}
		$this->answers = $rest;
		
		return [$status, true];
	}
}

$step = 'setup';
try
{
	wp_shim_reset();
	$GLOBALS['wp']['options'][Config::OPTION] = ['enabled' => true, 'url' => 'http://127.0.0.1:9', 'api_key' => 'key0000000000000000000000000000000000000',
		'security_events' => true] + Config::DEFAULTS;
	$GLOBALS['wp']['options']['home'] = 'https://a1-probe.example.test';
	$step = 'register';
	$sender = new ScriptedSender(new Config(), [503, 503]);
	$sender->register();
	echo "register ok\n";
	$step = 'capture';
	$sender->captureMessage('a1 probe message');
	$sender->capture404();
	for($index = 0; $index < 60; $index++)
	{
		$sender->reportRefusal('shield_block', 'shield rule 7 refused GET /a1/' . $index, ['rule' => 7]);
	}
	echo "capture ok\n";
	$step = 'flush kept';
	$sender->flush();
	echo "flush kept ok\n";
	$step = 'flush carried';
	// the backoff the first flush set, gone, so the taken post carries a kept batch; the harness's own call, whose failure is no case's
	try
	{
		\apcu_delete('ovos:codesafe:spool:' . \substr(\md5('https://a1-probe.example.test'), 0, 8) . ':backoff');
	}
	catch(Throwable)
	{
	}
	$carrier = new ScriptedSender(new Config(), [202, 202]);
	$carrier->reportRefusal('shield_block', 'shield rule 7 refused GET /a1/carrier', ['rule' => 7]);
	$carrier->flush();
	echo "flush carried ok\n";
	$step = 'tell';
	$carrier->tell('http://127.0.0.1:9', 'key0000000000000000000000000000000000000', 'shield_block', 'a1 probe told');
	echo "tell ok\n";
	$step = 'flush wire';
	$wire = new Sender(new Config());
	$wire->reportRefusal('shield_block', 'shield rule 7 refused GET /a1/wire', ['rule' => 7]);
	$wire->handleShutdown();
	echo "flush wire ok\n";
}
catch(Throwable $error)
{
	echo $step . ' threw ' . $error->getMessage() . "\n";
}

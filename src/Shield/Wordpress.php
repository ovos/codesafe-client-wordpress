<?php
declare(strict_types=1);

/**
 * ovos/codesafe Shield — WordPress's kernel module, vendored beside the
 * kernel (Shield.php): what WordPress makes of a request that the core does
 * not read alike for every platform. Its REST route (target `rest`, in either
 * spelling, under the site's REST prefix), its batch route (each request a
 * batch lists reaches its own route's handler), its XML-RPC call (target
 * `xmlrpc`, the method; `xmlrpc:<dot.path>`, a parameter, base64 decoded as
 * the server decodes it), the shortcode and block attributes a decode step
 * reads (`shortcode:<tag>.<attribute>`, `block:<namespace/name>.<dot.path>`)
 * and the JSON types WordPress reads as JSON. A kernel not given this module
 * drops a rule that names these words at the pull and reads none of them:
 * nothing is guessed. A host inside WordPress also hands it each REST
 * dispatch with the route WordPress matched (OPTION_ROUTE, Kernel::routed()):
 * `rest` reads that route alone there.
 *
 *   require_once __DIR__ . '/Shield.php';               // the core first: it declares Platform
 *   require_once __DIR__ . '/Shield/Wordpress.php';
 *   use Ovos\Codesafe\Shield\{Kernel, Facts, Wordpress};
 *
 *   $kernel = new Kernel($url, $apiKey, $store, platforms: [new Wordpress()]);
 *   $facts = Facts::fromServer($_SERVER, $_POST, $input, platforms: $kernel->platforms(),
 *       options: [Wordpress::OPTION_REST_PREFIX => rest_get_url_prefix()]);
 *
 * PHP 8.3 floor, zero dependencies. Byte-identical in every consumer, like
 * the kernel, and loaded with require_once after it: autoloaded before the
 * kernel's file, its interface is not found and the include is fatal.
 *
 * @author Marcin Gil <mg@ovos.at>
 */

namespace Ovos\Codesafe\Shield;

use Closure;

use function array_filter;
use function array_map;
use function array_pop;
use function array_slice;
use function array_unique;
use function array_values;
use function base64_decode;
use function count;
use function explode;
use function html_entity_decode;
use function implode;
use function in_array;
use function is_array;
use function is_infinite;
use function is_scalar;
use function is_string;
use function method_exists;
use function parse_str;
use function parse_url;
use function preg_match;
use function preg_match_all;
use function preg_replace;
use function rawurldecode;
use function rtrim;
use function str_contains;
use function str_replace;
use function str_ends_with;
use function str_starts_with;
use function strcasecmp;
use function strcspn;
use function stripcslashes;
use function strlen;
use function strpos;
use function strrpos;
use function strspn;
use function strtolower;
use function strtoupper;
use function strtr;
use function substr;
use function substr_compare;
use function substr_count;
use function substr_replace;
use function trim;

use const ENT_QUOTES;
use const ENT_XML1;
use const PHP_INT_MAX;
use const PREG_SET_ORDER;

final class Wordpress implements Platform
{
	/** the word X-Shield-Platforms names this module by */
	public const NAME = 'wordpress';
	
	/**
	 * the REST route in either spelling, and the XML-RPC method a call names:
	 * frame targets with no name, which select the handler a request reaches
	 */
	public const TARGETS = ['rest', 'xmlrpc'];
	
	/** the targets that take a name: `xmlrpc:<dot.path>`, a parameter of the XML-RPC call — positional from 0, a struct member by its name, `*` any */
	public const PREFIXES = ['xmlrpc'];
	
	/**
	 * what X-Shield-Platforms names beside `wordpress` for this module: it
	 * reads the XML-RPC targets, which a module before them drops at the pull
	 */
	public const WORD_XMLRPC = 'wordpress-xmlrpc';
	
	/** the bytes PHP's trim() takes off either end, as IXR_Message trims a message */
	public const TRIMMED_BYTES = " \t\n\r\0\x0B";
	
	/** the script WordPress's XML-RPC server runs as */
	public const XMLRPC_SCRIPT = '/xmlrpc.php';
	
	/**
	 * the elements a call holds at most, IXR_Message's own limit (the
	 * xmlrpc_element_limit filter's default): WordPress refuses a message
	 * with more than twice as many `<`, unless a site raised it, so past it a
	 * call is unread rather than refused
	 */
	public const XMLRPC_ELEMENTS_MAX = 30000;
	
	/** Facts::$options' key for the REST API's path prefix — rest_get_url_prefix(); none is WordPress's default, wp-json */
	public const OPTION_REST_PREFIX = 'rest_prefix';
	
	/**
	 * Facts::$options' key for the route WordPress's REST server matched,
	 * where a host hands the kernel a dispatch (Facts::derived()):
	 * WP_REST_Request::get_route(), which the `rest` target then reads alone
	 */
	public const OPTION_ROUTE = 'route';
	
	/**
	 * Facts::$options' key, beside OPTION_ROUTE, for the methods the matched
	 * handler runs as beside the method dispatched: GET for a HEAD request on
	 * a handler without a HEAD method, which WordPress serves with its GET one
	 */
	public const OPTION_METHODS = 'methods';
	
	/** the parameters a REST route is named by in a request: WP::parse_request() reads rest_route from the query and the form */
	public const ROUTE_TARGETS = ['query:rest_route', 'body:rest_route', 'request:rest_route'];
	
	/** the tests by which a `path` condition names the URL it holds on (namesHandler()) */
	public const NAMING_TESTS = ['equals', 'in', 'prefix', 'suffix', 'contains', 'regex'];
	
	/** the targets a batch's sub-request never carries itself: its handler reads the batch's own (batchReaches()) */
	public const BATCH_OWN_TARGETS = ['cookie', 'file', 'file-content', 'xmlrpc'];
	
	/** the tests by which a `path` condition holds on listed paths alone, or on what starts with one (pathMeets()) */
	public const BATCH_PATH_TESTS = ['equals', 'in', 'prefix'];
	
	/** what a path naming a script file ends in (pathMeets()) */
	public const SCRIPT_SUFFIX = '.php';
	
	/** WordPress's batch route: each request it lists reaches its own route's handler */
	public const BATCH_ROUTE = '/batch/v1';
	
	/**
	 * the scripts every WordPress has at the site's root that never run
	 * WP::parse_request(), where rest_route and the REST method override
	 * mean nothing: index.php, wp-activate.php, wp-signup.php,
	 * wp-trackback.php and wp-blog-header.php run it, and so do admin-ajax.php
	 * (its fetch-list) and wp-admin's list screens through wp(). A script a
	 * site may lack is none of them — xmlrpc.php, wp-mail.php and
	 * wp-links-opml.php, which hardening deletes, and wp-config.php, which may
	 * sit above the root — since Apache runs a missing one as index.php
	 */
	public const SCRIPTS_NO_ROUTER = ['/wp-login.php', '/wp-cron.php', '/wp-comments-post.php', '/wp-load.php', '/wp-settings.php', '/wp-admin/admin-post.php'];
	
	/**
	 * the batch's sub-requests judged at most — WordPress refuses a batch of
	 * more requests than rest_get_max_batch_size, 25 unless a site raises it,
	 * so one past this runs nothing honest, and a vpatch its unread requests
	 * may reach fails closed (overflows()). The count is WordPress's limit,
	 * not the bytes: a batch within it whose body runs past JSON_CAP or
	 * JSON_VALUES_MAX does not overflow, since an editor saving 25 posts past
	 * 160 KiB each sends one; it is refused where Kernel::REFUSE_UNREAD names
	 * UNREAD_UNPINNED
	 */
	public const BATCH_MAX = 1000;
	
	/**
	 * the shortcodes or blocks one decode step reads in a value at most: no
	 * post carries that many of one tag, and the read costs under 60 ms
	 * there; past them the value is not read in full and the condition holds
	 * as one past Ruleset::DECODED_MAX does (Kernel::patched())
	 */
	public const OCCURRENCES_MAX = 16384;
	
	/** the attribute text of shortcodes or blocks one decode step reads in a value at most, as OCCURRENCES_MAX bounds their count */
	public const ATTRIBUTES_MAX = 1048576;
	
	/** a shortcode tag as add_shortcode() takes one, in printable ASCII: never `<>&/[]=` or a space */
	public const SHORTCODE_TAG = '~^[^<>&/\[\]\x00-\x20=\x7f-\xff]{1,100}$~D';
	
	/** a block's `namespace/name` as WordPress's block parser reads one */
	public const BLOCK_NAME = '~^[a-z][a-z0-9_-]*/[a-z][a-z0-9_-]*$~D';
	
	/** WordPress's shortcode_parse_atts() pattern (get_shortcode_atts_regex()), as it is */
	public const SHORTCODE_ATTRIBUTES = '/([\w-]+)\s*=\s*"([^"]*)"(?:\s|$)|([\w-]+)\s*=\s*\'([^\']*)\'(?:\s|$)|([\w-]+)\s*=\s*([^\s\'"]+)(?:\s|$)|"([^"]*)"(?:\s|$)|\'([^\']*)\'(?:\s|$)|(\S+)(?:\s|$)/';
	
	/** the bytes PCRE's `\w` and a hyphen are: what may not follow a shortcode's tag */
	public const WORD_BYTES = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-';
	
	/** the bytes PCRE's `\s` is */
	public const SPACE_BYTES = " \t\n\x0B\f\r";
	
	public function name(): string
	{
		return self::NAME;
	}
	
	public function targets(): array
	{
		return self::TARGETS;
	}
	
	/** its targets that take a name (Platform's optional prefixes()) */
	public function prefixes(): array
	{
		return self::PREFIXES;
	}
	
	/** the words a door serves its XML-RPC targets to a kernel by (Platform's optional words()) */
	public function words(): array
	{
		return [self::WORD_XMLRPC];
	}
	
	public function values(
		string $target,
		Facts $facts,
	): array
	{
		if($target === 'rest')
		{
			return self::routes($facts);
		}
		$call = $target === 'xmlrpc' || str_starts_with($target, 'xmlrpc:') ? self::xmlrpcCall($facts) : null;
		if(is_array($call) === false)
		{
			return [];
		}
		if($target === 'xmlrpc')
		{
			return $call['methods'];
		}
		// a parameter of the call, and of each call system.multicall lists: any of them is enough
		$values = [];
		foreach($call['params'] as $params)
		{
			foreach(Kernel::pickJson($params, substr($target, strlen('xmlrpc:'))) as $value)
			{
				$values[] = $value;
			}
		}
		
		return $values;
	}
	
	/** whether an XML-RPC target was not read whole for this request (Platform's optional unread(), xmlrpcCall()) */
	public function unread(
		string $target,
		Facts $facts,
	): bool
	{
		return ($target === 'xmlrpc' || str_starts_with($target, 'xmlrpc:')) && self::xmlrpcCall($facts) === false;
	}
	
	public function decodes(
		mixed $step,
	): bool
	{
		return self::shortcodeStep($step) !== null || self::blockStep($step) !== null;
	}
	
	public function decode(
		string $step,
		string $value,
	): array
	{
		$shortcode = self::shortcodeStep($step);
		if($shortcode !== null)
		{
			[$found, $cut] = self::shortcodes($value, $shortcode[0]);
			$values = [];
			foreach($found as $attributes)
			{
				foreach($attributes as $name => $one)
				{
					// a positional attribute's name is its place
					if($shortcode[1] === '*' || (string)$name === $shortcode[1])
					{
						$values[] = $one;
					}
				}
			}
			
			return [$values, $cut];
		}
		$block = self::blockStep($step);
		if($block !== null)
		{
			[$found, $cut] = self::blocks($value, $block[0]);
			$values = [];
			foreach($found as $attributes)
			{
				foreach(Kernel::pickJson($attributes, $block[1]) as $one)
				{
					$values[] = $one;
				}
			}
			
			return [$values, $cut];
		}
		
		return [[], false];
	}
	
	/** a batch's sub-requests (batched()), and whether the kernel did not read them all (batchUnread()) */
	public function subRequests(
		Facts $facts,
	): array
	{
		return [self::batched($facts), self::batchUnread($facts)];
	}
	
	public function reaches(
		array $rule,
		Facts $facts,
	): bool
	{
		return self::batchReaches($rule, $facts);
	}
	
	/** whether the batch lists more requests than the kernel reads (batchOverflows()): WordPress refuses one past its own count, so nothing honest fails closed */
	public function overflows(
		Facts $facts,
	): bool
	{
		return self::batchOverflows($facts);
	}
	
	public function jsonType(
		string $contentType,
	): bool
	{
		return self::jsonMediaType($contentType);
	}
	
	/** the method WordPress runs a REST request as (override()); none at a dispatch, whose method is the one WordPress dispatched */
	public function appMethod(
		Facts $facts,
	): ?string
	{
		return self::matched($facts) === null ? self::override($facts) : null;
	}
	
	/**
	 * The methods WordPress may run the request as beside appMethod()
	 * (Platform's optional appMethods()): the method sent beside the
	 * override, where the script the path names may run itself rather than
	 * WordPress's front controller (scriptMayRun()) — the server decides
	 * which runs, and the script runs as sent; and GET for a REST request
	 * run as HEAD, whose route WordPress serves with its GET handler where
	 * it has no HEAD one. At a dispatch, the methods the host named for the
	 * matched handler (OPTION_METHODS)
	 *
	 * @return list<string>
	 */
	public function appMethods(
		Facts $facts,
	): array
	{
		if(self::matched($facts) !== null)
		{
			$named = $facts->options[self::OPTION_METHODS] ?? [];
			
			return array_values(array_filter(is_array($named) ? $named : [], is_string(...)));
		}
		$methods = self::override($facts) !== null && self::scriptMayRun($facts) ? [strtoupper($facts->method)] : [];
		if(in_array('HEAD', [$facts->appMethod(), ...$methods], true) && self::routes($facts) !== [])
		{
			$methods[] = 'GET';
		}
		
		return $methods;
	}
	
	/**
	 * Whether WordPress names the handler the request reached and every
	 * method it runs as (Platform's optional decidesMethods()): at a dispatch
	 * (OPTION_ROUTE) the methods the host named (appMethods()) are all, so a
	 * HEAD on a handler with its own HEAD method stays a HEAD
	 */
	public function decidesMethods(
		Facts $facts,
	): bool
	{
		return self::matched($facts) !== null;
	}
	
	/**
	 * Whether a rule names a REST handler by the URL that reaches it
	 * (Platform's optional namesHandler()): a `rest` condition, a `path`
	 * under the site's REST prefix or a rest_route parameter, plain or in a
	 * group, by a test that names a value (no `not_` test). Its `method`
	 * then reads the method WordPress runs the handler as; a rule naming none
	 * patches code that runs with the method sent (an init hook), whatever
	 * the override says
	 */
	public function namesHandler(
		array $rule,
		Facts $facts,
	): bool
	{
		$prefix = strtolower('/' . self::restPrefix($facts));
		foreach((array)($rule['conditions'] ?? []) as $entry)
		{
			$entry = (array)$entry;
			foreach(isset($entry[Ruleset::GROUP_ANY]) ? (array)$entry[Ruleset::GROUP_ANY] : [$entry] as $member)
			{
				$target = (string)(((array)$member)['target'] ?? '');
				$test = (string)(((array)$member)['test'] ?? '');
				if($target === 'rest'
					|| (in_array($target, self::ROUTE_TARGETS, true) && str_starts_with($test, 'not_') === false))
				{
					return true;
				}
				if($target !== 'path' || in_array($test, self::NAMING_TESTS, true) === false)
				{
					continue;
				}
				foreach((array)(((array)$member)['value'] ?? []) as $value)
				{
					// a path under the prefix, or the prefix itself (the index route)
					$value = strtolower(is_string($value) ? $value : '');
					if(str_contains($value, $prefix . '/') || str_ends_with($value, $prefix))
					{
						return true;
					}
				}
			}
		}
		
		return false;
	}
	
	/**
	 * Whether a rule's code is a handler WordPress runs only once it has
	 * signed the caller in (Platform's optional behindSignIn(),
	 * Kernel::callerOf()): one of its conditions, which all must hold, names
	 * a REST handler or the XML-RPC call (signsInFirst()). A group counts by
	 * its members that hold on this request (Kernel::condition()): one at
	 * least, and every one that holds names one — `any: [rest, body:action]`
	 * is the handler's for a save to the route, and code on init's once
	 * `action` is sent, whatever URL comes with it. Anything else runs before
	 * WordPress has signed anyone in — an init hook for an XML-RPC call or an
	 * application password — and is judged as the caller the request stands
	 * as: a REST rule spelled so this does not see the prefix (`path contains
	 * /fx/v1/`) too, and a `path` that merely holds on a REST URL, which the
	 * sender picks
	 */
	public function behindSignIn(
		array $rule,
		Facts $facts,
	): bool
	{
		$prefix = strtolower('/' . self::restPrefix($facts));
		$handled = Kernel::namesHandler($rule, $facts);
		// whether any of the members holds on this request, the first that does ending the reading
		$holds = static function(array $members) use ($facts, $handled): bool
		{
			foreach($members as $member)
			{
				if(Kernel::condition($member, $facts, $handled) !== null)
				{
					return true;
				}
			}
			
			return false;
		};
		foreach((array)($rule['conditions'] ?? []) as $entry)
		{
			$entry = (array)$entry;
			if(isset($entry[Ruleset::GROUP_ANY]) === false)
			{
				if(self::signsInFirst($entry, $prefix))
				{
					return true;
				}
				
				continue;
			}
			$members = array_map(static fn(mixed $member): array => (array)$member, (array)$entry[Ruleset::GROUP_ANY]);
			$naming = array_values(array_filter(
				$members,
				static fn(array $member): bool => self::signsInFirst($member, $prefix),
			));
			$other = array_values(array_filter(
				$members,
				static fn(array $member): bool => self::signsInFirst($member, $prefix) === false,
			));
			// the naming members first: a group none of them holds in costs no read of the others
			if($naming !== [] && $holds($naming) && $holds($other) === false)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether one condition names a handler WordPress signs the caller in
	 * for first (behindSignIn()): it reads `rest`, `xmlrpc` or
	 * `xmlrpc:<path>`; names rest_route by a test that is no `not_` test; or
	 * is a `path` naming the REST prefix ($prefix, lower case with its
	 * leading slash) by a test that names a value, a regex read without its
	 * backslashes (`^/wp\-json/`)
	 */
	protected static function signsInFirst(
		array $condition,
		string $prefix,
	): bool
	{
		$target = (string)($condition['target'] ?? '');
		$test = (string)($condition['test'] ?? '');
		if($target === 'rest' || $target === 'xmlrpc' || str_starts_with($target, 'xmlrpc:'))
		{
			return true;
		}
		if(in_array($target, self::ROUTE_TARGETS, true))
		{
			return str_starts_with($test, 'not_') === false;
		}
		if($target !== 'path' || in_array($test, self::NAMING_TESTS, true) === false)
		{
			return false;
		}
		foreach((array)($condition['value'] ?? []) as $value)
		{
			$value = strtolower(
				is_string($value) ? ($test === 'regex' ? rtrim(str_replace('\\', '', $value), '$') : $value) : '',
			);
			// a path under the prefix, or the prefix itself (the index route)
			if(str_contains($value, $prefix . '/') || str_ends_with($value, $prefix))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether WordPress hands the request to a REST handler whatever script
	 * the path names (Platform's optional routesElsewhere()): it reads a REST
	 * route of it (routes()), so no sign-in path passes it
	 */
	public function routesElsewhere(
		Facts $facts,
	): bool
	{
		return self::routes($facts) !== [];
	}
	
	/**
	 * The method WordPress runs a REST request as
	 * (WP_REST_Server::serve_request()): $_GET['_method'], else the
	 * X-HTTP-Method-Override header, upper-cased by set_method(). Null off a
	 * REST route (routes()), for a batch's sub-request — serve_batch_request_v1()
	 * takes the method the item names — where neither is sent, and beside a
	 * kernel older than this module where the `.php` the path names, other
	 * than index.php, may run itself: that kernel never asks appMethods() for
	 * the method sent, and the override alone would turn a vpatch on the
	 * script's method off. Only there: a folder or an index.php under
	 * wp-content/ may fall to the front controller, which runs the override,
	 * and that kernel reads one method alone. $kernel is the kernel's Facts
	 * class, a test's stand-in for an older one
	 */
	public static function override(
		Facts $facts,
		string $kernel = Facts::class,
	): ?string
	{
		$override = $facts->query['_method'] ?? ($facts->headers['x-http-method-override'] ?? null);
		// none sent overrides nothing: the routes, read off every spelling of the URI, are read for a request that sends one alone
		if(is_string($override) === false
			|| $override === ''
			|| $facts->outer() !== null
			|| self::routes($facts) === [])
		{
			return null;
		}
		$script = $facts->scriptPath();
		$named = preg_match('~\.php$~i', $script) === 1 && preg_match('~(^|/)index\.php$~i', $script) !== 1;
		
		return method_exists($kernel, 'appMethods') === false && $named ? null : strtoupper($override);
	}
	
	/** the route WordPress's REST server matched, where the host handed it (OPTION_ROUTE); null off a dispatch */
	public static function matched(
		Facts $facts,
	): ?string
	{
		$route = $facts->options[self::OPTION_ROUTE] ?? null;
		
		return is_string($route) ? $route : null;
	}
	
	/** a REST prefix without its slashes; none is WordPress's default, wp-json */
	public static function restPrefixOf(
		string $prefix,
	): string
	{
		$prefix = trim($prefix, '/');
		
		return $prefix === '' ? 'wp-json' : $prefix;
	}
	
	/** the REST prefix the host named in Facts::$options (OPTION_REST_PREFIX), without its slashes */
	public static function restPrefix(
		Facts $facts,
	): string
	{
		$prefix = $facts->options[self::OPTION_REST_PREFIX] ?? '';
		
		return self::restPrefixOf(is_scalar($prefix) ? (string)$prefix : '');
	}
	
	/**
	 * Whether WordPress reads a body of this content type as JSON:
	 * WP_REST_Request::get_content_type()'s value — cut at a `;` past the
	 * first byte, lower case, holding a `/`, trimmed — through
	 * wp_is_json_media_type()'s pattern
	 */
	public static function jsonMediaType(
		string $contentType,
	): bool
	{
		// WordPress tests strpos() for truth: a `;` as the first byte cuts nothing
		$value = strtolower(strpos($contentType, ';') ? explode(';', $contentType, 2)[0] : $contentType);
		
		return str_contains($value, '/')
			&& preg_match(
				'/(^|\s|,)application\/([\w!#\$&-\^\.\+]+\+)?json(\+oembed)?($|\s|;|,)/i',
				trim($value),
			) === 1;
	}
	
	/**
	 * A batch item's path as serve_batch_request_v1() reads it, through
	 * wp_parse_url(): PHP's parse_url() behind a placeholder scheme for a
	 * path from `//`, behind a placeholder authority too for one from `/`,
	 * else as sent — so a scheme and an authority before the path
	 * (`http://h/ns/r`, `//h/ns/r`, `http:/ns/r`, `h:80/ns/r`) are dropped,
	 * the fragment too, and each control byte reads as `_`. The route and
	 * the query, null for none; null when WordPress refuses the path, or
	 * when the route it reads lacks the leading slash every route has, so
	 * that no route matches it
	 *
	 * @return ?array{string, ?string}
	 */
	public static function itemPath(
		string $path,
	): ?array
	{
		// wp_parse_url()'s placeholders: parse_url() alone refuses `/a:80` and `//h/a:65536`, which WordPress routes
		$url = str_starts_with($path, '//') ? 'placeholder:' . $path : (str_starts_with($path, '/') ? 'placeholder://placeholder' . $path : $path);
		$parts = parse_url($url);
		// a path parse_url() refuses is an error to WordPress, and a route without its leading slash matches none
		if($parts === false || str_starts_with($parts['path'] ?? '', '/') === false)
		{
			return null;
		}
		
		return [$parts['path'], $parts['query'] ?? null];
	}
	
	/**
	 * A batch's sub-request as its route's handler sees it: its method, its
	 * route (itemPath()) under this site's REST prefix with its query, read
	 * as a request's URI is (uriOf(): an encoded `?` stays in the route, as
	 * WordPress matches it) beside the path as the item sent it, its query's
	 * parameters, its body as the form
	 * and the JSON, its headers — and the batch's caller, whom WordPress runs
	 * every sub-request as (Facts::derived()). Null for an item that runs
	 * nothing (itemPath())
	 *
	 * @param array<string, mixed> $headers
	 */
	public static function subRequest(
		Facts $facts,
		string $method,
		string $path,
		mixed $body,
		array $headers,
	): ?Facts
	{
		$item = self::itemPath($path);
		if($item === null)
		{
			return null;
		}
		[$route, $raw] = $item;
		$query = [];
		// WordPress's empty(): a query of '' or '0' sets no parameter
		if($raw !== null && $raw !== '' && $raw !== '0')
		{
			parse_str($raw, $query);
		}
		$names = [];
		foreach($headers as $name => $value)
		{
			// WordPress keeps a header by its name with `-` and `_` as one, a later such name in an earlier one's place, and reads
			// its values joined with `,` (WP_REST_Request::get_header()): each a scalar as PHP writes it, anything else empty
			$values = array_map(
				static fn(mixed $one): string => is_scalar($one) ? (string)$one : '',
				is_array($value) ? array_values($value) : [$value],
			);
			$names[str_replace('_', '-', strtolower((string)$name))] = implode(',', $values);
		}
		
		// the item's path as the batch sent it is the URI a payload rule reads decoded whole; at a dispatch the item is routed on that
		// path, not on the batch's route; a kernel older than derived()'s last arguments ignores them
		return $facts->derived(
			strtoupper($method),
			self::uriOf('/' . self::restPrefix($facts) . $route . ($raw === null ? '' : '?' . $raw)),
			$query,
			is_array($body) ? $body : [],
			$body,
			$names,
			'/' . self::restPrefix($facts) . $path,
			[self::OPTION_ROUTE => null, self::OPTION_METHODS => null],
		);
	}
	
	/**
	 * A URI read as the kernel reads a request's (Facts::decodeUri()); beside
	 * a kernel older than this module, which has none — another plugin's
	 * php-library loaded first — decoded once, as that kernel reads every
	 * URI. $facts is the kernel's Facts class, a test's stand-in for an
	 * older one
	 */
	public static function uriOf(
		string $raw,
		string $facts = Facts::class,
	): string
	{
		return method_exists($facts, 'decodeUri') ? $facts::decodeUri($raw) : $facts::decodeOnce($raw);
	}
	
	/**
	 * The REST routes a request addresses, as WordPress finds them: the
	 * path's spelling decoded once and, when that differs, twice (WordPress
	 * matches a percent-encoded prefix on the decoded path and decodes the
	 * capture again), the same with what follows a raw `#` (WordPress's
	 * router cuts REQUEST_URI at the `?` alone, and nginx hands the `#` on),
	 * then both as sent — WordPress matches REQUEST_URI with its dot
	 * segments and slash runs unresolved, which the server resolves to find
	 * index.php — and Apache's reading (Facts::pathResolvedFirst()); each
	 * with PATH_INFO behind a script also decoded and cut at its first `?`,
	 * as WP::parse_request() cuts PATH_INFO, which the server decoded
	 * (/index.php/wp-json/fx/v1/save%3Fx runs /fx/v1/save); then the
	 * URI as sent (sentSpellings()); each route also cut at its first
	 * newline, where WordPress's rewrite ends the route it captures
	 * (/%77p-json/fx/v1/save%0Ax runs /fx/v1/save); then
	 * `rest_route` from the query and the body; each ending
	 * in one newline also without it, since WordPress matches a route as
	 * `@^route$@i`, whose `$` ends before a final newline. At a dispatch, the
	 * route WordPress's REST server matched (matched()) alone, so read too
	 *
	 * @return list<string>
	 */
	public static function routes(
		Facts $facts,
	): array
	{
		$matched = self::matched($facts);
		if($matched !== null)
		{
			// the route the handler runs for, whatever the URI spells
			return str_ends_with($matched, "\n") ? [$matched, substr($matched, 0, -1)] : [$matched];
		}
		$routes = [];
		$path = $facts->path();
		// the path with its `#` tail: the first `?` of the URI as read is the raw one
		$tailed = Facts::normalPath(explode('?', $facts->uri, 2)[0]);
		// both as sent: decoded once, nothing resolved
		$sent = substr($facts->uri, 0, strcspn($facts->uri, '?#'));
		$sentTailed = explode('?', $facts->uri, 2)[0];
		$prefix = self::restPrefix($facts);
		$spellings = [$path, rawurldecode($path), $tailed, rawurldecode($tailed), $sent, rawurldecode($sent), $sentTailed, rawurldecode($sentTailed)];
		// Apache's reading, which resolves the path before it decodes it, where the kernel has it
		$first = method_exists($facts, 'pathResolvedFirst') ? $facts->pathResolvedFirst() : '';
		if($first !== '')
		{
			$spellings = [...$spellings, $first, rawurldecode($first)];
		}
		foreach($spellings as $spelling)
		{
			// WP::parse_request() cuts PATH_INFO, which the server hands it decoded, at its first `?`
			if(self::scriptOf($spelling) !== $spelling)
			{
				$spellings[] = explode('?', rawurldecode($spelling), 2)[0];
			}
		}
		$spellings = [...$spellings, ...self::sentSpellings($facts)];
		foreach($spellings as $spelling)
		{
			// the index rule `^wp-json/?$` matches before a final newline too
			foreach(str_ends_with($spelling, "\n") ? [$spelling, substr($spelling, 0, -1)] : [$spelling] as $one)
			{
				$route = self::routeIn($one, $prefix);
				if($route !== null && in_array($route, $routes, true) === false)
				{
					$routes[] = $route;
				}
			}
		}
		foreach($routes as $route)
		{
			// the rewrite captures the route with `(.*)?`, whose `.` stops at a newline, then untrails it; a CR is a character to PHP's PCRE
			$cut = self::untrailed(explode("\n", $route, 2)[0]);
			if(in_array($cut, $routes, true) === false)
			{
				$routes[] = $cut;
			}
		}
		// rest_route is a query var WP::parse_request() reads, from $_POST then $_GET, where the request may reach it
		// (frontController()); PHP fills $_POST on POST alone, and a batch's sub-request has no query vars of its own
		$bags = $facts->outer() === null && self::frontController($facts) ? (strtoupper($facts->method) === 'POST' ? [$facts->query, $facts->form] : [$facts->query]) : [];
		foreach($bags as $bag)
		{
			foreach(Kernel::pick($bag, 'rest_route') as $value)
			{
				// WordPress's empty(): '' and '0' address no route, and an untrailed '0' is the index
				if($value !== '' && $value !== '0')
				{
					$route = self::untrailed($value);
					$routes[] = $route === '0' ? '/' : $route;
				}
			}
		}
		foreach($routes as $route)
		{
			// not untrailed again: WordPress untrails before the newline, never after
			$bare = str_ends_with($route, "\n") ? substr($route, 0, -1) : null;
			if($bare !== null && in_array($bare, $routes, true) === false)
			{
				$routes[] = $bare;
			}
		}
		
		return $routes;
	}
	
	/**
	 * The path as the request sent it, never decoded, where the kernel has
	 * it (Facts::sentUri()): WordPress matches its rewrite on REQUEST_URI as
	 * sent before it tries it decoded, and hands the route on so spelled, so
	 * /wp-json/fx/v1/file/a%2Fb runs a wildcard route on `a%2Fb` — cut at
	 * the first `?` as WordPress cuts it, and at a `#` too. A batch's item
	 * is routed on its path as wp_parse_url() reads it (itemPath()), never
	 * decoded either
	 *
	 * @return list<string>
	 */
	protected static function sentSpellings(
		Facts $facts,
	): array
	{
		// a kernel older than this module keeps no URI as sent
		$raw = method_exists($facts, 'sentUri') ? $facts->sentUri() : null;
		if($raw === null)
		{
			return [];
		}
		if($facts->outer() !== null)
		{
			// subRequest() hands the item's path as sent behind the REST prefix
			$prefix = '/' . self::restPrefix($facts);
			$item = str_starts_with($raw, $prefix) ? self::itemPath(substr($raw, strlen($prefix))) : null;
			
			return $item === null ? [] : [$prefix . $item[0]];
		}
		
		return array_values(array_unique([explode('?', $raw, 2)[0], substr($raw, 0, strcspn($raw, '?#'))]));
	}
	
	/**
	 * The sub-requests of a WordPress batch — a request to `/batch/v1` whose
	 * `requests` list them (batchList()) — each as its route's handler sees
	 * it (subRequest(): POST when it names no method); none for an item that
	 * runs nothing, none for any other request, and none past BATCH_MAX
	 * (batchUnread())
	 *
	 * @return list<Facts>
	 */
	public static function batched(
		Facts $facts,
	): array
	{
		$list = self::batchList($facts);
		// a list WordPress's own validation refuses runs nothing
		if(is_array($list) === false)
		{
			return [];
		}
		$subs = [];
		foreach(array_slice(array_values($list), 0, $facts->limits()['batch_max']) as $request)
		{
			$sub = is_array($request) && is_string($request['path'] ?? null) ? self::subRequest($facts, is_string($request['method'] ?? null) ? $request['method'] : 'POST',
				$request['path'], $request['body'] ?? null, is_array($request['headers'] ?? null) ? $request['headers'] : []) : null;
			if($sub !== null)
			{
				$subs[] = $sub;
			}
		}
		
		return $subs;
	}
	
	/**
	 * Whether a request may reach WP::parse_request(), where rest_route and
	 * the REST method override take effect: on every server but for a script
	 * of SCRIPTS_NO_ROUTER reached without PATH_INFO, in every reading of
	 * the path (readings()), and that the server says runs where it says one
	 * (Facts::serverScript()). Such a script is one at the site's root, or one
	 * below it — a site at /blog — that the server says runs: Apache under
	 * WordPress's .htaccess runs a .php the site does not have as index.php,
	 * and nginx without fastcgi_split_path_info runs index.php for any path
	 * behind a `.php`, so a script's name alone tells nothing. $kernel is the
	 * kernel's Facts class, a test's stand-in for an older one, whose Facts
	 * say no script
	 */
	public static function frontController(
		Facts $facts,
		string $kernel = Facts::class,
	): bool
	{
		// beside a kernel older than this module the server's script is unknown, and the path alone answers
		$ran = method_exists($kernel, 'serverScript') ? $facts->serverScript() : '';
		foreach(self::readings($facts) as $path)
		{
			$script = self::scriptOf($path);
			// PATH_INFO behind the script, a script that runs the router, or a listed one the server does not run (a deleted one runs index.php)
			if($script !== $path || self::noRouter($script, $ran) === false || ($ran !== '' && $ran !== $script))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether a script is one of SCRIPTS_NO_ROUTER (frontController()): one
	 * at the site's root, or one under a home path that the server says runs
	 * ($ran, Facts::serverScript()) — a suffix alone never, as a script a site
	 * lacks runs index.php, which the server then names
	 */
	protected static function noRouter(
		string $script,
		string $ran,
	): bool
	{
		foreach(self::SCRIPTS_NO_ROUTER as $listed)
		{
			if($script === $listed || ($ran === $script && str_ends_with($script, $listed)))
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * Whether a script a path names may run itself rather than WordPress's
	 * front controller, in any reading of it or as the server says
	 * (scripts()): a `.php` other than index.php,
	 * which runs as sent where the site has it and the server splits
	 * PATH_INFO off, and anything under wp-content/, wp-admin/ or
	 * wp-includes/, whose index.php — named, or a folder's — is no front
	 * controller
	 */
	protected static function scriptMayRun(
		Facts $facts,
	): bool
	{
		foreach(self::scripts($facts) as $script)
		{
			if((preg_match('~\.php$~i', $script) === 1 && preg_match('~(^|/)index\.php$~i', $script) !== 1)
				|| preg_match('~/wp-(?:content|admin|includes)/~i', $script . '/') === 1)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * The script of every reading of the path (readings()), then the one the
	 * server says runs where the kernel has it (Facts::serverScript()):
	 * Apache's MultiViews runs /xmlrpc.php for /xmlrpc, which no reading
	 * names
	 *
	 * @return list<string>
	 */
	protected static function scripts(
		Facts $facts,
	): array
	{
		$scripts = array_map(self::scriptOf(...), self::readings($facts));
		$ran = method_exists($facts, 'serverScript') ? $facts->serverScript() : '';
		
		return array_values(array_unique($ran === '' ? $scripts : [...$scripts, $ran]));
	}
	
	/**
	 * Every path a server may run for a request, as the kernel's
	 * Facts::paths() reads them: path(), and where a raw `#` stands before
	 * the query, the path read with it as a character up to the first raw
	 * `?`, as LiteSpeed reads it, and Apache's, which resolves the path
	 * before it decodes it (Facts::pathResolvedFirst()). Read off the URI
	 * with what every kernel has, so an older kernel's Facts read the same
	 * way, Apache's where the kernel has it
	 *
	 * @return list<string>
	 */
	public static function readings(
		Facts $facts,
	): array
	{
		$first = method_exists($facts, 'pathResolvedFirst') ? $facts->pathResolvedFirst() : '';
		
		return array_values(array_unique(
			[$facts->path(), Facts::normalPath(explode('?', $facts->uri, 2)[0]), ...($first === '' ? [] : [$first])],
		));
	}
	
	/** a path's script as the kernel's scriptPath() cuts it: up to its first `.php` segment that a path follows, else the path */
	protected static function scriptOf(
		string $path,
	): string
	{
		return preg_match('~^.*?\.php(?=/)~i', $path, $match) === 1 ? $match[0] : $path;
	}
	
	/** whether a request addresses WordPress's batch route as the method it runs (appMethod()): the route answers POST alone */
	public static function isBatch(
		Facts $facts,
	): bool
	{
		return $facts->appMethod() === 'POST'
			&& array_filter(
				self::routes($facts),
				static fn(string $route): bool => strcasecmp($route, self::BATCH_ROUTE) === 0,
			) !== [];
	}
	
	/**
	 * A batch's `requests` where WordPress's WP_REST_Request::get_param()
	 * finds them: the JSON body when WordPress reads it as JSON, then the
	 * form, then the query — the first that sets it (isset(): null is not
	 * set), taken whatever it holds, as WordPress takes it. Null off the
	 * batch route, when none sets it, and when the JSON body that comes
	 * first went unread (batchUnread())
	 */
	protected static function batchList(
		Facts $facts,
	): mixed
	{
		// the route first: the body is read only for a batch
		if(self::isBatch($facts) === false)
		{
			return null;
		}
		$sources = [];
		if(self::jsonFirst($facts))
		{
			if($facts->jsonUnread())
			{
				return null;
			}
			$sources[] = $facts->json();
		}
		// the form as PHP parsed it: the batch route takes POST alone, so no body the kernel parses itself reaches it
		foreach([...$sources, $facts->form, $facts->query] as $source)
		{
			if(is_array($source) && isset($source['requests']))
			{
				return $source['requests'];
			}
		}
		
		return null;
	}
	
	/**
	 * Whether WordPress reads a batch's JSON body before its form: when its
	 * content type is one WordPress reads as JSON (jsonMediaType()), else
	 * whenever the adapter named no content type and handed a JSON body
	 */
	protected static function jsonFirst(
		Facts $facts,
	): bool
	{
		$type = $facts->headers['content-type'] ?? null;
		
		return is_string($type) === false || self::jsonMediaType($type);
	}
	
	/**
	 * Whether a request is a batch whose sub-requests the kernel did not
	 * read in full: the JSON body that comes first past JSON_CAP or
	 * JSON_VALUES_MAX (Facts::jsonUnread()), or a list past BATCH_MAX
	 * (batchOverflows())
	 */
	public static function batchUnread(
		Facts $facts,
	): bool
	{
		// the route first: the body is read only for a batch
		if(self::isBatch($facts) === false)
		{
			return false;
		}
		
		return (self::jsonFirst($facts) && $facts->jsonUnread()) || self::batchOverflows($facts);
	}
	
	/**
	 * Whether a batch lists more requests than BATCH_MAX, which WordPress
	 * itself refuses to run: a vpatch the unread ones may reach fails closed
	 * at no honest cost, where a body past JSON_CAP or JSON_VALUES_MAX,
	 * whose count WordPress would accept, is refused only where
	 * Kernel::REFUSE_UNREAD names UNREAD_UNPINNED
	 */
	public static function batchOverflows(
		Facts $facts,
	): bool
	{
		$list = self::isBatch($facts) ? self::batchList($facts) : null;
		
		return is_array($list) && count($list) > $facts->limits()['batch_max'];
	}
	
	/**
	 * Whether a batch the kernel could not read may have reached a vpatch:
	 * a sub-request runs as this request's caller, so `who` must take this
	 * caller in, and the kernel judges every vpatch on every sub-request it
	 * reads, so the rule reaches unless one of its entries is met by no
	 * sub-request (subMeets()). A rule with a `rest` condition (in a group
	 * too) names a REST handler and always reaches
	 */
	public static function batchReaches(
		array $rule,
		Facts $facts,
	): bool
	{
		$routed = false;
		$open = true;
		foreach((array)($rule['conditions'] ?? []) as $entry)
		{
			$entry = (array)$entry;
			$met = false;
			foreach(isset($entry[Ruleset::GROUP_ANY]) ? (array)$entry[Ruleset::GROUP_ANY] : [$entry] as $member)
			{
				$member = (array)$member;
				$routed = $routed || ($member['target'] ?? '') === 'rest';
				// asked until one member is met: the rest of the group reads nothing
				$met = $met || self::subMeets($member, $facts);
			}
			$open = $open && $met;
		}
		if($routed === false && $open === false)
		{
			return false;
		}
		
		// who alone, as Kernel::patched() judges it for this caller
		return Kernel::patched(['who' => $rule['who'] ?? '', 'conditions' => []], $facts) !== null;
	}
	
	/**
	 * Whether some sub-request of this batch can meet a condition
	 * (batchReaches()). Its method, route, query, body, JSON and headers are
	 * the sender's, so any condition on them can be met. A `path` is met
	 * only under the REST prefix (pathMeets()). The cookies, the uploads and
	 * an XML-RPC call are never a sub-request's own: such a condition is
	 * judged on an empty sub-request (batchProbe()), which reads of them
	 * what every sub-request reads
	 */
	protected static function subMeets(
		array $member,
		Facts $facts,
	): bool
	{
		$target = (string)($member['target'] ?? '');
		if($target === 'path')
		{
			return self::pathMeets($member, $facts);
		}
		foreach(self::BATCH_OWN_TARGETS as $own)
		{
			if($target === $own || str_starts_with($target, $own . ':'))
			{
				return Kernel::condition($member, self::batchProbe($facts)) !== null;
			}
		}
		
		return true;
	}
	
	/**
	 * Whether a `path` condition can hold on a sub-request (subMeets()),
	 * whose path is its route under the REST prefix: WordPress matches an
	 * item's path against its routes as sent, dot segments unresolved, so no
	 * item runs a script. `equals` and `in` need a value that is the prefix
	 * or lies below it; `prefix` one the prefix path starts with, or one
	 * below it; a `suffix` naming a `.php` file names that script, whose
	 * code no route's handler is. Any other test, and any with decode steps,
	 * a route can meet: it may end in or contain anything
	 */
	protected static function pathMeets(
		array $member,
		Facts $facts,
	): bool
	{
		$test = (string)($member['test'] ?? '');
		$given = $member['value'] ?? '';
		if(($member['decode'] ?? []) !== [])
		{
			return true;
		}
		if($test === 'suffix')
		{
			return is_string($given) === false || str_ends_with(strtolower($given), self::SCRIPT_SUFFIX) === false;
		}
		if(in_array($test, self::BATCH_PATH_TESTS, true) === false)
		{
			return true;
		}
		// folded as the condition is read: a caseless host reads every path so (Kernel::condition())
		$ci = ($member['ci'] ?? true) === true || $facts->caseless;
		$root = '/' . self::restPrefix($facts);
		$root = $ci ? strtolower($root) : $root;
		// `in` reads the texts of its list, none where the value is no list; `equals` and `prefix` one text,
		// anything else as ''
		$listed = is_array($given) ? array_filter($given, is_string(...)) : [];
		$values = $test === 'in' ? $listed : [is_string($given) ? $given : ''];
		foreach($values as $value)
		{
			$value = $ci ? strtolower($value) : $value;
			$under = $value === $root
				|| str_starts_with($value, $root . '/')
				|| ($test === 'prefix' && str_starts_with($root . '/', $value));
			if($under)
			{
				return true;
			}
		}
		
		return false;
	}
	
	/**
	 * An empty sub-request of this batch (subMeets()): what a condition on
	 * the cookies, the uploads or an XML-RPC call reads on any sub-request,
	 * whatever the item holds. Built once per request
	 */
	protected static function batchProbe(
		Facts $facts,
	): Facts
	{
		$uri = '/' . self::restPrefix($facts) . '/';
		// no route and no methods of a dispatch: a sub-request has its own
		$options = [self::OPTION_ROUTE => null, self::OPTION_METHODS => null];
		
		$build = static fn(): Facts => $facts->derived('POST', $uri, [], [], null, [], null, $options);
		
		return $facts->kept('batchProbe', $build);
	}
	
	/**
	 * The route after the first `/<prefix>` followed by a slash or the end,
	 * as WordPress's rewrite reads it, with case; null for none
	 */
	public static function routeIn(
		string $path,
		string $prefix,
	): ?string
	{
		$needle = '/' . $prefix;
		$at = strpos($path, $needle);
		while($at !== false)
		{
			$rest = substr($path, $at + strlen($needle));
			// `/wp-jsonx` is not the prefix: look further
			if($rest === '' || $rest[0] === '/')
			{
				return self::untrailed($rest);
			}
			$at = strpos($path, $needle, $at + 1);
		}
		
		return null;
	}
	
	/** a route as WordPress's untrailingslashit() leaves it; none is the index route */
	public static function untrailed(
		string $route,
	): string
	{
		$route = rtrim($route, '/\\');
		
		return $route === '' ? '/' : $route;
	}
	
	/**
	 * `shortcode:<tag>.<attribute>` as [tag, attribute]: split at the last
	 * `.`, as an attribute name holds none; the attribute lower-cased as
	 * WordPress lower-cases names — a name, a position (`0`, `1`, …) or `*`
	 * for every one. Null when the step is not one
	 *
	 * @return ?array{string, string}
	 */
	public static function shortcodeStep(
		mixed $step,
	): ?array
	{
		if(is_string($step) === false || str_starts_with($step, 'shortcode:') === false || strlen($step) > 200)
		{
			return null;
		}
		$rest = substr($step, strlen('shortcode:'));
		$at = strrpos($rest, '.');
		if($at === false)
		{
			return null;
		}
		$tag = substr($rest, 0, $at);
		$attribute = strtolower(substr($rest, $at + 1));
		
		return preg_match(self::SHORTCODE_TAG, $tag) === 1 && preg_match('~^(?:[a-z0-9_-]{1,100}|\*)$~D', $attribute) === 1 ? [$tag, $attribute] : null;
	}
	
	/**
	 * `block:<namespace/name>.<dot.path>` as [name, path], the path as the
	 * json: target walks one. Null when the step is not one
	 *
	 * @return ?array{string, string}
	 */
	public static function blockStep(
		mixed $step,
	): ?array
	{
		if(is_string($step) === false || str_starts_with($step, 'block:') === false || strlen($step) > 200)
		{
			return null;
		}
		[$name, $path] = explode('.', substr($step, strlen('block:')), 2) + [1 => ''];
		
		return preg_match(self::BLOCK_NAME, $name) === 1 && $path !== '' ? [$name, $path] : null;
	}
	
	/**
	 * Every `[<tag>` in a value with its attributes as WordPress reads them
	 * (shortcodeAttributes()): an occurrence not followed by a word character
	 * or a hyphen, its attribute text up to the first `]` less a
	 * self-closing `/` — get_shortcode_regex()'s third group — read in
	 * do_shortcode()'s view of the value and, where it holds markup, in the
	 * value as written too: a shortcode inside an element's attribute runs
	 * there. Every occurrence, an escaped `[[tag]]` too: a nested
	 * do_shortcode() sees only its content and may run one the whole value
	 * shows escaped. An attribute text that spans a tag WordPress rewrites
	 * first is not read in full; so is the rest past OCCURRENCES_MAX
	 * occurrences or ATTRIBUTES_MAX bytes of attribute text — the second value says so
	 *
	 * The view is the value after do_shortcodes_in_html_tags(): `&#91;` and
	 * `&#93;` written `&#091;` and `&#093;`, and the brackets inside every HTML
	 * element escaped (elementEnd()). So an occurrence inside an element is
	 * none there, and an attribute text runs on past a `]` inside one
	 * (shortcodeClose()). The view is never written out whole: the elements
	 * are walked once, in step with the occurrences, and only an attribute
	 * text is written as the view shows it (shortcodeShown()) — a value costs
	 * its length, whatever it holds, and no more memory than the texts read.
	 * $tag is one shortcodeStep() reads
	 *
	 * @return array{list<array<int|string, string>>, bool}
	 */
	public static function shortcodes(
		string $value,
		string $tag,
	): array
	{
		$found = [];
		$cut = false;
		$budget = self::ATTRIBUTES_MAX;
		$open = '[' . $tag;
		// not in the value as written: not in the view either, which adds no bracket and no byte a tag may hold
		if(str_contains($value, $open) === false)
		{
			return [$found, $cut];
		}
		// the two entities as the view writes them: any `&#91;` it holds is a bracket it escaped
		$text = strtr($value, ['&#91;' => '&#091;', '&#93;' => '&#093;']);
		$length = strlen($text);
		// the element the walk stands in or before, [$from, $to): none yet, and both past the end when none is left
		$from = 0;
		$to = 0;
		for($at = strpos($text, $open); $at !== false; $at = strpos($text, $open, $at + 1))
		{
			// the walk is written out here, not called: a value may hold millions of elements
			while($to <= $at)
			{
				$from = strpos($text, '<', $to);
				if($from === false)
				{
					$from = $length;
					$to = PHP_INT_MAX;
					
					break;
				}
				$shut = ($text[$from + 1] ?? '!') === '!' ? false : strpos($text, '>', $from + 1);
				$to = $shut === false ? self::elementEnd($text, $from) : $shut + 1;
			}
			$after = $at + strlen($open);
			// inside an element the view holds no bracket; `[tagx` and `[tag-x` are other tags
			if($from < $at || ($after < $length && strspn($text, self::WORD_BYTES, $after, 1) === 1))
			{
				continue;
			}
			$closing = self::shortcodeClose($text, $after, $budget);
			// no `]` outside an element after this one: none after a later one either
			if($closing === null)
			{
				break;
			}
			[$close, $grown, $rewritten] = $closing;
			$budget-= $close - $after + $grown;
			if(count($found) === self::OCCURRENCES_MAX || $budget < 0)
			{
				return [$found, true];
			}
			// a tag WordPress rewrites before it reads this text: what it reads there is not known
			$cut = $cut || $rewritten;
			$end = $close > $after && $text[$close - 1] === '/' ? $close - 1 : $close;
			$written = substr($text, $after, $end - $after);
			$found[] = self::shortcodeAttributes($grown > 0 ? self::shortcodeShown($written) : $written);
		}
		if(str_contains($value, '<') === false)
		{
			return [$found, $cut];
		}
		// the value as written: what an element's attribute holds runs there
		$length = strlen($value);
		for($at = strpos($value, $open); $at !== false; $at = strpos($value, $open, $at + 1))
		{
			$after = $at + strlen($open);
			if($after < $length && strspn($value, self::WORD_BYTES, $after, 1) === 1)
			{
				continue;
			}
			$close = strpos($value, ']', $after);
			if($close === false)
			{
				break;
			}
			$budget-= $close - $after;
			if(count($found) === self::OCCURRENCES_MAX || $budget < 0)
			{
				return [$found, true];
			}
			$end = $close > $after && $value[$close - 1] === '/' ? $close - 1 : $close;
			$found[] = self::shortcodeAttributes(substr($value, $after, $end - $after));
		}
		
		return [$found, $cut];
	}
	
	/**
	 * Where a shortcode's attribute text ends in do_shortcode()'s view of a
	 * value: the first `]` at or after $after that no element holds. With it,
	 * the bytes the view adds before it — four for each bracket an element
	 * holds, which it writes as an entity — and whether a tag WordPress
	 * rewrites first lies before it: an element, no comment and no CDATA
	 * section, that holds both brackets, whose attributes' shortcodes run
	 * first and are filtered through kses. Null when no such `]` follows.
	 * $after stands outside every element. Past $room bytes of the view the
	 * two are counted no further: the text is then longer than may be read,
	 * and only its end is looked for
	 *
	 * @return ?array{int, int, bool}
	 */
	protected static function shortcodeClose(
		string $text,
		int $after,
		int $room,
	): ?array
	{
		$grown = 0;
		$rewritten = false;
		$at = $after;
		$close = strpos($text, ']', $at);
		while($close !== false)
		{
			// the next element before the bracket: looked for no further than the bracket
			$from = $at + strcspn($text, '<', $at, $close - $at);
			if($from === $close)
			{
				return [$close, $grown, $rewritten];
			}
			$shut = ($text[$from + 1] ?? '!') === '!' ? false : strpos($text, '>', $from + 1);
			$to = $shut === false ? self::elementEnd($text, $from) : $shut + 1;
			$at = $to;
			if($from - $after + $grown <= $room)
			{
				$opening = substr_count($text, '[', $from, $to - $from);
				$closing = substr_count($text, ']', $from, $to - $from);
				$grown+= 4 * ($opening + $closing);
				$rewritten = $rewritten
					|| ($opening > 0 && $closing > 0 && self::elementRemark($text, $from) === false);
			}
			// the bracket is the element's: the next one after it
			$close = $close < $to ? strpos($text, ']', $to) : $close;
		}
		
		return null;
	}
	
	/**
	 * A text as do_shortcode()'s view shows it: the brackets inside every
	 * element written as `&#91;` and `&#93;`. The text starts and ends outside
	 * every element
	 */
	protected static function shortcodeShown(
		string $text,
	): string
	{
		$shown = '';
		$at = 0;
		$length = strlen($text);
		for($from = self::elementFrom($text, 0); $from < $length; $from = self::elementFrom($text, $at))
		{
			$to = self::elementEnd($text, $from);
			$shown.= substr($text, $at, $from - $at);
			$shown.= strtr(substr($text, $from, $to - $from), ['[' => '&#91;', ']' => '&#93;']);
			$at = $to;
		}
		
		return $shown . substr($text, $at);
	}
	
	/** where the next HTML element opens at or after $at: the next `<`, or the value's end when none is left */
	protected static function elementFrom(
		string $value,
		int $at,
	): int
	{
		$open = strpos($value, '<', $at);
		
		return $open === false ? strlen($value) : $open;
	}
	
	/**
	 * Where the HTML element that opens at $open ends, as wp_html_split()
	 * cuts one: a comment past its `-->`, a CDATA section past its `]]>`,
	 * anything else past its `>`, each at the value's end when unclosed
	 */
	protected static function elementEnd(
		string $value,
		int $open,
	): int
	{
		if(($value[$open + 1] ?? '') === '!')
		{
			if(substr($value, $open + 1, 3) === '!--')
			{
				return self::through($value, '-->', $open + 2);
			}
			if(substr($value, $open + 1, 8) === '![CDATA[')
			{
				return self::through($value, ']]>', $open + 9);
			}
		}
		$close = strpos($value, '>', $open + 1);
		
		return $close === false ? strlen($value) : $close + 1;
	}
	
	/** whether the HTML element that opens at $open is a comment or a CDATA section: WordPress rewrites neither */
	protected static function elementRemark(
		string $value,
		int $open,
	): bool
	{
		return substr($value, $open + 1, 3) === '!--' || substr($value, $open + 1, 8) === '![CDATA[';
	}
	
	/** the offset just past the first `$end` at or after `$from`, or the value's end */
	protected static function through(
		string $value,
		string $end,
		int $from,
	): int
	{
		$at = $from <= strlen($value) ? strpos($value, $end, $from) : false;
		
		return $at === false ? strlen($value) : $at + strlen($end);
	}
	
	/**
	 * A shortcode's attribute text as WordPress's shortcode_parse_atts()
	 * reads it, its own steps in its order: no-break and zero-width spaces
	 * as one space (not UTF-8: no attributes), its pattern's six forms, names
	 * lower-cased with a later one winning and a name empty() drops dropped,
	 * a positional value appended, stripcslashes() on every value, and a
	 * value with an unclosed element blanked
	 *
	 * @return array<int|string, string>
	 */
	public static function shortcodeAttributes(
		string $text,
	): array
	{
		$atts = [];
		$text = preg_replace('/[\x{00a0}\x{200b}]+/u', ' ', $text);
		if(is_string($text) === false
			|| preg_match_all(self::SHORTCODE_ATTRIBUTES, $text, $matches, PREG_SET_ORDER) < 1)
		{
			return $atts;
		}
		foreach($matches as $m)
		{
			if(empty($m[1]) === false)
			{
				$atts[strtolower($m[1])] = stripcslashes($m[2]);
			}
			else if(empty($m[3]) === false)
			{
				$atts[strtolower($m[3])] = stripcslashes($m[4]);
			}
			else if(empty($m[5]) === false)
			{
				$atts[strtolower($m[5])] = stripcslashes($m[6]);
			}
			else if(isset($m[7]) && strlen($m[7]) > 0)
			{
				$atts[] = stripcslashes($m[7]);
			}
			else if(isset($m[8]) && strlen($m[8]) > 0)
			{
				$atts[] = stripcslashes($m[8]);
			}
			else if(isset($m[9]))
			{
				$atts[] = stripcslashes($m[9]);
			}
		}
		foreach($atts as $name => $one)
		{
			// a `<` no `>` closes after it
			if(str_contains($one, '<') && preg_match('/^[^<]*+(?:<[^>]*+>[^<]*+)*+$/', $one) !== 1)
			{
				$atts[$name] = '';
			}
		}
		
		return $atts;
	}
	
	/**
	 * The attributes of every `<!-- wp:<namespace/name> … -->` opener or void
	 * block in a value, as WordPress's block parser reads a comment: each
	 * `<!--` on its own (a superset of the tokens WordPress reads one after
	 * another), a bare `wp:x` being `core/x`, the attributes `{` up to the
	 * first `}` that whitespace, an optional `/` and `-->` follow, decoded
	 * as json_decode() does; invalid JSON is none. At most OCCURRENCES_MAX
	 * of them and ATTRIBUTES_MAX bytes of attributes; past either the rest is not
	 * read, and the second value says so
	 *
	 * @return array{list<array>, bool}
	 */
	public static function blocks(
		string $value,
		string $name,
	): array
	{
		$found = [];
		$budget = self::ATTRIBUTES_MAX;
		$count = 0;
		$length = strlen($value);
		// the closing braces, found once: a brace that whitespace, an optional `/` and `-->` follow
		$braces = [];
		for($at = strpos($value, '}'); $at !== false; $at = strpos($value, '}', $at + 1))
		{
			$space = strspn($value, self::SPACE_BYTES, $at + 1);
			$after = $at + 1 + $space;
			if($space > 0 && substr($value, ($value[$after] ?? '') === '/' ? $after + 1 : $after, 3) === '-->')
			{
				$braces[] = $at;
			}
		}
		$brace = 0;
		for($at = strpos($value, '<!--'); $at !== false; $at = strpos($value, '<!--', $at + 1))
		{
			$i = $at + 4;
			$space = strspn($value, self::SPACE_BYTES, $i);
			// a closer (`<!-- /wp:`) carries no attributes
			if($space === 0 || substr($value, $i + $space, 3) !== 'wp:')
			{
				continue;
			}
			$i+= $space + 3;
			$word = self::blockWord($value, $i);
			$read = 'core/' . substr($value, $i, $word);
			$i+= $word;
			if($word > 0 && $i < $length && $value[$i] === '/')
			{
				$second = self::blockWord($value, $i + 1);
				$read = substr($value, $i - $word, $word) . '/' . substr($value, $i + 1, $second);
				$i+= 1 + $second;
				$word = $second;
			}
			$space = strspn($value, self::SPACE_BYTES, $i);
			if($word === 0 || $space === 0 || $read !== $name)
			{
				continue;
			}
			$i+= $space;
			$attrs = null;
			if($i < $length && $value[$i] === '{')
			{
				while($brace < count($braces) && $braces[$brace] <= $i)
				{
					$brace++;
				}
				// no closing brace: not a block comment
				if($brace === count($braces))
				{
					continue;
				}
				$attrs = substr($value, $i, $braces[$brace] - $i + 1);
				$i = $braces[$brace] + 1;
				$i+= strspn($value, self::SPACE_BYTES, $i);
			}
			if($i < $length && $value[$i] === '/')
			{
				$i++;
			}
			if(substr($value, $i, 3) !== '-->')
			{
				continue;
			}
			$budget-= strlen((string)$attrs);
			if(++$count > self::OCCURRENCES_MAX || $budget < 0)
			{
				return [$found, true];
			}
			$json = $attrs === null ? [] : Kernel::jsonOf($attrs);
			if(is_array($json))
			{
				$found[] = $json;
			}
		}
		
		return [$found, false];
	}
	
	/** the length of a block name's part at an offset — `[a-z][a-z0-9_-]*` — 0 for none */
	protected static function blockWord(
		string $value,
		int $at,
	): int
	{
		if($at >= strlen($value) || strspn($value, 'abcdefghijklmnopqrstuvwxyz', $at, 1) === 0)
		{
			return 0;
		}
		
		return 1 + strspn($value, 'abcdefghijklmnopqrstuvwxyz0123456789_-', $at + 1);
	}
	
	/**
	 * The XML-RPC call a request carries, as WordPress's server reads it
	 * (xmlrpc.php, IXR_Server::serve()): on a POST to a script ending in
	 * /xmlrpc.php in any reading of the path or as the server says
	 * (scripts()), the body as sent
	 * whatever its Content-Type, trimmed,
	 * through IXR_Message's reading (ixr()) — the method it names and each
	 * one system.multicall lists (IXR_Server::multiCall(), one level: a
	 * nested multicall runs nothing), and the parameters of the call and of
	 * each listed one. Null where no call runs: another script, another
	 * method, a body IXR_Message refuses or a message that is no
	 * methodCall; false where the kernel did not read it whole (unread()):
	 * past Facts::RAW_CAP, past XMLRPC_ELEMENTS_MAX, XML its reader does not
	 * follow, or no body to read. Read once per request
	 *
	 * @return array{methods: list<string>, params: list<list<mixed>>}|false|null
	 */
	public static function xmlrpcCall(
		Facts $facts,
	): array|false|null
	{
		return $facts->kept('xmlrpc', static function() use ($facts): array|false|null
		{
			if($facts->outer() !== null
				|| strtoupper($facts->method) !== 'POST'
				|| array_filter(
					self::scripts($facts),
					static fn(string $script): bool => str_ends_with(strtolower($script), self::XMLRPC_SCRIPT),
				) === [])
			{
				return null;
			}
			$raw = $facts->raw();
			// a call the kernel cannot see may be any call
			if($raw === null || strlen($raw) > $facts->limits()['raw_cap'])
			{
				return false;
			}
			$message = self::ixr(trim($raw));
			if(is_array($message) === false)
			{
				return $message;
			}
			$methods = [$message['method']];
			$params = [$message['params']];
			// the calls system.multicall runs, each with its own parameters
			if($message['method'] === 'system.multicall' && is_array($message['params'][0] ?? null))
			{
				foreach($message['params'][0] as $call)
				{
					if(is_array($call) && is_scalar($call['methodName'] ?? null))
					{
						$methods[] = (string)$call['methodName'];
					}
					if(is_array($call) && is_array($call['params'] ?? null))
					{
						$params[] = $call['params'];
					}
				}
			}
			
			return ['methods' => $methods, 'params' => $params];
		});
	}
	
	/**
	 * A message as IXR_Message::parse() reads it: the XML declaration taken
	 * out of the first 100 bytes and a DOCTYPE without a subset out of the
	 * first 200, a root of methodCall, methodResponse or fault, at most
	 * XMLRPC_ELEMENTS_MAX elements, then each tag as tag_open(), cdata()
	 * and tag_close() read it (ixrClose()) over the XML (xmlEvents()). Null
	 * where IXR_Message refuses the message or it is no methodCall, false
	 * where the reader does not follow it. What IXR_Message takes off the
	 * front is read past, never copied off: a message of RAW_CAP bytes is
	 * held once, beside the text of its largest value
	 *
	 * @return array{method: string, params: list<mixed>}|false|null
	 */
	public static function ixr(
		string $message,
	): array|false|null
	{
		$window = substr($message, 0, 100);
		$head = (string)preg_replace('/<\?xml.*?\?>/s', '', $window, 1);
		// a declaration that begins the message leaves the rest of the window at its end: the message is read from there; one in
		// the window's middle, which no client writes, is taken out as IXR_Message takes it, at the cost of a copy
		if(str_ends_with($window, $head) === false)
		{
			$message = trim(substr_replace($message, $head, 0, 100));
			$window = '';
			$head = '';
		}
		$from = strlen($window) - strlen($head);
		$from+= strspn($message, self::TRIMMED_BYTES, $from);
		// a DOCTYPE is taken off the next 200 bytes' start alone: read past the same way
		$window = substr($message, $from, 200);
		$from+= strlen($window) - strlen((string)preg_replace('/^<!DOCTYPE[^>]*+>/i', '', $window, 1));
		$from+= strspn($message, self::TRIMMED_BYTES, $from);
		$root = substr($message, $from, strcspn($message, "> \t\r\n", $from, 20));
		if($from >= strlen($message) || in_array($root, ['<methodCall', '<methodResponse', '<fault'], true) === false)
		{
			return null;
		}
		// WordPress refuses more by default; the xmlrpc_element_limit filter may raise it, so the rest is unread, not refused
		if(2 * self::XMLRPC_ELEMENTS_MAX < substr_count($message, '<', $from))
		{
			return false;
		}
		$state = ['contents' => '', 'type' => '', 'stack' => [], 'kinds' => [], 'names' => [], 'params' => [], 'method' => ''];
		$read = self::xmlEvents($message, static function(string $event, string $data) use (&$state): void
		{
			if($event === 'text')
			{
				$state['contents'].= $data;
			}
			elseif($event === 'open')
			{
				$state['contents'] = '';
				if($data === 'methodCall' || $data === 'methodResponse' || $data === 'fault')
				{
					$state['type'] = $data;
				}
				elseif($data === 'data' || $data === 'struct')
				{
					$state['kinds'][] = $data === 'data' ? 'array' : 'struct';
					$state['stack'][] = [];
				}
			}
			else
			{
				self::ixrClose($state, $data);
			}
		}, $from);
		
		return $read === false ? false : ($state['type'] === 'methodCall' ? ['method' => $state['method'], 'params' => $state['params']] : null);
	}
	
	/**
	 * IXR_Message::tag_close(): a typed value as WordPress gets it — an int
	 * as PHP's (int) reads its trimmed text, a double as PHP's (float) does
	 * (doubleOf()), a boolean '1' or '', a base64 decoded as base64_decode()
	 * does without strict, a string trimmed, an untyped value that is not
	 * blank as sent, a date as its trimmed text — added to the struct (under
	 * the open member's name) or the array open, else to the parameters; a
	 * name pushed, a member popped, the method name trimmed; the contents
	 * emptied whatever the tag
	 */
	protected static function ixrClose(
		array &$state,
		string $tag,
	): void
	{
		$contents = $state['contents'];
		$state['contents'] = '';
		$value = match($tag)
		{
			'int', 'i4' => (string)(int)trim($contents),
			'double' => self::doubleOf(trim($contents)),
			'dateTime.iso8601' => trim($contents),
			'string' => trim($contents),
			'value' => trim($contents) !== '' ? $contents : null,
			'boolean' => (bool)trim($contents) ? '1' : '',
			'base64' => (string)base64_decode($contents),
			'data', 'struct' => array_pop($state['stack']),
			default => null,
		};
		if($tag === 'data' || $tag === 'struct')
		{
			array_pop($state['kinds']);
		}
		elseif($tag === 'member')
		{
			array_pop($state['names']);
		}
		elseif($tag === 'name')
		{
			$state['names'][] = trim($contents);
		}
		elseif($tag === 'methodName')
		{
			$state['method'] = trim($contents);
		}
		if($value === null)
		{
			return;
		}
		$open = count($state['stack']) - 1;
		if($open < 0)
		{
			$state['params'][] = $value;
		}
		elseif($state['kinds'][count($state['kinds']) - 1] === 'struct')
		{
			// no member open: PHP reads the missing name as null, the key ''
			$state['stack'][$open][$state['names'] === [] ? '' : $state['names'][count($state['names']) - 1]] = $value;
		}
		else
		{
			$state['stack'][$open][] = $value;
		}
	}
	
	/**
	 * A double's text as the value a test reads: what PHP's (float) makes of
	 * it, as IXR_Message does — `1e3` is 1000, `500abc` 500 — in the fewest
	 * digits that read back as that double, written out up to 21 integer
	 * digits and down to 10^-6, past either as `1e+21`: the number a number
	 * test compares, the text a text test reads, the Node twin's alike; an
	 * infinite one INF or -INF
	 */
	public static function doubleOf(
		string $text,
	): string
	{
		$double = (float)$text;
		if(is_infinite($double))
		{
			return $double > 0 ? 'INF' : '-INF';
		}
		
		return Kernel::numberText($double);
	}
	
	/**
	 * A document's elements as libxml2 (PHP's ext/xml, which IXR_Message
	 * parses with) hands them to a handler — `open` and `close` with the
	 * tag, `text` with the character data between two tags, one event a
	 * run, its line ends folded to one `\n` and its references decoded (the
	 * five XML ones, numeric ones of any length to UTF-8; references()),
	 * CDATA as it is, line ends and all; comments and processing
	 * instructions skipped. A name is read as XML 1.0's and wider: an ASCII
	 * one as it allows, any byte past ASCII in it (where libxml2 refuses
	 * such a name, WordPress runs nothing). False where the document is
	 * anything else or not well formed: no UTF-8, a DOCTYPE, an unknown
	 * entity, a control byte, a tag closed out of order. The document starts
	 * at $from, and the bytes before it are held to the same UTF-8 and
	 * control-byte checks: what a client puts in an XML declaration is
	 * ASCII. It is never copied whole: a text run is read where it stands,
	 * and a run of references costs a few passes in C, never a call each
	 */
	public static function xmlEvents(
		string $xml,
		Closure $handler,
		int $from = 0,
	): bool
	{
		// UTF-8 whole, no control byte but tab and line ends, no U+FFFE or U+FFFF
		if(preg_match('//u', $xml) !== 1 || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F]|\xEF\xBF[\xBE\xBF]/', $xml) === 1)
		{
			return false;
		}
		$name = '[A-Za-z_:\x80-\xFF][A-Za-z0-9._:\x80-\xFF-]*';
		$length = strlen($xml);
		$open = [];
		$rooted = false;
		$at = $from;
		while($at < $length)
		{
			$run = strcspn($xml, '<', $at);
			if($run > 0)
			{
				$text = substr($xml, $at, $run);
				// outside the root only blanks, a reference no blank either; `]]>` is no text anywhere
				if(($open === [] && trim($text, " \t\r\n") !== '') || str_contains($text, ']]>'))
				{
					return false;
				}
				// the line ends folded first: a reference's `&#13;` is a carriage return as written
				$text = $open === [] ? null : self::references(self::lineEnds($text));
				if($open !== [] && $text === null)
				{
					return false;
				}
				if($text !== null)
				{
					$handler('text', $text);
				}
				// a value's text is held once, by the handler: a run of RAW_CAP bytes is not held twice while the next tag decodes it
				unset($text);
				$at+= $run;
				
				continue;
			}
			if(substr_compare($xml, '<!--', $at, 4) === 0)
			{
				$end = strpos($xml, '-->', $at + 4);
				$body = $end === false ? '' : substr($xml, $at + 4, $end - $at - 4);
				if($end === false || str_contains($body, '--') || str_ends_with($body, '-'))
				{
					return false;
				}
				$at = $end + 3;
				
				continue;
			}
			if(substr_compare($xml, '<![CDATA[', $at, 9) === 0)
			{
				$end = strpos($xml, ']]>', $at + 9);
				if($open === [] || $end === false)
				{
					return false;
				}
				// as it is, its line ends too: libxml2's push parser, which ext/xml runs, hands a CDATA section over unfolded
				$handler('text', substr($xml, $at + 9, $end - $at - 9));
				$at = $end + 3;
				
				continue;
			}
			if(substr_compare($xml, '<?', $at, 2) === 0)
			{
				$end = strpos($xml, '?>', $at + 2);
				// a declaration anywhere but the start is an error to libxml2
				if($end === false
					|| preg_match('/\G<\?(' . $name . ')(?:[ \t\r\n]|\?>)/', $xml, $target, 0, $at) !== 1
					|| strtolower($target[1]) === 'xml')
				{
					return false;
				}
				$at = $end + 2;
				
				continue;
			}
			if(substr_compare($xml, '</', $at, 2) === 0)
			{
				if(preg_match('/\G<\/(' . $name . ')[ \t\r\n]*>/', $xml, $tag, 0, $at) !== 1
					|| $open === []
					|| array_pop($open) !== $tag[1])
				{
					return false;
				}
				$handler('close', $tag[1]);
				$at+= strlen($tag[0]);
				
				continue;
			}
			// a start tag: its name, attributes each after a blank and named once, `>` or `/>`
			if(($rooted && $open === []) || preg_match('/\G<(' . $name . ')((?:[ \t\r\n]+' . $name . '[ \t\r\n]*=[ \t\r\n]*(?:"[^<"]*"|\'[^<\']*\'))*)[ \t\r\n]*(\/?)>/',
					$xml, $tag, 0, $at) !== 1 || self::xmlAttributes($tag[2], $name) === false)
			{
				return false;
			}
			$rooted = true;
			$handler('open', $tag[1]);
			if($tag[3] === '/')
			{
				$handler('close', $tag[1]);
			}
			else
			{
				$open[] = $tag[1];
			}
			$at+= strlen($tag[0]);
		}
		
		return $rooted && $open === [];
	}
	
	/**
	 * a text's line ends as XML reads them, `\r\n` and a lone `\r` one `\n`:
	 * two passes that each build their text at its size, where strtr()'s
	 * growing buffer holds twice a long one
	 */
	protected static function lineEnds(
		string $text,
	): string
	{
		return str_contains($text, "\r") ? str_replace("\r", "\n", str_replace("\r\n", "\n", $text)) : $text;
	}
	
	/** whether a start tag's attributes are each named once and hold only references libxml2 reads */
	protected static function xmlAttributes(
		string $attributes,
		string $name,
	): bool
	{
		preg_match_all(
			'/(' . $name . ')[ \t\r\n]*=[ \t\r\n]*(?:"([^"]*)"|\'([^\']*)\')/',
			$attributes,
			$pairs,
			PREG_SET_ORDER,
		);
		$names = [];
		foreach($pairs as $pair)
		{
			$value = ($pair[2] ?? '') . ($pair[3] ?? '');
			if(isset($names[$pair[1]])
				|| preg_match('/&(?!(?:lt|gt|amp|quot|apos|#[0-9]+|#x[0-9a-fA-F]+);)/', $value) === 1)
			{
				return false;
			}
			$names[$pair[1]] = true;
		}
		
		return true;
	}
	
	/**
	 * A text's references as the text they stand for: the five XML
	 * entities, a numeric one as UTF-8, its digits as many as sent (leading
	 * zeros included, as libxml2 reads them); null where an `&` opens none
	 * of them (a bare one, an unknown entity, `&#X41;`) or one names a code
	 * point XML allows no document (`&#0;`, a surrogate, past U+10FFFF).
	 * html_entity_decode() under ENT_XML1 decodes exactly those and leaves
	 * the others as written, so an `&` left over is a refused one; the `&`
	 * a reference stands for is held apart (\x01, a control byte no
	 * document holds) until then
	 */
	protected static function references(
		string $text,
	): ?string
	{
		if(str_contains($text, '&') === false)
		{
			return $text;
		}
		if(preg_match('/&(?!(?:lt|gt|amp|quot|apos|#[0-9]+|#x[0-9a-fA-F]+);)/', $text) === 1)
		{
			return null;
		}
		$decoded = html_entity_decode(
			(string)preg_replace('/&(?:amp|#0*38|#x0*26);/', "\x01", $text),
			ENT_QUOTES | ENT_XML1,
			'UTF-8',
		);
		
		return str_contains($decoded, '&') ? null : str_replace("\x01", '&', $decoded);
	}
}

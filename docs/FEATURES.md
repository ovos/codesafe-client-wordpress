# ovos codesafe for WordPress — the features in depth

The [README](../README.md) says how to install the plugin, what each switch
defaults to and what needs APCu. This document is the long version of each
feature: exactly what is read, what is sent, what never leaves the site, and
what codesafe does with it. Read it when a switch's one-line description is
not enough.

- [Connect](#connect)
- [Not-found requests](#not-found-requests)
- [Traffic rollups](#traffic-rollups)
- [Software inventory](#software-inventory)
- [Auto-update on codesafe's word](#auto-update-on-codesafes-word)
- [Code on codesafe's request](#code-on-codesafes-request)
- [The Shield](#the-shield)
- [Integrity scan](#integrity-scan)
- [Security events](#security-events)
- [What never leaves the site](#what-never-leaves-the-site)
- [Automatic, signed updates](#automatic-signed-updates)

## Connect

**Connect** under Settings → ovos codesafe fills in the codesafe URL and both
keys without anyone copying them — the flow of OAuth's authorization code
with PKCE (RFC 7636), with codesafe's operator as the one who says yes:

1. The admin types the codesafe address and presses **Connect**. The site
   draws a random *state* and a random *verifier*, keeps both for ten minutes
   in a transient tied to that WordPress user, and sends the browser to
   codesafe's `#/connect` page with the site's address and name, the address
   to come back to, the state, and the verifier's SHA-256 (the *challenge*) —
   all in the URL's fragment, which no web server logs.
2. In codesafe, an operator signs in and picks the site's project from the
   existing ones; codesafe adds the site's origin to the project's allowed JS
   origins when it is missing, and sends the browser back with a one-time
   code, valid for five minutes. **Cancel** sends it back with nothing.
3. The site checks the state against the one it kept for that user — an
   answer it did not ask for is refused — and posts the code and the verifier
   to codesafe, server to server, at the address the admin typed. codesafe
   burns the code on the first try and answers the keys only when the
   verifier's SHA-256 is the challenge.
4. The site saves the URL and both keys, ticks **Enabled**, and sends a test
   error; the page says which project it joined and what codesafe answered.

What the browser carries is a code nobody can use without the verifier, and
the verifier never leaves the site's server. With `CODESAFE_URL` or
`CODESAFE_API_KEY` defined in `wp-config.php` the connection is the server's,
and the page offers no **Connect**.

On a multisite network a site's administrator cannot point the codesafe
address at a private or reserved host, or at a port other than 80, 443 and
8080 (core's `wp_http_validate_url()`): the settings form keeps the stored
address and says why, **Connect** stops before anything is kept or posted,
and the test error and the code exchange go out with core's
`reject_unsafe_urls`, as `wp_safe_remote_post()` sends them. The page shows
the test's HTTP status alone. Whoever may manage the network may name such an
address, and so may a single site's administrator, whose codesafe may sit on
the same private network.

Connect needs a codesafe that has the `#/connect` page and the
`/api/v1/connect/exchange` door; with an older one, paste the project's keys
into the fields below the button instead.

## Not-found requests

With *Report 404s* on (the default; `CODESAFE_REPORT_404`), three kinds of
request for what this site does not have are reported as **access events**
(`kind: not_found`), apart from errors and never turned into issues:

- **Pages** WordPress resolved to a 404 — the path as the message, its query
  stripped. Static assets (a broken image, a stylesheet, a font) are noise
  and are not reported.
- **REST routes** the REST server has no handler for — WordPress's own
  `rest_no_route` answer, for an unknown path or a known one asked with a
  method it does not serve. The row names the route under the site's REST
  prefix (`404 Not Found: /wp-json/foo/v1/bar`) whatever spelling the request
  used, so `/wp-json/…` and `?rest_route=` are one group while the row's
  address keeps what was asked; `extra.namespace` names the registered
  namespace the route falls under. Empty says no such plugin here; a name
  says the plugin is here and that route is not (another version?). Another
  404 of a route that exists — a post id that does not — is no miss, and a
  sub-request inside a batch or an `_embed` is not reported. A miss asked
  with `_envelope`, which WordPress answers 200 with the 404 inside, is a
  row too (status 200, as answered); the rollups count it as an answered
  request.
- **admin-ajax actions** nothing handles — admin-ajax.php runs `admin_init`,
  every plugin's hooks with it, and then asks whether anything handles the
  action for this caller; when nothing does it answers `0` with status 400
  (an empty or non-scalar action is refused before `admin_init` and names
  nothing). The row keeps the one query
  parameter that names what was asked for, `404 Not Found:
  /wp-admin/admin-ajax.php?action=<action>` (the action cut to 64 characters,
  nothing else of the query); its status is WordPress's 400, and
  `extra.handler` says `none` — nothing handles the action, the plugin is not
  here — or `signed_in`: the action exists for signed-in users only and an
  anonymous caller asked for it, so the plugin IS here. The Shield's or a
  firewall's 403, or a handler's own answer, is no miss.

One budget serves the three: 30 reports a minute, so a hard scan cannot turn
the reporter into the flood it surfaces — the [traffic
rollups](#traffic-rollups) carry the full counts, these rows are the
samples. The site's box and the project's `report_404` switch in codesafe
both have to be on.

What codesafe does with them: they feed the attack waves and the offender
bar like any probe, and the CVE lane's PROBED count reads them —
`admin-ajax.php?action=<name>` for an ajax entry point, the namespace for a
REST one — so a vulnerability whose entry point a scanner is hunting reads as
probed on this site.

## Traffic rollups

Error reports alone have no denominator: "37 requests for pages this site
does not serve" reads very differently on 50 000 requests a minute than on
200. With rollups enabled, the plugin counts every request WordPress handles
into per-minute counters — request total, split by response status, HTTP
method, the *page type* WordPress resolved (front page, `singular/{post_type}`,
`archive/{taxonomy}`, search, login, admin, REST per registered namespace,
admin-ajax per registered action, …) and logged-in state —
and ships each completed minute as **one** small POST to codesafe. A
request answered 404 counts only as "matched nothing", which is exactly the
scanner-probe signal codesafe's attack detection reads as a rate.

The same fragment also carries **request-duration histograms**:
every request's wall time (PHP start to shutdown) counted into 12 fixed
buckets, per site and per page type, the fastest of them (up to 25 ms, where
most requests land) split once more into up to 5, 10 and 25 ms. codesafe reads them back as
≈p50/≈p95 trends with release markers and a slowest-pages table on its
PERFORMANCE panel — bucket counts only, so a raw timing never leaves the
site and the payload grows by a few hundred bytes a minute.

It also carries the **Shield's hit counters** — how many
requests each rule observed and how many it refused, per minute — which is
what the SHIELD band's hour, day and lifetime columns are made of, and what
the alarm judges a blocking rule by. Counts per rule id, nothing else.

What deliberately never travels: URLs, query strings, IP addresses, user
agents, cookies, or anything else request-derived — the counter names come
from a closed vocabulary WordPress itself defines, so the payload is
structurally incapable of carrying visitor data. A REST namespace or an
admin-ajax action enters a counter only when this site registered it
(`/rest/wp/v2`, `/admin/ajax/heartbeat`); a request for one it did not counts
as "matched nothing", like a 404 page. At most 40 distinct names of those two
families count in a minute, the rest under `/rest` and `/admin/ajax`: APCu is
finite, and a full one would undercount every counter.

It runs on **two switches** (either one off keeps the feature inert):

1. **In WordPress:** Settings → ovos codesafe → *Traffic rollups*, on by
   default; untick it, or lock it off in `wp-config.php`:

   ```php
   define('CODESAFE_ROLLUPS', false);
   ```

2. **In codesafe:** *Traffic rollups* (`rollups_enabled`) on the project, on
   for new projects. A project with it off answers 403: the site then counts
   and sends nothing for an hour, asks again, and the settings page says
   under the box since when codesafe refuses — so the two sides can be
   switched in either order.

Requirements and caveats:

- **APCu is required** (the `apcu` PHP extension, enabled for the web SAPI).
  Counters accumulate in APCu shared memory and one request per minute ships
  them; without APCu the feature is a silent no-op — no counting, no sends,
  no errors — because a WordPress host without shared memory could only
  produce undercounted numbers, and a wrong denominator is worse than none.
  The settings page says above the switch whether APCu is there.
- Requests served entirely by a page-cache plugin (or a CDN) before WordPress
  boots are not counted — cached traffic never reaches PHP. Probe traffic is
  never a cache hit, so the attack signal is unaffected.
- Overhead is one APCu increment set per request (sub-microsecond, no I/O)
  plus a single sub-second POST per minute of traffic, sent after the
  response went out.

## Software inventory

On whenever the plugin is connected to codesafe: the Shield's rules are
drafted from the findings the inventory opens, so a site without it is a
site the Shield cannot protect. It is still a **disclosure** — it names
exactly which plugins (and versions) a site runs — so it goes to the
project's own codesafe and nowhere else; `CODESAFE_INVENTORY` set to false
keeps it on the site, and codesafe answers `403` and stores nothing while
the project's CVE switch is off.

What one report contains, exactly: `platform` (`wordpress`), the core and
PHP versions, the `environment` every report carries (so codesafe keeps a
developer's copy on the production key apart from production), and up to
300 items of `{type: plugin|theme|mu-plugin, slug,
version, name, active}`. A plugin or theme also carries what WordPress's own
update check knows about it — the same numbers the Plugins and Themes screens
show, premium and GitHub-hosted plugins included, since every updater files
its version there: `latest` (the newest version offered, the installed one
when the check found it current, left out when the check never saw it),
`auto_update` (whether WordPress auto-updates it), `forced` (whether a
filter decides that instead, left out when none does), `source` (where its
updates come from: `wordpress.org` when the check's entry says so, else the
host of its `Update URI` header or of its own update server; left out when
nothing says — it never updates by itself, or was not checked yet) and
`package: false` when an update is offered without a download, which
WordPress cannot install by itself — commonly a commercial plugin whose
licence is not active. Whether a licence is paid or active is not knowable
from the site; where the updates come from is, and it is the honest proxy.
And one block says whether WordPress can auto-update at all here —
`updates: {allowed, blocked_by, checked_at, core_latest, core}`, `blocked_by` naming the first reason it
cannot (`file_mods` for `DISALLOW_FILE_MODS`, `updater_disabled`, `filter` for
the `plugins_auto_update_enabled` filter, `vcs` for a version-controlled
plugins directory), `checked_at` when WordPress last checked, and
`core_latest` the newest WordPress core its own core check knows — the
upgrade it offers, the installed version when core is current, left out when
the check knows neither or names a version off the shape. `core` is core's
own update policy (see [WordPress core](#wordpress-core)): `minor` and
`major` (WordPress's verdict for the next release of each kind — on
WordPress's cron run and in wp-admin what WordPress itself will hear, so a
plugin's filter answering after codesafe's override reads as `filter`),
`policy` (what decided `minor`: `default`, `option`, `constant`, `filter` or
`codesafe`), `constant` (`WP_AUTO_UPDATE_CORE` as defined, when core reads
it), `override` (codesafe's switch-on kept here and the box ticked, so it
answers), `kept` (the switch-on stored here, whatever the box — codesafe
settles an operator's TURN OFF on it), `forced` (the `auto_update_core`
filter's verdict, left out when none decides), `blocked_by` (`file_mods`,
`updater_disabled`, `vcs`, or `failed` for a failed update WordPress will not
retry: a critical one, or the very update on offer again from the same
installed version — a newer release than the one that failed is tried, and
with nothing on offer nothing waits), `failed` (that update — attempted
and installed version, its error code, critical, retry, when — never its
error data, which carries paths), `offer` (the minor release WordPress would
install by itself) and `checked_at` (its core check's time). No file paths, no
option values, no user data — the report says *what* is installed, never
where or how it is configured. codesafe's SOFTWARE list on the project shows
it: name, version, the latest version, vulnerabilities, auto-update — and
the core version beside the latest one.

When it ships: once a day (the heartbeat codesafe reads as "the sensor is
alive"), and after anything that changes the list — installs, updates,
(de)activations, deletions, theme switches, core updates, a changed
auto-update choice, a new update check — and when codesafe has something for
the site: every answer codesafe gives (to an error batch, a rollup, the
Shield's five-minute check) carries the project's *software version*, and a
version other than the one the last inventory answer carried sends the
inventory again, so an operator's pick reaches the site within minutes. A
version is settled once codesafe answers that send — a 2xx, or a refusal that
asking again would not change (400, 401, 403, 404, 422); a send codesafe does
not answer (a 5xx, a 429, a timeout) leaves it unsettled, and the same
version is asked for again only after 15 minutes, then 30, doubling up to a
day, until one is answered — a slow or failing codesafe is never asked on
every answer the site hears. Only a version in the shape codesafe sends
(letters, digits, `.`, `_`, `-`, at most 64 characters) is taken at all. The
change hooks only mark a flag; the actual gather-and-send runs at shutdown,
after the response went out, fire-and-forget with the same millisecond
bounds as every other call this plugin makes, so it can never slow a visitor
down; on a server without curl WordPress' own HTTP API sends it with a
one-second timeout; its socket transport may still wait up to ten seconds to
connect, once per pause, which a visitor waits for only where PHP cannot hand
the response out first (neither PHP-FPM nor LiteSpeed). Neither follows a
redirect, nor does any other send of the plugin that carries the key (the
hello, the test error, the release, the error batches without curl, CONNECT,
the scan report, the Shield's pull): the key goes to codesafe's URL alone,
and a 3xx counts as not answered. An
unchanged report is acknowledged by codesafe as a duplicate and costs one
timestamp update.

A report codesafe did not answer — nothing came back, a 5xx, a 429, a
redirect — is not lost: the change stays marked and the heartbeat is not
stamped, and the first request after a pause sends it again: 1, 5 and 15
minutes, then every hour until codesafe answers. The try is noted before
the report is gathered, so the requests after it wait its pause and a
request that dies sending still leaves it; two requests that read the note
in the same moment both send, and codesafe takes the second, the same list,
as that day's heartbeat. The look at the plugin and theme folders writes
its own two fields onto the note as stored when it writes, so a send
another request settled meanwhile stays settled. The settings page's
*Software inventory* line says when codesafe last answered the list, or since
when it has not, how many tries in a row, what the last one met (codesafe's
status, or the transport's own words — on a server without curl whose
WordPress cannot reach codesafe either, WordPress' error, such as a host
blocked by `WP_HTTP_BLOCK_EXTERNAL`) and when the next try is.

Software copied in past WordPress — rsync, git, Composer, SFTP — fires none
of WordPress's hooks. So at most every five minutes the end of a request
looks at the disk: the names in the plugin, must-use and theme folders and
each one's modification time, one level deep (a plugin's own folder changes
when a file directly in it is added, removed or replaced by a rename, as
rsync, git and Composer write), and the times of the active plugins' main
files and the active theme's `style.css` (its parent's too), where the
versions are. A look other than the last one sends the inventory. Between
two looks a request reads nothing on disk; a look costs one directory
listing per folder and one `stat` per entry and per watched file, plus one
option write. Not seen there: a file changed in place deeper inside a plugin
or theme, the main file of a plugin that is not active changed in place, and
themes in a folder registered beside `wp-content/themes`. Those wait for the
daily report, or for WordPress's own update check, which marks the list.

codesafe's nightly `security cve-sync` matches stored inventories against
the vulnerability feeds and keeps per-project findings: installed version,
the version that fixes it, CVSS, the CVE and its weakness class — and a
PROBED count when codesafe has already seen requests naming that plugin's
path, which is the "you run X *and* someone is looking for it" signal worth
acting on first. A finding is a case in the INBOX from the moment it is
probed; it resolves by itself when the inventory says the update landed.

## Auto-update on codesafe's word

The answer to an inventory report may name plugins and themes to auto-update,
each with its reason, and — in a list of its own, `auto_update_off` — ones an
operator switched off:

- **probed** — a plugin that is vulnerable **and** already being probed on
  this site, named while the project's own AUTO-UPDATE switch is on (off for
  new projects). Plugins only.
- **requested** — a plugin or theme an operator picked with **TURN ON** on the
  project's SOFTWARE list in codesafe. No project switch needed: the click is
  the decision.
- **both** — requested, and vulnerable and probed too.

With *Auto-update on codesafe's word* on (the default;
`CODESAFE_AUTO_UPDATE_VULNERABLE` locks it, the name kept from when it covered
the probed plugins alone), the plugin adds exactly those to WordPress' own
`auto_update_plugins` / `auto_update_themes` lists — the same toggles you flip
on the Plugins and Themes screens, kept in the network's options on a
multisite network, where WordPress's updater reads them — and reports each
switch-on as a `privileged_action` security event naming why ("auto-update
enabled for contact-form-7 (requested by an operator in codesafe)"). The next
inventory tells codesafe it took, and the SOFTWARE list then shows it on.

### WordPress core

codesafe may name WordPress itself (`core`), for the same reasons: an
operator's **TURN ON** on the project's SOFTWARE list, or a core
vulnerability codesafe saw requests shaped like its exploit for, while the
project's AUTO-UPDATE switch is on. For core that means **minor releases
only** — 7.1.2 to 7.1.3, never 7.1 to 7.2 — and the site decides at that
moment whether it may:

- **Nothing happens** where WordPress cannot update itself
  (`DISALLOW_FILE_MODS`, `AUTOMATIC_UPDATER_DISABLED`, a version-controlled
  site, a failed update WordPress will not retry), where a filter forces
  core's update off or another plugin's filter decides it, or where minor
  releases are on already — WordPress's own default.
- **Where WordPress's own switch decides**, the plugin sets it: the
  `auto_update_core_minor` option to `enabled` — the site's setting from
  then on, with or without this plugin (`wp option update
  auto_update_core_minor disabled` turns it off again).
- **Where `WP_AUTO_UPDATE_CORE` is `false`** in `wp-config.php`, the plugin
  keeps the switch-on (`ovos_codesafe_core_auto_update`: when and why) and
  answers WordPress's `allow_minor_auto_core_updates` question with yes —
  hooked last, on WordPress's cron run and in wp-admin only — **while the
  box is ticked**. Untick *Auto-update on codesafe's word* (or set
  `CODESAFE_AUTO_UPDATE_VULNERABLE` to `false`) and it stops at the next
  run; delete the option (`wp option delete ovos_codesafe_core_auto_update`,
  `wp site option delete` on a network) or deactivate the plugin and it is
  gone. The settings page says it under the box while it is kept. Majors
  are never touched: WordPress asks that question only for a release of
  the installed branch.

Each switch-on is a `privileged_action` security event: "auto-update
enabled for WordPress core, minor releases (requested by an operator in
codesafe) — WP_AUTO_UPDATE_CORE is false on this site, overridden for minor
releases only". Every such line codesafe's word caused (on, off, the override
and its withdrawal) names no request: it is applied at the end of whatever
request read the answer, and that visitor's address, page, session and
account had nothing to do with it. WordPress then installs the minor release at its own
twice-daily check, with its own compatibility and filesystem checks; the
inventory's `core` block says the new policy at once and the new version
once it landed. Not reported: whether WordPress has the filesystem
credentials to write — that shows up after the fact as a failed update.

**On is not updated.** Nothing is installed by this plugin: WordPress updates
from wordpress.org, or the plugin's own update server, on its own schedule —
twice a day — the way it would for a plugin you ticked yourself, and the
VERSION column shows when it landed. A site that cannot auto-update
(`DISALLOW_FILE_MODS`, the updater switched off, a version-controlled plugins
directory) says so in its inventory, and codesafe offers no button there.
Nothing is downgraded, deactivated or deleted.

**Off again only on an operator's word.** A plugin that later drops out of the
vulnerable set, or a request an operator withdraws before the site picked it
up, keeps its auto-update. What switches it off is an operator's **TURN OFF**
on the project's SOFTWARE list: the plugin takes that one entry out of
WordPress' `auto_update_plugins` / `auto_update_themes` list — every other
entry, the site admin's own choices included, stays — reports it as a
`privileged_action` ("auto-update disabled for contact-form-7 (switched off by
an operator in codesafe)"), and the next inventory confirms it. For WordPress
itself TURN OFF only withdraws codesafe's override (the kept
`ovos_codesafe_core_auto_update`); WordPress' own `auto_update_core_minor` and
`WP_AUTO_UPDATE_CORE` decide again, and codesafe never switches WordPress'
own security releases off. The hold lives in codesafe: while an operator's
OFF stands, codesafe names that item in no switch-on, the vulnerable-and-probed
path included. An item named both ways in one answer ends off. Unticking
*Auto-update on codesafe's word* stops both directions.

## Code on codesafe's request

codesafe reads a vulnerability where it can read the code. For a plugin or
theme from wordpress.org or a public repository it fetches the code itself;
the code of a **paid** plugin or theme is in no public source, and stands only
on the sites that run it. So the answer to an inventory report may carry
`code_wanted`: up to three asks, each naming one plugin or theme **this site
reported**, at **exactly the version it reported**, with up to 12 words to
look for. The plugin says in its hello (`code`) whether it answers them.

On whenever the inventory is sent; there is no settings box.
**`CODESAFE_CODE` set to `false` in `wp-config.php` keeps every code file on
the site**, and so does `CODESAFE_INVENTORY` set to `false`. The settings page
has a line, *Code on codesafe's request*, that says whether anything is asked
for.

What happens to an ask:

1. **It is checked against the site's own list.** An ask is kept only when it
   is well-formed and the site's own inventory holds that type and slug at
   that version. Anything else is dropped without a word: another version, a
   slug the site does not report, a must-use plugin, WordPress core. The list
   is asked again before every later step, so an update in between ends the
   ask.
2. **The list.** The item's own folder is walked, and one list is posted to
   `/api/v1/ingest/code`: for every code file (`.php`, `.phtml`, `.inc`,
   `.js`, `.mjs`, `.twig`, `.blade`) its path inside the folder, its size and
   the SHA-256 of its bytes, at most 3,000 files; under each word codesafe
   named, up to 50 files that hold it; and how many entries were left out, by
   why. A plugin that is a single file is that file alone.
3. **The files.** codesafe answers the list with the paths it wants. Only
   paths of the list this site sent are taken, at most 120 files and 6 MiB by
   the list's sizes; each is read again and sent gzip-compressed (base64 of
   the bytes on a host without zlib) only while its bytes still hash to what
   the list said. A file that changed is reported as `changed`, one that is
   gone as `gone`, and its bytes stay.

**Never listed, hashed or sent**, whatever the answer says:

- a file outside the asked item's folder: the folder comes from the site's own
  list, never from the answer, and every path is resolved again when it is
  read;
- a link to a file or to a folder, wherever it points, and an item whose own
  folder is a link;
- a file with a credential's name, in any case: `wp-config.php`, `.env` and
  `*.env`, keys and certificates (`*.pem`, `*.key`, `id_rsa` …), `config.php`,
  `settings.php`, `config.inc.php`;
- everything in a folder whose name starts with a dot (`.git`), or is
  `secrets`, `secret`, `credentials` or `certs` in any case. Such a folder
  is counted once and never opened;
- a file with a private key's first line (`-----BEGIN … PRIVATE KEY-----`)
  anywhere in its bytes;
- a file larger than 1 MiB;
- what a request never runs: the folders `assets`, `build`, `dist`, `vendor`,
  `node_modules` and `languages`, minified scripts and styles, `*.asset.php`;
- everything that is no code by its extension.

A folder called `config`, `configs` or `conf` is listed and sent as any
other: a plugin keeps code there (a page builder its shortcode maps). Every
line above holds inside it. Known and accepted, in one sentence: A PHP file
under `config/` with a name the name rule does not know and a password
written into it would be sent.

The three rule sets are codesafe's own, and a test compares them with its
source. They are the ones it applies to code it fetches from a repository,
with one difference: there those three folders are kept back.

**When it runs.** Never on a request's path: one step at the end of a
request, after the response went out, and only where PHP can let the visitor
go first (PHP-FPM, LiteSpeed) or in WordPress's own cron. On any other server
nothing is walked or sent. A step is half a second of the walk, or one post;
no post is larger than 256 KB, so a long list goes in up to 8 parts and the
files a few a post. One ask is worked on at a time, under a lock.

**Limits the plugin keeps, whatever the answer says:** 6 asks begun in a day,
12 kept, an ask dropped 7 days after it was heard; a post codesafe does not
answer is made again after 1, 5, 15 and 60 minutes; a post it refuses ends
the ask; an ask named again starts nothing. A walk looks at no more than
20,000 names and goes no deeper than 32 folders; a list that stopped at a cap
says it is not whole.

**What it costs.** Measured on a plugin of 2,001 PHP files, 20 MiB with its
styles, images and bundles: the walk, with six words looked for, took 0.09 s
in one request on Linux and 0.97 s in two requests on a Windows development
machine (the half-second budget, `Code::BUDGET_MS`, cut it once), with no
step using more than 2.2 MiB of memory; the list went in one post of 225 KB
and the 120 files in two (260 KB and 69 KB). While a list waits for its post
the plugin's option holds it — 295 KB for 2,001 files — in a row WordPress
does not load with every request. A request with nothing to do reads that
one option and ends.

Kept in the option `ovos_codesafe_code` (and its lock,
`ovos_codesafe_code_lock`); uninstalling removes both.

## The Shield

A CVE in code you run — a plugin, a theme, WordPress itself, any part of
the application's source — has a window: from the day it is public until
the day you update. Scanners read the same advisories you do, and the exploit
usually arrives before the patch is out or before you get to it. The Shield
closes that window with a **request-side match**, run by this plugin before
WordPress does anything: codesafe drafts the exploit's request shape from
the CVE's fix commit or advisory, tests it against real traffic, and every
site with an open finding of that CVE pulls the rule and matches its
requests against it — automatically, nobody has to approve it.

**On by default; codesafe decides.** The Shield pulls the rules and
matches every request. A rule in **observe** reports a match to codesafe as
a `shield_observe` security event — the rule, the CVE, the matched fragment
capped at 200 bytes and never a secret (below), the address — and the
request is served. A rule set to
**block** answers 403 and reports `shield_block`, with an `X-Shield-Rule`
header naming the rule. Which rules may block is codesafe's word: the
project's Shield switch (block, observe or off) and each rule's mode — and a
rule can be switched off on one project alone. codesafe sets a rule to block
at once only when two independent drafts of it agree on the request it
targets and its guard fits the fix — a capability every administrator holds,
or for a forged request a nonce; every other rule observes first. On the site, three constants
are the server's own say, read on every request and never cached with the
rules: `CODESAFE_SHIELD_DETECT` false stops the matching,
`CODESAFE_SHIELD_ENFORCE` false stops the blocking, and `CODESAFE_SHIELD_KILL`
switches the whole Shield off with no network at all — for a host that must
never call home, or the moment a rule misbehaves and codesafe cannot be
reached. The site tells codesafe when the kill constant is set.
The stage in the must-use plugin and the plugin's own stage read the kill
constant themselves, so they judge nothing from the same request on, also where
the plugin could not rewrite the Shield's consent file. The stub PHP prepends
runs before `wp-config.php` and cannot know a constant: where that file could
not be rewritten it still judges by it, and the settings page says so on its
"off" line, with what to repair.

**What is read per request:** the path and query string, the user agent, the
address — and the request body only while a *body rule* is live for this
site (form fields as `name=value` lines, other bodies up to 8 MiB, PHP's
default `post_max_size`; past that a body rule observes the request as
unread instead of letting it through).
Nothing of it is stored, and the one part sent is the matched fragment — never
where a secret could be it: a rule that reads any cookie, a header or a
parameter named like a secret, or a parameter by a wildcard name reports no
fragment, nor does a `uri` rule on a request whose query carries a
secret-named parameter, nor a `body` rule on a body that holds one or can be
read only raw. What is sent is scrubbed of secrets by text as an error message
is, so a pattern that matched a form does not carry the `pwd=` beside the
match.

**How a rule reads it:** a `uri` rule matches the query as sent and as PHP's
`$_GET` reads it, every `+` a space, so a rule on `union select` meets
`union+select`. A `url` decode step reads a value both as `rawurldecode()`
and as `urldecode()` does, and a `base64` step as an application's
`base64_decode()` does, bytes outside the alphabet skipped. A `json:`
condition reads any body that parses as JSON and is neither a form nor
multipart, whatever its Content-Type says, since a handler may decode
`php://input` itself. A `path` condition reads the path also without its
trailing slash (WordPress's REST server routes `/x/` as `/x`) and as
Windows runs it — `\` read as `/`, each segment's trailing dots and spaces
and `::$DATA` gone; a `not_` test reads the path as sent. The login name a
`wp-login.php` POST tries is counted for the same spellings, and for the
script in any case. A virtual patch's `request:` condition reads the query's and
the form's values, then whatever PHP's `$_REQUEST` holds beside them — the
cookies, on a host whose `request_order` takes them in. A JSON body is
decoded up to 4 MiB (4,194,304 bytes; past 1 MiB only while it holds at most
131,072 values), and a PUT, PATCH or DELETE form up to 1 MiB (1,048,576
bytes), which PHP leaves out of `$_POST` and the kernel parses itself; a POST
form is read whole, as PHP parsed it, and the uploads' contents within a
16 MiB budget for the whole request. The kernel cannot see past these caps.
A larger body sent to the handler a blocking virtual patch pins, where a
condition of the patch reads that body, is taken to carry what the patch
looks for and refused, an honest large save included: the application
reads the body whole, and padding must not turn a block into an observe.
Its report says `reason: unread` and names no matched fragment, and
codesafe accuses no one with such a refusal. On any other handler such a
rule only observes it.

**Where the rules live:** the kernel pulls `GET /api/v1/shield` from codesafe
every five minutes as a conditional request (a `304` costs nothing) — at the end
of the first request after an update, where the plugin's note of the version
whose pull codesafe last answered (`ovos_codesafe_shield_pulled`) names another
version or none: an older version pulled the record without the kinds this one
asks for, such as the trials and the sign-in forms' fields, and a write of this
version (a vouch) may have saved it with every field since; a minute after each
failure, as any pull — and caches
the ruleset in APCu and in a file under `wp-content/ovos-codesafe/` behind a
deny `.htaccess` — the file alone on a host without APCu. Only a kernel that
names this version's kinds forces that pull: a request that began before the
update, the older kernel loaded, forces nothing, and the next one does. The
note is kept in APCu too, where the store has it; where neither the option nor
APCu holds it, the pull is forced once a minute at most, the wait after a
failed one. After a rollback and forward again the note still names this
version, but the record the older version wrote carries no revision, which
every write of this version's kernel adds: the note is forgotten then, in the
option and in APCu, before the request writes anything onto the record (a
vouch would give it a revision), and the pull is forced once. The file's name is
drawn at random, and so is its second copy's beside it (`<name>.second`, written
whole before the file is written in place, and read where the file is
half-written: no pull renames a file); every other file in the directory begins
with a PHP `exit`, so a server that ignores `.htaccess` (nginx, IIS) serves
nothing from it; the settings page warns there, and the `CODESAFE_STORE_DIR` constant moves
the store to a directory outside the document root (the prepend stub stays
where PHP's configuration names it). The ruleset kept there is sealed, an
HMAC under a key derived from the project key over every field of it, the
kernel's modules among them, and a record not sealed under this site's key is
ignored as if there were none. That stops a record written by something that
can write the store but cannot read its directory, by another site sharing the
APCu pool, by an earlier plugin version or another kernel, or pulled under
another API key. It does not stop code that runs as the web server's own user:
that code can read the consent file, which holds the seal key, and the API key
in the site's options too. The request that finds such a record is not judged
by it and pulls the ruleset whole; the settings page says so meanwhile. A
copy in APCu that does not read under the key — another application's entry
under the same name — never stands in for a file that does: the file's
record is put back into APCu. A sealed record with fewer writes than the one
a request judged by, and pulled no later — an old copy written back over one
of the two — never replaces it. A pull whose file write another process's
lock holds off keeps the rules it brought in APCu, which the layers judge
by, and the next pull a minute later writes them to the file. The
layers before WordPress judge by the consent file the plugin rewrites when a
setting or the API key changes. It is written whole to a temp file beside it
and renamed into place, so a request never reads it half-written (where the
rename fails, on Windows while another process has the file open, it is
written in place and a reader that catches it so reads it again); a consent
that still cannot be read leaves the layers the ruleset the store holds, and
a rewrite keeps that ruleset's name and leaves the store no other ruleset.
Nothing in it depends on the host name a request came in under: the APCu
prefix comes from the home URL as the database stores it, not as a
`WP_HOME` built from the request gives it, and from the install's directory,
which keeps a copy of a site apart from it on one server (the prefix changes
once with this version: the rules are read again from the file, the rate
counters start over); the consent keeps up to eight
login cookie names, one for each host such a site URL is built for. Where it
cannot be rewritten (its owner or
permissions changed, a read-only filesystem) the settings page's Shield status
says so, and a layer that cannot read the rules leaves every request to
`plugins_loaded`. A ruleset file the web server may not write in place —
another user's, readable or not, as a deploy or a restore as root leaves it
— is replaced by the next pull wherever the store's directory can be
written, and nothing is said of it. Where the directory cannot be written
(its owner changed after setup: a deploy as another user, a restore, a
hardening script), or the file refuses the pull's record all the same (one
made read-only on Windows, which renames nothing over it), the layers before
WordPress judge by the record they read there last, or by none. The
plugin's own stage then keeps its rules in the system's temp directory:
always where the directory cannot be written, and from the pull whose write
the file refused (noted in the `ovos_codesafe_shield_store` option, written
when that changes) until a later pull's write takes, each pull trying the
file again. A pull codesafe does not answer notes nothing. The plugin's
stage takes an earlier layer's verdict only where that layer judged by the
plugin stage's own file, by the same rules, or by rules pulled no earlier
than the plugin stage's; otherwise it judges the request again, from the
request after its pull, and drops the earlier layer's reports. The Shield
status and Site Health's test of the store say it with the folder and the
fix, and the hello says `shield_store` and `shield_prepend` off until the
store takes the rules again. A
codesafe that goes
silent for a day lifts the rules: a stale shield is not a shield. Of what
codesafe serves a site keeps at most 25 match and rate rules, 100 virtual
patches and 5 000 threat addresses — the rest is dropped — and no match rule
that would refuse an ordinary visitor: one that holds on the home page asked
by a current browser with no body, or an address range wider than a /8 (IPv6:
a /32). A match rule is one of `uri`, `ua`, `ip` or `body` with `equals`,
`prefix`, `contains`, `cidr` or a **regex** — the same grammar the JS side and
codesafe's own screen run, conformance-tested in all three. The regex runs in
PHP's PCRE, which backtracks, so a pattern that could run slow is dropped:
among them a group repeated without a bound (`(?:ab)+`), a count of two or
more without a max (`a{2,}`) and a letter escape PCRE does not know (`\y`).
Every value a quantified regex reads is charged to one budget per request,
every rule together, weighted by the pattern's cost: 160 MiB with PCRE's JIT,
as PHP runs by default; without it 9 MiB for a pattern it runs in a line and
8 KiB for one it backtracks. A value past it, one cut where it is too long to
read whole, or one PCRE gives up on is not read, and the rule observes the
request with the reason `unread` — never "no match"; past the budget of a
pattern PCRE runs in a line the visitor sent more than any request may read,
and a blocking rule refuses the request with that reason.

**It fails open, always.** A rule the engine cannot run, a codesafe that does
not answer, a store that cannot be written, an error of any kind — the request
is served as if the Shield were not there. The Shield may never be why a page
does not load.

**Rules are temporary by construction.** A finding rule exists only while a
live CVE finding on this site justifies it: update the plugin, and the rule
leaves the next pull by itself. A rule a person writes by hand in codesafe
carries an expiry or a name and a note — every rule either expires or is
accountable. A rule past its expiry is left out from the next request in
every layer, by codesafe's clock (the pull's `generated_at` against the
site's), not only once a pull brings a ruleset without it.

**The alarm.** A blocking rule can be wrong — a pattern wider than the fix
that refuses an editor's save, a user-agent fragment shared with a partner's
webhook. codesafe watches every blocking rule's refusals: signed-in requests
refused, a spread of addresses that is a real share of the site's traffic,
addresses with no attack history. A rule codesafe set to block by itself is
switched back to observe automatically when its refusals reach that share of
the traffic — the one signal an attacker cannot produce. The other two, and
any signal on a rule a person set to block, raise an Urgent case in the INBOX
with one action — **SET TO OBSERVE** — and page the project's mail and chat.
codesafe's SHIELD tab shows every rule's side effects of the last day and can
switch a rule off on one project alone (**OFF HERE**). The sites stop refusing
with their next report to codesafe, at the latest at the next five-minute pull.

**An administrator stops a machine's block on this site, only by confirming
it.** A rule codesafe set to block by itself — its drafts agreed, its evidence
or a sweep's guard decided — comes with the capability a user must hold to
override it on this site (`trial`'s `can`): one role above the attacker the
advisory names, never below `edit_posts`, and none where the attacker may be an
administrator or the attack runs in the victim's own browser. A rule a person
set to block never carries one. Such a rule refuses every request it matches at
the earliest layer that can judge it, as any block does — a signed-in user's
own request included. Nothing a request carries switches it off.

**A browser session the plugin saw proven.** At `plugins_loaded`, on a request
whose login cookie WordPress proved — its session checked and the cookie
naming that very user — and whose user holds `edit_posts` on the site, the
plugin vouches for that browser session in the sealed ruleset: the session is
told apart by a keyed hash of the cookie's value — HMAC-SHA256 under the key
the ruleset is sealed with, over the host the request named and the value; the
record keeps only its SHA-256, never a user id — made the same way before
WordPress, at the must-use stage and at `plugins_loaded`. A vouch holds for 12
hours and is written at most once an hour per session; the record keeps 50
sessions at most. REST and XML-RPC calls, Ajax (the heartbeat among them) and
cron never vouch, and neither do the layers before the plugin: a login cookie
anyone can make up never writes the record. An offer therefore exists only for
a refusal after that browser session was seen proven once. Beside the record,
in an option of its own (the network's on a network), the plugin notes whose
session it vouched for — the user's id and the SHA-256 of WordPress's session
token — for the vouch's 12 hours, written at most once an hour, and read only
where an offer is shown or pressed or a session is vouched for anew. One user's
browser sessions are vouched for three at a time: before a fourth is, the oldest
of the others is taken back with its offers, so one account's many sign-ins
never crowd out another user's offer; a session WordPress no longer holds goes
first. A sign-out, a session WordPress destroys (its sessions in the user meta
changed: Log Out Everywhere, a new password), a deleted user, and a role set,
added or removed (`set_user_role`, `add_user_role`, `remove_user_role`) that
leaves no `edit_posts` take the session's vouch back at once, and every offer
it kept (the kernel's `unvouch()`), freeing its places among the record's
twenty; a session store other than the user meta tells no hook, so its ended
sessions go at their user's next sign-in. A user who lost `edit_posts` by any other route
— a capability taken on its own, a role editor — loses every session's vouch at
the first page they open while one is still vouched for. A vouch the record did
not take — another process held its lock — is not asked again for an hour;
without APCu the plugin keeps that in a transient by the session's key.

**The offer.** When the refused request came from a vouched browser session
and says it was sent from this site's own pages on purpose
(`Sec-Fetch-Site: same-origin`, `Sec-Fetch-Mode` `navigate`, `cors` or
`same-origin`, and `Sec-Fetch-Dest` `document` or `empty`), the refusal keeps
an offer in the sealed ruleset: the rule, the decision it is served under, the
session's key, the method and the path (200 bytes at most, any byte outside
printable ASCII and `&` written `%XX`), whether it
carried a query and whether a form body — never what —, the names of the fields
the rule read (three at most), the path of the page of this site it was sent
from where its `Referer` names one, and when. No layer checks the cookie for it
or keeps the cookie. An offer holds for an hour, until codesafe serves the rule
under a new decision, or until it is answered; the record keeps one per rule
and session, three per session (its oldest leaves for a new one), none within
10 seconds of the session's last, 20 at most. A request with no login cookie,
from another site, an image or a script a page loads by itself, or refused by
a rule a person set keeps none. On a network the must-use stage of a site other
than the main one keeps none, since no adapter runs there to show it; before
WordPress, where the site is not known yet, such an offer is listed with its
site for the network administrator. With BASIC coverage on a network, nothing
running before WordPress, a refusal on a site other than the main one is
therefore never offered: the settings page's coverage row says so. The layers
before the plugin write the offer to the record file, then, under the record's
lock, to its copy in memory (APCu) where that copy is older, so the list and
the next pull keep it even where the file is damaged after. Only a refusal
whose login cookie the record vouches for can have kept an offer: any other
takes no lock.

**Who answers.** Only a user who could switch the plugin off anyway:
`activate_plugins` on a single site; on a network `manage_network_plugins`,
because one record judges every site of the network and one answer counts for
all of them. That holds whatever capability the rule names, and the rule's own
must be held too. A block is stopped here only for a refusal of such a user's
own browser: the user it was refused for must hold that capability on the site
as well, asked when the row is shown and again when it is pressed. Any other
user's refusal — an editor's — is read-only: it is stopped in codesafe, or by an
administrator who sends the same request from their own browser, which then
keeps an offer of its own. A script that runs in such a user's browser gains
nothing from the buttons it could not take already; a script in anyone else's
browser cannot put a Stop button before an administrator. A script on a page of
the site that waits for the user's next click sends the same request headers as
a real press, so no header is the protection.

**What the admin shows.** The next admin page shows one notice
(`admin_notices`, and `network_admin_notices`), only to a user WordPress signed
in by the login cookie. A user who may answer sees every offer that holds, a
row each, first whose it is — "From your browser", or "Refused for" and the
user's login, display name (as WordPress's own screens show it: the entities
WordPress stored read once — "Tom & Jerry", stored as `Tom &amp; Jerry`; its
direction controls — overrides, isolates, marks, as characters or entities —
left out, of a name made valid UTF-8 first: a broken byte reads as U+FFFD, so
bytes around a control never close up into another; an entity the reading leaves, such as a typed `&amp;rlm;`, shown as
written; its first 120 characters) and roles, or "a signed-in session WordPress no longer
knows" —, the time in the site's time zone, the rule's number, its CVE and its
finding, on a network the site; then what the browser sent, labelled and quoted
as that, never as the plugin's own words: "Request, as the browser sent it" with
the method and the path (its first 120 characters), "with a query", "with a form
body", "the rule read" and the field names, and "Sent from, as the browser sent
it" with the page (its first 120 characters). Every value is escaped as written:
an entity in a path or a `Referer` reads as its characters, never as the one it
names. The rows are grouped by the user each was refused for: each user's
first row, then one line, "N more refusals for … in the last hour", with the
rest folded under it, so one user's nine — three sessions, three offers each —
read as one row; a user's own notice folds the rows of their browser alike. The
notice shows three users' entries, then "and N more: see Settings → ovos
codesafe", where the settings page lists them all. A row has its Stop
button only while the user it was refused for is still there, the WordPress
session that sent it still holds (`WP_Session_Tokens`) and that user may switch
the plugin off and holds the rule's capability on the site the path is under,
and only where someone here could switch the Shield off: not where a must-use
plugin or the configuration loads the plugin (it is not active in the plugins
list), nor where a `CODESAFE_SHIELD_DETECT` or `CODESAFE_SHIELD_ENFORCE`
constant holds the Shield on. Such a row says why instead ("Not offered to stop:
…"; for a user who may not switch the plugin off, that the block can be stopped
in codesafe, or here by an administrator who sends the same request from their
own browser) and has **Dismiss** alone. Otherwise: "codesafe's Shield refused
this request. Stop blocking it only if it was work someone here meant to do: the
request then goes through on this site for everyone, visitors who are not signed
in included, and the rule only reports it for 30 days, or until codesafe sets it
again. If no one here meant to send it, dismiss it: a link, an image or a script
on a page can make a browser send a request its user never chose." (on a
network: on every site of this network); a primary button **Dismiss** and a
secondary one, **Stop blocking this here** (on a network **Stop blocking this on
every site**). Below the rows: codesafe is told who stopped a block, the block
returns after 30 days, or sooner when codesafe sets the rule again, and there is
no undo on the site. A signed-in user without that capability whose
own browser session has an offer sees the same row without whose browser and
without buttons, and "codesafe's Shield refused this request from your browser.
If it was your own work, the block can be stopped in codesafe, or by an
administrator of this site who sends the same request from their own browser."
(on a network "… by a network administrator …"; neither where something else
keeps the row from its Stop button). Anyone else sees nothing. An application
password or a token another plugin reads is shown nothing. The plugin's settings
page shows the same rows in a section of its own at the top, instead of the
notice, under one line: a refusal can be stopped here only where the user it was
refused for could switch the plugin off; any other user's is stopped in
codesafe, or by an administrator who sends the same request from their own
browser.

**What the buttons do.** Each is a plain form posted to
`wp-admin/admin-post.php` (`ovos_codesafe_shield_step_back`,
`ovos_codesafe_shield_dismiss`) with the rule, the decision, the session's key
and a WordPress nonce for that user's session, that button and that offer, under
the plugin's own field name (`ovos_codesafe_shield_nonce`) and with no id, so
core's screens that read `#_wpnonce` (Log Out Everywhere) keep their own, and
no referer field. What answers is the user: one the login cookie signed in who
holds the capability above — and, to stop a block, the rule's own, which the
kernel asks again before it writes. The rest are cheap extras, not the
protection: a POST to `admin-post.php` alone — never the command line, cron,
Ajax, a REST request or an XML-RPC call —, the nonce
(`check_admin_referer()`; WordPress's own "link expired" page otherwise),
`Sec-Fetch-Site: same-origin`, `Sec-Fetch-Mode: navigate` and, to stop a block,
`Sec-Fetch-User: ?1`, which a browser sends only for a press a person made: a
script's `form.submit()` without a click sends none, and nothing changes but the
next page asking the user to press the button themselves. A request that is no
button's form at all — not a POST to `admin-post.php`, without the rule, the
decision or the key — is ignored before the nonce is asked and tells no one
anything. A step back holds only while the row would show its Stop button.
**Stop blocking this here** writes the step back into the sealed ruleset, file
and APCu, drops every offer of the rule and reports one `shield_observe` tagged
`stepped` with the user's id: the rule then only observes on this site, in every
layer, for 30 days from the stop (the kernel's `Ruleset::STEP_LIFE`), or until
codesafe serves it under a new decision.
One case is narrower: on a site without APCu whose ruleset file cannot be
written, the stop holds only where WordPress loads the plugin. The notice then
says so, and that the stages before WordPress still judge by the rules they read
last and may still refuse the request until the file can be written.
After the 30 days it blocks again, its
next refusal is offered again, and a new stop lasts another 30 days. **Dismiss**
drops that offer, and the rule keeps refusing. The browser goes back to the admin page it
came from (a page of this site on its own host and port; the dashboard
otherwise), which says once, to that user alone, what happened in plain words:
stopped, dismissed, no longer offered (answered already, past its hour, or
decided again by codesafe), nothing changed until a person presses the button
or until the press comes from a page of this site in the session the login
cookie signed in (both name codesafe as the other way to stop the block),
or nothing changed and why: the row's own reason, the rule's capability the
user does not hold, the Shield answering no refusal here now, or who may
answer. The outcome waits a minute in a transient of that user,
never in the address, where anyone could put it into a link.

**Where the step back cannot happen.** A rule that refuses
`wp-admin/admin-post.php` itself, or the button's post, refuses the confirmation
like any request: the offer cannot be answered, and the block stands. A site
without the plugin's admin pages — another platform, php-library on its own,
the Shield killed — never steps a block back: only this screen confirms one.
The Shield status line on the settings page says how many rules set to BLOCK an
administrator may stop here, and that a rule refusing `admin-post.php` leaves
its offers unanswered; it counts a stopped rule apart — "1 stopped here by an
administrator who confirmed it: it only reports on this site for 30 days from
the stop, or until codesafe sets it again" — never among those set to BLOCK.
The plugin keeps each step back in an option of its own too (the network's on a
network): where a block stopped here refuses again under the very decision it
was stopped under — the stop ended after its 30 days, or the record that kept
it was lost or pulled whole, and codesafe still serves the block — the line
names the rule and says to stop it again from its next refusal, or in codesafe; a user who may answer offers
reads the same sentence in the admin notice on every other admin page. A pull
that brings the rule served to observe, or under a new decision, drops it from
that option, as the record's own step back goes then.

**What the must-use stage leaves to the plugin.** A request the must-use stage
leaves for the plugin's adapter — one whose login cookie it proved, a token a
plugin may sign in with — is judged at `plugins_loaded`, the first callback
there, wherever no adapter hooked itself: a network's site other than the main
one, a URL another must-use plugin keeps the plugin away from. It is judged as
the user WordPress holds by then, with that user's capabilities and nonces; a
token no plugin signed anyone in with, an XML-RPC call (its method signs its
caller in later) and a REST request the login cookie signed in without a valid
`wp_rest` nonce (which WordPress runs as no one) are judged as no one. Where
the adapter hooked itself, nothing is judged there: the adapter judges it next.

**The sign-in form's own fields.** codesafe's ruleset names the sign-in paths
and the fields a sign-in form posts the user name and password under —
WordPress's `log`, `pwd`, `user_login`, `pass1`, `pass2`. On a sign-in POST
every layer judges a machine's block again without those fields, and where
only they set it off the request goes through, reported as observed with the
reason `sign_in`: a password with a quote in it is not an attack. A rule a
person set to block, and a virtual patch that reads one of those fields
itself, refuse it as before.

The **Shield status** line on the settings page says what this site holds:
how many rules are live and how many of them may block, when the ruleset was
last pulled, and whether blocking is on — or why the Shield is off. How long
ago is said in the plugin's own words (seconds, minutes, hours or days), so a
translation covers the whole sentence. Where the ruleset is kept in memory
(APCu) and in a file, and the file does not read under this site's key —
damaged, written under another key, gone — while the copy in memory does, the
line says so: that copy judges until the next pull writes the file again,
within five minutes. With no ruleset to judge by, it says why: before the
first pull, that the first request pulls it; after a pull that failed, that
codesafe has not answered, that nothing is blocked now and that it is asked
again every minute; after codesafe refused the API key, that it is asked again
every five minutes. Where the must-use file below is not in place (its directory cannot be written, or
another file holds its name) and no `auto_prepend_file` runs this plugin's
stub, it says so with the file's path: WordPress serves `wp-activate.php` and
its installer's pages without loading a plugin, so nothing judges them then.

When another plugin, a must-use plugin or a drop-in loads an older copy of the
Shield's code first that is too old for this plugin (this plugin's 1.0.0 or
1.0.1, the ovos php-library up to v8.5.47, or v8.5.48 to v8.5.50 loaded
without its WordPress module, as it loads by default), the Shield judges, pulls
and counts nothing, and the status line says so and names the file that copy
came from. While the Shield is switched on, the plugin keeps its must-use file
all the same: it loads this plugin's own copy first from the next request on,
unless a drop-in or an earlier must-use plugin loads the older one.

The Shield needs the software inventory (the rules follow the findings) and
the project's CVE switch in codesafe. Hits are counted into the traffic
rollups where APCu is available.

**Rate rules.** A rule can also COUNT: the same predicate plus
a limit per window (`≤ 60 / 60 s`), for an endpoint that is expensive and
gets hammered during an attack — the search, `wp-login.php`, `xmlrpc.php`,
a heavy REST route. The count is per address, per user (the signed-in user's
id, or on a `wp-login.php` POST the login name being tried — the spray against
one account from many addresses; the name is only a counter's key and never
leaves the site) or for the route itself, whoever asks — a ceiling that sheds
load so the endpoint cannot take the site down. Fixed windows, two adjacent
buckets (a sliding estimate), in APCu: **no APCu, no rate rules** — the file
cannot count — and the limit is per server. A rule counted per user counts
1,000 names apart in a window; names new to the window past that share one
counter, so a visitor rotating names neither fills APCu (which, with
`apc.ttl=0`, empties itself whole when full, every count with it) nor
spares the account the spray aims at. Past it the request is reported
once per window as `shield_rate`, and a rate rule set to block answers
**429** with `Retry-After` — at
`plugins_loaded` and in the before-WordPress layer. A match rule is judged
first: a request one refuses is never charged to a rate rule's count. It does
not stop a flood (that is the edge's job — your host, a CDN, `limit_req`); it
keeps an expensive endpoint from being the thing that falls over. The pull
names `X-Shield-Kinds: match,rate`, so a site on an older plugin is never sent
a rate rule.

**Before the other plugins — the mu-plugin stage, always on.** While the
Shield is on the plugin keeps `wp-content/mu-plugins/ovos-codesafe-shield.php`
(it creates the directory if needed; removed when the Shield is switched off,
on deactivation and on uninstall; a file of that name it did not write is
never touched). WordPress loads must-use plugins before every other plugin,
so a request is judged before a vulnerable plugin's own code has run — the
before-WordPress layer's judge below, without the server edit: an
**anonymous** one whole, a request whose login cookie signs no one in
included (below), a signed-in one by the blocks that refuse whoever asks, the
rest of it at `plugins_loaded` (below). One judge per request: with the
prepend layer active the mu-plugin only checks the login cookie of a request
the prepend left to WordPress, and judges it once that cookie signs no one
in; a request either early layer judged is not judged again (a rate rule
counts it once).

**Shield coverage FULL — the optional `auto_prepend_file` layer.** The settings page and codesafe's PROJECTS list say the Shield's coverage: FULL where this layer runs, BASIC where it does not. The
`plugins_loaded` hook runs after WordPress has loaded every plugin; a direct
request to a plugin file (`wp-content/plugins/x/upload.php`, a standalone
script — the shape a large share of WordPress CVEs take) never reaches it,
and a block there has already paid for the bootstrap and the database
connection. The plugin writes a stub into `wp-content/ovos-codesafe/codesafe-shield.php`
— named for the product and its job, as Wordfence's `wordfence-waf.php` is;
a bare `prepend.php` reads as malware persistence to people and scanners —
and the settings page prints the one line that points PHP's prepend at it
(`auto_prepend_file = "…"` for `.user.ini` / `php.ini`, `php_value
auto_prepend_file "…"` for `.htaccess` under mod_php). With it, every
**anonymous** request is judged against the cached ruleset before WordPress
exists — the same rules, the same two switches, read from a small consent
file the plugin rewrites whenever a box or the API key changes; it carries the
key the ruleset's seal is checked with, derived from the project key and never
the key itself, so this layer reads the rules but cannot fetch them — and a block answers 403
with `X-Shield-Rule` and `X-Shield-Layer: prepend` for the cost of a file
read. A request carrying a WordPress login cookie to a file WordPress runs
through — `index.php`, `wp-login.php`, `xmlrpc.php`, `wp-cron.php`,
`wp-comments-post.php`, wp-admin's own pages but `load-scripts.php`,
`load-styles.php` and the installer's `install.php`, `upgrade.php` and
`setup-config.php` — is judged here with its caller unknown. Anyone can send
a cookie by that name, and mu-plugins, drop-ins and a plugin's own files run
before `plugins_loaded`, so a block that refuses whoever asks — a match rule,
a virtual patch for anyone — refuses it here; a rule that asks who the
caller is, a rate rule and every observe wait for `plugins_loaded`, which
judges the request whole, with its user: an editor is refused here only by a
rule that would refuse them there too, and the alarm's signed-in signal keeps
working. So is a REST request carrying Basic credentials, judged here the
same way and whole at `plugins_loaded`: WordPress checks an application
password only after this layer, and at `plugins_loaded` the plugin checks it
the same way, read-only
(no use recorded, no action fired), so an integration is judged as its user
— not as anonymous. The must-use stage leaves such a request to
`plugins_loaded` too: the functions that check an application password are
pluggable and load after the plugins, a plugin can switch application
passwords off, and another can sign Basic credentials in with the account's
own password, so a password that is no application password proves no one
anonymous there. The REST prefix comes from the consent file, where the
plugin writes `rest_get_url_prefix()` once every plugin and the theme have
set theirs. A REST request the login cookie alone signs in, without a valid
REST nonce, is judged anonymous at `plugins_loaded`, as WordPress runs it.
A caller WordPress signs in only later — a REST request with a token another
plugin reads (Bearer, JWT, OAuth), every XML-RPC call, whose credentials
each method checks — is unknown to the kernel at `plugins_loaded`. But the
code that runs before WordPress signs that caller in — every plugin's `init`
hook — runs as the user WordPress holds at `plugins_loaded`, so a REST or
XML-RPC request also stands as that user: no one for an XML-RPC call, a
token WordPress has not checked yet or an application password, the
cookie's user for a login cookie. A rule that names a REST handler (by
`rest`, a `rest_route` field, or a path under the REST prefix) or the
XML-RPC call is judged as the caller its handler runs as. Every other rule
is judged at once as that standing user where WordPress cannot tell the
caller yet, and else holds when it holds for either: a rule for anonymous
visitors that names no handler refuses an XML-RPC call or an unchecked
token at `plugins_loaded`, before any plugin's `init` code runs, and an
application password's call too, which that code runs as no one; a cookie
without its REST nonce is still judged as the anonymous caller WordPress
runs the handler as. A REST rule spelled so the plugin does not see the
prefix (`path contains /fx/v1/`) is judged as the standing user too. Such a
refusal counts no one signed in. A rule on a handler that cannot be
answered yet waits for the user WordPress settles — the last
`rest_authentication_errors` callback while WordPress serves the REST
request, after every authentication method and also when one refuses the
token; for XML-RPC the method's login as it signs the user in
(`set_current_user`, before the method's own work), `xmlrpc_call` for the
methods that sign no one in, and a plugin's own XML-RPC method as WordPress
calls it, as no one until that method's own login — and the request is
judged, reported and counted then, once, as that user: a junk token is the
anonymous caller WordPress runs, a valid one its user. A rule judged as the
standing user gives the same answer then and is not reported again. A
request that never gets there — a failed XML-RPC login, a body no method
reads — is settled on WordPress's shutdown as the user it ran as, anonymous
unless a method signed one in, and too late to refuse: the observe it was.
A refusal of an XML-RPC call before WordPress has built its XML-RPC server
answers 403; inside a method, as an XML-RPC fault 403 in a 200.

What this means for a site:

- **A listed attacking address on XML-RPC is refused at once**, and so is
  one sending a token WordPress has not checked yet — an XML-RPC app with
  the right password included, for as long as the address is listed. A
  signed-in browser, an application password and the block editor from a
  listed address are spared.
- **An application password counts as no one for a rule that does not name
  the REST route it calls.** WordPress runs the other plugins' `init` code
  for such a call as no one, so a rule for anonymous visitors that matches
  the call refuses it. A rule on the route itself still judges the
  password's user.
- **A plugin's own XML-RPC method is judged as no one when WordPress calls
  it**, even where the method checks the password itself afterwards: a rule
  for anonymous callers on such a method refuses every call that matches
  it. Core's own methods are judged as the user their login signs in. A forged `Authorization`
header so never reads as a signed-in caller in codesafe, whose promotion and
alarm weigh signed-in matches and refusals. A plugin that signs its users in
later than that — inside a route's `permission_callback` or on
`rest_pre_dispatch` — is read as anonymous: a rule for anonymous callers
refuses it, as it must refuse before the route's own code runs. The early layers judge a
request with a token, on any URL WordPress loads for, by the rules for anyone
and leave the rest to the adapter the same way: a plugin that signs the token
in as WordPress determines the user has done so by `plugins_loaded`; an XML-RPC call they judge as no one, so a rule that names no
XML-RPC method and a listed address refuse it there, before any plugin's code,
and a rule on a method is left to the adapter. The evidence of a request they
passed is counted once WordPress has the user. They leave a token to the
adapter only where one will run: before WordPress while the plugin's main file
and its adapter are there, and on a network the must-use file too; at the
must-use stage also while WordPress loads the plugin, active for the site or
the network, and on a network's main site only, the one site the adapter runs
on. While WordPress updates the plugin, which it
switches off and then replaces, and on a network's other sites, they judge a
token as no one, so a rule for anonymous visitors refuses it there; a request
that passes the check and loses the plugin in the instant its directory is
replaced is not covered. Before WordPress nothing tells which site of a network
a request is for; only the must-use stage can. So where its file cannot be
written, the layer before WordPress judges a token as no one on every site of
the network, the main one included, and a rule for anonymous visitors refuses
an honest token call there too, on the REST API as well. The must-use stage
reads the plugin's activation from WordPress's options as they stand when it
runs: a plugin made active only by a filter that a must-use file loaded after
it adds reads as switched off there, so its token calls are judged as no one
and a rule for anonymous visitors refuses them. On a network the
rules that ask who calls are judged on the main site only: on the other sites
the early layers judge every request, but a request with a login cookie, or
with Basic credentials to the REST API, meets only the rules for anyone there,
and a rule on an XML-RPC method or on a REST route as WordPress matches it is
judged by no one.
The must-use plugin, which runs inside WordPress, treats every request
whose login cookie may sign its caller in as this layer treats one to a file
WordPress runs through, whatever the script — except while WordPress
installs (`wp-activate.php`, `wp-admin/install.php`, `upgrade.php`), when it
loads no plugin after the must-use ones: there it judges the request whole,
a cookie or a token as no one. A request to the REST API's `/batch/v1` has each
request its body lists judged as a request of its own. Where the user cannot
be told, a rule that asks only observes.

Every REST handler is judged again where WordPress hands it over
(`rest_request_before_callbacks`, before any other plugin's callback, the
route's permission check and the handler; WordPress has validated and
sanitized the route's arguments with the route's own callbacks by then), on
the route WordPress's REST server matched rather than on the URL — a server
that cuts `PATH_INFO` off, a home path WordPress strips, a NUL a server cuts
at, all reach the same route there. Only the vpatches with a `rest`
condition are judged at that point; a rule naming a REST route by its path
or by a `rest_route` field keeps the URL reading. WordPress matches a
route's registered pattern, so a route registered with a pattern character
(`/gx/v1.0/save`) also runs for a route the rule's value does not spell
(`/gx/v1x0/save`), which the rule then does not refuse. The rules are judged
as the user WordPress has signed in by each dispatch: the request's own
handler, a batch's call (its items as sent; one hit refuses the batch
whole), each item of a batch at its own call, and a REST request a page
makes internally. A refusal
is WordPress's own REST error, 403 with the rule in `X-Shield-Rule` and the
headers that keep it out of any cache, and spares the rest of the page an
internal request runs in; WordPress does not call the refused handler's
permission callback for the response's `Allow` header. A request counts
against a rate rule once, as sent, and is counted and reported once for each
rule and outcome whichever layer found it; a report found at a handler says
`layer: route`. A REST handler WordPress runs as another method than the one
sent (`_method`, `X-HTTP-Method-Override`) is judged as that method; a rule
naming no REST handler — one for a plugin's `init` code — reads the
method sent too, since that code runs before WordPress reads the override.
Beside another plugin's older copy of the Shield kernel, loaded first, the URL
is read alone, and the settings line says so. Anywhere else — a direct hit on a
plugin's PHP file, or WordPress's installer pages (`wp-admin/install.php`,
`upgrade.php`, `setup-config.php`, `wp-activate.php`), which load no
plugins — no adapter will ever run and the cookie's name proves nothing, so
this layer judges the request whole, like any other. A request the layer
refused or observed appends its reports, one line, to one of 16 slots beside
the queue (`shield-reports-00.php` to `shield-reports-15.php`): `00` if no
other request is writing or draining it at that moment, so a quiet site keeps
one file, else the first free one on from a slot drawn at random, so refusals
at once spread over the slots. It never waits for a lock and never reads what
other requests queued, and no two requests write one slot at once, so none
loses or cuts another's reports. A slot takes refusals up to 64 KB and
observed requests up to half that, so a full queue gives the observes up
first; with every slot full (about 1 MB: some 320 refusals of the largest
kind, over 2,000 of a usual one) a report is given up, and the hit counts keep
every refusal. A refusal with nothing to report — a rate rule past its
window's first refusal, a blocked address — touches no file of the queue at
all. One page a second drains at most, and every other page pays one stat:
under the queue's lock, asked once, it reads each slot under that slot's own
lock and empties it in place before it hands the reports on, oldest first, so
none is sent twice; a slot still being written is left for the next page, and
a line a writer left cut is dropped. Neither a refused request nor a draining
page renames or removes a file: PHP's `rename()` and `unlink()` empty the
realpath cache of the process or thread that runs them, and the page that does
it resolves every path of the rest of its run again — on Windows about as long
as the page itself. The slots stay, emptied in place, until the plugin is
deactivated, which removes the empty ones; a file of the queue that only a
removal clears goes at the end of a WP-Cron run or a wp-admin page.
Wherever queueing fails the refusal goes out all the same. A store that cannot
lock at all (some network file systems) has its reports appended without the
lock and without a wait; where the store's directory cannot be listed, the
drain finds the slots by their names. A page finding the lock held drains
nothing and waits for nothing. Where PHP cannot release the visitor before the
reports are posted (mod_php, CGI), or APCu cannot keep what one post does not
carry, a page drains one batch of 50 reports and leaves the rest to the next
second's page: 50 reports a second keep up. A file of the store that cannot be
read costs a request at most four reads over 12 ms, once; a file that cannot
be written whole (a full disk, a quota) is left as it was, never written half,
and the settings page's Shield line says when the layers before WordPress cannot
read their consent file or no store directory can be written. Where the
blocking box or detection is switched off and the consent file cannot take
it, the plugin removes or empties the file, so those layers judge nothing
rather than refuse by a switch the owner turned off; where the directory
allows neither, they keep judging by the last consent, switches included,
and the settings page says so. The queued reports'
URLs are scrubbed before they are written, and what a queued report carries
of its request is capped — the URL at 2 KB, the user agent, referer and host
at 512 bytes each — so a flood's files stay small; bytes that are no valid
UTF-8 are written as U+FFFD, and the report is kept. Behind a proxy or CDN the
*Trusted proxy* settings make this layer, the adapter and every report name
the visitor instead of the edge; the header is read only when the connecting
address is in the trusted ranges. A range wider than any one network is
refused — an IPv4 prefix shorter than /8, an IPv6 one shorter than /16 (a
range over the IPv4-mapped `::ffff:0:0/96` or NAT64's `64:ff9b::/96` needs
/104), `0.0.0.0/0` and `::/0` first of all — since through it every visitor
names their own address. A range inside IPv6's unique-local `fc00::/7` or
link-local `fe80::/10` passes whatever its length (`fd00::/8` behind an
internal Docker or Kubernetes proxy): no internet visitor's address comes
from them. IPv4's private and loopback blocks are /8 or narrower and pass
the floor as they are. The form saves the rest and says why, and a range
from `CODESAFE_TRUSTED_PROXIES` or an option written past the form is never
read, which the settings page says under the field. Deactivating the plugin says goodbye to
codesafe (`sensor_goodbye`, see *Security events*), then rewrites the consent
with every box off and removes the must-use file, so the layers stop on the
next request. Where the store directory can no longer be written but the web
server may still write the consent file itself, the consent is emptied in
place, which the layers read as none; where it may write neither, the layers
keep judging by the consent as it was. An emptied consent stays empty:
activated again while the store still cannot be written, the plugin judges at
`plugins_loaded` alone, the layers before WordPress judge nothing, no
must-use file is written, and the settings page says that no store directory
can be written; once it can, the next requests switch the layers on again.
WordPress runs the deactivation before it saves its list of active plugins,
and a request that runs the plugin in between may write the consent on again
and the must-use file back. So the deactivation also hooks the end of its own
request (`shutdown`): there, once the database no longer lists the plugin, or
cannot be asked, the consent is written off and the must-use file removed once
more. Where the consent file is gone by then, as when
`wp plugin uninstall --deactivate` ran the uninstall in the same process, the
end writes no consent and makes no lock file in the store the uninstall
emptied. A write that would switch the layers on (no consent, or one with detection and
the executed-file watch both off, or no must-use file) first asks whether the
request's view is out of date: whether the lists of active plugins it loaded
(`active_plugins`, on a network also `active_sitewide_plugins`, as stored in
WordPress's object cache, no filter applied) name the plugin while the
database's tables no longer do; behind a persistent object cache, that
cache's own copy must no longer name it either. Only such a request writes
nothing. Where it cannot tell (lists that name no plugin of this name, as when
a filter or a must-use loader runs the plugin, or a list or the database that
cannot be read) it writes as its settings say. It asks only once the new file
is written beside the old one, so where the store or the must-use directory
cannot be written a request asks nothing and takes no lock. A request with
nothing to switch on asks nothing and reads the consent once. Each write of
the consent, and a must-use file written where there is none, is decided
under a lock (`shield-consent.lock`), the consent on the file as read again.
The new file is written before the lock is taken, so the lock is held only to
read the consent again, ask and rename; where the consent changed in between,
its new file is written again under the lock. One request's waits for the
lock add up to 0.2 seconds at most, each of the deactivation's writes waits
up to 2 seconds, also where the store cannot be written, and past the wait,
or on a store that cannot lock, the write goes on without it. The writers at `init` that change one field add it to the
consent as read under the lock. The consent has the fields it has in v1.0.3.
What remains: until the end of the deactivating request, a request that still
runs the plugin may switch the layers on again, and the end switches them off.
A deactivating request that dies before its end (a timeout, a kill, or another
plugin that ends the request in its own shutdown work first) can leave them
on: where it died before WordPress saved, the plugin is still active and
deactivating it once more switches them off; where it died after, the plugin
shows as inactive, and activating and deactivating it again does. On a store
that cannot lock, or past the wait, a request that asked the database just
before WordPress saved can still write after the deactivation's last write,
and so can a request that reads the database from a replica lagging behind
the primary (HyperDB, LudicrousDB). An object cache that hands a running
request the options as they are now makes it write as its settings say. So
does a persistent object cache whose drop-in answers WordPress's request for
its own copy (`wp_cache_get()` with `$force`) with the request's copy: there
every request reads its lists as current, and one that still runs the plugin
after the deactivating request ended can leave the layers on. An update is no
deactivation: WordPress switches the plugin off and on without the hooks, and a request
that finds the layers on switches nothing on. On a multisite network the
store is one for every site, and only the main site — set by a super admin —
drives it: only its requests switch the layers on, and one site deactivating
its own copy leaves the consent as it is. The network's other sites are
judged by the layers before WordPress alone. An observe
verdict is handed to the plugin to report with the request's full context
(one count and one report for each rule that observed it, four at most); a block's report — and an
observe verdict on a request WordPress never loads for, such as a direct hit
on a plugin file — is queued with that request's own URI, address, user agent,
status and time, and the route it reached where the stage can tell it without
WordPress (`/xmlrpc`, `/login`, `/cron`, `/admin/ajax`, `/admin`, or
`__unmatched` for an observed request that ended 404), and sent on the site's
next request wearing them and nothing
of the next request's — not its status, session, signed-in account or trace.
A block the must-use stage makes of a request whose login cookie it proved
names that cookie's user — on a REST request only with a REST nonce, never on
an XML-RPC call, as WordPress runs them — and the queue keeps the user's id
alone, never the cookie or the login. A block of a caller these layers cannot
tell — a login cookie before WordPress, Basic credentials, a token, an XML-RPC
call — says so (`known: false`), so codesafe counts it neither anonymous nor
signed in. A block at `plugins_loaded` names the user it was judged as, an
application password's user included, and no one where WordPress runs the
request as no one, whoever is signed in by the time the report is sent.
The stub lives outside the plugin
directory and includes the plugin only if it is still there, so removing the
plugin never leaves PHP with a missing prepend file — a fatal on every
request — and everything fails open. The plugin never edits server
configuration (the only `.htaccess` files it writes outside its store are
the denies below); the integrity scan recognises the stub as the plugin's own.
A configuration that still names an older stub — the plugin's earlier
`wp-content/ovos-codesafe/prepend.php`, or ovos console's
`wp-content/ovos-console/prepend.php` — keeps working: the plugin keeps
that file current, never deletes it, reports the layer live, and the
settings page asks once for the new line. Its own old stub stays current as
long as it is there — another directory's `php.ini` or `.user.ini` may still
name it. The uninstall never removes a stub: from the dashboard as from
WP-CLI, the request's own PHP configuration cannot say what every request's
names (the front end's own vhost or pool, a folder's `.user.ini`, one PHP
has not read again yet), so both stay, inert, saying what to remove first.
The stub and the must-use file load the plugin's `Prepend.php` only where no
copy of it is loaded yet: on a copied site whose PHP configuration still
names the other site's stub, the copy that stub loads runs, and the must-use
file naming this site's copy never declares the class a second time. Both
files are compared by their whole text and rewritten at the first request
after an update. Under traffic, requests that loaded the plugin before WordPress
saved the deactivation and still run while the uninstall empties the store
can write some of its files again: the directory with its `.htaccess` and
`index.php`, the stub, a ruleset and the consent's lock file. Apart from the
cases named above, such a request writes no consent and no must-use file, so
the layers before WordPress judge nothing and these files do nothing.

**The login cookie, checked before the other plugins.** Before WordPress the
cookie cannot be checked: there is no database and no salt yet. The must-use
stage can, before any regular plugin's file runs: WordPress has read
`wp-config.php` and connected its database, and the plugin repeats WordPress's
own check of the cookie there, read-only, with the core code already loaded —
the cookie by this site's name (`LOGGED_IN_COOKIE`; another
`wordpress_logged_in_*` name is ignored, as WordPress ignores it), in
WordPress's `login|expiration|token|hmac` form, not expired (an hour later for
a POST or an Ajax call, as WordPress allows), its login in the users table,
its HMAC under that user's password hash and the `logged_in` salt
(`LOGGED_IN_KEY` and `LOGGED_IN_SALT`, or the site options WordPress keeps
where `wp-config.php` gives none), and its session token among the user's live
sessions. The database is read only for a request that carries a login cookie,
on a site whose Shield judges, with a ruleset this stage can read. A cookie
that fails any of these signs no one in, as WordPress will find too: the
caller is anonymous, and the request is judged there whole, counted and
reported as anonymous — a virtual patch for anonymous callers refuses it
before any plugin's own code runs, and a forged cookie name walks no exploit
past both early layers. A cookie that passes leaves the request to
`plugins_loaded`, as above, but for a block that refuses whoever asks, which
refuses it there and names the cookie's user. Where the check could differ from WordPress's, the
cookie defers the request to `plugins_loaded`, as the prepend layer's does: a
plugin or the theme replaces one of the functions WordPress checks the cookie
with (`wp_validate_auth_cookie()`, `wp_parse_auth_cookie()`, `get_user_by()`,
`wp_hash()`, `wp_salt()`), hooks the `salt` filter or keeps its sessions
elsewhere (`session_token_manager`), the `logged_in` salt the must-use stage
reproduces is not the one `wp_salt()` answers, the cookie's name changed after
the plugin last wrote it, or the salt's site option is not there yet. A site
whose `LOGGED_IN_KEY`, `LOGGED_IN_SALT` or the `SECRET_KEY` the key falls back
to still holds the sample's placeholder, in English or translated, keeps the
early check off. The plugin learns the name, and whether WordPress's own check
runs, at the end of `init` and keeps both in the consent file: the first
request after an update, or after such a plugin is switched on or off, is
judged by what the request before it found. Two limits stand. The auth cookie
(`wordpress_sec_<hash>`, `wordpress_<hash>`), which signs a user in on admin
pages, is not consulted: after `LOGGED_IN_KEY` or `LOGGED_IN_SALT` alone is
rotated, an administrator whose login cookie no longer validates is judged
anonymous at the must-use stage until they sign in again. Sessions or salts a
plugin supplies through other filters, such as `get_user_metadata`, are not
seen there.

**WordPress's update working directories.** Before any rule, the layer
refuses every PHP file run from `wp-content/upgrade/` or
`wp-content/upgrade-temp-backup/`: WordPress unpacks each update into the
first and parks the version it replaces in the second, and reads both
through the filesystem, never over HTTP — a script run there is a staged or
parked copy somebody found. The refusal is a 403 with `X-Shield-Guard:
upgrade_dir`, reported as `shield_block` with the message *shield guard
refused a script in the upgrade working directory*; it needs no rule and
follows the same switches (with blocking off it is observed and reported as
`shield_observe`, with detection off or the kill constant it does nothing).
The plugin also closes both directories without the layer, on WordPress 6.4
and later (the first with the `pre_unzip_file` hook): each time
WordPress unpacks a package into `wp-content/upgrade/` — after it emptied
the directory, before the first file is extracted and before the rollback
parks the old version (`pre_unzip_file`) — it writes a deny `.htaccess` and
an `index.php` into each of them, making `upgrade-temp-backup/` when
WordPress has not yet, through WordPress's own filesystem. WordPress's weekly
cleanup empties `upgrade-temp-backup/`, the two files with it; the next update
writes them again before it parks anything. A file by either name the plugin
did not write is left as it is (WordPress 7.1.4 and later keep an `index.php`
of their own in `upgrade/`). What it reads from the plugin's other
classes it reads as the plugin starts, so an update of the plugin itself that
replaces its folder leaves the directories closed for the later packages of
the run. It skips only a server known to ignore
`.htaccess` — nginx, IIS, Caddy — and writes on an unnamed one (WP-CLI),
where the file is inert if ignored; on those three the layer's guard, or a
rule in the server's own configuration, is what closes the directories.
OpenLiteSpeed reads a new `.htaccess` only after a restart unless its
`.htaccess` auto-load is switched on.

**Uploads.** Before any rule, the layer refuses every script run from under
uploads, whatever its name: if the layer runs, PHP is already running the
file, so a `.phtml`, a `.phar` or a `.jpg` a handler runs as PHP is refused
like a `.php`. Nothing honest requests PHP there — the data files and
listing stubs plugins keep under uploads are included, never requested, and
only scanners ask for them, so a probe for AIOS's `settings.php` becomes a
visible refusal. The refusal is a 403 with `X-Shield-Guard: uploads`,
reported as `shield_block` with the message *shield guard refused a script
under uploads* (`guard` and `action` `uploads`, `matched` the path below the
uploads directory); it follows the same switches as the update directories'
guard, and counts on no rollup. Uploads is what the plugin writes into its
consent at the end of `init`, once every `upload_dir` filter is in place:
the site's upload base, as written and as resolved (a `current →
releases/N` deploy is matched either way); on a network the base without
`/sites/N`, so every site's files are under it, and `wp-content/blogs.dir`
on a network from before WordPress 3.5. Only the main network's main site
writes it. A directory written before stays while it exists and is still
safe to guard, so an `upload_dir` filter that runs on some requests only
cannot take the real directory off the list in between. Until it is
written, `<content>/uploads`. The script is matched
as the server spelled it and as it resolves — a path-info or missing-file
spelling, a link into uploads, a link under uploads pointing out — without
case, with `..`, a doubled slash, trailing dots and spaces and Windows
stream suffixes (`uploads::$INDEX_ALLOCATION`) taken out. A directory that
is empty, relative, or at or above the site root, `wp-admin`,
`wp-includes`, the content or the plugins directory is never guarded,
written or read, so a broken `upload_dir` filter cannot refuse the site.
`CODESAFE_UPLOADS_GUARD` set to false in wp-config.php (or `'false'`,
`'off'`, `0`) turns this guard off and leaves every rule and the update
directories' guard on; a value that reads as no boolean leaves it on. Its limits: it
needs PHP's `auto_prepend_file` pointed at the stub — a direct hit on a
script under uploads never loads WordPress, so the mu-plugin never sees
it; a subsite's own
`upload_path` outside the network's base is not covered; a script outside
the document root (an aliased uploads directory) never reads the root's
`.user.ini`; and a `.user.ini` or `.htaccess` under uploads, or in
wp-content or the site root above it, can switch the prepend off for the
scripts there, which the integrity scan reports as `prepend_off_uploads`
(below). A file the guard refused still waits in the
executed-file watch: it is there, and someone knows its path.

### What a let-through request did

The Shield judges a request before WordPress runs it, and until now that was all
it knew of the request. From 1.0.5 it also watches some of the requests it let
through, to see what the site did with them.

A request is watched when all of this holds: the Shield's switch is on, the
server has APCu, WordPress settled that the visitor is not signed in, the
request was not refused, and either a rule that only observes matched it or one
of its values looks like part of an attack. The values are read from the query,
a form, and a JSON body where the request declares at most 4,096 bytes; a larger
JSON body, or one of no declared length, is judged by the rules as always and
not looked at here. At most 64 values a request are read, the first 2,048 bytes
of each, and at most 512 items of the request are looked at in all. What is
looked for: a piece of SQL, a database sleep of 1 to 30 seconds, a path that
climbs out of its folder, a stream wrapper, a serialized PHP object, HTML
markup, a URL of another host than the site's. Markup written as character
references (`&#60;script`, `&lt;script`) is looked for within a count for the
whole request. One request's look decodes 1,024 references, counted over its
values in the order they are read, and reads every value after the one that
holds the 1,024th as written: markup written as references there is not found,
and the request is not watched for it. What counts, each as one, is a numeric
reference to an ASCII character and the ten named ones (`&lt;`, `&gt;`,
`&quot;`, `&apos;`, `&colon;`, `&lpar;`, `&rpar;`, `&tab;`, `&newline;`,
`&amp;`). A value's length counts nothing, and neither does a reference to any
other character (`&#8217;`), which is left as written. So a form with 1,024
`&amp;` or `&#39;` in the fields before the one that holds `&#60;script` is not
watched for that markup. Markup written plainly, and every other kind of value,
is found wherever it stands.

The plugin then listens only where such a value could show. For a piece of SQL,
every database statement: does one hold the value with the value's own quote
opening or closing a string in it. For another host's URL, every request the
site sends through WordPress's HTTP API: does one go to that host. For every
watched request: was a user created who can run the site, a role raised to one,
sign-up switched on, the default role raised. For a path, a wrapper, SQL or
markup, the answer, as far as the site still holds it when the request ends:
does it show a password file's lines, the names of the configuration's secrets,
a database error, or the value's own markup in an HTML answer. For a sleep: did
the answer take that long.

The plugin opens no output buffer to read the answer. When WordPress begins to
end the request, it reads once, without changing it, what the site's own top
output buffer holds: the whole page where a plugin buffers the page (a page
cache, a minifier), up to 1,048,576 bytes, of which the first 262,144 are looked
at; an answer smaller than PHP's default buffer of 4,096 bytes where only that
buffer is on; and nothing where nothing buffers the answer. A buffer of more
than 1,048,576 bytes is not read at all. Under a minifier it reads the page as
it was before the minifier rewrote it. So on a site where nothing buffers the
answer, nothing reports these three once they have happened: a file read through
a path or a wrapper whose answer shows a password file's lines or the names of
the configuration's secrets, the request's own markup coming back in an HTML
page, and a database error in the answer for a statement that did not pass
WordPress's `query` filter. The same is true on a site whose `memory_limit` is
written in a way PHP does not take whole (`1.5G`, `268435456.0`): the plugin
cannot tell there how much memory is free, and reads nothing.

At the end of the request, if anything was seen, one `shield_landed` security
event goes to codesafe: which of the five was seen, in fixed words; the numbers
of the rules that matched; for each marked parameter its name (a `?` where the
name is not a plain word) and the kinds of its value. It holds no statement, no
fetched address, no answer text, no cookie, no file's content and no value. The
same sight from one address is sent once an hour, each of the five 5 times an
hour, all of them 20 times a minute, counted per pool of PHP workers.

It changes nothing a visitor gets: every filter hands its value on as it came,
and the plugin opens no output buffer of its own; it reads the site's own once
and leaves it as it found it. It never refuses anything. What codesafe makes of
a report, and when it takes one for proof, is codesafe's side (below).

### The decoy path

While the Shield is on, the `robots.txt` answer WordPress makes ends with a
group of its own:

    User-agent: *
    Disallow: /_debug/3f9a…

The last part is 16 hex characters derived from the project's key, the same on
every site of the project; on a site in a folder the folder stands before it.
Honest crawlers stay away from a disallowed path, and no page links to it. A
site that serves a `robots.txt` file of its own never asks WordPress, and shows
no such group.

A visitor who is not signed in is also handed the path in a response header,
`X-Debug-Link`, on two kinds of answer. An answer to a request that is neither
GET nor HEAD carries the path with 7 more characters derived from the visitor's
address (for IPv6 its /64) and the hour. An answer to a GET or a HEAD with
status 400 or higher carries the path alone, the same for every reader, because
a page cache may keep such an answer and hand it to the next visitor. The plugin
sets no cache header beside it. A redirect, the Shield's own refusal, an answer
on which the visitor signs in and every answer to a signed-in user carry none.

The plugin does nothing more: it does not answer the path and keeps nothing
about who asked. A request for the path is matched by a rule codesafe keeps for
the project, as any other observed request, and what follows is codesafe's side
(below). Handing the header costs a request under a microsecond where none is
handed and about two where one is; it reads no store and sends nothing.

### Hold and ask (off until codesafe switches it on)

**It ships off.** The plugin has no switch for it. It is switched on for one
project at a time in codesafe, and a site follows with its next pull of the
rules. Until then no request waits and none is refused by it.

What it is for: a request that carries attack values but matches no blocking
rule is let through today. Hold and ask lets the site stop for a moment before
WordPress runs such a request and ask codesafe.

Which requests: a watched request (above: not signed in, not refused, with an
attack value or an observing rule's match, on a server with APCu) that also
changes something (POST, PUT, PATCH, DELETE) or aims at a PHP file other than
`index.php`.

**Off**, the site only says so: a `shield_hold` security event with the state
`would`, the reason and the same names and kinds as above, at most 6 a minute
per pool of PHP workers.

**On**, and only where the project's Shield blocks and the plugin can still end
the request: the site sends one question to codesafe and waits, at most the time
codesafe set (0.1 to 1.5 seconds). It asks at the address its own pull of the
rules connected to, which it keeps for an hour at least, and looks up no name
for a question, so a name server that does not answer cannot lengthen the wait.
The plugin marks its pull and asks curl about that one request, so another
plugin's HTTP call made while the rules are pulled does not count; where two
requests carry the mark, or the pull was redirected to another host or port,
nothing is kept.

**Who never asks.** The address is kept only where curl itself says the pull
used no proxy, and PHP can ask curl that only from PHP 8.5 built against curl
8.7 or newer: nothing else curl says after a request proves it, and any code on
a site can name a proxy on WordPress's curl handle. So a site on PHP 8.3 or 8.4,
a site on PHP 8.5 whose curl is older than 8.7 (Ubuntu 24.04 ships curl 8.5),
and a site whose pull goes through a proxy set in WordPress or on curl's handle
keep no address and never ask. The one exception: where codesafe's URL names a
numeric address in place of a host name no address needs to be kept, and such a
site asks there. A site whose PHP has no curl extension, and one where the
server's environment names a proxy (`http_proxy`, `https_proxy`, `all_proxy`, in
either case), never ask at all. Where codesafe's URL is `http://`, a question
leaves only for the machine the site runs on (an address in 127.0.0.0/8, or
`::1`), since it carries the project's key and a visitor's value; any other
codesafe named with `http://` is never asked, while the pull and the reports go
to it as before. A site that does not ask reports each such request as one it
would hold (`shield_hold`, state `would`), and the request runs.

The question holds the method, the URL (up to 2,048 bytes) without what the
plugin takes out of a report's URL, the visitor's address and user agent, the
reason, the rules' numbers and, for each marked parameter, its name, kinds and
the value's first 200 bytes (no value for a parameter whose name is not a plain
word or reads like a secret's or a credential's; a request with no value left to
send is not asked about, and runs). The request is refused, with the Shield's
403 and `X-Shield-Rule: 0`, only on an answer that says refuse and carries
codesafe's signature over this very question. A pass, no answer in time, an
answer of more than 4,096 bytes, an unsigned or wrongly signed answer, a
redirect and any error all let the request run as if nothing had been asked. One
question waits at a time; at most as many a minute per pool as codesafe set (1
to 6) are asked; a request past either runs unasked. After a question without a
valid answer the pool asks nothing for 60 seconds, so a codesafe that is down
costs one request a minute per pool its wait, and the others nothing. Each asked
request is reported as `shield_hold` with what came of it: `refused`, `passed`
or `failed`, and how long it waited.

### What needs codesafe's side

Each of the four needs a codesafe that knows it. A codesafe that has not been
updated does not take the security events `shield_landed` and `shield_hold`,
keeps no rule for the decoy path, shows a compiled file's finding under its bare
word, never tells a site to hold, and asks a site for no code. With an updated
codesafe:

- **A request that did what it asked for.** One sight alone (a database error, a
  slow answer, a fetch) is stored as an event with its sentence and nothing
  more, since an honest request can cause each. Codesafe takes it for proof when
  a user who can run the site appeared, when the answer held a password file's
  lines or the configuration's secret names, or when two different kinds of
  sight came with one request. A proof opens an issue marked urgent for 7 days,
  whatever the project's level and ignore rules, and puts the request's address
  on the list of attackers for that project's sites. Where no rule matched the
  request, codesafe writes one from the report: it watches that method, path and
  the marked parameters for 30 days from the last proof, and refuses nothing.
  Where the path names a plugin, the same watching rule goes to the other
  projects that run that plugin. Codesafe never sets these watching rules to
  block; a person can. Beside it a language model may draft a second rule for
  the same report, for the reporting project alone: it starts by only observing,
  like every rule drafted this way, and comes to block only the way any
  observing rule does. A report is also shown beside an integrity finding whose
  file changed within two minutes of it.
- **A request for the decoy path.** Codesafe keeps one observing rule per
  project that matches the path. An address that asks for it is put on the list
  of attackers for that project's sites for three days from its last request,
  and no other project's list changes. Never listed: a signed-in request, a
  request a browser sent with its own fetch headers, a verified crawler, the
  operator's own addresses, the project's front end.
- **A compiled file that belongs to nothing.** SECURITY → FILES shows it with a
  sentence and an advice, each beginning with what a compiled file proves and
  what it does not.
- **Hold and ask.** Off for every project. An operator of codesafe switches it
  on per project: with a switch in the project's drill-down under SECURITY →
  SHIELD, over MCP (asked to confirm), or on the command line; each change is a
  line in ACTIVITY. Codesafe refuses a held request only when a language model
  says the marked values are an attack on their face; in every other case it
  answers pass at once. A refusal turns that one request away: it sets no rule
  and lists no address.
- **Code a site sent.** A rule codesafe writes from the code of a paid plugin or
  theme that sites sent starts by only observing, always. Where one project
  alone sent the code, codesafe sets the rule to block on no project, the
  sender's own included, and lets it take no older rule's place, until a second
  project has sent the same files; codesafe notices that by itself. A person can
  set such a rule to block sooner.
- **Six payload guards.** Not an answer to one of the new reports, and new all
  the same: an updated codesafe keeps the same six rules on every project and
  serves them to a site on 1.0.4 or newer. Each holds on what an exploit
  carries, wherever it is sent, by a visitor who is not signed in: a stream
  wrapper at the start of a query or form value, a climb to a secret file, a
  `${jndi:` lookup (also in the User-Agent), an uploaded file named `.php`, a
  `union select`, a call-back host. None reads a JSON body, so an exploit sent
  as JSON passes them. Where a language model can read what a guard refuses (one
  is set up in codesafe and the project's AI is on) and the project's Shield
  blocks, the guard blocks from its first day; anywhere else it only watches,
  and a guard nobody has set follows the project when either changes. A guard's
  block ends by itself on one project, and it then only watches there, in three
  cases: a language model reads requests it refused there, from two senders the
  site had seen before, as ordinary use; no model could read what it refused for
  six hours, and two such senders are among the refused with a request that is
  stored whole and has no exploit's shape; or no model reads on that project any
  more. A guard that a reading set to watch blocks again by itself. It does so
  when a request it matches there has an exploit's shape or is read as an
  attack, and six hours after a match that codesafe cannot read or may not have
  been told of: a request stored only in part (a very long value, a body the
  site did not read whole), a match that was only counted because the project's
  watching guards matched more in one day than codesafe keeps a row each for,
  and a minute in which the site may have left reports unsent. One that watches
  because nothing could be read also blocks again once a model has read, unless
  that reading is ordinary use from two such senders. So a watching guard on a
  site under a scan, or on a site whose forms send very long values where the
  guard looks, can block again after six hours and then refuses the honest
  request it was set to watch for, until a reading sets it to watch once more.
  The plugin tells codesafe how many observed matches it left unsent in a
  minute; a Node application and an app on the PHP library do not, so a project
  that has such a site beside its WordPress sites starts that wait sooner: on
  any match of the guard in a minute in which the project's sites were busy with
  Shield matches. A guard whose pattern codesafe changes in a release starts as
  one born then. A person can set a guard to block, to observe or off at any
  time, and that stands.

## The executed-file watch

The integrity scan below finds the file nobody shipped while it sits on
disk; every other sensor needs it to throw. A working webshell does neither —
it answers 200 and is used. With the prepend layer above active, the plugin's
code runs before every PHP file on the site, the dropped one included, and
`SCRIPT_FILENAME` names it. So the layer records **every PHP file the site
runs that WordPress did not ship as an entry point**, the moment it runs.

What it costs: for the request that is the site (`index.php`, `wp-login.php`,
`wp-cron.php`, `xmlrpc.php`, the other root entries) one `realpath()` and one
string comparison, no file read. A `wp-admin` page or a plugin's own endpoint
reads one small JSON file — the *known set* — and is done. Only a stranger
writes: its path, hit count, first and last time, and the file as it was when
it ran (size, mtime, md5 — the evidence that survives its deletion), with the
last request's address, URI, user agent and method, and the HTTP status that
request ended with, written as it ends.

What decides *known*: wp-admin's entry scripts come from the wordpress.org
core checksum list for the running version, never from a pattern
(`wp-admin/evil.php` would match one) and never from the disk (a compromised
tree would vouch for its own shell); until that list is cached the watch is
inactive and the settings page says so. A shipped file hit directly — a
plugin's own AJAX endpoint — is judged once and joins the known set, so it is
never recorded again.

What judges: on the site's next request, after the response, the plugin takes
the queue and asks the same questions the scan asks — where is it, and does
wordpress.org's list for that root know it, with the md5 **as it ran**:

| the executed file | detector | tier proposed |
|---|---|---|
| under uploads | `executed_uploads` | urgent |
| in the document root, not a core root file, no installed owner | `executed_root` | urgent |
| in a directory of its own under the root (a second application?) | `executed_root` | high |
| a plugin's own root file (`wordfence-waf.php`) | `executed_root_owned` | info, once |
| a hidden path segment anywhere | `executed_hidden` | urgent |
| loose in `wp-content`, and not a file core ships there | `executed_content` | urgent |
| under uploads or loose in `wp-content`, stopping before any code runs (an `exit` or `__halt_compiler()` first, as W3 Total Cache and AIOS write their data), judged on the bytes as they ran | `inert_php` | info, once |
| under `wp-admin` / `wp-includes`, not in the core list / md5 differs | `executed_core_foreign` / `executed_core_modified` | urgent |
| in a wp.org plugin, not in its list / md5 differs | `executed_plugin_foreign` / `executed_plugin_modified` | urgent |
| a premium or custom plugin, a single-file plugin, a theme, a must-use plugin | `executed_unverified` | info, once |
| inside a plugin-owned data directory (`w3tc-config`, `wflogs`, …) whose plugin is not installed | `executed_leftover` | urgent when code ran; info, once, when it stops before any code runs |
| in a `plugins/` directory that is no installed plugin | `executed_leftover` | high when code ran; info, once, when it stops before any code runs |
| a shipped file of a plugin active on no site, or any file of such a plugin wordpress.org has no list for | `executed_inactive` | info, once |
| a theme no site runs (a theme registered a directory deep, `vendor/mytheme`, is matched as a whole) | `executed_inactive` | info, once |
| recorded, but gone by the time the judge looks | `executed_vanished` | urgent |

WordPress does not load a plugin or a theme no site runs, but the web
server still serves its files to whoever asks for them by name — which is
how a scanner reaches the vulnerable file of a plugin someone only
deactivated, or of one uninstalled with its data directory left behind. The
detail names the place and its owner, and so what to delete (`in wflogs/
(wordfence, not installed)`, `no installed plugin owns plugins/js_composer`).
Code that ran in a data directory stays urgent: the directory's name says
whose it was, not who put the file there — `wflogs/shell.php` on a site
without Wordfence is a shell first. A foreign or modified file of a plugin
active on no site stays urgent and says `not active on any site`. On a
multisite network *active* means network-active or active on any site, read
for up to 100 sites; past that the watch cannot know, and calls nothing
inactive. Network-active is read for the current network only, while the
sites of every network are walked.

Two answers come before the table, anywhere under `wp-content`. A *silence is
golden* stub — an opener, comments, an optional closer, judged by PHP's own
tokenizer — runs no code: core's listing guards in `wp-content/`, `plugins/`
and `themes/`, the ones plugins write under uploads.
A file that only refuses to be opened is a stub too: one or more refusals and at
most an `exit` after them. A refusal is `header()` with one argument that is a
status line or the `Status:` field of 403 Forbidden or 404 Not Found and nothing
else, or `http_response_code(403)` or `(404)`; the `exit` is bare or prints one
fixed text with a few tags without attributes. Every other header is code,
however short, and no stub: `X-Sendfile`, `X-Accel-Redirect`, `Set-Cookie`,
`Content-Type`, `Location`, another status, a second or third argument, any
other call, code after the `exit`. Without PHP's tokenizer a guard is no stub.
It is judged on the bytes
**as they ran**: a stub on disk that the layer saw run with another md5 is a
shell swapped out after use, and keeps its row. And a file core's own checksum
list names with the md5 it ran with — the guards, Hello Dolly, Akismet, the
default themes as the release ships them — is shipped. That list is read only
once it is cached (the watch needs it before it records anything), and a file
it names with other bytes is no verdict, since a bundled plugin or theme
updates on its own: the table decides.

Executed is a stronger fact than present: where the scan says *high* for a
plugin's foreign file, this proposes *urgent*. codesafe decides, as it does
for every scan tier.

What is sent: the findings ride the integrity-scan report (`POST
/api/v1/ingest/files`, `scan.mode: entry`, never complete — it saw a queue,
not the tree, so codesafe's ledger never reads a missing path as gone from
it) with the path, size, mtime and a line like *executed 4× · first 25.09.
03:12 · last 25.09. 03:14 UTC · from 203.0.113.9 · GET*. codesafe's INTEGRITY
ledger, INBOX case, mail and chat digest, removal advice and it-came-back
logic are the scan's. A hit a guard refused is counted apart: the line says
*refused 3×, no run recorded* when no run is recorded, or *ran 1×, refused
2×*, the finding carries `ran` and `refused`, and the tier stays as the
table says. "No run recorded" is all it can say: a run with the prepend
switched off, an include, or one the watch's last report already took leaves
no record. Beside it, **one security event per foreign file**
(kind `file_executed`, `extra.source` uploads or unknown, `extra.file`,
`extra.hits`, `extra.refused`, `extra.md5`, `extra.layer: prepend`) wearing the last
request's own facts and nothing of the request that sends it, so the address
that ran it scores as an offender and
joins the attack waves. Info rows are listed, not scored.

Consent: the *Executed-file watch* box (on by default — pointing PHP at the
stub is already the operator's deliberate act, and the watch only reads), or
`CODESAFE_ENTRY_WATCH` in wp-config.php; the plugin must be connected to
codesafe, and the project's file switch in codesafe must be on for the report to
be taken. The Shield's boxes and kill constant do not gate it. **Nothing is
blocked, deleted or changed**: a finding is a place to look, and the request
it came from was served as it would have been.

## Integrity scan

Every other sensor in this plugin needs the foreign file to *do* something after
the plugin is installed: throw an error (so `source` can say `uploads` or
`unknown`), be saved through the editor, be activated. A webshell dropped before
the plugin arrived, used once and left behind, does none of that. The integrity
scan asks the tree directly.

What it looks for, in a read-only walk (root → uploads → wp-content → plugins →
core → themes, so an interrupted pass has already covered the urgent part). The
root is walked into its folders too, `wp-content/cache` is walked, and
`wp-config.php` is read whole (all three bounded, below):

| finding | tier | what it catches |
|---------|------|-----------------|
| executable-shaped file under uploads (`x.php`, `shell.php.jpg`, `.phtml`, `.phar`) | urgent | the classic drop — the `index.php` listing stubs plugins write there are recognised and skipped, judged by PHP's own tokenizer (a `//` comment ended by a bare CR, a `?>` inside a comment or a `#[` attribute line is code, not a stub); a known writer's data file with its plugin installed (Ultimate Addons' and ConvertPlug's `smile_fonts/*/charmap.php`, nothing in it but literal assignments), and a template WPML's Twig compiled into `cache/wpml/twig/` while WPML or WooCommerce Multilingual is installed (a class declared, nothing run when requested, no code shape in it), are listed as `uploads_php_owned` info |
| media file whose first kilobyte carries a PHP opener (`<?php` in any case, `<?=`) whose code up to its closer PHP could compile (`.ico .jpg .png .gif .webp .bmp .pdf .svg`; `.txt .log .csv` under uploads) | urgent | the `favicon_a1b2.ico` family, the image behind an `AddHandler` — the `<?=` that compressed image data happens to contain, followed by a byte PHP refuses, is no opener |
| PHP in the document root that is not one of core's own root files | urgent | `about.php`, `wp-conflg.php`; Wordfence's `wordfence-waf.php` and AIOS's `aios-bootstrap.php` are recognised when their plugin is installed |
| `.htaccess` / `.user.ini` / `php.ini` directives: `auto_prepend_file` / `auto_append_file` to a file no installed plugin owns or to a file in this plugin's own store folder other than its stub, `AddHandler`/`AddType` mapping PHP to another extension, `SetHandler` to PHP, `engine on` or CGI under uploads, `RewriteRule`/`Redirect`/`ErrorDocument` to another host | urgent / high | persistence, the polyglot's trigger, the redirect hack — reported as directive kind, file and line, never the line's text |
| under uploads, an `auto_prepend_file` that is not this plugin's stub — `none`, `off`, empty, another file, a plugin's own — in a `.user.ini`, a `php.ini`, the file `user_ini.filename` names, an `.htaccess` `php_value` or a `SetEnv PHP_VALUE` / `PHP_ADMIN_VALUE` line; the same in wp-content or another directory between the site root and uploads, since PHP and Apache apply a directory's settings to every directory below it; at the site root `none`, `off` or empty (another file there is the site's own prepend, judged as above); and a directive file there or under uploads longer than the 64 KB the scan reads | urgent | `prepend_off_uploads`: it replaces the site's prepend for the scripts under uploads, and with it the layer's uploads guard. The name and value are read without their quotes, and an `.htaccess` line ending in a backslash is joined with the next, as Apache does |
| the live `auto_prepend_file` / `auto_append_file` of the PHP configuration | urgent | the `.user.ini` trick from the running interpreter's point of view |
| PHP in a hidden path (`.x.php`, `.well-known/…`) | high | the hidden drop — dotfile tool configs in vendored packages are recognised |
| PHP in `wp-content` outside any plugin, theme, mu-plugin or upload path | high | `wp-content/strange/s.php`; WordPress' own `.l10n.php` translations are recognised while they return literals — a translation's name over code is a stranger too. A file there that only returns or assigns data — Breeze's `breeze-config/`, WP-Optimize's `wpo-cache/config/`, Cache Enabler's `settings/cache-enabler/`, each behind a guard — is `inert_php` (info) |
| PHP under uploads or in `wp-content` that stops before any code runs: its first statement is `__halt_compiler()`, or an `exit` / `die` that is bare or takes a literal | info | `inert_php` — the data files plugins keep under PHP names (AIOS's firewall settings, a W3 Total Cache config); an exit after other code, a conditional one or `exit(system(…))` is no guard |
| this plugin's own store (`wp-content/ovos-codesafe/`, the legacy `ovos-console/`, a `CODESAFE_STORE_DIR` inside `wp-content`) and its mu-plugin, held against what the plugin writes: the prepend stub and the mu-plugin byte for byte, the data files by their exit guard and JSON body; an empty data file runs nothing and is silent (the plugin empties its consent file where it can neither rewrite nor remove it) | urgent / high | `store_modified` — urgent for the stub and the mu-plugin, which run on every request, high for a data file; verified files are silent and any other PHP in the store is a stranger |
| a drop-in (`object-cache.php`, `advanced-cache.php`, `db.php`, `wp-cache-config.php`, Autoptimize's `autoptimize_404_handler.php`) with none of its known plugins installed and no vendor header | high | the shell disguised as a cache config — a drop-in with a vendor header or an installed owner is listed as `info`, and read for the code shapes below all the same |
| a plugin data directory (`wflogs`, `w3tc-config`, `updraft`, …) whose plugin is not installed | high | listed and never descended: the directory is the finding |
| must-use plugins, drop-ins with an owner, `install.php` | info / high | listed for the operator (this plugin's own mu-plugin is verified instead); `install.php` on a live site is high |
| **checksums** — a core file that differs from wordpress.org's list for this version, or a PHP file under `wp-admin/` / `wp-includes/` the list never had | urgent | the backdoored `wp-load.php`, the `class-wp-helper.php` nobody shipped — `core_modified` / `core_foreign` |
| **checksums** — the same two verdicts inside a wp.org plugin's directory, against the plugin's own list for its installed version | high | `plugin_modified` / `plugin_foreign`; a file the list names under several md5s matches any of them; a premium or custom plugin, a single-file plugin and every theme have no list and are read for the shapes below instead |
| **where no list vouches** — request input fed to `eval`, `assert`, `create_function` or a shell command (`system`, `exec`, `passthru`, `shell_exec`, `proc_open`, `popen`, `pcntl_exec`, backticks); request input called as a function (`$_POST['f']($_POST['x'])`, in parentheses, past a comment), handed as the callable to a function that calls it (`call_user_func`, `array_map`, `usort`, `preg_replace_callback`, `register_shutdown_function`, `ob_start` …), or included; a runner a literal names or builds (`call_user_func('assert', $_POST['x'])`, `('sys' . 'tem')($_GET['c'])`) fed request input | urgent, high where an escaper, a sanitizer or a cast wraps the input (`escapeshellarg`, `sanitize_key`, `(int)` …) or the code dispatches on it through its own object or a literal prefix | `request_exec` — the one-line webshell, with or without the word `eval`. Request input is `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$GLOBALS['_GET']` and its kin, the raw body (`php://input`), `getallheaders()`, `apache_request_headers()`, `filter_input()`, and of `$_SERVER` the request's own fields: the headers (`HTTP_*`), the query string, the URI, the path info, `PHP_SELF`, the content type, `argv` — `DOCUMENT_ROOT`, `SCRIPT_FILENAME` and `SCRIPT_NAME` are the server's. Read with PHP's tokenizer: `$this->assert(…)` is a method, a definition is no call, `array_map('absint', $_POST['ids'])` hands a sanitizer the input, and a closure the code writes is its own callable whatever its body reads (`array_map(fn($k) => $_GET[$k], $keys)`; what the body runs is read where it stands). A callback that runs its own parameter — a closure, an arrow function or a function the file defines, before or after the call, whose parameter reaches `eval`, a command, an include or a call of it — is a runner when request input stands in an argument its parameters come from: `array_map`'s arrays, `array_walk`'s, `usort`'s and `array_reduce`'s array, `preg_replace_callback`'s subject, `call_user_func`'s arguments (`array_map(function($x) { eval($x); }, $_POST)`); fed the code's own data, or input where no parameter comes from, it is nothing. In every PHP file no list vouches for: themes, premium, custom and single-file plugins, must-use plugins at every depth, drop-ins (with an owner too), folders of the document root, `wp-config.php`, core when its list is not at hand |
| the same files: an `include` / `require` of a stream (`http://`, `ftp://`, `data:`, `expect://` …), of a file under uploads (`wp-content/uploads/`, the site's own uploads root, `wp_upload_dir()`) or in a temp directory (`/tmp`, `/var/tmp`, `/dev/shm`, PHP's temp and upload temp directories, `sys_get_temp_dir()`), of a media file (`.ico .jpg .png .gif .webp .bmp .pdf .txt .log .csv`) | urgent; high for a fixed `.php` file under uploads (a plugin's own config there), nothing for one in an uploads folder whose writer is installed | `include_foreign` — the `@include "\057…favicon_a1b2.ico";` loader; literals are read as PHP reads them, octal and hex escapes resolved, the file's name from the literals that end the expression however they are split, a subscript's key left out. `.svg` is left out (themes inline their icons by `include`), and so is `phar://` (vendored libraries' phar stubs include their own archive; an uploaded phar is named by its upload path or its extension). In `wp-config.php` anything under uploads is urgent |
| the same files: a decoder's output (`base64_decode`, `gzinflate`, `gzuncompress`, `str_rot13` — the markers the option check uses — and `strrev`, `hex2bin`, `gzdecode`, `urldecode`, `rawurldecode`, `convert_uudecode`, `bzdecompress`) or a stream's content (`file_get_contents('data:…')`, an `http://` read) fed to any of those runners | high | `eval_chain` — the obfuscated or fetched payload |
| in a theme, a premium plugin, a must-use plugin or a folder of the root: PHP that does something of its own when requested by URL, at any depth below a folder named for assets (`images`, `img`, `icons`, `fonts`, `css`, `scss`, `svg`, `audio`, `video`, `languages` …) that holds at least one image, font, style, script or translation | high | `asset_php` — the shell among a theme's images, or in a new folder below them. The folder's name alone is no proof (a PSR-4 `Css/` namespace, a view's `icons/`, a theme's `inc/css/` generators hold only PHP), and nothing runs from a stub, an exit first, a first statement that exits unless WordPress defined its constant (while that exit runs nothing itself: `exit(('sys'.'tem')(…))` is code), a first statement that calls a function only WordPress defines (`add_action()`: requested by URL, PHP stops there — unless the file defines or imports a function of that name itself, `function wp_boot() {…} wp_boot();`), returned literals (a build's `*.asset.php`, a `.l10n.php`, a table of strings through `__()` / `_n()`), or declarations alone (namespaces, classes, functions) |
| in the same places: a file named like one of core's `wp-` entry files (`wp-login.php`, `wp-load.php`, `wp-settings.php` …) in a directory with no `wp-settings.php` and `wp-includes/version.php` beside it | high | `mimic_core` — the copy of `wp-login.php` in a theme; a WordPress install in a folder of the root keeps its own, known by those two files (two empty directories of the right names are no install). `xmlrpc.php` is left out: libraries name class files so |
| a PHP file no list vouches for that is larger than 4 MiB | info | `oversize_php` — the first 4 MiB are read and judged, the rest is not, and the finding says so |
| a file the scan died judging — a chunk ran out of memory or time on it | high | `scan_crash` — before a PHP file larger than 256 KB is judged its name alone is kept in an option of its own (`ovos_codesafe_scan_judging`: area, path, size — a small write, nothing of the pass) and dropped once the file is judged; the chunk after a dead one resumes the pass where the dead chunk began it, names the file, passes over it and walks on, so no file can stop the scan for good, and a chunk that dies on a later file blames none. The database's checks are named and passed over the same way (`checks` in the database area), and cleared once they ran. Read it by hand |
| a call to a runner longer than the scan reads at once (32,768 tokens) whose verdict hangs on an argument's place — the callable of `array_map()`, `call_user_func()` and their kin — or a call on what a call returns, in a file that draws no other verdict | high | `oversize_call` — below that length a runner's call is never cut between the slices the tokenizer reads; past it `eval`, an include, a command and the decoders and sanitizers inside them are still judged by all their arguments, these alone cannot be. Read it by hand |
| **`wp-config.php`** — the one WordPress loads: ABSPATH's own, else the one a level up unless a `wp-settings.php` stands beside it there (which WordPress then never loads) | urgent / high | the three code shapes above, each with its line: the include of an uploads or temp file or of an image, the remote include, `eval(gzinflate(base64_decode(…)))`, `eval($_SERVER['HTTP_X'])`. Read once per pass, first, before the root's files |
| **`wp-content/cache`** — PHP that runs code where caches keep data | high | `cache_php`. What caches and template engines write there reads clean: an exit or a die first, after any header comment (WP Super Cache's pages, metas and debug log, LiteSpeed's guards), W3 Total Cache's four-byte expiry before its `<?php exit; ?>`, no PHP opener at all (W3 Total Cache's JSON blog map), returned literals, a compiled Twig, Blade or Smarty template by its compiler's own mark, and Docket Cache's object files and Autoptimize's gzip wrappers while their plugin is installed. The code shapes, polyglots, hidden PHP and `.htaccess` directives are reported there as anywhere; pages, styles and scripts are counted without being opened |
| **database** — administrators (registration date, sessions, last login), application passwords on admins, active plugins whose file is gone, scheduled hooks nobody listens to (never one WordPress core schedules itself: core hooks some of its listeners only on some requests), uninstall callables of gone plugins (info: no screen deletes a plugin that is not installed), options carrying code markers (every row but the ones this plugin writes, by their exact names — a row an intruder names `ovos_codesafe_…` is read like any other), foreign scripts / iframes / obfuscation in content and widgets (posts and pages, plus the rows a block theme keeps its markup in: Site Editor templates and template parts, global styles, the Customizer's Additional CSS, synced patterns and block-theme navigation menus — none of them files; published, draft, pending, private and scheduled alike, the status named in the detail; each pass reads first the rows the last pass reported, so a finding stays listed while it stands, then the 100 newest rows that carry a marker and 100 more onward by id from where the last pass stopped, so a row a site's embeds crowd out of the newest is read a few passes later), a site URL disagreeing with its constant, registration into a role above subscriber | info – high | the attacker's other filesystem; ids, option names and hook names only — never a login, an e-mail, a value or a post body |
| **database** — a scheduled hook whose listener was defined in a file under uploads or `wp-content/cache` or in `eval()`'d code (urgent), or outside every installed component — core, an installed plugin (one with a Plugin Name header; a folder under `plugins/` none heads is nobody's), must-use plugins, themes in any registered theme directory, drop-ins, a Composer `vendor` tree (high) | urgent / high | `cron_listener_foreign` — the backdoor that schedules its own hook and listens to it, which the orphan check passes. Each listener is resolved by Reflection in every form WordPress takes (closure, function, `Class::method`, `[class, method]`, `[object, method]`, an invokable); a method only `__call` or `__callStatic` answers is judged by its class's file. Dated by the file |
| **database** — a scheduled hook whose listener is one of PHP's own functions | urgent / high / info | `cron_listener_builtin` — urgent for `system()`, `exec()`, `assert()` and their kin, high for one that calls what it is handed, writes a file or rebuilds objects (`call_user_func`, `file_put_contents`, `unserialize` …), info for any other |
| **database** — a scheduled hook whose listener names nothing PHP can find | info | `cron_listener_unresolved` — WordPress fails on it when the event runs, and nothing says whose it is |
| a directory under uploads or in the root that changed after its newest file | info | something was removed or renamed here recently — dated, so codesafe can hold it against the waves |
| a file owned by another uid than its siblings; a symlink leaving the site | high | the web server writing among the deploy user's files; the symlink attack (silent on Windows and single-uid hosting, and for a core file the list verified byte for byte, which WordPress's updater writes as the web server's user) |
| a file that holds secrets inside a folder the web server hands out: an environment file (`.env`, `.env.<name>`; not the `.example`, `.sample`, `.dist`, `.template`, `.tpl` and `.default` copies), a copy of `wp-config.php` under a name PHP does not run (`wp-config.php.bak`, `wp-config.php~`, an editor's swap file), a database dump (`.sql`, also compressed; in the root, uploads and `wp-content` alone, a plain one by a dump tool's first lines), a repository's folder (`.git`, `.svn`, `.hg`) | urgent / info | `secret_exposed`, urgent: the site hands it out. `secret_in_webroot`, info: it is there, and the site kept it to itself or gave no answer; the detail says which. The scan asks the site's own address for each, once a pass (below) |

Only the plugin's own stub is the plugin's to such a line: the stub by its path,
with the text the plugin writes, byte for byte. A line that prepends or appends
any other file in `wp-content/ovos-codesafe/` or `wp-content/ovos-console/` is
urgent, as a line that names a file anywhere else. On a site that runs the
plugin from a folder of another name the same holds: the stub with the plugin's
exact text is the plugin's, an altered stub or another file under its name is
urgent.

A file that holds secrets is asked for, not judged by its name: one request
to the site's own address, as WordPress makes its own loopback requests —
three seconds, no redirect followed, 512 bytes of the answer. *Handed out*
means a 2xx whose bytes are the file's own first bytes, so a site that
answers every address with a page hands out nothing, and a server that
refuses the address leaves an info line. A repository's folder is asked by
one small file in it (`.git/config`) and reported as the folder. A pass
notes twenty such places at most (one past them is named in
`scan.skipped`) and asks once a background chunk, three times a *Scan now*
round. Nothing of the file or of the answer is kept or sent: the finding is
the path, the size, the date and what the site did. The request carries a
header signed with the site's key for that minute, so where a server passes
it on to WordPress the plugin does not report its own request as a
visitor's missing page. The answer is the web
server's as the site reaches itself; a proxy or a firewall in front of the
site may answer a visitor differently. Core's folders are not read for such
files, an empty file is none, and a symbolic link is left to its own finding
(a link that leaves the site).

Plus which protection is present — the active login-rate-limit, two-factor and
upload-scanner plugins, or "none detected" (commodity features this plugin
deliberately does not re-implement) — and a `debug.log` written under the
document root as a high finding.

Plus the **posture**: `DISALLOW_FILE_EDIT`, `DISALLOW_FILE_MODS`, debug
display, whether uploads denies PHP by `.htaccess` (Apache/LiteSpeed only),
world-writable uploads, world-readable `wp-config.php`, XML-RPC, open
registration and its default role, version control in the document root,
`readme.html`, and the ini fingerprint (`auto_prepend_file`, `open_basedir`,
`disable_functions`, `user_ini.filename`, OPcache).

The checksum lists come from wordpress.org — core by version and locale
(`api.wordpress.org/core/checksums`), every wp.org plugin by slug and installed
version (`downloads.wordpress.org/plugin-checksums`) — fetched once per version,
kept in a transient for a month, a 404 remembered for a week. wordpress.org
lists every md5 a file shipped under when it built a version more than once
(a tag edited after it was cut, trunk shipped under the same number); any of
them matches. A background
chunk fetches at most one list and yields the rest to the next request; a
*Scan now* round fetches three. Listed files missing from disk are counted per
area, never listed: hosts strip readmes, and a missing file is not an
intrusion. Every finding a list produced carries `md5 differs …` or `not in
the wordpress.org list …` as its detail, so the authority behind it is visible.

The database checks run once per pass, on a request that loaded every
plugin: a WP-Cron, admin or *Scan now* request at once, any request that
reached `wp_loaded` after a day of waiting for one. A request that exits
early (a language redirect at `setup_theme`) has not heard of the plugins'
cron listeners, and some plugins load none for anonymous visitors. They are
bounded (`LIMIT`s, twenty findings per detector), read-only, and report what
can be acted on without disclosing anything private: `users/<id>` with the registration date as the finding's
date (codesafe holds it against the attack waves of the same hours —
*admin #57 was registered forty seconds after 27.0.113.86 stopped probing*),
`options/<name>` with the length and the marker, `options/cron/<hook>` with
its schedule and next run in the detail and no date (a next run is no write) —
or, for a foreign listener, the listener's file in the detail and that file's
date — and `posts/<id>` with the foreign host. Leftover hooks and foreign
listeners keep twenty findings each, and so does every other database
check; what a cap leaves out is counted in `scan.truncated`, never dropped
unsaid. A `..` in a name an intruder chose (a
hook, an active-plugin entry) is written `%2E%2E`: codesafe refuses a whole
report over one path with a `..` segment.

The walks that could grow without end are bounded per pass. The root's
folders: six levels below the root and 20,000 names — enough for the
`images/x.php` or `.well-known/x.php` a shell is dropped as, not for the whole
of a second application in a folder; `wp-admin`, `wp-includes`, `wp-content`
and the plugin, theme, upload and must-use roots wherever they stand are left
to their own phases, `.git` and `node_modules` are skipped, and core's list
and the dated-directory check speak for the root's top alone. The cache:
sixteen levels and 50,000 names, a page cache mirroring its URLs; only
PHP-named, media and directive files are opened. A bounded walk reads its
directories in name order and a pass that runs out of names hands the next
pass the last name it read: the next pass lists what came before it again,
reads nothing of it, and goes on from there, so a cache larger than one pass
is read across passes (a walk that reaches its end, or whose place has gone
since, starts over). The stop is named first in `scan.skipped`, and the
report's `scan.bounded` says per walk what was read (`read`, `limit`, `depth`,
`deep` — the directories past the depth), where the pass began (`from`) and
where the next one will (`next`, empty when the walk reached its end). The
files and links an earlier pass found something in, in a part of a bounded
walk this pass does not reach, are read again before the database
(`scan.rechecked` counts them), so every report carries every finding it
knows and codesafe can take what a complete report leaves out for gone: a
file gone or cleaned since drops out, one still there stays listed. A chunk
keeps to its time between files as between directories. A PHP file no list
vouches for is read up to 4 MiB, tokenized only when an unrolled pattern
says a shape could be in it — a pattern PCRE cannot finish reads as a yes —
and then in slices of 32 KB cut at a statement's end, never inside a string
and never inside a runner's call or an include below 32,768 tokens, so a
dense file never becomes one token array (a 1 MB dense file peaks near
14 MB) and a call is never split from its arguments.

When the report is full (200 findings), a finding outranks the last listed
one of a lower tier, which is counted in `scan.truncated` in its place: an
urgent file is never lost behind a folder of high ones. Every area of the
report says how many of its own findings were made and not listed
(`truncated`, 0 included) — what the report's cap gave up where it stood,
and the database's caps for the database — so the per-area counts add up
to `scan.truncated`'s tiers and codesafe can judge gone area by area. The pass in progress,
the name of the file it is judging, the resume points and the cached checksum lists are kept in
the options table and share its trust: whoever can write there can also read
the API key a seal would be made with — and any core or plugin file a planted
list could hide is one only code running as the site can write — so they are
not sealed.

What it never does: write, delete, rename, quarantine or touch `.htaccess`;
follow a symlink; descend into `.git`, `node_modules` or `wp-content/upgrade`
(of a repository's folder it reads one small file's first 512 bytes, to hold
them against the site's answer);
read more than the first kilobyte of a media file, 64 KB of a directive file,
256 KB of a PHP file judged as data under uploads or 4 MiB of a PHP file no
list vouches for; send a file's content. Findings are paths, sizes and dates.
A finding is a place to look, not a verdict.

What it still does not read: the part of a PHP file past its first 4 MiB
(named, oversize_php); what lies past a walk's depth (counted in
`scan.bounded`); core's upgrade staging; `.inc` files in packages and folders
of the root (they run only when included, and vendored code sniffers ship
their bad-code fixtures under that extension); request input that reaches its
runner through a variable, or a runner's name built at run time
(`extract($_REQUEST); eval($code);`, `$f = 'assert'; $f($_POST['x'])`: the
shapes are what one expression says); a file whose date was set back to its
siblings' (droppers copy a neighbour's time, and honest deploys and editors
leave a package's dates apart, so no date-based finding is drawn); a PHP file
nothing includes (autoloaders reach any file under `src/`); trash, revisions,
auto-drafts and content types other than the ones above; the network's own
options on a multisite. A compiled template or a cache writer's file is read
for its shapes, never judged a stranger, and a cached checksum list is trusted
for its month (see above).

**Scan now** — the button under Settings → ovos codesafe → Integrity scan. Each
round spends up to fifteen seconds (always five short of `max_execution_time`)
and the page re-submits itself until the pass is complete, its Continue
carrying that pass on only: where background work finished it in the moment
before the page sent itself, the finished pass is shown and none starts
again; the results table
stays on that page, codesafe or not. Two presses in the same instant run one
pass: the scan's lock is a row of the options table one request inserts
(`INSERT IGNORE`) or takes over from a request that died by comparing the
time it read, where core's `add_option()` would let both hold it. **Background** — the *Integrity scan*
switch, on by default (or `CODESAFE_SCAN`): half a second per request after the response
went out, one pass per interval (`CODESAFE_SCAN_INTERVAL`, `1` or `7`
days), the position kept in one option between requests, no WP-Cron, no APCu.
A completed pass is posted to codesafe's `/api/v1/ingest/files` (the
SECURITY view's INTEGRITY tab); an instance without that endpoint answers 404 and
the settings page still shows the result, as it does when the project's
INTEGRITY switch is off and codesafe refuses the report.

The tier on a finding is the plugin's proposal. codesafe decides — against
the project's repository where one is mapped, the attack waves of the same
hours, and what an operator has already acknowledged — and a new urgent or
high finding, or a path that comes BACK after a scan said it was gone, pages
the project's channels at once.

### What PHP compiled

PHP keeps the files it ran or included compiled in memory (OPcache), each with
the time it was compiled and last used. That list is a second view of the site:
a file on it was run or included since the cache was last emptied, whoever put
it there and whichever request ran it.

While the **Integrity scan** switch is on, the end of a web request reads the
list at most once an hour, after the visitor has been let go and under a lock.
It reads the list's summary first and the whole list only below 20,000 compiled
files and with 32 MiB of memory free; where OPcache is off, or
`opcache.restrict_api` keeps the list from the plugin, it reads nothing. It
never runs on the command line.

Every PHP-named file under the site is placed. A file in WordPress's own folders
or in a plugin from wordpress.org is held by name against the file list
wordpress.org publishes for that version. A file in the document root, under
uploads or elsewhere under `wp-content` is judged as the scan judges one file,
at most 50 a pass, the newest first. A file that belongs to nothing is reported
as `compiled_uploads`, `compiled_root`, `compiled_hidden`, `compiled_content`,
`compiled_core_foreign`, `compiled_plugin_foreign` or `compiled_leftover`; a
compiled file that is gone and that no installed plugin or theme explains, as
`compiled_vanished`. At most 50 findings go out in one report, each with the
path, the size, the file's time and when PHP last used it. Never content.

What it does not say: which request ran the file, how often, or who. A file that
runs nothing (a comment-only stub, a directory guard) is not reported. A file is
judged once for each time PHP compiled it, and a report codesafe did not take is
sent again. The plugin keeps three options for this (`ovos_codesafe_compiled`,
`ovos_codesafe_compiled_seen`, `ovos_codesafe_compiled_lock`); uninstalling
removes them. What the hourly read costs on a real site is not measured.

### A flagged file on codesafe's request

A path, a size and a date do not say what a file is. So the answer to a files
report, the scan's or the executed-file watch's, may carry `flagged_wanted`:
up to five places, each an area and a path **a report of this site named**,
for findings codesafe holds as urgent or high. The plugin says in its hello
(`flagged`) whether it answers them.

There is no settings box. **`CODESAFE_CODE` set to `false` in `wp-config.php`
keeps every flagged file on the site**; the site then answers each place with
`off`, codesafe's row says the file was not read, and it is asked for no
more. The settings page has a line, *A flagged file on codesafe's request*.

What happens to an ask:

1. The answer is heard where the report was posted, and kept for this request
   alone. Nothing is stored: a place that got no answer is named again in the
   answer to the next report.
2. At the end of the request, after the scan's and the watch's own handlers,
   the visitor is let go where PHP can, the files are read and one post goes
   to `/api/v1/ingest/flagged`: `files` (`area`, `path`, `sha256`, and the
   bytes as `gz` or, where PHP has no zlib, `raw`, base64) and `withheld`
   (`area`, `path`, `why`). A post is 512 KB at most; a file that does not
   fit is left out and asked for again.
3. In codesafe a model reads the file beside its findings, and for a core or
   wordpress.org plugin file beside the publisher's original, and says whether
   it reads harmless, suspicious or malicious. codesafe deletes the file right
   after, read or not, and an hour after it arrived at the latest; it keeps
   the model's sentences and the file's hash.

| A place is answered with | when |
|---|---|
| its file | it is a regular file inside its area's folder, 1 byte to 64 KB |
| `sensitive` | its name is a credential's (`wp-config.php`, `.env`, a key or certificate, `config.php` and the like, with or without a leading dot); it is a copy of such a file (`config.php.bak`, `id_rsa.1`, a trailing `~`) or its name holds `wp-config` whatever its ending, since a copy keeps the passwords of its day, which the mask does not know; it is a database's dump or file, a log or an archive (`.sql`, `.sqlite`, `.db`, `.dump`, `.log`, `.zip`, `.gz`, `.tgz`, `.tar`, `.bz2`, `.xz`, `.zst`, `.7z`, `.rar` at the name's end) or a copy of one (`debug.log.1`, `dump.sql.bak`); it lies in a folder called `secrets`, `secret`, `credentials` or `certs`, hidden or not, or in `.ssh`, `.aws`, `.gnupg`, `.git`, `.svn` or `.hg`; it is `.npmrc`, `.netrc`, `.pgpass`, `.my.cnf`, `.git-credentials` or `.dockercfg`; or a private key's first line stands anywhere in its bytes. A script that only wears a dump's or an archive's name in front of `.php` is read |
| `too_large` | it is larger than 64 KB |
| `gone` | it is not there, is empty, is a folder, or is reached through a link |
| `unreadable` | PHP cannot read it |
| `off` | `CODESAFE_CODE` is `false` |

Any other hidden file is sent: a dropped script hides behind a dot. Where a
file spells out the value of `DB_PASSWORD`, of one of WordPress's eight keys
and salts, or of this site's codesafe key, each from 8 characters on, the
value is replaced by `[masked by the site]` before the file is hashed and
sent. A password written into a file under a name the name rule does not
know, and that is none of those values, would be sent.

## Security events

Errors say what *broke*; security events say what was *refused* — and refusals
are where an attack is visible before anything breaks. With the switch on (the
default), the plugin reports:

- **Failed logins** (`auth_failure`) — every door funnels through the same
  hook: the wp-login form, XML-RPC, REST basic auth, and rejected application
  passwords. The username is masked to every fourth character, the rest
  starred (`marcin` -> `m***i*`), so the line keeps the length — and past 24
  characters it states the real length instead (`x***x***...[4000]`), which is
  what a credential-stuffing probe looks like. It is the one identity masked
  in the plugin: inside a sentence codesafe could not recognise it as a name,
  and the account travels beside the line as `context.userId`. A login typed
  as an e-mail address travels as written — codesafe finds an address
  anywhere, masks it and keeps the original encrypted. The reason travels as
  WordPress' error codes (`invalid_username`, `incorrect_password`), never as
  core's HTML error messages.
- **The login that succeeded after failures** (`auth_success`) — the
  credential-stuffing success, with the failure counts and the account it
  landed on. The count codesafe judges it by is the account's own: an
  address is many people, so failures from the same address on other
  accounts are named in the line and counted for nothing. Clean logins are
  never reported.
- **Rejected nonce checks** (`csrf_reject`) — a failed `check_admin_referer` /
  `check_ajax_referer` on which WordPress stops the request ("the link you
  followed has expired", an ajax `-1`) is the CSRF signal (or an
  expired-session replay), reported each time; the nonce action name says
  which form was targeted. Where the code that checked told WordPress not
  to stop and goes on, nothing was rejected: the row then ends in "the
  request was not stopped on it", and there is none when a signed-in
  person's own page of the site sent the request (the browser's
  `Sec-Fetch-Site: same-origin`) — the heartbeat of an open admin tab whose
  nonce grew old. A request from another site, from a sibling host, or one
  that says nothing of where it came from is always a row.
- **Forbidden REST calls** (`permission_denied`) — REST requests answered
  401/403, the shape of user enumeration and capability probing; reported
  with the error code and route.
- **Sensitive admin changes** (`privileged_action`) — the moves an attacker
  makes *after* getting in, routine for an admin but an audit trail during an
  incident: user creation and role grants (an administrator created is its
  own kind; a sign-up is not reported — see below), plugin and theme
  installs and activations, changes to the
  `users_can_register`, `default_role`, `admin_email`, `siteurl` and `home`
  options (the option *name* only — values are deliberately not reported),
  saves from the theme/plugin file editor by an account WordPress lets edit
  those files (anyone else's attempt, which WordPress refuses, is a
  `permission_denied` under that kind's budget), application passwords minted
  for administrators, and every plugin the auto-update switched on.

  A sign-up is routine and reports nothing, as a clean login does: an account
  made by no one who may create accounts, with no capability the site's
  default role lacks — what an open registration or a shop's checkout makes.
  An account above the default role, any account an administrator creates,
  and every sign-up while the default role itself can write posts (the
  open-signup-into-administrator trap) are reported.
- **The plugin's own words** (`sensor_goodbye`, `sensor_settings`) — codesafe
  relies on this plugin to see the site, so the plugin says when it stops
  seeing: a deactivation sends `sensor_goodbye` before the Shield's consent is
  rewritten, with the deactivating admin's account; a saved settings page
  sends `sensor_settings` naming the keys that changed and the switches that
  went off or on — **names only, never a value**: not the URL, not the key,
  not an address. A site pointed at another codesafe tells the old one it is
  leaving first, synchronously, with the key that one knew. Both go out
  whatever the *Security events* box says (they are about this plugin, not the
  site), and neither becomes an issue: codesafe opens a **sensor case** on its
  INBOX for the project and closes it when the plugin says hello again — the
  goodbye keeps that request's own hello quiet, and the activation hook makes
  the first request after a reactivation say hello at once; a plugin update
  deactivates and reactivates silently, with neither word. The hello itself
  is sent while the plugin is pointed at codesafe with a key, even with the
  enabled box unticked or `CODESAFE_ENABLED` false — it then says
  `errors: false`, so codesafe reads the switch-off instead of a day of
  silence. It names the site's host (`home_url`), so codesafe tells two
  senders on one key apart, and it is never sent from the command line
  (WP-CLI, cron): php-cli reads no `.user.ini`, so its prepend layer would
  read off and the hello would say the site lost a layer it still has.

They arrive in codesafe as `security` events, grouped apart from errors and
accepted independently of the project's severity threshold. The refusals
(failed logins, rejected nonces, REST 401/403s) are informational: no issues,
no alerts, they feed codesafe's attack detection and the address reputation.
The two kinds that *happened* do become issues — a login that succeeded after
failures, and a sensitive admin change — and codesafe's default rules escalate
the ones that matter: a success after five or more failures or from a known
attacker's address, a theme install through the admin (the forced install that
opens the Click2Shell chain on WordPress before 7.1.1), a file-editor save and
a newly minted application password — those reach whoever the project's alert
policy names. Each kind has its own per-minute budget — 30 for the
refusals, 60 for `shield_observe`, 120 for `shield_block` — so a
credential-stuffing run cannot turn the reporter into the flood it surfaces,
nor silence the privilege grant or the block that follows it. Sensitive admin
changes (`privileged_action`) and executed files are never held back; what goes
over a budget is counted and sent as one summary event of its kind (`summary`,
`suppressed`) when the minute closes. A window that starts ahead of the clock
was planted, never opened, and closes at once (see *Times the plugin keeps*).

Reports leave at the end of the request in batches of at most 50 events and
256 KB: four posts at most once the visitor has the page (php-fpm, and
LiteSpeed's PHP), none started after two seconds of posting, a retry
included, and one each
time the request sends while the visitor's connection still waits for them
(mod_php, CGI). WordPress's cron (`wp-cron.php`, unless `ALTERNATE_WP_CRON`
is on) keeps nobody waiting and posts as a released page does. What a
request does not post, and a batch codesafe certainly did not take, waits in
APCu for a later request: ten batches, the newest kept, each posted within
the hour, and posting backs off for 30 seconds after codesafe did not take
one or its answer was lost. A kept batch is never mixed into a request's own
reports: once codesafe took a request's own post, the oldest kept batch
follows on its own, one a request, and a request with nothing of its own
posts one only where nobody waits for it. A waiting visitor so waits for one
post of its request's own at most, and a second once codesafe answered it
(a second each, 1 s at most); a plain page view waits for none. A batch whose
answer was lost after it went out counts as delivered and is never sent
twice. The security events of a batch the site cannot keep, gives up to keep
a newer one, kept past the hour, or that codesafe refused for good, are
counted into their kind's summary, as a budget's excess is.

It is on by default; untick Settings → ovos codesafe → *Security events*, or
lock it off in `wp-config.php`:

```php
define('CODESAFE_SECURITY_EVENTS', false);
```

The codesafe side is on by default for every project (the per-project
*Security events* switch under the project's Data tab is the off switch).
The Shield's own kinds (`shield_observe`, `shield_block`, `shield_rate`,
`shield_landed`, `shield_hold`) do
not depend on this switch — detection is its own consent.

## Times the plugin keeps

The plugin keeps its waits in the options table, in transients and, for the
rollups, in APCu: the security-event and not-found budgets' windows, the
integrity scan's lock, its last pass and the database checks' day of waiting,
the executed-file watch's lock and its retries, the hello's and the
inventory's next send and its last look at the
plugin and theme folders, the rollups' flush mark, the cached checksum lists and
release answer. Its own code writes each one as the time it acted, or as a
retry a known span after that. A time further ahead was written past the
plugin — by another plugin that writes options it should not, or by whoever
has the database — and would hold its guard shut for good, since its age is
negative and below every limit. So such a time is stale: the window closes,
the lock is taken over, the pass, the hello or the inventory is due, the
cache is fetched again. Five seconds ahead are allowed, for servers that
share one database and keep their clocks a little apart; a time planted
within them holds its guard no longer than the guard's own span. A cached
transient also holds no longer than the time stored inside it says,
whatever timeout WordPress keeps beside it (a transient stored with none is
kept for good): a budget's minute, a checksum list's month (a week for a
version wordpress.org did not have), the release answer's twelve hours.
The hourly read of what PHP compiled keeps its last run and what it has judged
in two options, and its lock in a third.

## What never leaves the site

Every report is reduced before it is sent, in the plugin — codesafe redacts
again on its side as a backstop, but the first cut happens here:

- **Credentials are dropped**, by field name, wherever they stand: request
  variables, headers, the request body and the URL's query string. The list
  covers passwords in every spelling (`pass`, `pwd`, `user_pass`, `pass1`),
  tokens, secrets, keys, authorization headers, cookies — and a
  **CSRF nonce** (`_wpnonce`, `_ajax_nonce`, every field with `nonce` at a word
  start). A nonce is short-lived, but it is a per-user, per-action token, and
  it had no business travelling. Names that merely contain the letters
  (`announce`) are untouched. Payment fields go the same way in every
  gateway's spelling — card number, security code (`cvv`, `cvc`, `csc`),
  expiry — with `rp_key`, account numbers and IBANs.
- **Query-only credentials** — `key`, `code`, `auth`, `sig`, `signature`,
  `otp`, `pin`, `hash`, by exact name — are dropped from the URL and from the request's query and post bags alike, so
  the password-reset link's `key` never leaves in a bag while the URL beside it
  says `[redacted]`.
  The login name beside them (`log`, `user_login`) still travels as typed:
  codesafe masks it on arrival and keeps the original encrypted for an
  audited REVEAL — masked here, it could never be revealed.
- **The request body is a document, not text**: `structure`, the
  default, parses it — form, JSON, XML-RPC — walks the keys the way the
  variables are walked (so `opts[api_key]` is caught, and a percent-encoded
  credential is decoded first), masks what is left inside the values, and
  re-encodes at 8 KB. A body that will not parse is dropped rather than handed
  to a regex. `off` sends none.
- **E-mail addresses and usernames travel as written** to codesafe, which
  masks them on arrival and keeps the original encrypted for an audited
  REVEAL and a replay — the request variables and body, the URL and referrer, the extra data, a WP-CLI command's arguments, a
  security event's or a not-found line and a Shield report drained from the
  early layer. Every secret above is still dropped here. The one exception is
  a login name written into a failed-login line, masked to every fourth
  character (`marcin` -> `m***i*`): codesafe cannot recognise a name inside a
  sentence. The early layer's own queue files on the site keep their URLs with
  the secrets dropped and the people in them, like everything else.
- **URLs are read raw and judged decoded**: the uri and the referer
  never pass through `sanitize_text_field()`, which deletes every `%XX` and
  turned `anna%40example.com` into an unrecognisable `annaexample.com`. A
  secret's name is recognised percent-encoded (`%74oken=`), behind an encoded
  `=` (`token%3D…`) and inside a URL carried as a value (`redirect_to`, up to
  three levels deep) — in the uri, and in a request field that holds a URL
  or a query, whose nested `pwd=` the query bag used to carry whole.
- **Headers**: only the ones that change what the site answers
  (`Accept*`, `Content-Type`, `X-Requested-With`, the site's own `X-…`),
  never a cookie, an authorization or the forwarding family, and the
  browser's four `Sec-Fetch-*` headers (`Site`, `Mode`, `Dest`, `User`)
  with every request a report carries — a Shield report the early layer
  queued carries the refused request's — each cut to a short word such as
  `cross-site`, `no-cors` or `image`. They hold no personal data: they say
  how the browser was asked to send the request, never who sent it.
  codesafe reads them to tell an image or a script another site's page made
  a visitor's browser load from a request the visitor sent.
- **Traffic rollups** carry counts under names WordPress itself defines —
  never a URL, an address, a user agent or a cookie.
- **The inventory** says what is installed, never where or how it is
  configured; **the scan** sends paths, sizes and dates, and for a compiled
  file when PHP last used it; **a flagged file on codesafe's request** is
  the one content a report leads to, never a file nobody asked for, a file
  outside its area's folder, a link, a file with a credential's name or a
  copy of one, a database dump, a log, an archive, a folder of secrets or of a
  repository, a file with a private key in it or one past 64 KB
  ([the whole list](#a-flagged-file-on-codesafes-request));
  **code on codesafe's request** never names or sends a file outside the
  asked item's folder, a link, a file with a credential's name, a folder of
  secrets, a file with a private key in it or one past
  1 MiB ([the whole list](#code-on-codesafes-request)); **the
  Shield** sends the matched fragment, capped at 200 bytes, none where a
  secret could be it and scrubbed of secrets by text, and reads the body only
  while a body rule is live.
  For a request it watched it sends which kinds of thing the site did, with
  names and kinds and never a value, a statement, an answer or a cookie. With
  hold and ask switched on in codesafe, and only then, the question about a held
  request carries the URL, without what a report's URL loses, and the first 200
  bytes of each marked value.
- **DOM snapshots** (on by default) strip input values and scripts in the
  browser, before upload, and blank every area marked `data-codesafe-mask`;
  the page's text goes as it is — a customer's account page with it. Untick
  *DOM snapshot* where that is more than you want in codesafe.
- **The hello** says which of the plugin's own switches are on, on or off,
  whether PHP's `auto_prepend_file` runs the Shield before WordPress, the
  plugin's version and the environment every report carries — once a day and
  whenever one of them changes, so codesafe's project list can dim a feature
  switched on there but off here. Never another setting's value, a URL or a
  key.

## Automatic, signed updates

The plugin keeps itself current, with no updater plugin, license
key or update server involved. Its header declares the GitHub repository as its
`Update URI`, so WordPress core's own update flow (5.8+) asks the plugin for
its latest GitHub release: new versions appear under **Dashboard → Updates**
and install like any directory plugin, straight from the release zip.

- **One-click**, from **Dashboard → Updates** or the Plugins screen, or `wp plugin update ovos-codesafe`.
- **Unattended** — flip **Enable auto-updates** in the Plugins list (`wp plugin auto-updates enable ovos-codesafe`) and core's twice-daily cron installs new versions on its own.
- The check is fire-and-forget: an offline host, a rate-limited GitHub API or a missing asset just means "no update visible right now", never an error on your dashboard.
- A successful answer is cached for twelve hours. **Check again** on the updates screen bypasses core's own cache; to also drop the plugin's, `wp transient delete ovos_codesafe_latest_release`.
- **Updates keep the plugin's folder.** The release zip unpacks into `ovos-codesafe/`; on a site where the plugin sits in another folder (a GitHub source zip, a clone, a renamed folder), the update is moved to that folder's name before WordPress installs it, so the plugin stays active and its auto-update toggle is kept — on the update screen, the Plugins list, bulk updates and auto-updates. A package without `ovos-codesafe.php`, or a move the filesystem refuses, installs nothing. The update offer names that folder as its slug, which is where the auto-updater looks for the version to restore when an update breaks the site.
- **A request an update catches finishes.** A request that began on the old files and cannot load a class of the plugin any more — an update that deletes the old folder before it moves the new one in — finishes without the plugin's later work (the scan, the settings page), what the plugin registered before staying, and PHP's log says so; a hook or a shutdown function the plugin registered that meets such a class later in the request ends alone, a filter handing on the value it was given, with one line in PHP's log for the request. Any other error is not hidden. The update's download filter is the one callback left unguarded: it must fail rather than let WordPress fetch a package unverified, and so is the notice of a missing class, which loads no class of the plugin but the one it names. An update that copies the new files in one by one (FTP, in either order) ends no request either: a file of this version that the version before loads registers its hooks as that version did until the class that guards them has arrived. A class missed again five minutes or more after it was first missed is no update in progress: the admin pages name it to a user who may switch plugins off and say to install the plugin again, until the class loads.
- **No update through a link.** While the plugin's folder is a link (a symlink, or a Windows junction) to a folder outside the plugins directory, no update is offered: WordPress moves the folder aside and deletes it after the update, and through the link that empties the folder it points at. Update such a copy where it lives, with git or by hand.

**Every release is signed, and while the plugin is active it verifies the signature before WordPress installs a byte**. The release workflow signs the zip — Ed25519, over the whole file — with a key that lives in a GitHub environment admitting release tags only, and publishes the signature beside the zip (`ovos-codesafe.zip.sig`). On update the plugin downloads both, verifies with `sodium_crypto_sign_verify_detached()` (WordPress bundles it for its own update signing, so it exists on every install) and hands WordPress the verified file. A package that does not verify is refused with a message on the update screen and nothing is installed; a release without a signature is not offered at all. There is no degraded mode. The public key is in the source (`Updater::PUBLIC_KEY`, `0d91f295…919c04`) and in [`RELEASE.md`](RELEASE.md).

The signature check and the folder are the plugin's own work, so they happen only while WordPress has the plugin loaded: **a deactivated plugin is updated by WordPress alone**, unverified and into `ovos-codesafe/`. Deactivating the plugin therefore withdraws its cached update offer, and the offer comes back once the plugin is active again and has asked GitHub. An update WordPress runs with the plugin not loaded in some other way is not covered either: run `wp plugin update` without `--skip-plugins`, and on a multisite network activate the plugin network-wide or on the main site, since the network admin, where updates run, loads the network's plugins and the main site's, not those of the other sites.

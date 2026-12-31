<p align="center">
	<img src="docs/header.png" alt="ovos codesafe — the WordPress client: from the first threat to the verified patch" width="940">
</p>

# ovos codesafe for WordPress

[ovos codesafe](https://ovos.github.io/codesafe/) works around the clock, end to end: it detects the attacks on your site and the errors in your code, shields against the attack pattern while the fix ships, and proves the fix held. Built for a time when AI writes the exploits.

This plugin connects a WordPress site to codesafe. It judges each request against codesafe's Shield rules before your plugins run, and reports what the site sees: attack probes and failed logins, files nobody shipped, the plugins it runs, and the errors in its code. You get **your own codesafe instance** — run for you by ovos, or set up on your own infrastructure for larger organisations. **The plugin is the client, and it is free** — GPL-2.0, no telemetry of its own. [Talk to us](#talk-to-us) about getting an instance, or [try the live demo](https://codesafe-demo.ovos.at/) first.

**Roughly half of what a public WordPress site reports is not a bug** — it is scanners looking for a way in. codesafe counts those apart from real errors, folds them into attack waves, matches your installed plugins against the vulnerability feeds so "vulnerable **and** being probed" is something you see rather than guess, and, for a CVE with no patch out yet, lets this plugin **shield** the site against the exploit's request shape until the update lands.

## Contents

- [Requirements](#requirements) · [Quick start](#quick-start) · [Recommended settings](#recommended-settings) · [APCu](#apcu)
- [Settings reference](#settings-reference) · [What leaves the site](#what-leaves-the-site-and-what-never-does) · [Updates](#updates) · [Troubleshooting](#troubleshooting)
- [What codesafe does with it](#what-codesafe-does-with-it) · [Advanced](#advanced) · [For developers](#for-developers) · [Talk to us](#talk-to-us)
- The long version of every feature: [docs/FEATURES.md](docs/FEATURES.md)

## Requirements

- **WordPress 6.0+** and **PHP 8.3+** — the `Requires PHP` header keeps older hosts from activating it.
- **An ovos codesafe instance** reachable from this site (HTTPS). One instance serves all your sites and services.
- **APCu — optional, but worth having.** Traffic rollups need it, and so do three parts of the Shield. See [APCu](#apcu).

## Quick start

1. **Install.** Download [`ovos-codesafe.zip`](https://github.com/ovos/codesafe-client-wordpress/releases/latest/download/ovos-codesafe.zip) and upload it under **Plugins → Add New Plugin → Upload Plugin**, or:

   ```sh
   wp plugin install https://github.com/ovos/codesafe-client-wordpress/releases/latest/download/ovos-codesafe.zip --activate
   ```

   The plugin is not on wordpress.org; it updates itself from this repository afterwards ([Updates](#updates)).

2. **Have the project in codesafe.** On the PROJECTS tab, add a project for this site if it has none. For browser errors, switch JS errors on for the project.

3. **Connect.** In wp-admin go to **Settings → ovos codesafe**, type your codesafe address under *Connect to codesafe* and press **Connect**. codesafe asks you to sign in and pick this site's project — any operator may — and adds this site's origin to the project's allowed JS origins; the browser comes back with the URL and both keys saved, **Enabled** ticked and a test error sent. The keys never travel through the browser: the site trades a one-time code for them, server to server, with a secret that never left it. Connect needs a codesafe that has the connect page; on an older one, or if you prefer, paste the project's keys into the fields below the button and tick **Enabled**, the master switch.

4. **Test.** The page says what codesafe answered to the test error, and the error is in the grid within a second; **Send test error** sends another.

5. **Read through the switches** ([below](#recommended-settings)). They all start on — each one is a feature of codesafe, described where you would switch it off — and codesafe's project switches decide what it takes. Browser errors and DOM snapshots start once the JS key is set.

Prefer code? Each setting has a `wp-config.php` constant that wins over the page and locks the field — with `CODESAFE_URL` or `CODESAFE_API_KEY` defined, the connection is the server's and the page offers no **Connect**:

```sh
wp config set CODESAFE_ENABLED true --raw
wp config set CODESAFE_URL https://codesafe.example
wp config set CODESAFE_API_KEY 'the project api_key'
wp config set CODESAFE_JS_KEY 'the project js_key'
```

## Recommended settings

<p align="center">
	<img src="docs/settings.png" alt="The plugin's settings screen in WordPress admin: the Connect to codesafe box with its address field and Connect button, then the codesafe URL and API key, log level, the switches for 404 reporting, traffic rollups (under an APCu line), security events and auto-update on codesafe's word — all ticked, as they start — the Shield status, the Shield coverage line with its two paste lines, the store, the executed-file watch, the integrity scan and its interval, release label, environment, tags and the trusted proxy, the browser-error options, and the Send test error and Scan now buttons" width="940">
</p>

**Everything starts on; codesafe decides.** Every feature on the page is on by default (only *Enabled*, the master switch, and *Also load in wp-admin* start off), and every one that sends something has a second half on the codesafe project: the 404, SECURITY and ROLLUPS switches, CVE for the inventory, INTEGRITY for the integrity scan and the executed-file watch, AUTO-UPDATE, JS errors with the origins allowlist, and the Shield. codesafe takes only what the project has on, so the boxes here say what this site *can* send, and a box you untick (or a constant set to `false`) is the site's own no. Read through them once: each describes a feature of codesafe.

**Always on, no box to tick.** The software inventory and the Shield run whenever the plugin is connected: codesafe drafts the Shield's rules from the inventory's CVE findings, publishes them to this site automatically, and decides which may block — the project's Shield switch (block, observe or off) and each rule's mode, with every rule's side effects shown and a switch to turn one rule off for this project alone. The server keeps its own say through constants (see [Advanced](#advanced)). From 1.0.5 a site with the Shield on shows a decoy path in its `robots.txt` answer and in a response header; see FEATURES.

**The defaults, and when to change them.** None of these blocks anything; only auto-update changes the site, and only once codesafe asks.

| Setting | Default | Change it when |
|---|---|---|
| Enabled | off | tick it once the URL and the key are in — the master switch |
| Log level | `4 — warning` | `3 — error` for a noisy legacy site, `5 — notice` when you want more |
| Report 404s | on | never, as a rule — scanner and broken-link traffic, counted apart from errors and never turned into issues, is the probe signal |
| Traffic rollups | on | never — it counts only where the [APCu](#apcu) line says *available*, and codesafe takes it only with the project's ROLLUPS switch on. A project with it off refuses; the site then sends nothing for an hour, asks again, and says so under the box |
| Security events | on | never, as a rule — failed logins, the login that succeeded after failures, rejected nonces, forbidden REST calls, sensitive admin changes; usernames masked, a per-minute budget per kind (a flood is summarised, admin changes never held back) |
| Auto-update on codesafe's word | on | nothing happens until codesafe names a plugin, a theme or WordPress itself: one that is vulnerable **and** probed while the project's AUTO-UPDATE switch is on, or one an operator picks with **TURN ON** on the project's SOFTWARE list — then WordPress' own auto-update is switched on for it, the one virtual patch WordPress supports natively; an operator's **TURN OFF** there switches it off again (that entry alone; for WordPress itself it only withdraws codesafe's override). For WordPress itself that is minor releases only, even where `WP_AUTO_UPDATE_CORE` is `false` (untick the box to stop that; never a major release, never past `DISALLOW_FILE_MODS`, `AUTOMATIC_UPDATER_DISABLED` or a version-controlled site). On a site with a release pipeline untick it, or leave the project's switch off and pick nothing |
| Integrity scan | on, weekly | a read-only walk for files nobody shipped and the site's hardening posture, shown on this page; codesafe takes the report with the project's INTEGRITY switch on. Press **Scan now** once right after installing. While it is on, the plugin also reads once an hour what PHP has compiled and reports the files that belong to nothing. |
| Report JavaScript errors | on, with the JS key | window errors, unhandled rejections, failed fetch/XHR calls from the browser |
| Trace correlation | on | off only if a firewall rejects the extra header — a failed browser request and the PHP error behind it share one trace id |
| Request body | `structure` | `off` keeps every body on the site, and a failed POST cannot be replayed |
| DOM snapshot | on | off where pages carry personal data you do not want in codesafe: a snapshot carries the page's text ([What leaves the site](#what-leaves-the-site-and-what-never-does)) |
| Inline styles into snapshots | on | off where upload size matters — up to 400 KB of CSS per snapshot, so it renders styled |
| Also load in wp-admin and on the login page | off | on when admin-side JavaScript errors matter to you (noisier) |

**Turn on when it applies.**

| Setting | When | Why |
|---|---|---|
| Shield coverage FULL (`auto_prepend_file`) | when you can add one line to the PHP configuration — the page prints it | codesafe shows SHIELD FULL instead of SHIELD BASIC: the Shield judges every anonymous request before WordPress exists, direct hits on plugin files included, and the *Executed-file watch* (on by default) starts recording the PHP files nobody shipped the moment they run — see [Advanced](#advanced) |
| Release label | when you deploy with a version or a commit | every report carries it, and codesafe compares a release against the one before |
| Environment | on staging and test sites | `staging` shows as a badge beside the project name; blank sends WordPress' own `WP_ENVIRONMENT_TYPE` |
| Tags | when one instance serves many tenants or regions | one filter per tag in codesafe |
| Trusted proxy header and ranges | behind Cloudflare, a load balancer or another proxy | reports, rate rules and offender scores name the visitor instead of the proxy |

**Leave off unless you know why:** the Shield's `CODESAFE_SHIELD_KILL` constant, which switches the whole Shield off with no network — for a host that must never call home, or the moment a rule misbehaves and codesafe cannot be reached.

## APCu

APCu is PHP's shared memory between requests. On this page it matters for one switch and for part of the Shield:

- **Traffic rollups need it.** The per-minute counters accumulate in APCu and one request per minute ships them. Without APCu the switch collects nothing and sends nothing — deliberately silent, because a host without shared memory could only produce wrong numbers. The Shield's per-rule hit counters ride the same memory, so they are missing too.
- **Everything else works without it.** Errors, security events, the inventory, the integrity scan with its hourly look at what PHP compiled, the decoy path and the Shield's matching itself: the Shield keeps its rules in a file under `wp-content/ovos-codesafe/` (or `CODESAFE_STORE_DIR`) when there is no APCu. Three parts of the Shield need it: rate rules, which are skipped without it; the watch on a request that carried attack values (`shield_landed`), which then watches nothing; and hold and ask, which then neither reports nor holds.

**How to tell:** the settings page says so on the **APCu** line right above *Traffic rollups* — *available* or *NOT available on this server's PHP*. Ask your host to enable the `apcu` extension for the **web server's** PHP (mod_php or PHP-FPM); on your own server that is `apt install php-apcu` or the equivalent, then a restart of PHP. The command line's `php -m` does not count: CLI PHP usually has APCu off even when the web server has it on.

## Settings reference

Every value lives under **Settings → ovos codesafe**, or as a constant in `wp-config.php` — a defined constant wins and locks the field.

| Setting | Constant | Default | |
|---|---|---|---|
| Enabled | `CODESAFE_ENABLED` | `false` | master switch for PHP and browser reporting |
| codesafe URL | `CODESAFE_URL` | — | the codesafe instance's base URL, e.g. `https://codesafe.example`; http(s) only — the form saves any other scheme as no URL and the plugin's own connections speak nothing else; a private or loopback address works |
| API key | `CODESAFE_API_KEY` | — | the project's secret api_key (PHP errors) |
| Log level | `CODESAFE_LOG_LEVEL` | `4` | send errors with syslog priority ≤ this (0 emergency … 7 debug) |
| Report 404s | `CODESAFE_REPORT_404` | `true` | front-end not-found requests, REST routes and admin-ajax actions this site does not have, as access events — rate-limited, static assets ignored, never issues |
| Traffic rollups | `CODESAFE_ROLLUPS` | `true` | anonymous per-minute request counters and duration histograms by the page type WordPress resolved — REST per registered namespace, admin-ajax per registered action — and logged-in state; needs APCu and the project's rollups switch |
| Security events | `CODESAFE_SECURITY_EVENTS` | `true` | refused actions and sensitive admin changes as `security` events; a per-minute budget per kind, the excess summarised |
| — | `CODESAFE_CODE` | `true` | no settings box: when codesafe asks for the code of a plugin or theme this site reports, its code files are listed and the ones codesafe picks are sent, and when it asks for a file the integrity scan or the executed-file watch flagged, that file is sent ([what, and what never](#what-leaves-the-site-and-what-never-does)); `false` keeps every such file on the site; a plugin's or theme's code is off wherever the inventory is off too |
| — | `CODESAFE_INVENTORY` | `true` | no settings box: installed plugin/theme/core versions, daily and on change; `false` keeps them on the site; needs the project's CVE switch (on by default) |
| Auto-update on codesafe's word | `CODESAFE_AUTO_UPDATE_VULNERABLE` | `true` | WordPress' own auto-update switched on for what codesafe names: a plugin or WordPress itself that is vulnerable and probed (with the project's Auto-update switch), or a plugin, a theme or WordPress' minor releases an operator picks on the project's SOFTWARE list; for WordPress itself minor releases only, over `WP_AUTO_UPDATE_CORE` `false` while this is on; an operator's TURN OFF switches it off again (for WordPress itself: codesafe's override withdrawn, WordPress' own setting untouched); needs the inventory |
| — | `CODESAFE_SHIELD_DETECT` | `true` | no settings box: pull this site's exploit rules (match, rate and virtual-patch rules) and codesafe's threat addresses every five minutes, and judge every request — an anonymous one before the other plugins load, a signed-in one there by the blocks that refuse whoever asks and whole at `plugins_loaded`; `false` stops the judging; fails open |
| — | `CODESAFE_SHIELD_ENFORCE` | `true` | no settings box: 403 on a request a blocking rule or a threat address matches — which rules block is codesafe's word; `false` stops all blocking on this site; inert without detection; read per request |
| — | `CODESAFE_SHIELD_KILL` | `false` | constant only: the whole Shield off, no network; codesafe shows the project's Shield as switched off by the server |
| Integrity scan | `CODESAFE_SCAN` | `true` | the background read-only walk for files nobody shipped; **Scan now** works without it. While it is on, the plugin also reads once an hour what PHP has compiled and reports the files that belong to nothing. |
| Scan interval | `CODESAFE_SCAN_INTERVAL` | `7` | days between background passes (`1` or `7`) |
| Executed-file watch | `CODESAFE_ENTRY_WATCH` | `true` | record every PHP file the site runs that WordPress did not ship as an entry point; records only while the `auto_prepend_file` layer is active ([Advanced](#advanced)); on multisite the main site's |
| Release label | `CODESAFE_RELEASE` | — | deploy label on every report, announced to codesafe once when it changes |
| Environment | `CODESAFE_ENVIRONMENT` | — | deployment stage; blank sends `WP_ENVIRONMENT_TYPE` |
| Tags | `CODESAFE_TAGS` | — | comma list on every report (`shop, eu, tenant:acme`); lowercase, up to ten |
| Report JavaScript errors | `CODESAFE_JS_ENABLED` | `true` | loads the bundled browser client on the front end |
| JS key | `CODESAFE_JS_KEY` | — | the project's public js_key (browser errors) |
| Trace correlation | `CODESAFE_JS_TRACE` | `true` | W3C traceparent header on the page's same-origin fetch/XHR calls |
| Request body | `CODESAFE_REQUEST_BODY` | `structure` | `off` — none; `structure` — parsed, credentials dropped, 8 KB |
| DOM snapshot | `CODESAFE_SNAPSHOT` | `true` | DOM snapshot with the first error per page load: inputs and scripts stripped, `data-codesafe-mask` areas blanked, the page's text included |
| Inline styles into snapshots | `CODESAFE_SNAPSHOT_STYLES` | `true` | embed the page's CSS so snapshots render styled |
| Also load in wp-admin and on the login page | `CODESAFE_JS_ADMIN` | `false` | also report browser errors from wp-admin and the login page |
| Trusted proxy header | `CODESAFE_TRUSTED_PROXY_HEADER` | — | behind a proxy/CDN only: the header naming the visitor (`CF-Connecting-IP`, `X-Forwarded-For`); read only from the ranges below |
| Trusted proxy ranges | `CODESAFE_TRUSTED_PROXIES` | — | the proxies' CIDRs or addresses, comma-separated; `cloudflare` = Cloudflare's published ranges (bundled). Empty: `REMOTE_ADDR` is the visitor. A range wider than /8 (IPv4) or /16 (IPv6), `0.0.0.0/0` and `::/0` among them, is refused; one inside `fc00::/7` or `fe80::/10` passes |
| — | `CODESAFE_STORE_DIR` | — | constant only: an absolute directory **outside the document root** for the Shield's and the watch's store (recommended on nginx/IIS); the prepend stub stays in `wp-content/ovos-codesafe/` |

Example `wp-config.php` block:

```php
define('CODESAFE_ENABLED', true);
define('CODESAFE_URL', 'https://codesafe.example');
define('CODESAFE_API_KEY', '...');
define('CODESAFE_JS_KEY', '...');
define('CODESAFE_RELEASE', '2026.09.24');
define('CODESAFE_ENVIRONMENT', 'production');
```

## What leaves the site, and what never does

Every report is reduced in the plugin before it is sent; codesafe redacts again on its side as a backstop.

- **Errors** travel with their request context: the URL, method, headers and variables, the logged-in user id, WordPress version, active theme, the name of the server that sent the report, and which plugin or theme the failing file belongs to. **Credentials are dropped by field name** wherever they stand — passwords in every spelling, tokens, keys, cookies, authorization headers, CSRF nonces, card numbers and security codes, account numbers and IBANs, and in the request's query and post the reset link's `key`, `code`, `otp`, `sig` and their kin. The request body is parsed and cleaned the same way (`structure`), or not sent at all (`off`). The browser's `Sec-Fetch-*` headers go with the request a report carries, as short words (`cross-site`, `image`): they say how the browser was asked to send the request, never who sent it, and let codesafe tell an image another site's page made a visitor's browser load from a request the visitor sent. **E-mail addresses and usernames travel as written** — in the variables, the body, the URL and referrer, the extra data and a WP-CLI command's arguments: codesafe masks them on arrival and keeps the original encrypted for an audited reveal and a replay. Masked here, they could never be revealed.
- **Security events** carry the refused action's kind, the masked username or the option's *name*, never a value. The username is the one identity masked here: inside a sentence (`login failed for m***i*`) codesafe could not recognise it, and the account travels beside it as its user id. A login typed as an e-mail address travels as written, for codesafe to mask and keep.
- **Traffic rollups** are counts under names WordPress defines — never a URL, an address, a user agent or a cookie.
- **The inventory** is the list of what is installed with versions, the newest version WordPress's own update check knows for each and for core, whether each one auto-updates, where each one's updates come from (wordpress.org, or the host of its own update server) and whether an offered update has no download (a licence not active, commonly), whether the site can auto-update at all, and core's own update policy — minor and major on or off and what decided it, `WP_AUTO_UPDATE_CORE` as defined, what blocks it, the failed update WordPress parked (its code, never its paths) and the minor release on offer — never paths, options or user data.
- **A switch-on codesafe asked for** is reported as a security event naming why: `auto-update enabled for akismet (requested by an operator in codesafe)`, `auto-update enabled for WordPress core, minor releases (vulnerable and probed, per codesafe) — WP_AUTO_UPDATE_CORE is false on this site, overridden for minor releases only`.
- **Code files of one plugin or theme, when codesafe asks.** To read a vulnerability in a paid plugin or theme, whose code no public source shows, codesafe's answer to an inventory report may ask for the code of one item this site reported, at exactly the version it reported. The plugin then sends a list of that one folder's code files (`.php`, `.phtml`, `.inc`, `.js`, `.mjs`, `.twig`, `.blade`): each one's path, size and SHA-256, and which of them hold the up to 12 words codesafe named — at most 3,000 files. From that list codesafe picks at most 120 files, 6 MiB in all, and those are sent as they are. **Never listed, hashed or sent:** a file outside that folder, a link, a file with a credential's name (`wp-config.php`, `.env`, a key or certificate, `config.php` and the like), anything in a folder whose name starts with a dot or is `secrets`, `secret`, `credentials` or `certs`, a file with a private key's first line anywhere in it, a file larger than 1 MiB, and what a request never runs (`assets`, `build`, `dist`, `vendor`, `node_modules`, `languages`, minified files). A folder called `config`, `configs` or `conf` is sent as any other, since a plugin keeps code there, and every rule here holds inside it. A PHP file under `config/` with a name the name rule does not know and a password written into it would be sent. It happens after a response went out, half a second at a time, at most 6 asks a day; an ask is dropped after 7 days. `CODESAFE_CODE` set to `false` in `wp-config.php` keeps every code file on the site, and so does switching the inventory off. The *Code on codesafe's request* line on the settings page says whether anything is asked for.
- **The integrity scan** sends paths, sizes and dates, and for a file PHP holds compiled when PHP last used it. A file's content leaves only as the next point says. It changes nothing on the site.
- **A flagged file, when codesafe asks.** A path, a size and a date do not say what a file is. Where a report of the integrity scan or the executed-file watch names a file as urgent or high, codesafe's answer to that report may ask for up to 5 such files, each by the area and the path the report itself named. The plugin sends them in one post at the end of the same request: a file's bytes, 64 KB at most, and their SHA-256. In codesafe a model reads the file beside its findings and says whether it reads harmless, suspicious or malicious, and codesafe deletes the file right after, read or not, and an hour after it arrived at the latest. It keeps the model's few sentences and the file's hash, never the file. **Never sent:** a file nobody asked for, a file outside its area's folder, a link, a file with a credential's name (`wp-config.php`, `.env`, a key or certificate, `config.php` and the like), a copy of one (`config.php.bak`, and any name that holds `wp-config`: a copy keeps the passwords of its day), a database dump, a log and an archive (`.sql`, `.log`, `.zip`, `.gz` and their kind), anything in a folder called `secrets`, `secret`, `credentials` or `certs`, hidden or not, or in `.ssh`, `.aws`, `.gnupg`, `.git`, `.svn` or `.hg`, a file with a private key's first line anywhere in it, and a file larger than 64 KB. For each of those the plugin answers with one word why, and codesafe's row says the file was not read. Any other hidden file is sent, since a dropped script hides behind a dot. Where a file spells out the value of `DB_PASSWORD`, of one of WordPress's eight keys and salts, or this site's codesafe key, the value is replaced before the file leaves. A password written into a file under a name the name rule does not know, and that is none of those values, would be sent. `CODESAFE_CODE` set to `false` in `wp-config.php` keeps every flagged file on the site: codesafe is told so once for each file and asks no more. The *A flagged file on codesafe's request* line on the settings page says which of the two holds.
- **The Shield** sends the matched fragment of a flagged request, capped at 200 bytes — none where a secret could be it (any cookie, a header or field named like a secret), and scrubbed of secrets as an error message is — and reads the request body only while a body rule is live.
- **The Shield's watch on a request with attack values** (`shield_landed`) sends which kinds of thing the site was seen doing, the rules' numbers and the parameters' names and kinds of value. It never sends a database statement, an address the site fetched, the answer's content, a cookie, a file's content or the value of a parameter.
- **Hold and ask is off** until it is switched on for the project in codesafe. Off, the site sends only that it would hold a request and why (`shield_hold`). On, the question about a held request carries the method, the URL (up to 2,048 bytes) without what the plugin takes out of a report's URL, the visitor's address and user agent, and the first 200 bytes of each marked value, none for a parameter named like a secret or a credential. An e-mail address or a user's name in the URL stays in it. The question goes under the project's key to the address the site's own pull of its rules connected to, with the certificate checked against codesafe's name where codesafe's URL is `https`, and follows no redirect. Where that URL is `http`, the question leaves only for the machine the site runs on. A site keeps the address only on PHP 8.5 built against curl 8.7 or newer, and only where its pull used no proxy; any other site whose codesafe URL names a host never asks.
- **DOM snapshots** (on by default) carry the page as the visitor saw it, with the first browser error per page load: input values and scripts are stripped in the browser, areas marked `data-codesafe-mask` are blanked, and the page's **text goes as it is** — a customer's account page with it. Untick *DOM snapshot* where that is more than you want in codesafe.

The full account, per feature, is in [docs/FEATURES.md](docs/FEATURES.md#what-never-leaves-the-site).

## Updates

The plugin updates itself from this repository through WordPress' own update flow: new versions appear under **Dashboard → Updates** and install like any directory plugin, one click or unattended (**Enable auto-updates** on the Plugins screen, or `wp plugin auto-updates enable ovos-codesafe`). **Every release is signed**, and while the plugin is active it verifies the signature before WordPress installs a byte; a package that does not verify is refused, a release without a signature is not offered. A deactivated plugin is updated by WordPress alone, so deactivating it withdraws its update offer. Updates keep the plugin's folder, and none is offered while that folder is a link. Details, and how to pin a version, in [docs/FEATURES.md](docs/FEATURES.md#automatic-signed-updates).

**Before you update**

- Look at the plugin's folder name under `wp-content/plugins`. If it is not `ovos-codesafe` and the site runs 1.0.2 or 1.0.3, the update moves the folder and WordPress deactivates the plugin without a word: an update runs the installed version's updater. Either deactivate the plugin, rename the folder to `ovos-codesafe` and activate it before updating, or activate it again right after and switch its auto-updates back on. From 1.0.4 on an update keeps the folder's name.
- Update with WordPress's own updater, or put the complete new folder in place with one rename. Never copy the new files over the old ones on a live site.

**Right after the update: three things to check**

1. The Plugins list shows the new version and the plugin is active.
2. In codesafe, the project's client reads the new version and its last report is a few minutes old.
3. The project's Shield reads as before: last pull fresh, the layer before WordPress live, the store live, the same rules blocking.

If the last report stays at the time of the update, the plugin is off or the site is broken. Nothing on the site says so, and codesafe only shows the date growing older.

**What is normal**

- The report sent by the request that did the update can name the old version as the client beside the new plugin version. The next one is right.
- An update done by swapping the folder outside WordPress leaves no "plugin updated" line in codesafe. The version on the project's page is the record.
- On a server with `opcache.validate_timestamps=0`, reload PHP after the update. On a multisite network, open the main site once.
- From 1.0.5 the `robots.txt` answer ends with the decoy's group and some answers carry `X-Debug-Link`, while the Shield is on.
- From 1.0.5 a site reports fewer rejected nonce checks (`csrf_reject`): a failed check that did not stop the request is no longer reported where a signed-in user's own page sent it. An alert that counts these rows sees fewer.
- From 1.0.6, while the **Integrity scan** is on, the web server's access log shows requests from the server itself for the files that hold secrets the scan found (a `.env`, a copy of `wp-config.php`, a database dump, `.git/config`): the scan asks the site once for each to see whether it hands the file out. A firewall may count them; the finding then says the site gave no answer.

**Going back to 1.0.4**

- Deactivate the plugin first, then put the older folder in place with one rename, then activate.
- Deactivating removes the plugin's note of the blocks an administrator stopped with **Stop blocking this here** (the option `ovos_codesafe_shield_stepped`). The stops themselves stay: they stand in the Shield's record, which deactivating keeps and 1.0.4 reads, and codesafe has them from the site's report. Such a rule keeps observing after the rollback. Without the note, the site no longer says so in its status line when one of these stops ends (after 30 days, or when codesafe decides the rule anew).
- Five options of 1.0.5 stay in the database (`ovos_codesafe_compiled`, `ovos_codesafe_compiled_seen`, `ovos_codesafe_compiled_lock`, `ovos_codesafe_code`, `ovos_codesafe_code_lock`). 1.0.4 does not read them, and neither deactivating nor uninstalling 1.0.4 removes them. Updating to 1.0.5 again takes them up.
- Check the same three things afterwards; the client must read the older version.
- 1.0.6 adds no option to the database: going back from it to 1.0.5 is the same folder swap, and nothing of it stays behind.
- Nobody has gone back from 1.0.5. Treat these steps as untested on a live site.

## Troubleshooting

- **"codesafe unreachable — check the URL."** The site could not reach the instance: a typo in the URL, a firewall between the host and codesafe, or a self-signed certificate — see [Advanced](#advanced) for the TLS switch.
- **"codesafe rejected the key."** The API key is not the project's api_key, or belongs to another project. Copy it again from the project in codesafe.
- **Browser errors do not arrive.** *Report JavaScript errors* on, the **JS key** set, JS errors switched on for the project, and this site's exact origin (`https://www.example.com`, no path) in the project's JS origins.
- **Traffic rollups show nothing.** The APCu line above the switch says *NOT available*, or the project's rollups switch in codesafe is off — the page then says so under the box, and the site asks again every hour. Cached pages served before WordPress boots are never counted, by design.
- **No CVE findings.** The inventory needs the project's CVE switch in codesafe (on by default) and no `CODESAFE_INVENTORY` set to `false`; the first report goes out at the first request after the plugin is connected, and the matching runs nightly. The *Software inventory* line on the settings page says when codesafe last answered the list, or what the last try met and when the next one is.
- **Shield status says "no ruleset yet".** The first request after saving pulls it; "no ruleset — codesafe has not answered the pull" means the pull failed: nothing is blocked, and it is asked again every minute; "off — …" names what switched it off. "No ruleset in use — the stored one is not sealed under this site's key" follows an update of the plugin or a new API key, and clears with the next pull that codesafe answers. A rule exists only while codesafe has an open CVE finding for this site, so an empty ruleset on a fully updated site is the normal state.
- **Shield status says "another plugin, a must-use plugin or a drop-in loaded an older copy of the Shield's code first".** Code that bundles an older copy (this plugin's 1.0.0 or 1.0.1, the ovos php-library up to v8.5.47, or v8.5.48 to v8.5.50 loaded without its WordPress module, as it loads by default) loaded it before this one, and the Shield is off while it is loaded. While the Shield is switched on, the plugin keeps its must-use file, which loads this plugin's own copy first from the next request on, and the line goes away; it stays where the must-use plugins folder cannot be written, or where a drop-in or an earlier must-use plugin loads the older copy. The line names the file it came from; update or deactivate the plugin it belongs to.
- **A large save to a patched route answers 403.** A JSON body over 4 MiB (4,194,304 bytes), or over 1 MiB (1,048,576 bytes) with more than 131,072 values, or a PUT, PATCH or DELETE form over 1 MiB, sent to a handler a blocking virtual patch names — a REST route, say — is refused when the patch reads the body, whatever the body holds. The Shield reads a body up to that cap and cannot see past it; a body it could not read whole may carry the exploit beyond the cap, so it refuses rather than let an unread body through. The report says `reason: unread` and names no matched fragment, and codesafe accuses no one with such a refusal. A POST form is read whole and is judged on what it holds. A blocking patch that names no handler refuses such a body wherever its other conditions hold. Treat it as the next point says.
- **A blocking rule refuses a real visitor.** Switch the rule off for this project in codesafe (SECURITY → SHIELD → **OFF HERE**) or demote it — the site drops it with its next report to codesafe, at the latest at its next five-minute pull; the INBOX will already carry its alarm. On the server, `CODESAFE_SHIELD_ENFORCE` set to `false` stops all blocking at the very next request, and `CODESAFE_SHIELD_KILL` the whole Shield.
- **`robots.txt` has a line I did not write.** `Disallow: /_debug/…` at the end is the Shield's decoy path. It goes when the Shield is switched off. A `robots.txt` file of your own is never changed.
- **A response carries `X-Debug-Link`.** The same decoy, handed to visitors who are not signed in on answers to requests other than GET and HEAD and on error answers. It names no real page.

## What codesafe does with it

**[Try the live demo →](https://codesafe-demo.ovos.at/)** — a public instance filled with synthetic errors, no login. codesafe's screens are on the [product page](https://ovos.github.io/codesafe/#screens). One codesafe for everything you run:

- **Issues, not noise** — the same error a thousand times is one row with a count and an open → resolved → regressed lifecycle; a failed browser request and the PHP error behind it share one trace id.
- **OPS** — the INBOX, one list of what needs a person now, across issues, attack campaigns, probed CVE findings, files nobody shipped, late monitors, releases and the Shield's alarms, most urgent first, each with its one ready action.
- **Security** — probes folded into waves and cross-site campaigns, an address reputation, a blocklist export for your edge, CVE findings with a PROBED count, and the Shield's rules — drafted automatically from the CVE's fix and tested against real traffic, published to the sites that carry the finding, each rule's side effects on show and a switch to turn it off for one project.
- **Releases and performance** — a release compared against the one before it; response-time trends from the rollups.
- **Alerting** — throttled mail and chat per project; policies that notify, ticket or assign by themselves.
- **Ask your AI** — point Claude or any MCP client at codesafe, or hit `◇ AI EXPLAIN` on a row for a root-cause read.

Your own instance, not a shared tenancy — run for you by ovos in Vienna, or on your own infrastructure when the data has to stay there. More on the [product page](https://ovos.github.io/codesafe/).

What the new reports of 1.0.5 need on codesafe's side, and what an updated codesafe does with each, is in [docs/FEATURES.md](docs/FEATURES.md), "What needs codesafe's side".

## Advanced

**A self-signed certificate on the instance** (intranet setups) — TLS verification of the ingest call is on by default; disable it from an mu-plugin or your theme:

```php
add_filter('ovos_codesafe_sslverify', '__return_false');
```

The integrity scan's checksum lists come from wordpress.org over TLS; behind a proxy that re-signs traffic, that verification has its own switch: `add_filter('ovos_codesafe_sslverify_wporg', '__return_false');`

**Manual captures** from theme or plugin code — safe to call unconditionally, no-ops while the plugin is disabled:

```php
ovos_codesafe()->captureException($e, ['orderId' => 7]);
ovos_codesafe()->captureMessage('checkout step skipped', 4); // priority 4 = warning
```

**The Shield before the other plugins** (always on). While the Shield is on, the plugin keeps a must-use plugin, `wp-content/mu-plugins/ovos-codesafe-shield.php`, which judges every request before any other plugin's code runs: an anonymous one whole, a signed-in one — whose user only WordPress can name — by the blocks that refuse whoever asks (match rules, virtual patches for anyone); the rest of a signed-in request is judged at `plugins_loaded`, with its user. It goes when the Shield is switched off, the plugin deactivated or uninstalled.

**The Shield before WordPress** (optional, `auto_prepend_file`). The `plugins_loaded` hook never sees a direct request to a plugin file, and a block there has already paid for the WordPress bootstrap. The settings page prints one line for your PHP configuration that points PHP's prepend at a stub the plugin writes into `wp-content/ovos-codesafe/`:

```ini
; .user.ini or php.ini (PHP-FPM, CGI)
auto_prepend_file = "/var/www/site/wp-content/ovos-codesafe/codesafe-shield.php"
```

```apache
# .htaccess (Apache with mod_php)
php_value auto_prepend_file "/var/www/site/wp-content/ovos-codesafe/codesafe-shield.php"
```

With it, every anonymous request is judged before WordPress exists. The settings page says *ACTIVE* once PHP reports the directive. Requests that are not plainly anonymous are judged in two steps:

- **A login cookie or Basic credentials.** A request with a login cookie to a file WordPress runs through (`index.php`, `wp-login.php`, wp-admin's own pages …), or a REST request with Basic credentials (an application password, which WordPress checks only later), arrives with its caller unknown — anyone can send a cookie by that name. A plugin's own files run before `plugins_loaded`, so the blocks that refuse whoever asks (a match rule, a virtual patch for anyone) refuse it here. Everything else waits for `plugins_loaded`, which judges the request whole, with its user.
- **XML-RPC.** An XML-RPC call is no one until a method checks its password, and every plugin's `init` code runs before that, as no one: a rule for anonymous visitors that names no XML-RPC method refuses it here, before any plugin's code, and a listed attacking address is refused here whatever the call — an XML-RPC app with the right password included, for as long as the address is listed. A rule on a method waits for the method's login and judges the user it signs in; a plugin's own method is judged as no one when WordPress calls it, even where it checks the password itself afterwards.
- **A token.** A request with a token another plugin reads (Bearer, JWT, OAuth), to the REST API or to any other page WordPress serves, meets the rules for anyone here. At `plugins_loaded` it stands as the user WordPress holds then: a plugin that checks the token as WordPress determines the user (as JWT and OAuth plugins do) has signed its user in by then, and a rule for anonymous visitors spares them; a token nobody has checked yet is no one, and such a rule that names no REST route refuses it there, before any `init` code, as does a listed attacking address. A plugin that checks its token only later is read as no one there and refused by such a rule all the same. A rule on a REST route waits until WordPress has signed the caller in. While WordPress updates the plugin, which it switches off and then replaces, no adapter runs, nor on a network's sites but the main one, so this layer judges a token there as no one; on such a site it takes the must-use plugin to tell, since only WordPress knows which site a request is for. Where the must-use plugin cannot be written on a network, this layer judges a token as no one on every site, the main one included, so a rule for anonymous visitors refuses an honest token call too.
- **An application password** is its user at the REST route it calls and no one to everything else: WordPress runs the other plugins' `init` code for it as no one, so a rule for anonymous visitors that names no REST route and matches the call refuses it at `plugins_loaded`.
- **Pages that load no plugins.** WordPress's installer pages (`wp-admin/install.php`, `upgrade.php`, `setup-config.php`) and `wp-activate.php` are judged whole here, cookie or not, as is a direct hit on a plugin's file. Without this layer the must-use plugin judges `wp-activate.php`, since WordPress loads must-use plugins there, and judges it whole too, a cookie or a token as no one; where its file cannot be written either, nothing judges these pages, and the settings page's Shield status says so.
- **Update directories.** Before any rule, the layer refuses every PHP file run from WordPress's update working directories (`wp-content/upgrade/`, `upgrade-temp-backup/`); the updater never requests them over HTTP.
- **Uploads.** Before any rule, the layer refuses every script run from under uploads, whatever its name, with 403 and `X-Shield-Guard: uploads`; nothing honest requests PHP there. An uploads directory at or above the site root, the content or the plugins directory is never guarded, so a broken `upload_dir` filter cannot lock the site out. `define('CODESAFE_UPLOADS_GUARD', false);` turns this guard off alone. A `.user.ini` or `.htaccess` under uploads, or above it, that switches the prepend off is an urgent integrity-scan finding.

What the layer leaves on your server, and what it never touches:

- **It fails open.** Any failure lets the request through. The stub sits outside the plugin directory and includes the plugin only while it is there, so removing the plugin never leaves PHP with a missing prepend file.
- **The earlier stub.** The stub's name says what it is, as Wordfence's `wordfence-waf.php` does. A directive that still names the earlier stub, `wp-content/ovos-codesafe/prepend.php`, keeps working: the plugin keeps that file current and never deletes it by itself, and the settings page asks once for the new line. Remove the old file once no directory's PHP configuration names it.
- **Your server configuration.** The plugin never edits it. The only `.htaccess` files it writes outside its store deny the two update directories while WordPress updates (WordPress 6.4 and later, which have the `pre_unzip_file` hook), with the layer or without it. nginx, IIS and Caddy ignore them; OpenLiteSpeed reads a new `.htaccess` only after a restart unless its auto-load is on.
- **The store.** Every file in it begins with a PHP `exit` but the ruleset and its second copy, whose name is drawn at random, so a server that ignores `.htaccess` (nginx, IIS) and runs PHP there serves nothing from it to anyone who does not know that name. The settings page warns there, and `CODESAFE_STORE_DIR` moves the data out of the document root. The plugin writes the consent and the known set whole and renames each into place, and the ruleset in place once its second copy beside it is written whole, which a request reads where the ruleset is half-written, so no request reads one half-written and no pull renames a file; the store holds one ruleset; the report files and the list of executed files waiting for their judge are written in place under their own locks, so a visitor's request renames and removes nothing; the stub and the must-use file are written the same way, and a host that cannot rename keeps the ones it has. A file that cannot be written whole is left as it was, and the settings page says when the layers before WordPress cannot read their consent file or no store directory can be written. Where the store or the must-use directory cannot be written, a request's new file cannot be made there, so the request takes no lock and makes no extra database query. A site served under several host names, whose `wp-config.php` builds `WP_HOME` from the request, keeps one consent file for all of them instead of rewriting it whenever the host changes.
- **Deactivating and uninstalling.** Deactivating switches the layers before WordPress off: the plugin writes their consent file with every box off, then removes the must-use file. Where the store directory can no longer be written but the web server may still write the consent file, the plugin empties that file in place, which those layers read as no consent; where it may write neither, the layers keep judging by the consent as it was. An emptied consent stays empty: activated again while the store still cannot be written, the plugin judges at `plugins_loaded` alone and the settings page says that no store directory can be written; once it can, the next requests switch the layers on again. WordPress saves its list of active plugins after the deactivation, and a request that still runs the plugin in between may switch the layers on again: at the end of the deactivating request, once WordPress has saved, the plugin switches them off once more. A request that loaded the plugin before that save switches nothing on afterwards, since the database no longer lists the plugin. A site that runs the plugin without the database listing it (a filter on `active_plugins`, a loader among the must-use plugins), and a plugin activated again, with or without its activation hook, switch the layers on with their next request, as the settings say. On a network only the main site's requests switch them on; the network's other sites are judged by the layers before WordPress alone. What remains: a deactivating request that dies before its end (a timeout, a kill, or another plugin that ends the request in its own shutdown work first) can leave the layers on. Where it died before WordPress saved, the plugin is still active and deactivating it once more switches them off; where it died after, the plugin shows as inactive, and activating and deactivating it again does. On a store that cannot lock, or once a request has waited for the lock as long as it may, a request that asked the database just before WordPress saved can still switch the layers on after the deactivation's last write, and so can a request that reads the database from a replica lagging behind the primary (HyperDB, LudicrousDB). An object cache that hands a running request the options as they are now makes that request write as its settings say. So does a persistent object cache whose drop-in answers WordPress's request for its own copy (`wp_cache_get()` with `$force`) with the request's copy: there every request reads its lists as current, and one that still runs the plugin after the deactivating request ended can leave the layers on. Uninstalling removes the store and leaves a stub, doing nothing, only where a configuration names it: PHP's `auto_prepend_file` for the uninstalling request, a request of the site that noted PHP prepending it (a front end's own pool or vhost), or an `auto_prepend_file` line in the site's `.user.ini`, `.htaccess` or `php.ini`, or in the folder above; anywhere else the directory goes whole. That holds where the deactivation runs in the same process too (`wp plugin uninstall --deactivate`). Under traffic, requests that loaded the plugin before WordPress saved the deactivation and still run while the uninstall empties the store can write some of its files again: the directory with its `.htaccess` and `index.php`, the stub, a ruleset and the consent's lock file. Apart from the cases above, such a request writes no consent and no must-use file, so the layers before WordPress judge nothing and these files do nothing. Remove the `auto_prepend_file` lines, then the directory.
- **Multisite.** The Shield, the executed-file watch and the trusted proxy are one for every site of a network, in one store, so a super admin sets the watch and the proxy on the main site. Rules that ask who calls are judged on the main site only, where the plugin's own check at `plugins_loaded` runs. On the other sites only the layers before WordPress judge: a request that carries a login cookie, or Basic credentials to the REST API, meets only the rules for anyone there, and a rule on an XML-RPC method or on a REST route is not judged at all.

On a site whose `index.php` lies above WordPress's folder, the plugin notes that file by its path, size and time when a request runs through it. The stage before WordPress then takes a request through exactly that file for one that loads WordPress, and leaves a signed-in user's request to the stage that knows the user, as it does for `index.php` in WordPress's own folder.

Details in [docs/FEATURES.md](docs/FEATURES.md#the-shield).

**The executed-file watch** rides the same layer. It is on by default while the layer is active; the *Executed-file watch* box or `CODESAFE_ENTRY_WATCH` switches it off. Every PHP file the site runs that WordPress did not ship as an entry point is recorded the moment it runs (size, md5, the request's address) and checked on the next request against what wordpress.org shipped. A file nobody shipped becomes an integrity finding in codesafe, with one security event (`file_executed`) for the address that ran it. Details in [docs/FEATURES.md](docs/FEATURES.md#the-executed-file-watch).

**Pinning or rolling back** to one version, for a fleet:

```sh
wp plugin install https://github.com/ovos/codesafe-client-wordpress/releases/download/v1.0.0/ovos-codesafe.zip --force
```

**From git** — clone into `wp-content/plugins/ovos-codesafe` (the directory name matters), activate, update with `git pull`, and leave auto-updates off for that copy: an update from wp-admin replaces the whole directory with the release zip.

## For developers

- The repository root **is** the plugin directory — junction or symlink it into `wp-content/plugins/ovos-codesafe`.
- `assets/codesafe-client.js` is a byte-identical copy of codesafe's browser client, `project/public/js/codesafe-client.js` (intentionally ES5), and `src/Shield/Kernel.php`, `src/Shield/Kernel-pull.php` and `src/Shield/Wordpress.php` of its request-side kernel, the platform-neutral core, the part of it only a pull loads (Kernel.php loads it, nothing else names it) and WordPress's module; all are synced from the codesafe repository, never edited here. The two kernel files name one build and ship together: a kernel without its pull file judges by the rules it kept and pulls nothing until both are in place. `Adapter.php` and `Prepend.php` require the module right after the core, by path, and hand it to every kernel and Facts they build. `Tests\Shield` holds the three kernel files to php-library's copies (and to codesafe's `client-php/Shield.php`, `client-php/Shield-pull.php` and `client-php/Shield/Wordpress.php` when a checkout is beside this one), checks that both layers read the module, and smokes a judge without WordPress.
- Tests run on php-library's harness, the way codesafe's do, and on every push (`.github/workflows/tests.yml`, PHP 8.3–8.5): `cd ci && composer install && cp .env.tests .env && php cli.php tests run`. `ci/` is a test-only application and `tests/` holds the classes — the Updater's signed-update path, the Shield kernel and the prepend layer, and `Tests\Sanitizer`, which drives a WooCommerce checkout through the plugin's real request path so no password, cookie or nonce leaves the site raw. Neither directory ships in the release zip.
- Two classes skip themselves unless pointed somewhere: `Tests\SanitizerStored` runs the same checkout through codesafe's own scrubbing (`OVOS_CONSOLE_PATH`, or `../console` beside this repository), and `Tests\WordPressLive` drives the signed update on a real WordPress with this plugin active (`OVOS_WP_PATH`).
- Releasing: [`docs/RELEASE.md`](docs/RELEASE.md) — the four version spots, the changelog, one `v*` tag; the workflow verifies, builds, signs and publishes.

## Talk to us

codesafe is built and run by [ovos](https://ovos.at/) in Vienna. We use it on our own client sites every day, which is why it is shaped the way it is.

- **Questions about the plugin, or a bug in it** — open an [issue](https://github.com/ovos/codesafe-client-wordpress/issues).
- **Want codesafe for your sites?** Write to **[office@ovos.at](mailto:office@ovos.at)**. You get your own instance: we run it for you, or for larger organisations we set one up on your own infrastructure. Happy to just answer whether it fits what you have.
- **Try it first** — the [live demo](https://codesafe-demo.ovos.at/) needs no login.

## License

This plugin is [GPL-2.0-or-later](LICENSE) and always will be — it is a WordPress plugin and a client, and you can read, fork and audit every line of what runs on your site.

The ovos codesafe it talks to is a commercial product — your own instance, run for you by ovos or set up on your infrastructure. It is not covered by this licence.

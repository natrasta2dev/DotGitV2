[![FF users](https://img.shields.io/amo/users/dotgit?color=orange&label=Firefox%20users)](https://addons.mozilla.org/it/firefox/addon/dotgit/)
[![Chrome users](https://img.shields.io/chrome-web-store/users/pampamgoihgcedonnphgehgondkhikel?label=Chrome%20users)](https://chrome.google.com/webstore/detail/dotgit/pampamgoihgcedonnphgehgondkhikel)

# DotGitV2

An extension for checking if `.git` (and more) is exposed on the websites you visit.

> **DotGitV2** is a fork of [davtur19/DotGit](https://github.com/davtur19/DotGit)
> with a redesigned popup, hardened detection and extra checks.
> **Install from a release:** see **[docs/INSTALL.md](docs/INSTALL.md)**.

<p align="center">
  <img src="docs/screenshots/popup.png" alt="DotGitV2 popup" width="360">
</p>

## What's new in V2

- **Sober, frosted-glass popup** with a per-type colour badge and a blurred background.
- **Hardened VCS detection** — `.git/HEAD` is validated as a real HEAD line (no more
  false positives on HTML), SVN also detects pre-1.7 working copies (`.svn/entries`),
  and Mercurial detects modern/empty repos (`.hg/requires`).
- **More version-control systems:** Bazaar (`.bzr`), CVS, Fossil (`.fslckout`).
- **Passive checks (no extra request)** — read the already-loaded page to flag
  exposed source maps, leaked secrets/API keys, insecure password forms, sensitive
  HTML comments, mixed content, and exposed repo/backup links.
- **Lighter network footprint** — magic-byte probes use HTTP Range requests.
- **F12 analysis** — what you would look for in DevTools, done automatically:
  server/framework versions in HTTP headers (`Server`, `X-Powered-By`, ...), session
  cookies readable by JavaScript (no `HttpOnly`), JWTs and API keys in
  `localStorage`/`sessionStorage`, and secrets or source maps in same-origin JS files.
- **WordPress analysis** — only on sites detected as WordPress: user enumeration via
  the REST API, exposed `wp-content/debug.log`, `wp-config.php` backups
  (`.bak`, `~`, `.save`, `.swp`, ...), directory listing of `uploads`/`plugins`, and
  (off by default) an enabled `xmlrpc.php`.

## Features

- Check if a `.git`/`.svn`/`.hg`/`.bzr`/`CVS`/`.fslckout` folder exists for each site you visit
- Check if a `.env` file exists for each site you visit
- Check if a `.DS_Store` file exists for each site you visit
- Passive page checks: source maps, secrets, insecure forms, sensitive comments, mixed content, exposed links
- F12 analysis: version-leaking headers, JS-readable session cookies, secrets in web storage, same-origin JS files
- WordPress analysis: user enumeration, debug.log, wp-config.php backups, directory listing, xmlrpc.php
- Check if the site is open source (github/gitlab)
- Check if the site has security.txt
- You will be notified when a folder is found
- List of exposed sites found
- Download the entire .git folder in zip format, even if the files are not listed on the site
- View .git/config with one click
- Options for: colors, notifications, timeouts and downloads

_The core checks, the zero-request passive checks, the F12 analysis and the WordPress
analysis are on by default; Bazaar, CVS, Fossil and the WordPress `xmlrpc.php` check are
off. The F12 analysis adds one same-origin request for the headers plus one per
same-origin script (at most 15, usually served from the cache); the WordPress probes
only run when the page is a WordPress site. Open the settings to change this._

## Use responsibly

DotGit reads files that a site already serves publicly. Only run it against sites you
own or are explicitly authorised to test (e.g. a bug-bounty scope or a pentest
engagement). Retrieving a third party's configuration, source or secrets without
authorisation is illegal in many jurisdictions.
## Timeouts

Every network request (checks, downloads and the open-source probe) is aborted after the same **request timeout**,
15 seconds by default. You can change it in the settings: raise it if your connection is slow, lower it if you want
the checks to fail fast.

## How the download works

There is a queue for downloads, with a **maximum of simultaneous connections**; if this number is exceeded, subsequent
files are queued and started as soon as a connection is free. A request that does not answer within the request
timeout is counted as a network error, so a dead server cannot keep the download open forever.

### Note:

- Downloading is an extra feature to DotGit, it is not meant to download large repositories (there are limits to the
  memory usable by extensions, and DotGit does everything in RAM)
- Changing the download settings is recommended as by default the values are kept low to avoid problems for those who do
  not have a good connection or a good CPU, however too high values could freeze the browser even on powerful computers
- By default, Bazaar, CVS and Fossil are disabled (each adds one request per site); to activate them go to settings and turn them on

## Screenshot

![ScreenShot](https://user-images.githubusercontent.com/13476215/213874632-6f05c28e-1e90-487e-a0d9-f619b9b69e1a.png)

## Download: [Firefox](https://addons.mozilla.org/it/firefox/addon/dotgit/) | [Chrome](https://chrome.google.com/webstore/detail/dotgit/pampamgoihgcedonnphgehgondkhikel)

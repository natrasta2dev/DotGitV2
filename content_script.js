"use strict";

if (typeof window.dotGitInjected === 'undefined') {
    window.dotGitInjected = true;

    let debug = false;

    function debugLog(...args) {
        if (debug) {
            console.log('[DotGit]', ...args);
        }
    }

    debugLog("Content script initialized");

    // Content script for checking exposed Git repositories and sensitive files
    const GIT_PATH = "/.git/";
    const GIT_HEAD_PATH = GIT_PATH + "HEAD";
    const GIT_CONFIG_PATH = GIT_PATH + "config";
    const GIT_CONFIG_SEARCH = /url = (.*(github\.com|gitlab\.com).*)/;
    // HEAD is a single line: a symbolic ref, or the hash of a detached commit.
    // The whole (trimmed) body must be that line, not merely start with a hash.
    const GIT_HEAD_REF = /^ref:\s+refs\/\S+$/;
    const GIT_HEAD_DETACHED = /^[a-f0-9]{40}$/;

    const SVN_PATH = "/.svn/";
    const SVN_DB_PATH = SVN_PATH + "wc.db";
    const SVN_DB_HEADER = "SQLite";
    // Working copies older than 1.7 have no wc.db, only an entries file: XML
    // up to 1.3, then a text file whose first line is its format number
    // (8 for 1.4, 9 for 1.5, 10 for 1.6; 1.7+ keeps a stub containing 12).
    const SVN_ENTRIES_PATH = SVN_PATH + "entries";
    const SVN_ENTRIES_FORMAT = /^(?:[4-9]|1[0-2])$/;
    const SVN_ENTRIES_XML_HEADER = "<?xml";
    const SVN_ENTRIES_XML_SEARCH = "wc-entries";

    const HG_PATH = "/.hg/";
    const HG_MANIFEST_PATH = HG_PATH + "store/00manifest.i";
    const HG_MANIFEST_HEADERS = [
        "\u0000\u0000\u0000\u0001",
        "\u0000\u0001\u0000\u0001",
        "\u0000\u0002\u0000\u0001",
        "\u0000\u0003\u0000\u0001",
    ];
    // Every repository has a requires file, even an empty one or one whose
    // revlogs use a header the manifest check does not know.
    const HG_REQUIRES_PATH = HG_PATH + "requires";
    const HG_REQUIRES_LINE = /^[a-z0-9][a-z0-9._-]*$/;
    const HG_REQUIRES_KNOWN = [
        "revlogv1",
        "revlogv2",
        "store",
        "fncache",
        "dotencode",
        "generaldelta",
        "sparserevlog",
        "treemanifest",
    ];

    // Bazaar: every branch has a one-line format marker as its first file.
    const BZR_PATH = "/.bzr/";
    const BZR_FORMAT_PATH = BZR_PATH + "branch-format";
    const BZR_FORMAT_SEARCH = /Bazaar/;

    // CVS: the Entries file lists one line per tracked item, each starting with
    // "/" (a file) or "D/" (a directory); Root holds the :method:... repository.
    const CVS_PATH = "/CVS/";
    const CVS_ENTRIES_PATH = CVS_PATH + "Entries";
    const CVS_ENTRIES_LINE = /^(D)?\/[^/]*\//;

    // Fossil: the checkout marker is a SQLite database (older checkouts used a
    // plain-text file whose first line is "# comment ... fossil ...").
    const FOSSIL_PATH = "/.fslckout";
    const FOSSIL_HEADERS = ["SQLite", "# "];

    const ENV_PATH = "/.env";

    const DS_STORE = "/.DS_Store";
    const DS_STORE_HEADER = "\x00\x00\x00\x01Bud1";

    // ── Passive detection ───────────────────────────────────────────────
    // These read the page the browser already loaded: no request leaves for
    // the site, so they cost nothing and never probe a third party.

    // A source map comment points at the unminified source (and often the repo
    // tree). Matches the inline "//# sourceMappingURL=" / "/*# ... */" forms.
    const SOURCEMAP_SEARCH = /\/[/*][#@]\s*sourceMappingURL=/;

    // High-confidence secret shapes only: each has a fixed prefix and length, so
    // prose and minified code do not trip them.
    const SECRET_PATTERNS = [
        /AKIA[0-9A-Z]{16}/,                        // AWS access key id
        /\bAIza[0-9A-Za-z_-]{35}\b/,               // Google API key
        /\bsk_live_[0-9A-Za-z]{16,}\b/,            // Stripe live secret key
        /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/,        // Slack token
        /\bgh[pousr]_[0-9A-Za-z]{36,}\b/,          // GitHub token
        /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/, // PEM key
    ];

    // An HTML comment that carries a credential or a key, not just any TODO.
    const COMMENT_SECRET_SEARCH =
        /passw(?:or)?d|api[_-]?key|secret[_-]?key|access[_-]?token|-----BEGIN/i;

    // A link or resource the page itself points at a repository, a dotenv file
    // or a backup archive: the exposure is already in the DOM, no probe needed.
    const EXPOSED_LINK_SEARCH =
        /\/\.(?:git|svn|hg|bzr)\/|\/\.env(?:$|[?#])|\.(?:sql|bak|old|swp|zip|tar|tgz|7z|rar)(?:$|[?#])|\.tar\.gz(?:$|[?#])/i;

    // Real mixed content is a sub-resource loaded over http on an https page.
    // An <a href="http://..."> is an ordinary link, not mixed content, so only
    // resource-bearing elements are inspected (kept low to avoid false alarms).
    const MIXED_CONTENT_SELECTOR =
        'script[src],link[rel~="stylesheet"][href],img[src],iframe[src],' +
        'audio[src],video[src],source[src],embed[src],object[data]';

    // Passive scanning never buffers an unbounded page: cap each node and the
    // total, so a multi-megabyte inline script cannot stall the scan.
    const PASSIVE_MAX_PER_NODE = 512 * 1024;
    const PASSIVE_MAX_TOTAL = 2 * 1024 * 1024;

    // ── F12 analysis ────────────────────────────────────────────────────
    // What a tester opens DevTools for: the response headers (Network tab),
    // cookies and web storage (Application tab) and the external scripts
    // (Sources tab). Only same-origin data is read.

    // A header that names the software *and* its version. A bare "nginx" or
    // "cloudflare" says little; "Apache/2.4.29" or "PHP/7.2.1" maps to CVEs.
    const VERSION_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"];
    const VERSION_SEARCH = /\d+\.\d+/;

    // Session cookies that should be HttpOnly: when document.cookie can read
    // them, any XSS on the site can steal the session.
    const SESSION_COOKIE_SEARCH =
        /^(?:PHPSESSID|JSESSIONID|ASP\.NET_SessionId|ASPSESSIONID\w*|connect\.sid|sessionid|session|sid|laravel_session|ci_session|_session_id|wordpress_logged_in_\w+|wordpress_sec_\w+)$/i;

    // A JSON Web Token in web storage is a bearer credential readable by any
    // script on the page. Three base64url parts, the first one a JSON header.
    const JWT_SEARCH = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/;

    // External scripts are fetched once more (from the HTTP cache most of the
    // time): only same-origin ones, a few of them, under a size cap.
    const MAX_EXTERNAL_SCRIPTS = 15;
    const MAX_EXTERNAL_SCRIPT_BYTES = 3 * 1024 * 1024;

    // ── WordPress analysis ──────────────────────────────────────────────
    // Only run when the page is a WordPress site: the probes below would be
    // useless requests anywhere else.
    const WP_DETECT_SELECTOR =
        'meta[name="generator" i][content^="WordPress" i],' +
        'link[href*="/wp-content/"],script[src*="/wp-content/"],' +
        'link[href*="/wp-includes/"],script[src*="/wp-includes/"],' +
        'link[rel="https://api.w.org/"]';

    const WP_USERS_PATHS = ["/wp-json/wp/v2/users", "/?rest_route=/wp/v2/users"];
    const WP_XMLRPC_PATH = "/xmlrpc.php";
    const WP_XMLRPC_SEARCH = /XML-RPC server accepts POST requests only/;
    const WP_DEBUGLOG_PATH = "/wp-content/debug.log";
    const WP_DEBUGLOG_SEARCH = /PHP (?:Notice|Warning|Fatal error|Parse error|Deprecated|Stack trace)/;
    const WP_LISTING_PATHS = ["/wp-content/uploads/", "/wp-content/plugins/", "/wp-includes/"];
    const WP_LISTING_SEARCH = /<title>Index of \/|<h1>Index of \//i;
    // Editors and admins leave copies next to wp-config.php; the server then
    // serves them as text since the extension is no longer .php.
    const WP_CONFIG_BACKUPS = [
        "/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.save",
        "/wp-config.php.old", "/wp-config.php.orig", "/wp-config.php.txt",
        "/wp-config.bak", "/wp-config.old", "/.wp-config.php.swp", "/wp-config.php.swp"
    ];
    const WP_CONFIG_SEARCH = /define\s*\(\s*['"]DB_(?:PASSWORD|USER|NAME)['"]/;

    const SECURITYTXT_PATHS = [
        "/.well-known/security.txt",
        "/security.txt",
    ];
    const SECURITYTXT_SEARCH = /Contact: /;

    // Every check shares one request timeout, so a slow connection is tuned in
    // one place. The option is in seconds (default 15), like the download one.
    const DEFAULT_REQUEST_TIMEOUT = 15000;
    const MIN_REQUEST_TIMEOUT = 5000;
    const MAX_REQUEST_TIMEOUT = 300000;

    function requestTimeout(options) {
        const seconds = Number(options && options.request_timeout);
        return Number.isFinite(seconds) ?
            Math.min(Math.max(seconds * 1000, MIN_REQUEST_TIMEOUT), MAX_REQUEST_TIMEOUT) :
            DEFAULT_REQUEST_TIMEOUT;
    }

    // A request is over when its body is: the abort timer is not cleared when the
    // headers arrive, otherwise a server that sends them and then stalls the body
    // kept the whole scan (and every finding of that page) pending forever.
    async function fetchWithTimeout(resource, options = {}) {
        const {timeout = DEFAULT_REQUEST_TIMEOUT, ...init} = options;

        const controller = new AbortController();
        setTimeout(() => controller.abort(), timeout);

        return fetch(resource, {
            ...init,
            signal: controller.signal
        });
    }

    // A page answers any path with any body: refuse what a check does not need
    // instead of buffering it. Content-Length catches the honest case, the
    // decoded length catches chunked or compressed responses.
    async function readText(response, maxBytes) {
        const declared = Number(response.headers.get("content-length"));
        if (Number.isFinite(declared) && declared > maxBytes) {
            return null;
        }
        const text = await response.text();
        return text.length > maxBytes ? null : text;
    }

    // Magic-byte checks only need the first bytes: ask for them with a Range
    // request. A server that honours it answers 206 with ~1 KB (so even a large
    // wc.db or manifest is validated without pulling the whole file); one that
    // ignores Range answers 200 and is read under maxBytes as before.
    async function checkMagic(to_check, timeout, maxBytes, validate) {
        try {
            const response = await fetchWithTimeout(to_check, {
                timeout,
                headers: {Range: "bytes=0-1023"}
            });
            if (response.status === 200 || response.status === 206) {
                const text = await readText(response, maxBytes);
                return text !== null && validate(text);
            }
        } catch (error) {
            // Ignore error
        }
        return false;
    }

    // Check for exposed Git repository
    async function checkGit(url, timeout) {
        const to_check = url + GIT_HEAD_PATH;

        try {
            debugLog('Checking Git HEAD:', to_check);
            const response = await fetchWithTimeout(to_check, {
                timeout
            });

            debugLog('Response status:', response.status);

            if (response.status === 200) {
                const text = await readText(response, 64 * 1024);
                if (text === null) {
                    return false;
                }
                debugLog('Git HEAD content:', text);

                const head = text.trim();
                if (GIT_HEAD_REF.test(head) || GIT_HEAD_DETACHED.test(head)) {
                    debugLog('Git repository found!');
                    return true;
                }
                debugLog('Content does not match Git patterns');
            } else {
                debugLog('Response not OK:', response.status, response.statusText);
            }
        } catch (error) {
            debugLog('Error checking Git:', error);
        }

        debugLog('No Git repository found at:', to_check);
        return false;
    }

    // A pre-1.7 entries file: the XML format, or a format number on line one.
    // A soft 404 (HTML page answered with 200) matches neither.
    function looksLikeSvnEntries(text) {
        if (text.startsWith(SVN_ENTRIES_XML_HEADER)) {
            return text.includes(SVN_ENTRIES_XML_SEARCH);
        }
        return SVN_ENTRIES_FORMAT.test(text.split(/\r?\n/, 1)[0].trim());
    }

    // Check for exposed SVN repository
    async function checkSvn(url, timeout) {
        if (await checkMagic(url + SVN_DB_PATH, timeout, 64 * 1024,
            text => text.startsWith(SVN_DB_HEADER))) {
            return true;
        }

        // Only reached when wc.db is missing: an older working copy.
        const entries = url + SVN_ENTRIES_PATH;

        try {
            const response = await fetchWithTimeout(entries, {
                timeout
            });

            if (response.status === 200) {
                const text = await readText(response, 64 * 1024);
                if (text !== null && looksLikeSvnEntries(text)) {
                    return true;
                }
            }
        } catch (error) {
            // Ignore error
        }

        return false;
    }

    // A requires file is a list of feature tokens, one per line. Every line must
    // be a token (HTML, prose and binary fail) and one must be a known one.
    function looksLikeHgRequires(text) {
        if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFD]/.test(text)) {
            return false;
        }
        let known = false;
        for (const raw of text.split(/\r?\n/)) {
            const line = raw.trim();
            if (line === "") {
                continue;
            }
            if (!HG_REQUIRES_LINE.test(line)) {
                return false;
            }
            if (HG_REQUIRES_KNOWN.includes(line)) {
                known = true;
            }
        }
        return known;
    }

    // Check for exposed Mercurial repository
    async function checkHg(url, timeout) {
        if (await checkMagic(url + HG_MANIFEST_PATH, timeout, 64 * 1024,
            text => HG_MANIFEST_HEADERS.some(header => text.startsWith(header)))) {
            return true;
        }

        // Only reached when the manifest check fails: a newer revlog format or
        // an empty repository.
        const requires = url + HG_REQUIRES_PATH;

        try {
            const response = await fetchWithTimeout(requires, {
                timeout
            });

            if (response.status === 200) {
                const text = await readText(response, 64 * 1024);
                if (text !== null && looksLikeHgRequires(text)) {
                    return true;
                }
            }
        } catch (error) {
            // Ignore error
        }

        return false;
    }

    // One small helper for the three single-file VCS probes below: fetch a path,
    // read it under a 64 KB cap and test the body. Keeps each check to the same
    // shape (one request, silent catch, content validation) as checkGit above.
    async function checkTextFile(to_check, timeout, validate) {
        try {
            const response = await fetchWithTimeout(to_check, {timeout});
            if (response.status === 200) {
                const text = await readText(response, 64 * 1024);
                return text !== null && validate(text);
            }
        } catch (error) {
            // Ignore error
        }
        return false;
    }

    // Check for exposed Bazaar repository
    function checkBzr(url, timeout) {
        return checkTextFile(url + BZR_FORMAT_PATH, timeout,
            text => BZR_FORMAT_SEARCH.test(text));
    }

    // Check for exposed CVS working copy
    function checkCvs(url, timeout) {
        return checkTextFile(url + CVS_ENTRIES_PATH, timeout, text => {
            // Every non-empty line must be a CVS entry: an HTML page fails.
            const lines = text.split(/\r?\n/).filter(line => line.trim() !== "");
            return lines.length > 0 && lines.every(line =>
                CVS_ENTRIES_LINE.test(line) || line.trim() === "D");
        });
    }

    // Check for exposed Fossil checkout
    function checkFossil(url, timeout) {
        return checkTextFile(url + FOSSIL_PATH, timeout,
            text => FOSSIL_HEADERS.some(header => text.startsWith(header)));
    }

    // Run the work when the main thread is next idle, so passive scanning does
    // not compete with the page's own load. Capped: a busy page still gets
    // scanned within maxWait instead of never.
    function whenIdle(maxWait) {
        return new Promise(resolve => {
            if (typeof requestIdleCallback === "function") {
                requestIdleCallback(() => resolve(), {timeout: maxWait});
            } else {
                setTimeout(resolve, 0);
            }
        });
    }

    // Concatenate the inline script bodies under the per-node and total caps.
    // These hold most leaked keys and the sourceMappingURL; walking them is far
    // cheaper than serialising the whole document to a string.
    function collectScriptText() {
        let text = "";
        let total = 0;
        try {
            for (const el of document.scripts) {
                if (el.src || !el.textContent) {
                    continue;
                }
                const body = el.textContent.length > PASSIVE_MAX_PER_NODE
                    ? el.textContent.slice(0, PASSIVE_MAX_PER_NODE)
                    : el.textContent;
                text += "\n" + body;
                total += body.length;
                if (total >= PASSIVE_MAX_TOTAL) {
                    break;
                }
            }
        } catch (error) {
            // A hostile DOM must not take the scan down.
        }
        return text;
    }

    // Walk only the comment nodes instead of regex-scanning the whole HTML.
    function hasSensitiveComment() {
        try {
            const root = document.documentElement;
            if (!root) {
                return false;
            }
            const walker = document.createTreeWalker(root, NodeFilter.SHOW_COMMENT);
            let node;
            let scanned = 0;
            while ((node = walker.nextNode())) {
                const data = node.nodeValue || "";
                if (COMMENT_SECRET_SEARCH.test(data)) {
                    return true;
                }
                scanned += data.length;
                if (scanned >= PASSIVE_MAX_TOTAL) {
                    break;
                }
            }
        } catch (error) {
            // Ignore a malformed DOM.
        }
        return false;
    }

    // Read the page the browser already parsed and flag the exposures that need
    // no request. Returns the set of passive finding types present, gated by the
    // same options.functions flags as the network checks.
    function scanPassive(functions) {
        const found = new Set();
        const scriptText = collectScriptText();

        if (Boolean(functions.sourcemap) && SOURCEMAP_SEARCH.test(scriptText)) {
            found.add("sourcemap");
        }

        if (Boolean(functions.secret) && SECRET_PATTERNS.some(re => re.test(scriptText))) {
            found.add("secret");
        }

        if (Boolean(functions.comment) && hasSensitiveComment()) {
            found.add("comment");
        }

        if (Boolean(functions.insecureform)) {
            try {
                for (const form of document.forms) {
                    if (!form.querySelector('input[type="password" i]')) {
                        continue;
                    }
                    const action = form.getAttribute("action") || "";
                    if (location.protocol === "http:" || /^http:\/\//i.test(action)) {
                        found.add("insecureform");
                        break;
                    }
                }
            } catch (error) {
                // Ignore a malformed form collection.
            }
        }

        // An http sub-resource on an https page: only genuine mixed content,
        // never a plain <a> link to an http site.
        if (Boolean(functions.mixedcontent) && location.protocol === "https:") {
            try {
                for (const el of document.querySelectorAll(MIXED_CONTENT_SELECTOR)) {
                    const url = el.getAttribute("src") || el.getAttribute("href") || el.getAttribute("data") || "";
                    if (/^http:\/\//i.test(url)) {
                        found.add("mixedcontent");
                        break;
                    }
                }
            } catch (error) {
                // Ignore a malformed selector match.
            }
        }

        // The page already links to a repository, dotenv or backup path.
        if (Boolean(functions.exposedlink)) {
            try {
                for (const el of document.querySelectorAll("a[href],[src]")) {
                    const url = el.getAttribute("href") || el.getAttribute("src") || "";
                    if (EXPOSED_LINK_SEARCH.test(url)) {
                        found.add("exposedlink");
                        break;
                    }
                }
            } catch (error) {
                // Ignore a malformed selector match.
            }
        }

        return found;
    }

    // ── F12 analysis ────────────────────────────────────────────────────

    // Network tab: one same-origin request for the page, then read the headers.
    async function checkHeaders(url, timeout) {
        try {
            const response = await fetchWithTimeout(url + "/", {timeout, cache: "no-store"});
            // Headers only: drop the body instead of buffering it.
            if (response.body && typeof response.body.cancel === "function") {
                response.body.cancel().catch(() => {});
            }
            for (const name of VERSION_HEADERS) {
                const value = response.headers.get(name);
                if (value && VERSION_SEARCH.test(value)) {
                    debugLog('Version disclosed in header:', name, value);
                    return true;
                }
            }
        } catch (error) {
            // Ignore error
        }
        return false;
    }

    // Application tab > Cookies: a session cookie readable from JavaScript.
    function hasReadableSessionCookie() {
        try {
            return document.cookie.split(";").some(pair => {
                const name = pair.split("=")[0].trim();
                return name !== "" && SESSION_COOKIE_SEARCH.test(name);
            });
        } catch (error) {
            // document.cookie throws on sandboxed documents.
            return false;
        }
    }

    // Application tab > Local/Session storage: a token or a key at rest.
    function hasStorageSecret() {
        for (const getStore of [() => window.localStorage, () => window.sessionStorage]) {
            let store;
            try {
                store = getStore();
            } catch (error) {
                continue;   // storage disabled or blocked by the browser
            }
            if (!store) {
                continue;
            }
            let scanned = 0;
            try {
                for (let i = 0; i < store.length; i++) {
                    const key = store.key(i) || "";
                    const raw = store.getItem(key) || "";
                    const value = raw.length > PASSIVE_MAX_PER_NODE ? raw.slice(0, PASSIVE_MAX_PER_NODE) : raw;
                    if (JWT_SEARCH.test(value) || SECRET_PATTERNS.some(re => re.test(value))) {
                        debugLog('Secret in web storage under key:', key);
                        return true;
                    }
                    scanned += value.length;
                    if (scanned >= PASSIVE_MAX_TOTAL) {
                        break;
                    }
                }
            } catch (error) {
                // Ignore a storage that changes while it is read.
            }
        }
        return false;
    }

    // Sources tab: the same-origin external scripts, searched for the same
    // secret shapes and source map comments as the inline ones.
    async function scanExternalScripts(timeout, functions) {
        const found = new Set();
        const urls = [];
        try {
            for (const el of document.scripts) {
                if (!el.src) {
                    continue;
                }
                const src = new URL(el.src, location.href);
                if (src.origin === location.origin && !urls.includes(src.href)) {
                    urls.push(src.href);
                }
                if (urls.length >= MAX_EXTERNAL_SCRIPTS) {
                    break;
                }
            }
        } catch (error) {
            return found;
        }

        await Promise.all(urls.map(async (src) => {
            try {
                const response = await fetchWithTimeout(src, {timeout});
                if (response.status !== 200) {
                    return;
                }
                const text = await readText(response, MAX_EXTERNAL_SCRIPT_BYTES);
                if (text === null) {
                    return;
                }
                if (Boolean(functions.sourcemap) && SOURCEMAP_SEARCH.test(text)) {
                    found.add("sourcemap");
                }
                if (Boolean(functions.secret) && SECRET_PATTERNS.some(re => re.test(text))) {
                    debugLog('Secret in external script:', src);
                    found.add("secret");
                }
            } catch (error) {
                // Ignore error
            }
        }));
        return found;
    }

    async function scanDevtools(url, timeout, functions) {
        const found = new Set();
        const [headers, scripts] = await Promise.all([
            Boolean(functions.headers) ? checkHeaders(url, timeout) : Promise.resolve(false),
            Boolean(functions.jsfiles) && (Boolean(functions.secret) || Boolean(functions.sourcemap))
                ? scanExternalScripts(timeout, functions) : Promise.resolve(new Set())
        ]);
        if (headers) found.add("headers");
        for (const type of scripts) found.add(type);
        if (Boolean(functions.cookie) && hasReadableSessionCookie()) found.add("cookie");
        if (Boolean(functions.storage) && hasStorageSecret()) found.add("storage");
        return found;
    }

    // ── WordPress analysis ──────────────────────────────────────────────

    function isWordPress() {
        try {
            return document.querySelector(WP_DETECT_SELECTOR) !== null;
        } catch (error) {
            return false;
        }
    }

    // REST API user listing: an array of objects with a slug is the list of
    // author logins, half of a brute-force attack.
    async function checkWpUsers(url, timeout) {
        for (const path of WP_USERS_PATHS) {
            const ok = await checkTextFile(url + path, timeout, text => {
                try {
                    const users = JSON.parse(text);
                    return Array.isArray(users) && users.length > 0 &&
                        users.some(user => user && typeof user.slug === "string");
                } catch (error) {
                    return false;
                }
            });
            if (ok) {
                return path;
            }
        }
        return false;
    }

    // The first match wins: one finding per type is enough for the list.
    async function firstMatch(url, paths, timeout, validate, maxBytes) {
        for (const path of paths) {
            try {
                const response = await fetchWithTimeout(url + path, {timeout});
                if (response.status === 200) {
                    const text = await readText(response, maxBytes);
                    if (text !== null && validate(text)) {
                        return path;
                    }
                }
            } catch (error) {
                // Ignore error
            }
        }
        return false;
    }

    async function scanWordPress(url, timeout, functions) {
        const found = new Map();   // type -> path
        const wanted = ["wp_users", "wp_xmlrpc", "wp_debuglog", "wp_config", "wp_listing"];
        if (!wanted.some(type => Boolean(functions[type])) || !isWordPress()) {
            return found;
        }
        debugLog('WordPress detected, running the WordPress checks');

        const [users, xmlrpc, debuglog, config, listing] = await Promise.all([
            Boolean(functions.wp_users) ? checkWpUsers(url, timeout) : Promise.resolve(false),
            Boolean(functions.wp_xmlrpc)
                ? firstMatch(url, [WP_XMLRPC_PATH], timeout, text => WP_XMLRPC_SEARCH.test(text), 64 * 1024)
                : Promise.resolve(false),
            // A debug log can be huge: a Range request reads its first 64 KB.
            Boolean(functions.wp_debuglog)
                ? checkMagicPath(url, WP_DEBUGLOG_PATH, timeout, text => WP_DEBUGLOG_SEARCH.test(text))
                : Promise.resolve(false),
            Boolean(functions.wp_config)
                ? firstMatch(url, WP_CONFIG_BACKUPS, timeout, text => WP_CONFIG_SEARCH.test(text), 1024 * 1024)
                : Promise.resolve(false),
            Boolean(functions.wp_listing)
                ? firstMatch(url, WP_LISTING_PATHS, timeout, text => WP_LISTING_SEARCH.test(text), 1024 * 1024)
                : Promise.resolve(false)
        ]);

        if (users) found.set("wp_users", users);
        if (xmlrpc) found.set("wp_xmlrpc", xmlrpc);
        if (debuglog) found.set("wp_debuglog", debuglog);
        if (config) found.set("wp_config", config);
        if (listing) found.set("wp_listing", listing);
        return found;
    }

    async function checkMagicPath(url, path, timeout, validate) {
        try {
            const response = await fetchWithTimeout(url + path, {
                timeout,
                headers: {Range: "bytes=0-65535"}
            });
            if (response.status === 200 || response.status === 206) {
                // 206 is capped by the range; a server ignoring it gets 5 MB.
                const text = await readText(response, 5 * 1024 * 1024);
                return text !== null && validate(text.slice(0, 65536)) ? path : false;
            }
        } catch (error) {
            // Ignore error
        }
        return false;
    }

    // A page that answers 200 with prose (a soft 404, an SPA fallback) can still
    // contain "something=value", and a 404 page can echo the requested path. A
    // dotenv file, on the other hand, is only assignments and comments: reject the
    // document as soon as a meaningful line is neither.
    // Keys may be lowercase/mixed case and "KEY = value" (spaces around "=") is
    // valid dotenv syntax: Node's own .env parser accepts both.
    function looksLikeEnvFile(text) {
        // A dotenv file is text: a binary object (an image, a gzip) served at
        // /.env decodes with control bytes or replacement characters.
        if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFD]/.test(text)) {
            return false;
        }
        // `export KEY=value` is how shell-sourced env files are written, and it is
        // common enough in the wild to be accepted here.
        const isAssignment = (line) => /^(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=/.test(line);
        // A double-quoted value may span several lines (a PEM key): those lines
        // belong to the assignment, not to the prose. Escapes do not count.
        const countQuotes = (value) => (value.replace(/\\./g, "").match(/"/g) || []).length;
        let found = false;
        let openQuote = false;

        for (const raw of text.split(/\r?\n/)) {
            const line = raw.trim();
            if (openQuote) {
                if (countQuotes(line) % 2 === 1) {
                    openQuote = false;
                }
                continue;
            }
            if (line === "" || line.startsWith("#")) {
                continue;
            }
            // Prose, HTML, JSON, XML: not a dotenv line.
            if (!isAssignment(line)) {
                return false;
            }
            found = true;
            const value = line.slice(line.indexOf("=") + 1).trim();
            // A page that echoes the requested path ("path=/.env") is a 404 page:
            // a dotenv file never contains that value.
            if (value === ENV_PATH || value.startsWith(ENV_PATH + "?")) {
                return false;
            }
            openQuote = value.startsWith('"') && countQuotes(value) % 2 === 1;
        }

        // An assignment whose value is still open at the end is malformed.
        return found && !openQuote;
    }

    // Check for exposed .env file
    async function checkEnv(url, timeout) {
        const to_check = url + ENV_PATH;

        try {
            const response = await fetchWithTimeout(to_check, {
                timeout
            });

            if (response.status === 200) {
                const text = await readText(response, 1024 * 1024);
                return text !== null && looksLikeEnvFile(text);
            }
        } catch (error) {
            // Ignore error
        }

        return false;
    }

    // Check for exposed .DS_Store file
    async function checkDSStore(url, timeout) {
        // Only the first 8 bytes decide it: a Range request avoids pulling a
        // multi-megabyte .DS_Store. The 5 MB cap still covers a server that
        // ignores Range and returns the whole file.
        if (await checkMagic(url + DS_STORE, timeout, 5 * 1024 * 1024,
            text => text.startsWith(DS_STORE_HEADER))) {
            return true;
        }

        return false;
    }

    // Check for security.txt file
    async function checkSecuritytxt(url, timeout) {
        for (const path of SECURITYTXT_PATHS) {
            const to_check = url + path;

            try {
                const response = await fetchWithTimeout(to_check, {
                    timeout
                });

                if (response.status === 200) {
                    const text = await readText(response, 256 * 1024);
                    if (text !== null && SECURITYTXT_SEARCH.test(text)) {
                        return to_check;
                    }
                }
            } catch (error) {
                // Ignore error
            }
        }
        return false;
    }

    async function checkGitConfig(url, timeout) {
        const to_check = url + GIT_CONFIG_PATH;

        try {
            const response = await fetchWithTimeout(to_check, {
                timeout
            });

            if (response.status === 200) {
                const text = await readText(response, 64 * 1024);
                const result = text === null ? null : GIT_CONFIG_SEARCH.exec(text);
                if (result !== null) {
                    return result[1];
                }
            }
        } catch (error) {
            // Ignore error
        }

        return false;
    }

    // The page's CORS policy blocks cross-origin fetches to github/gitlab, so the
    // background probes the repository page with the same request timeout; a
    // closed port just means "not open source".
    function checkOpenSource(url) {
        return chrome.runtime.sendMessage({type: "CHECK_OPEN_SOURCE", url: url})
            .then((response) => (response && response.open === true ? url : false))
            .catch(() => false);
    }

    // Turn a git remote into its repository page: git@host:path, ssh://git@host/path
    // and plain host/path (the config often omits the scheme).
    function repoPageUrl(remote) {
        const str = remote.trim()
            .replace(/^git@([^:]+):/, "https://$1/")
            .replace(/^ssh:\/\/git@/, "https://")
            .replace(/\.git$/, "");
        return /^https?:\/\//.test(str) ? str : "https://" + str;
    }

    async function isOpenSource(url, timeout) {
        const remote = await checkGitConfig(url, timeout);
        return remote === false ? false : checkOpenSource(repoPageUrl(remote));
    }

    async function checkSite(url, options) {
        try {
            debugLog('Starting site check for:', url);

            const timeout = requestTimeout(options);

            // Run core checks in parallel
            const functions = options.functions || {};

            // Passive checks read the loaded page: no request. Start them at the
            // next idle slot so they do not fight the page's own load, and let
            // that wait overlap the network checks below.
            const passivePromise = whenIdle(1500).then(() => scanPassive(functions));

            const [git, svn, hg, env, ds_store, bzr, cvs, fossil] = await Promise.all([
                Boolean(functions.git) ? checkGit(url, timeout) : Promise.resolve(false),
                Boolean(functions.svn) ? checkSvn(url, timeout) : Promise.resolve(false),
                Boolean(functions.hg) ? checkHg(url, timeout) : Promise.resolve(false),
                Boolean(functions.env) ? checkEnv(url, timeout) : Promise.resolve(false),
                Boolean(functions.ds_store) ? checkDSStore(url, timeout) : Promise.resolve(false),
                Boolean(functions.bzr) ? checkBzr(url, timeout) : Promise.resolve(false),
                Boolean(functions.cvs) ? checkCvs(url, timeout) : Promise.resolve(false),
                Boolean(functions.fossil) ? checkFossil(url, timeout) : Promise.resolve(false)
            ]);

            const passive = await passivePromise;

            // F12 and WordPress analyses run after the page has settled: the
            // DOM, the cookies and the storage are then the ones a user sees.
            const [devtools, wordpress] = await Promise.all([
                scanDevtools(url, timeout, functions),
                scanWordPress(url, timeout, functions)
            ]);
            for (const type of devtools) passive.add(type);

            debugLog('Check results:', {git, svn, hg, env, ds_store, bzr, cvs, fossil,
                passive: [...passive], wordpress: [...wordpress.keys()]});

            const types = [];
            if (git) types.push('git');
            if (svn) types.push('svn');
            if (hg) types.push('hg');
            if (env) types.push('env');
            if (ds_store) types.push('ds_store');
            if (bzr) types.push('bzr');
            if (cvs) types.push('cvs');
            if (fossil) types.push('fossil');
            for (const type of passive) types.push(type);
            for (const type of wordpress.keys()) types.push(type);

            // The exact file a finding was read from, when it is not fixed.
            const paths = Object.fromEntries(wordpress);

            debugLog('Found types:', types);

            // Enrichment checks (security.txt, opensource) only run after a
            // real finding is detected, to avoid useless requests
            let securitytxt = false;
            let opensource = false;
            if (types.length > 0) {
                [securitytxt, opensource] = await Promise.all([
                    Boolean(options.check_securitytxt) ? checkSecuritytxt(url, timeout) : Promise.resolve(false),
                    Boolean(git) && Boolean(options.check_opensource) ? isOpenSource(url, timeout) : Promise.resolve(false)
                ]);

                // One message for all types: the background stores them together
                // and sends a single notification listing every exposure.
                debugLog('Sending findings:', types);
                await new Promise((resolve) => {
                    chrome.runtime.sendMessage({
                        type: "FINDINGS_FOUND",
                        data: {
                            url: url,
                            types: types,
                            paths: paths,
                            opensource: opensource,
                            securitytxt: securitytxt
                        }
                    }, response => {
                        debugLog('Background response:', response);
                        void chrome.runtime.lastError;
                        resolve();
                    });
                });
            }

            return {
                git,
                svn,
                hg,
                env,
                ds_store,
                bzr,
                cvs,
                fossil,
                passive: [...passive],
                wordpress: [...wordpress.keys()],
                securitytxt,
                opensource
            };
        } catch (error) {
            debugLog('Error during checks:', error);
            return {
                git: false,
                svn: false,
                hg: false,
                env: false,
                ds_store: false,
                bzr: false,
                cvs: false,
                fossil: false,
                passive: [],
                securitytxt: false,
                opensource: false,
                error: error.message
            };
        }
    }

    // Listen for messages from the background script
    chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
        debugLog('Received message:', request);

        // The background asks this before injecting the content script again.
        // Without an answer the port closes and every scan looks like a page
        // that still needs the script.
        if (request.type === "PING") {
            sendResponse({ok: true});
            return false;
        }

        if (request.type === "CHECK_SITE") {
            const {url, options} = request;
            debug = Boolean(options.debug);
            debugLog('Checking site:', url, 'with options:', options);

            // Run checks based on enabled options
            checkSite(url, options).then((results) => {
                sendResponse(results);
            }).catch(error => {
                debugLog('Error during checks:', error);
                sendResponse({
                    git: false,
                    svn: false,
                    hg: false,
                    env: false,
                    ds_store: false,
                    securitytxt: false,
                    opensource: false,
                    error: error.message
                });
            });

            return true; // Keep the message channel open for async response
        }
    });

    debugLog('Content script setup complete');
} 
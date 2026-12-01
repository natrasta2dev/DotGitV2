// Firefox exposes browser.* (and needs the "view-source:" prefix), but recent
// Chromium versions define a global `browser` object too, so testing the
// namespace alone is not a Firefox test. getBrowserInfo only exists on Firefox.
"use strict";

const IS_FIREFOX = typeof browser !== "undefined" &&
    typeof browser.runtime?.getBrowserInfo === "function";

// "view-source:" only in Firefox: Chrome answers "Not allowed to load local resource".
const HREF_PREFIX = IS_FIREFOX ? "view-source:" : "";

const HOST_PERMISSIONS = ["http://*/*", "https://*/*", "ws://*/*", "wss://*/*"];

let debug = false;

function debugLog(...args) {
    if (debug) {
        console.log('[DotGit]', ...args);
    }
}

// A server that accepts the .DS_Store request and never answers used to leave
// the button busy for as long as the popup stayed open. Same option and same
// range as the checks in the content script.
let fetchTimeoutMs = 15000;

function setFetchTimeout(value) {
    const seconds = Number(value);
    fetchTimeoutMs = (Number.isFinite(seconds) ? Math.min(Math.max(seconds, 5), 300) : 15) * 1000;
}

// Opening the popup acknowledges the findings: clear the badge.
if (typeof chrome.action !== "undefined" && typeof chrome.action.setBadgeText !== "undefined") {
    chrome.action.setBadgeText({text: ""});
} else if (typeof chrome.browserAction !== "undefined" && typeof chrome.browserAction.setBadgeText !== "undefined") {
    chrome.browserAction.setBadgeText({text: ""});
}


// ── Finding catalogue ──────────────────────────────────────────────────────
//
// One entry per finding type: its badge, a human label, the category used by
// the filter chips, and where the link points. `path` is appended to the site
// origin; `source: true` opens it as source (Firefox view-source:).

const FINDINGS = {
    git:          {badge: "GIT",    label: "Exposed .git repository",          cat: "repo", path: "/.git/config", source: true},
    svn:          {badge: "SVN",    label: "Exposed .svn working copy",        cat: "repo", path: "/.svn/", source: true},
    hg:           {badge: "HG",     label: "Exposed Mercurial repository",     cat: "repo", path: "/.hg/", source: true},
    bzr:          {badge: "BZR",    label: "Exposed Bazaar repository",        cat: "repo", path: "/.bzr/", source: true},
    cvs:          {badge: "CVS",    label: "Exposed CVS working copy",         cat: "repo", path: "/CVS/", source: true},
    fossil:       {badge: "FSL",    label: "Exposed Fossil checkout",          cat: "repo", path: "/.fslckout", source: true},
    env:          {badge: "ENV",    label: "Exposed .env file",                cat: "repo", path: "/.env", source: true},
    ds_store:     {badge: "DS",     label: "Exposed .DS_Store",                cat: "repo", path: "/.DS_Store", source: true},

    sourcemap:    {badge: "MAP",    label: "Source map exposed",               cat: "page"},
    secret:       {badge: "KEY",    label: "Secret / API key in the page",     cat: "page"},
    insecureform: {badge: "FORM",   label: "Password form over http",          cat: "page"},
    comment:      {badge: "NOTE",   label: "Sensitive HTML comment",           cat: "page"},
    mixedcontent: {badge: "HTTP",   label: "Mixed content on https",           cat: "page"},
    exposedlink:  {badge: "LINK",   label: "Link to a repo or backup",         cat: "page"},

    headers:      {badge: "HDR",    label: "Server version in HTTP headers",   cat: "f12"},
    cookie:       {badge: "COOK",   label: "Session cookie readable by JS",    cat: "f12"},
    storage:      {badge: "STOR",   label: "Token / secret in web storage",    cat: "f12"},

    wp_users:     {badge: "WP·USR", label: "WordPress user enumeration",       cat: "wp", path: "/wp-json/wp/v2/users", source: true},
    wp_xmlrpc:    {badge: "WP·RPC", label: "WordPress xmlrpc.php enabled",     cat: "wp", path: "/xmlrpc.php", source: true},
    wp_debuglog:  {badge: "WP·LOG", label: "WordPress debug.log exposed",      cat: "wp", path: "/wp-content/debug.log", source: true},
    wp_config:    {badge: "WP·CFG", label: "wp-config.php backup exposed",     cat: "wp", path: "/wp-config.php.bak", source: true},
    wp_listing:   {badge: "WP·DIR", label: "WordPress directory listing",      cat: "wp", path: "/wp-content/uploads/", source: true}
};

const CATEGORIES = [
    {id: "all",  label: "All"},
    {id: "repo", label: "Repos"},
    {id: "page", label: "Page"},
    {id: "f12",  label: "F12"},
    {id: "wp",   label: "WP"}
];

let activeFilter = "all";


// ── Small helpers ──────────────────────────────────────────────────────────

function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
        if (key === "text") {
            node.textContent = value;
        } else if (key === "dataset") {
            Object.assign(node.dataset, value);
        } else {
            node.setAttribute(key, value);
        }
    }
    for (const child of children) {
        node.appendChild(child);
    }
    return node;
}

function iconImg(name) {
    return el("img", {src: chrome.runtime.getURL("icons/" + name + ".svg"), alt: ""});
}

function setIcon(host, name) {
    host.replaceChildren(iconImg(name));
}

// Storage values come from older versions or hand edits: only accept plain
// http(s) URLs before they become an href.
function httpUrl(value) {
    try {
        const url = new URL(String(value));
        return url.protocol === "http:" || url.protocol === "https:" ? url : null;
    } catch (error) {
        return null;
    }
}

function displayHost(origin) {
    const url = httpUrl(origin);
    if (!url) return String(origin);
    return url.protocol === "http:" ? "http://" + url.host : url.host;
}


// ── Rendering ──────────────────────────────────────────────────────────────

function findingHref(item, info, origin) {
    if (!info.path) {
        return origin;   // page-level finding: open the page itself
    }
    let target = origin + info.path;
    // WordPress findings remember the exact file that was read.
    if (info.cat === "wp") {
        const foundAt = httpUrl(item.foundAt);
        if (foundAt && foundAt.origin === origin) {
            target = foundAt.href;
        }
    }
    return (info.source ? HREF_PREFIX : "") + target;
}

function renderFinding(item, downloading) {
    const type = String(item.type);
    const info = FINDINGS[type] || {badge: type, label: type, cat: "page"};
    const url = httpUrl(item.url);
    if (!url) {
        return null;
    }
    const origin = url.origin;

    const href = findingHref(item, info, origin);
    const labelLine = el("span", {class: "finding-label", text: info.label});

    const row = el("li", {class: "finding", dataset: {cat: info.cat, type, url: origin}}, [
        el("span", {class: "type-badge type-" + type.replace(/[^a-z_]/g, ""), title: type, text: info.badge}),
        el("div", {class: "finding-main"}, [
            el("a", {class: "finding-url", href, title: href.replace(/^view-source:/, ""), text: displayHost(origin)}),
            labelLine
        ])
    ]);

    const actions = el("div", {class: "finding-actions"});

    const openSource = httpUrl(item.open);
    if (type === "git" && openSource) {
        const link = el("a", {class: "act act-opensource", href: openSource.href, title: "Open source: view the public repository"});
        link.appendChild(iconImg("opensource"));
        actions.appendChild(link);
    }

    const securityTxt = httpUrl(item.securitytxt);
    if (securityTxt) {
        const link = el("a", {class: "act act-security", href: HREF_PREFIX + securityTxt.href, title: "The site publishes a security.txt"});
        link.appendChild(iconImg("security"));
        actions.appendChild(link);
    }

    if (type === "ds_store") {
        const btn = el("button", {type: "button", class: "act act-dsstore", title: "Download the parsed .DS_Store tree (text file)",
            dataset: {action: "dsstore", url: origin}});
        btn.appendChild(iconImg("folder_open"));
        actions.appendChild(btn);
    }

    // Firefox for Android has no downloads API: the scan works there, the
    // download button would not.
    if (type === "git" && chrome.downloads && chrome.downloads.download) {
        const busy = downloading.includes(origin);
        const btn = el("button", {type: "button", class: "act act-download" + (busy ? " busy" : ""),
            title: "Download the whole .git folder as a zip", dataset: {action: "download", url: origin}});
        btn.appendChild(iconImg(busy ? "hourglass_empty" : "file_download"));
        actions.appendChild(btn);
        // Progress (success/failed/total) is written here by the download listener.
        labelLine.appendChild(el("span", {class: "download-status", id: "ds:" + origin, title: "success / failed / total"}));
    }

    const del = el("button", {type: "button", class: "act act-delete", title: "Remove from the list",
        dataset: {action: "delete", url: origin, type}});
    del.appendChild(iconImg("delete"));
    actions.appendChild(del);

    row.appendChild(actions);
    return row;
}

function renderList(findings, downloading, maxSites) {
    const list = document.getElementById("hostsFound");
    list.replaceChildren();
    const safeDownloading = Array.isArray(downloading) ? downloading : [];

    // Newest first, at most maxSites rows.
    const shown = [];
    for (let i = findings.length - 1; i >= 0 && shown.length < maxSites; i--) {
        const item = findings[i];
        if (item === null || typeof item !== "object") {
            continue;   // junk from an old version must not take the list down
        }
        const row = renderFinding(item, safeDownloading);
        if (row) {
            list.appendChild(row);
            shown.push(row);
        }
    }
    renderFilters();
    applyFilter();
}

function renderFilters() {
    const nav = document.getElementById("filters");
    const rows = [...document.querySelectorAll("#hostsFound .finding")];
    const counts = {all: rows.length};
    for (const row of rows) {
        counts[row.dataset.cat] = (counts[row.dataset.cat] || 0) + 1;
    }

    nav.replaceChildren();
    for (const category of CATEGORIES) {
        if (category.id !== "all" && !counts[category.id]) {
            continue;
        }
        nav.appendChild(el("button", {
            type: "button",
            class: "chip",
            "aria-pressed": String(activeFilter === category.id),
            dataset: {filter: category.id}
        }, [
            document.createTextNode(category.label),
            el("span", {class: "chip-count", text: String(counts[category.id] || 0)})
        ]));
    }
    // Filters only help when there is more than one category to choose from.
    nav.hidden = nav.children.length <= 2;
    if (activeFilter !== "all" && !counts[activeFilter]) {
        activeFilter = "all";
    }
}

function applyFilter() {
    let visible = 0;
    for (const row of document.querySelectorAll("#hostsFound .finding")) {
        const show = activeFilter === "all" || row.dataset.cat === activeFilter;
        row.hidden = !show;
        if (show) visible++;
    }
    for (const chip of document.querySelectorAll("#filters .chip")) {
        chip.setAttribute("aria-pressed", String(chip.dataset.filter === activeFilter));
    }
    document.getElementById("empty").hidden = visible > 0;
}

function setFoundTitle(count) {
    document.getElementById("hostsFoundTitle").textContent =
        count === 0 ? "Nothing found yet" : count + (count === 1 ? " finding" : " findings");
}


// ── Actions ────────────────────────────────────────────────────────────────

// "Delete all" needs a second click within 3 s: one stray click used to wipe
// every finding.
let resetTimer = null;

function handleReset(button) {
    if (!button.classList.contains("armed")) {
        button.classList.add("armed");
        button.title = "Click again to delete every finding";
        resetTimer = setTimeout(() => {
            button.classList.remove("armed");
            button.title = "Delete all findings";
        }, 3000);
        return;
    }
    clearTimeout(resetTimer);
    // The background owns these lists and writes them under the scanner's lock.
    chrome.runtime.sendMessage({type: "RESET_STATE"}, () => {
        void chrome.runtime.lastError;
        window.location.reload();
    });
}

function handleDownload(button) {
    if (button.classList.contains("busy")) return;
    button.classList.add("busy");
    setIcon(button, "hourglass_empty");
    // The background records the pending download before starting it.
    chrome.runtime.sendMessage({type: "download", url: button.dataset.url}, () => {
        void chrome.runtime.lastError;
        button.classList.remove("busy");
        setIcon(button, "file_download");
    });
}

function handleDelete(button) {
    const row = button.closest(".finding");
    button.disabled = true;
    chrome.runtime.sendMessage({
        type: "DELETE_FINDING",
        findingType: button.dataset.type,
        url: button.dataset.url
    }, (response) => {
        void chrome.runtime.lastError;
        if (!response || !response.removed) {
            button.disabled = false;
            return;
        }
        setFoundTitle(response.remaining);
        if (!row) return;
        row.classList.add("removing");
        setTimeout(() => {
            row.remove();
            renderFilters();
            applyFilter();
        }, 180);
    });
}

document.addEventListener("click", async (event) => {
    const target = event.target.closest("button");
    if (!target) return;

    if (target.dataset.filter) {
        activeFilter = target.dataset.filter;
        applyFilter();
        return;
    }

    switch (target.dataset.action || target.id) {
        case "request-permissions":
            await requestPermissions();
            break;
        case "reset":
            handleReset(target);
            break;
        case "download":
            handleDownload(target);
            break;
        case "delete":
            handleDelete(target);
            break;
        case "dsstore":
            downloadDSStoreTree(target.dataset.url, target);
            break;
        case "options":
            if (chrome.runtime.openOptionsPage) {
                chrome.runtime.openOptionsPage();
            } else {
                window.open(chrome.runtime.getURL("options/options.html"));
            }
            break;
        case "about":
            window.open(chrome.runtime.getURL("about.html"));
            break;
    }
});


// ── Startup ────────────────────────────────────────────────────────────────

document.addEventListener("DOMContentLoaded", () => {
    chrome.storage.local.get(["withExposedGit", "downloading", "options"], (stored) => {
        // Do not wait for the options: the popup can open before the
        // background has initialised them.
        const options = stored.options || {};
        debug = Boolean(options.debug);
        setFetchTimeout(options.request_timeout);

        const storedMax = Number(options.max_sites);
        const maxSites = Number.isFinite(storedMax) ? Math.min(Math.max(Math.trunc(storedMax), 1), 1000000000) : 100;

        const findings = Array.isArray(stored.withExposedGit) ? stored.withExposedGit : [];
        setFoundTitle(findings.length);
        renderList(findings, stored.downloading, maxSites);
    });

    checkPermissions().then((granted) => {
        document.getElementById("permissions-banner").hidden = granted;
    });
});


// Download progress sent by the background.
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    // Other messages (FINDINGS_FOUND, ...) belong to the background: answering
    // them here would resolve the content script's await too early.
    if (request.type !== "downloadStatus") {
        return false;
    }
    const status = document.getElementById("ds:" + request.url);
    if (!status) {
        return false;
    }
    const current = (status.textContent || "0/0/0").split("/");
    const progress = request.downloadStatus || {};
    if (progress.successful) current[0] = String(progress.successful);
    if (progress.failed) current[1] = String(progress.failed);
    if (progress.total) current[2] = String(progress.total);
    status.textContent = current.join("/");
    sendResponse({status: true});
    return false;
});


// ── Permissions (Firefox only: Chrome grants host permissions at install) ──

async function checkPermissions() {
    if (!IS_FIREFOX) {
        return true;
    }
    try {
        return await browser.permissions.contains({origins: HOST_PERMISSIONS});
    } catch (error) {
        debugLog('Error checking permissions:', error);
        return false;
    }
}

async function requestPermissions() {
    if (!IS_FIREFOX) {
        return true;
    }
    try {
        const granted = await browser.permissions.request({origins: HOST_PERMISSIONS});
        if (granted) {
            window.location.reload();
        }
        return granted;
    } catch (error) {
        debugLog('Error requesting permissions:', error);
        return false;
    }
}


// ── DS_Store tree export ───────────────────────────────────────────────────
//
// One click on the folder button exports the site's .DS_Store as a plain text
// file in the style of the terminal "tree" command. A .DS_Store only names the
// entries of one directory, so each entry is probed once for its own
// .DS_Store: those that answer are folders, the rest are plain file names.

const MAX_DS_STORE_BYTES = 20 * 1024 * 1024;
const MAX_DS_STORE_DEPTH = 10;   // a malformed or self-referencing file must not loop forever

// Sorted string[] of names parsed from baseUrl/.DS_Store, or null when the
// request fails or the data is unusable: for the walker everything is a leaf.
async function dssFetchEntries(baseUrl) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), fetchTimeoutMs);

    try {
        const response = await fetch(baseUrl + "/.DS_Store", {
            cache: "no-store",
            signal: controller.signal
        });
        if (response.status !== 200) return null;

        // The body comes from the site: never buffer an unbounded one.
        const declared = Number(response.headers.get("content-length"));
        if (Number.isFinite(declared) && declared > MAX_DS_STORE_BYTES) return null;
        const buffer = await response.arrayBuffer();
        if (buffer.byteLength > MAX_DS_STORE_BYTES) return null;
        return parseDSStore(buffer);
    } catch (error) {
        return null;   // abort, network error, invalid format: all are leaves
    } finally {
        // Also covers the body: the abort must stay armed until it has settled.
        clearTimeout(timer);
    }
}

// Appends the tree lines of one directory to `out`. Serial on purpose: a weak
// server receives at most one request at a time.
async function dssPushEntries(baseUrl, entries, prefix, depth, out) {
    for (let i = 0; i < entries.length; i++) {
        const name = entries[i];
        if (name === "..") continue;   // it would escape the site root
        const isLast = i === entries.length - 1;
        const childUrl = baseUrl + "/" + encodeURIComponent(name);
        const line = prefix + (isLast ? "└─ " : "├─ ") + name;
        const childPrefix = prefix + (isLast ? "   " : "│  ");

        const childEntries = depth < MAX_DS_STORE_DEPTH ? await dssFetchEntries(childUrl) : null;
        if (childEntries === null) {
            out.push(line);
            continue;
        }
        out.push(line + "/");
        await dssPushEntries(childUrl, childEntries, childPrefix, depth + 1, out);
    }
}

// Fetch the site's root .DS_Store, walk its folders and save the tree.
async function downloadDSStoreTree(siteUrl, button) {
    if (button.classList.contains("busy")) return;
    button.classList.remove("failed");
    button.classList.add("busy");
    setIcon(button, "hourglass_empty");

    const done = (failed) => {
        button.classList.remove("busy");
        button.classList.toggle("failed", failed);
        setIcon(button, "folder_open");
    };

    const rootEntries = await dssFetchEntries(siteUrl);
    if (!rootEntries) {
        // The finding is stale (timed out, moved, junk data): the button says so.
        done(true);
        button.title = "Could not read " + siteUrl + "/.DS_Store";
        return;
    }

    const host = new URL(siteUrl).host;
    const lines = [host + "/"];
    try {
        await dssPushEntries(siteUrl, rootEntries, "", 1, lines);
    } catch (error) {
        debugLog("DotGit: .DS_Store tree failed:", error);
    }
    done(false);
    if (lines.length > 1) {
        dssDownloadText(host, lines.join("\n") + "\n");
    }
}

function dssDownloadText(host, text) {
    const filename = host.replace(/:/g, "_") + ".dsstore.txt";
    const url = URL.createObjectURL(new Blob([text], {type: "text/plain"}));

    if (chrome.downloads && chrome.downloads.download) {
        chrome.downloads.download({url: url, filename: filename, saveAs: false});
        return;
    }
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.click();
}

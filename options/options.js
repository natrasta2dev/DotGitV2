"use strict";

// The settings page is built from this schema: every row says where its value
// is stored (`path` inside the options object) and, for the settings the
// background keeps in memory, the message type it is announced with (`msg`,
// the key by default for switches).

const ACCENTS = {
    grey: "#8b93a7", red: "#ef5350", green: "#43a047", blue: "#4f8cff", yellow: "#f4c430",
    orange: "#fb8c00", purple: "#9c6bff", pink: "#ec407a", brown: "#a1887f"
};

const SECTIONS = [
    {
        id: "repos",
        title: "Repositories & files",
        desc: "One request per site and per check, sent the first time you visit a site.",
        rows: [
            {kind: "switch", key: "git", path: ["functions", "git"], label: ".git", desc: "Git repository (HEAD validated, downloadable as a zip)"},
            {kind: "switch", key: "svn", path: ["functions", "svn"], label: ".svn", desc: "Subversion working copy (wc.db and pre-1.7 entries)"},
            {kind: "switch", key: "hg", path: ["functions", "hg"], label: ".hg", desc: "Mercurial repository"},
            {kind: "switch", key: "env", path: ["functions", "env"], label: ".env", desc: "Dotenv file with credentials"},
            {kind: "switch", key: "ds_store", path: ["functions", "ds_store"], label: ".DS_Store", desc: "macOS folder index, can be walked into a file tree"},
            {kind: "switch", key: "bzr", path: ["functions", "bzr"], label: ".bzr", desc: "Bazaar branch"},
            {kind: "switch", key: "cvs", path: ["functions", "cvs"], label: "CVS", desc: "CVS working copy"},
            {kind: "switch", key: "fossil", path: ["functions", "fossil"], label: ".fslckout", desc: "Fossil checkout"}
        ]
    },
    {
        id: "page",
        title: "Passive page checks",
        desc: "Read the page the browser already loaded: no extra request.",
        rows: [
            {kind: "switch", key: "sourcemap", path: ["functions", "sourcemap"], label: "Exposed source map", desc: "sourceMappingURL pointing at the original sources"},
            {kind: "switch", key: "secret", path: ["functions", "secret"], label: "Leaked secret / API key", desc: "AWS, Google, Stripe, Slack, GitHub keys and private keys"},
            {kind: "switch", key: "insecureform", path: ["functions", "insecureform"], label: "Insecure password form", desc: "Password field sent over http"},
            {kind: "switch", key: "comment", path: ["functions", "comment"], label: "Sensitive HTML comment", desc: "Comments mentioning passwords, keys or tokens"},
            {kind: "switch", key: "mixedcontent", path: ["functions", "mixedcontent"], label: "Mixed content", desc: "http resources loaded by an https page"},
            {kind: "switch", key: "exposedlink", path: ["functions", "exposedlink"], label: "Exposed repo / backup link", desc: "Links to .git, .env, .sql, .bak, archives…"}
        ]
    },
    {
        id: "f12",
        title: "F12 analysis",
        desc: "What you would look for in DevTools: headers, cookies, storage and scripts.",
        rows: [
            {kind: "switch", key: "headers", path: ["functions", "headers"], label: "Server version in headers", desc: "Server, X-Powered-By… with a version number (one same-origin request)"},
            {kind: "switch", key: "cookie", path: ["functions", "cookie"], label: "Session cookie readable by JS", desc: "Session cookie without HttpOnly"},
            {kind: "switch", key: "storage", path: ["functions", "storage"], label: "Secret in web storage", desc: "JWT or API key in localStorage / sessionStorage"},
            {kind: "switch", key: "jsfiles", path: ["functions", "jsfiles"], label: "Scan same-origin JS files", desc: "Secrets and source maps in external scripts (up to 15, mostly from cache)"}
        ]
    },
    {
        id: "wp",
        title: "WordPress analysis",
        desc: "Only runs on pages detected as WordPress.",
        rows: [
            {kind: "switch", key: "wp_users", path: ["functions", "wp_users"], label: "User enumeration", desc: "/wp-json/wp/v2/users lists author logins"},
            {kind: "switch", key: "wp_debuglog", path: ["functions", "wp_debuglog"], label: "Exposed debug.log", desc: "/wp-content/debug.log with PHP errors and paths"},
            {kind: "switch", key: "wp_config", path: ["functions", "wp_config"], label: "wp-config.php backup", desc: ".bak, ~, .save, .old, .swp… copies served as text"},
            {kind: "switch", key: "wp_listing", path: ["functions", "wp_listing"], label: "Directory listing", desc: "Index of uploads, plugins or wp-includes"},
            {kind: "switch", key: "wp_xmlrpc", path: ["functions", "wp_xmlrpc"], label: "xmlrpc.php enabled", desc: "Very common, so off by default"}
        ]
    },
    {
        id: "enrich",
        title: "Extra information",
        desc: "Only fetched once a finding exists. The icon appears on findings made while the option was on.",
        rows: [
            {kind: "switch", key: "check_opensource", path: ["check_opensource"], label: "Open source check", desc: "Read .git/config and look the remote up on GitHub / GitLab"},
            {kind: "switch", key: "check_securitytxt", path: ["check_securitytxt"], label: "security.txt", desc: "Look for a security contact for responsible disclosure"}
        ]
    },
    {
        id: "notif",
        title: "Notifications",
        rows: [
            {kind: "switch", key: "notification_new_git", path: ["notification", "new_git"], label: "New finding", desc: "Notify when an exposure is found"},
            {kind: "switch", key: "notification_download", path: ["notification", "download"], label: "Download status", desc: "Notify when a .git download starts and ends"}
        ]
    },
    {
        id: "appearance",
        title: "Appearance",
        rows: [
            {kind: "color", key: "color", path: ["color"], label: "Accent color", desc: "Used by the popup and these pages"},
            {kind: "number", key: "max_sites", path: ["max_sites"], label: "Findings shown", desc: "Maximum rows in the popup", min: 1, max: 1000000000, fallback: 100}
        ]
    },
    {
        id: "network",
        title: "Network & download",
        rows: [
            {kind: "number", key: "request_timeout", path: ["request_timeout"], msg: "request_timeout", label: "Request timeout", desc: "Seconds before any request is aborted", min: 5, max: 300, fallback: 15},
            {kind: "number", key: "failed_in_a_row", path: ["download", "failed_in_a_row"], msg: "failed_in_a_row", label: "Max failed in a row", desc: "Stop a .git download after this many failures", min: 1, max: 1000000, fallback: 250},
            {kind: "number", key: "max_connections", path: ["download", "max_connections"], msg: "max_connections", label: "Simultaneous connections", desc: "High values can freeze the browser.", min: 1, max: 1000, fallback: 20, warning: true,
                link: {href: "https://github.com/davtur19/DotGit/blob/master/README.md#how-the-download-works", text: "How the download works"}}
        ]
    },
    {
        id: "advanced",
        title: "Advanced",
        rows: [
            {kind: "blacklist", key: "blacklist", path: ["blacklist"], msg: "blacklist", label: "Ignored hosts", desc: "Comma separated, * is a wildcard (e.g. localhost, *.internal.corp)"},
            {kind: "switch", key: "check_failed", path: ["check_failed"], label: "Check failed requests", desc: "Also scan pages that answered with an error or were blocked"},
            {kind: "switch", key: "debug", path: ["debug"], label: "Debug mode", desc: "Log every step to the console"}
        ]
    }
];


// ── Helpers ────────────────────────────────────────────────────────────────

function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
        if (key === "text") {
            node.textContent = value;
        } else {
            node.setAttribute(key, value);
        }
    }
    for (const child of children) {
        node.appendChild(child);
    }
    return node;
}

function getPath(options, path) {
    return path.reduce((value, key) => (value && typeof value === "object" ? value[key] : undefined), options);
}

// Write through a path without assuming the nested object is still there.
function setPath(options, path, value) {
    let section = options;
    for (const key of path.slice(0, -1)) {
        if (!section[key] || typeof section[key] !== "object") {
            section[key] = {};
        }
        section = section[key];
    }
    section[path[path.length - 1]] = value;
}

let savedTimer = null;

function flashSaved() {
    const badge = document.getElementById("saved");
    badge.classList.add("show");
    clearTimeout(savedTimer);
    savedTimer = setTimeout(() => badge.classList.remove("show"), 1200);
}


// ── Building the page ──────────────────────────────────────────────────────

function buildControl(row) {
    const id = "opt-" + row.key;
    if (row.kind === "switch") {
        return el("input", {type: "checkbox", class: "switch", id, "data-key": row.key, role: "switch"});
    }
    if (row.kind === "number") {
        return el("input", {type: "number", class: "field", id, "data-key": row.key,
            min: String(row.min), max: String(row.max), step: "1"});
    }
    if (row.kind === "color") {
        const group = el("div", {class: "swatches", role: "radiogroup", "aria-label": row.label});
        for (const [name, hex] of Object.entries(ACCENTS)) {
            const swatch = el("input", {type: "radio", class: "swatch", name: "color", value: name,
                title: name, "aria-label": name, "data-key": row.key});
            swatch.style.setProperty("--swatch", hex);
            group.appendChild(swatch);
        }
        return group;
    }
    if (row.kind === "blacklist") {
        return el("textarea", {class: "field", id, "data-key": row.key, rows: "3", spellcheck: "false"});
    }
    return document.createTextNode("");
}

function buildRow(row) {
    const desc = el("span", {class: "row-desc", text: row.desc || ""});
    if (row.link) {
        desc.appendChild(document.createTextNode(" "));
        desc.appendChild(el("a", {href: row.link.href, target: "_blank", rel: "noopener", text: row.link.text}));
    }
    const text = el("div", {class: "row-text"}, [
        el("label", {class: "row-label", for: "opt-" + row.key, text: row.label}),
        desc
    ]);
    const classes = ["row"];
    if (row.kind === "blacklist") classes.push("stacked");
    if (row.warning) classes.push("warning");
    return el("div", {class: classes.join(" ")}, [text, el("div", {class: "row-control"}, [buildControl(row)])]);
}

function buildPage() {
    const toc = document.getElementById("toc");
    const main = document.getElementById("sections");

    for (const section of SECTIONS) {
        toc.appendChild(el("a", {href: "#" + section.id, "data-section": section.id, text: section.title}));

        const head = el("div", {class: "card-head"}, [el("h2", {text: section.title})]);
        if (section.desc) {
            head.appendChild(el("p", {text: section.desc}));
        }
        const card = el("section", {class: "glass card", id: section.id}, [head]);
        for (const row of section.rows) {
            card.appendChild(buildRow(row));
        }
        main.appendChild(card);
    }

    main.appendChild(el("section", {class: "glass danger-zone"}, [
        el("div", {}, [
            el("h2", {class: "row-label", text: "Reset settings"}),
            el("p", {text: "Restore every setting to its default value. Findings are kept."})
        ]),
        el("button", {type: "button", class: "btn btn-danger", id: "reset_default", text: "Reset to defaults"})
    ]));

    // Highlight the section being read in the index.
    if ("IntersectionObserver" in window) {
        const observer = new IntersectionObserver((entries) => {
            for (const entry of entries) {
                if (entry.isIntersecting) {
                    for (const link of toc.querySelectorAll("a")) {
                        link.classList.toggle("current", link.dataset.section === entry.target.id);
                    }
                }
            }
        }, {rootMargin: "-30% 0px -60% 0px"});
        for (const card of main.querySelectorAll(".card")) {
            observer.observe(card);
        }
    }
}

const ROWS = Object.fromEntries(SECTIONS.flatMap((section) => section.rows).map((row) => [row.key, row]));

function fillPage(options) {
    for (const row of Object.values(ROWS)) {
        const value = getPath(options, row.path);
        if (row.kind === "switch") {
            document.getElementById("opt-" + row.key).checked = Boolean(value);
        } else if (row.kind === "number") {
            document.getElementById("opt-" + row.key).value = String(value || row.fallback);
        } else if (row.kind === "color") {
            const color = Object.hasOwn(ACCENTS, value) ? value : "grey";
            document.querySelector(`input[name="color"][value="${color}"]`).checked = true;
        } else if (row.kind === "blacklist") {
            document.getElementById("opt-" + row.key).value = (Array.isArray(value) ? value : []).join(", ");
        }
    }
}


// ── Saving ─────────────────────────────────────────────────────────────────

function setupOptionsPage() {
    chrome.storage.local.get(["options"], (result) => {
        // The page can load before the background has written the defaults:
        // try again instead of leaving it with no listeners at all.
        if (!result.options) {
            setTimeout(setupOptionsPage, 200);
            return;
        }
        const options = result.options;
        fillPage(options);

        function save(row, value) {
            setPath(options, row.path, value);
            chrome.storage.local.set({options});
            // Switches are all announced; other settings only when the
            // background keeps them in memory.
            const type = row.kind === "switch" ? row.key : row.msg;
            if (type) {
                chrome.runtime.sendMessage({type, value}, () => void chrome.runtime.lastError);
            }
            flashSaved();
        }

        document.addEventListener("change", (event) => {
            const row = ROWS[event.target.dataset.key];
            if (!row) return;
            const target = event.target;

            if (row.kind === "switch") {
                save(row, target.checked);
            } else if (row.kind === "color") {
                save(row, target.value);
            } else if (row.kind === "number") {
                if (target.validity.valid && target.value !== "") {
                    save(row, Number(target.value));
                }
            } else if (row.kind === "blacklist") {
                const list = target.value.replace(/\s/g, "").split(",").filter((entry) => entry !== "");
                target.value = list.join(", ");
                save(row, list);
            }
        });

        document.getElementById("reset_default").addEventListener("click", () => {
            chrome.runtime.sendMessage({type: "reset_options"}, (response) => {
                void chrome.runtime.lastError;
                // Keep the object the handlers mutate in sync with the reset,
                // otherwise the next change restores the old values.
                if (response && response.options) {
                    for (const key of Object.keys(options)) delete options[key];
                    Object.assign(options, structuredClone(response.options));
                    fillPage(options);
                    flashSaved();
                }
            });
        });
    });
}

document.addEventListener("DOMContentLoaded", () => {
    buildPage();
    setupOptionsPage();
});

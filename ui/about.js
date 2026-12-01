"use strict";

document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("version").textContent = "v" + chrome.runtime.getManifest().version;

    // The options page opens through the browser so it lands in its own tab
    // (and in about:addons on Firefox) instead of inside this one.
    document.getElementById("open-settings").addEventListener("click", (event) => {
        if (chrome.runtime.openOptionsPage) {
            event.preventDefault();
            chrome.runtime.openOptionsPage();
        }
    });
});

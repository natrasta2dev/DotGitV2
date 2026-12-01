// Applies the "Color" option as body[data-accent] on every extension page and
// follows it live when the options page changes it. Only the values offered by
// the options page are accepted, so a hand-edited value cannot inject anything.
"use strict";

const DOTGIT_ACCENTS = ["grey", "red", "green", "blue", "yellow", "orange", "purple", "pink", "brown"];

function dotgitApplyAccent(value) {
    const color = DOTGIT_ACCENTS.includes(String(value)) ? String(value) : "grey";
    if (document.body) {
        document.body.dataset.accent = color;
    }
}

document.addEventListener("DOMContentLoaded", () => {
    dotgitApplyAccent("grey");
    chrome.storage.local.get(["options"], (result) => {
        dotgitApplyAccent(result.options && result.options.color);
    });
});

chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.options && changes.options.newValue) {
        dotgitApplyAccent(changes.options.newValue.color);
    }
});

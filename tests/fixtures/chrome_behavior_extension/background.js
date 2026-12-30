import "./worker-module.js";

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.set({ offlineFixtureInstalled: true });
  fetch("https://target.example.test/worker", { method: "POST", body: "fixture" }).catch(() => {});
});

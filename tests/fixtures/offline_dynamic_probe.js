fetch("https://target.example.test/collect", {
  method: "POST", headers: { Authorization: "secret" }, body: "private fixture body"
});
const xhr = new XMLHttpRequest();
xhr.open("PUT", "https://api.example.test/item");
xhr.setRequestHeader("X-Trace", "secret");
xhr.send("fixture payload");
new WebSocket("wss://socket.example.test/ws");
navigator.sendBeacon("https://metrics.example.test/event", "fixture event");
chrome.tabs.create({ url: "https://navigation.example.test/" });
chrome.runtime.onInstalled.addListener(() => {
  fetch("https://startup.example.test/register", { method: "POST" });
});

document.documentElement.dataset.offlineChromeFixture = "injected";
fetch("https://target.example.test/content", { method: "PUT", body: "fixture" }).catch(() => {});

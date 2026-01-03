// background.js
// Stores settings (server endpoint, toggles). Handles messages from popup/content.

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === "getSettings") {
    chrome.storage.sync.get(
      {
        enableBreachCheck: true,
        enableStrength: true,
        modelServer: "", // optional: "https://your-model.example/predict"
      },
      (prefs) => sendResponse(prefs)
    );
    return true;
  }
  if (msg?.type === "setSettings") {
    chrome.storage.sync.set(msg.settings, () => sendResponse({ ok: true }));
    return true;
  }
  if (msg?.type === "logEvent") {
    // For now just console.log. If you want, implement opt-in telemetry here (must get user consent).
    console.log("SecureSite Guard event:", msg.event);
    sendResponse({ ok: true });
    return true;
  }
});

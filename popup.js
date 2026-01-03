document.addEventListener("DOMContentLoaded", () => {
  const status = document.getElementById("status");
  const chkStrength = document.getElementById("enableStrength");
  const chkBreach = document.getElementById("enableBreach");
  const inpServer = document.getElementById("modelServer");
  const saveBtn = document.getElementById("saveBtn");
  const resetBtn = document.getElementById("resetBtn");

  chrome.runtime.sendMessage({ type: "getSettings" }, (settings) => {
    chkStrength.checked = settings.enableStrength ?? true;
    chkBreach.checked = settings.enableBreachCheck ?? true;
    inpServer.value = settings.modelServer || "";
    status.textContent = `Configured: ${
      settings.modelServer ? "Using server" : "Local heuristics"
    }`;
  });

  saveBtn.addEventListener("click", () => {
    const settings = {
      enableStrength: chkStrength.checked,
      enableBreachCheck: chkBreach.checked,
      modelServer: inpServer.value.trim(),
    };
    chrome.runtime.sendMessage({ type: "setSettings", settings }, (resp) => {
      status.textContent = "Saved!";
      setTimeout(
        () =>
          (status.textContent = settings.modelServer
            ? "Configured: Using server"
            : "Configured: Local heuristics"),
        1200
      );
    });
  });

  resetBtn.addEventListener("click", () => {
    chrome.runtime.sendMessage(
      {
        type: "setSettings",
        settings: {
          enableBreachCheck: true,
          enableStrength: true,
          modelServer: "",
        },
      },
      () => {
        chkStrength.checked = true;
        chkBreach.checked = true;
        inpServer.value = "";
        status.textContent = "Reset to defaults";
      }
    );
  });
});

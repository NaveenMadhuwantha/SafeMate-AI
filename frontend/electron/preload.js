const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("safemateElectron", {
  isElectron: true,
  platform: process.platform,
  selectFolders: () => ipcRenderer.invoke("safemate:select-folders"),
  windowControl: (action) => ipcRenderer.send("safemate:window-control", action),
});

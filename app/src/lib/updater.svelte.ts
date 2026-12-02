import { check, type Update } from "@tauri-apps/plugin-updater";
import { relaunch } from "@tauri-apps/plugin-process";

export const updater = $state({
  update: null as Update | null,
  checking: false,
  downloading: false,
  progress: 0,
  error: null as string | null,
  upToDate: false,
  dismissed: false,
});

export async function checkForUpdates(silent = false) {
  updater.checking = true;
  updater.error = null;
  updater.upToDate = false;
  try {
    const u = await check();
    updater.update = u;
    updater.dismissed = false;
    updater.upToDate = !u;
  } catch (e) {
    if (!silent) updater.error = String(e);
  } finally {
    updater.checking = false;
  }
}

export async function installUpdate() {
  const u = updater.update;
  if (!u) return;
  updater.downloading = true;
  updater.progress = 0;
  let total = 0;
  let got = 0;
  try {
    await u.downloadAndInstall((ev) => {
      if (ev.event === "Started") total = ev.data.contentLength ?? 0;
      else if (ev.event === "Progress") {
        got += ev.data.chunkLength;
        updater.progress = total ? got / total : 0;
      }
    });
    await relaunch();
  } catch (e) {
    updater.error = String(e);
    updater.downloading = false;
  }
}

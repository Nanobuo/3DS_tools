<script lang="ts">
  import { open } from "@tauri-apps/plugin-dialog";
  import { getVersion } from "@tauri-apps/api/app";
  import Modal from "./Modal.svelte";
  import { t } from "./i18n.svelte";
  import { settings, saveSettings } from "./settings.svelte";
  import { updater, checkForUpdates } from "./updater.svelte";

  let { onclose }: { onclose: () => void } = $props();
  let version = $state("");
  getVersion().then((v) => (version = v));

  $effect(() => {
    JSON.stringify(settings);
    saveSettings();
  });

  async function chooseDir() {
    const d = await open({ directory: true });
    if (typeof d === "string") settings.outDir = d;
  }
</script>

<Modal title={t("settings")} {onclose}>
  <section>
    <h3>{t("outputFolder")}</h3>
    <div class="row">
      <span class="path mono selectable">{settings.outDir || t("sameAsInput")}</span>
      <button onclick={chooseDir}>{t("choose")}</button>
      {#if settings.outDir}<button class="ghost" onclick={() => (settings.outDir = "")}>{t("reset")}</button>{/if}
    </div>
  </section>
  <section>
    <h3>{t("language")}</h3>
    <select bind:value={settings.lang}>
      <option value="auto">Auto</option>
      <option value="it">Italiano</option>
      <option value="en">English</option>
    </select>
  </section>
  <section>
    <h3>{t("updates")}</h3>
    <label class="row"><input type="checkbox" bind:checked={settings.autoUpdate} /> {t("autoUpdate")}</label>
    <div class="row">
      <button onclick={() => checkForUpdates()} disabled={updater.checking}>
        {updater.checking ? t("checking") : t("checkNow")}
      </button>
      {#if updater.upToDate}<span class="muted">{t("upToDate")}</span>{/if}
      {#if updater.update}<span>{t("updateAvailable")}: {updater.update.version}</span>{/if}
    </div>
    {#if updater.error}<p class="err selectable">{t("updateError")}: {updater.error}</p>{/if}
    <p class="muted">3DS Tools {version}</p>
  </section>
</Modal>

<style>
  section { margin-bottom: 16px; }
  h3 { font-size: 13px; margin: 8px 0; }
  .row { display: flex; align-items: center; gap: 8px; margin-top: 6px; flex-wrap: wrap; }
  .path {
    flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    background: var(--surface-2); border-radius: 8px; padding: 6px 10px;
  }
  .err { color: var(--err); }
</style>

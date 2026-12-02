<script lang="ts">
  import { onMount } from "svelte";
  import { getCurrentWebview } from "@tauri-apps/api/webview";
  import { open } from "@tauri-apps/plugin-dialog";
  import { revealItemInDir } from "@tauri-apps/plugin-opener";
  import { api, displayTitle, formatLabel, formatSize, type KeyStatus } from "./lib/api";
  import { lang, t, type Key } from "./lib/i18n.svelte";
  import { settings, saveSettings, type TargetKind } from "./lib/settings.svelte";
  import { queue, addPaths, remove, clearAll, clearFinished, initEvents, start, stop, reinspect, isNoop, type Item } from "./lib/queue.svelte";
  import { updater, checkForUpdates, installUpdate } from "./lib/updater.svelte";
  import DetailPanel from "./lib/DetailPanel.svelte";
  import KeysDialog from "./lib/KeysDialog.svelte";
  import SettingsDialog from "./lib/SettingsDialog.svelte";

  let keys = $state<KeyStatus | null>(null);
  let showKeys = $state(false);
  let showSettings = $state(false);
  let dragging = $state(false);
  let error = $state<string | null>(null);

  const keyLevel = $derived(!keys || !keys.ncch ? "missing" : keys.ncch70 && keys.ncch93 && keys.ncch96 && keys.cia ? "ok" : "partial");
  const selected = $derived(queue.items.find((i) => i.id === queue.selected) ?? null);
  const runnable = $derived(queue.items.some((i) => i.info && ["idle", "error", "cancelled"].includes(i.status) && !isNoop(i)));

  const statusKey: Record<Item["status"], Key> = {
    analyzing: "analyzing", idle: "idle", queued: "queued", running: "running", done: "done", error: "error", cancelled: "cancelled",
  };

  onMount(() => {
    initEvents();
    api.keyStatus().then((k) => (keys = k));
    api.initialPaths().then((p) => { if (p.length) add(p); });
    if (settings.autoUpdate) checkForUpdates(true);
    const un = getCurrentWebview().onDragDropEvent((e) => {
      if (e.payload.type === "enter" || e.payload.type === "over") dragging = true;
      else if (e.payload.type === "leave") dragging = false;
      else if (e.payload.type === "drop") {
        dragging = false;
        add(e.payload.paths);
      }
    });
    return () => { un.then((f) => f()); };
  });

  // Re-analyze when keys change: new keys may unlock titles/icons.
  let lastKeys = "";
  $effect(() => {
    const k = JSON.stringify(keys);
    if (lastKeys && k !== lastKeys) reinspect();
    lastKeys = k;
  });

  async function add(paths: string[]) {
    error = null;
    try { await addPaths(paths); } catch (e) { error = String(e); }
  }

  async function pickFiles() {
    const f = await open({ multiple: true, filters: [{ name: "3DS", extensions: ["3ds", "cci", "cia", "cxi", "cfa", "zcci", "zcia", "zcxi"] }] });
    if (f?.length) add(f);
  }

  async function pickFolder() {
    const d = await open({ directory: true });
    if (typeof d === "string") add([d]);
  }

  function applyAll() {
    for (const i of queue.items) {
      if (i.status !== "running" && i.status !== "queued") {
        i.target = settings.target;
        i.decrypt = settings.decrypt;
        i.compress = settings.compress;
        if (i.status === "done") i.status = "idle";
      }
    }
    saveSettings();
  }

  function rowChanged(i: Item) {
    if (i.status === "done" || i.status === "cancelled") i.status = "idle";
  }

  const targets: { v: TargetKind; k: Key }[] = [
    { v: "cia", k: "toCia" },
    { v: "cci", k: "toCci" },
    { v: "same", k: "toSame" },
  ];
</script>

<div class="app">
  <header>
    <div class="brand">
      <div class="logo" aria-hidden="true"><span></span><span></span></div>
      <div>
        <strong>3DS Tools</strong>
        <div class="muted small">{t("appTagline")}</div>
      </div>
    </div>
    <div class="spacer"></div>
    <button class="keys {keyLevel}" onclick={() => (showKeys = true)}>
      <span class="led"></span>
      {keyLevel === "ok" ? t("keysOk") : keyLevel === "partial" ? t("keysPartial") : t("keysMissing")}
    </button>
    <button class="ghost" onclick={() => (showSettings = true)} title={t("settings")} aria-label={t("settings")}>⚙</button>
  </header>

  {#if updater.update && !updater.dismissed}
    <div class="banner">
      <span>{t("updateAvailable")}: <strong>{updater.update.version}</strong></span>
      <div class="spacer"></div>
      {#if updater.downloading}
        <span>{t("downloading")} {Math.round(updater.progress * 100)}%</span>
      {:else}
        <button class="ghost" onclick={() => (updater.dismissed = true)}>{t("later")}</button>
        <button class="primary" onclick={installUpdate}>{t("updateNow")}</button>
      {/if}
    </div>
  {/if}

  <main>
    <section class="list" class:dragging>
      {#if queue.items.length === 0}
        <div class="drop">
          <div class="dropicon">⇣</div>
          <h1>{t("dropTitle")}</h1>
          <p class="muted">{t("dropHint")}</p>
          <div class="row">
            <button class="primary" onclick={pickFiles}>{t("addFiles")}</button>
            <button onclick={pickFolder}>{t("addFolder")}</button>
          </div>
          {#if keyLevel === "missing"}
            <button class="hint" onclick={() => (showKeys = true)}>🔑 {t("keysIntro")}</button>
          {/if}
        </div>
      {:else}
        <div class="rows">
          {#each queue.items as it (it.id)}
            <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
            <div class="item" class:sel={queue.selected === it.id} onclick={() => (queue.selected = it.id)}>
              {#if it.info?.smdh?.icon}
                <img src={it.info.smdh.icon} alt="" width="40" height="40" />
              {:else}
                <div class="noicon">{it.info ? formatLabel(it.info) : "…"}</div>
              {/if}
              <div class="name">
                <div class="title">{displayTitle(it.info, lang()) || it.name}</div>
                <div class="muted small mono">
                  {#if it.info}{it.info.title_id} · {formatSize(it.info.size)}{:else}{it.name}{/if}
                </div>
              </div>
              <span class="badge" class:z={it.info?.compressed}>{formatLabel(it.info)}</span>
              <span class="lock" title={it.info?.encrypted ? t("encrypted") : t("decrypted")}>
                {it.info ? (it.info.encrypted ? "🔒" : "🔓") : ""}
              </span>
              <span class="arrow">→</span>
              <!-- svelte-ignore a11y_no_static_element_interactions -->
              <div class="opts" onclick={(e) => e.stopPropagation()}>
                <select bind:value={it.target} onchange={() => rowChanged(it)} disabled={!it.info || it.status === "running" || it.status === "queued"}>
                  {#each targets as o}<option value={o.v}>{t(o.k)}</option>{/each}
                </select>
                <label class="small"><input type="checkbox" bind:checked={it.decrypt} onchange={() => rowChanged(it)} disabled={!it.info || it.status === "running" || it.status === "queued"} /> {t("decrypt")}</label>
                <label class="small" title={t("compressHint")}><input type="checkbox" bind:checked={it.compress} onchange={() => rowChanged(it)} disabled={!it.info || it.status === "running" || it.status === "queued"} /> {t("compress")}</label>
              </div>
              <div class="status">
                {#if it.status === "running"}
                  <div class="bar"><div style="width: {it.progress * 100}%"></div></div>
                  <span class="small">{Math.round(it.progress * 100)}%</span>
                {:else if it.info && isNoop(it) && it.status === "idle"}
                  <span class="small muted" title={t("invalidCombo")}>—</span>
                {:else}
                  <span class="pill {it.status}" title={it.message ?? ""}>{t(statusKey[it.status])}</span>
                {/if}
              </div>
              <!-- svelte-ignore a11y_no_static_element_interactions -->
              <div class="actions" onclick={(e) => e.stopPropagation()}>
                {#if it.output}
                  <button class="ghost" title={t("showInFolder")} aria-label={t("showInFolder")} onclick={() => revealItemInDir(it.output!)}>📂</button>
                {/if}
                <button class="ghost" title={t("remove")} aria-label={t("remove")} disabled={it.status === "running"} onclick={() => remove(it.id)}>✕</button>
              </div>
            </div>
          {/each}
        </div>
      {/if}
      {#if dragging}<div class="dropover">{t("dropTitle")}</div>{/if}
    </section>
    {#if queue.items.length}<DetailPanel item={selected} />{/if}
  </main>

  <footer>
    <button onclick={pickFiles}>＋ {t("addFiles")}</button>
    <button onclick={pickFolder}>{t("addFolder")}</button>
    {#if queue.items.length}
      <button class="ghost small" onclick={clearFinished}>{t("clearDone")}</button>
      <button class="ghost small" onclick={clearAll} disabled={queue.running}>{t("clearAll")}</button>
    {/if}
    <div class="spacer"></div>
    {#if error}<span class="err small selectable">{error}</span>{/if}
    <select bind:value={settings.target} onchange={saveSettings}>
      {#each targets as o}<option value={o.v}>{t(o.k)}</option>{/each}
    </select>
    <label><input type="checkbox" bind:checked={settings.decrypt} onchange={saveSettings} /> {t("decrypt")}</label>
    <label title={t("compressHint")}><input type="checkbox" bind:checked={settings.compress} onchange={saveSettings} /> {t("compress")}</label>
    <button onclick={applyAll} disabled={!queue.items.length}>{t("applyAll")}</button>
    {#if queue.running}
      <button class="primary stop" onclick={stop}>■ {t("stop")}</button>
    {:else}
      <button class="primary" onclick={start} disabled={!runnable}>▶ {t("start")}</button>
    {/if}
  </footer>
</div>

{#if showKeys}<KeysDialog bind:status={keys} onclose={() => (showKeys = false)} />{/if}
{#if showSettings}<SettingsDialog onclose={() => (showSettings = false)} />{/if}

<style>
  .app { display: flex; flex-direction: column; height: 100%; }
  header, footer {
    display: flex; align-items: center; gap: 10px; padding: 10px 16px;
    background: var(--surface); border-bottom: 1px solid var(--border);
  }
  footer { border-top: 1px solid var(--border); border-bottom: none; flex-wrap: wrap; }
  .spacer { flex: 1; }
  .small { font-size: 12px; }
  .brand { display: flex; align-items: center; gap: 10px; }
  .logo {
    width: 34px; height: 34px; border-radius: 9px; background: linear-gradient(160deg, #22c5a8, #5b4ce0);
    display: grid; justify-items: center; align-content: center; gap: 3px;
  }
  .logo span { display: block; width: 20px; height: 9px; border-radius: 2px; background: #fff; }
  .logo span + span { width: 15px; opacity: 0.8; }
  .keys { display: flex; align-items: center; gap: 8px; }
  .led { width: 9px; height: 9px; border-radius: 50%; background: var(--err); }
  .keys.ok .led { background: var(--ok); }
  .keys.partial .led { background: var(--warn); }
  .banner {
    display: flex; align-items: center; gap: 10px; padding: 8px 16px;
    background: var(--accent-soft); border-bottom: 1px solid var(--border);
  }
  main { flex: 1; display: flex; min-height: 0; }
  .list { flex: 1; position: relative; overflow: auto; min-width: 0; }
  .drop {
    height: 100%; display: flex; flex-direction: column; align-items: center; justify-content: center;
    gap: 6px; margin: 0 24px; text-align: center;
  }
  .dropicon {
    width: 76px; height: 76px; border-radius: 22px; border: 2px dashed var(--border);
    display: grid; place-items: center; font-size: 34px; color: var(--accent); margin-bottom: 8px;
  }
  .drop h1 { font-size: 22px; margin: 0; }
  .drop .row { display: flex; gap: 8px; margin-top: 14px; }
  .hint {
    margin-top: 28px; max-width: 460px; text-align: left; background: var(--warn-soft);
    border-color: transparent; color: var(--text); font-size: 12px;
  }
  .dropover {
    position: absolute; inset: 10px; border: 2px dashed var(--accent); border-radius: 14px;
    background: color-mix(in srgb, var(--accent-soft) 85%, transparent);
    display: grid; place-items: center; font-size: 20px; font-weight: 600; color: var(--accent); pointer-events: none;
  }
  .rows { padding: 8px; display: grid; gap: 4px; }
  .item {
    display: grid; grid-template-columns: 40px minmax(120px, 1fr) auto 22px 14px auto 110px auto;
    align-items: center; gap: 10px; padding: 8px 10px; border-radius: var(--radius); cursor: default;
    border: 1px solid transparent;
  }
  .item:hover { background: var(--surface); }
  .item.sel { background: var(--surface); border-color: var(--accent); }
  .item img, .noicon { width: 40px; height: 40px; border-radius: 9px; }
  .noicon { display: grid; place-items: center; background: var(--surface-2); color: var(--muted); font-size: 10px; font-weight: 700; }
  .name { min-width: 0; }
  .title { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .name .muted { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .badge.z { background: var(--accent-soft); color: var(--accent); }
  .badge { font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 6px; background: var(--surface-2); }
  .arrow { color: var(--muted); }
  .opts { display: flex; align-items: center; gap: 8px; }
  .opts label { display: flex; align-items: center; gap: 4px; white-space: nowrap; }
  .status { display: flex; align-items: center; gap: 6px; justify-content: flex-end; }
  .bar { flex: 1; height: 6px; border-radius: 3px; background: var(--surface-2); overflow: hidden; }
  .bar div { height: 100%; background: var(--accent); transition: width 0.15s; }
  .pill { font-size: 11px; padding: 2px 9px; border-radius: 99px; background: var(--surface-2); color: var(--muted); white-space: nowrap; }
  .pill.done { background: var(--ok-soft); color: var(--ok); }
  .pill.error { background: var(--err-soft); color: var(--err); }
  .pill.queued, .pill.analyzing { background: var(--accent-soft); color: var(--accent); }
  .actions { display: flex; }
  .actions button { padding: 4px 7px; }
  footer label { display: flex; align-items: center; gap: 4px; }
  .stop { background: var(--err); border-color: var(--err); }
  .err { color: var(--err); max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>

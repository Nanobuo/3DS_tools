<script lang="ts">
  import { open } from "@tauri-apps/plugin-dialog";
  import { openPath } from "@tauri-apps/plugin-opener";
  import Modal from "./Modal.svelte";
  import { api, type KeyStatus } from "./api";
  import { t } from "./i18n.svelte";

  let { status = $bindable(), onclose }: { status: KeyStatus | null; onclose: () => void } = $props();
  let error = $state<string | null>(null);

  const rows = $derived(
    status
      ? [
          { ok: status.ncch, label: t("keyNcch") },
          { ok: status.ncch70, label: t("key70") },
          { ok: status.ncch93, label: t("key93") },
          { ok: status.ncch96, label: t("key96") },
          { ok: status.cia, label: t("keyCia") },
          { ok: status.seeds > 0, label: `${t("seeds")}: ${status.seeds}` },
        ]
      : [],
  );

  async function importFiles() {
    error = null;
    const files = await open({ multiple: true, filters: [{ name: t("keyFiles"), extensions: ["bin", "txt"] }] });
    if (!files?.length) return;
    try {
      status = await api.importKeys(files);
    } catch (e) {
      error = String(e);
    }
  }
</script>

<Modal title={t("keys")} {onclose}>
  <p class="muted intro">{t("keysIntro")}</p>
  <ul>
    {#each rows as r}
      <li><span class="dot" class:ok={r.ok}>{r.ok ? "✔" : "✘"}</span>{r.label}</li>
    {/each}
  </ul>
  {#if error}<p class="err selectable">{error}</p>{/if}
  <div class="actions">
    <button class="primary" onclick={importFiles}>{t("importKeys")}</button>
    <button onclick={async () => openPath(await api.keysFolder())}>{t("openKeysFolder")}</button>
    <button onclick={async () => (status = await api.reloadKeys())}>{t("reload")}</button>
  </div>
  {#if status?.sources.length}
    <h3>{t("loadedFrom")}</h3>
    {#each status.sources as s}<div class="mono muted selectable">{s}</div>{/each}
  {/if}
</Modal>

<style>
  .intro { margin-top: 4px; }
  ul { list-style: none; padding: 0; margin: 12px 0; display: grid; gap: 6px; }
  li { display: flex; align-items: center; gap: 10px; }
  .dot {
    width: 22px; height: 22px; border-radius: 50%; display: grid; place-items: center; font-size: 12px;
    background: var(--err-soft); color: var(--err);
  }
  .dot.ok { background: var(--ok-soft); color: var(--ok); }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 16px; }
  h3 { font-size: 13px; margin: 18px 0 6px; }
  .err { color: var(--err); }
</style>

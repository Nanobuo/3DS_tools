<script lang="ts">
  import { displayTitle, formatLabel, formatSize, publisher } from "./api";
  import { lang, t, type Key } from "./i18n.svelte";
  import type { Item } from "./queue.svelte";

  let { item }: { item: Item | null } = $props();
  const info = $derived(item?.info ?? null);

  const typeKey: Record<string, Key> = { game: "typeGame", update: "typeUpdate", dlc: "typeDlc", demo: "typeDemo" };
</script>

<aside>
  {#if !item}
    <p class="muted empty">{t("noSelection")}</p>
  {:else}
    <div class="hero">
      {#if info?.smdh?.icon}
        <img src={info.smdh.icon} alt="" width="96" height="96" />
      {:else}
        <div class="noicon">{formatLabel(info)}</div>
      {/if}
      <h2 class="selectable">{displayTitle(info, lang()) || item.name}</h2>
      {#if publisher(info, lang())}<p class="muted">{publisher(info, lang())}</p>{/if}
    </div>

    {#if info}
      <dl class="selectable">
        <dt>{t("titleId")}</dt><dd class="mono">{info.title_id}</dd>
        {#if info.product_code}<dt>{t("productCode")}</dt><dd class="mono">{info.product_code}</dd>{/if}
        <dt>{t("type")}</dt><dd>{t(typeKey[info.title_type] ?? "typeOther")}</dd>
        {#if info.version !== null}<dt>{t("version")}</dt><dd>v{info.version}</dd>{/if}
        {#if info.smdh?.regions.length}<dt>{t("region")}</dt><dd>{info.smdh.regions.join(", ")}</dd>{/if}
        <dt>{t("format")}</dt><dd>{formatLabel(info)} · {formatSize(info.size)}</dd>
        {#if info.compressed}<dt>{t("compressed")}</dt><dd>{formatSize(info.uncompressed_size)} → {Math.round((100 * info.size) / info.uncompressed_size)}%</dd>{/if}
      </dl>

      <h3>{t("contents")}</h3>
      <table>
        <tbody>
          {#each info.contents as c}
            <tr>
              <td class="mono">#{c.index}</td>
              <td>{c.kind}</td>
              <td class="muted">{formatSize(c.size)}</td>
              <td>
                <span class="tag" class:plain={c.crypto === "none" && !c.cia_encrypted}>
                  {c.crypto === "none" ? t("decrypted") : c.crypto}{c.seed ? " + seed" : ""}{c.cia_encrypted ? " + CIA" : ""}
                </span>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>

      {#if info.missing.length}
        <div class="problems">
          <strong>{t("problems")}</strong>
          {#each info.missing as m}<div class="selectable">{m}</div>{/each}
        </div>
      {/if}
    {/if}

    {#if item.message}<div class="problems selectable">{item.message}</div>{/if}
    {#if item.output}<p class="mono muted selectable out">→ {item.output}</p>{/if}
    <p class="mono muted selectable path">{item.path}</p>
  {/if}
</aside>

<style>
  aside {
    width: 320px; flex-shrink: 0; border-left: 1px solid var(--border); background: var(--surface);
    overflow: auto; padding: 20px;
  }
  .empty { text-align: center; margin-top: 40%; }
  .hero { text-align: center; margin-bottom: 16px; }
  .hero img, .noicon {
    width: 96px; height: 96px; border-radius: 18px; image-rendering: auto; box-shadow: var(--shadow);
  }
  .noicon { display: inline-grid; place-items: center; background: var(--surface-2); color: var(--muted); font-weight: 700; }
  h2 { font-size: 17px; margin: 12px 0 2px; }
  .hero p { margin: 0; }
  dl { display: grid; grid-template-columns: auto 1fr; gap: 6px 12px; margin: 0; }
  dt { color: var(--muted); }
  dd { margin: 0; text-align: right; }
  h3 { font-size: 13px; margin: 20px 0 6px; }
  table { width: 100%; border-collapse: collapse; }
  td { padding: 5px 4px; border-top: 1px solid var(--border); }
  td:last-child { text-align: right; }
  .tag { font-size: 11px; padding: 2px 7px; border-radius: 99px; background: var(--warn-soft); color: var(--warn); white-space: nowrap; }
  .tag.plain { background: var(--ok-soft); color: var(--ok); }
  .problems { margin-top: 16px; padding: 10px 12px; border-radius: 8px; background: var(--err-soft); color: var(--err); display: grid; gap: 4px; }
  .path, .out { word-break: break-all; margin-top: 16px; }
</style>

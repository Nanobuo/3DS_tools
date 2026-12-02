<script lang="ts">
  import type { Snippet } from "svelte";
  import { t } from "./i18n.svelte";
  let { title, onclose, children }: { title: string; onclose: () => void; children: Snippet } = $props();
</script>

<svelte:window onkeydown={(e) => e.key === "Escape" && onclose()} />
<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
<div class="backdrop" onclick={(e) => e.target === e.currentTarget && onclose()}>
  <div class="modal" role="dialog" aria-modal="true" aria-label={title}>
    <header>
      <h2>{title}</h2>
      <button class="ghost" onclick={onclose} aria-label={t("close")}>✕</button>
    </header>
    <div class="body">{@render children()}</div>
  </div>
</div>

<style>
  .backdrop {
    position: fixed; inset: 0; background: rgba(10, 12, 18, 0.45);
    display: grid; place-items: center; z-index: 50; padding: 24px;
  }
  .modal {
    background: var(--surface); border: 1px solid var(--border); border-radius: 14px;
    box-shadow: var(--shadow); width: min(560px, 100%); max-height: 100%; overflow: auto;
  }
  header { display: flex; align-items: center; justify-content: space-between; padding: 16px 18px 4px; }
  h2 { margin: 0; font-size: 17px; }
  .body { padding: 8px 18px 18px; }
</style>

import { invoke } from "@tauri-apps/api/core";
import type { TargetKind } from "./settings.svelte";

export type Format = "cci" | "cia" | "cxi" | "cfa";

export interface AppTitle { lang: string; short: string; long: string; publisher: string }
export interface Smdh { titles: AppTitle[]; regions: string[]; icon: string | null }
export interface ContentInfo { index: number; kind: string; size: number; crypto: string; seed: boolean; cia_encrypted: boolean }
export interface GameInfo {
  path: string; format: Format; size: number; compressed: boolean; uncompressed_size: number; title_id: string; title_type: string; product_code: string;
  version: number | null; smdh: Smdh | null; encrypted: boolean; contents: ContentInfo[]; missing: string[];
}
export interface Entry { path: string; info: GameInfo | null; error: string | null }
export interface KeyStatus { ncch: boolean; ncch70: boolean; ncch93: boolean; ncch96: boolean; cia: boolean; seeds: number; sources: string[] }
export interface JobProgress { id: number; done: number; total: number }
export interface JobDone { id: number; output: string | null; error: string | null; cancelled: boolean }

export const api = {
  inspect: (paths: string[]) => invoke<Entry[]>("inspect_paths", { paths }),
  keyStatus: () => invoke<KeyStatus>("key_status"),
  keysFolder: () => invoke<string>("keys_folder"),
  reloadKeys: () => invoke<KeyStatus>("reload_keys"),
  importKeys: (paths: string[]) => invoke<KeyStatus>("import_keys", { paths }),
  defaultOutput: (path: string, format: Format, target: TargetKind, decrypt: boolean, compress: boolean, outDir: string) =>
    invoke<string>("default_output", { path, format, target, decrypt, compress, outDir }),
  startJob: (id: number, input: string, output: string, target: TargetKind, decrypt: boolean, compress: boolean) =>
    invoke<void>("start_job", { id, input, output, target, decrypt, compress }),
  cancelJob: (id: number) => invoke<void>("cancel_job", { id }),
  initialPaths: () => invoke<string[]>("initial_paths"),
};

export function formatLabel(info: GameInfo | null): string {
  if (!info) return "?";
  return (info.compressed ? "Z" : "") + info.format.toUpperCase();
}

export function formatSize(n: number): string {
  const u = ["B", "KB", "MB", "GB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}

export function displayTitle(info: GameInfo | null, lang: string): string {
  const titles = info?.smdh?.titles ?? [];
  const pick = titles.find((t) => t.lang === lang) ?? titles.find((t) => t.lang === "en") ?? titles[0];
  return pick?.short ?? "";
}

export function publisher(info: GameInfo | null, lang: string): string {
  const titles = info?.smdh?.titles ?? [];
  const pick = titles.find((t) => t.lang === lang) ?? titles.find((t) => t.lang === "en") ?? titles[0];
  return pick?.publisher ?? "";
}

import { listen } from "@tauri-apps/api/event";
import { api, type GameInfo, type JobDone, type JobProgress } from "./api";
import { settings, type TargetKind } from "./settings.svelte";

export type Status = "analyzing" | "idle" | "queued" | "running" | "done" | "error" | "cancelled";

export interface Item {
  id: number;
  path: string;
  name: string;
  info: GameInfo | null;
  target: TargetKind;
  decrypt: boolean;
  compress: boolean;
  status: Status;
  progress: number;
  output: string | null;
  message: string | null;
}

let nextId = 1;

export const queue = $state({ items: [] as Item[], selected: null as number | null, running: false });

function basename(p: string) {
  return p.split(/[\\/]/).pop() ?? p;
}

export function isNoop(it: Item) {
  const sameFormat = it.target === "same" || it.target === it.info?.format;
  return !it.decrypt && sameFormat && it.compress === !!it.info?.compressed;
}

export async function addPaths(paths: string[]) {
  if (!paths.length) return;
  const placeholder: Item = {
    id: nextId++, path: paths[0], name: basename(paths[0]), info: null,
    target: settings.target, decrypt: settings.decrypt, compress: settings.compress, status: "analyzing", progress: 0, output: null, message: null,
  };
  queue.items.push(placeholder);
  try {
    const entries = await api.inspect(paths);
    const known = new Set(queue.items.map((i) => i.path));
    const fresh: Item[] = entries
      .filter((e) => !known.has(e.path) || e.path === placeholder.path)
      .map((e) => ({
        id: nextId++, path: e.path, name: basename(e.path), info: e.info,
        target: settings.target, decrypt: settings.decrypt, compress: settings.compress,
        status: e.info ? "idle" : "error", progress: 0, output: null, message: e.error,
      }));
    const idx = queue.items.findIndex((i) => i.id === placeholder.id);
    queue.items.splice(idx, 1, ...fresh);
    if (queue.selected === null && fresh.length) queue.selected = fresh[0].id;
  } catch (e) {
    const idx = queue.items.findIndex((i) => i.id === placeholder.id);
    queue.items.splice(idx, 1);
    throw e;
  }
}

export async function reinspect() {
  const items = queue.items.filter((i) => i.status === "idle" || i.status === "error");
  if (!items.length) return;
  const entries = await api.inspect(items.map((i) => i.path));
  for (const e of entries) {
    const it = queue.items.find((i) => i.path === e.path);
    if (it && (it.status === "idle" || it.status === "error")) {
      it.info = e.info;
      it.status = e.info ? "idle" : "error";
      it.message = e.error;
    }
  }
}

export function remove(id: number) {
  const it = queue.items.find((i) => i.id === id);
  if (!it || it.status === "running") return;
  queue.items = queue.items.filter((i) => i.id !== id);
  if (queue.selected === id) queue.selected = queue.items[0]?.id ?? null;
}

export function clearFinished() {
  queue.items = queue.items.filter((i) => !["done", "cancelled"].includes(i.status));
}

export function clearAll() {
  queue.items = queue.items.filter((i) => i.status === "running");
  queue.selected = null;
}

let waiters = new Map<number, (d: JobDone) => void>();

export async function initEvents() {
  await listen<JobProgress>("job-progress", ({ payload }) => {
    const it = queue.items.find((i) => i.id === payload.id);
    if (it) it.progress = payload.total ? payload.done / payload.total : 0;
  });
  await listen<JobDone>("job-done", ({ payload }) => {
    waiters.get(payload.id)?.(payload);
    waiters.delete(payload.id);
  });
}

let current: number | null = null;

export async function start() {
  for (const it of queue.items) {
    if (["idle", "cancelled"].includes(it.status) && it.info && !isNoop(it)) {
      it.status = "queued";
      it.message = null;
    } else if (it.status === "error" && it.info) {
      it.status = "queued";
      it.message = null;
    }
  }
  if (queue.running) return;
  queue.running = true;
  try {
    for (;;) {
      if (!queue.running) break;
      const it = queue.items.find((i) => i.status === "queued");
      if (!it || !it.info) break;
      it.status = "running";
      it.progress = 0;
      current = it.id;
      try {
        const out = await api.defaultOutput(it.path, it.info.format, it.target, it.decrypt, it.compress, settings.outDir);
        const done = new Promise<JobDone>((r) => waiters.set(it.id, r));
        await api.startJob(it.id, it.path, out, it.target, it.decrypt, it.compress);
        const res = await done;
        if (res.cancelled) it.status = "cancelled";
        else if (res.error) { it.status = "error"; it.message = res.error; }
        else { it.status = "done"; it.output = res.output; it.progress = 1; }
      } catch (e) {
        it.status = "error";
        it.message = String(e);
      }
      current = null;
    }
  } finally {
    queue.running = false;
    for (const i of queue.items) if (i.status === "queued") i.status = "idle";
  }
}

export async function stop() {
  queue.running = false;
  for (const i of queue.items) if (i.status === "queued") i.status = "idle";
  if (current !== null) await api.cancelJob(current);
}

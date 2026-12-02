export type TargetKind = "cia" | "cci" | "same";

interface Settings {
  lang: "auto" | "it" | "en";
  outDir: string;
  target: TargetKind;
  decrypt: boolean;
  compress: boolean;
  autoUpdate: boolean;
}

const defaults: Settings = { lang: "auto", outDir: "", target: "cia", decrypt: true, compress: false, autoUpdate: true };

function load(): Settings {
  try {
    return { ...defaults, ...JSON.parse(localStorage.getItem("settings") ?? "{}") };
  } catch {
    return { ...defaults };
  }
}

export const settings = $state<Settings>(load());

export function saveSettings() {
  try {
    localStorage.setItem("settings", JSON.stringify(settings));
  } catch {
    /* storage unavailable */
  }
}

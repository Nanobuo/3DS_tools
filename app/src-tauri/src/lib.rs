use ctr_core::convert::output_name;
use ctr_core::{convert, inspect, ConvertOptions, GameInfo, KeyStatus, KeyStore, Progress, Target};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, State};

const EXTENSIONS: [&str; 8] = ["3ds", "cci", "cia", "cxi", "cfa", "zcci", "zcia", "zcxi"];

#[derive(Default)]
struct AppState {
    keys: Mutex<KeyStore>,
    jobs: Mutex<HashMap<u32, Arc<AtomicBool>>>,
}

#[derive(Serialize)]
struct Entry {
    path: String,
    info: Option<GameInfo>,
    error: Option<String>,
}

#[derive(Clone, Serialize)]
struct JobProgress {
    id: u32,
    done: u64,
    total: u64,
}

#[derive(Clone, Serialize)]
struct JobDone {
    id: u32,
    output: Option<String>,
    error: Option<String>,
    cancelled: bool,
}

fn keys_dir(app: &AppHandle) -> PathBuf {
    app.path().app_config_dir().unwrap_or_else(|_| PathBuf::from(".")).join("keys")
}

fn collect(path: &Path, out: &mut Vec<PathBuf>, depth: u32) {
    if path.is_dir() {
        if depth > 8 { return; }
        if let Ok(rd) = std::fs::read_dir(path) {
            let mut items: Vec<_> = rd.flatten().map(|e| e.path()).collect();
            items.sort();
            for p in items { collect(&p, out, depth + 1); }
        }
    } else if path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
        || depth == 0
    {
        out.push(path.to_path_buf());
    }
}

/// Analyze files (directories are scanned for 3DS titles).
#[tauri::command]
async fn inspect_paths(state: State<'_, AppState>, paths: Vec<String>) -> Result<Vec<Entry>, String> {
    let ks = state.keys.lock().unwrap().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut files = Vec::new();
        for p in paths { collect(Path::new(&p), &mut files, 0); }
        files
            .into_iter()
            .map(|p| {
                let path = p.display().to_string();
                match inspect(&p, &ks) {
                    Ok(i) => Entry { path, info: Some(i), error: None },
                    Err(e) => Entry { path, info: None, error: Some(e.to_string()) },
                }
            })
            .collect()
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn key_status(state: State<'_, AppState>) -> KeyStatus {
    state.keys.lock().unwrap().status()
}

#[tauri::command]
fn keys_folder(app: AppHandle) -> String {
    let d = keys_dir(&app);
    let _ = std::fs::create_dir_all(&d);
    d.display().to_string()
}

fn reload(app: &AppHandle, state: &AppState) -> KeyStatus {
    let ks = KeyStore::discover(Some(&keys_dir(app)));
    let st = ks.status();
    *state.keys.lock().unwrap() = ks;
    st
}

#[tauri::command]
fn reload_keys(app: AppHandle, state: State<'_, AppState>) -> KeyStatus {
    reload(&app, &state)
}

/// Validate key files and copy them into the app's key folder under their canonical names.
#[tauri::command]
fn import_keys(app: AppHandle, state: State<'_, AppState>, paths: Vec<String>) -> Result<KeyStatus, String> {
    let dir = keys_dir(&app);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    for p in paths {
        let p = PathBuf::from(p);
        let mut probe = KeyStore::new();
        probe.load_file(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let len = std::fs::metadata(&p).map_err(|e| e.to_string())?.len();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
        let target = if name.contains("seeddb") {
            "seeddb.bin"
        } else if len == 0x10000 {
            "boot9.bin"
        } else if len == 0x8000 {
            "boot9_prot.bin"
        } else {
            "aes_keys.txt"
        };
        std::fs::copy(&p, dir.join(target)).map_err(|e| e.to_string())?;
    }
    Ok(reload(&app, &state))
}

#[tauri::command]
fn default_output(path: String, format: ctr_core::Format, target: Target, decrypt: bool, compress: bool, out_dir: Option<String>) -> String {
    let mut out = output_name(Path::new(&path), format, ConvertOptions { target, decrypt, compress });
    if let Some(d) = out_dir.filter(|d| !d.is_empty()) {
        out = Path::new(&d).join(out.file_name().unwrap());
    }
    out.display().to_string()
}

/// Start a conversion in the background. Progress is reported with `job-progress` and
/// completion with `job-done` events.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn start_job(app: AppHandle, state: State<'_, AppState>, id: u32, input: String, output: String, target: Target, decrypt: bool, compress: bool) {
    let cancel = Arc::new(AtomicBool::new(false));
    state.jobs.lock().unwrap().insert(id, cancel.clone());
    let ks = state.keys.lock().unwrap().clone();
    std::thread::spawn(move || {
        let mut last = Instant::now() - Duration::from_secs(1);
        let mut cb = |done: u64, total: u64| {
            if last.elapsed() >= Duration::from_millis(100) || done >= total {
                last = Instant::now();
                let _ = app.emit("job-progress", JobProgress { id, done, total });
            }
            !cancel.load(Ordering::Relaxed)
        };
        let res = convert(Path::new(&input), Path::new(&output), ConvertOptions { target, decrypt, compress }, &ks, &mut Progress::new(&mut cb));
        app.state::<AppState>().jobs.lock().unwrap().remove(&id);
        let done = match res {
            Ok(()) => JobDone { id, output: Some(output), error: None, cancelled: false },
            Err(ctr_core::Error::Cancelled) => JobDone { id, output: None, error: None, cancelled: true },
            Err(e) => JobDone { id, output: None, error: Some(e.to_string()), cancelled: false },
        };
        let _ = app.emit("job-done", done);
    });
}

/// Paths passed on the command line ("Open with…").
#[tauri::command]
fn initial_paths() -> Vec<String> {
    std::env::args().skip(1).filter(|a| Path::new(a).exists()).collect()
}

#[tauri::command]
fn cancel_job(state: State<'_, AppState>, id: u32) {
    if let Some(c) = state.jobs.lock().unwrap().get(&id) {
        c.store(true, Ordering::Relaxed);
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let mut builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_process::init());
    #[cfg(desktop)]
    {
        builder = builder.plugin(tauri_plugin_updater::Builder::new().build());
    }
    builder
        .manage(AppState::default())
        .setup(|app| {
            let handle = app.handle().clone();
            reload(&handle, &app.state::<AppState>());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            inspect_paths,
            key_status,
            keys_folder,
            reload_keys,
            import_keys,
            default_output,
            start_job,
            cancel_job,
            initial_paths
        ])
        .run(tauri::generate_context!())
        .expect("error while running the application");
}

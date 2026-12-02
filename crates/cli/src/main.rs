use anyhow::{bail, Result};
use clap::{Parser, Subcommand, ValueEnum};
use ctr_core::convert::output_name;
use ctr_core::{convert, inspect, ConvertOptions, KeyStore, Progress, Target};
use indicatif::{ProgressBar, ProgressStyle};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "3dstools", version, about = "Convert and decrypt Nintendo 3DS titles (.3ds/.cci, .cia, .cxi)")]
struct Cli {
    /// Extra key file (boot9.bin, aes_keys.txt, seeddb.bin). Can be repeated.
    #[arg(short, long, global = true)]
    keys: Vec<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum To { Cia, Cci, Same }

#[derive(Subcommand)]
enum Cmd {
    /// Show information about titles
    Info {
        files: Vec<PathBuf>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Decrypt titles, keeping their format
    Decrypt {
        files: Vec<PathBuf>,
        /// Output directory (default: next to the input)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Convert titles to another format
    Convert {
        files: Vec<PathBuf>,
        #[arg(short, long, value_enum)]
        to: To,
        /// Also remove encryption
        #[arg(short, long)]
        decrypt: bool,
        /// Write an Azahar compressed file (.zcci/.zcia/.zcxi)
        #[arg(short = 'z', long)]
        compress: bool,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Compress titles for Azahar (.zcci/.zcia/.zcxi)
    Compress {
        files: Vec<PathBuf>,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Decompress .zcci/.zcia/.zcxi files
    Decompress {
        files: Vec<PathBuf>,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Show which keys were found
    Keys,
}

fn load_keys(extra: &[PathBuf]) -> Result<KeyStore> {
    let mut ks = KeyStore::discover(None);
    for p in extra {
        ks.load_file(p).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
    }
    Ok(ks)
}

fn yn(b: bool) -> &'static str { if b { "✔" } else { "✘" } }

fn run_convert(files: &[PathBuf], o: ConvertOptions, outdir: Option<&Path>, ks: &KeyStore) -> Result<()> {
    if files.is_empty() { bail!("no input files"); }
    let mut failed = 0;
    for input in files {
        let info = match inspect(input, ks) {
            Ok(i) => i,
            Err(e) => { eprintln!("✘ {}: {e}", input.display()); failed += 1; continue; }
        };
        let mut out = output_name(input, info.format, o);
        if let Some(d) = outdir { out = d.join(out.file_name().unwrap()); }
        let pb = ProgressBar::new(info.uncompressed_size);
        pb.set_style(ProgressStyle::with_template("{msg} [{bar:30}] {percent:>3}% {bytes_per_sec}").unwrap().progress_chars("=> "));
        pb.set_message(input.file_name().unwrap().to_string_lossy().to_string());
        let mut cb = |done: u64, total: u64| { pb.set_length(total.max(1)); pb.set_position(done); true };
        match convert(input, &out, o, ks, &mut Progress::new(&mut cb)) {
            Ok(()) => pb.finish_with_message(format!("✔ {}", out.display())),
            Err(e) => { pb.abandon_with_message(format!("✘ {}: {e}", input.display())); failed += 1; }
        }
    }
    if failed > 0 { bail!("{failed} file(s) failed"); }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let ks = load_keys(&cli.keys)?;
    match cli.cmd {
        Cmd::Keys => {
            let s = ks.status();
            println!("{} NCCH (0x2C)\n{} 7.x (0x25)\n{} New 3DS 9.3 (0x18)\n{} New 3DS 9.6 (0x1B)\n{} CIA common key\n  seeds: {}", yn(s.ncch), yn(s.ncch70), yn(s.ncch93), yn(s.ncch96), yn(s.cia), s.seeds);
            println!("\nLoaded from:");
            for p in &s.sources { println!("  {p}"); }
            println!("\nSearched in:");
            for d in KeyStore::search_dirs(None) { println!("  {}", d.display()); }
        }
        Cmd::Info { files, json } => {
            for f in files {
                match inspect(&f, &ks) {
                    Ok(i) if json => println!("{}", serde_json::to_string_pretty(&i)?),
                    Ok(i) => {
                        let name = i.smdh.as_ref().and_then(|s| s.titles.iter().find(|t| t.lang == "en").or(s.titles.first())).map(|t| t.short.clone()).unwrap_or_default();
                        let ext = if i.compressed { i.format.compressed_extension() } else { i.format.extension() };
                        println!("{}\n  {} · {} · {} · {}{}", i.path, name, ext.to_uppercase(), i.title_id, i.product_code,
                            i.version.map(|v| format!(" · v{v}")).unwrap_or_default());
                        for c in &i.contents {
                            println!("  [{}] {} {:>10} bytes  crypto: {}{}{}", c.index, c.kind, c.size, c.crypto, if c.seed { " +seed" } else { "" }, if c.cia_encrypted { " +titlekey" } else { "" });
                        }
                        for m in &i.missing { println!("  ! {m}"); }
                    }
                    Err(e) => eprintln!("✘ {}: {e}", f.display()),
                }
            }
        }
        Cmd::Decrypt { files, output } => {
            // Keep compressed inputs compressed.
            for f in &files {
                let z = inspect(f, &ks).map(|i| i.compressed).unwrap_or(false);
                run_convert(std::slice::from_ref(f), ConvertOptions { target: Target::Same, decrypt: true, compress: z }, output.as_deref(), &ks)?;
            }
        }
        Cmd::Convert { files, to, decrypt, compress, output } => {
            let target = match to { To::Cia => Target::Cia, To::Cci => Target::Cci, To::Same => Target::Same };
            run_convert(&files, ConvertOptions { target, decrypt, compress }, output.as_deref(), &ks)?
        }
        Cmd::Compress { files, output } => run_convert(&files, ConvertOptions { target: Target::Same, decrypt: false, compress: true }, output.as_deref(), &ks)?,
        Cmd::Decompress { files, output } => run_convert(&files, ConvertOptions { target: Target::Same, decrypt: false, compress: false }, output.as_deref(), &ks)?,
    }
    Ok(())
}

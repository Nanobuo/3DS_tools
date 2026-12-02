# 3DS Tools

Convert and decrypt Nintendo 3DS titles on Windows, macOS and Linux.

- **Formats:** `.3ds`/`.cci`, `.cia`, `.cxi`/`.cfa` and Azahar's compressed `.zcci`/`.zcia`/`.zcxi`
- **Decrypt** for Azahar/Citra (original, 7.x, New 3DS and seed crypto, encrypted CIAs)
- **Convert** CCI ⇄ CIA, CXI → CIA/CCI, and compress/decompress for Azahar
- Batch queue with drag & drop, automatic updates, and a command-line version

## Download

Get the latest version from [Releases](https://github.com/Nanobuo/3DS_tools/releases).

## Keys

No keys are included. Dump them from your own console (e.g. with GodMode9) and import
`boot9.bin`, `aes_keys.txt` and `seeddb.bin` from **Keys** in the app. Files in `~/.3ds/`
and in Azahar/Citra's `sysdata` folder are found automatically.

## Command line

```bash
3dstools info game.3ds
3dstools decrypt game.cia
3dstools convert game.3ds --to cia --decrypt
3dstools compress game.cia
```

## Building

Requires Rust and Node.js 22 ([Tauri prerequisites](https://tauri.app/start/prerequisites/)).

```bash
cd app && npm install && npm run tauri dev
```

## License

MIT. Thanks to [pyctr](https://github.com/ihaveamac/pyctr) and [3dsconv](https://github.com/ihaveamac/3dsconv) for format references, and to Azahar for the Z3DS format.

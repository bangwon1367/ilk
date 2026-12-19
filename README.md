# 읽 (ilk)

A native Windows GUI (Rust, egui) that turns the EPUB, PDF and comic files you
bought in your ebook app into DRM-free copies you can read in any reader.

읽 ("ilk", Korean for *read*) is a single self-contained `.exe` — no Python, no
runtime, no installer.

## What it does

1. Finds the credentials your desktop ebook app stores locally, so there is
   nothing to copy by hand (manual entry is still available if detection fails),
   and remembers them in `%APPDATA%\ilk\settings.json` so later launches do not
   depend on the app's rotating logs.
2. Lists the books in that app's local library folder — the path is shown in the
   window — decrypting each one just far enough to show its title.
3. Decrypts the books you tick into the output folder you pick, with live
   progress, per-book errors and a cancellable run.

Supported: **EPUB**, **PDF**, and **comics** (image archives delivered as `.zip`,
where every page inside is encrypted separately).

Only books you already own and have downloaded through the official app can be
processed: 읽 reads the files that app left on your disk.

## Requirements

- Windows 10 or 11 (x64)
- The desktop ebook app installed and signed in, with the books you own downloaded

## Build

Only needed if you want to compile it yourself.

```bash
rustup target add x86_64-pc-windows-gnu      # or use the MSVC toolchain
cargo build --release
```

Outputs:

```
target\release\ilk.exe        # the GUI
target\release\ilk-cli.exe    # scriptable CLI, same pipeline
```

## Usage (GUI)

1. Start the ebook app once so it writes its local state, then close it.
2. Run `ilk.exe`. Credentials and library are detected on launch.
3. Tick the books you want, choose an output folder, press **Decrypt**.

Titles with characters Windows does not allow are sanitised, duplicate names get
` (1)`, ` (2)`, … and books stored without encryption are copied untouched.
Some books carry no usable title in their metadata; those are named after their
library id.

## Usage (CLI)

```bash
ilk-cli                       # auto-detects credentials, decrypts into cwd
ilk-cli --list                # show the library only
ilk-cli -o D:\Books           # choose the output folder
ilk-cli -d <uuid> -u <index>  # override the detected credentials
```

## How it works

For each book folder the app:

1. derives the AES-128-CBC wrapping key from the first 16 bytes of the device
   id and unwraps `<book_id>.*.dat` (IV = first 16 bytes of the file);
2. takes the 16-byte session key from character slice `[68..84]` of the
   resulting UTF-8 plaintext;
3. decrypts `<book_id>.*.epub|pdf` with that session key, unless the file already
   starts with `PK`/`%PDF` (plain files pass through);
4. reads the title from the EPUB OPF (or the PDF `/Title` / XMP metadata) to name
   the output file.

Everything happens locally; no network calls.

## Layout

```
src/core.rs          detection, AES, title extraction, file naming
src/credentials.rs   local credential discovery (JSON + tolerant fallback)
src/app.rs           egui UI
src/main.rs          GUI entry point
src/bin/ilk-cli.rs   CLI entry point
```

## Tests

```bash
cargo test
```

The suite builds a synthetic library on disk (`.dat` + AES-CBC book) and verifies
the whole pipeline, including Korean titles and wrong-device-id errors.

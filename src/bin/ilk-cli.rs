//! Scriptable companion to the GUI — same pipeline, no window.
//!
//! ```text
//! ilk-cli --device-id <uuid> --user-idx <id> [-o DIR] [--list] [--debug]
//! ```

use std::path::PathBuf;
use std::process::ExitCode;

use ilk::core::{self, BookFormat};
use ilk::credentials;

const USAGE: &str = "\
읽 (ilk) — decrypt the ebooks you purchased

USAGE:
    ilk-cli [OPTIONS]

OPTIONS:
    -d, --device-id <UUID>   Device ID from the desktop app (36 characters)
    -u, --user-idx <IDX>     User index that names the library folder
    -o, --out <DIR>          Output folder (default: current directory)
        --library <DIR>      Override the library path
        --list               Only list the books, do not decrypt
        --debug              Verbose output
    -h, --help               Show this help
    -V, --version            Show the version

Both credentials are optional when the desktop app is installed: they are
read from the app's Sentry scope file under %APPDATA%.
";

struct Args {
    device_id: Option<String>,
    user_idx: Option<String>,
    out: PathBuf,
    library: Option<PathBuf>,
    list_only: bool,
    debug: bool,
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(Some(args)) => args,
        Ok(None) => return ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match run(args) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(1),
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
    }
}

fn run(args: Args) -> Result<usize, String> {
    let auto = credentials::load();
    let device_id = args.device_id.or(auto.device_id).unwrap_or_default();
    let user_idx = args
        .user_idx
        .or(auto.user_idx)
        .ok_or("no user index: pass --user-idx or install the desktop app")?;

    core::verify_user_idx(&user_idx).map_err(|e| e.to_string())?;
    if !device_id.is_empty() {
        core::verify_credentials(&device_id, &user_idx).map_err(|e| e.to_string())?;
    }

    let library = match args.library {
        Some(path) => path,
        None => core::library_path(&user_idx).map_err(|e| e.to_string())?,
    };
    if args.debug {
        println!("library: {}", library.display());
    }

    let books = core::discover_books(&library).map_err(|e| e.to_string())?;
    let epub = books
        .iter()
        .filter(|b| b.format == BookFormat::Epub)
        .count();
    let comics = books
        .iter()
        .filter(|b| b.format == BookFormat::Comic)
        .count();
    println!(
        "found {} book(s) in {} ({} EPUB, {} PDF, {} COMIC)",
        books.len(),
        library.display(),
        epub,
        books.len() - epub - comics,
        comics
    );

    if args.list_only {
        for book in &books {
            println!(
                "  {} [{}] {}",
                book.id,
                book.format.label(),
                book.book_size()
            );
        }
        return Ok(0);
    }

    let out_dir = &args.out;
    std::fs::create_dir_all(out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
    if args.debug {
        println!("output: {}", out_dir.display());
    }

    let total = books.len();
    let mut failed = 0usize;
    for (index, book) in books.iter().enumerate() {
        print!("[{}/{}] {} ... ", index + 1, total, book.id);
        match core::decrypt_to(book, &device_id, out_dir) {
            Ok(path) => {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("output");
                println!("ok -> {name}");
            }
            Err(err) => {
                failed += 1;
                println!("failed: {err}");
            }
        }
    }

    println!(
        "\ndone: {} decrypted, {failed} failed -> {}",
        total - failed,
        out_dir.display()
    );
    Ok(failed)
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut raw = std::env::args().skip(1);
    let mut args = Args {
        device_id: None,
        user_idx: None,
        out: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        library: None,
        list_only: false,
        debug: false,
    };

    while let Some(flag) = raw.next() {
        let mut value = |name: &str| -> Result<String, String> {
            raw.next().ok_or_else(|| format!("{name} needs a value"))
        };
        match flag.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("ilk-cli {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "-d" | "--device-id" => args.device_id = Some(value("--device-id")?),
            "-u" | "--user-idx" => args.user_idx = Some(value("--user-idx")?),
            "-o" | "--out" => args.out = PathBuf::from(value("--out")?),
            "--library" => args.library = Some(PathBuf::from(value("--library")?)),
            "--list" => args.list_only = true,
            "--debug" => args.debug = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(Some(args))
}

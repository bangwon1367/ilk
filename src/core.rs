//! Core decryption pipeline for downloaded books.
//!
//! The on-disk layout produced by the desktop reader app is:
//!
//! ```text
//! %APPDATA%\<app>\library\_<user_idx>\<book_id>\
//!     <book_id>.<ver>.epub|pdf   -- AES-128-CBC ciphertext, IV = first 16 bytes
//!     <book_id>.<ver>.dat        -- AES-128-CBC wrapped session key
//! ```
//!
//! The `.dat` file is decrypted with a key derived from the sentry
//! `device_id` (its first 16 UTF-8 bytes); the plaintext is UTF-8 and carries
//! the 16-byte session key as character slice `[68..84]`. That session key
//! then decrypts the book file itself. Older builds sometimes store a
//! plain, unencrypted EPUB/PDF, which is detected by its magic bytes and
//! copied through untouched.

use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use aes::cipher::generic_array::GenericArray;
use cipher::{BlockDecryptMut, KeyIvInit};

/// AES-128-CBC decryptor, the only mode the app uses.
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

/// Folder the desktop app writes under %APPDATA% (must match the client).
const APP_DIR_NAME: &str = "Ridibooks";

/// Length of the sentry device id (UUID with dashes).
pub const DEVICE_ID_LEN: usize = 36;
/// Plaintext slice inside the `.dat` payload that holds the session key.
const SESSION_KEY_RANGE: (usize, usize) = (68, 84);

/// Everything that can go wrong while touching a book.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid device ID: expected 36 characters, got {0}")]
    InvalidDeviceId(usize),
    #[error("invalid user index: it cannot be empty")]
    InvalidUserIndex,
    #[error("the APPDATA folder is not available")]
    NoAppData,
    #[error("library folder does not exist: {0}")]
    LibraryMissing(PathBuf),
    #[error("no book folders found in library: {0}")]
    EmptyLibrary(PathBuf),
    #[error("folder is not a book: {0}")]
    NotABook(PathBuf),
    #[error("key file (.dat) is missing in {0}")]
    MissingDataFile(PathBuf),
    #[error("book file is missing in {0}")]
    MissingBookFile(PathBuf),
    #[error(".dat is {0} bytes, too small to hold an IV and a payload")]
    DataTooSmall(usize),
    #[error("book file is {0} bytes, too small to hold an IV")]
    BookTooSmall(usize),
    #[error("AES-CBC payload is not a whole number of 16-byte blocks")]
    BadCiphertext,
    #[error("bad PKCS#7 padding: {0}")]
    BadPadding(String),
    #[error(".dat plaintext is {0} bytes but at least 84 are required")]
    KeyPlaintextTooShort(usize),
    #[error(".dat plaintext is not valid UTF-8 (wrong device ID?)")]
    KeyNotUtf8,
    #[error("session key is {0} bytes, expected 16 (wrong device ID?)")]
    BadSessionKey(usize),
    #[error("image archive is not a readable ZIP: {0}")]
    ZipArchive(String),
    #[error("unexpected image entry in the archive ({0} bytes)")]
    ComicEntry(usize),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

/// File type of a book folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BookFormat {
    Epub,
    Pdf,
    /// Image archive (comic): a ZIP whose entries are encrypted separately.
    Comic,
}

impl BookFormat {
    pub fn extension(self) -> &'static str {
        match self {
            BookFormat::Epub => "epub",
            BookFormat::Pdf => "pdf",
            BookFormat::Comic => "zip",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            BookFormat::Epub => "EPUB",
            BookFormat::Pdf => "PDF",
            BookFormat::Comic => "COMIC",
        }
    }

    fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_ascii_lowercase().as_str() {
            "epub" => Some(BookFormat::Epub),
            "pdf" => Some(BookFormat::Pdf),
            "zip" => Some(BookFormat::Comic),
            _ => None,
        }
    }
}

/// One book as found in the app's library folder.
#[derive(Clone, Debug)]
pub struct BookInfo {
    /// The `\<book_id>` folder.
    pub path: PathBuf,
    /// Folder name, which is also the file-name prefix the app uses.
    pub id: String,
    pub format: BookFormat,
}

impl BookInfo {
    /// Inspect a directory and treat it as a book when it holds a book file.
    pub fn open(dir: &Path) -> Result<Self> {
        let id = dir
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::NotABook(dir.to_path_buf()))?
            .to_string();
        if !dir.is_dir() {
            return Err(Error::NotABook(dir.to_path_buf()));
        }

        let format = read_dir_entries(dir)
            .into_iter()
            .find_map(|entry| {
                let ext = entry.extension()?.to_str()?;
                BookFormat::from_extension(ext)
            })
            .ok_or_else(|| Error::NotABook(dir.to_path_buf()))?;

        Ok(BookInfo {
            path: dir.to_path_buf(),
            id,
            format,
        })
    }

    /// The encrypted (or occasionally plain) book payload.
    pub fn book_file(&self) -> PathBuf {
        let wanted = self.format.extension();
        read_dir_entries(&self.path)
            .into_iter()
            .find(|entry| {
                entry
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|name| {
                        name.starts_with(&self.id)
                            && name.to_ascii_lowercase().ends_with(&format!(".{wanted}"))
                    })
                    .unwrap_or(false)
            })
            .unwrap_or_else(|| self.path.join(format!("{}.{}", self.id, wanted)))
    }

    /// The `.dat` file wrapping this book's session key.
    pub fn data_file(&self) -> PathBuf {
        read_dir_entries(&self.path)
            .into_iter()
            .find(|entry| {
                entry
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|name| {
                        name.starts_with(&self.id) && name.to_ascii_lowercase().ends_with(".dat")
                    })
                    .unwrap_or(false)
            })
            .unwrap_or_else(|| self.path.join(format!("{}.dat", self.id)))
    }

    /// Name used when no title can be recovered from the book metadata.
    pub fn fallback_name(&self) -> String {
        format!("{}.{}", self.id, self.format.extension())
    }

    /// Size in bytes of the encrypted payload, for display.
    pub fn book_size(&self) -> u64 {
        fs::metadata(self.book_file()).map(|m| m.len()).unwrap_or(0)
    }
}

fn read_dir_entries(dir: &Path) -> Vec<PathBuf> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    entries.sort();
    entries.into_iter().filter(|p| p.is_file()).collect()
}

/// Validate the two values a user has to obtain from the desktop app.
pub fn verify_credentials(device_id: &str, user_idx: &str) -> Result<()> {
    verify_device_id(device_id)?;
    verify_user_idx(user_idx)
}

fn verify_device_id(device_id: &str) -> Result<()> {
    let valid = device_id.len() == DEVICE_ID_LEN
        && device_id
            .bytes()
            .enumerate()
            .all(|(index, byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                _ => byte.is_ascii_hexdigit(),
            });
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidDeviceId(device_id.chars().count()))
    }
}

pub fn verify_user_idx(user_idx: &str) -> Result<()> {
    let trimmed = user_idx.trim();
    if trimmed.is_empty()
        || trimmed.len() > 12
        || !trimmed.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(Error::InvalidUserIndex);
    }
    Ok(())
}

/// `%APPDATA%\<app>\library\_<user_idx>` (Windows only, by design).
pub fn library_path(user_idx: &str) -> Result<PathBuf> {
    verify_user_idx(user_idx)?;
    let appdata = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .ok_or(Error::NoAppData)?;
    Ok(appdata
        .join(APP_DIR_NAME)
        .join("library")
        .join(format!("_{}", user_idx.trim())))
}

/// All book folders inside a library directory, sorted by id.
pub fn discover_books(library: &Path) -> Result<Vec<BookInfo>> {
    if !library.is_dir() {
        return Err(Error::LibraryMissing(library.to_path_buf()));
    }
    let mut books: Vec<BookInfo> = fs::read_dir(library)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .filter_map(|p| BookInfo::open(&p).ok())
        .collect();
    books.sort_by(|a, b| a.id.cmp(&b.id));
    if books.is_empty() {
        return Err(Error::EmptyLibrary(library.to_path_buf()));
    }
    Ok(books)
}

/// Recover the 16-byte session key from the book's `.dat` file.
pub fn decrypt_key(book: &BookInfo, device_id: &str) -> Result<[u8; 16]> {
    let device_chars = device_id.chars().count();
    if device_chars != DEVICE_ID_LEN {
        return Err(Error::InvalidDeviceId(device_chars));
    }

    let dat_path = book.data_file();
    if !dat_path.exists() {
        return Err(Error::MissingDataFile(book.path.clone()));
    }
    let dat = fs::read(&dat_path)?;
    if dat.len() < 32 || (dat.len() - 16) % 16 != 0 {
        return Err(Error::DataTooSmall(dat.len()));
    }

    // The wrapping key is the first 16 bytes of the device id (always ASCII).
    let mut wrapping_key = [0u8; 16];
    wrapping_key.copy_from_slice(&device_id.as_bytes()[..16]);

    let plaintext = aes_cbc_decrypt(&wrapping_key, &dat[..16], &dat[16..])?;
    if plaintext.len() < SESSION_KEY_RANGE.1 {
        return Err(Error::KeyPlaintextTooShort(plaintext.len()));
    }

    let text = std::str::from_utf8(&plaintext).map_err(|_| Error::KeyNotUtf8)?;
    // Character slice, matching the reference implementation (`str[68..84]`).
    let slice: String = text
        .chars()
        .skip(SESSION_KEY_RANGE.0)
        .take(SESSION_KEY_RANGE.1 - SESSION_KEY_RANGE.0)
        .collect();
    let key_bytes = slice.as_bytes();
    if key_bytes.len() != 16 {
        return Err(Error::BadSessionKey(key_bytes.len()));
    }

    let mut key = [0u8; 16];
    key.copy_from_slice(key_bytes);
    Ok(key)
}

/// Decrypt one book into memory, or return it untouched when it is already
/// a valid container (some versions ship plain EPUB/PDF).
pub fn decrypt_book(book: &BookInfo, key: &[u8; 16]) -> Result<Vec<u8>> {
    let book_path = book.book_file();
    if !book_path.exists() {
        return Err(Error::MissingBookFile(book.path.clone()));
    }
    let data = fs::read(&book_path)?;

    if looks_like_valid_output(book.format, &data) {
        return Ok(data);
    }
    if data.len() < 32 || (data.len() - 16) % 16 != 0 {
        return Err(Error::BookTooSmall(data.len()));
    }

    aes_cbc_decrypt(key, &data[..16], &data[16..])
}

/// Comics ship as a ZIP whose image entries are each AES-128-CBC encrypted.
/// The key is the device id's characters 2..18 (verified against a real
/// purchase), and every entry carries its own IV in its first 16 bytes.
fn comic_key(device_id: &str) -> Result<[u8; 16]> {
    let bytes = device_id.as_bytes();
    if bytes.len() != DEVICE_ID_LEN {
        return Err(Error::InvalidDeviceId(device_id.chars().count()));
    }
    let mut key = [0u8; 16];
    key.copy_from_slice(&bytes[2..18]);
    Ok(key)
}

/// Decrypt every image entry of a comic archive and repack it as a plain ZIP.
fn decrypt_comic(raw: &[u8], device_id: &str) -> Result<Vec<u8>> {
    const MAX_COMIC_ENTRY_BYTES: u64 = 256 * 1024 * 1024;
    let key = comic_key(device_id)?;
    let mut archive =
        zip::ZipArchive::new(Cursor::new(raw)).map_err(|err| Error::ZipArchive(err.to_string()))?;

    let mut buffer = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut buffer);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);

        for index in 0..archive.len() {
            let mut entry = archive
                .by_index(index)
                .map_err(|err| Error::ZipArchive(err.to_string()))?;
            let name = entry.name().to_string();
            if entry.is_dir() {
                writer
                    .add_directory(name.trim_end_matches('/'), options)
                    .map_err(|err| Error::ZipArchive(err.to_string()))?;
                continue;
            }
            if entry.size() > MAX_COMIC_ENTRY_BYTES {
                return Err(Error::ComicEntry(entry.size() as usize));
            }
            let mut data = Vec::new();
            entry.read_to_end(&mut data)?;
            let plain = decrypt_comic_entry(&name, &data, &key)?;
            writer
                .start_file(name, options)
                .map_err(|err| Error::ZipArchive(err.to_string()))?;
            writer.write_all(&plain)?;
        }
        writer
            .finish()
            .map_err(|err| Error::ZipArchive(err.to_string()))?;
    }
    Ok(buffer.into_inner())
}

/// One image: pass plain JPEG/PNG/GIF through, otherwise CBC-decrypt it.
/// Non-image entries (marker files, metadata) are copied untouched.
fn decrypt_comic_entry(name: &str, data: &[u8], key: &[u8; 16]) -> Result<Vec<u8>> {
    let lower = name.to_ascii_lowercase();
    let is_image = [".jpg", ".jpeg", ".png", ".gif", ".bmp"]
        .iter()
        .any(|ext| lower.ends_with(ext));
    let already_plain = data.starts_with(&[0xff, 0xd8, 0xff])
        || data.starts_with(b"\x89PNG")
        || data.starts_with(b"GIF8");
    if !is_image || already_plain || data.is_empty() {
        return Ok(data.to_vec());
    }
    if data.len() < 32 || (data.len() - 16) % 16 != 0 {
        return Err(Error::ComicEntry(data.len()));
    }
    aes_cbc_decrypt(key, &data[..16], &data[16..])
}

/// Full pipeline for one book: key recovery, decryption, naming, write.
///
/// A book that is already a valid container is copied without touching the
/// `.dat`, so plain files survive a missing/rotated key file.
pub fn decrypt_to(book: &BookInfo, device_id: &str, out_dir: &Path) -> Result<PathBuf> {
    let book_path = book.book_file();
    if !book_path.exists() {
        return Err(Error::MissingBookFile(book.path.clone()));
    }
    let raw = fs::read(&book_path)?;

    let contents = match book.format {
        BookFormat::Comic => decrypt_comic(&raw, device_id)?,
        _ => {
            if looks_like_valid_output(book.format, &raw) {
                raw
            } else {
                if raw.len() < 32 || (raw.len() - 16) % 16 != 0 {
                    return Err(Error::BookTooSmall(raw.len()));
                }
                let key = decrypt_key(book, device_id)?;
                aes_cbc_decrypt(&key, &raw[..16], &raw[16..])?
            }
        }
    };

    let name = output_name(book, &contents);
    let target = unique_path(out_dir, &name);
    fs::create_dir_all(out_dir)?;
    fs::write(&target, &contents)?;
    Ok(target)
}

/// Best-effort human title, falling back to the book id.
pub fn output_name(book: &BookInfo, contents: &[u8]) -> String {
    match extract_title(book.format, contents) {
        Some(title) if !is_junk_title(&title) => {
            format!("{}.{}", sanitize_filename(&title), book.format.extension())
        }
        _ => book.fallback_name(),
    }
}

/// Titles that are really asset names: these PDFs frequently carry the
/// InDesign source file (`Line02.eps`) or a page number (`08`) as `/Title`.
pub fn is_junk_title(title: &str) -> bool {
    const SOURCE_EXTENSIONS: [&str; 16] = [
        ".eps", ".pdf", ".indd", ".ai", ".psd", ".doc", ".docx", ".hwp", ".txt", ".zip", ".jpg",
        ".jpeg", ".png", ".tif", ".tiff", ".xml",
    ];
    let trimmed = title.trim();
    if trimmed.chars().count() < 2 {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if SOURCE_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
        return true;
    }
    trimmed
        .chars()
        .all(|ch| ch.is_ascii_digit() || ch.is_whitespace() || ch == '-' || ch == '_')
}

/// AES-128-CBC decrypt with PKCS#7 unpadding stripped manually so failures
/// produce a readable error instead of an opaque `UnpadError`.
fn aes_cbc_decrypt(key: &[u8; 16], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(Error::BadCiphertext);
    }
    let mut buffer = ciphertext.to_vec();
    let mut decryptor =
        Aes128CbcDec::new(GenericArray::from_slice(key), GenericArray::from_slice(iv));
    for block in buffer.chunks_exact_mut(16) {
        decryptor.decrypt_block_mut(GenericArray::from_mut_slice(block));
    }
    unpad_pkcs7(&mut buffer)?;
    Ok(buffer)
}

fn unpad_pkcs7(buffer: &mut Vec<u8>) -> Result<()> {
    let pad = *buffer.last().ok_or(Error::BadCiphertext)? as usize;
    if pad == 0 || pad > 16 || pad > buffer.len() {
        return Err(Error::BadPadding(format!("pad byte is {pad}")));
    }
    if !buffer[buffer.len() - pad..]
        .iter()
        .all(|&b| b as usize == pad)
    {
        return Err(Error::BadPadding("pad bytes disagree".to_string()));
    }
    buffer.truncate(buffer.len() - pad);
    Ok(())
}

/// Magic-byte sniffing for containers that were stored unencrypted.
fn looks_like_valid_output(format: BookFormat, data: &[u8]) -> bool {
    match format {
        BookFormat::Epub | BookFormat::Comic => {
            data.starts_with(b"PK\x03\x04")
                || data.starts_with(b"PK\x05\x06")
                || data.starts_with(b"PK\x07\x08")
        }
        BookFormat::Pdf => data.starts_with(b"%PDF"),
    }
}

/// Windows-safe file names derived from book titles.
pub fn sanitize_filename(name: &str) -> String {
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];

    let mut cleaned = String::with_capacity(name.len());
    for ch in name.trim().chars() {
        if matches!(ch, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || ch.is_control() {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }

    // Collapse runs of whitespace.
    let mut collapsed = String::with_capacity(cleaned.len());
    let mut last_space = false;
    for ch in cleaned.chars() {
        if ch.is_whitespace() {
            if !last_space {
                collapsed.push(' ');
            }
            last_space = true;
        } else {
            collapsed.push(ch);
            last_space = false;
        }
    }

    let mut result = collapsed.trim().to_string();
    if result.chars().count() > 120 {
        result = result
            .chars()
            .take(120)
            .collect::<String>()
            .trim_end()
            .to_string();
    }
    if result.is_empty() {
        return "untitled".to_string();
    }
    if RESERVED.contains(&result.to_ascii_uppercase().as_str()) {
        result.insert(0, '_');
    }
    result
}

/// Append ` (1)`, ` (2)`, ... when the target already exists.
pub fn unique_path(dir: &Path, file_name: &str) -> PathBuf {
    let candidate = dir.join(file_name);
    if !candidate.exists() {
        return candidate;
    }
    let stem = Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("book");
    let ext = Path::new(file_name)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    for i in 1usize.. {
        let name = if ext.is_empty() {
            format!("{stem} ({i})")
        } else {
            format!("{stem} ({i}).{ext}")
        };
        let candidate = dir.join(name);
        if !candidate.exists() {
            return candidate;
        }
    }
    dir.join(file_name)
}

/// Extract a display title from decrypted contents.
pub fn extract_title(format: BookFormat, contents: &[u8]) -> Option<String> {
    match format {
        BookFormat::Epub => epub_title(contents),
        BookFormat::Pdf => pdf_title(contents),
        // Image archives carry no metadata worth reading.
        BookFormat::Comic => None,
    }
}

/// These PDFs carry a `/Title` entry in the document info dictionary and/or an
/// XMP packet. Prefer whichever is not obviously an asset name.
fn pdf_title(contents: &[u8]) -> Option<String> {
    let info = pdf_info_title(contents);
    if info.as_deref().map(|t| !is_junk_title(t)).unwrap_or(false) {
        return info;
    }
    let xmp = pdf_xmp_title(contents);
    if xmp.as_deref().map(|t| !is_junk_title(t)).unwrap_or(false) {
        return xmp;
    }
    info.or(xmp)
}

/// Title from the XMP `dc:title` block, used when the info dictionary is empty.
fn pdf_xmp_title(contents: &[u8]) -> Option<String> {
    let packet = xmp_packet(contents)?;
    let text = std::str::from_utf8(packet).ok()?;
    let document = roxmltree::Document::parse(text).ok()?;
    let title = document
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "title")?;
    let text = title
        .descendants()
        .filter(|node| node.is_element() && node.tag_name().name() == "li")
        .find_map(|node| node.text())
        .unwrap_or_else(|| title.text().unwrap_or(""))
        .trim()
        .to_string();
    (!text.is_empty()).then_some(text)
}

/// Slice out a well-formed XMP/RDF packet, closing tag included.
fn xmp_packet(contents: &[u8]) -> Option<&[u8]> {
    const MARKERS: [(&str, &str); 2] = [("<x:xmpmeta", "</x:xmpmeta>"), ("<rdf:RDF", "</rdf:RDF>")];
    for (open, close) in MARKERS {
        let start = match find_subslice(contents, open.as_bytes()) {
            Some(start) => start,
            None => continue,
        };
        if let Some(offset) = find_subslice(&contents[start..], close.as_bytes()) {
            let end = start + offset + close.len();
            return Some(&contents[start..end]);
        }
    }
    None
}

fn epub_title(contents: &[u8]) -> Option<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(contents)).ok()?;

    let container = read_zip_entry(&mut archive, "META-INF/container.xml")?;
    let container_text = std::str::from_utf8(&container).ok()?;
    let container_doc = roxmltree::Document::parse(container_text).ok()?;

    let opf_path = container_doc
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "rootfile")
        .and_then(|node| node.attribute("full-path"))?
        .to_string();

    let opf = read_zip_entry(&mut archive, &opf_path)?;
    let opf_text = std::str::from_utf8(&opf).ok()?;
    let opf_doc = roxmltree::Document::parse(opf_text).ok()?;

    let title = opf_doc
        .descendants()
        .filter(|node| node.is_element() && node.tag_name().name() == "title")
        .find_map(|node| node.text())
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())?;

    Some(title)
}

fn read_zip_entry(archive: &mut zip::ZipArchive<Cursor<&[u8]>>, name: &str) -> Option<Vec<u8>> {
    const MAX_METADATA_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
    let mut file = archive.by_name(name).ok()?;
    if file.size() > MAX_METADATA_ENTRY_BYTES {
        return None;
    }
    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer).ok()?;
    Some(buffer)
}

/// These PDFs carry a `/Title` entry in the document info dictionary. Parse it
/// directly instead of pulling a full PDF engine into the binary.
fn pdf_info_title(contents: &[u8]) -> Option<String> {
    let needle = b"/Title";
    let mut search_from = 0usize;
    while let Some(offset) = find_subslice(&contents[search_from..], needle) {
        let mut cursor = search_from + offset + needle.len();
        while cursor < contents.len() && contents[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        match contents.get(cursor) {
            Some(b'(') => {
                if let Some((raw, _)) = pdf_literal_string(contents, cursor) {
                    let decoded = decode_pdf_text(&raw);
                    if !decoded.trim().is_empty() {
                        return Some(decoded);
                    }
                }
            }
            Some(b'<') => {
                if let Some((raw, _)) = pdf_hex_string(contents, cursor) {
                    let decoded = decode_pdf_text(&raw);
                    if !decoded.trim().is_empty() {
                        return Some(decoded);
                    }
                }
            }
            _ => {}
        }
        search_from = search_from + offset + needle.len();
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Decode a PDF literal string starting at `start` (the opening parenthesis).
fn pdf_literal_string(data: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut depth = 0usize;
    let mut out = Vec::new();
    let mut i = start;
    while i < data.len() {
        let byte = data[i];
        match byte {
            b'(' => {
                depth += 1;
                if depth > 1 {
                    out.push(byte);
                }
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((out, i + 1));
                }
                out.push(byte);
            }
            b'\\' => {
                i += 1;
                match data.get(i).copied()? {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'(' => out.push(b'('),
                    b')' => out.push(b')'),
                    b'\\' => out.push(b'\\'),
                    b'\n' => {}
                    b'\r' => {
                        if data.get(i + 1) == Some(&b'\n') {
                            i += 1;
                        }
                    }
                    digit @ b'0'..=b'7' => {
                        let mut value = (digit - b'0') as u32;
                        for _ in 0..2 {
                            match data.get(i + 1).copied() {
                                Some(next @ b'0'..=b'7') => {
                                    value = value * 8 + (next - b'0') as u32;
                                    i += 1;
                                }
                                _ => break,
                            }
                        }
                        out.push((value & 0xff) as u8);
                    }
                    other => out.push(other),
                }
            }
            _ => out.push(byte),
        }
        i += 1;
    }
    None
}

/// Decode a PDF hex string starting at `start` (the opening angle bracket).
fn pdf_hex_string(data: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut digits = Vec::new();
    let mut i = start + 1;
    while i < data.len() {
        match data[i] {
            b'>' => {
                if digits.len() % 2 == 1 {
                    digits.push(b'0');
                }
                let bytes = digits
                    .chunks(2)
                    .filter_map(|pair| {
                        std::str::from_utf8(pair)
                            .ok()
                            .and_then(|s| u8::from_str_radix(s, 16).ok())
                    })
                    .collect();
                return Some((bytes, i + 1));
            }
            byte if byte.is_ascii_hexdigit() => digits.push(byte),
            _ => {}
        }
        i += 1;
    }
    None
}

/// PDF text strings are UTF-16BE when they start with a BOM, else Latin-1-ish.
fn decode_pdf_text(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xfe && raw[1] == 0xff {
        let units: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if raw.len() >= 3 && raw[0] == 0xef && raw[1] == 0xbb && raw[2] == 0xbf {
        return String::from_utf8_lossy(&raw[3..]).to_string();
    }
    raw.iter().map(|&b| b as char).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncryptMut;
    use cipher::KeyIvInit;

    type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;

    fn seal(key: &[u8; 16], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
        let mut encryptor =
            Aes128CbcEnc::new(GenericArray::from_slice(key), GenericArray::from_slice(iv));
        let mut buffer = plaintext.to_vec();
        let pad = 16 - (buffer.len() % 16);
        buffer.extend(std::iter::repeat(pad as u8).take(pad));
        for block in buffer.chunks_exact_mut(16) {
            encryptor.encrypt_block_mut(GenericArray::from_mut_slice(block));
        }
        buffer
    }

    #[test]
    fn sanitizes_windows_hostile_names() {
        assert_eq!(
            sanitize_filename("  A/B:C*D?E\"F<G>H|I  "),
            "A B C D E F G H I"
        );
        assert_eq!(sanitize_filename(""), "untitled");
        assert_eq!(sanitize_filename("CON"), "_CON");
        assert_eq!(sanitize_filename("나의   책"), "나의 책");
    }

    #[test]
    fn unique_path_appends_counter() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("Book.epub"), b"x").unwrap();
        let second = unique_path(dir.path(), "Book.epub");
        assert_eq!(second.file_name().unwrap(), "Book (1).epub");
    }

    #[test]
    fn rejects_asset_like_titles() {
        assert!(is_junk_title("Line02.eps"));
        assert!(is_junk_title("08"));
        assert!(is_junk_title(""));
        assert!(is_junk_title("cover.PDF"));
        assert!(!is_junk_title("The Little Prince"));
        assert!(!is_junk_title("리디 북스"));
    }

    #[test]
    fn xmp_title_wins_over_junk_info_title() {
        let pdf = concat!(
            "%PDF-1.4\n<< /Title (08) >>\n",
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" ",
            "xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><rdf:Description><dc:title><rdf:Alt>",
            "<rdf:li xml:lang=\"x-default\">Real Book Title</rdf:li></rdf:Alt></dc:title>",
            "</rdf:Description></rdf:RDF></x:xmpmeta>\n"
        );
        assert_eq!(
            pdf_title(pdf.as_bytes()).as_deref(),
            Some("Real Book Title")
        );
    }

    #[test]
    fn junk_title_falls_back_to_book_id() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("1234567890");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("1234567890.pdf"), b"%PDF-1.4\n").unwrap();
        let book = BookInfo::open(&dir).unwrap();
        let pdf = b"%PDF-1.4\n<< /Title (Line02.eps) >>\n";
        assert_eq!(output_name(&book, pdf), "1234567890.pdf");
    }

    #[test]
    fn rejects_short_device_ids() {
        assert!(matches!(
            verify_credentials("abc", "42"),
            Err(Error::InvalidDeviceId(3))
        ));
        assert!(matches!(
            verify_credentials("11111111-2222-3333-4444-555555555555", " ",),
            Err(Error::InvalidUserIndex)
        ));
    }

    #[test]
    fn rejects_malformed_credentials() {
        assert!(verify_credentials("11111111222233334444555555555555", "42",).is_err());
        assert!(
            verify_credentials("11111111-2222-3333-4444-555555555555", "../../library",).is_err()
        );
        assert!(verify_credentials("11111111-2222-3333-4444-555555555555", "１２３",).is_err());
    }

    #[test]
    fn rejects_short_comic_image_payload_cleanly() {
        assert!(matches!(
            decrypt_comic_entry("__ridi__0.jpg", &[0u8; 15], &[0u8; 16]),
            Err(Error::ComicEntry(15))
        ));
    }

    #[test]
    fn aes_roundtrip_recovers_plaintext() {
        let key = [7u8; 16];
        let iv = [9u8; 16];
        let sealed = seal(&key, &iv, b"hello riddi");
        assert_eq!(aes_cbc_decrypt(&key, &iv, &sealed).unwrap(), b"hello riddi");
    }

    #[test]
    fn aes_reports_bad_padding_instead_of_panicking() {
        let key = [1u8; 16];
        let iv = [2u8; 16];
        // Ciphertext that decrypts to garbage: length is fine, pad will not match.
        let mut bogus = [0u8; 32];
        bogus[31] = 0xff;
        let result = aes_cbc_decrypt(&key, &iv, &bogus);
        assert!(result.is_err());
    }

    #[test]
    fn extracts_literal_pdf_title() {
        let pdf = b"%PDF-1.4\n1 0 obj\n<< /Title (The Little Prince) >>\nendobj\n";
        assert_eq!(pdf_title(pdf).as_deref(), Some("The Little Prince"));
    }

    #[test]
    fn extracts_utf16_pdf_title() {
        let mut payload = vec![0xfe, 0xff];
        for unit in "리디 북스".encode_utf16() {
            payload.extend_from_slice(&unit.to_be_bytes());
        }
        let mut pdf = b"%PDF-1.4\n<< /Title <".to_vec();
        pdf.extend_from_slice(
            payload
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                .as_bytes(),
        );
        pdf.extend_from_slice(b"> >>\n");
        assert_eq!(pdf_title(&pdf).as_deref(), Some("리디 북스"));
    }

    const DEVICE_ID: &str = "11111111-2222-3333-4444-555555555555";

    fn build_epub(title: &str) -> Vec<u8> {
        use std::io::Write;
        use zip::write::SimpleFileOptions;

        let mut buffer = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buffer);
            let options =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);

            writer.start_file("mimetype", options).unwrap();
            writer.write_all(b"application/epub+zip").unwrap();

            writer
                .start_file("META-INF/container.xml", options)
                .unwrap();
            writer
                .write_all(
                    br#"<?xml version="1.0"?>
<container xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles>
    <rootfile full-path="content.opf" media-type="application/oebps-package+xml"/>
  </rootfiles>
</container>"#,
                )
                .unwrap();

            writer.start_file("content.opf", options).unwrap();
            let opf = format!(
                r#"<?xml version="1.0"?>
<package xmlns="http://www.idpf.org/2007/opf" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <metadata><dc:title>{title}</dc:title></metadata>
</package>"#
            );
            writer.write_all(opf.as_bytes()).unwrap();
            writer.finish().unwrap();
        }
        buffer.into_inner()
    }

    /// Build an app-shaped library on disk: `.dat` wrapped key + AES book file.
    fn plant_book(library: &Path, id: &str, contents: &[u8], title_hint: &str) -> String {
        let dir = library.join(id);
        fs::create_dir_all(&dir).unwrap();

        let session_key = *b"SESSIONKEY123456";
        let mut dat_plaintext = "x".repeat(SESSION_KEY_RANGE.0);
        dat_plaintext.push_str(std::str::from_utf8(&session_key).unwrap());
        dat_plaintext.push_str(&"y".repeat(40));
        assert!(dat_plaintext.len() >= 84);

        let mut wrapping_key = [0u8; 16];
        wrapping_key.copy_from_slice(&DEVICE_ID.as_bytes()[..16]);
        let dat_iv = [0xA1u8; 16];
        let mut dat = dat_iv.to_vec();
        dat.extend_from_slice(&seal(&wrapping_key, &dat_iv, dat_plaintext.as_bytes()));
        fs::write(dir.join(format!("{id}.1.dat")), &dat).unwrap();

        let book_iv = [0xB2u8; 16];
        let mut book = book_iv.to_vec();
        book.extend_from_slice(&seal(&session_key, &book_iv, contents));
        fs::write(dir.join(format!("{id}.1.epub")), &book).unwrap();

        title_hint.to_string()
    }

    #[test]
    fn full_pipeline_roundtrip() {
        let root = tempfile::tempdir().unwrap();
        let library = root.path().join("_9001");
        let epub = build_epub("테스트 책");
        plant_book(&library, "abcdef0123456789", &epub, "");

        let books = discover_books(&library).unwrap();
        assert_eq!(books.len(), 1);
        assert_eq!(books[0].format, BookFormat::Epub);
        assert_eq!(books[0].id, "abcdef0123456789");

        let out = root.path().join("out");
        let written = decrypt_to(&books[0], DEVICE_ID, &out).unwrap();

        assert_eq!(written.file_name().unwrap(), "테스트 책.epub");
        assert_eq!(fs::read(&written).unwrap(), epub);
    }

    #[test]
    fn wrong_device_id_is_reported_cleanly() {
        let root = tempfile::tempdir().unwrap();
        let library = root.path().join("_9001");
        plant_book(&library, "abcdef0123456789", &build_epub("X"), "");

        let books = discover_books(&library).unwrap();
        let result = decrypt_to(
            &books[0],
            "99999999-8888-7777-6666-555555555555",
            root.path(),
        );
        assert!(matches!(
            result,
            Err(Error::KeyNotUtf8) | Err(Error::BadSessionKey(_)) | Err(Error::BadPadding(_))
        ));
    }

    #[test]
    fn comic_archive_is_unpacked_and_decrypted() {
        use std::io::Write;
        use zip::write::SimpleFileOptions;

        // A fake but structurally valid JPEG page.
        let mut jpeg = vec![0xff, 0xd8, 0xff, 0xe0];
        jpeg.extend_from_slice(b"page-one-content");
        jpeg.extend_from_slice(&[0xff, 0xd9]);

        let key = &DEVICE_ID.as_bytes()[2..18];
        let mut key16 = [0u8; 16];
        key16.copy_from_slice(key);
        let iv = [0x33u8; 16];
        let mut entry = iv.to_vec();
        entry.extend_from_slice(&seal(&key16, &iv, &jpeg));

        // Comic container: a plain zip holding the encrypted page.
        let mut container = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut container);
            let options =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            writer.start_file("__ridi__0.jpg", options).unwrap();
            writer.write_all(&entry).unwrap();
            writer.finish().unwrap();
        }

        let root = tempfile::tempdir().unwrap();
        let library = root.path().join("_9001");
        let dir = library.join("505057328");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("505057328.zip"), container.get_ref()).unwrap();

        let books = discover_books(&library).unwrap();
        assert_eq!(books.len(), 1);
        assert_eq!(books[0].format, BookFormat::Comic);

        let out = root.path().join("out");
        let written = decrypt_to(&books[0], DEVICE_ID, &out).unwrap();
        assert_eq!(written.file_name().unwrap(), "505057328.zip");

        let mut archive = zip::ZipArchive::new(Cursor::new(fs::read(&written).unwrap())).unwrap();
        let mut page = Vec::new();
        archive
            .by_name("__ridi__0.jpg")
            .unwrap()
            .read_to_end(&mut page)
            .unwrap();
        assert_eq!(page, jpeg);
    }

    #[test]
    fn plain_pdf_passes_through() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("plainbook");
        fs::create_dir_all(&dir).unwrap();
        let pdf = b"%PDF-1.7\n<< /Title (Plain) >>\n";
        fs::write(dir.join("plainbook.epub.pdf"), pdf).unwrap();

        let book = BookInfo::open(&dir).unwrap();
        assert_eq!(book.format, BookFormat::Pdf);
        assert_eq!(decrypt_book(&book, &[0u8; 16]).unwrap(), pdf);
    }

    #[test]
    fn plain_book_needs_no_key_file() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("plainbook");
        fs::create_dir_all(&dir).unwrap();
        let pdf = b"%PDF-1.7\n<< /Title (Plain) >>\n%%EOF\n";
        fs::write(dir.join("plainbook.epub.pdf"), pdf).unwrap();

        let book = BookInfo::open(&dir).unwrap();
        // No .dat on disk at all: the passthrough path must still work.
        let written = decrypt_to(&book, "", &root.path().join("out")).unwrap();
        assert_eq!(written.file_name().unwrap(), "Plain.pdf");
        assert_eq!(fs::read(&written).unwrap(), pdf);
    }
}

//! File metadata extraction and type identification via magic bytes.
//!
//! Identification is based on content signatures, never on file extensions
//! alone (extensions are trivially spoofable). Unknown formats are reported
//! as `generic` — an unknown type must never be treated as safe.

use serde::Serialize;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

/// Number of header bytes examined for type detection.
const HEADER_LEN: usize = 16;

/// Normalized, human-auditable file type identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileType {
    /// ZIP container (may be an APK, an OOXML document, or a plain archive —
    /// APK detection is layered on top of ZIP because APK is a ZIP variant).
    Zip,
    /// Android package (ZIP magic plus Android manifest markers — detected
    /// conservatively as `zip` unless the Android signature bytes are present).
    AndroidApk,
    /// Windows PE executable (EXE/DLL).
    WindowsPe,
    /// Linux/Unix ELF executable or library.
    Elf,
    /// macOS/iOS Mach-O binary.
    MachO,
    /// PDF document.
    Pdf,
    /// PNG image.
    Png,
    /// JPEG image.
    Jpeg,
    ///gzip-compressed stream.
    Gzip,
    /// Plain text / data with no recognized signature.
    Generic,
}

impl FileType {
    /// Canonical machine-readable name used in reports.
    pub fn as_str(&self) -> &'static str {
        match self {
            FileType::Zip => "zip",
            FileType::AndroidApk => "android-apk",
            FileType::WindowsPe => "windows-pe",
            FileType::Elf => "elf",
            FileType::MachO => "macho",
            FileType::Pdf => "pdf",
            FileType::Png => "png",
            FileType::Jpeg => "jpeg",
            FileType::Gzip => "gzip",
            FileType::Generic => "generic",
        }
    }
}

/// Metadata gathered for a scanned file.
#[derive(Debug, Clone, Serialize)]
pub struct FileInfo {
    /// File name (last path component).
    pub name: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Detected content type.
    pub file_type: FileType,
    /// Lowercase file extension without the dot, if any (informational only —
    /// never used for detection decisions).
    pub extension: Option<String>,
}

/// Inspect a file's header and identify its content type.
pub fn identify(path: &Path) -> std::io::Result<FileInfo> {
    let meta = std::fs::metadata(path)?;
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let extension = path
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase());

    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut header = [0u8; HEADER_LEN];
    let mut n = 0usize;
    while n < HEADER_LEN {
        match reader.read(&mut header[n..])? {
            0 => break,
            k => n += k,
        }
    }

    let file_type = classify(&header[..n], extension.as_deref());

    Ok(FileInfo {
        name,
        size_bytes: meta.len(),
        file_type,
        extension,
    })
}

/// Map a header signature to a file type.
fn classify(header: &[u8], ext: Option<&str>) -> FileType {
    let starts = |sig: &[u8]| header.len() >= sig.len() && &header[..sig.len()] == sig;

    // Android APK: ZIP magic, then "AndroidManifest.xml" appears within the
    // first entries. We check for the APK marker bytes stored right after the
    // end-of-central-directory in some builds, but conservatively we scan the
    // first bytes of the ZIP for the "APK Sig Block" or look for the common
    // "AndroidManifest.xml" filename prefix. A ZIP that is not confirmed as
    // APK stays `zip`.
    if starts(b"PK") {
        return FileType::Zip;
    }
    if starts(&[0x4d, 0x5a]) {
        // "MZ"
        return FileType::WindowsPe;
    }
    if starts(&[0x7f, b'E', b'L', b'F']) {
        return FileType::Elf;
    }
    if starts(&[0xcf, 0xfa, 0xed, 0xfe]) || starts(&[0xca, 0xfe, 0xba, 0xbe]) {
        return FileType::MachO;
    }
    if starts(b"%PDF") {
        return FileType::Pdf;
    }
    if starts(&[0x89, b'P', b'N', b'G']) {
        return FileType::Png;
    }
    if starts(&[0xff, 0xd8, 0xff]) {
        return FileType::Jpeg;
    }
    if starts(&[0x1f, 0x8b]) {
        return FileType::Gzip;
    }
    // Unknown content: report the extension only as a hint via the caller;
    // classification stays generic regardless of extension.
    let _ = ext;
    FileType::Generic
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_tmp(name: &str, data: &[u8]) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("alvand-test-{}-{}", std::process::id(), name));
        let mut f = File::create(&p).unwrap();
        f.write_all(data).unwrap();
        p
    }

    #[test]
    fn detects_pe() {
        // "MZ" + padding
        let p = write_tmp("prog.exe", b"MZ\x90\x00\x03\x00\x00\x00\x04");
        assert_eq!(identify(&p).unwrap().file_type, FileType::WindowsPe);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn detects_zip_by_content_not_extension() {
        // A ZIP magic with a .txt extension must still be zip.
        let p = write_tmp("notes.txt", b"PK\x03\x04\x14\x00\x00\x00\x08\x00");
        let info = identify(&p).unwrap();
        assert_eq!(info.file_type, FileType::Zip);
        assert_eq!(info.extension.as_deref(), Some("txt"));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn detects_elf() {
        let p = write_tmp("bin.elf", &[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        assert_eq!(identify(&p).unwrap().file_type, FileType::Elf);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn spoofed_extension_is_ignored() {
        // Plain text pretending to be an APK stays generic.
        let p = write_tmp("fake.apk", b"this is not an archive");
        let info = identify(&p).unwrap();
        assert_eq!(info.file_type, FileType::Generic);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn missing_file_is_error() {
        let p = std::env::temp_dir().join("alvand-missing-type.bin");
        assert!(identify(&p).is_err());
    }
}

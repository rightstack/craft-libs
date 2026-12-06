//! Password-protected documents as LibreOffice saves them: `tests/fixtures`, saved by LibreOffice
//! 26.8.3 headless, password `secret`.
//!
//! - `lo-gcm-argon2.odt`, `.ods`, `.odp`: its default (ODF 1.4 extended). The whole package in one
//!   `encrypted-package` stream, AES-256-GCM, Argon2id (3 passes, 64 MiB, 4 lanes).
//! - `lo-cbc-pbkdf2.odt`: saved as ODF 1.2. Each file encrypted on its own, AES-256-CBC, PBKDF2.

use craft_odf::crypt::{CryptError, decrypt, is_encrypted};
use craft_odf::{Limits, Manifest, Package};

const GCM_ODT: &[u8] = include_bytes!("../fixtures/lo-gcm-argon2.odt");
const GCM_ODS: &[u8] = include_bytes!("../fixtures/lo-gcm-argon2.ods");
const GCM_ODP: &[u8] = include_bytes!("../fixtures/lo-gcm-argon2.odp");
const CBC_ODT: &[u8] = include_bytes!("../fixtures/lo-cbc-pbkdf2.odt");

/// `bytes` decrypted with `secret`: a plain package of `mimetype` whose content holds `text`.
fn opens(bytes: &[u8], mimetype: &str, text: &str) {
    assert!(is_encrypted(bytes));
    let plain = decrypt(bytes, "secret").unwrap();
    assert!(!is_encrypted(&plain));
    let mut p = Package::open(&plain, &Limits::DEFAULT).unwrap();
    assert_eq!(p.mimetype().as_deref(), Some(mimetype));
    let content = String::from_utf8(p.read("content.xml").unwrap().unwrap()).unwrap();
    assert!(content.contains(text), "{text} in {content}");
}

#[test]
fn libreoffices_gcm_argon2_packages_open_with_their_password() {
    // The manifest describes only the one stream that holds the package.
    let mut p = Package::open(GCM_ODT, &Limits::DEFAULT).unwrap();
    let m = Manifest::parse(&p.read("META-INF/manifest.xml").unwrap().unwrap());
    let e = m.entry("encrypted-package").and_then(|e| e.encryption.as_ref()).unwrap();
    assert_eq!(e.algorithm, "http://www.w3.org/2009/xmlenc11#aes256-gcm");
    assert_eq!(e.argon2, Some(craft_odf::Argon2 { iterations: 3, memory_kib: 65536, lanes: 4 }));
    assert_eq!((e.iv.len(), e.salt.len()), (12, 16));

    opens(GCM_ODT, "application/vnd.oasis.opendocument.text", "안녕하세요 Hello LilyOffice 한글 English");
    opens(GCM_ODS, "application/vnd.oasis.opendocument.spreadsheet", "안녕 Hello");
    opens(GCM_ODP, "application/vnd.oasis.opendocument.presentation", "안녕 Hello slide");
}

#[test]
fn a_wrong_password_fails_the_gcm_tag() {
    assert_eq!(decrypt(GCM_ODT, "Secret"), Err(CryptError::WrongPassword));
}

#[test]
fn libreoffices_cbc_pbkdf2_packages_still_open() {
    opens(CBC_ODT, "application/vnd.oasis.opendocument.text", "안녕하세요 Hello LilyOffice 한글 English");
    assert_eq!(decrypt(CBC_ODT, "Secret"), Err(CryptError::WrongPassword));
}

#[test]
fn hostile_argon2_costs_are_refused_before_hashing() {
    let mut p = Package::open(GCM_ODT, &Limits::DEFAULT).unwrap();
    let manifest = String::from_utf8(p.read("META-INF/manifest.xml").unwrap().unwrap()).unwrap();
    let data = p.read("encrypted-package").unwrap().unwrap();
    for (from, to) in [
        // 4 GiB of memory.
        (r#"loext:argon2-memory="65536""#, r#"loext:argon2-memory="4194304""#),
        // A thousand passes.
        (r#"loext:argon2-iterations="3""#, r#"loext:argon2-iterations="1000""#),
        // Too little memory for its lanes.
        (r#"loext:argon2-memory="65536""#, r#"loext:argon2-memory="8""#),
        // No costs at all.
        (r#"loext:argon2-lanes="4""#, ""),
    ] {
        let hostile = manifest.replace(from, to);
        assert_ne!(hostile, manifest);
        let mut w = craft_zip::Writer::new();
        w.add("mimetype", b"application/vnd.oasis.opendocument.text", craft_zip::Compression::Stored).unwrap();
        w.add("encrypted-package", &data, craft_zip::Compression::Stored).unwrap();
        w.add("META-INF/manifest.xml", hostile.as_bytes(), craft_zip::Compression::Deflated).unwrap();
        let bytes = w.finish().unwrap();
        assert!(matches!(decrypt(&bytes, "secret"), Err(CryptError::Unsupported(w)) if w.contains("Argon2id")), "{to}");
    }
}

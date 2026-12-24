//! An encrypted image that is opened without the key to it, or that is not decrypted.

use aff::AffOpenOptions;
use forensic_image::ReadAt;

mod common;

/// The error of a read of the whole of `sealed.bin`, which is encrypted.
fn read_error(opts: &AffOpenOptions) -> String {
    let img = opts.open(common::aff_fixture_path("sealed.bin")).unwrap();
    let mut out = vec![0u8; img.len() as usize];
    img.read_exact_at(0, &mut out).unwrap_err().to_string()
}

#[test]
fn reading_an_encrypted_page_without_the_key_is_an_error() {
    let error = read_error(&AffOpenOptions::new());
    assert!(error.contains("page 0 is encrypted"), "{error}");
}

/// AFFLIB compresses the pages that it encrypts and encrypts the size of the image, so nothing tells
/// where such an image ends. The error says what is missing, and not that the file is damaged.
#[test]
fn opening_a_compressed_and_encrypted_image_without_the_key_is_an_error() {
    let image = common::aff_fixture_path("encrypted-signed.bin");
    let error = AffOpenOptions::new().open(image).unwrap_err();
    let why = if cfg!(feature = "crypto") {
        "the image was opened without its passphrase or an unseal key file"
    } else {
        "this build of `aff` has no `crypto` feature to decrypt it"
    };
    assert_eq!(
        common::message(&error),
        format!("I/O error: page 2 is encrypted, and {why}")
    );
}

/// A page that the image does not store reads as zeros, also next to an encrypted one.
#[test]
fn a_page_that_is_not_stored_still_reads_as_zeros() {
    for name in ["page1/aes256", "seg1/aes256"] {
        let file = common::temp_file(&common::aff1(&[(name, &[0xAB; 16], 0)]));
        let img = AffOpenOptions::new().open(file.path()).unwrap();
        assert_eq!(img.len(), 4096 + 16, "{name}");

        let mut page0 = [0xFF; 4096];
        img.read_exact_at(0, &mut page0).unwrap();
        assert_eq!(page0, [0; 4096], "{name}");

        let error = img.read_exact_at(4096, &mut [0; 16]).unwrap_err();
        assert!(
            error.to_string().contains("page 1 is encrypted"),
            "{name}: {error}"
        );
    }
}

/// An image can store a page twice, plain and encrypted. Without the key the plain one is read,
/// whichever comes first, in one file or in the files of a directory (AFD).
#[test]
fn a_plain_copy_of_an_encrypted_page_is_read() {
    let content = b"ABCDEFGHIJKLMNOP";
    let plain = ("page0", &content[..], 0);
    let encrypted = ("page0/aes256", &[0xAB; 16][..], 0);
    let read = |path: &std::path::Path| {
        let img = AffOpenOptions::new().open(path).unwrap();
        let mut out = [0; 16];
        img.read_exact_at(0, &mut out).unwrap();
        out
    };

    for segments in [[plain, encrypted], [encrypted, plain]] {
        let file = common::temp_file(&common::aff1(&segments));
        assert_eq!(&read(file.path()), content);
    }

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("file_000.aff"), common::aff1(&[encrypted])).unwrap();
    std::fs::write(dir.path().join("file_001.aff"), common::aff1(&[plain])).unwrap();
    assert_eq!(&read(dir.path()), content);
}

#[cfg(feature = "crypto")]
#[test]
fn reading_an_encrypted_page_with_decryption_turned_off_is_an_error() {
    let mut opts = AffOpenOptions::new();
    opts.passphrase = Some("password".to_string());
    opts.auto_decrypt = false;

    let error = read_error(&opts);
    assert!(error.contains("`auto_decrypt` is off"), "{error}");
}

/// Without the `crypto` feature a key cannot be used. To ignore it would read an encrypted image
/// as if the caller had asked for the encrypted bytes.
#[cfg(not(feature = "crypto"))]
#[test]
fn a_build_without_crypto_refuses_a_passphrase_and_a_key_file() {
    let image = common::aff_fixture_path("sealed.bin");

    let mut with_passphrase = AffOpenOptions::new();
    with_passphrase.passphrase = Some("password".to_string());
    let mut with_key_file = AffOpenOptions::new();
    with_key_file.unseal_keyfile = Some(common::aff_fixture_path("recipient-2048.key"));

    for opts in [with_passphrase, with_key_file] {
        let error = opts.open(&image).unwrap_err().to_string();
        assert!(error.contains("needs the `crypto` feature"), "{error}");
    }
}

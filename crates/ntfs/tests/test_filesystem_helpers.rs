use ntfs::image::{EwfImage, RawImage};
use ntfs::ntfs::{FileSystem, Volume};
use std::sync::Arc;

mod common;

#[test]
fn test_filesystem_is_entry_allocated_matches_deleted_fixture_7() {
    let img_path = common::undelete7_fixture_path("7-ntfs-undel.dd");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let img = RawImage::open(img_path).unwrap();
    let volume = Volume::open(Arc::new(img), 0).unwrap();
    let fs = FileSystem::new(volume);

    // Root directory is allocated.
    assert!(fs.is_entry_allocated(5).unwrap());

    // Known deleted entries from DFTT image #7.
    for id in [29_u64, 30, 31, 32, 35, 36, 37, 38] {
        assert!(
            !fs.is_entry_allocated(id).unwrap(),
            "expected entry {id} to be not allocated (deleted)"
        );
    }
}

#[test]
fn test_filesystem_is_entry_efs_encrypted_detects_encrypted_fixture_gen2() {
    let img_path = common::ntfs_fixture_path("ntfs1-gen2.E01");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let img = EwfImage::open(img_path).unwrap();
    let volume = Volume::open(Arc::new(img), 0).unwrap();
    let fs = FileSystem::new(volume);

    let encrypted_id = fs.resolve_path("\\Encrypted\\logfile1.txt").unwrap();
    let raw_id = fs.resolve_path("\\Raw\\logfile1.txt").unwrap();

    assert!(fs.is_entry_efs_encrypted(encrypted_id).unwrap());
    assert!(!fs.is_entry_efs_encrypted(raw_id).unwrap());
}

#[test]
fn test_export_file_default_stream_to_path_matches_read_bytes() {
    let img_path = common::undelete7_fixture_path("7-ntfs-undel.dd");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let img = RawImage::open(img_path).unwrap();
    let volume = Volume::open(Arc::new(img), 0).unwrap();
    let fs = FileSystem::new(volume);

    // One resident + one non-resident case.
    for id in [37_u64, 32] {
        let expected = fs.read_file_default_stream(id).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join(format!("entry-{id}.bin"));

        fs.export_file_default_stream_to_path(id, &out).unwrap();

        let got = std::fs::read(&out).unwrap();
        assert_eq!(got, expected, "export mismatch for entry {id}");
    }
}

#[test]
fn an_export_does_not_overwrite_the_image_or_another_file_with_data() {
    let fixture = common::undelete7_fixture_path("7-ntfs-undel.dd");
    if !common::ensure_fixture(&fixture) {
        return;
    }
    // A copy, so that the fixture is never the output.
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("img.dd");
    std::fs::copy(&fixture, &image).unwrap();
    let before = std::fs::read(&image).unwrap();
    let other = dir.path().join("old.bin");
    std::fs::write(&other, b"earlier").unwrap();

    let img = RawImage::open(&image).unwrap();
    let fs = FileSystem::new(Volume::open(Arc::new(img), 0).unwrap());

    for (out, kept) in [(&image, &before[..]), (&other, &b"earlier"[..])] {
        let err = fs.export_file_default_stream_to_path(32, out).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("already holds data"), "{message}");
        assert!(message.contains(out.to_str().unwrap()), "{message}");
        // Not `assert_eq!`, which would print the whole image.
        assert!(std::fs::read(out).unwrap() == kept, "{out:?} was changed");
    }

    // An empty file is written, as a new one is.
    let empty = dir.path().join("empty.bin");
    std::fs::write(&empty, b"").unwrap();
    fs.export_file_default_stream_to_path(32, &empty).unwrap();
    assert_eq!(
        std::fs::read(&empty).unwrap(),
        fs.read_file_default_stream(32).unwrap()
    );
}

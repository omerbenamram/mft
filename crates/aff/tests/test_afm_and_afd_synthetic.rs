use aff::{AffImage, ContainerKind};
use forensic_image::ReadAt;

mod common;

use common::{afd, aff_quad, aff1, aff1_file};

#[test]
fn test_afm_reads_split_raw_payload() {
    let tmp = tempfile::tempdir().unwrap();
    let afm_path = tmp.path().join("sample.afm");
    let raw_path = tmp.path().join("sample.000");

    let page_size = 8usize;
    let payload = b"abcdefgh0123"; // 12 bytes
    std::fs::write(&raw_path, payload).unwrap();

    let bytes = aff1_file(&[
        ("pagesize", &[], page_size as u32),
        (aff::format::AF_RAW_IMAGE_FILE_EXTENSION, b"000", 0),
    ]);
    std::fs::write(&afm_path, bytes).unwrap();

    let img = AffImage::open(&afm_path).unwrap();
    assert_eq!(img.kind(), ContainerKind::Afm);
    assert_eq!(img.page_size(), page_size);
    assert_eq!(img.len(), payload.len() as u64);

    let mut buf = vec![0u8; payload.len()];
    img.read_exact_at(0, &mut buf).unwrap();
    assert_eq!(&buf, payload);

    // AFM page segments are served from the split-raw payload.
    let page0 = img.read_segment("page0").unwrap().unwrap();
    assert_eq!(page0.data, payload[..page_size].to_vec());
}

#[test]
fn test_afd_unions_files_and_zero_fills_missing_pages() {
    let page_size = 8usize;
    let image_size = 24u64; // 3 pages

    let file0 = aff1_file(&[
        ("pagesize", &[], page_size as u32),
        ("imagesize", &aff_quad(image_size), 2),
        ("foo", b"from0", 0),
        ("page0", b"AAAAAAAA", 0),
    ]);
    let file1 = aff1_file(&[
        ("pagesize", &[], page_size as u32),
        ("imagesize", &aff_quad(image_size), 2),
        ("foo", b"from1", 0),
        ("page1", b"BBBBBBBB", 0),
    ]);
    let dir = afd(&[file0, file1]);

    let img = AffImage::open(dir.path()).unwrap();
    assert_eq!(img.kind(), ContainerKind::Afd);
    assert_eq!(img.page_size(), page_size);
    assert_eq!(img.len(), image_size);

    // Segment resolution: first subfile wins.
    let foo = img.read_segment("foo").unwrap().unwrap();
    assert_eq!(foo.data, b"from0".to_vec());

    let mut buf = vec![0u8; image_size as usize];
    img.read_exact_at(0, &mut buf).unwrap();
    assert_eq!(&buf[0..8], b"AAAAAAAA");
    assert_eq!(&buf[8..16], b"BBBBBBBB");
    assert_eq!(&buf[16..24], [0u8; 8].as_slice());
}

/// The files of an AFD share one image size, the largest that a file gives. A file can give a
/// smaller one, for a partial last page, and still store that page in full: AFFLIB reads pages by
/// their number, whatever the size that their file gives.
#[test]
fn test_afd_reads_a_page_past_the_imagesize_of_its_file() {
    let dir = afd(&[
        aff1_file(&[
            ("pagesize", &[], 8),
            ("imagesize", &aff_quad(9), 2),
            ("page0", b"AAAAAAAA", 0),
            ("page1", b"BBBBBBBB", 0),
        ]),
        aff1_file(&[("pagesize", &[], 8), ("imagesize", &aff_quad(16), 2)]),
    ]);
    let img = AffImage::open(dir.path()).unwrap();
    assert_eq!(img.page_size(), 8);
    assert_eq!(img.len(), 16);

    let mut page1 = [0u8; 8];
    img.read_exact_at(8, &mut page1).unwrap();
    assert_eq!(&page1, b"BBBBBBBB");
}

/// The files of an AFD hold pages of one image, so they need one page size.
#[test]
fn test_afd_refuses_files_with_different_page_sizes() {
    let dir = afd(&[aff1(&[]), aff1_file(&[("pagesize", &[], 8192)])]);
    let error = AffImage::open(dir.path()).unwrap_err().to_string();
    assert!(error.contains("pagesize mismatch"), "{error}");
}

/// The pages of an AFM image are in its raw files. A page segment in the `.afm` file is not
/// content, as in AFFLIB (`afm_get_seg`).
#[test]
fn test_afm_ignores_a_page_segment_in_its_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let afm = aff1(&[
        (aff::format::AF_RAW_IMAGE_FILE_EXTENSION, b"000", 0),
        ("page0", b"metadata", 0),
    ]);
    std::fs::write(dir.path().join("image.afm"), afm).unwrap();
    std::fs::write(dir.path().join("image.000"), b"raw file").unwrap();

    let img = AffImage::open(dir.path().join("image.afm")).unwrap();
    assert_eq!(common::read_all(&img).unwrap(), b"raw file");
    let read = |name| img.read_segment(name).unwrap().map(|segment| segment.data);
    assert_eq!(read("page0").unwrap(), b"raw file");
    // A page past the end, and a name that is not one of a page.
    assert_eq!(read("page1").unwrap(), b"");
    assert_eq!(read("page00"), None);
    assert!(img.has_segment("page0").unwrap());
    assert!(!img.has_segment("page00").unwrap());
}

//! The `pagesize` segment is an on-disk number of up to 4 GiB. Reading through the public
//! [`AffImage`] must cost what the container really stores, not what that number says.

use aff::AffImage;
use aff::format::{AF_PAGE_COMP_ALG_ZERO, AF_PAGE_COMP_ALG_ZLIB, AF_PAGE_COMPRESSED};
use forensic_image::ReadAt;

mod common;

use common::{aff_quad, aff1_file, temp_file, zlib};

/// An 81-byte file that claims pages of 4 GiB and an image of 1 TiB, with no pages at all.
/// It is a valid, entirely sparse image: every read returns zeros. Each read used to allocate
/// (and copy) a 4 GiB page.
#[test]
fn test_tiny_file_with_4gib_pages_reads_zeros() {
    let bytes = aff1_file(&[
        ("pagesize", &[], u32::MAX),
        ("imagesize", &aff_quad(1 << 40), 2),
    ]);
    assert_eq!(bytes.len(), 81);

    let file = temp_file(&bytes);
    let img = AffImage::open(file.path()).unwrap();
    assert_eq!(img.len(), 1 << 40);
    assert_eq!(img.page_size(), u32::MAX as usize);

    for i in 0..2000u64 {
        let mut buf = [0xAAu8; 512];
        img.read_exact_at(i * 536_870_909, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 512]);
    }
    let mut buf = [0xAAu8; 512];
    img.read_exact_at((1 << 40) - 512, &mut buf).unwrap();
    assert_eq!(buf, [0u8; 512]);
    assert!(img.read_exact_at((1 << 40) - 511, &mut buf).is_err());
}

/// Stored, compressed, zero and missing pages under a 4 GiB page size, read many times.
#[test]
fn test_4gib_pages_read_stored_bytes_and_zeros() {
    let page_size = u32::MAX;
    let page = |n: u64| n * u64::from(page_size);
    let text = b"0123456789".repeat(100);

    let file = temp_file(&aff1_file(&[
        ("pagesize", &[], page_size),
        ("imagesize", &aff_quad(page(6)), 2),
        ("page0", b"ABCDEFGH", 0),
        (
            "page3",
            &zlib(&text),
            AF_PAGE_COMPRESSED | AF_PAGE_COMP_ALG_ZLIB,
        ),
        (
            "page5",
            &page_size.to_be_bytes(),
            AF_PAGE_COMPRESSED | AF_PAGE_COMP_ALG_ZERO,
        ),
    ]));
    let img = AffImage::open(file.path()).unwrap();
    assert_eq!(img.len(), page(6));

    for round in 0..2000u64 {
        let mut buf = [0xAAu8; 16];
        img.read_exact_at(4, &mut buf).unwrap();
        assert_eq!(&buf, b"EFGH\0\0\0\0\0\0\0\0\0\0\0\0");

        img.read_exact_at(page(1) + round, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 16]);

        img.read_exact_at(page(3) + 990, &mut buf).unwrap();
        assert_eq!(&buf, b"0123456789\0\0\0\0\0\0");

        img.read_exact_at(page(5) + round, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 16]);

        img.read_exact_at(page(6) - 16, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 16]);
    }

    // Across a page boundary: the last byte of page 2 (not stored) and the start of page 3.
    let mut buf = [0xAAu8; 5];
    img.read_exact_at(page(3) - 1, &mut buf).unwrap();
    assert_eq!(&buf, b"\x000123");

    // The whole stored text in one read.
    let mut all = vec![0u8; text.len()];
    img.read_exact_at(page(3), &mut all).unwrap();
    assert_eq!(all, text);
}

/// Without an `imagesize` segment the size is the last page's offset plus what that page decodes
/// to. Finding that length must not allocate a page either.
#[test]
fn test_imagesize_inferred_with_huge_page_size() {
    let file = temp_file(&aff1_file(&[
        ("pagesize", &[], u32::MAX),
        (
            "page7",
            &zlib(b"tail"),
            AF_PAGE_COMPRESSED | AF_PAGE_COMP_ALG_ZLIB,
        ),
    ]));
    let img = AffImage::open(file.path()).unwrap();
    assert_eq!(img.len(), 7 * u64::from(u32::MAX) + 4);

    let mut buf = [0u8; 4];
    img.read_exact_at(img.len() - 4, &mut buf).unwrap();
    assert_eq!(&buf, b"tail");
}

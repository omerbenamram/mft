//! Reading the segments and pages of an AFF1 file.

use aff::format::{
    AF_PAGE_COMP_ALG_ZERO, AF_PAGE_COMP_ALG_ZLIB, AF_PAGE_COMPRESSED, SEG_SEGSIZE_DEPRECATED,
};
use aff::{AffImage, Result};
use forensic_image::ReadAt;

mod common;

use common::{Segment, aff_quad, aff1_file, message, read_all, temp_file, zlib};

const ZLIB: u32 = AF_PAGE_COMPRESSED | AF_PAGE_COMP_ALG_ZLIB;
const ZERO: u32 = AF_PAGE_COMPRESSED | AF_PAGE_COMP_ALG_ZERO;

fn open(segments: &[Segment]) -> Result<AffImage> {
    AffImage::open(temp_file(&aff1_file(segments)).path())
}

#[test]
fn imagesize_is_stored_low_word_first() {
    let size = 0x1122_3344_5566_7788u64;
    let quad = [0x55, 0x66, 0x77, 0x88, 0x11, 0x22, 0x33, 0x44];
    let img = open(&[("pagesize", &[], 8), ("imagesize", &quad, 2)]).unwrap();
    assert_eq!(img.len(), size);
    assert_eq!(aff_quad(size), quad);
}

#[test]
fn the_deprecated_name_segsize_gives_the_page_size() {
    let img = open(&[
        (SEG_SEGSIZE_DEPRECATED, &[], 8),
        ("imagesize", &aff_quad(8), 2),
        ("page0", b"ABCDEFGH", 0),
    ])
    .unwrap();
    assert_eq!(img.page_size(), 8);
    assert_eq!(img.len(), 8);
    assert_eq!(read_all(&img).unwrap(), b"ABCDEFGH");
}

#[test]
fn the_deprecated_name_seg_is_a_page() {
    let img = open(&[
        ("pagesize", &[], 8),
        ("imagesize", &aff_quad(8), 2),
        ("seg0", b"ABCDEFGH", 0),
    ])
    .unwrap();
    assert_eq!(read_all(&img).unwrap(), b"ABCDEFGH");
}

/// AFFLIB looks for `page<N>` first, whichever of the two comes first in the file.
#[test]
fn a_page_has_precedence_over_its_deprecated_name() {
    let page: Segment = ("page0", b"new name", 0);
    let seg: Segment = ("seg0", b"old name, longer", 0);
    for pages in [[page, seg], [seg, page]] {
        let img = open(&[&[("pagesize", &[][..], 16)], &pages[..]].concat()).unwrap();
        assert_eq!(read_all(&img).unwrap(), b"new name");
    }
}

/// Another spelling of the number is not a name that AFFLIB would look for.
#[test]
fn only_the_plain_decimal_number_names_a_page() {
    let img = open(&[
        ("pagesize", &[], 8),
        ("page00", b"AAAAAAAA", 0),
        ("page+0", b"BBBBBBBB", 0),
        ("page1", b"CCCCCCCC", 0),
        ("page02", b"DDDDDDDD", 0),
        ("page3_md5", b"EEEEEEEE", 0),
    ])
    .unwrap();
    assert_eq!(read_all(&img).unwrap(), b"\0\0\0\0\0\0\0\0CCCCCCCC");
}

#[test]
fn a_wrong_segment_length_is_an_error() {
    let mut file = aff1_file(&[("pagesize", &[], 4096)]);
    *file.last_mut().unwrap() += 1;
    let error = AffImage::open(temp_file(&file).path()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "Invalid AFF data: segment length mismatch: expected 32, got 33"
    );
}

/// Without `imagesize`, the end of the last page is the end of the image, as in AFFLIB
/// (`af_read_sizes`).
#[test]
fn the_last_page_gives_a_missing_imagesize() {
    let zeros = 3u32.to_be_bytes();
    for (data, flags, page) in [
        (&b"ABC"[..], 0, &b"ABC"[..]),
        (&zlib(b"ABC"), ZLIB, b"ABC"),
        (&zeros, ZERO, &[0; 3]),
        // A page cannot be longer than the page size.
        (b"ABCDEFGHIJ", 0, b"ABCDEFGH"),
    ] {
        let img = open(&[("pagesize", &[], 8), ("page1", data, flags)]).unwrap();
        assert_eq!(read_all(&img).unwrap(), [&[0; 8], page].concat());
    }
    assert_eq!(open(&[("pagesize", &[], 8)]).unwrap().len(), 0);
}

/// A segment that someone adds under the encrypted name must not change how an image without a key
/// is read: the plain segment is the one that `read_segment` gives, and whose signature is checked.
#[test]
fn a_plain_size_has_precedence_in_an_image_without_a_key() {
    let plain: [Segment; 3] = [
        ("pagesize", &[], 8),
        ("imagesize", &aff_quad(8), 2),
        ("page0", b"ABCDEFGH", 0),
    ];
    let added: [Segment; 2] = [
        ("pagesize/aes256", &[], 16),
        ("imagesize/aes256", &[0xAB; 16], 2),
    ];
    for segments in [[&plain[..], &added].concat(), [&added[..], &plain].concat()] {
        let img = open(&segments).unwrap();
        assert_eq!(img.page_size(), 8);
        assert_eq!(read_all(&img).unwrap(), b"ABCDEFGH");
    }

    // The page size is not encrypted, so the encrypted segment gives it when there is no other.
    let img = open(&[("pagesize/aes256", &[], 16), ("page0", b"ABCDEFGH", 0)]).unwrap();
    assert_eq!((img.page_size(), img.len()), (16, 8));
}

/// The length of an encrypted page can be known without its key. AFFLIB (`af_aes_decrypt`) stores 16
/// bytes more than the page has, unless the page fills whole blocks.
#[test]
fn an_encrypted_last_page_gives_a_missing_imagesize() {
    let len = |stored: usize| {
        let data = vec![0xAB; stored];
        open(&[("pagesize", &[], 16), ("page1/aes256", &data, 0)]).map(|img| img.len())
    };
    assert_eq!(len(17).unwrap(), 16 + 1);
    assert_eq!(len(31).unwrap(), 16 + 15);
    assert_eq!(len(16).unwrap(), 16 + 16);

    let error = message(&len(15).unwrap_err());
    assert!(error.contains("encrypted segment too small"), "{error}");
}

#[test]
fn a_compressed_page_reads_as_its_content() {
    let page: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(13)).collect();
    let mut compressed = vec![(zlib(&page), ZLIB, page.clone())];
    compressed.push((64u32.to_be_bytes().to_vec(), ZERO, vec![0; 64]));
    #[cfg(feature = "lzma")]
    {
        let mut lzma = Vec::new();
        lzma_rs::lzma_compress(&mut &page[..], &mut lzma).unwrap();
        let flags = AF_PAGE_COMPRESSED | aff::format::AF_PAGE_COMP_ALG_LZMA;
        compressed.push((lzma, flags, page));
    }

    for (data, flags, page) in compressed {
        let img = open(&[
            ("pagesize", &[], 64),
            ("imagesize", &aff_quad(64), 2),
            ("page0", &data, flags),
        ])
        .unwrap();
        assert_eq!(read_all(&img).unwrap(), page, "flags {flags:#x}");
    }
}

/// The data of a ZERO page is the number of its zeros. AFFLIB refuses any other data.
#[test]
fn a_zero_page_with_other_data_is_an_error() {
    let img = open(&[
        ("pagesize", &[], 8),
        ("imagesize", &aff_quad(8), 2),
        ("page0", b"ABCDEFGH", ZERO),
    ])
    .unwrap();
    let error = read_all(&img).unwrap_err().to_string();
    assert!(error.contains("must have 4 bytes of data"), "{error}");
}

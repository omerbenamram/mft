//! A read that decodes few chunks leaves rayon's global pool alone, so a program can still
//! set the pool up after it. This test has a process of its own: the global pool can only be
//! set up once.

use ewf::writer::{Ewf1Format, EwfWriterOptions};
use ewf::{EwfReader, EwfWriter};

#[test]
fn test_small_reads_do_not_start_the_global_pool() -> ewf::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("small.E01");
    let data: Vec<u8> = (0..16 * 512u32).map(|i| (i % 251) as u8).collect();
    let mut opts = EwfWriterOptions::new(Ewf1Format::E01, data.len() as u64);
    opts.sectors_per_chunk = 1;
    let mut w = EwfWriter::create(&path, opts)?;
    let mut written = 0;
    while written < data.len() {
        written += w.write(&data[written..])?;
    }
    w.finish()?;

    let reader = EwfReader::open(&path)?;
    // One byte, and 3 chunks: fewer than a read decodes in parallel.
    let mut buf = [0u8; 1];
    reader.read_exact_at(700, &mut buf)?;
    assert_eq!(buf[0], data[700]);
    let mut buf = vec![0u8; 3 * 512];
    reader.read_exact_at(512, &mut buf)?;
    assert_eq!(buf, data[512..4 * 512]);

    rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build_global()
        .expect("no read started the global pool");

    // A long read still works, on the pool set up here.
    let mut all = vec![0u8; data.len()];
    reader.read_exact_at(0, &mut all)?;
    assert_eq!(all, data);
    Ok(())
}

use aff::{AffOpenOptions, Verifier};
use clap::Parser;
use std::path::PathBuf;

/// Verify the signatures of the segments in an AFF container, and compare the segments with the
/// signed list of them that `affsign` adds (the bill of materials, `affbom0`).
///
/// Exits with 1 when a signature does not verify or cannot be checked, when a signed image has a
/// page, a page size or an image size without a signature, when a segment is missing or not as a
/// bill of materials lists it, or when no bill of materials has the signature of the image's own
/// certificate. A segment that cannot be read is listed as `Error(...)`, and the check goes on.
#[derive(Debug, Parser)]
#[command(author, version, about)]
struct Cli {
    /// Path to an AFF1 file, an AFM file, or an AFD directory.
    path: PathBuf,

    /// Passphrase for decrypting `/aes256` segments (AFFLIB `affkey_aes256`).
    #[arg(long)]
    passphrase: Option<String>,

    /// PEM file with an unencrypted RSA private key, used to unseal `affkey_evp%d` segments.
    #[arg(long)]
    unseal_keyfile: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let mut opts = AffOpenOptions::new();
    opts.passphrase = cli.passphrase;
    opts.unseal_keyfile = cli.unseal_keyfile;

    let img = opts.open(&cli.path)?;
    let verifier = Verifier::new(&img);
    let mut results = verifier.verify_all()?.peekable();

    if results.peek().is_none() {
        println!("no signature segments found");
        return Ok(());
    }

    let mut bad = false;
    for check in results {
        bad |= check.fails();
        let status = match check.status {
            Ok(status) => format!("{status:?}"),
            Err(error) => printable(&format!("Error({:#})", anyhow::Error::from(error))),
        };
        let segment = printable(&check.segment);
        match check.bill {
            Some(bill) => println!("{status}\t{segment}\tlisted in {bill}"),
            None => println!("{status}\t{segment}"),
        }
    }

    if bad {
        std::process::exit(1);
    }
    Ok(())
}

/// Writes text from the image so that it cannot change the lines around it: only printable ASCII
/// characters stay as they are.
fn printable(text: &str) -> String {
    let mut printable = String::new();
    for c in text.chars() {
        if c.is_ascii_graphic() || c == ' ' {
            printable.push(c);
        } else {
            printable.extend(c.escape_default());
        }
    }
    printable
}

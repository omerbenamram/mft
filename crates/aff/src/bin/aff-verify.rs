use aff::format::decides_content;
use aff::{AffOpenOptions, SignatureStatus, Verifier};
use clap::Parser;
use std::path::PathBuf;

/// Verify the signatures of the segments in an AFF container.
///
/// Exits with 1 when a signature does not verify or cannot be checked, or when a signed image has a
/// page, a page size or an image size without a signature.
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
    let mut results = verifier.verify_all().peekable();

    if results.peek().is_none() {
        println!("no signature segments found");
        return Ok(());
    }

    let mut bad = false;
    for result in results {
        let (name, status) = result?;
        println!("{status:?}\t{name}");
        bad |= match status {
            SignatureStatus::Good | SignatureStatus::BillOfMaterials => false,
            // Of the segments without a signature, AFFLIB's `affverify` rejects only the pages.
            // The sizes count here too: a page size or an image size that someone changed, and
            // whose signature they removed, changes the content and would show nowhere else.
            SignatureStatus::MissingSignature => decides_content(&name),
            _ => true,
        };
    }

    if bad {
        std::process::exit(1);
    }
    Ok(())
}

# `rsa-keys`

Reads the RSA keys that EFS and AFF use: private keys in PKCS#1 or PKCS#8, and the public key of an
X.509 certificate. The keys are the types of the [`rsa`](https://crates.io/crates/rsa) crate.

The input is evidence, so the crate reads what an investigator can meet:

- Keys of 384 to 16384 bits, which is what Windows makes. For a public key, `rsa` itself takes 1024
  to 8192 by default.
- Of a certificate, only the public key. A serial number, name or date that breaks the rules does
  not matter, and nothing checks the certificate's own signature.

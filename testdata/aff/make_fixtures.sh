#!/usr/bin/env bash
# Regenerates the AFF encryption and signature fixtures in this directory.
#
# Made for this repository (MIT/Apache-2.0, like the rest of it). Needs `openssl` (3.0.13 was used),
# the AFFLIB tools (3.7.20, package `afflib-tools`) and `python3`. The keys are random, so every run
# gives other files.
#
# The files are test keys. They protect nothing.
#
#   sealed.bin       an encrypted AFF1 image (passphrase `password`), sealed for the keys
#                    `recipient-1024`, `recipient-2048` and `recipient-4096`, in that order
#   signed.bin       an AFF1 image, signed with `recipient-2048`: every segment in mode 0, and the
#                    pages in mode 1 in the bill of materials (`affbom0`)
#   encrypted-signed.bin  an AFF1 image that is encrypted with AFFLIB's defaults (passphrase
#                    `password`), which compress the pages, and then signed with `recipient-2048`.
#                    AFFLIB encrypts the size of the image too
#   copied.bin       a copy of `signed.bin` that `affcopy` signed with `recipient-4096`: it has the
#                    signatures and the bill of materials of `signed.bin`, and a second bill
#   content.raw      the content of all four: two pages of 4096 bytes and a last one of 8 bytes
#   recipient-*.key  the private keys (PKCS#8, PEM), and *.crt their certificates
#   *-pkcs1.key      the same key as PKCS#1, and *-encrypted*.key both forms with a passphrase
#   ec.crt           a certificate whose key is not RSA
#   <segment>-<bits>.sig  the signature of a segment by `recipient-<bits>`; the tests put the
#                    segments together
#
# The images are not named `.aff`, which would put them in Git LFS.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

for bits in 1024 2048 4096; do
  openssl req -x509 -newkey "rsa:$bits" -nodes -keyout "recipient-$bits.key" \
    -out "recipient-$bits.crt" -days 36500 -subj "/CN=aff-test-$bits" 2>/dev/null
done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ec.pem -out ec.crt \
  -days 36500 -subj "/CN=aff-test-ec" 2>/dev/null
key=recipient-2048
openssl rsa -in $key.key -traditional -out $key-pkcs1.key 2>/dev/null
openssl pkcs8 -topk8 -in $key.key -out $key-encrypted.key -passout pass:password
openssl rsa -in $key.key -traditional -aes256 -out $key-encrypted-pkcs1.key \
  -passout pass:password 2>/dev/null

python3 -c 'import sys; sys.stdout.buffer.write(bytes(i * 7 % 251 for i in range(8192)) + b"ABCDEFGH")' \
  > content.raw

# `affconvert` encrypts while it writes: `affcrypto -e` of this version damages the file's header.
# The pages are not compressed (-x), so the size of the image can be told without the key.
AFFLIB_PASSPHRASE=password affconvert -q -x -s4k -o sealed.aff content.raw
affcrypto -A -C recipient-1024.crt -C recipient-2048.crt -C recipient-4096.crt -p password sealed.aff
mv sealed.aff sealed.bin

affconvert -q -s4k -o signed.aff content.raw
affsign -k $key.key -c $key.crt signed.aff
printf 'Copied by a second person <for a test>' |
  affcopy -n -k recipient-4096.key -c recipient-4096.crt signed.aff copied.aff
mv signed.aff signed.bin
mv copied.aff copied.bin

export AFFLIB_PASSPHRASE=password
affconvert -q -s4k -o encrypted-signed.aff content.raw
affsign -k $key.key -c $key.crt encrypted-signed.aff
unset AFFLIB_PASSPHRASE
mv encrypted-signed.aff encrypted-signed.bin

# sign <segment> <arg> <data> <bits> [<zeros>]: what AFFLIB signs is the name, a zero byte, `arg` and
# the data, which here ends with `zeros` zero bytes.
sign() {
  python3 - "$1" "$2" "$3" "${5:-0}" > signed-data <<'PY'
import struct, sys
name, arg, data, zeros = sys.argv[1:]
data = data.encode() + bytes(int(zeros))
sys.stdout.buffer.write(name.encode() + b"\0" + struct.pack(">I", int(arg)) + data)
PY
  openssl dgst -sha256 -sign "recipient-$4.key" -out "$1-$4.sig" signed-data
}
sign hello 123 world 1024
sign hello 123 world 2048
sign hello 123 world 4096
sign page0 0 ABCDEFGH 2048
sign seg0 0 ABCDEFGH 2048
sign page1 0 "" 2048 4096

rm -f "$here"/*.{bin,raw,key,crt,sig}
install -m 644 ./*.bin ./*.raw ./*.key ./*.crt ./*.sig "$here"
ls -l "$here"

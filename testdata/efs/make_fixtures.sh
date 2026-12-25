#!/usr/bin/env bash
# Regenerates the EFS key fixtures in this directory.
#
# Made for this repository (MIT/Apache-2.0, like the rest of it). Needs `openssl` (3.0.13 was used,
# with its legacy provider), `certutil` and `pk12util` (NSS 3.98, package `libnss3-tools`) and
# `python3`. The keys are random, so every run gives other files: `thumbprints.txt` has the values
# that the tests compare with, as OpenSSL computes them.
#
# The files are test keys. They protect nothing.
#
#   <name>.p8, <name>.crt   a private key (PKCS#8) and its self-signed certificate, both DER
#   <name>.pfx              what the tests open; the password is `password` unless the name says
#                           otherwise
#   a-prf-sha1.p8           key `a`, encrypted with PBES2 whose PBKDF2 uses HMAC-SHA1
#   fek-<name>.bin          an EFS file encryption key encrypted for key <name>, in the byte order
#                           of the `$EFS` attribute (reversed)
#   sector-<cipher>.bin     512 bytes counting up from 0, encrypted as the second sector of a file;
#                           the key is 32 bytes 0x42 for AES-256, and the bytes 1 to 24 for 3DES
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

# new_key <name> <openssl req -newkey argument>...
new_key() {
  local name="$1"
  shift
  openssl req -x509 "$@" -nodes -keyout "$name.key" -out "$name.pem" -days 36500 \
    -subj "/CN=efs-test-$name" 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in "$name.key" -outform DER -out "$name.p8"
  openssl x509 -in "$name.pem" -outform DER -out "$name.crt"
  echo "$name $(openssl x509 -in "$name.pem" -noout -fingerprint -sha1 \
    | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f')" >> thumbprints.txt
}
new_key a -newkey rsa:1024
new_key b -newkey rsa:2048
new_key rsa512 -newkey rsa:512 -sha1
new_key ec -newkey ec -pkeyopt ec_paramgen_curve:P-256
# A second certificate for key `a`, with a serial number that RFC 5280 forbids twice over: it is
# negative and longer than 20 bytes.
openssl req -x509 -key a.key -set_serial "-0x$(printf '7f%.0s' {1..30})" -days 36500 \
  -subj "/CN=efs-test-odd-serial" -outform DER -out odd-serial.crt
echo "odd-serial $(openssl dgst -sha1 -r odd-serial.crt | cut -d' ' -f1)" >> thumbprints.txt

# pfx <file> <key name> <password> <openssl pkcs12 option>...
pfx() {
  local file="$1" key="$2" password="$3"
  shift 3
  openssl pkcs12 -export -inkey "$key.key" -in "$key.pem" -name "$key" \
    -passout "pass:$password" -out "$file.pfx" "$@"
}
# The schemes of RFC 7292: a 3DES key bag and an RC2-40 certificate bag, as Windows writes them,
# then 128-bit RC2, then 3DES with two keys, then RC4 with 128 and with 40 bits.
pfx legacy a password -legacy
pfx rc2-128 a password -legacy -keypbe PBE-SHA1-RC2-128 -certpbe PBE-SHA1-RC2-128
pfx 2des a password -legacy -keypbe PBE-SHA1-2DES -certpbe PBE-SHA1-2DES
pfx rc4 a password -legacy -keypbe PBE-SHA1-RC4-128 -certpbe PBE-SHA1-RC4-128
pfx rc4-40 a password -legacy -keypbe PBE-SHA1-RC4-40 -certpbe PBE-SHA1-RC4-40
# PBES2: the default of OpenSSL 3 (AES-256, SHA-256 MAC), then the other ciphers and MACs.
pfx pbes2 a password
pfx pbes2-sha384 a password -keypbe aes-128-cbc -certpbe aes-192-cbc -macalg sha384
pfx pbes2-sha512 a password -keypbe des-ede3-cbc -certpbe aes-256-cbc -macalg sha512
pfx no-mac a password -nomac
pfx no-cert a password -nocerts
pfx ec ec password
pfx rsa512 rsa512 password -legacy
# One iteration, so that the tests can damage these byte by byte and stay fast.
pfx fast a password -iter 1
pfx fast-legacy a password -iter 1 -legacy
pfx empty-password a ''
pfx empty-password-legacy a '' -legacy
# U+00E4, U+20AC and U+1F511, which is a surrogate pair in UTF-16. The bytes are written out,
# because bash turns \u into something else when the locale is not UTF-8.
unicode=$'p\xc3\xa4ss\xe2\x82\xac\xf0\x9f\x94\x91'
pfx unicode-password a "$unicode"
pfx unicode-password-legacy a "$unicode" -legacy

openssl pkcs8 -topk8 -in a.key -outform DER -out a-prf-sha1.p8 -v2 aes-256-cbc \
  -v2prf hmacWithSHA1 -passout pass:password

# NSS (Firefox, Thunderbird) writes BER: indefinite lengths, and octet strings in pieces.
mkdir nss
certutil -N -d sql:nss --empty-password
pk12util -i pbes2.pfx -d sql:nss -W password >/dev/null
pk12util -o nss.pfx -n a -d sql:nss -W password >/dev/null
# The same with the two RC4 schemes, which NSS writes only when asked: 128 bits for the key bag
# and 40 bits for the certificate bag.
pk12util -o nss-rc4.pfx -n a -d sql:nss -W password >/dev/null \
  -c 'PKCS #12 V2 PBE With SHA-1 And 128 Bit RC4' -C 'PKCS #12 V2 PBE With SHA-1 And 40 Bit RC4'

# The FEK structure (MS-EFSR 2.2.2.1.5) for AES-256 with a key of 32 bytes 0x42.
python3 - <<'PY'
import struct
open("fek.plain", "wb").write(struct.pack("<IIII", 32, 256, 0x6610, 0) + b"\x42" * 32)
PY
for key in a rsa512; do
  openssl pkeyutl -encrypt -pubin -inkey <(openssl pkey -in $key.key -pubout) \
    -pkeyopt rsa_padding_mode:pkcs1 -in fek.plain -out fek.big-endian
  python3 -c 'import sys; sys.stdout.buffer.write(sys.stdin.buffer.read()[::-1])' \
    < fek.big-endian > "fek-$key.bin"
done

# The initialization vector of a sector is a constant plus the offset of the sector in the file.
python3 -c 'import sys; sys.stdout.buffer.write(bytes(i % 256 for i in range(512)))' > sector.plain
iv() { python3 -c 'import sys; print("".join((int(c, 16) + 512).to_bytes(8, "little").hex() for c in sys.argv[1:]))' "$@"; }
openssl enc -aes-256-cbc -nopad -in sector.plain -out sector-aes256.bin \
  -K "$(printf '42%.0s' {1..32})" -iv "$(iv 5816657be9161312 1989adbe44918961)"
openssl enc -des-ede3-cbc -nopad -in sector.plain -out sector-3des.bin \
  -K "$(printf '%02x' {1..24})" -iv "$(iv 169119629891ad13)"

rm -f "$here"/*.{p8,crt,pfx,bin,txt}
install -m 644 ./*.p8 ./*.crt ./*.pfx ./*.bin thumbprints.txt "$here"
ls -l "$here"

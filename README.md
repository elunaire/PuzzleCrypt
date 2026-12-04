# PuzzleCrypt

PuzzleCrypt is an experimental file-encryption prototype. It wraps a file in two independently keyed encryption layers and, between them, splits the inner ciphertext into variable-size fragments mixed with decoys and shuffled by a keyed permutation.

It is a research / teaching project. It is **not** audited and should not be used to protect real data. For production use, prefer established tools such as `age`, GnuPG or `7z` with AES-256.

---

## What PuzzleCrypt actually provides

The security of PuzzleCrypt rests **entirely** on standard primitives:

- AES-256 (GCM in Python, CTR + HMAC-SHA256 in Bash);
- a password-based key derivation function (scrypt in Python, PBKDF2-SHA256 in Bash).

The fragmentation / permutation step does **not** add cryptographic strength on its own. Its role is narrower: guarantee that **no structural information** (compression headers, stream start, fragment order, sizes, file names, timestamps) is observable outside the encryption layers. Without both passwords, an `.pzc` file is a uniformly random-looking blob with no recognizable format.

### What it does not claim

- No post-quantum security. AES-256 is generally considered to keep a comfortable margin against known quantum attacks (Grover), but this is a property of AES, not of PuzzleCrypt.
- No information-theoretic security.
- No added security if a password is weak: both layers can be brute-forced like any password-based encryption.
- The idea that "decrypting the pieces is not solving the puzzle" only holds while the permutation key stays secret. Since that key is derived from the same passwords, anyone who recovers both passwords recovers everything.

---

## Lessons from v0

The first version (`python/PuzzleCryptGUI_v0.py`, `bash/PuzzleCrypt.sh`) was analysed on a real sample (`enc tests/`). Without any password it was possible to:

- read the outer archive header in clear (py7zr did not encrypt it despite `header_encryption=True`): names, sizes and CRC32 of every fragment;
- recover the **complete permutation** from the fragment modification timestamps (renaming a file keeps its mtime);
- obtain a fast offline test for password 1, because the permutation was seeded with `SHA256(P1)`, about a million times cheaper to test than the 7zAES KDF.

The fragmentation layer of v0 therefore provided no protection and even weakened password 1. **v0 is kept for reference only.** Its `.pzc` files are not compatible with v1.

---

## v1 architecture

```text
Original file
  │  raw LZMA2 (no header, no magic, no stored properties)
  │  + original name + random padding (rounded to 4 KiB)
  ▼
Layer 1: AES-256, key from password 1 (+ authentication)
  │
  ▼
Split into 96-160 variable-size fragments
+ 15-35 % random decoy fragments
  │
  ▼
Keyed permutation (key derived from password 1 AND password 2)
  │
  ▼
Layer 2: AES-256, key from password 2 (+ authentication)
  │   also protects: salt of layer 1, fragment count, fragment sizes
  ▼
<random name>.pzc
```

Everything is processed in memory (Python) or in a private temporary directory that is deleted afterwards (Bash). No fragment is ever written as a separate file in the output.

Visible in clear in a v1 `.pzc`: the salt of password 2, a nonce, and the total size (rounded by padding). Nothing else.

---

## Implementations

| | Python (`python/PuzzleCryptGUI_v1.py`) | Bash (`bash/PuzzleCrypt_v1.sh`) |
|---|---|---|
| Interface | Tkinter GUI | interactive menu or `enc` / `dec` arguments |
| Encryption | AES-256-GCM | AES-256-CTR + HMAC-SHA256 (encrypt-then-MAC) |
| Key derivation | scrypt (N=2^17, r=8, p=1), random 16-byte salt | PBKDF2-SHA256, 600 000 iterations, random 8-byte salt |
| Compression | LZMA2 raw (`lzma` module) | LZMA2 raw (`xz --format=raw`) |
| Dependencies | Python 3, `cryptography` | bash, OpenSSL ≥ 3, xz, coreutils |
| Speed (≈1 MB) | ≈ 1 s | ≈ 5-8 s |

The two formats are **not** interchangeable: a file encrypted with one version must be decrypted with the same one.

### Usage

Python:

```bash
pip install cryptography
python python/PuzzleCryptGUI_v1.py
```

Bash:

```bash
./bash/PuzzleCrypt_v1.sh                   # menu
./bash/PuzzleCrypt_v1.sh enc file.pdf      # passwords prompted
./bash/PuzzleCrypt_v1.sh dec 3f2a….pzc     # or set PZC_P1 / PZC_P2
```

Both passwords are required and must differ. Decryption produces `dec_<original name>` next to the archive.

---

## Known limitations

- Not audited; file format may change without notice.
- The whole file is loaded in memory (Python).
- The Bash version is slow, because the permutation spawns many `openssl` processes.
- No streaming, no multi-file archives, no key files.
- The output file name is random, so you must keep track of which `.pzc` is which.
- Decoys and padding increase the output size by about 15-40 %.

---

## Tested

- Round trip (text, random data, empty file) on both versions.
- Wrong password 1 and wrong password 2 are both rejected (authentication failure).
- Output entropy ≈ 7.996-7.997 bits/byte, no LZMA / 7z signature present.
- Two encryptions of the same file produce different outputs and sizes.

There is no automated test suite yet.

---

## Possible research directions

- Formal statement of what the fragmentation layer is supposed to achieve, and under which attacker model it adds anything beyond the two AES layers.
- Measuring structural leakage with real tooling (format detectors, statistical tests).
- Streaming implementation and a shared format between Python and Bash.

---

## Author

**Etienne Lemaire**. Experimental research prototype. License: research / proof-of-concept use only.

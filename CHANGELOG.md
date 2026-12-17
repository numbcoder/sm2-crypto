## [Unreleased]

## [0.4] - 2026-12-17

- Add `SM2Crypto.new(public_key: ...)` and `SM2Crypto.new(private_key: ..., password: ...)` to reuse a key across operations. Existing class calls keep their positional key arguments.
- **Breaking change**. `SM2Crypto` is now a class. Replace `include SM2Crypto` and `extend SM2Crypto` with explicit class or instance calls. Reopen the class with `class SM2Crypto`.
- Use native SM2 encryption and decryption when available on OpenSSL 3.0 or later. Preserve both binary ciphertext formats and the Ruby fallback.
- Use native SM2 signing and verification when available. Preserve raw input, SM3 with custom user IDs, and both signature encodings.
- Return lowercase hex from `sign`. Verification still accepts uppercase and mixed-case signatures.
- Make `SM2Crypto.za` private. Callers using `sm3_hash: true` continue to get automatic identity hashing.
- Accept PEM public and private keys alongside binary keys. Add `password:` for encrypted private keys and `format: :pem` for public key export.
- Reuse loaded OpenSSL SM2 key objects across all public and private key operations.
- Ship RBS signatures for the public API and test Ruby 4.0 in CI.
- Handle omitted point prefixes when the first coordinate starts with `04`. Retry the Ruby encryption step with fresh randomness if the derived mask is all zero.

## [0.3] - 2025-09-03

- Breaking change: rename `sm2_crypto` to `sm2-crypto` to fix rails autoload

## [0.2.2] - 2025-03-26

- Add ASN.1 DER format for sm2 sign and verify

## [0.2.0] - 2023-04-21

- Add sm2 sign and verify support

## [0.1.0] - 2023-03-27

- Initial release

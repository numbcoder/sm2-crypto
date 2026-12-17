# sm2-crypto

SM2 encryption, decryption, signing and verification for Ruby. All public and private key arguments accept binary keys, PEM strings or loaded OpenSSL keys.

## Installation

Use Ruby 2.7 or later and [OpenSSL 1.1.1 or later](https://docs.openssl.org/1.1.1/man7/SM2/) with SM2 and SM3 enabled.

With [OpenSSL 3.0 or later](https://docs.openssl.org/3.0/man7/migration_guide/#sm2-key-changes) and the [Ruby openssl gem 3.0.0 or later](https://github.com/ruby/openssl/blob/master/History.md#version-300), the library checks native SM2 encryption, raw signatures and SM3 signatures separately on first use. It keeps the Ruby implementation for unavailable operations, empty plaintext encryption and decryption, and legacy user IDs that OpenSSL cannot represent. Failed verification or decryption does not trigger a retry.

Check the Ruby extension and the OpenSSL library loaded at runtime with this command.

```shell
ruby -ropenssl -e 'puts OpenSSL::VERSION, OpenSSL::OPENSSL_LIBRARY_VERSION'
```

Add this line to your Gemfile:

```ruby
gem "sm2-crypto"
```

Or install it yourself via command line:

```shell
$ gem install sm2-crypto
```

## Usage

### Reuse a key with an instance

Pass exactly one of `public_key:` or `private_key:` to `SM2Crypto.new`. An instance loads a binary or PEM key once and reuses the resulting OpenSSL key. You can also pass an existing `OpenSSL::PKey` object.

```ruby
require "sm2-crypto"

sender = SM2Crypto.new(public_key: File.binread("public.pem"))
owner = SM2Crypto.new(private_key: File.binread("private.pem"), password: ENV.fetch("SM2_PASSWORD"))

message = "Hello, SM2!"
ciphertext = sender.encrypt(message)
owner.decrypt(ciphertext) # => "Hello, SM2!"

signature = owner.sign(message, sm3_hash: true)
sender.verify(message, signature, sm3_hash: true) # => true
owner.get_public_key(format: :pem)
```

Use `public_key:` for encryption and verification only, even when passing a full key pair. A `private_key:` instance also supports decryption, signing and public key export. Supply `password:` only when loading an encrypted private PEM. The instance does not store the password.

Instance methods take the same options as the class methods below, except that the key and password are supplied at initialization.

### Class methods

Existing calls such as `SM2Crypto.encrypt(public_key, message)` keep their positional key argument. If you previously used `include SM2Crypto` or `extend SM2Crypto`, replace unqualified calls such as `encrypt(key, data)` with `SM2Crypto.encrypt(key, data)`. `SM2Crypto` is now a class.

For repeated operations, load each key once with `OpenSSL::PKey.read`. Pass the password at load time for an encrypted private key. Native encryption, decryption, signing and verification reuse these objects directly.

```ruby
require "sm2-crypto"

public_key = OpenSSL::PKey.read(File.binread("public.pem"))
private_key = OpenSSL::PKey.read(File.binread("private.pem"), ENV.fetch("SM2_PASSWORD"))

ciphertext = SM2Crypto.encrypt(public_key, "Hello, SM2!")
SM2Crypto.decrypt(private_key, ciphertext) # => "Hello, SM2!"
```

`encrypt` and `verify` accept a public key or a complete SM2 key pair. `decrypt`, `sign` and `get_public_key` require a private key. All five methods accept the key pair returned by `OpenSSL::PKey::EC.generate("SM2")` directly.

### PEM keys

Pass the PEM contents as a string. Public keys use `PUBLIC KEY` (SPKI). Private keys can use `PRIVATE KEY` or `ENCRYPTED PRIVATE KEY` (PKCS#8), or `EC PRIVATE KEY` (SEC1).

```ruby
require "sm2-crypto"

private_pem = File.binread("private.pem")
password = ENV.fetch("SM2_PASSWORD")
public_pem = SM2Crypto.get_public_key(private_pem, password: password, format: :pem)

message = "Hello, SM2!"
ciphertext = SM2Crypto.encrypt(public_pem, message)
SM2Crypto.decrypt(private_pem, ciphertext, password: password) # => "Hello, SM2!"

signature = SM2Crypto.sign(private_pem, message, password: password, sm3_hash: true)
SM2Crypto.verify(public_pem, message, signature, sm3_hash: true) # => true
```

Omit `password:` for unencrypted private keys. Missing or incorrect passwords raise `OpenSSL::PKey::PKeyError` without prompting. `get_public_key` returns a 65-byte uncompressed point by default. Use `format: :pem` to export only the public key.

### Convert key formats

Use raw bytes as the common format. A private key is 32 bytes. An uncompressed public key is 65 bytes, including the leading `04`. Decode hex or Base64 before passing a key to the library.

```ruby
require "sm2-crypto"
require "base64"

priv = OpenSSL::PKey::EC.generate("SM2").private_key.to_s(2).rjust(32, "\0")
pub = SM2Crypto.get_public_key(priv)
bytes = pub # or priv

hex = bytes.unpack1("H*")
bytes = [hex].pack("H*")
base64 = Base64.strict_encode64(bytes)
bytes = Base64.strict_decode64(base64)
```

PEM contains a structured key. This example uses Ruby's openssl gem 3+ with OpenSSL 3+ and produces an **unencrypted** private PEM.

```ruby
a = OpenSSL::ASN1
alg = a.Sequence([a.ObjectId("id-ecPublicKey"), a.ObjectId("SM2")])

# Public key: binary ↔ PEM
spki = a.Sequence([alg, a.BitString(pub)])
public_pem = OpenSSL::PKey.read(spki.to_der).public_to_pem
pub = a.decode(OpenSSL::PKey.read(public_pem).public_to_der).value[1].value

# Private key: binary ↔ PEM
sec1 = a.Sequence([a.Integer(1), a.OctetString(priv)])
pkcs8 = a.Sequence([a.Integer(0), alg, a.OctetString(sec1.to_der)])
private_pem = OpenSSL::PKey.read(pkcs8.to_der).private_to_pem
der = OpenSSL::PKey.read(private_pem).private_to_der
priv = a.decode(a.decode(der).value[2].value).value[1].value
```

If you have the private key and only need the public PEM, use `SM2Crypto.get_public_key(priv, format: :pem)`.

### Encrypt and Decrypt

Both implementations use the same binary ciphertext format. The default is `C1C3C2`. Pass `cipher_mode: 0` to both methods for `C1C2C3`. A public key or ciphertext may omit the leading `04` byte on input.

```ruby
require 'sm2-crypto'

# Generate key pair
keypair = OpenSSL::PKey::EC.generate("SM2")
private_key = keypair.private_key.to_s(2)
public_key = keypair.public_key.to_octet_string(:uncompressed)

# Encrypt data
message = "Hello, SM2 encryption!"
encrypted_data = SM2Crypto.encrypt(public_key, message)
puts "Encrypted message: #{encrypted_data}"

# Decrypt data
decrypted_message = SM2Crypto.decrypt(private_key, encrypted_data)
puts "Decrypted message: #{decrypted_message}"
```

### Sign and Verify

Use `sm3_hash: true` for messages. It hashes the SM2 identity prefix and the message with SM3. The default `false` preserves the original raw input behavior without hashing.

`sign` returns lowercase hex for both fixed-width `r || s` (128 characters) and ASN.1 DER (`asn1: true`). `verify` accepts lowercase, uppercase and mixed-case hex, including signatures from earlier versions.

```ruby
message = "Hello, SM2 signature!"
# Sign
sign = SM2Crypto.sign(private_key, message)
# Verify
SM2Crypto.verify(public_key, message, sign)

# user_id should be a hex string, default: "31323334353637383132333435363738" which is equal to utf-8 string: "1234567812345678"
user_id = "31323334353637383132333435363738"
# sign with hash and user_id
sign = SM2Crypto.sign(private_key, message, sm3_hash: true, user_id: user_id)
# verify with hash and user_id
SM2Crypto.verify(public_key, message, sign, sm3_hash: true, user_id: user_id)

# sign with ASN.1 DER format output
sign = SM2Crypto.sign(private_key, message, asn1: true)
# Verify
SM2Crypto.verify(public_key, message, sign, asn1: true)
```

### Get Public Key from Private Key

```ruby
public_key = SM2Crypto.get_public_key(private_key)
```

## Contributing

Contributions to the project are welcome. Please fork the repository, create a feature branch, and submit a pull request. Be sure to add tests and update documentation as needed.

For bug reports and feature requests, please open an issue on the [GitHub repository](https://github.com/numbcoder/sm2-crypto/issues).

## License

sm2-crypto is released under the [MIT License](https://opensource.org/licenses/MIT).

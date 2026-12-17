# frozen_string_literal: true

require "minitest/autorun"
require "sm2-crypto"

class PEMTest < Minitest::Test
  # The same test key in binary, SPKI and PKCS#8, including on Ruby 2.7.
  PRIVATE_KEY = ["7df1cbe97d602cdf2cd5005a102e95ec0f3b50045efbaea2e8364b47c33c585a"].pack("H*")
  PUBLIC_PEM = <<~PEM
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAEVrbTItpxFOeYmSfcJ21idTCmN38g
    nX8CwjxduycXPxCZZn+8lb9QFy8D9F4BqD4pOzJmT7QlgBiIyEq7dneXXw==
    -----END PUBLIC KEY-----
  PEM
  PRIVATE_PEM = <<~PEM
    -----BEGIN PRIVATE KEY-----
    MEECAQAwEwYHKoZIzj0CAQYIKoEcz1UBgi0EJzAlAgEBBCB98cvpfWAs3yzVAFoQ
    LpXsDztQBF77rqLoNktHwzxYWg==
    -----END PRIVATE KEY-----
  PEM
  ENCRYPTED_PEM = <<~PEM
    -----BEGIN ENCRYPTED PRIVATE KEY-----
    MIGzMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBDg+1rgsFYGZPoRDI7T
    vsUSAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQDJX4vxs2AX1r1dhe
    RzOrrgRQ/qQVHmBSaEG+2nCIPtLkACF+//hnWY3K+ji3zBU7E++e/u9qIezPcT2S
    43VWYBG4JmOzHCYRFdOgcOXEhcCWNyY1sM7wO5cWrqhqX/lGNrA=
    -----END ENCRYPTED PRIVATE KEY-----
  PEM

  def test_public_key_formats
    binary = SM2Crypto.get_public_key(PRIVATE_KEY)
    [[PRIVATE_KEY, nil], [PRIVATE_PEM, nil], [ENCRYPTED_PEM, "secret"]].each do |key, password|
      assert_equal binary, SM2Crypto.get_public_key(key, password: password)
      pem = SM2Crypto.get_public_key(key, password: password, format: :pem)
      assert_equal PUBLIC_PEM, pem
      assert_kind_of OpenSSL::PKey::PKey, OpenSSL::PKey.read(pem)
    end
    assert_raises(ArgumentError) { SM2Crypto.get_public_key(PRIVATE_KEY, format: :unknown) }
  end

  def test_instances_load_pem_only_once_and_reuse_pkeys
    owner = SM2Crypto.new(private_key: ENCRYPTED_PEM, password: "secret")
    sender = SM2Crypto.new(public_key: PUBLIC_PEM)
    key = OpenSSL::PKey.read(PRIVATE_PEM)
    OpenSSL::PKey.stub(:read, ->(*) { flunk "key was reloaded" }) do
      loaded = SM2Crypto.new(private_key: key)
      assert_equal PUBLIC_PEM, owner.get_public_key(format: :pem)
      2.times do
        assert_equal "abc", owner.decrypt(sender.encrypt("abc"))
        assert sender.verify("abc", owner.sign("abc"))
        assert loaded.verify("abc", loaded.sign("abc"))
      end
    end
  end

  def test_instance_key_errors
    assert_raises(ArgumentError) { SM2Crypto.new(private_key: PUBLIC_PEM) }
    assert_raises(ArgumentError) { SM2Crypto.new(public_key: PRIVATE_PEM) }
    # Opaque PKeys may only report a missing private key when used.
    assert_raises(ArgumentError) { SM2Crypto.new(private_key: OpenSSL::PKey.read(PUBLIC_PEM)).sign("abc") }
    [nil, "wrong"].each do |password|
      assert_raises(OpenSSL::PKey::PKeyError) { SM2Crypto.new(private_key: ENCRYPTED_PEM, password: password) }
    end
  end

  def test_binary_and_pem_are_interchangeable
    message = "\x00\xffhello".b
    binary = SM2Crypto.get_public_key(PRIVATE_KEY)
    [0, 1].each do |mode|
      encrypted = SM2Crypto.encrypt(PUBLIC_PEM, message, cipher_mode: mode)
      assert_equal message, SM2Crypto.decrypt(PRIVATE_KEY, encrypted, cipher_mode: mode)
      encrypted = SM2Crypto.encrypt(binary, message, cipher_mode: mode)
      assert_equal message, SM2Crypto.decrypt(PRIVATE_PEM, encrypted, cipher_mode: mode)
      assert_equal message, SM2Crypto.decrypt(ENCRYPTED_PEM, encrypted, password: "secret", cipher_mode: mode)
    end

    options = { sm3_hash: true, user_id: "0102", asn1: true }
    signature = SM2Crypto.sign(ENCRYPTED_PEM, message, password: "secret", **options)
    assert SM2Crypto.verify(binary, message, signature, **options)
    assert SM2Crypto.verify(PUBLIC_PEM, message, signature, **options)
    assert SM2Crypto.verify(PUBLIC_PEM, message, SM2Crypto.sign(PRIVATE_PEM, message))
  end

  def test_sec1_private_keys
    key = OpenSSL::PKey::EC.generate("SM2")
    encrypted = key.to_pem(OpenSSL::Cipher.new("aes-256-cbc"), "secret")
    pem = SM2Crypto.get_public_key(encrypted, password: "secret", format: :pem)
    assert_equal key.public_key.to_octet_string(:uncompressed), SM2Crypto.get_public_key(key.to_pem)
    assert_equal "abc", SM2Crypto.decrypt(encrypted, SM2Crypto.encrypt(pem, "abc"), password: "secret")
    assert SM2Crypto.verify(pem, "abc", SM2Crypto.sign(key.to_pem, "abc"))
  end

  def test_pem_with_ruby_fallback
    SM2Crypto.const_get(:Native).stub(:available?, false) do
      ["", "abc"].each do |message|
        encrypted = SM2Crypto.encrypt(PUBLIC_PEM, message)
        assert_equal message, SM2Crypto.decrypt(ENCRYPTED_PEM, encrypted, password: "secret")
      end
    end
  end

  def test_loaded_keys_are_reused
    public_key = OpenSSL::PKey.read(PUBLIC_PEM)
    private_key = OpenSSL::PKey.read(ENCRYPTED_PEM, "secret")
    binary = SM2Crypto.get_public_key(PRIVATE_KEY)
    options = { sm3_hash: true, asn1: true, user_id: "1234" }

    OpenSSL::PKey.stub(:read, ->(*) { flunk "key was reloaded" }) do
      assert_equal binary, SM2Crypto.get_public_key(private_key)
      assert_equal PUBLIC_PEM, SM2Crypto.get_public_key(private_key, format: :pem)
      signature = SM2Crypto.sign(private_key, "abc", **options)
      assert SM2Crypto.verify(public_key, "abc", signature, **options)
      [0, 1].each do |mode|
        ciphertext = SM2Crypto.encrypt(public_key, "abc", cipher_mode: mode)
        assert_equal "abc", SM2Crypto.decrypt(private_key, ciphertext, cipher_mode: mode)
      end
    end
  end

  def test_native_operations_do_not_reencode_reused_keys
    public_key = OpenSSL::PKey.read(PUBLIC_PEM)
    private_key = OpenSSL::PKey.read(PRIVATE_PEM)
    ciphertext = SM2Crypto.encrypt(public_key, "first")
    assert_equal "first", SM2Crypto.decrypt(private_key, ciphertext)
    return unless SM2Crypto.const_get(:Native).available?

    fail_export = ->(*) { flunk "key was exported" }
    public_key.stub(:public_to_der, fail_export) do
      private_key.stub(:public_to_der, fail_export) do
        private_key.stub(:private_to_der, fail_export) do
          encrypted = SM2Crypto.encrypt(public_key, "second")
          assert_equal "second", SM2Crypto.decrypt(private_key, encrypted)
        end
      end
    end
  end

  def test_key_objects_with_ruby_fallback
    keypair = OpenSSL::PKey::EC.generate("SM2")
    assert_equal keypair.public_key.to_octet_string(:uncompressed), SM2Crypto.get_public_key(keypair)
    assert SM2Crypto.verify(keypair, "abc", SM2Crypto.sign(keypair, "abc"))
    assert_equal "abc", SM2Crypto.decrypt(keypair, SM2Crypto.encrypt(keypair, "abc"))

    SM2Crypto.const_get(:Native).stub(:available?, false) do
      [keypair, OpenSSL::PKey.read(PRIVATE_PEM)].each do |key|
        ["", "abc"].each do |message|
          assert_equal message, SM2Crypto.decrypt(key, SM2Crypto.encrypt(key, message))
        end
      end
    end
  end

  def test_rejects_incompatible_key_objects
    other = OpenSSL::PKey::EC.generate("prime256v1")
    public_key = OpenSSL::PKey.read(PUBLIC_PEM)
    ciphertext = SM2Crypto.encrypt(PUBLIC_PEM, "abc")
    assert_raises(ArgumentError) { SM2Crypto.encrypt(other, "abc") }
    signature = SM2Crypto.sign(PRIVATE_KEY, "abc", sm3_hash: true)
    assert_raises(ArgumentError) { SM2Crypto.verify(other, "abc", signature, sm3_hash: true) }
    [public_key, other].each do |key|
      assert_raises(ArgumentError) { SM2Crypto.sign(key, "abc") }
      assert_raises(ArgumentError) { SM2Crypto.get_public_key(key) }
      assert_raises(ArgumentError) { SM2Crypto.decrypt(key, ciphertext) }
    end
  end

  def test_missing_or_incorrect_password
    encrypted = SM2Crypto.encrypt(PUBLIC_PEM, "abc")
    [nil, "wrong"].each do |password|
      assert_raises(OpenSSL::PKey::PKeyError) { SM2Crypto.get_public_key(ENCRYPTED_PEM, password: password) }
      assert_raises(OpenSSL::PKey::PKeyError) { SM2Crypto.sign(ENCRYPTED_PEM, "abc", password: password) }
      assert_raises(OpenSSL::PKey::PKeyError) { SM2Crypto.decrypt(ENCRYPTED_PEM, encrypted, password: password) }
    end
  end

  def test_rejects_wrong_key_type_or_curve
    other = OpenSSL::PKey::EC.generate("prime256v1")
    if other.respond_to?(:public_to_pem)
      assert_raises(ArgumentError) { SM2Crypto.encrypt(other.public_to_pem, "abc") }
    end
    assert_raises(ArgumentError) { SM2Crypto.sign(other.to_pem, "abc") }
    assert_raises(ArgumentError) { SM2Crypto.get_public_key(PUBLIC_PEM) }
    assert_raises(ArgumentError) { SM2Crypto.encrypt(PRIVATE_PEM, "abc") }
    signature = SM2Crypto.sign(PRIVATE_KEY, "abc", sm3_hash: true)
    assert_raises(ArgumentError) { SM2Crypto.verify(PRIVATE_PEM, "abc", signature, sm3_hash: true) }
    assert_raises(OpenSSL::PKey::PKeyError) { SM2Crypto.sign("-----BEGIN PRIVATE KEY-----\ninvalid", "abc") }
  end
end

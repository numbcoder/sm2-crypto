# frozen_string_literal: true

require "minitest/autorun"
require "sm2-crypto"

class SignatureTest < Minitest::Test
  def setup
    @native = SM2Crypto.const_get(:Native)
    @key = OpenSSL::PKey::EC.generate("SM2")
    @private = @key.private_key.to_s(2)
    @public = @key.public_key.to_octet_string(:uncompressed)
  end

  def test_za_is_private
    assert SM2Crypto.singleton_class.private_method_defined?(:za)
  end

  def test_native_and_ruby_signatures_are_interchangeable
    [false, true].each do |hash|
      if OpenSSL::OPENSSL_LIBRARY_VERSION.start_with?("OpenSSL 1.") || !@key.respond_to?(:sign_raw)
        refute @native.signatures?(hash, "00ff4142")
        next
      end

      assert @native.signatures?(hash, "00ff4142")
      [false, true].each do |asn1|
        options = { sm3_hash: hash, asn1: asn1, user_id: "00ff4142" }
        pattern = asn1 ? /\A30[0-9a-f]+\z/ : /\A[0-9a-f]{128}\z/
        ["", "abc", "\xff".b * 32, Random.bytes(33), Random.bytes(8192)].each do |message|
          signature = SM2Crypto.sign(@key, message, **options)
          assert_match(pattern, signature)
          ruby_signature = @native.stub(:signatures?, false) do
            assert SM2Crypto.verify(@public, message, signature, **options)
            SM2Crypto.sign(@private, message, **options)
          end
          assert_match(pattern, ruby_signature)
          assert SM2Crypto.verify(@key, message, ruby_signature, **options)
        end
      end
    end
  end

  def test_user_id_only_applies_with_sm3
    ["", "1234", "31323334353637383132333435363738"].each do |id|
      signature = SM2Crypto.sign(@private, "abc", sm3_hash: true, user_id: id)
      assert SM2Crypto.verify(@public, "abc", signature, sm3_hash: true, user_id: id)
      refute SM2Crypto.verify(@public, "abc", signature, sm3_hash: true, user_id: "abcd")
      refute SM2Crypto.verify(@public, "abc!", signature, sm3_hash: true, user_id: id)
    end
    signature = SM2Crypto.sign(@private, "abc", user_id: "1234")
    assert SM2Crypto.verify(@public, "abc", signature, user_id: "abcd")
    refute SM2Crypto.verify(@public, "abc!", signature)
  end

  def test_native_signing_uses_loaded_keys_without_exporting_private_material
    return unless @native.signatures?(true, "0102") && @native.signatures?(false, nil)

    private_key = OpenSSL::PKey.read(@key.to_pem)
    public_key = OpenSSL::PKey.read(@key.public_to_pem)
    private_key.stub(:private_to_der, -> { flunk "private key was exported" }) do
      [false, true].each do |hash|
        signature = SM2Crypto.sign(private_key, "abc", sm3_hash: hash)
        assert SM2Crypto.verify(public_key, "abc", signature, sm3_hash: hash)
      end
    end
  end

  def test_legacy_id_encoding_never_disables_sm3
    [nil, "f", "ab" * 8191].each do |id|
      signature = SM2Crypto.sign(@private, "abc", sm3_hash: true, user_id: id)
      assert SM2Crypto.verify(@public, "abc", signature, sm3_hash: true, user_id: id)
      refute SM2Crypto.verify(@public, "abc", signature)
    end
  end

  def test_invalid_signatures_are_rejected
    ["", "0" * 128, "z" * 128].each do |signature|
      refute SM2Crypto.verify(@public, "abc", signature)
      refute SM2Crypto.verify(@public, "abc", signature, asn1: true)
    end
  end
end

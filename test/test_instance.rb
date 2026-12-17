# frozen_string_literal: true

require "minitest/autorun"
require "sm2-crypto"

class InstanceTest < Minitest::Test
  def setup
    @pair = OpenSSL::PKey::EC.generate("SM2")
    @private = @pair.private_key.to_s(2)
    @public = @pair.public_key.to_octet_string(:uncompressed)
  end

  def test_class_methods_still_take_positional_keys
    SM2Crypto.stub(:new, ->(*) { flunk "class method created an instance" }) do
      ciphertext = SM2Crypto.encrypt(@public, "abc")
      assert_equal "abc", SM2Crypto.decrypt(@private, ciphertext)
      assert SM2Crypto.verify(@public, "abc", SM2Crypto.sign(@private, "abc"))
      assert_equal @public, SM2Crypto.get_public_key(@private)
      assert_equal 32, SM2Crypto.kdf("abc", 32).size
    end
  end

  def test_class_and_instance_interoperate
    sender = SM2Crypto.new(public_key: @public)
    owner = SM2Crypto.new(private_key: @private)
    assert_instance_of SM2Crypto, owner
    assert_equal @public, owner.get_public_key

    [0, 1].each do |mode|
      ciphertext = SM2Crypto.encrypt(@public, "abc", cipher_mode: mode)
      assert_equal "abc", owner.decrypt(ciphertext, cipher_mode: mode)
      ciphertext = sender.encrypt("abc", cipher_mode: mode)
      assert_equal "abc", SM2Crypto.decrypt(@private, ciphertext, cipher_mode: mode)
    end

    [false, true].product([false, true]).each do |hash, asn1|
      options = { sm3_hash: hash, user_id: "00ff", asn1: asn1 }
      signature = SM2Crypto.sign(@private, "abc", **options)
      assert sender.verify("abc", signature, **options)
      assert SM2Crypto.verify(@public, "abc", owner.sign("abc", **options), **options)
      refute sender.verify("xyz", signature, **options)
    end
  end

  def test_only_one_key_and_the_selected_role_are_allowed
    assert_raises(ArgumentError) { SM2Crypto.new }
    assert_raises(ArgumentError) { SM2Crypto.new(public_key: @public, private_key: @private) }
    assert_raises(ArgumentError) { SM2Crypto.new(public_key: @public, password: "secret") }
    assert_raises(ArgumentError) { SM2Crypto.new(public_key: OpenSSL::PKey::EC.generate("prime256v1")) }

    sender = SM2Crypto.new(public_key: @pair)
    owner = SM2Crypto.new(private_key: @pair)
    ciphertext = sender.encrypt("abc")
    assert_equal "abc", owner.decrypt(ciphertext)
    assert sender.verify("abc", owner.sign("abc"))
    assert_raises(ArgumentError) { sender.decrypt(ciphertext) }
    assert_raises(ArgumentError) { sender.sign("abc") }
    assert_raises(ArgumentError) { sender.get_public_key }
  end

  def test_invalid_binary_private_keys
    ["", "\0".b, "\xff".b * 32, @public].each do |key|
      assert_raises(ArgumentError) { SM2Crypto.new(private_key: key) }
    end
  end

  def test_reuse_and_ruby_fallback_with_short_keys
    native = SM2Crypto.const_get(:Native)
    owner = SM2Crypto.new(private_key: "\x0b".b)
    sender = SM2Crypto.new(public_key: owner.get_public_key[1, 64])

    OpenSSL::PKey.stub(:read, ->(*) { flunk "binary key was reloaded" }) do
      ciphertext = owner.encrypt("abc")
      signature = owner.sign("abc", sm3_hash: true)
      native.stub(:available?, false) do
        assert_equal "abc", owner.decrypt(ciphertext)
        assert_equal "", owner.decrypt(sender.encrypt(""))
        ciphertext = sender.encrypt("abc")
      end
      native.stub(:signatures?, false) do
        assert sender.verify("abc", signature, sm3_hash: true)
        signature = owner.sign("abc", sm3_hash: true)
      end
      assert_equal "abc", owner.decrypt(ciphertext)
      assert owner.verify("abc", signature, sm3_hash: true)
    end
  end
end

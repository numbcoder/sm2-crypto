# frozen_string_literal: true

require "minitest/autorun"
require "sm2-crypto"
require "base64"
require "securerandom"

class SM2CryptoTest < Minitest::Test
  SM2_PRIVATE_KEY = ["7DF1CBE97D602CDF2CD5005A102E95EC0F3B50045EFBAEA2E8364B47C33C585A"].pack("H*")
  SM2_PUBLIC_KEY = ["0456B6D322DA7114E7989927DC276D627530A6377F209D7F02C23C5DBB27173F1099667FBC95BF50172F03F45E01A83E293B32664FB425801888C84ABB7677975F"].pack("H*")

  SM2_DATA = "abc1234XYZ@%& 你好，世界！"
  SM2_ENCRYPTED_DATA = "BFTtp/3xFw25H/JV9KQ4z8U9GMoIpfWSoyuPtn387bSxWbp8zcjoxURo5pqZb55VzSrAypcmM32WqKjJLJRqUaj/JTG+7IhRm9wFkAbqIQTbMkB89/6AWYIM8zL72mQUGS9s6vQS2dewYsbuYWZzH512ipRY743zh52lIyMof/ik"

  def test_encrypt_and_decrypt
    encrypted_data = SM2Crypto.encrypt(SM2_PUBLIC_KEY, SM2_DATA)
    decrypted_data = SM2Crypto.decrypt(SM2_PRIVATE_KEY, encrypted_data)
    assert_equal SM2_DATA, decrypted_data.force_encoding("UTF-8")

    decrypted_data2 = SM2Crypto.decrypt(SM2_PRIVATE_KEY, ::Base64.decode64(SM2_ENCRYPTED_DATA))
    assert_equal SM2_DATA.bytes, decrypted_data2.bytes
  end

  def test_option_cipher_mode
    encrypted_data = SM2Crypto.encrypt(SM2_PUBLIC_KEY, SM2_DATA, cipher_mode: 0)
    decrypted_data = SM2Crypto.decrypt(SM2_PRIVATE_KEY, encrypted_data, cipher_mode: 0)
    assert_equal SM2_DATA, decrypted_data.force_encoding("UTF-8")
  end

  def test_cipher_interoperability
    native = SM2Crypto.const_get(:Native)
    if OpenSSL::OPENSSL_LIBRARY_VERSION.start_with?("OpenSSL 1.") || !OpenSSL::PKey::PKey.method_defined?(:encrypt)
      refute native.available?
      return
    end

    assert native.available?
    [0, 1].each do |mode|
      message = "\0\xff".b * 32
      legacy = native.stub(:available?, false) { SM2Crypto.encrypt(SM2_PUBLIC_KEY, message, cipher_mode: mode) }
      encrypted = SM2Crypto.stub(:kdf, ->(*) { flunk "unexpected Ruby KDF" }) do
        assert_equal message, SM2Crypto.decrypt(SM2_PRIVATE_KEY, legacy, cipher_mode: mode)
        SM2Crypto.encrypt(SM2_PUBLIC_KEY, message, cipher_mode: mode)
      end
      assert_equal 97 + message.bytesize, encrypted.bytesize
      native.stub(:available?, false) do
        assert_equal message, SM2Crypto.decrypt(SM2_PRIVATE_KEY, encrypted, cipher_mode: mode)
      end
    end
  end

  def test_empty_and_tampered_messages
    ["", "hello"].each do |message|
      encrypted = SM2Crypto.encrypt(SM2_PUBLIC_KEY, message)
      assert_equal 97 + message.bytesize, encrypted.bytesize
      assert_equal message, SM2Crypto.decrypt(SM2_PRIVATE_KEY, encrypted)
      encrypted.setbyte(65, encrypted.getbyte(65) ^ 1)
      assert_raises(ArgumentError) { SM2Crypto.decrypt(SM2_PRIVATE_KEY, encrypted) }
    end
  end

  def test_omitted_prefix_when_x_starts_with_04
    ciphertext = Base64.strict_decode64("BNlWzDDGnss5aqTjkjtSKxLv/pNuBOW5O/z0GZgJVED7mMDgkFFrqz28g2d26/88Q825OvkFi3pZdtcjpyhXgjF7Ie4dlu4MIDn+od/aZcmmsys+HyY4leipIEOXBsO2jc/G+F42")
    assert_equal "prefix", SM2Crypto.decrypt(SM2_PRIVATE_KEY, ciphertext)
  end

  def test_short_private_key
    # The x coordinate of 11 * G starts with 04, just like the point prefix.
    key = "\x0b".b
    public_key = SM2Crypto.get_public_key(key)[1, 64]
    assert_equal 4, public_key.getbyte(0)
    assert_equal "abc", SM2Crypto.decrypt(key, SM2Crypto.encrypt(public_key, "abc"))
  end

  def test_native_ciphertext_pads_short_coordinates
    # Known OpenSSL ciphertext with a 31-byte y coordinate.
    der = Base64.strict_decode64("MHACIQCSnkppA3iDbXSxMIE6Y6rC/n1go8plsdC9WnCzdWAuZQIgAP30Nu8g9ETDMJxezy/2gJb6TnD5HFwxjFUAB1/8/GoEIG+e6He7WgHb4PyxMP5LGiojRdNWxGWIXydFhUr1LqIBBAercsu1tCPZ")
    key = Minitest::Mock.new
    key.expect(:encrypt, der, ["padding"])
    encrypted = SM2Crypto.const_get(:Native).encrypt(key, "padding", 1)
    assert_equal 0, encrypted.getbyte(33)
    assert_equal "padding", SM2Crypto.decrypt(SM2_PRIVATE_KEY, encrypted)
  end

  def test_zero_mask_retries_with_fresh_randomness
    inputs = []
    kdf = SM2Crypto.method(:kdf)
    mask = lambda do |input, size|
      inputs << input
      inputs.size == 1 ? Array.new(size, 0) : kdf.call(input, size)
    end
    encrypted = SM2Crypto.const_get(:Native).stub(:available?, false) do
      SM2Crypto.stub(:kdf, mask) { SM2Crypto.encrypt(SM2_PUBLIC_KEY, "abc") }
    end
    refute_equal inputs[0], inputs[1]
    assert_equal "abc", SM2Crypto.decrypt(SM2_PRIVATE_KEY, encrypted)
  end

  def test_encrypt_and_decrypt_long_data
    msg = SecureRandom.alphanumeric(rand(1000..10_000))
    encrypted_data = SM2Crypto.encrypt(SM2_PUBLIC_KEY, msg)
    decrypted_data = SM2Crypto.decrypt(SM2_PRIVATE_KEY, encrypted_data)
    assert_equal msg, decrypted_data
  end

  def test_encrypt_and_decrypt_with_padding
    # public_key not start with "\x04"
    public_key = ["56B6D322DA7114E7989927DC276D627530A6377F209D7F02C23C5DBB27173F1099667FBC95BF50172F03F45E01A83E293B32664FB425801888C84ABB7677975F"].pack("H*")
    encrypted_data = SM2Crypto.encrypt(public_key, SM2_DATA)
    decrypted_data = SM2Crypto.decrypt(SM2_PRIVATE_KEY, encrypted_data)
    assert_equal SM2_DATA, decrypted_data.force_encoding("UTF-8")

    # encrypted_data not start with "\x04"
    decrypted_data2 = SM2Crypto.decrypt(SM2_PRIVATE_KEY, encrypted_data[1, encrypted_data.size - 1])
    assert_equal SM2_DATA, decrypted_data2.force_encoding("UTF-8")
  end

  def test_generate_keypairs
    keypair = OpenSSL::PKey::EC.generate("SM2")
    private_key = keypair.private_key.to_s(2)
    public_key = keypair.public_key.to_octet_string(:uncompressed)

    msg = SecureRandom.random_bytes(rand(10..100))
    encrypted_data = SM2Crypto.encrypt(public_key, msg)
    decrypted_data = SM2Crypto.decrypt(private_key, encrypted_data)
    assert_equal msg, decrypted_data
  end

  def test_base64
    private_key = Base64.decode64("1F2NPo0cF9grhuBNIvH+9vpAC/itfBZjuE2uIYhmaFE=\n")
    msg = "abc"
    encrypted_data = "BKpGCI/L1mrP0iFDbmB/ykCWWUnrC+5OuXa7/nyFi86yz33NhVvR+JrPml1fLVISFNsMennZNCMZ4uN4mzngBMhldVQJwszbmYys3d5fZ+EJ7ZJXz1uWRKwE7on574SbTCc5zw=="
    decrypted_data = SM2Crypto.decrypt(private_key, Base64.decode64(encrypted_data))
    assert_equal msg, decrypted_data
  end

  def test_get_publick_key
    public_key = SM2Crypto.get_public_key(SM2_PRIVATE_KEY)
    assert_equal SM2_PUBLIC_KEY, public_key

    keypair = OpenSSL::PKey::EC.generate("SM2")
    private_key = keypair.private_key.to_s(2)
    public_key = keypair.public_key.to_bn.to_s(2)
    assert_equal public_key, SM2Crypto.get_public_key(private_key)
  end

  def test_sign_and_verify
    msg = "abc"
    sign = SM2Crypto.sign(SM2_PRIVATE_KEY, msg)
    assert_match(/\A[0-9a-f]{128}\z/, sign)
    assert_equal true, SM2Crypto.verify(SM2_PUBLIC_KEY, msg, sign)

    cjk_msg = "abc1234XYZ@%& 你好，世界！#{SecureRandom.alphanumeric(rand(1000..10_000))}"
    sign2 = SM2Crypto.sign(SM2_PRIVATE_KEY, cjk_msg)
    assert_equal true, SM2Crypto.verify(SM2_PUBLIC_KEY, cjk_msg, sign2)
  end

  def test_verify_legacy_signature_in_any_case
    # Generated by sm2-crypto 0.3.0 with uppercase r and lowercase s.
    signature = "35862403C91D655C324254E855D855D968A3F06C17441BC3925DC70D33F4EE70" \
                "4e481f1e2564d399e9e9502583e82fd737c43df257e0911f16086b5857ebf98f"
    [signature, signature.upcase, signature.downcase].each do |hex|
      assert SM2Crypto.verify(SM2_PUBLIC_KEY, "abc", hex, sm3_hash: true)
    end
  end

  def test_sign_and_verify_with_hash
    msg = "abc"
    user_id = "313233343536373831323334353637AA"
    sign = SM2Crypto.sign(SM2_PRIVATE_KEY, msg, sm3_hash: true, user_id: user_id)
    assert_equal true, SM2Crypto.verify(SM2_PUBLIC_KEY, msg, sign, sm3_hash: true, user_id: user_id)

    cjk_msg = "abc1234XYZ@%& 你好，世界！#{SecureRandom.alphanumeric(rand(1000..10_000))}"
    sign2 = SM2Crypto.sign(SM2_PRIVATE_KEY, cjk_msg, sm3_hash: true)
    assert_equal true, SM2Crypto.verify(SM2_PUBLIC_KEY, cjk_msg, sign2, sm3_hash: true)
  end

  def test_sign_and_verify_with_asn1
    30.times do
      msg = SecureRandom.alphanumeric(rand(1..100))
      sign = SM2Crypto.sign(SM2_PRIVATE_KEY, msg, asn1: true)
      verified = SM2Crypto.verify(SM2_PUBLIC_KEY, msg, sign, asn1: true)
      assert_equal true, verified
    end
  end

  def test_sign_and_verify_with_asn1_and_hash
    msg = "z0I15DTbsWjF"
    signs = %w[
      304402203bd708d89b9728af3939f77df68bd4c2bc3038cb5de92bfdfd11468165caa87302204136f5345177d1eb663e33c18922fed5440dec0cc68b3c39def76b87ef77d177
      3045022100e84b35c282ec4afbf337fff6e978c99fd3126745f436f8abd3cc897b0c784d160220482aecc68fe47334385ac98af508ea589b11d0d22d4ac065d663bd1034eafd38
      3045022100f10f4403dc670ceb30ae7b15c9ea06f01274fc8c796060ea39ae3d0eab37e310022049eef876e073d0595c6444cc3b23917948da706755a6a38a1f23e3841c67a279
      3046022100f9762c583bef7331a7a16295d98c3413fa4fd7e579ace06842956ca9ce385752022100819eac8da0b92c5babacad868f3fe7af118bf1cbbc59c2629f54e8db925c7e4e
    ]
    signs.each do |sign|
      assert_equal true, SM2Crypto.verify(SM2_PUBLIC_KEY, msg, sign, sm3_hash: true, asn1: true)
      assert SM2Crypto.verify(SM2_PUBLIC_KEY, msg, sign.upcase, sm3_hash: true, asn1: true)
    end
  end
end

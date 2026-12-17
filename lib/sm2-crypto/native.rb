# frozen_string_literal: true

class SM2Crypto
  module Native
    module_function

    def available?
      return @available if defined?(@available)

      @available = supported?
    end

    def openssl3?
      OpenSSL::OPENSSL_LIBRARY_VERSION[/\AOpenSSL (\d+)/, 1].to_i >= 3
    end

    # Probe once, independently of the caller's keys and ciphertext.
    def supported?
      return false unless openssl3?
      return false unless OpenSSL::PKey::PKey.method_defined?(:encrypt) && OpenSSL::PKey::PKey.method_defined?(:decrypt)

      key = OpenSSL::PKey.generate_key("SM2")
      key.decrypt(key.encrypt("SM2")) == "SM2"
    rescue OpenSSL::OpenSSLError
      false
    end

    # OpenSSL uses DER SEQUENCE { x INTEGER, y INTEGER, c3 OCTET STRING, c2 OCTET STRING }.
    def encrypt(key, data, cipher_mode)
      x, y, c3, c2 = OpenSSL::ASN1.decode(key.encrypt(data)).value
      c1 = "\x04".b + x.value.to_s(2).rjust(32, "\0") + y.value.to_s(2).rjust(32, "\0")
      cipher_mode == 0 ? c1 + c2.value + c3.value : c1 + c3.value + c2.value
    end

    def decrypt(key, c1, c2, c3)
      der = OpenSSL::ASN1.Sequence([
        OpenSSL::ASN1.Integer(OpenSSL::BN.new(c1[1, 32], 2)),
        OpenSSL::ASN1.Integer(OpenSSL::BN.new(c1[33, 32], 2)),
        OpenSSL::ASN1.OctetString(c3), OpenSSL::ASN1.OctetString(c2)
      ]).to_der
      key.decrypt(der)
    rescue OpenSSL::PKey::PKeyError
      raise ArgumentError, "Digest no match"
    end

    # DigestSign and raw signing are separate provider operations.
    def signatures?(sm3_hash, user_id)
      # OpenSSL accepts at most 8190 ID bytes. Keep the original pack("H*")
      # semantics for longer IDs and inputs outside hexdistid's syntax.
      if sm3_hash
        return false unless user_id.is_a?(String) && user_id.bytesize <= 16_380
        return false unless user_id.bytesize.even? && /\A[0-9a-fA-F]*\z/.match?(user_id)
      end

      @signatures ||= {}
      mode = sm3_hash ? :sm3 : :raw
      @signatures.fetch(mode) { @signatures[mode] = signature_supported?(mode) }
    end

    def signature_supported?(mode)
      return false unless openssl3? && OpenSSL::PKey.respond_to?(:generate_key)

      key = OpenSSL::PKey.generate_key("SM2")
      if mode == :sm3
        signature = key.sign("SM3", "test", "hexdistid" => "0100")
        key.verify("SM3", signature, "test", "hexdistid" => "0100") &&
          !key.verify("SM3", signature, "test", "hexdistid" => "0101")
      else
        return false unless key.respond_to?(:sign_raw) && key.respond_to?(:verify_raw)

        digest = "\x01" * 32
        key.verify_raw(nil, key.sign_raw(nil, digest), digest)
      end
    rescue OpenSSL::OpenSSLError
      false
    end

    def sign(key, data, user_id)
      return key.sign_raw(nil, raw_digest(data)) unless user_id

      key.sign("SM3", data, "hexdistid" => user_id)
    rescue OpenSSL::PKey::PKeyError
      raise ArgumentError, "SM2 signing failed"
    end

    def verify(key, data, der, user_id)
      return key.verify_raw(nil, der, raw_digest(data)) unless user_id

      key.verify("SM3", der, data, "hexdistid" => user_id)
    rescue OpenSSL::PKey::PKeyError
      # Some OpenSSL versions raise for malformed or out-of-range signatures.
      false
    end

    # OpenSSL requires exactly 32 bytes. The original API treats the entire
    # input as a big-endian integer, used modulo the SM2 group order.
    def raw_digest(data)
      return data if data.bytesize == 32
      return data.b.rjust(32, "\0") if data.bytesize < 32

      (OpenSSL::BN.new(data, 2) % ORDER).to_s(2).rjust(32, "\0")
    end
  end
  private_constant :Native
end

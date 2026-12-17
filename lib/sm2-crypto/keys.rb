# frozen_string_literal: true

class SM2Crypto
  module Keys
    module_function

    ASN1 = OpenSSL::ASN1
    SM2_ALGORITHM = ASN1.Sequence([ASN1.ObjectId("id-ecPublicKey"), ASN1.ObjectId("SM2")])
    PUBLIC_HEADER = /\A\s*-----BEGIN PUBLIC KEY-----/
    PRIVATE_HEADER = /\A\s*-----BEGIN (?:EC |ENCRYPTED )?PRIVATE KEY-----/

    # OpenSSL 3 can expose SM2 as an opaque PKey without a working #oid.
    # Remember only the curve check, without retaining the caller's key.
    CHECKED_KEYS = ObjectSpace::WeakMap.new

    def public_pkey(key)
      key = resolve(key, :public)
      return key if key.is_a?(OpenSSL::PKey::PKey)

      OpenSSL::PKey.read(public_der(uncompressed(key)))
    end

    def public_der(bytes)
      ASN1.Sequence([SM2_ALGORITHM, ASN1.BitString(bytes)]).to_der
    end

    # OpenSSL can load a zero scalar without rejecting the key.
    def check_private_bytes(bytes)
      raise ArgumentError, "Expected 1 to 32 private key bytes" unless bytes.bytesize.between?(1, 32)

      scalar = OpenSSL::BN.new(bytes, 2)
      raise ArgumentError, "Invalid SM2 private key" if scalar.zero? || scalar >= ORDER
    end

    def private_pkey(key, password)
      key = resolve(key, :private, password)
      return key if key.is_a?(OpenSSL::PKey::PKey)

      # PKCS#8 wraps the fixed-width SEC1 private scalar.
      sec1 = ASN1.Sequence([ASN1.Integer(1), ASN1.OctetString(key.b.rjust(32, "\0"))])
      der = ASN1.Sequence([ASN1.Integer(0), SM2_ALGORITHM, ASN1.OctetString(sec1.to_der)]).to_der
      OpenSSL::PKey.read(der)
    end

    def public_bytes(key)
      pkey = resolve(key, :public)
      return uncompressed(pkey) if pkey.is_a?(String)
      return pkey.public_key.to_octet_string(:uncompressed) if pkey.is_a?(OpenSSL::PKey::EC)

      bytes = ASN1.decode(pkey.public_to_der).value.last.value
      return bytes if bytes.bytesize == 65

      OpenSSL::PKey::EC::Point.new(OpenSSL::PKey::EC::Group.new("SM2"), bytes).to_octet_string(:uncompressed)
    end

    def private_scalar(key, password)
      pkey = resolve(key, :private, password)
      return OpenSSL::BN.new(pkey, 2) if pkey.is_a?(String)
      return pkey.private_key if pkey.is_a?(OpenSSL::PKey::EC)

      scalar_from_pkcs8(pkey)
    end

    def scalar_from_pkcs8(pkey)
      sec1 = ASN1.decode(pkey.private_to_der).value[2].value
      OpenSSL::BN.new(ASN1.decode(sec1).value[1].value, 2)
    rescue OpenSSL::PKey::PKeyError
      raise ArgumentError, "Expected an SM2 private key"
    end

    def derive_public(scalar)
      OpenSSL::PKey::EC::Group.new("SM2").generator.mul(scalar).to_octet_string(:uncompressed)
    end

    def uncompressed(key)
      key.bytesize == 64 ? "\x04".b + key : key
    end

    def pem?(key)
      key.start_with?("-----BEGIN ") || (key.bytesize > 65 && key.lstrip.start_with?("-----BEGIN "))
    end

    def resolve(input, type, password = nil)
      key = input
      if input.is_a?(String)
        return input unless pem?(input)

        header = type == :public ? PUBLIC_HEADER : PRIVATE_HEADER
        raise ArgumentError, "Unexpected PEM key type" unless header.match?(input)

        # Decline OpenSSL's interactive password prompt when no password was supplied.
        key = OpenSSL::PKey.read(input.lstrip, password) { nil }
      end

      if key.is_a?(OpenSSL::PKey::EC)
        raise ArgumentError, "Expected an SM2 key" unless key.group.curve_name == "SM2"
        raise ArgumentError, "Expected an SM2 private key" if type == :private && !key.private?
      elsif key.instance_of?(OpenSSL::PKey::PKey)
        check_sm2(key, cache: input.equal?(key))
      else
        raise ArgumentError, "Expected an SM2 key"
      end

      key
    end

    def check_sm2(key, cache:)
      return if cache && CHECKED_KEYS[key]

      algorithm = ASN1.decode(key.public_to_der).value.first
      raise ArgumentError, "Expected an SM2 key" unless algorithm.to_der == SM2_ALGORITHM.to_der

      CHECKED_KEYS[key] = true if cache
    end
  end
  private_constant :Keys
end

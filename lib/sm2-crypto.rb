# frozen_string_literal: true

require "openssl"
require_relative "sm2-crypto/keys"
require_relative "sm2-crypto/native"

class SM2Crypto
  VERSION = "0.4.0"
  ORDER = OpenSSL::BN.new("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123", 16).freeze
  DEFAULT_USER_ID = "31323334353637383132333435363738"
  private_constant :ORDER, :DEFAULT_USER_ID

  def initialize(public_key: nil, private_key: nil, password: nil)
    if public_key.nil? == private_key.nil?
      raise ArgumentError, "Provide exactly one of public_key: or private_key:"
    end

    @private = !private_key.nil?
    if @private
      Keys.check_private_bytes(private_key) if private_key.is_a?(String) && !Keys.pem?(private_key)
      @key = Keys.private_pkey(private_key, password)
    else
      raise ArgumentError, "password: requires private_key:" unless password.nil?

      @key = Keys.public_pkey(public_key)
    end
  end

  def encrypt(data, cipher_mode: 1)
    self.class.encrypt(@key, data, cipher_mode: cipher_mode)
  end

  def decrypt(data, cipher_mode: 1)
    self.class.decrypt(private_key, data, cipher_mode: cipher_mode)
  end

  def get_public_key(format: :binary)
    self.class.get_public_key(private_key, format: format)
  end

  def sign(data, sm3_hash: false, user_id: DEFAULT_USER_ID, asn1: false)
    self.class.sign(private_key, data, sm3_hash: sm3_hash, user_id: user_id, asn1: asn1)
  end

  def verify(data, signature, sm3_hash: false, user_id: DEFAULT_USER_ID, asn1: false)
    self.class.verify(@key, data, signature, sm3_hash: sm3_hash, user_id: user_id, asn1: asn1)
  end

  private def private_key
    raise ArgumentError, "This operation requires private_key:" unless @private

    @key
  end

  # Key Derived Function
  #
  # @param key [String] key data
  # @param klen [Integer] export key length
  # @return [Array<Integer>] bytes array
  def self.kdf(key, klen)
    # hlen = 32 # 哈希函数 SM3 输出长度 32 字节
    n = (klen.to_f / 32).ceil # n = klen/hlen 向上取整

    (1..n).map do |ct|
      OpenSSL::Digest.digest("SM3", key + [ct].pack("N"))
    end.join.slice(0, klen).bytes
  end

  # Encrypt
  #
  # @param public_key [String, OpenSSL::PKey::PKey] binary, PEM or loaded SM2 key
  # @param data [String] data
  # @param cipher_mode [Integer] 0: C1C2C3, 1: C1C3C2, default: 1
  # @return [String] encrypted data, format: binary string
  def self.encrypt(public_key, data, cipher_mode: 1)
    # OpenSSL rejects empty messages, which the original API supports.
    if !data.empty? && Native.available?
      return Native.encrypt(Keys.public_pkey(public_key), data, cipher_mode)
    end

    data = data.b
    point = OpenSSL::PKey::EC::Point.new(OpenSSL::PKey::EC::Group.new("SM2"), Keys.public_bytes(public_key))
    loop do
      random_key = OpenSSL::PKey::EC.generate("SM2")
      shared = point.mul(random_key.private_key).to_octet_string(:uncompressed)
      t = kdf(shared[1, 64], data.bytesize)
      next if !t.empty? && t.all?(&:zero?)

      c1 = random_key.public_key.to_octet_string(:uncompressed)
      c2 = data.each_byte.map.with_index { |b, i| b ^ t[i] }.pack("C*")
      c3 = OpenSSL::Digest.digest("SM3", shared[1, 32] + data + shared[33, 32])
      return cipher_mode == 0 ? c1 + c2 + c3 : c1 + c3 + c2
    end
  end

  # Decrypt
  #
  # @param private_key [String, OpenSSL::PKey::PKey] binary, PEM or loaded SM2 private key
  # @param password [String, nil] password for an encrypted PEM
  # @param data [String] data to be decrypted, format: binary string
  # @param cipher_mode [Integer] 0: C1C2C3, 1: C1C3C2, default: 1
  # @return [String] decrypted binary data
  def self.decrypt(private_key, data, cipher_mode: 1, password: nil)
    raise ArgumentError, "Invalid SM2 ciphertext" if data.bytesize < 96

    data = data.b
    group = OpenSSL::PKey::EC::Group.new("SM2")
    if data.start_with?("\x04") && data.bytesize >= 97
      begin
        point = OpenSSL::PKey::EC::Point.new(group, data[0, 65])
      rescue OpenSSL::PKey::EC::Point::Error
        # A prefixless x coordinate can itself start with 04.
      end
    end
    unless point
      data = "\x04".b + data
      point = OpenSSL::PKey::EC::Point.new(group, data[0, 65])
    end

    c1 = data[0, 65]
    c2_size = data.bytesize - 97
    if cipher_mode == 0
      c2 = data[65, c2_size]
      c3 = data[65 + c2_size, 32]
    else
      c3 = data[65, 32]
      c2 = data[97, c2_size]
    end
    if !c2.empty? && Native.available?
      return Native.decrypt(Keys.private_pkey(private_key, password), c1, c2, c3)
    end

    pkey = Keys.private_scalar(private_key, password)
    shared = point.mul(pkey).to_octet_string(:uncompressed)
    t = kdf(shared[1, 64], c2_size)
    raise ArgumentError, "KDF is 0" if !t.empty? && t.all?(&:zero?)

    msg = c2.each_byte.map.with_index { |b, i| b ^ t[i] }.pack("C*")

    digest = OpenSSL::Digest.digest("SM3", shared[1, 32] + msg + shared[33, 32])
    raise ArgumentError, "Digest no match" unless c3 == digest

    msg
  end

  # get public key from private key
  #
  # @param private_key [String, OpenSSL::PKey::PKey] binary, PEM or loaded SM2 private key
  # @param password [String, nil] password for an encrypted PEM
  # @param format [Symbol] :binary (default) or :pem
  # @return [String] uncompressed public key or PEM
  def self.get_public_key(private_key, password: nil, format: :binary)
    bytes = Keys.derive_public(Keys.private_scalar(private_key, password))
    return bytes if format == :binary
    raise ArgumentError, "Expected :binary or :pem" unless format == :pem

    body = [Keys.public_der(bytes)].pack("m48")
    "-----BEGIN PUBLIC KEY-----\n#{body}-----END PUBLIC KEY-----\n"
  end

  # sign with private key
  #
  # @param private_key [String, OpenSSL::PKey::PKey] binary, PEM or loaded SM2 private key
  # @param password [String, nil] password for an encrypted PEM
  # @param data [String]
  # @param sm3_hash [Boolean], option to sign with sm3 hash, default: false
  # @param user_id [String], format: hex string, default: "31323334353637383132333435363738" which is equal to utf-8 str "1234567812345678"
  # @param asn1 [Boolean], option to return asn.1 der format signature, default: false
  # @return [String] lowercase hex signature
  def self.sign(private_key, data, sm3_hash: false, user_id: DEFAULT_USER_ID, asn1: false, password: nil)
    if Native.signatures?(sm3_hash, user_id)
      key = Keys.private_pkey(private_key, password)
      der = Native.sign(key, data, sm3_hash ? user_id : nil)
      return der.unpack1("H*") if asn1

      r, s = OpenSSL::ASN1.decode(der).value.map(&:value)
    else
      da = Keys.private_scalar(private_key, password)
      r, s = ruby_sign(da, data, sm3_hash, user_id)
      return signature_der(r, s).unpack1("H*") if asn1
    end

    format("%064x%064x", r, s)
  end

  def self.signature_der(r, s)
    OpenSSL::ASN1.Sequence([OpenSSL::ASN1.Integer(r), OpenSSL::ASN1.Integer(s)]).to_der
  end
  private_class_method :signature_der

  def self.ruby_sign(da, data, sm3_hash, user_id)
    data = data.unpack1("a*") unless data.ascii_only?
    if sm3_hash
      public_key = Keys.derive_public(da)
      data = OpenSSL::Digest.digest("SM3", za(public_key, user_id) + data)
    end

    n = ORDER
    e = OpenSSL::BN.new(data, 2)
    one = OpenSSL::BN.new(1)

    k = 0
    s = 0
    r = 0
    while s.zero?
      while r.zero? || r + k == n
        random_key = OpenSSL::PKey::EC.generate("SM2")
        k = random_key.private_key
        x1 = OpenSSL::BN.new(random_key.public_key.to_octet_string(:uncompressed)[1, 32], 2)
        # r = (e + x1) mod n
        r = (e + x1) % n
      end
      # s = ((1 + dA)^-1 * (k - r * dA)) mod n
      s = ((one + da).mod_inverse(n) * (k - (r * da))).to_i % n.to_i
    end

    [r, s]
  end
  private_class_method :ruby_sign

  # verify the signature with public_key
  #
  # @param public_key [String, OpenSSL::PKey::PKey] binary, PEM or loaded SM2 key
  # @param data [String]
  # @param signature [String] case-insensitive hex signature
  # @param sm3_hash [Boolean], option to sign with sm3 hash, default: false
  # @param user_id [String], format: hex string, default: "31323334353637383132333435363738"
  # @param asn1 [Boolean], option to verify asn.1 der format signature, default: false
  # @return [Boolean] verify result
  def self.verify(public_key, data, signature, sm3_hash: false, user_id: DEFAULT_USER_ID, asn1: false)
    return false unless asn1 ? signature.bytesize.between?(16, 144) : signature.bytesize == 128
    return false unless signature.bytesize.even? && /\A[0-9a-fA-F]+\z/.match?(signature.b)

    if asn1
      der = [signature].pack("H*")
    else
      r = OpenSSL::BN.new(signature[0, 64], 16)
      s = OpenSSL::BN.new(signature[64, 64], 16)
    end

    if Native.signatures?(sm3_hash, user_id)
      key = Keys.public_pkey(public_key)
      return Native.verify(key, data, der || signature_der(r, s), sm3_hash ? user_id : nil)
    end

    if asn1
      seq = OpenSSL::ASN1.decode(der)
      return false unless seq.is_a?(OpenSSL::ASN1::Sequence) && seq.value.size == 2
      return false unless seq.value.all? { |v| v.is_a?(OpenSSL::ASN1::Integer) }

      r, s = seq.value.map(&:value)
    end
    n = ORDER
    return false unless r > 0 && r < n && s > 0 && s < n

    public_key = Keys.public_bytes(public_key)
    data = data.unpack1("a*") unless data.ascii_only?
    if sm3_hash
      data = OpenSSL::Digest.digest("SM3", za(public_key, user_id) + data)
    end
    e = OpenSSL::BN.new(data, 2)

    # t = (r + s) mod n
    t = (r + s) % n
    return false if t.zero?

    point = OpenSSL::PKey::EC::Point.new(OpenSSL::PKey::EC::Group.new("SM2"), OpenSSL::BN.new(public_key, 2))

    # x1y1 = s * G + t * PA
    x1y1 = point.mul(t, s)
    x1 = OpenSSL::BN.new(x1y1.to_octet_string(:uncompressed)[1, 32], 2)

    # R = (e + x1) mod n
    r1 = (e + x1) % n

    r == r1
  rescue OpenSSL::ASN1::ASN1Error
    false
  end

  # ZA = H256(ENTLA || IDA || a || b || gx || gy || px || py)
  # @param public_key [String] uncompressed public key with the 04 prefix
  # @param user_id [String] hex string
  # @return [String] binary SM3 digest
  def self.za(public_key, user_id)
    ida = [user_id].pack("H*")
    entla = [ida.size * 8].pack("n")
    a = ["FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC"].pack("H*")
    b = ["28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93"].pack("H*")
    gxgy = OpenSSL::PKey::EC::Group.new("SM2").generator.to_octet_string(:uncompressed)[1, 64]
    OpenSSL::Digest.digest("SM3", entla + ida + a + b + gxgy + public_key[1, 64])
  end
  private_class_method :za
end

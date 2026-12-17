# frozen_string_literal: true
require_relative "lib/sm2-crypto"

Gem::Specification.new do |spec|
  spec.name = "sm2-crypto"
  spec.version = SM2Crypto::VERSION
  spec.authors = ["Seekr"]
  spec.email = ["wzhao23@gmail.com"]

  spec.summary = "An SM2 cryptographic algorithm encryption and decryption library for Ruby"
  spec.description = "SM2 encryption, decryption, signing and verification with native OpenSSL support and a Ruby fallback"
  spec.homepage = "https://github.com/numbcoder/sm2-crypto"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 2.7.0"

  spec.metadata["rubygems_mfa_required"] = "true"
  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = spec.homepage

  spec.files = Dir.glob(["lib/**/*.rb", "sig/**/*.rbs", "sig/manifest.yaml"], base: __dir__)
  spec.files += %w[CHANGELOG.md Gemfile LICENSE.txt README.md Rakefile]
  spec.bindir = "exe"
  spec.executables = spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }
  spec.require_paths = ["lib"]
end

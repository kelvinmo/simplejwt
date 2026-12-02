# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

- Fixed: Add checks for overlapping names in protected, unprotected
  and recipient-specific headers
- Fixed: Validate certain header names can only appear in
  the protected header

## [1.1.4]

- Fixed: Use implicit rejection for RSA1_5 key decryption

## [1.1.3]

- Fixed: Added validation for length of decompressed data where `zip:DEF`

## [1.1.2]

- Fixed: PHP 8.5 compatibility (#241)
- Added: Check for presence of `alg` header in JWT (#240)

## [1.1.1]

- Fixed: Added validation to `p2c` parameter in PBES2

## [1.1.0]

- Added: Error codes in BinaryEncodingException, CryptException and
  KeyException to provide more useful error diagnosis
- Changed: Changed algorithm that automatically generate key IDs
  (`kid`) to use full RFC7517 thumbnail

## [1.0.3]

- Fixed: PHP 8.4 deprecates implicitly nullable parameters in function
  signatures

## [1.0.2]

- Fixed: Incorrect `RSAKey::getSize()` if leading zero byte is not
  present in two's complement encoding (#225)

## [1.0.1]

- Fixed: Uncaught `SodiumException` if an error occurs in functions
  that use libsodium (#218)

## [1.0.0]

- Removed: Support for PHP 7.3 and 7.4
- Removed: `jwkstool` command-line tool and associated dependencies
  (most notably `symfony/console`). `jwkstool` is now available
  as a separate package `kelvinmo/jwkstool`

## [0.9.3]

- Fixed: Issue with gmp_pow for certain versions of PHP (#214)


## [0.9.2]

- Fixed: `RSAKey` cannot parse PKCS#8 encoded RSA private keys (#206)

## [0.9.1]

- Fixed: Deprecation warning in constructor of AESGCMKeyWrap (#197)

## [0.9.0]

- Changed: Providing invalid JSON tokens into JWT::deserialise() and
  JWE::decrypt() will throw an `InvalidTokenException` instead of
  `InvalidArgumentException`
- Changed: `JWT` and `JWE` methods now check for validity of
  algorithm classes
- Changed: Additional type hinting on public API methods
- Removed: Support for PHP 7.2

## [0.8.2]

- Changed: Update dependency on `symfony/console` to support v7.0

## [0.8.1]

- Fixed: Throw a `KeyException` when loading an invalid PEM-encoded
  RSAKey

## [0.8.0]

- Added: Support for `Ed25519` signatures and `X25519` key derviation
  algorithms
- Added: Support for AES GCM key encryption algorithms (`A128GCMKW`,
  `A192GCMKW` and `A256GCMKW`)
- Added: Support for COSE based keys
- Changed: Use `box` to package the `jwkstool` utility
- Changed: Refactored `Algorithm` (now renamed to `BaseAlgorithm`)
  and `Key` to extract interfaces (into `AlgorithmInterface` and 
  `KeyInterface` respectively)
- Changed: Key ID `kid` parameter no longer automatically generated
  when a Key object is created.  Use `Key::getKeyId(true)` or
  `KeySet::add(..., true)` to generate a key ID
- Removed: Helper::getObject() and Helper::getJWTObject() have been
  replaced by Helper::decode() and Helper::decodeFully() respectively
- Removed: Support for PHP 7.1

## [0.7.1]

- Fixed: Incorrect key selection when encrypting/decrypting keys in
  ECDH-ES+AxxxKW (#159)
- Fixed: Exporting keys as JSON in `jwkstool`

## [0.7.0]

- Changed: Split `SimpleJWT\Crypt` namespace into multiple namespaces, one
  for each algorithm type (#60)
- Changed: `JWT` and `JWE` now derives from a common parent class `Token`
- Changed: Improved ASN.1 processing code (#68)
- Changed: Util::base64url_decode() will now throw
  `\UnexpectedValueException` instead of returning false if the input
  cannot be decoded

## [0.6.3]

- Deprecated: Helper::getObject() and Helper::getJWTObject() have been
  replaced by Helper::decode() and Helper::decodeFully() respectively,
  and will be removed in future versions

## [0.6.2]

- Changed: Updated `symfony/console` package version
- Fixed: Compatibility with PHP 8.1 when using ECDH (#58)

## [0.6.1]

- Changed: JWT::deserialise() no longer takes a `$format` parameter (which
  is already ignored)
- Changed: KeyFactory::create() now throws a KeyException if the supplied key
  cannot be decoded
- Changed: OpenSSLSig::getKeyCriteria() now throws an UnexpectedValueException
  if the supplied algorithm (`alg` header) is not valid
- Deprecated: Helper::getJWTObject() now ignores the `$jwe_kid` parameter
  and will be removed in future versions
- Fixed: API documentation for better static analysis checks

## [0.6.0]

- Added: Support for Elliptic Curve Diffie-Hellman Ephemeral Static algorithms
- Added: JWT::tokenHash() to calculate OpenID Connect access token hash values
- Changed: When parsing multi-recipient JWTs and JWEs without corresponding
  key, the error code for InvalidTokenException was changed from
  TOKEN_PARSE_ERROR to SIGNATURE_VERIFICATION_ERROR (for JWSs) and
  DECRYPTION_ERROR (for JWEs), so that they are consistent with their
  single-recipient equivalents
- Fixed: Decoding JSON formatted JWEs and JWKs
- Fixed: Parsing multi-recipient JWTs and JWEs

## [0.5.3]

- Fixed: typos in documentation leading to deprecation error (#39)
- Fixed: incorrect treatment of recipients object in JWE
- Removed: support for PHP 5

## [0.5.2]

- Fixed: Undefined index when calling JWT::deserialise() and
  JWE::decrypt() with an unrecognised token format (#37)

## [0.5.1]

- Added: Support for PHP 8 (#35)

## [0.5.0]

- Added: Support for AES GCM family of algorithms
- Added: Support for Elliptic Curve Diffie-Hellman key derivation
  algorithm
- Changed: SimpleJWT\JWT::decode() no longer supports $format parameter
  (format is automatically detected)
- Changed: SimpleJWT\JWT::deserialise() no longer supports $format parameter
  (format is automatically detected)
- Changed: Return value of SimpleJWT\JWT::deserialise() changed
- Changed: SimpleJWT\JWE::decrypt() no longer supports $format parameter
  (format is automatically detected)
- Removed: SimpleJWT\Keys\Key::getSignature()
- Fixed: Autoload issue in jwkstool (#31)

## [0.4.2]

- Fixed: Uninitialised values in SimpleJWT\JWT::deserialise() for JWTs encoded
  in JSON serialisation format (#29)
- Note: Arguments and/or return values for SimpleJWT\JWT::deserialise() may change
  in the next release

## [0.4.1]

- Fixed: Composer dependencies on `symfony/console` for PHP 7 compatibility
  (#22)

## [0.4.0]

- Changed: jwkstool build process
- Fixed: Syntax error in SimpleJWT\JWE::decrypt()
- Fixed: Arguments for SimpleJWT\JWT::deserialise()
- Deprecated: SimpleJWT\Keys\Key::getSignature() - use 
   SimpleJWT\Keys\Key::getThumbnail() instead

## [0.3.1]

- Fixed undefined variable error when using JWE with a symmetric key (#19)
- Fixed Util::packInt64() when running 32-bit PHP 7
- Fixed missing time variable in InvalidTokenException
- More specific PHP version specification requirements in composer.json
- Refactored Util::random_bytes() to specify file-based entropy source
  for Unix-like systems

## [0.3.0]

- Refactored key signature methodology to align with
  [RFC 7638](https://tools.ietf.org/html/rfc7638)
- Fixed typo in documentation

## [0.2.5]

- Fixed incorrect handling of kid when using symmetric encryption (#13)
- Enhanced documentation
- Refactored coding style

## [0.2.4]

- Fixed support for RSA-OAEP-256
- Fixed incorrect encoding of RSA keys into PEM (#10)

## [0.2.2]

- Fixed incorrect decoding of PEM-encoded EC private keys (#8)
- Improved decoding of PEM-encoded RSA keys
- Enhanced tests

## [0.2.1]

- Refactored code to add deserialise function

## [0.1.6]

- Support newer versions of OpenSSL used in PHP 7, which uses lowercase
  cipher and message digest names (#7)

## [0.1.5]

- Fixed namespace error in documentation blocks (#3)

## [0.1.4]

- Fixed syntax error when throwing exception as a result of an invalid
  COMPACT_FORMAT token (#1)

## [0.1.3]

- Fixed bug in jwkstool in referencing renamed method in KeySet

## [0.1.2]

- Fixed bug caused by dependency issues with `symfony/composer`.  The   of this library is now locked to 2.7.*

## [0.1.1]

- Enhanced compatibility with PHP 7

## [0.1.0]

- Initial release

[Unreleased]: https://github.com/kelvinmo/simplejwt/compare/v1.1.4...HEAD
[1.1.4]: https://github.com/kelvinmo/simplejwt/compare/v1.1.3...v1.1.4
[1.1.3]: https://github.com/kelvinmo/simplejwt/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/kelvinmo/simplejwt/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/kelvinmo/simplejwt/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/kelvinmo/simplejwt/compare/v1.0.3...v1.1.0
[1.0.3]: https://github.com/kelvinmo/simplejwt/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/kelvinmo/simplejwt/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/kelvinmo/simplejwt/compare/v0.1.0...v1.0.1
[1.0.0]: https://github.com/kelvinmo/simplejwt/compare/v0.9.3...v1.0.0
[0.9.3]: https://github.com/kelvinmo/simplejwt/compare/v0.9.2...v0.9.3
[0.9.2]: https://github.com/kelvinmo/simplejwt/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/kelvinmo/simplejwt/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/kelvinmo/simplejwt/compare/v0.8.2...v0.9.0
[0.8.2]: https://github.com/kelvinmo/simplejwt/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/kelvinmo/simplejwt/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/kelvinmo/simplejwt/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/kelvinmo/simplejwt/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/kelvinmo/simplejwt/compare/v0.6.3...v0.7.0
[0.6.3]: https://github.com/kelvinmo/simplejwt/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/kelvinmo/simplejwt/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/kelvinmo/simplejwt/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/kelvinmo/simplejwt/compare/v0.5.3...v0.6.0
[0.5.3]: https://github.com/kelvinmo/simplejwt/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/kelvinmo/simplejwt/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/kelvinmo/simplejwt/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/kelvinmo/simplejwt/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/kelvinmo/simplejwt/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/kelvinmo/simplejwt/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/kelvinmo/simplejwt/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/kelvinmo/simplejwt/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/kelvinmo/simplejwt/compare/v0.2.4...v0.3.0
[0.2.5]: https://github.com/kelvinmo/simplejwt/compare/v0.2.4...v0.2.5
[0.2.4]: https://github.com/kelvinmo/simplejwt/compare/v0.2.2...v0.2.4
[0.2.2]: https://github.com/kelvinmo/simplejwt/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/kelvinmo/simplejwt/compare/v0.1.6...v0.2.1
[0.1.6]: https://github.com/kelvinmo/simplejwt/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/kelvinmo/simplejwt/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/kelvinmo/simplejwt/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/kelvinmo/simplejwt/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/kelvinmo/simplejwt/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/kelvinmo/simplejwt/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/kelvinmo/simplejwt/releases/tag/v0.1.0

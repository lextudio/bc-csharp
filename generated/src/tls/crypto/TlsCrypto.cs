namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;

/*
 * Service and object creation interface for the primitive types and services that are associated
 * with cryptography in the API.
 */
public partial interface TlsCrypto {
	/*
	 * Return true if this TlsCrypto would use a stream verifier for any of the passed in algorithms. This
	 * method is only relevant to handshakes negotiating (D)TLS 1.2.
	 *
	 * @param signatureAndHashAlgorithms A {@link Vector} of {@link SignatureAndHashAlgorithm} values.
	 * @return true if this instance would use a stream verifier for any of the passed in algorithms,
	 *         otherwise false.
	 */
	bool HasAnyStreamVerifiers(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> signatureAndHashAlgorithms);

	/*
	 * Return true if this TlsCrypto would use a stream verifier for any of the passed in algorithms. This
	 * method is only relevant to handshakes negotiating (D)TLS versions older than 1.2.
	 *
	 * @param clientCertificateTypes An array of {@link ClientCertificateType} values.
	 * @return true if this instance would use a stream verifier for any of the passed in algorithms,
	 *         otherwise false.
	 */
	bool HasAnyStreamVerifiersLegacy(short[] clientCertificateTypes);

	/*
	 * Return true if this TlsCrypto can support the passed in certificate type.
	 *
	 * @param certificateType the certificate type of interest.
	 * @return true if certificateType is supported, false otherwise.
	 */
	bool HasCertificateType(short certificateType) {
		throw new System.NotSupportedException();
	}

	/*
	 * Return true if this TlsCrypto can support the passed in hash algorithm.
	 *
	 * @param cryptoHashAlgorithm the algorithm of interest.
	 * @return true if cryptoHashAlgorithm is supported, false otherwise.
	 */
	bool HasCryptoHashAlgorithm(int cryptoHashAlgorithm);

	/*
	 * Return true if this TlsCrypto can support the passed in signature algorithm
	 * (not necessarily in combination with EVERY hash algorithm).
	 *
	 * @param cryptoSignatureAlgorithm the algorithm of interest.
	 * @return true if cryptoSignatureAlgorithm is supported, false otherwise.
	 */
	bool HasCryptoSignatureAlgorithm(int cryptoSignatureAlgorithm);

	/*
	 * Return true if this TlsCrypto can support DH key agreement.
	 *
	 * @return true if this instance can support DH key agreement, false otherwise.
	 */
	bool HasDHAgreement();

	/*
	 * Return true if this TlsCrypto can support ECDH key agreement.
	 *
	 * @return true if this instance can support ECDH key agreement, false otherwise.
	 */
	bool HasECDHAgreement();

	/*
	 * Return true if this TlsCrypto can support the passed in block/stream encryption algorithm.
	 *
	 * @param encryptionAlgorithm the algorithm of interest.
	 * @return true if encryptionAlgorithm is supported, false otherwise.
	 */
	bool HasEncryptionAlgorithm(int encryptionAlgorithm);

	/*
	 * Return true if this TlsCrypto can support HKDF with the passed in hash algorithm.
	 *
	 * @param cryptoHashAlgorithm the algorithm of interest.
	 * @return true if HKDF is supported with cryptoHashAlgorithm, false otherwise.
	 */
	bool HasHkdfAlgorithm(int cryptoHashAlgorithm);

	/*
	 * Return true if this TlsCrypto can support KEM key agreement.
	 *
	 * @return true if this instance can support KEM key agreement, false otherwise.
	 */
	bool HasKemAgreement();

	/*
	 * Return true if this TlsCrypto can support the passed in MAC algorithm.
	 *
	 * @param macAlgorithm the algorithm of interest.
	 * @return true if macAlgorithm is supported, false otherwise.
	 */
	bool HasMacAlgorithm(int macAlgorithm);

	/*
	 * Return true if this TlsCrypto supports the passed in {@link NamedGroup named group} value.
	 *
	 * @return true if this instance supports the passed in {@link NamedGroup named group} value.
	 */
	bool HasNamedGroup(int namedGroup);

	/*
	 * Return true if this TlsCrypto can support RSA encryption/decryption.
	 *
	 * @return true if this instance can support RSA encryption/decryption, false otherwise.
	 */
	bool HasRsaEncryption();

	/*
	 * Return true if this TlsCrypto can support the passed in signature algorithm
	 * (not necessarily in combination with EVERY hash algorithm).
	 *
	 * @param signatureAlgorithm the algorithm of interest.
	 * @return true if signatureAlgorithm is supported, false otherwise.
	 */
	bool HasSignatureAlgorithm(short signatureAlgorithm);

	/*
	 * Return true if this TlsCrypto can support the passed in signature algorithm.
	 *
	 * @param sigAndHashAlgorithm the algorithm of interest.
	 * @return true if sigAndHashAlgorithm is supported, false otherwise.
	 */
	bool HasSignatureAndHashAlgorithm(SignatureAndHashAlgorithm sigAndHashAlgorithm);

	/*
	 * Return true if this TlsCrypto can support the passed in signature scheme.
	 *
	 * @param signatureScheme the scheme of interest.
	 * @return true if signatureScheme is supported, false otherwise.
	 */
	bool HasSignatureScheme(int signatureScheme);

	/*
	 * Return true if this TlsCrypto can support SRP authentication.
	 *
	 * @return true if this instance can support SRP authentication, false otherwise.
	 */
	bool HasSrpAuthentication();

	TlsSecret CreateHybridSecret(TlsSecret s1, TlsSecret s2);

	/*
	 * Create a TlsSecret object based on provided data.
	 *
	 * @param data the data to base the TlsSecret on.
	 * @return a TlsSecret based on the provided data.
	 */
	TlsSecret CreateSecret(byte[] data);

	/*
	 * Create a TlsSecret object containing a randomly-generated RSA PreMasterSecret
	 *
	 * @param clientVersion the client version to place in the first 2 bytes
	 * @return a TlsSecret containing the PreMasterSecret.
	 */
	TlsSecret GenerateRsaPreMasterSecret(ProtocolVersion clientVersion);

	/*
	 * Return the primary (safest) SecureRandom for this crypto.
	 *
	 * @return a SecureRandom suitable for key generation.
	 */
	global::Org.BouncyCastle.Security.SecureRandom SecureRandom { get; }

	/*
	 * Create a TlsCertificate from an ASN.1 binary encoding of an X.509 certificate.
	 *
	 * @param encoding DER/BER encoding of the certificate of interest.
	 * @return a TlsCertificate.
	 *
	 * @throws IOException if there is an issue on decoding or constructing the certificate.
	 */
	TlsCertificate CreateCertificate(byte[] encoding);

	/*
	 * Create a TlsCertificate from a ASN.1 binary encoding of a certificate.
	 *
	 * @param type Certificate type as per IANA TLS Certificate Types registry
	 * @param encoding DER/BER encoding of the certificate of interest.
	 * @return a TlsCertificate.
	 *
	 * @throws IOException if there is an issue on decoding or constructing the certificate.
	 */
	TlsCertificate CreateCertificate(short type, byte[] encoding);

	/*
	 * Create a cipher for the specified encryption and MAC algorithms.
	 * <p>
	 * See enumeration classes {@link EncryptionAlgorithm}, {@link MACAlgorithm} for appropriate argument values.
	 * </p>
	 * @param cryptoParams context specific parameters.
	 * @param encryptionAlgorithm the encryption algorithm to be employed by the cipher.
	 * @param macAlgorithm the MAC algorithm to be employed by the cipher.
	 * @return a {@link TlsCipher} implementing the encryption and MAC algorithms.
	 * @throws IOException
	 */
	TlsCipher CreateCipher(TlsCryptoParameters cryptoParams, int encryptionAlgorithm, int macAlgorithm);

	/*
	 * Create a domain object supporting the domain parameters described in dhConfig.
	 *
	 * @param dhConfig the config describing the DH parameters to use.
	 * @return a TlsDHDomain supporting the parameters in dhConfig.
	 */
	TlsDHDomain CreateDHDomain(TlsDHConfig dhConfig);

	/*
	 * Create a domain object supporting the domain parameters described in ecConfig.
	 *
	 * @param ecConfig the config describing the EC parameters to use.
	 * @return a TlsECDomain supporting the parameters in ecConfig.
	 */
	TlsECDomain CreateECDomain(TlsECConfig ecConfig);

	/*
	 * Create a domain object supporting the domain parameters described in kemConfig.
	 *
	 * @param kemConfig the config describing the KEM parameters to use.
	 * @return a TlsKemDomain supporting the parameters in kemConfig.
	 */
	TlsKemDomain CreateKemDomain(TlsKemConfig kemConfig);

	/*
	 * Adopt the passed in secret, creating a new copy of it.
	 *
	 * @param secret the secret to make a copy of.
	 * @return a TlsSecret based on the original secret.
	 */
	TlsSecret AdoptSecret(TlsSecret secret);

	/*
	 * Create a suitable hash for the hash algorithm identifier passed in.
	 * <p>
	 * See enumeration class {@link CryptoHashAlgorithm} for appropriate argument values.
	 * </p>
	 *
	 * @param cryptoHashAlgorithm the hash algorithm the hash needs to implement.
	 * @return a {@link TlsHash}.
	 */
	TlsHash CreateHash(int cryptoHashAlgorithm);

	/*
	 * Create a suitable HMAC for the MAC algorithm identifier passed in.
	 * <p>
	 * See enumeration class {@link MACAlgorithm} for appropriate argument values.
	 * </p>
	 * @param macAlgorithm the MAC algorithm the HMAC needs to match.
	 * @return a {@link TlsHMAC}.
	 */
	TlsHmac CreateHmac(int macAlgorithm);

	/*
	 * Create a suitable HMAC using the hash algorithm identifier passed in.
	 * <p>
	 * See enumeration class {@link CryptoHashAlgorithm} for appropriate argument values.
	 * </p>
	 * @param cryptoHashAlgorithm the hash algorithm the HMAC should use.
	 * @return a {@link TlsHMAC}.
	 */
	TlsHmac CreateHmacForHash(int cryptoHashAlgorithm);

	/*
	 * Create a nonce generator. Each call should construct a new generator, and the generator
	 * should be returned from this call only after automatically seeding from this
	 * {@link TlsCrypto}'s entropy source, and from the provided additional seed material. The
	 * output of each returned generator must be completely independent of the others.
	 *
	 * @param additionalSeedMaterial context-specific seed material
	 * @return a {@link TlsNonceGenerator}
	 */
	TlsNonceGenerator CreateNonceGenerator(byte[] additionalSeedMaterial);

	/*
	 * Create an SRP-6 client.
	 *
	 * @param srpConfig client config.
	 * @return an initialised SRP6 client object.
	 */
	TlsSrp6Client CreateSrp6Client(TlsSrpConfig srpConfig);

	/*
	 * Create an SRP-6 server.
	 *
	 * @param srpConfig server config.
	 * @param srpVerifier the SRP6 verifier value.
	 * @return an initialised SRP6 server object.
	 */
	TlsSrp6Server CreateSrp6Server(TlsSrpConfig srpConfig, BigInteger srpVerifier);

	/*
	 * Create an SRP-6 verifier generator.
	 *
	 * @param srpConfig generator config.
	 * @return an initialized SRP6 verifier generator.
	 */
	TlsSrp6VerifierGenerator CreateSrp6VerifierGenerator(TlsSrpConfig srpConfig);

	/*
	 * Setup an initial "secret" for a chain of HKDF calls (RFC 5869), containing a string of HashLen zeroes.
	 *
	 * @param cryptoHashAlgorithm the hash algorithm to instantiate HMAC with. See {@link CryptoHashAlgorithm} for values.
	 */
	TlsSecret HkdfInit(int cryptoHashAlgorithm);
}

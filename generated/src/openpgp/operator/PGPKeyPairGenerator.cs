namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;
using ISecObjectIdentifiers = Org.BouncyCastle.Asn1.Sec.ISecObjectIdentifiers;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ITeleTrusTObjectIdentifiers = Org.BouncyCastle.Asn1.TeleTrust.ITeleTrusTObjectIdentifiers;

public abstract partial class PgpKeyPairGenerator {
	protected readonly Date creationTime;

	protected readonly int version;

	protected SecureRandom random;

	protected readonly IKeyFingerPrintCalculator fingerPrintCalculator;

	/// <summary>Create an instance of the key pair generator.</summary>
	/// <param name="version">
	/// public key version (<see cref="PublicKeyPacket.Version4"/>
	///                     or <see cref="PublicKeyPacket.Version6"/>).
	/// </param>
	/// <param name="creationTime">key creation time</param>
	/// <param name="random">secure random number generator</param>
	public PgpKeyPairGenerator(int version, Date creationTime, SecureRandom random, IKeyFingerPrintCalculator fingerPrintCalculator) {
		this.creationTime = new Date((creationTime.GetTime() / 1000) * 1000);
		this.version = version;
		this.random = random;
		this.fingerPrintCalculator = fingerPrintCalculator;
	}

	/// <summary>
	/// Generate a primary key.
	/// A primary key MUST use a signing-capable public key algorithm.
	/// </summary>
	/// <returns>primary key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	public virtual PgpKeyPair GeneratePrimaryKey() {
		return GenerateEd25519KeyPair();
	}

	/// <summary>
	/// Generate an encryption subkey.
	/// An encryption subkey MUST use an encryption-capable public key algorithm.
	/// </summary>
	/// <returns>encryption subkey pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	public virtual PgpKeyPair GenerateEncryptionSubkey() {
		return GenerateX25519KeyPair().AsSubkey(fingerPrintCalculator);
	}

	/// <summary>
	/// Generate a signing subkey.
	/// A signing subkey MUST use a signing-capable public key algorithm.
	/// </summary>
	/// <returns>signing subkey pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	public virtual PgpKeyPair GenerateSigningSubkey() {
		return GenerateEd25519KeyPair().AsSubkey(fingerPrintCalculator);
	}

	/// <summary>
	/// Generate a RSA key pair with the given bit-strength.
	/// It is recommended to use at least 2048 bits or more.
	/// The key will be generated over the default exponent <c>65537</c>.
	/// RSA keys are deprecated for OpenPGP v6.
	/// </summary>
	/// <param name="bitStrength">strength of the key pair in bits</param>
	/// <returns>rsa key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	public virtual PgpKeyPair GenerateRsaKeyPair(int bitStrength) {
		return GenerateRsaKeyPair(BigInteger.ValueOf(0x10001), bitStrength);
	}

	/// <summary>
	/// Generate a RSA key pair with the given bit-strength over a custom exponent.
	/// It is recommended to use at least 2048 bits or more.
	/// RSA keys are deprecated for OpenPGP v6.
	/// </summary>
	/// <param name="exponent">RSA exponent <c>e</c></param>
	/// <param name="bitStrength">strength of the key pair in bits</param>
	/// <returns>rsa key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	public abstract PgpKeyPair GenerateRsaKeyPair(BigInteger exponent, int bitStrength);

	/// <summary>
	/// Generate an elliptic curve signing key over the twisted Edwards curve25519.
	/// The key will use <see cref="IPublicKeyAlgorithmTags.Ed25519"/> which was introduced with RFC9580.
	/// For legacy Ed25519 keys use <see cref="PgpKeyPairGenerator.GenerateLegacyEd25519KeyPair"/>.
	/// </summary>
	/// <returns>Ed25519 key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-public-key-algorithms"/>
	public abstract PgpKeyPair GenerateEd25519KeyPair();

	/// <summary>
	/// Generate an elliptic curve signing key over the twisted Edwards curve448.
	/// The key will use <see cref="IPublicKeyAlgorithmTags.Ed448"/> which was introduced with RFC9580.
	/// </summary>
	/// <returns>Ed448 signing key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-public-key-algorithms"/>
	public abstract PgpKeyPair GenerateEd448KeyPair();

	/// <summary>
	/// Generate an elliptic curve Diffie-Hellman encryption key over curve25519.
	/// THe key will use <see cref="IPublicKeyAlgorithmTags.X25519"/> which was introduced with RFC9580.
	/// For legacy X25519 keys use <see cref="PgpKeyPairGenerator.GenerateLegacyX25519KeyPair"/> instead.
	/// </summary>
	/// <returns>X25519 encryption key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-public-key-algorithms"/>
	public abstract PgpKeyPair GenerateX25519KeyPair();

	/// <summary>
	/// Generate an elliptic curve Diffie-Hellman encryption key over curve448.
	/// THe key will use <see cref="IPublicKeyAlgorithmTags.X448"/> which was introduced with RFC9580.
	/// </summary>
	/// <returns>X448 encryption key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-public-key-algorithms"/>
	public abstract PgpKeyPair GenerateX448KeyPair();

	/// <summary>
	/// Generate a legacy elliptic curve signing key pair over the twisted Edwards curve25519.
	/// Legacy keys have good application support, but MUST NOT be used as OpenPGP v6 keys.
	/// The key will use <see cref="IPublicKeyAlgorithmTags.EddsaLegacy"/> as algorithm ID.
	/// For OpenPGP v6 (RFC9580) use <see cref="PgpKeyPairGenerator.GenerateEd25519KeyPair"/> instead.
	/// </summary>
	/// <returns>legacy Ed25519 key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://datatracker.ietf.org/doc/html/draft-koch-eddsa-for-openpgp-04"/>
	public abstract PgpKeyPair GenerateLegacyEd25519KeyPair();

	/// <summary>
	/// Generate a legacy elliptic curve Diffie-Hellman encryption key pair over curve25519.
	/// Legacy keys have good application support, but MUST NOT be used as OpenPGP v6 keys.
	/// The key will use <see cref="IPublicKeyAlgorithmTags.Ecdh"/> as algorithm ID.
	/// For OpenPGP v6 (RFC9580) use <see cref="PgpKeyPairGenerator.GenerateX25519KeyPair"/> instead.
	/// </summary>
	/// <returns>legacy X25519 key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	public abstract PgpKeyPair GenerateLegacyX25519KeyPair();

	/// <summary>
	/// Generate an ECDH elliptic curve encryption key over the NIST p-256 curve.
	/// <c>NIST P-256</c> is equivalent to <c>prime256v1</c> and <c>secp256r1</c>.
	/// </summary>
	/// <returns>NIST p-256 ECDSA encryption key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc6637.html"/>
	public virtual PgpKeyPair GenerateNistP256ECDHKeyPair() {
		return GenerateECDHKeyPair(ISecObjectIdentifiers.SecP256r1);
	}

	/// <summary>
	/// Generate an ECDH elliptic curve encryption key over the NIST p-384 curve.
	/// <c>NIST P-384</c> is equivalent to <c>secp384r1</c>.
	/// </summary>
	/// <returns>NIST p-384 ECDSA encryption key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc6637.html"/>
	public virtual PgpKeyPair GenerateNistP384ECDHKeyPair() {
		return GenerateECDHKeyPair(ISecObjectIdentifiers.SecP384r1);
	}

	/// <summary>
	/// Generate an ECDH elliptic curve encryption key over the NIST p-521 curve.
	/// <c>NIST P-521</c> is equivalent to <c>secp521r1</c>.
	/// </summary>
	/// <returns>NIST p-521 ECDSA encryption key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc6637.html"/>
	public virtual PgpKeyPair GenerateNistP521ECDHKeyPair() {
		return GenerateECDHKeyPair(ISecObjectIdentifiers.SecP521r1);
	}

	/// <summary>Generate an ECDH elliptic curve encryption key over the brainpoolP256r1 curve.</summary>
	/// <returns>BrainpoolP256r1 ECDH encryption key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-ecc-curves-for-openpgp"/>
	public virtual PgpKeyPair GenerateBrainpoolP256r1ECDHKeyPair() {
		return GenerateECDHKeyPair(ITeleTrusTObjectIdentifiers.BrainpoolP256R1);
	}

	/// <summary>Generate an ECDH elliptic curve encryption key over the brainpoolP384r1 curve.</summary>
	/// <returns>BrainpoolP384r1 ECDH encryption key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-ecc-curves-for-openpgp"/>
	public virtual PgpKeyPair GenerateBrainpoolP384r1ECDHKeyPair() {
		return GenerateECDHKeyPair(ITeleTrusTObjectIdentifiers.BrainpoolP384R1);
	}

	/// <summary>Generate an ECDH elliptic curve encryption key over the brainpoolP512r1 curve.</summary>
	/// <returns>BrainpoolP512r1 ECDH encryption key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-ecc-curves-for-openpgp"/>
	public virtual PgpKeyPair GenerateBrainpoolP512r1ECDHKeyPair() {
		return GenerateECDHKeyPair(ITeleTrusTObjectIdentifiers.BrainpoolP512R1);
	}

	/// <summary>
	/// Generate an ECDSA elliptic curve signing key over the NIST p-256 curve.
	/// <c>NIST P-256</c> is equivalent to <c>prime256v1</c> and <c>secp256r1</c>.
	/// </summary>
	/// <returns>NIST p-256 ECDSA signing key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc6637.html"/>
	public virtual PgpKeyPair GenerateNistP256ECDSAKeyPair() {
		return GenerateECDSAKeyPair(ISecObjectIdentifiers.SecP256r1);
	}

	/// <summary>
	/// Generate an ECDSA elliptic curve signing key over the NIST p-384 curve.
	/// <c>NIST P-384</c> is equivalent to <c>secp384r1</c>.
	/// </summary>
	/// <returns>NIST p-384 ECDSA signing key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc6637.html"/>
	public virtual PgpKeyPair GenerateNistP384ECDSAKeyPair() {
		return GenerateECDSAKeyPair(ISecObjectIdentifiers.SecP384r1);
	}

	/// <summary>
	/// Generate an ECDSA elliptic curve signing key over the NIST p-521 curve.
	/// <c>NIST P-521</c> is equivalent to <c>secp521r1</c>.
	/// </summary>
	/// <returns>NIST p-521 ECDSA signing key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc6637.html"/>
	public virtual PgpKeyPair GenerateNistP521ECDSAKeyPair() {
		return GenerateECDSAKeyPair(ISecObjectIdentifiers.SecP521r1);
	}

	/// <summary>Generate an ECDSA elliptic curve signing key over the brainpoolP256r1 curve.</summary>
	/// <returns>BrainpoolP256r1 ECDSA signing key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-ecc-curves-for-openpgp"/>
	public virtual PgpKeyPair GenerateBrainpoolP256r1ECDSAKeyPair() {
		return GenerateECDSAKeyPair(ITeleTrusTObjectIdentifiers.BrainpoolP256R1);
	}

	/// <summary>Generate an ECDSA elliptic curve signing key over the brainpoolP384r1 curve.</summary>
	/// <returns>BrainpoolP384r1 ECDSA signing key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-ecc-curves-for-openpgp"/>
	public virtual PgpKeyPair GenerateBrainpoolP384r1ECDSAKeyPair() {
		return GenerateECDSAKeyPair(ITeleTrusTObjectIdentifiers.BrainpoolP384R1);
	}

	/// <summary>Generate an ECDSA elliptic curve signing key over the brainpoolP512r1 curve.</summary>
	/// <returns>BrainpoolP512r1 ECDSA signing key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-ecc-curves-for-openpgp"/>
	public virtual PgpKeyPair GenerateBrainpoolP512r1ECDSAKeyPair() {
		return GenerateECDSAKeyPair(ITeleTrusTObjectIdentifiers.BrainpoolP512R1);
	}

	/// <summary>
	/// Generate an ML-DSA-65 + Ed25519 composite signing key pair
	/// (<see cref="IPublicKeyAlgorithmTags.MLDSA65_Ed25519"/>, RFC 9980 sec. 5). The two component keys are generated
	/// independently, as RFC 9980 sec. 5.2.1 requires. Only version 6 keys may use this algorithm.
	/// </summary>
	/// <returns>ML-DSA-65 + Ed25519 key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated, or the generator is for a key version other than 6</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-5"/>
	public virtual PgpKeyPair GenerateMLDSA65Ed25519KeyPair() {
		throw new PgpException("ML-DSA-65 + Ed25519 key pair generation is not supported by this generator");
	}

	/// <summary>
	/// Generate an ML-DSA-87 + Ed448 composite signing key pair
	/// (<see cref="IPublicKeyAlgorithmTags.MLDSA87_Ed448"/>, RFC 9980 sec. 5). The two component keys are generated
	/// independently, as RFC 9980 sec. 5.2.1 requires. Only version 6 keys may use this algorithm.
	/// </summary>
	/// <returns>ML-DSA-87 + Ed448 key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated, or the generator is for a key version other than 6</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-5"/>
	public virtual PgpKeyPair GenerateMLDSA87Ed448KeyPair() {
		throw new PgpException("ML-DSA-87 + Ed448 key pair generation is not supported by this generator");
	}

	/// <summary>
	/// Generate an SLH-DSA-SHAKE-128s signing key pair (<see cref="IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s"/>,
	/// RFC 9980 sec. 6). Only version 6 keys may use this algorithm.
	/// </summary>
	/// <returns>SLH-DSA-SHAKE-128s key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated, or the generator is for a key version other than 6</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-6"/>
	public virtual PgpKeyPair GenerateSLHDSAShake128sKeyPair() {
		throw new PgpException("SLH-DSA-SHAKE-128s key pair generation is not supported by this generator");
	}

	/// <summary>
	/// Generate an SLH-DSA-SHAKE-128f signing key pair (<see cref="IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f"/>,
	/// RFC 9980 sec. 6). Only version 6 keys may use this algorithm.
	/// </summary>
	/// <returns>SLH-DSA-SHAKE-128f key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated, or the generator is for a key version other than 6</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-6"/>
	public virtual PgpKeyPair GenerateSLHDSAShake128fKeyPair() {
		throw new PgpException("SLH-DSA-SHAKE-128f key pair generation is not supported by this generator");
	}

	/// <summary>
	/// Generate an SLH-DSA-SHAKE-256s signing key pair (<see cref="IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s"/>,
	/// RFC 9980 sec. 6). Only version 6 keys may use this algorithm.
	/// </summary>
	/// <returns>SLH-DSA-SHAKE-256s key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated, or the generator is for a key version other than 6</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-6"/>
	public virtual PgpKeyPair GenerateSLHDSAShake256sKeyPair() {
		throw new PgpException("SLH-DSA-SHAKE-256s key pair generation is not supported by this generator");
	}

	/// <summary>
	/// Generate an ML-KEM-768 + X25519 composite encryption key pair
	/// (<see cref="IPublicKeyAlgorithmTags.Mlkem768X25519"/>, RFC 9980 sec. 4). The two component keys are generated
	/// independently, as RFC 9980 sec. 4.2.2 requires. The algorithm may be used with version 6 keys and, as the
	/// single exception among the PQ(/T) algorithms, with version 4 encryption subkeys.
	/// </summary>
	/// <returns>ML-KEM-768 + X25519 key pair</returns>
	/// <exception cref="PgpException">
	/// if the key pair cannot be generated, or the generator is for a key version other than 4 or 6
	/// </exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-4"/>
	public virtual PgpKeyPair GenerateMLKEM768X25519KeyPair() {
		throw new PgpException("ML-KEM-768 + X25519 key pair generation is not supported by this generator");
	}

	/// <summary>
	/// Generate an ML-KEM-1024 + X448 composite encryption key pair
	/// (<see cref="IPublicKeyAlgorithmTags.Mlkem1024X448"/>, RFC 9980 sec. 4). The two component keys are generated
	/// independently, as RFC 9980 sec. 4.2.2 requires. Only version 6 keys may use this algorithm.
	/// </summary>
	/// <returns>ML-KEM-1024 + X448 key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated, or the generator is for a key version other than 6</exception>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-4"/>
	public virtual PgpKeyPair GenerateMLKEM1024X448KeyPair() {
		throw new PgpException("ML-KEM-1024 + X448 key pair generation is not supported by this generator");
	}

	/// <summary>Check that the generator's key version may carry the given RFC 9980 algorithm (sec. 3.5).</summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <exception cref="PgpException">if the key version is not permitted for the algorithm</exception>
	protected virtual void CheckPQCKeyVersion(int algorithm) {
		if (!PublicKeyUtils.IsAlgorithmAllowedForKeyVersion(algorithm, version)) {
			throw new PgpException("An implementation MUST NOT generate a version " + version + " key with public key algorithm " + algorithm + " (RFC 9980 sec. 3.5).");
		}
	}

	/// <summary>
	/// Generate an elliptic curve Diffie-Hellman encryption key pair over the curve identified by the given OID.
	/// </summary>
	/// <param name="curveOID">OID of the elliptic curve</param>
	/// <returns>PGP key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	public abstract PgpKeyPair GenerateECDHKeyPair(DerObjectIdentifier curveOID);

	/// <summary>Generate an elliptic curve signing key over the curve identified by the given OID.</summary>
	/// <param name="curveOID">OID of the elliptic curve</param>
	/// <returns>PGP key pair</returns>
	/// <exception cref="PgpException">if the key pair cannot be generated</exception>
	public abstract PgpKeyPair GenerateECDSAKeyPair(DerObjectIdentifier curveOID);
}

namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>Public Key Algorithm IDs.</summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-public-key-algorithms"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc4880.html#section-9.1"/>
/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-00.html#name-public-key-algorithms"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-11"/>
public partial interface IPublicKeyAlgorithmTags {
	/// <summary>RSA encryption/signing algorithm.</summary>
	public const int RsaGeneral = 1;

	// RSA (Encrypt or Sign)
	/// <summary>
	/// Deprecated tag for encrypt-only RSA.
	/// MUST NOT be generated.
	/// </summary>
	/// <remarks>Deprecated. use <see cref="IPublicKeyAlgorithmTags.RsaGeneral"/> instead.</remarks>
	public const int RsaEncrypt = 2;

	// RSA Encrypt-Only
	/// <summary>
	/// Deprecated tag for sign-only RSA.
	/// MUST NOT be generated.
	/// </summary>
	/// <remarks>Deprecated. use <see cref="IPublicKeyAlgorithmTags.RsaGeneral"/> instead.</remarks>
	public const int RsaSign = 3;

	// RSA Sign-Only
	/// <summary>Encrypt-only ElGamal.</summary>
	public const int ElgamalEncrypt = 16;

	// Elgamal (Encrypt-Only), see [ELGAMAL]
	/// <summary>DSA.</summary>
	public const int Dsa = 17;

	// DSA (Digital Signature Standard)
	/// <summary>Deprecated tag for ECDH.</summary>
	/// <remarks>Deprecated. use <see cref="IPublicKeyAlgorithmTags.Ecdh"/> instead.</remarks>
	public const int Ec = 18;

	// Misnamed constant
	/// <summary>Elliptic curve Diffie-Hellman.</summary>
	public const int Ecdh = 18;

	// Elliptic Curve Diffie-Hellman
	/// <summary>Elliptic curve digital signing algorithm.</summary>
	public const int Ecdsa = 19;

	// Elliptic Curve Digital Signing Algorithm
	/// <summary>
	/// Reserved tag for sign+encrypt ElGamal.
	/// MUST NOT be generated.
	/// An implementation MUST NOT generate ElGamal signatures.
	/// </summary>
	/// <remarks>Deprecated. use <see cref="IPublicKeyAlgorithmTags.ElgamalEncrypt"/> instead.</remarks>
	public const int ElgamalGeneral = 20;

	// Reserved Elgamal (Encrypt or Sign)
	/// <summary>Reserved tag for IETF-style S/MIME Diffie-Hellman.</summary>
	public const int DiffieHellman = 21;

	// Reserved for Diffie-Hellman (X9.42, as defined for IETF-S/MIME)
	/// <summary>Misnamed tag for legacy EdDSA.</summary>
	/// <remarks>Deprecated. use <see cref="IPublicKeyAlgorithmTags.EddsaLegacy"/> instead.</remarks>
	public const int Eddsa = 22;

	// EdDSA - (internet draft, but appearing in use); misnamed constant
	/// <summary>
	/// Legacy EdDSA (curve identified by OID).
	/// MUST NOT be used with v6 keys (use <see cref="IPublicKeyAlgorithmTags.Ed25519"/>, <see cref="IPublicKeyAlgorithmTags.Ed448"/> instead).
	/// </summary>
	public const int EddsaLegacy = 22;

	// new name for old EDDSA tag.
	/// <summary>Reserved tag for AEDH.</summary>
	public const int Aedh = 23;

	// Reserved
	/// <summary>Reserved tag for AEDSA.</summary>
	public const int Aedsa = 24;

	// Reserved
	/// <summary>
	/// X25519 encryption algorithm.
	/// RFC9580-compliant implementations MUST implement support for this.
	/// </summary>
	public const int X25519 = 25;

	// X25519
	/// <summary>X448 encryption algorithm.</summary>
	public const int X448 = 26;

	// X448
	/// <summary>
	/// Ed25519 signing algorithm.
	/// RFC9580-compliant implementations MUST implement support for this.
	/// </summary>
	public const int Ed25519 = 27;

	// new style Ed25519
	/// <summary>Ed448 signing algorithm.</summary>
	public const int Ed448 = 28;

	// new style Ed448
	/// <summary>
	/// ML-DSA-65 + Ed25519 composite signature algorithm (RFC 9980 sec. 5).
	/// Conformant implementations MUST implement this algorithm. MUST only be used with v6 keys and signatures.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-5"/>
	public const int MLDSA65_Ed25519 = 30;

	/// <summary>
	/// ML-DSA-87 + Ed448 composite signature algorithm (RFC 9980 sec. 5).
	/// MUST only be used with v6 keys and signatures.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-5"/>
	public const int MLDSA87_Ed448 = 31;

	/// <summary>
	/// SLH-DSA-SHAKE-128s signature algorithm (RFC 9980 sec. 6).
	/// MUST only be used with v6 keys and signatures.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-6"/>
	public const int SLHDSA_SHAKE_128s = 32;

	/// <summary>
	/// SLH-DSA-SHAKE-128f signature algorithm (RFC 9980 sec. 6).
	/// MUST only be used with v6 keys and signatures.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-6"/>
	public const int SLHDSA_SHAKE_128f = 33;

	/// <summary>
	/// SLH-DSA-SHAKE-256s signature algorithm (RFC 9980 sec. 6).
	/// MUST only be used with v6 keys and signatures.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-6"/>
	public const int SLHDSA_SHAKE_256s = 34;

	/// <summary>
	/// ML-KEM-768 + X25519 composite encryption algorithm (RFC 9980 sec. 4).
	/// Conformant implementations MUST implement this algorithm. It is the only PQ(/T) algorithm that may also be
	/// used in a v4 (encryption-capable sub)key; all others MUST only be used with v6 keys.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-4"/>
	public const int Mlkem768X25519 = 35;

	/// <summary>
	/// ML-KEM-1024 + X448 composite encryption algorithm (RFC 9980 sec. 4).
	/// MUST only be used with v6 keys.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-4"/>
	public const int Mlkem1024X448 = 36;

	public const int EXPERIMENTAL_1 = 100;

	public const int EXPERIMENTAL_2 = 101;

	public const int EXPERIMENTAL_3 = 102;

	public const int EXPERIMENTAL_4 = 103;

	public const int Experimental5 = 104;

	public const int Experimental6 = 105;

	public const int Experimental7 = 106;

	public const int Experimental8 = 107;

	public const int Experimental9 = 108;

	public const int Experimental10 = 109;

	public const int Experimental11 = 110;
}

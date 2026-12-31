namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Public key of the ML-DSA + EdDSA composite signature algorithms <see cref="IPublicKeyAlgorithmTags.MLDSA65_Ed25519"/>
/// and <see cref="IPublicKeyAlgorithmTags.MLDSA87_Ed448"/> (RFC 9980 sec. 5.3.2.1): the fixed-length EdDSA public key
/// in the RFC 8032 encoding of its curve, followed by the fixed-length ML-DSA public key in the FIPS 204 encoding.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-5.3.2.1"/>
/// <remarks>
/// The component lengths are fixed by the algorithm ID (RFC 9980 Tables 6 and 7), so the key knows which
/// algorithm it belongs to and the two components can be read back with <see cref="MLDsaCompositePublicBcpgKey.EdDSAPublicKey"/> and
/// <see cref="MLDsaCompositePublicBcpgKey.MLDSAPublicKey"/>.
/// </remarks>
public partial class MLDsaCompositePublicBcpgKey : OctetArrayBcpgKey {
	private readonly int algorithm;

	/// <summary>Parse the public key of the given composite algorithm from the packet stream.</summary>
	/// <param name="algorithm">
	/// public key algorithm ID, <see cref="IPublicKeyAlgorithmTags.MLDSA65_Ed25519"/> or
	///                  <see cref="IPublicKeyAlgorithmTags.MLDSA87_Ed448"/>
	/// </param>
	/// <param name="in">packet input stream positioned at the algorithm-specific key material</param>
	/// <remarks>Throws <c>IOException</c> if the key cannot be read</remarks>
	public MLDsaCompositePublicBcpgKey(int algorithm, BcpgInputStream @in) : base(GetLength(algorithm), @in) {
		this.algorithm = algorithm;
	}

	/// <summary>Construct the public key of the given composite algorithm from its two components.</summary>
	/// <param name="algorithm">
	/// public key algorithm ID, <see cref="IPublicKeyAlgorithmTags.MLDSA65_Ed25519"/> or
	///                  <see cref="IPublicKeyAlgorithmTags.MLDSA87_Ed448"/>
	/// </param>
	/// <param name="eddsaPublicKey">the Ed25519 (32 octets) or Ed448 (57 octets) public key</param>
	/// <param name="mldsaPublicKey">the ML-DSA-65 (1952 octets) or ML-DSA-87 (2592 octets) public key</param>
	public MLDsaCompositePublicBcpgKey(int algorithm, byte[] eddsaPublicKey, byte[] mldsaPublicKey) : base(GetLength(algorithm), Concatenate(algorithm, eddsaPublicKey, mldsaPublicKey)) {
		this.algorithm = algorithm;
	}

	private static byte[] Concatenate(int algorithm, byte[] eddsaPublicKey, byte[] mldsaPublicKey) {
		MLKemCompositePublicBcpgKey.CheckLength("EdDSA public key", GetEdDSAPublicKeyLength(algorithm), eddsaPublicKey);
		MLKemCompositePublicBcpgKey.CheckLength("ML-DSA public key", GetMLDSAPublicKeyLength(algorithm), mldsaPublicKey);
		return Arrays.Concatenate(eddsaPublicKey, mldsaPublicKey);
	}

	/// <summary>Return the public key algorithm ID this key belongs to.</summary>
	/// <value>
	/// <see cref="IPublicKeyAlgorithmTags.MLDSA65_Ed25519"/> or <see cref="IPublicKeyAlgorithmTags.MLDSA87_Ed448"/>
	/// </value>
	public virtual int Algorithm {
		get {
			return algorithm;
		}
	}

	/// <summary>Return the EdDSA (Ed25519 or Ed448) public key component.</summary>
	/// <value>EdDSA public key in RFC 8032 encoding</value>
	public virtual byte[] EdDSAPublicKey {
		get {
			byte[] key = GetKey();
			return Arrays.CopyOf(key, GetEdDSAPublicKeyLength(algorithm));
		}
	}

	/// <summary>Return the ML-DSA public key component.</summary>
	/// <value>ML-DSA public key in FIPS 204 encoding</value>
	public virtual byte[] MLDSAPublicKey {
		get {
			byte[] key = GetKey();
			return Arrays.CopyOfRange(key, GetEdDSAPublicKeyLength(algorithm), key.Length);
		}
	}

	/// <summary>
	/// Return the length of the algorithm-specific public key material for the given composite algorithm.
	/// </summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>total octet length of the EdDSA and ML-DSA public keys</returns>
	public static int GetLength(int algorithm) {
		return GetEdDSAPublicKeyLength(algorithm) + GetMLDSAPublicKeyLength(algorithm);
	}

	/// <summary>Return the length of the EdDSA public key component (RFC 9980 Table 6).</summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>32 for Ed25519, 57 for Ed448</returns>
	public static int GetEdDSAPublicKeyLength(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
			return Ed25519PublicBcpgKey.Length;
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
			return Ed448PublicBcpgKey.Length;
		default:
			throw new System.ArgumentException("not an ML-DSA composite algorithm: " + algorithm);
		}
	}

	/// <summary>Return the length of the ML-DSA public key component (RFC 9980 Table 7).</summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>1952 for ML-DSA-65, 2592 for ML-DSA-87</returns>
	public static int GetMLDSAPublicKeyLength(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
			return 1952;
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
			return 2592;
		default:
			throw new System.ArgumentException("not an ML-DSA composite algorithm: " + algorithm);
		}
	}

	/// <summary>
	/// Return the length of the EdDSA signature component of a composite signature (RFC 9980 Table 6).
	/// </summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>64 for Ed25519, 114 for Ed448</returns>
	public static int GetEdDSASignatureLength(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
			return 64;
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
			return 114;
		default:
			throw new System.ArgumentException("not an ML-DSA composite algorithm: " + algorithm);
		}
	}

	/// <summary>
	/// Return the length of the ML-DSA signature component of a composite signature (RFC 9980 Table 7).
	/// </summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>3309 for ML-DSA-65, 4627 for ML-DSA-87</returns>
	public static int GetMLDSASignatureLength(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
			return 3309;
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
			return 4627;
		default:
			throw new System.ArgumentException("not an ML-DSA composite algorithm: " + algorithm);
		}
	}

	/// <summary>
	/// Return the total length of a composite signature: the EdDSA signature followed by the ML-DSA signature
	/// (RFC 9980 sec. 5.3.1).
	/// </summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>3373 for ML-DSA-65 + Ed25519, 4741 for ML-DSA-87 + Ed448</returns>
	public static int GetSignatureLength(int algorithm) {
		return GetEdDSASignatureLength(algorithm) + GetMLDSASignatureLength(algorithm);
	}
}

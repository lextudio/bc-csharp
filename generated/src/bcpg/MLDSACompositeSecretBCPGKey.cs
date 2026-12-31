namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Secret key of the ML-DSA + EdDSA composite signature algorithms <see cref="IPublicKeyAlgorithmTags.MLDSA65_Ed25519"/>
/// and <see cref="IPublicKeyAlgorithmTags.MLDSA87_Ed448"/> (RFC 9980 sec. 5.3.2.2): the fixed-length EdDSA secret key
/// in the RFC 8032 encoding of its curve, followed by the 32 octet ML-DSA secret key in seed format - the value
/// xi of FIPS 204 ML-DSA.KeyGen, from which the signing key is expanded with ML-DSA.KeyGen_internal before use.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-5.3.2.2"/>
public partial class MLDsaCompositeSecretBcpgKey : OctetArrayBcpgKey {
	/// <summary>Length of the ML-DSA secret key in seed format (xi).</summary>
	public const int MldsaSeedLength = 32;

	private readonly int algorithm;

	/// <summary>
	/// Parse the secret key of the given composite algorithm from the (decrypted) secret key material.
	/// </summary>
	/// <param name="algorithm">
	/// public key algorithm ID, <see cref="IPublicKeyAlgorithmTags.MLDSA65_Ed25519"/> or
	///                  <see cref="IPublicKeyAlgorithmTags.MLDSA87_Ed448"/>
	/// </param>
	/// <param name="in">input stream positioned at the algorithm-specific secret key material</param>
	/// <remarks>Throws <c>IOException</c> if the key cannot be read</remarks>
	public MLDsaCompositeSecretBcpgKey(int algorithm, BcpgInputStream @in) : base(GetLength(algorithm), @in) {
		this.algorithm = algorithm;
	}

	/// <summary>Construct the secret key of the given composite algorithm from its two components.</summary>
	/// <param name="algorithm">
	/// public key algorithm ID, <see cref="IPublicKeyAlgorithmTags.MLDSA65_Ed25519"/> or
	///                  <see cref="IPublicKeyAlgorithmTags.MLDSA87_Ed448"/>
	/// </param>
	/// <param name="eddsaSecretKey">the Ed25519 (32 octets) or Ed448 (57 octets) secret key</param>
	/// <param name="mldsaSeed">the 32 octet ML-DSA seed xi</param>
	public MLDsaCompositeSecretBcpgKey(int algorithm, byte[] eddsaSecretKey, byte[] mldsaSeed) : base(GetLength(algorithm), Concatenate(algorithm, eddsaSecretKey, mldsaSeed)) {
		this.algorithm = algorithm;
	}

	private static byte[] Concatenate(int algorithm, byte[] eddsaSecretKey, byte[] mldsaSeed) {
		MLKemCompositePublicBcpgKey.CheckLength("EdDSA secret key", GetEdDSASecretKeyLength(algorithm), eddsaSecretKey);
		MLKemCompositePublicBcpgKey.CheckLength("ML-DSA seed", MldsaSeedLength, mldsaSeed);
		return Arrays.Concatenate(eddsaSecretKey, mldsaSeed);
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

	/// <summary>Return the EdDSA (Ed25519 or Ed448) secret key component.</summary>
	/// <value>EdDSA secret key in RFC 8032 encoding</value>
	public virtual byte[] EdDSASecretKey {
		get {
			byte[] key = GetKey();
			return Arrays.CopyOf(key, GetEdDSASecretKeyLength(algorithm));
		}
	}

	/// <summary>Return the ML-DSA seed xi.</summary>
	/// <value>32 octet ML-DSA seed</value>
	public virtual byte[] MLDSASeed {
		get {
			byte[] key = GetKey();
			return Arrays.CopyOfRange(key, GetEdDSASecretKeyLength(algorithm), key.Length);
		}
	}

	/// <summary>
	/// Return the length of the algorithm-specific secret key material for the given composite algorithm.
	/// </summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>total octet length of the EdDSA secret key and the ML-DSA seed</returns>
	public static int GetLength(int algorithm) {
		return GetEdDSASecretKeyLength(algorithm) + MldsaSeedLength;
	}

	/// <summary>Return the length of the EdDSA secret key component (RFC 9980 Table 6).</summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>32 for Ed25519, 57 for Ed448</returns>
	public static int GetEdDSASecretKeyLength(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
			return Ed25519SecretBcpgKey.Length;
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
			return Ed448SecretBcpgKey.Length;
		default:
			throw new System.ArgumentException("not an ML-DSA composite algorithm: " + algorithm);
		}
	}
}

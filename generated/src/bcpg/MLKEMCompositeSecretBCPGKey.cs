namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Secret key of the ML-KEM + ECDH composite encryption algorithms <see cref="IPublicKeyAlgorithmTags.Mlkem768X25519"/>
/// and <see cref="IPublicKeyAlgorithmTags.Mlkem1024X448"/> (RFC 9980 sec. 4.3.2.2): the fixed-length ECDH secret key
/// in the RFC 7748 encoding of its curve, followed by the 64 octet ML-KEM secret key in seed format - the
/// concatenation of the values d and z of FIPS 203 ML-KEM.KeyGen, from which the decapsulation key is expanded
/// with ML-KEM.KeyGen_internal before use.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-4.3.2.2"/>
public partial class MLKemCompositeSecretBcpgKey : OctetArrayBcpgKey {
	/// <summary>Length of the ML-KEM secret key in seed format: d || z, 32 octets each.</summary>
	public const int MlkemSeedLength = 64;

	private readonly int algorithm;

	/// <summary>
	/// Parse the secret key of the given composite algorithm from the (decrypted) secret key material.
	/// </summary>
	/// <param name="algorithm">
	/// public key algorithm ID, <see cref="IPublicKeyAlgorithmTags.Mlkem768X25519"/> or
	///                  <see cref="IPublicKeyAlgorithmTags.Mlkem1024X448"/>
	/// </param>
	/// <param name="in">input stream positioned at the algorithm-specific secret key material</param>
	/// <remarks>Throws <c>IOException</c> if the key cannot be read</remarks>
	public MLKemCompositeSecretBcpgKey(int algorithm, BcpgInputStream @in) : base(GetLength(algorithm), @in) {
		this.algorithm = algorithm;
	}

	/// <summary>Construct the secret key of the given composite algorithm from its two components.</summary>
	/// <param name="algorithm">
	/// public key algorithm ID, <see cref="IPublicKeyAlgorithmTags.Mlkem768X25519"/> or
	///                  <see cref="IPublicKeyAlgorithmTags.Mlkem1024X448"/>
	/// </param>
	/// <param name="ecdhSecretKey">the X25519 (32 octets) or X448 (56 octets) secret key</param>
	/// <param name="mlkemSeed">the 64 octet ML-KEM seed d || z</param>
	public MLKemCompositeSecretBcpgKey(int algorithm, byte[] ecdhSecretKey, byte[] mlkemSeed) : base(GetLength(algorithm), Concatenate(algorithm, ecdhSecretKey, mlkemSeed)) {
		this.algorithm = algorithm;
	}

	private static byte[] Concatenate(int algorithm, byte[] ecdhSecretKey, byte[] mlkemSeed) {
		MLKemCompositePublicBcpgKey.CheckLength("ECDH secret key", GetECDHSecretKeyLength(algorithm), ecdhSecretKey);
		MLKemCompositePublicBcpgKey.CheckLength("ML-KEM seed", MlkemSeedLength, mlkemSeed);
		return Arrays.Concatenate(ecdhSecretKey, mlkemSeed);
	}

	/// <summary>Return the public key algorithm ID this key belongs to.</summary>
	/// <value>
	/// <see cref="IPublicKeyAlgorithmTags.Mlkem768X25519"/> or <see cref="IPublicKeyAlgorithmTags.Mlkem1024X448"/>
	/// </value>
	public virtual int Algorithm {
		get {
			return algorithm;
		}
	}

	/// <summary>Return the ECDH (X25519 or X448) secret key component.</summary>
	/// <value>ECDH secret key in RFC 7748 encoding</value>
	public virtual byte[] ECDHSecretKey {
		get {
			byte[] key = GetKey();
			return Arrays.CopyOf(key, GetECDHSecretKeyLength(algorithm));
		}
	}

	/// <summary>Return the ML-KEM seed d || z.</summary>
	/// <value>64 octet ML-KEM seed</value>
	public virtual byte[] MLKEMSeed {
		get {
			byte[] key = GetKey();
			return Arrays.CopyOfRange(key, GetECDHSecretKeyLength(algorithm), key.Length);
		}
	}

	/// <summary>
	/// Return the length of the algorithm-specific secret key material for the given composite algorithm.
	/// </summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>total octet length of the ECDH secret key and the ML-KEM seed</returns>
	public static int GetLength(int algorithm) {
		return GetECDHSecretKeyLength(algorithm) + MlkemSeedLength;
	}

	/// <summary>Return the length of the ECDH secret key component (RFC 9980 Table 3).</summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>32 for X25519, 56 for X448</returns>
	public static int GetECDHSecretKeyLength(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.Mlkem768X25519:
			return X25519SecretBcpgKey.Length;
		case IPublicKeyAlgorithmTags.Mlkem1024X448:
			return X448SecretBcpgKey.Length;
		default:
			throw new System.ArgumentException("not an ML-KEM composite algorithm: " + algorithm);
		}
	}
}

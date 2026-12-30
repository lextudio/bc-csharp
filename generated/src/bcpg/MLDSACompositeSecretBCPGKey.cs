namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Secret key of the ML-DSA + EdDSA composite signature algorithms {@link PublicKeyAlgorithmTags#MLDSA65_Ed25519}
 * and {@link PublicKeyAlgorithmTags#MLDSA87_Ed448} (RFC 9980 sec. 5.3.2.2): the fixed-length EdDSA secret key
 * in the RFC 8032 encoding of its curve, followed by the 32 octet ML-DSA secret key in seed format - the value
 * xi of FIPS 204 ML-DSA.KeyGen, from which the signing key is expanded with ML-DSA.KeyGen_internal before use.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9980.html#section-5.3.2.2">
 *     RFC 9980 - Secret Key Packets (ML-DSA + EdDSA)</a>
 */
public partial class MLDsaCompositeSecretBcpgKey : OctetArrayBcpgKey {
	/*
	 * Length of the ML-DSA secret key in seed format (xi).
	 */
	public const int MLDSA_SEED_LENGTH = 32;

	private readonly int algorithm;

	/*
	 * Parse the secret key of the given composite algorithm from the (decrypted) secret key material.
	 *
	 * @param algorithm public key algorithm ID, {@link PublicKeyAlgorithmTags#MLDSA65_Ed25519} or
	 *                  {@link PublicKeyAlgorithmTags#MLDSA87_Ed448}
	 * @param in input stream positioned at the algorithm-specific secret key material
	 * @throws IOException if the key cannot be read
	 */
	public MLDsaCompositeSecretBcpgKey(int algorithm, BcpgInputStream @in) : base(GetLength(algorithm), @in) {
		this.algorithm = algorithm;
	}

	/*
	 * Construct the secret key of the given composite algorithm from its two components.
	 *
	 * @param algorithm public key algorithm ID, {@link PublicKeyAlgorithmTags#MLDSA65_Ed25519} or
	 *                  {@link PublicKeyAlgorithmTags#MLDSA87_Ed448}
	 * @param eddsaSecretKey the Ed25519 (32 octets) or Ed448 (57 octets) secret key
	 * @param mldsaSeed the 32 octet ML-DSA seed xi
	 */
	public MLDsaCompositeSecretBcpgKey(int algorithm, byte[] eddsaSecretKey, byte[] mldsaSeed) : base(GetLength(algorithm), Concatenate(algorithm, eddsaSecretKey, mldsaSeed)) {
		this.algorithm = algorithm;
	}

	private static byte[] Concatenate(int algorithm, byte[] eddsaSecretKey, byte[] mldsaSeed) {
		MLKemCompositePublicBcpgKey.CheckLength("EdDSA secret key", GetEdDSASecretKeyLength(algorithm), eddsaSecretKey);
		MLKemCompositePublicBcpgKey.CheckLength("ML-DSA seed", MLDSA_SEED_LENGTH, mldsaSeed);
		return Arrays.Concatenate(eddsaSecretKey, mldsaSeed);
	}

	/*
	 * Return the public key algorithm ID this key belongs to.
	 *
	 * @return {@link PublicKeyAlgorithmTags#MLDSA65_Ed25519} or {@link PublicKeyAlgorithmTags#MLDSA87_Ed448}
	 */
	public virtual int GetAlgorithm() {
		return algorithm;
	}

	/*
	 * Return the EdDSA (Ed25519 or Ed448) secret key component.
	 *
	 * @return EdDSA secret key in RFC 8032 encoding
	 */
	public virtual byte[] GetEdDSASecretKey() {
		byte[] key = GetKey();
		return Arrays.CopyOf(key, GetEdDSASecretKeyLength(algorithm));
	}

	/*
	 * Return the ML-DSA seed xi.
	 *
	 * @return 32 octet ML-DSA seed
	 */
	public virtual byte[] GetMLDSASeed() {
		byte[] key = GetKey();
		return Arrays.CopyOfRange(key, GetEdDSASecretKeyLength(algorithm), key.Length);
	}

	/*
	 * Return the length of the algorithm-specific secret key material for the given composite algorithm.
	 *
	 * @param algorithm public key algorithm ID
	 * @return total octet length of the EdDSA secret key and the ML-DSA seed
	 */
	public static int GetLength(int algorithm) {
		return GetEdDSASecretKeyLength(algorithm) + MLDSA_SEED_LENGTH;
	}

	/*
	 * Return the length of the EdDSA secret key component (RFC 9980 Table 6).
	 *
	 * @param algorithm public key algorithm ID
	 * @return 32 for Ed25519, 57 for Ed448
	 */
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

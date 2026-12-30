namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * Secret key of the ML-KEM + ECDH composite encryption algorithms {@link PublicKeyAlgorithmTags#MLKEM768_X25519}
 * and {@link PublicKeyAlgorithmTags#MLKEM1024_X448} (RFC 9980 sec. 4.3.2.2): the fixed-length ECDH secret key
 * in the RFC 7748 encoding of its curve, followed by the 64 octet ML-KEM secret key in seed format - the
 * concatenation of the values d and z of FIPS 203 ML-KEM.KeyGen, from which the decapsulation key is expanded
 * with ML-KEM.KeyGen_internal before use.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9980.html#section-4.3.2.2">
 *     RFC 9980 - Secret Key Packets (ML-KEM + ECDH)</a>
 */
public partial class MLKemCompositeSecretBcpgKey : OctetArrayBcpgKey {
	/*
	 * Length of the ML-KEM secret key in seed format: d || z, 32 octets each.
	 */
	public const int MLKEM_SEED_LENGTH = 64;

	private readonly int algorithm;

	/*
	 * Parse the secret key of the given composite algorithm from the (decrypted) secret key material.
	 *
	 * @param algorithm public key algorithm ID, {@link PublicKeyAlgorithmTags#MLKEM768_X25519} or
	 *                  {@link PublicKeyAlgorithmTags#MLKEM1024_X448}
	 * @param in input stream positioned at the algorithm-specific secret key material
	 * @throws IOException if the key cannot be read
	 */
	public MLKemCompositeSecretBcpgKey(int algorithm, BcpgInputStream @in) : base(GetLength(algorithm), @in) {
		this.algorithm = algorithm;
	}

	/*
	 * Construct the secret key of the given composite algorithm from its two components.
	 *
	 * @param algorithm public key algorithm ID, {@link PublicKeyAlgorithmTags#MLKEM768_X25519} or
	 *                  {@link PublicKeyAlgorithmTags#MLKEM1024_X448}
	 * @param ecdhSecretKey the X25519 (32 octets) or X448 (56 octets) secret key
	 * @param mlkemSeed the 64 octet ML-KEM seed d || z
	 */
	public MLKemCompositeSecretBcpgKey(int algorithm, byte[] ecdhSecretKey, byte[] mlkemSeed) : base(GetLength(algorithm), Concatenate(algorithm, ecdhSecretKey, mlkemSeed)) {
		this.algorithm = algorithm;
	}

	private static byte[] Concatenate(int algorithm, byte[] ecdhSecretKey, byte[] mlkemSeed) {
		MLKemCompositePublicBcpgKey.CheckLength("ECDH secret key", GetECDHSecretKeyLength(algorithm), ecdhSecretKey);
		MLKemCompositePublicBcpgKey.CheckLength("ML-KEM seed", MLKEM_SEED_LENGTH, mlkemSeed);
		return Arrays.Concatenate(ecdhSecretKey, mlkemSeed);
	}

	/*
	 * Return the public key algorithm ID this key belongs to.
	 *
	 * @return {@link PublicKeyAlgorithmTags#MLKEM768_X25519} or {@link PublicKeyAlgorithmTags#MLKEM1024_X448}
	 */
	public virtual int GetAlgorithm() {
		return algorithm;
	}

	/*
	 * Return the ECDH (X25519 or X448) secret key component.
	 *
	 * @return ECDH secret key in RFC 7748 encoding
	 */
	public virtual byte[] GetECDHSecretKey() {
		byte[] key = GetKey();
		return Arrays.CopyOf(key, GetECDHSecretKeyLength(algorithm));
	}

	/*
	 * Return the ML-KEM seed d || z.
	 *
	 * @return 64 octet ML-KEM seed
	 */
	public virtual byte[] GetMLKEMSeed() {
		byte[] key = GetKey();
		return Arrays.CopyOfRange(key, GetECDHSecretKeyLength(algorithm), key.Length);
	}

	/*
	 * Return the length of the algorithm-specific secret key material for the given composite algorithm.
	 *
	 * @param algorithm public key algorithm ID
	 * @return total octet length of the ECDH secret key and the ML-KEM seed
	 */
	public static int GetLength(int algorithm) {
		return GetECDHSecretKeyLength(algorithm) + MLKEM_SEED_LENGTH;
	}

	/*
	 * Return the length of the ECDH secret key component (RFC 9980 Table 3).
	 *
	 * @param algorithm public key algorithm ID
	 * @return 32 for X25519, 56 for X448
	 */
	public static int GetECDHSecretKeyLength(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.MLKEM768_X25519:
			return X25519SecretBcpgKey.Length;
		case IPublicKeyAlgorithmTags.MLKEM1024_X448:
			return X448SecretBcpgKey.Length;
		default:
			throw new System.ArgumentException("not an ML-KEM composite algorithm: " + algorithm);
		}
	}
}

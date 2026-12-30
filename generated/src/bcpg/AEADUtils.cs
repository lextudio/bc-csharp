namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

public partial class AeadUtilities : IAeadAlgorithmTags {
	private AeadUtilities() {
	}

	/*
	 * Return the length of the IV used by the given AEAD algorithm in octets.
	 *
	 * @param aeadAlgorithmTag AEAD algorithm identifier
	 * @return length of the IV
	 */
	public static int GetIVLength(global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag aeadAlgorithmTag) {
		int aeadAlgorithmTag_ = ((int)aeadAlgorithmTag);
		switch (aeadAlgorithmTag_) {
		case IAeadAlgorithmTags.EAX:
			return 16;
		case IAeadAlgorithmTags.OCB:
			return 15;
		case IAeadAlgorithmTags.GCM:
			return 12;
		default:
			throw new System.ArgumentException("Invalid AEAD algorithm tag: " + aeadAlgorithmTag_);
		}
	}

	/*
	 * Return the length of the authentication tag used by the given AEAD algorithm in octets.
	 *
	 * @param aeadAlgorithmTag AEAD algorithm identifier
	 * @return length of the auth tag
	 */
	public static int GetAuthTagLength(global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag aeadAlgorithmTag) {
		int aeadAlgorithmTag_ = ((int)aeadAlgorithmTag);
		switch (aeadAlgorithmTag_) {
		case IAeadAlgorithmTags.EAX:
		case IAeadAlgorithmTags.OCB:
		case IAeadAlgorithmTags.GCM:
			return 16;
		default:
			throw new System.ArgumentException("Invalid AEAD algorithm tag: " + aeadAlgorithmTag_);
		}
	}

	/*
	 * Split a given byte array containing <pre>m</pre> bytes of key and <pre>n-8</pre> bytes of IV into
	 * two separate byte arrays.
	 * <pre>m</pre> is the key length of the cipher algorithm, while <pre>n</pre> is the IV length of the AEAD algorithm.
	 * Note that the IV is filled with <pre>n-8</pre> bytes only, the remainder is left as 0s.
	 * Return an array of both arrays with the key at index 0 and the IV at index 1.
	 *
	 * @param messageKeyAndIv <pre>m+n-8</pre> bytes of concatenated message key and IV
	 * @param cipherAlgo      symmetric cipher algorithm
	 * @param aeadAlgo        AEAD algorithm
	 * @return array of arrays containing message key and IV
	 */
	public static byte[][] SplitMessageKeyAndIv(byte[] messageKeyAndIv, global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag cipherAlgo, global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag aeadAlgo) {
		int cipherAlgo_ = ((int)cipherAlgo);
		int aeadAlgo_ = ((int)aeadAlgo);
		int keyLen = SymmetricKeyUtilities.GetKeyLengthInOctets((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(cipherAlgo_));
		int ivLen = GetIVLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgo_));
		byte[] messageKey = new byte[keyLen];
		byte[] iv = new byte[ivLen];
		JavaSystem.Arraycopy(messageKeyAndIv, 0, messageKey, 0, messageKey.Length);
		JavaSystem.Arraycopy(messageKeyAndIv, messageKey.Length, iv, 0, ivLen - 8);
		return new byte[][] { messageKey, iv };
	}
}

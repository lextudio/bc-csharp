namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

public partial class AeadUtilities : IAeadAlgorithmTags {
	private AeadUtilities() {
	}

	/// <summary>Return the length of the IV used by the given AEAD algorithm in octets.</summary>
	/// <param name="aeadAlgorithmTag">AEAD algorithm identifier</param>
	/// <returns>length of the IV</returns>
	public static int GetIVLength(global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag aeadAlgorithmTag) {
		int aeadAlgorithmTag_ = ((int)aeadAlgorithmTag);
		switch (aeadAlgorithmTag_) {
		case IAeadAlgorithmTags.Eax:
			return 16;
		case IAeadAlgorithmTags.Ocb:
			return 15;
		case IAeadAlgorithmTags.Gcm:
			return 12;
		default:
			throw new System.ArgumentException("Invalid AEAD algorithm tag: " + aeadAlgorithmTag_);
		}
	}

	/// <summary>Return the length of the authentication tag used by the given AEAD algorithm in octets.</summary>
	/// <param name="aeadAlgorithmTag">AEAD algorithm identifier</param>
	/// <returns>length of the auth tag</returns>
	public static int GetAuthTagLength(global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag aeadAlgorithmTag) {
		int aeadAlgorithmTag_ = ((int)aeadAlgorithmTag);
		switch (aeadAlgorithmTag_) {
		case IAeadAlgorithmTags.Eax:
		case IAeadAlgorithmTags.Ocb:
		case IAeadAlgorithmTags.Gcm:
			return 16;
		default:
			throw new System.ArgumentException("Invalid AEAD algorithm tag: " + aeadAlgorithmTag_);
		}
	}

	/// <summary>Split a given byte array containing</summary>
	/// <param name="messageKeyAndIv"><code>m+n-8</code> bytes of concatenated message key and IV</param>
	/// <param name="cipherAlgo">symmetric cipher algorithm</param>
	/// <param name="aeadAlgo">AEAD algorithm</param>
	/// <returns>array of arrays containing message key and IV</returns>
	/// <remarks>
	/// <code>m</code> bytes of key and <code>n-8</code> bytes of IV into
	/// two separate byte arrays.
	/// <code>m</code> is the key length of the cipher algorithm, while <code>n</code> is the IV length of the AEAD algorithm.
	/// Note that the IV is filled with <code>n-8</code> bytes only, the remainder is left as 0s.
	/// Return an array of both arrays with the key at index 0 and the IV at index 1.
	/// </remarks>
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

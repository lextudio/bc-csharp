namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class PgpaeadUtil {
	protected PgpaeadUtil() {
	}

	/// <summary>Generate a nonce by xor-ing the given iv with the chunk index.</summary>
	/// <param name="iv">initialization vector</param>
	/// <param name="chunkIndex">chunk index</param>
	/// <returns>nonce</returns>
	protected static byte[] GetNonce(byte[] iv, long chunkIndex) {
		byte[] nonce = Arrays.Clone(iv);
		XorChunkId(nonce, chunkIndex);
		return nonce;
	}

	/// <summary>XOR the byte array with the chunk index in-place.</summary>
	/// <param name="nonce">byte array</param>
	/// <param name="chunkIndex">chunk index</param>
	protected static void XorChunkId(byte[] nonce, long chunkIndex) {
		int index = nonce.Length - 8;
		nonce[index++] ^= (byte)(chunkIndex >> 56);
		nonce[index++] ^= (byte)(chunkIndex >> 48);
		nonce[index++] ^= (byte)(chunkIndex >> 40);
		nonce[index++] ^= (byte)(chunkIndex >> 32);
		nonce[index++] ^= (byte)(chunkIndex >> 24);
		nonce[index++] ^= (byte)(chunkIndex >> 16);
		nonce[index++] ^= (byte)(chunkIndex >> 8);
		nonce[index] ^= (byte)chunkIndex;
	}

	/// <summary>Calculate an actual chunk length from the encoded chunk size.</summary>
	/// <param name="chunkSize">encoded chunk size</param>
	/// <returns>decoded length</returns>
	protected static long GetChunkLength(int chunkSize) {
		// RFC 9580 - 5.13.2
		if (chunkSize < 0 || chunkSize > 16) {
			throw new System.InvalidOperationException("chunkSize out of range");
		}
		return 1L << (chunkSize + 6);
	}
}

namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Base interface for an encryptor.
 */
public partial interface TlsEncryptor {
	/*
	 * Encrypt data from the passed in input array.
	 *
	 * @param input byte array containing the input data.
	 * @param inOff offset into input where the data starts.
	 * @param length the length of the data to encrypt.
	 * @return the encrypted data.
	 * @throws IOException in case of a processing error.
	 */
	byte[] Encrypt(byte[] input, int inOff, int length);
}

public sealed class TlsEncryptorLambda(System.Func<byte[], int, int, byte[]> body) : TlsEncryptor {
	public byte[] Encrypt(byte[] a0, int a1, int a2) {
		return body(a0, a1, a2);
	}
}

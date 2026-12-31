namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>Base interface for an encryptor.</summary>
public partial interface ITlsEncryptor {
	/// <summary>Encrypt data from the passed in input array.</summary>
	/// <param name="input">byte array containing the input data.</param>
	/// <param name="inOff">offset into input where the data starts.</param>
	/// <param name="length">the length of the data to encrypt.</param>
	/// <returns>the encrypted data.</returns>
	/// <remarks>Throws <c>IOException</c> in case of a processing error.</remarks>
	byte[] Encrypt(byte[] input, int inOff, int length);
}

public sealed class TlsEncryptorLambda(System.Func<byte[], int, int, byte[]> body) : ITlsEncryptor {
	public byte[] Encrypt(byte[] a0, int a1, int a2) {
		return body(a0, a1, a2);
	}
}

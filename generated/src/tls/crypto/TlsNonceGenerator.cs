namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface TlsNonceGenerator {
	/*
	 * Generate a nonce byte[] string.
	 *
	 * @param size the length, in bytes, of the nonce to generate.
	 * @return the nonce value.
	 */
	byte[] GenerateNonce(int size);
}

public sealed class TlsNonceGeneratorLambda(System.Func<int, byte[]> body) : TlsNonceGenerator {
	public byte[] GenerateNonce(int a0) {
		return body(a0);
	}
}

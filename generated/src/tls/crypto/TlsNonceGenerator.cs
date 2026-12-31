namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface ITlsNonceGenerator {
	/// <summary>Generate a nonce byte[] string.</summary>
	/// <param name="size">the length, in bytes, of the nonce to generate.</param>
	/// <returns>the nonce value.</returns>
	byte[] GenerateNonce(int size);
}

public sealed class TlsNonceGeneratorLambda(System.Func<int, byte[]> body) : ITlsNonceGenerator {
	public byte[] GenerateNonce(int a0) {
		return body(a0);
	}
}

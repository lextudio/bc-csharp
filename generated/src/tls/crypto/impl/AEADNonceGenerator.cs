namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Sharpen;

public partial interface IAeadNonceGenerator {
	void GenerateNonce(byte[] nonce);
}

public sealed class IAeadNonceGeneratorLambda(System.Action<byte[]> body) : IAeadNonceGenerator {
	public void GenerateNonce(byte[] a0) {
		body(a0);
	}
}

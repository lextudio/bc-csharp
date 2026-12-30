namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;

public partial interface IAeadNonceGeneratorFactory {
	IAeadNonceGenerator Create(byte[] baseNonce, int counterSizeInBits);
}

public sealed class IAeadNonceGeneratorFactoryLambda(System.Func<byte[], int, IAeadNonceGenerator> body) : IAeadNonceGeneratorFactory {
	public IAeadNonceGenerator Create(byte[] a0, int a1) {
		return body(a0, a1);
	}
}

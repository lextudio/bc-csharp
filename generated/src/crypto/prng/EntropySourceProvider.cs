namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface IEntropySourceProvider {
	IEntropySource Get(int bitsRequired);
}

public sealed class IEntropySourceProviderLambda(System.Func<int, IEntropySource> body) : IEntropySourceProvider {
	public IEntropySource Get(int a0) {
		return body(a0);
	}
}

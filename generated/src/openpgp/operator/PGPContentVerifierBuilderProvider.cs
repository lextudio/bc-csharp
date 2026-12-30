namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/*
 * Provider for {@link PGPContentVerifierBuilder} instances.
 * The purpose of this class is to act as an abstract factory, whose subclasses can decide, which concrete
 * implementation of {@link PGPContentVerifierBuilder} (builder for objects check signatures for correctness)
 * to provide.
 */
public partial interface IPgpContentVerifierBuilderProvider {
	IPgpContentVerifierBuilder Get(int keyAlgorithm, int hashAlgorithm);
}

public sealed class IPgpContentVerifierBuilderProviderLambda(System.Func<int, int, IPgpContentVerifierBuilder> body) : IPgpContentVerifierBuilderProvider {
	public IPgpContentVerifierBuilder Get(int a0, int a1) {
		return body(a0, a1);
	}
}

namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Provider for <see cref="IPgpContentVerifierBuilder"/> instances.
/// The purpose of this class is to act as an abstract factory, whose subclasses can decide, which concrete
/// implementation of <see cref="IPgpContentVerifierBuilder"/> (builder for objects check signatures for correctness)
/// to provide.
/// </summary>
public partial interface IPgpContentVerifierBuilderProvider {
	IPgpContentVerifierBuilder Get(int keyAlgorithm, int hashAlgorithm);
}

public sealed class IPgpContentVerifierBuilderProviderLambda(System.Func<int, int, IPgpContentVerifierBuilder> body) : IPgpContentVerifierBuilderProvider {
	public IPgpContentVerifierBuilder Get(int a0, int a1) {
		return body(a0, a1);
	}
}

namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Provider for <see cref="IPbeSecretKeyDecryptorBuilder"/> instances.
/// The purpose of this class is to act as an abstract factory, whose subclasses can decide, which concrete
/// implementation of <see cref="IPbeSecretKeyDecryptorBuilder"/> (builder for objects that can unlock encrypted
/// secret keys) to return.
/// </summary>
public partial interface IPbeSecretKeyDecryptorBuilderProvider {
	IPbeSecretKeyDecryptorBuilder Provide();
}

public sealed class IPbeSecretKeyDecryptorBuilderProviderLambda(System.Func<IPbeSecretKeyDecryptorBuilder> body) : IPbeSecretKeyDecryptorBuilderProvider {
	public IPbeSecretKeyDecryptorBuilder Provide() {
		return body();
	}
}

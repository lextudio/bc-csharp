namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/*
 * Provider for {@link PBESecretKeyDecryptorBuilder} instances.
 * The purpose of this class is to act as an abstract factory, whose subclasses can decide, which concrete
 * implementation of {@link PBESecretKeyDecryptorBuilder} (builder for objects that can unlock encrypted
 * secret keys) to return.
 */
public partial interface IPbeSecretKeyDecryptorBuilderProvider {
	IPbeSecretKeyDecryptorBuilder Provide();
}

public sealed class IPbeSecretKeyDecryptorBuilderProviderLambda(System.Func<IPbeSecretKeyDecryptorBuilder> body) : IPbeSecretKeyDecryptorBuilderProvider {
	public IPbeSecretKeyDecryptorBuilder Provide() {
		return body();
	}
}

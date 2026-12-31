namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Builder for <see cref="IPgpContentSigner"/> objects.
/// The purpose of this class is to act as an abstract factory, whose subclasses can decide, which concrete
/// implementation to use for the <see cref="IPgpContentSigner"/>.
/// </summary>
public partial interface IPgpContentSignerBuilder {
	IPgpContentSigner Build(int signatureType, PgpPrivateKey privateKey);
}

public sealed class IPgpContentSignerBuilderLambda(System.Func<int, PgpPrivateKey, IPgpContentSigner> body) : IPgpContentSignerBuilder {
	public IPgpContentSigner Build(int a0, PgpPrivateKey a1) {
		return body(a0, a1);
	}
}

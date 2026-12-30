namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Operator;

using Org.BouncyCastle.Sharpen;
using IKeyPassphraseProvider = Org.BouncyCastle.Bcpg.OpenPgp.Api.IKeyPassphraseProvider;
using OpenPgpKey = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpKey;
using PgpContentSignerBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.PgpContentSignerBuilderProvider;

public partial interface IPgpContentSignerBuilderProviderFactory {
	PgpContentSignerBuilderProvider GetPGPContentSignerBuilderProvider(OpenPgpKey.OpenPgpSecretKey secretKey, IKeyPassphraseProvider keyPassphraseProvider, int hashAlgorithmId);
}

public sealed class IPgpContentSignerBuilderProviderFactoryLambda(System.Func<OpenPgpKey.OpenPgpSecretKey, IKeyPassphraseProvider, int, PgpContentSignerBuilderProvider> body) : IPgpContentSignerBuilderProviderFactory {
	public PgpContentSignerBuilderProvider GetPGPContentSignerBuilderProvider(OpenPgpKey.OpenPgpSecretKey a0, IKeyPassphraseProvider a1, int a2) {
		return body(a0, a1, a2);
	}
}

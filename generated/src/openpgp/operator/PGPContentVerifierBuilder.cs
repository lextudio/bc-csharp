namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public partial interface IPgpContentVerifierBuilder {
	IPgpContentVerifier Build(PgpPublicKey publicKey);
}

public sealed class IPgpContentVerifierBuilderLambda(System.Func<PgpPublicKey, IPgpContentVerifier> body) : IPgpContentVerifierBuilder {
	public IPgpContentVerifier Build(PgpPublicKey a0) {
		return body(a0);
	}
}

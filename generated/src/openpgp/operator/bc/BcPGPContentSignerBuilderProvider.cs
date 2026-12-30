namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using IPgpContentSignerBuilder = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentSignerBuilder;
using PgpContentSignerBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.PgpContentSignerBuilderProvider;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;

public partial class BcPgpContentSignerBuilderProvider : PgpContentSignerBuilderProvider {
	public BcPgpContentSignerBuilderProvider(int hashAlgorithmId) : base(hashAlgorithmId) {
	}

	public override IPgpContentSignerBuilder Get(PgpPublicKey signingKey) {
		return new BcPgpContentSignerBuilder(((int)signingKey.Algorithm), hashAlgorithmId);
	}
}

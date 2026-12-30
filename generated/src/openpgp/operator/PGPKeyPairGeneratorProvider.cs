namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public abstract partial class PgpKeyPairGeneratorProvider {
	public abstract PgpKeyPairGenerator Get(int version, Date creationTime);
}

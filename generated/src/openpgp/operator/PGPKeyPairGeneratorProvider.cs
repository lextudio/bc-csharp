namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Sharpen;

public abstract partial class PgpKeyPairGeneratorProvider {
	public abstract PgpKeyPairGenerator Get(int version, Date creationTime);
}

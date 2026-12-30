namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using PgpSecretKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKeyRing;
using PgpSecretKeyRingCollection = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKeyRingCollection;

public partial class BcPgpSecretKeyRingCollection : PgpSecretKeyRingCollection {
	public BcPgpSecretKeyRingCollection(byte[] encoding) : this(new ByteArrayInputStream(encoding)) {
	}

	public BcPgpSecretKeyRingCollection(InputStream @in) : base(@in, new BcKeyFingerprintCalculator()) {
	}

	public BcPgpSecretKeyRingCollection(Collection<PgpSecretKeyRing> collection) : base(collection) {
	}
}

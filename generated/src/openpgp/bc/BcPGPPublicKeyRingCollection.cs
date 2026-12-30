namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using PgpPublicKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKeyRing;
using PgpPublicKeyRingCollection = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKeyRingCollection;

public partial class BcPgpPublicKeyRingCollection : PgpPublicKeyRingCollection {
	public BcPgpPublicKeyRingCollection(byte[] encoding) : this(new ByteArrayInputStream(encoding)) {
	}

	public BcPgpPublicKeyRingCollection(InputStream @in) : base(@in, new BcKeyFingerprintCalculator()) {
	}

	public BcPgpPublicKeyRingCollection(Collection<PgpPublicKeyRing> collection) : base(collection) {
	}
}

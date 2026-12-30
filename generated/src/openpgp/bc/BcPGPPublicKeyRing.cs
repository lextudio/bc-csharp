namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using IKeyFingerPrintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IKeyFingerPrintCalculator;
using PgpPublicKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKeyRing;

public partial class BcPgpPublicKeyRing : PgpPublicKeyRing {
	private static IKeyFingerPrintCalculator fingerPrintCalculator = new BcKeyFingerprintCalculator();

	public BcPgpPublicKeyRing(byte[] encoding) : base(encoding, fingerPrintCalculator) {
	}

	public BcPgpPublicKeyRing(InputStream @in) : base(@in, fingerPrintCalculator) {
	}
}

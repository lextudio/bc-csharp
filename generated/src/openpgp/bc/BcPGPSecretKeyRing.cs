namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using IKeyFingerPrintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IKeyFingerPrintCalculator;
using PgpSecretKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKeyRing;

public partial class BcPgpSecretKeyRing : PgpSecretKeyRing {
	private static IKeyFingerPrintCalculator fingerPrintCalculator = new BcKeyFingerprintCalculator();

	public BcPgpSecretKeyRing(byte[] encoding) : base(encoding, fingerPrintCalculator) {
	}

	public BcPgpSecretKeyRing(InputStream @in) : base(@in, fingerPrintCalculator) {
	}
}

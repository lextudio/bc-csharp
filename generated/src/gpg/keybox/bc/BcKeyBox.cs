namespace Org.BouncyCastle.Gpg.Keybox.Bc;

using Org.BouncyCastle.Sharpen;
using BcKeyFingerprintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcKeyFingerprintCalculator;
using KeyBox = Org.BouncyCastle.Gpg.Keybox.KeyBox;

public partial class BcKeyBox : KeyBox {
	public BcKeyBox(byte[] encoding) : base(encoding, new BcKeyFingerprintCalculator(), new BcBlobVerifier()) {
	}

	public BcKeyBox(InputStream input) : base(input, new BcKeyFingerprintCalculator(), new BcBlobVerifier()) {
	}
}

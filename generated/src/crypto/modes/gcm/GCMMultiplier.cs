namespace Org.BouncyCastle.Crypto.Modes.Gcm;

using Org.BouncyCastle.Sharpen;

public partial interface IGcmMultiplier {
	void Init(byte[] H);

	void MultiplyH(byte[] x);
}

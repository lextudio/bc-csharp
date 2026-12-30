namespace Org.BouncyCastle.Crypto.Modes.Gcm;

using Sharpen;

public partial interface IGcmMultiplier {
	void Init(byte[] H);

	void MultiplyH(byte[] x);
}

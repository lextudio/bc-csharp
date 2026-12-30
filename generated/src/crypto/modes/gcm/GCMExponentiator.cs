namespace Org.BouncyCastle.Crypto.Modes.Gcm;

using Sharpen;

public partial interface IGcmExponentiator {
	void Init(byte[] x);

	void ExponentiateX(long pow, byte[] output);
}

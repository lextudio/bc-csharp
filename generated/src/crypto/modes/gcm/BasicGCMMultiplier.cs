namespace Org.BouncyCastle.Crypto.Modes.Gcm;

using Org.BouncyCastle.Sharpen;

public partial class BasicGcmMultiplier : IGcmMultiplier {
	private long[] H;

	public virtual void Init(byte[] H) {
		this.H = GcmUtilities.AsLongs(H);
	}

	public virtual void MultiplyH(byte[] x) {
		GcmUtilities.Multiply(x, H);
	}
}

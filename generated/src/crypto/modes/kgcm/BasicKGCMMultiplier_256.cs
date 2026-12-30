namespace Org.BouncyCastle.Crypto.Modes.Kgcm;

using Org.BouncyCastle.Sharpen;

public partial class BasicKgcmMultiplier_256 : IKgcmMultiplier {
	private readonly long[] H = new long[KgcmUtil_256.SIZE];

	public virtual void Init(long[] H) {
		KgcmUtil_256.Copy(H, this.H);
	}

	public virtual void MultiplyH(long[] z) {
		KgcmUtil_256.Multiply(z, H, z);
	}
}

namespace Org.BouncyCastle.Crypto.Modes.Kgcm;

using Org.BouncyCastle.Sharpen;

public partial class BasicKgcmMultiplier_128 : IKgcmMultiplier {
	private readonly long[] H = new long[KgcmUtil_128.Size];

	public virtual void Init(long[] H) {
		KgcmUtil_128.Copy(H, this.H);
	}

	public virtual void MultiplyH(long[] z) {
		KgcmUtil_128.Multiply(z, H, z);
	}
}

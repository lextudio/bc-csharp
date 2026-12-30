namespace Org.BouncyCastle.Crypto.Modes.Kgcm;

using Org.BouncyCastle.Sharpen;

public partial class BasicKgcmMultiplier_512 : IKgcmMultiplier {
	private readonly long[] H = new long[KgcmUtil_512.SIZE];

	public virtual void Init(long[] H) {
		KgcmUtil_512.Copy(H, this.H);
	}

	public virtual void MultiplyH(long[] z) {
		KgcmUtil_512.Multiply(z, H, z);
	}
}

namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;

public partial class ScaleXNegateYPointMap : IECPointMap {
	protected readonly ECFieldElement scale;

	public ScaleXNegateYPointMap(ECFieldElement scale) {
		this.scale = scale;
	}

	public virtual ECPoint Map(ECPoint p) {
		return p.ScaleXNegateY(scale);
	}
}

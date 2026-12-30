namespace Org.BouncyCastle.Math.EC;

using Sharpen;

public partial class ScaleYNegateXPointMap : ECPointMap {
	protected readonly ECFieldElement scale;

	public ScaleYNegateXPointMap(ECFieldElement scale) {
		this.scale = scale;
	}

	public virtual ECPoint Map(ECPoint p) {
		return p.ScaleYNegateX(scale);
	}
}

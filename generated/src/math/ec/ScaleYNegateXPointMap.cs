namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;

public partial class ScaleYNegateXPointMap : IECPointMap {
	protected readonly ECFieldElement scale;

	public ScaleYNegateXPointMap(ECFieldElement scale) {
		this.scale = scale;
	}

	public virtual ECPoint Map(ECPoint p) {
		return p.ScaleYNegateX(scale);
	}
}

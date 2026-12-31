namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;

public partial class ScaleXPointMap : IECPointMap {
	protected readonly ECFieldElement scale;

	public ScaleXPointMap(ECFieldElement scale) {
		this.scale = scale;
	}

	public virtual ECPoint Map(ECPoint p) {
		return p.ScaleX(scale);
	}
}

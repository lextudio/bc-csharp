namespace Org.BouncyCastle.Math.EC;

using Sharpen;

public partial class ScaleXPointMap : ECPointMap {
	protected readonly ECFieldElement scale;

	public ScaleXPointMap(ECFieldElement scale) {
		this.scale = scale;
	}

	public virtual ECPoint Map(ECPoint p) {
		return p.ScaleX(scale);
	}
}

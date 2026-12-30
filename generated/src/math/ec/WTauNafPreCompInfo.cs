namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using AbstractF2mPoint = Org.BouncyCastle.Math.EC.AbstractF2mPoint;

/*
 * Class holding precomputation data for the WTNAF (Window
 * <code>&tau;</code>-adic Non-Adjacent Form) algorithm.
 */
public partial class WTauNafPreCompInfo : PreCompInfo {
	/*
	 * Array holding the precomputed <code>ECPoint.AbstractF2m</code>s used for the
	 * WTNAF multiplication.
	 */
	protected AbstractF2mPoint[] m_preComp = null;

	public virtual AbstractF2mPoint[] PreComp {
		get {
			return m_preComp;
		}
	}

	public virtual void SetPreComp(AbstractF2mPoint[] preComp) {
		this.m_preComp = preComp;
	}
}

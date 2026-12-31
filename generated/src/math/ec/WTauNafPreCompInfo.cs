namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using AbstractF2mPoint = Org.BouncyCastle.Math.EC.AbstractF2mPoint;

/// <summary>
/// Class holding precomputation data for the WTNAF (Window
/// <c>&amp;tau;</c>-adic Non-Adjacent Form) algorithm.
/// </summary>
public partial class WTauNafPreCompInfo : IPreCompInfo {
	/// <summary>
	/// Array holding the precomputed <c>ECPoint.AbstractF2m</c>s used for the
	/// WTNAF multiplication.
	/// </summary>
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

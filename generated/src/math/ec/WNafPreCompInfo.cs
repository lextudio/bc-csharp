namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * Class holding precomputation data for the WNAF (Window Non-Adjacent Form)
 * algorithm.
 */
public partial class WNafPreCompInfo : PreCompInfo {
	internal volatile int promotionCountdown = 4;

	protected int m_confWidth = -1;

	/*
	 * Array holding the precomputed <code>ECPoint</code>s used for a Window
	 * NAF multiplication.
	 */
	protected ECPoint[] m_preComp = null;

	/*
	 * Array holding the negations of the precomputed <code>ECPoint</code>s used
	 * for a Window NAF multiplication.
	 */
	protected ECPoint[] m_preCompNeg = null;

	/*
	 * Holds an <code>ECPoint</code> representing twice(this). Used for the
	 * Window NAF multiplication to create or extend the precomputed values.
	 */
	protected ECPoint m_twice = null;

	protected int m_width = -1;

	internal virtual int DecrementPromotionCountdown() {
		int t = promotionCountdown;
		if (t > 0) {
			promotionCountdown = --t;
		}
		return t;
	}

	internal virtual int GetPromotionCountdown() {
		return promotionCountdown;
	}

	internal virtual void SetPromotionCountdown(int promotionCountdown) {
		this.promotionCountdown = promotionCountdown;
	}

	public virtual bool IsPromoted {
		get {
			return promotionCountdown <= 0;
		}
	}

	public virtual int ConfWidth {
		get {
			return m_confWidth;
		}
	}

	public virtual void SetConfWidth(int confWidth) {
		this.m_confWidth = confWidth;
	}

	public virtual ECPoint[] PreComp {
		get {
			return m_preComp;
		}
	}

	public virtual void SetPreComp(ECPoint[] preComp) {
		this.m_preComp = preComp;
	}

	public virtual ECPoint[] PreCompNeg {
		get {
			return m_preCompNeg;
		}
	}

	public virtual void SetPreCompNeg(ECPoint[] preCompNeg) {
		this.m_preCompNeg = preCompNeg;
	}

	public virtual ECPoint Twice {
		get {
			return m_twice;
		}
	}

	public virtual void SetTwice(ECPoint twice) {
		this.m_twice = twice;
	}

	public virtual int Width {
		get {
			return m_width;
		}
	}

	public virtual void SetWidth(int width) {
		this.m_width = width;
	}
}

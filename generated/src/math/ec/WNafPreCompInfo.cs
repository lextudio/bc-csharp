namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>
/// Class holding precomputation data for the WNAF (Window Non-Adjacent Form)
/// algorithm.
/// </summary>
public partial class WNafPreCompInfo : IPreCompInfo {
	internal volatile int promotionCountdown = 4;

	protected int m_confWidth = -1;

	/// <summary>
	/// Array holding the precomputed <c>ECPoint</c>s used for a Window
	/// NAF multiplication.
	/// </summary>
	protected ECPoint[] m_preComp = null;

	/// <summary>
	/// Array holding the negations of the precomputed <c>ECPoint</c>s used
	/// for a Window NAF multiplication.
	/// </summary>
	protected ECPoint[] m_preCompNeg = null;

	/// <summary>
	/// Holds an <c>ECPoint</c> representing twice(this). Used for the
	/// Window NAF multiplication to create or extend the precomputed values.
	/// </summary>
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

namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using ECLookupTable = Org.BouncyCastle.Math.EC.ECLookupTable;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * Class holding precomputation data for fixed-point multiplications.
 */
public partial class FixedPointPreCompInfo : PreCompInfo {
	protected ECPoint m_offset = null;

	/*
	 * Lookup table for the precomputed {@link ECPoint}s used for a fixed point multiplication.
	 */
	protected ECLookupTable m_lookupTable = null;

	/*
	 * The width used for the precomputation. If a larger width precomputation
	 * is already available this may be larger than was requested, so calling
	 * code should refer to the actual width.
	 */
	protected int m_width = -1;

	public virtual ECLookupTable LookupTable {
		get {
			return m_lookupTable;
		}
	}

	public virtual void SetLookupTable(ECLookupTable lookupTable) {
		this.m_lookupTable = lookupTable;
	}

	public virtual ECPoint Offset {
		get {
			return m_offset;
		}
	}

	public virtual void SetOffset(ECPoint offset) {
		this.m_offset = offset;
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

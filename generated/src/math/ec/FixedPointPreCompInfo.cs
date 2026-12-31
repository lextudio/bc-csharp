namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using IECLookupTable = Org.BouncyCastle.Math.EC.IECLookupTable;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>Class holding precomputation data for fixed-point multiplications.</summary>
public partial class FixedPointPreCompInfo : IPreCompInfo {
	protected ECPoint m_offset = null;

	/// <summary>
	/// Lookup table for the precomputed <see cref="ECPoint"/>s used for a fixed point multiplication.
	/// </summary>
	protected IECLookupTable m_lookupTable = null;

	/// <summary>
	/// The width used for the precomputation. If a larger width precomputation
	/// is already available this may be larger than was requested, so calling
	/// code should refer to the actual width.
	/// </summary>
	protected int m_width = -1;

	public virtual IECLookupTable LookupTable {
		get {
			return m_lookupTable;
		}
	}

	public virtual void SetLookupTable(IECLookupTable lookupTable) {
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

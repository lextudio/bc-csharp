namespace Org.BouncyCastle.Math.EC.Endo;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IPreCompInfo = Org.BouncyCastle.Math.EC.Multiplier.IPreCompInfo;

public partial class EndoPreCompInfo : IPreCompInfo {
	protected IECEndomorphism m_endomorphism;

	protected ECPoint m_mappedPoint;

	public virtual IECEndomorphism Endomorphism {
		get {
			return m_endomorphism;
		}
	}

	public virtual void SetEndomorphism(IECEndomorphism endomorphism) {
		this.m_endomorphism = endomorphism;
	}

	public virtual ECPoint MappedPoint {
		get {
			return m_mappedPoint;
		}
	}

	public virtual void SetMappedPoint(ECPoint mappedPoint) {
		this.m_mappedPoint = mappedPoint;
	}
}

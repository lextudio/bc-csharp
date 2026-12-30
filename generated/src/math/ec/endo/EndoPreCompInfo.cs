namespace Org.BouncyCastle.Math.EC.Endo;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using PreCompInfo = Org.BouncyCastle.Math.EC.Multiplier.PreCompInfo;

public partial class EndoPreCompInfo : PreCompInfo {
	protected ECEndomorphism m_endomorphism;

	protected ECPoint m_mappedPoint;

	public virtual ECEndomorphism Endomorphism {
		get {
			return m_endomorphism;
		}
	}

	public virtual void SetEndomorphism(ECEndomorphism endomorphism) {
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

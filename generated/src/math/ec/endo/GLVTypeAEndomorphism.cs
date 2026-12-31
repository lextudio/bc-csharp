namespace Org.BouncyCastle.Math.EC.Endo;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using IECPointMap = Org.BouncyCastle.Math.EC.IECPointMap;
using ScaleYNegateXPointMap = Org.BouncyCastle.Math.EC.ScaleYNegateXPointMap;

public partial class GlvTypeAEndomorphism : IGlvEndomorphism {
	protected readonly GlvTypeAParameters m_parameters;

	protected readonly IECPointMap m_pointMap;

	public GlvTypeAEndomorphism(ECCurve curve, GlvTypeAParameters parameters) {
		/*
		 * NOTE: 'curve' MUST only be used to create a suitable ECFieldElement. Due to the way
		 * ECCurve configuration works, 'curve' will not be the actual instance of ECCurve that the
		 * endomorphism is being used with.
		 */
		this.m_parameters = parameters;
		this.m_pointMap = new ScaleYNegateXPointMap(curve.FromBigInteger(parameters.I));
	}

	public virtual BigInteger[] DecomposeScalar(BigInteger k) {
		return EndoUtilities.DecomposeScalar(m_parameters.SplitParams, k);
	}

	public virtual IECPointMap PointMap {
		get {
			return m_pointMap;
		}
	}

	public virtual bool HasEfficientPointMap {
		get {
			return true;
		}
	}
}

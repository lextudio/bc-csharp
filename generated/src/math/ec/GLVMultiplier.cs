namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using EndoUtilities = Org.BouncyCastle.Math.EC.Endo.EndoUtilities;
using IGlvEndomorphism = Org.BouncyCastle.Math.EC.Endo.IGlvEndomorphism;

public partial class GlvMultiplier : AbstractECMultiplier {
	protected readonly ECCurve curve;

	protected readonly IGlvEndomorphism glvEndomorphism;

	public GlvMultiplier(ECCurve curve, IGlvEndomorphism glvEndomorphism) {
		if (curve == null || curve.Order == null) {
			throw new System.ArgumentException("Need curve with known group order");
		}
		this.curve = curve;
		this.glvEndomorphism = glvEndomorphism;
	}

	protected override ECPoint MultiplyPositive(ECPoint p, BigInteger k) {
		if (!curve.Equals(p.Curve)) {
			throw new System.InvalidOperationException();
		}
		BigInteger n = p.Curve.Order;
		BigInteger[] ab = glvEndomorphism.DecomposeScalar(k.Mod(n));
		BigInteger a = ab[0];
		BigInteger b = ab[1];
		if (glvEndomorphism.HasEfficientPointMap) {
			return ECAlgorithms.ImplShamirsTrickWNaf(glvEndomorphism, p, a, b);
		}
		ECPoint q = EndoUtilities.MapPoint(glvEndomorphism, p);
		return ECAlgorithms.ImplShamirsTrickWNaf(p, a, q, b);
	}
}

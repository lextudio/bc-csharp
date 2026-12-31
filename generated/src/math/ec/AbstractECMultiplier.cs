namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

public abstract partial class AbstractECMultiplier : IECMultiplier {
	public virtual ECPoint Multiply(ECPoint p, BigInteger k) {
		int sign = k.Signum();
		if (sign == 0 || p.IsInfinity) {
			return p.Curve.Infinity;
		}
		ECPoint positive = MultiplyPositive(p, k.Abs());
		ECPoint result = sign > 0 ? positive : positive.Negate();
		/*
		 * Although the various multipliers ought not to produce invalid output under normal
		 * circumstances, a final check here is advised to guard against fault attacks.
		 */
		return CheckResult(result);
	}

	protected abstract ECPoint MultiplyPositive(ECPoint p, BigInteger k);

	protected virtual ECPoint CheckResult(ECPoint p) {
		return ECAlgorithms.ImplCheckResult(p);
	}
}

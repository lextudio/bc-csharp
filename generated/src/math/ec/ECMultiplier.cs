namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * Interface for classes encapsulating a point multiplication algorithm
 * for <code>ECPoint</code>s.
 */
public partial interface ECMultiplier {
	/*
	 * Multiplies the <code>ECPoint p</code> by <code>k</code>, i.e.
	 * <code>p</code> is added <code>k</code> times to itself.
	 * @param p The <code>ECPoint</code> to be multiplied.
	 * @param k The factor by which <code>p</code> is multiplied.
	 * @return <code>p</code> multiplied by <code>k</code>.
	 */
	ECPoint Multiply(ECPoint p, BigInteger k);
}

public sealed class ECMultiplierLambda(System.Func<ECPoint, BigInteger, ECPoint> body) : ECMultiplier {
	public ECPoint Multiply(ECPoint a0, BigInteger a1) {
		return body(a0, a1);
	}
}

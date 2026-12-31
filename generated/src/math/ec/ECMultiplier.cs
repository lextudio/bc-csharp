namespace Org.BouncyCastle.Math.EC.Multiplier;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>
/// Interface for classes encapsulating a point multiplication algorithm
/// for <c>ECPoint</c>s.
/// </summary>
public partial interface IECMultiplier {
	/// <summary>
	/// Multiplies the <c>ECPoint p</c> by <c>k</c>, i.e.
	/// <c>p</c> is added <c>k</c> times to itself.
	/// </summary>
	/// <param name="p">The <c>ECPoint</c> to be multiplied.</param>
	/// <param name="k">The factor by which <c>p</c> is multiplied.</param>
	/// <returns><c>p</c> multiplied by <c>k</c>.</returns>
	ECPoint Multiply(ECPoint p, BigInteger k);
}

public sealed class ECMultiplierLambda(System.Func<ECPoint, BigInteger, ECPoint> body) : IECMultiplier {
	public ECPoint Multiply(ECPoint a0, BigInteger a1) {
		return body(a0, a1);
	}
}

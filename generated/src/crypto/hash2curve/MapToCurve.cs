namespace Org.BouncyCastle.Crypto.Hash2curve;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * Interface for Map to Curve
 */
public partial interface IMapToCurve {
	/*
	 * Processes the given BigInteger element and maps it to a point on the elliptic curve, as defined
	 * by the hash 2 curve specification
	 *
	 * @param element the input BigInteger element to be mapped to a point on the curve
	 * @return the elliptic curve point corresponding to the input element
	 */
	ECPoint Process(BigInteger element);
}

public sealed class IMapToCurveLambda(System.Func<BigInteger, ECPoint> body) : IMapToCurve {
	public ECPoint Process(BigInteger a0) {
		return body(a0);
	}
}

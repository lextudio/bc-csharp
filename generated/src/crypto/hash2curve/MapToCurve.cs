namespace Org.BouncyCastle.Crypto.Hash2curve;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>Interface for Map to Curve</summary>
public partial interface IMapToCurve {
	/// <summary>
	/// Processes the given BigInteger element and maps it to a point on the elliptic curve, as defined
	/// by the hash 2 curve specification
	/// </summary>
	/// <param name="element">the input BigInteger element to be mapped to a point on the curve</param>
	/// <returns>the elliptic curve point corresponding to the input element</returns>
	ECPoint Process(BigInteger element);
}

public sealed class IMapToCurveLambda(System.Func<BigInteger, ECPoint> body) : IMapToCurve {
	public ECPoint Process(BigInteger a0) {
		return body(a0);
	}
}

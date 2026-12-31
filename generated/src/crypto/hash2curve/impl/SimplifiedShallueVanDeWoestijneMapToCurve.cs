namespace Org.BouncyCastle.Crypto.Hash2curve.Impl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using H2cUtils = Org.BouncyCastle.Crypto.Hash2curve.H2cUtils;
using IMapToCurve = Org.BouncyCastle.Crypto.Hash2curve.IMapToCurve;
using ISqrtRatioCalculator = Org.BouncyCastle.Crypto.Hash2curve.ISqrtRatioCalculator;

/// <summary>
/// Implements the Simplified Shallue van de Woestijne Map to curve according to section 6.6.2 of RFC
/// 9380 This is the straight-line implementation optimized for Weierstrass curves as defined in
/// section F.2.
/// </summary>
public partial class SimplifiedShallueVanDeWoestijneMapToCurve : IMapToCurve {
	private readonly ECCurve curve;

	private readonly BigInteger z;

	private readonly ISqrtRatioCalculator sqrtRatioCalculator;

	/// <summary>
	/// Constructs an instance of the SimplifiedShallueVanDeWoestijneMapToCurve mapping mechanism for
	/// mapping values onto a Weierstrass elliptic curve. This implementation is based on section 6.6.2
	/// of RFC 9380 and optimizations defined in section F.2.
	/// </summary>
	/// <param name="curve">
	/// the elliptic curve to which the mapping will be applied; must conform to the
	/// Weierstrass form
	/// </param>
	/// <param name="z">a non-zero constant value used as a parameter in the mapping algorithm</param>
	public SimplifiedShallueVanDeWoestijneMapToCurve(ECCurve curve, BigInteger z) {
		this.curve = curve;
		this.z = z;
		this.sqrtRatioCalculator = new GenericSqrtRatioCalculator(curve, z);
	}

	/// <summary>
	/// Processes the given input value to map it to an elliptic curve point using the Shallue-van de
	/// Woestijne algorithm, optimized for Weierstrass curves. This implementation adheres to the
	/// specifications outlined in RFC 9380, section 6.6.2, and section F.2 for efficient computation.
	/// </summary>
	/// <param name="u">the input value to be mapped to a point on the elliptic curve</param>
	/// <returns>the computed point on the elliptic curve represented as an ECPoint</returns>
	/// <remarks>
	/// The method computes the x and y coordinates for the point on the elliptic curve, using modular
	/// arithmetic and auxiliary functions for square root computation and conditional assignments.
	/// </remarks>
	public virtual ECPoint Process(BigInteger u) {
		BigInteger A = this.curve.A.ToBigInteger();
		BigInteger B = this.curve.B.ToBigInteger();
		BigInteger p = this.curve.Field.Characteristic;
		BigInteger tv1 = u.ModPow(BigInteger.ValueOf(2), p);
		tv1 = this.z.Multiply(tv1).Mod(p);
		BigInteger tv2 = tv1.ModPow(BigInteger.ValueOf(2), p);
		tv2 = tv2.Add(tv1).Mod(p);
		BigInteger tv3 = tv2.Add(BigInteger.ONE).Mod(p);
		tv3 = B.Multiply(tv3).Mod(p);
		BigInteger tv4 = H2cUtils.Cmov(this.z, tv2.Negate(), !tv2.Equals(BigInteger.ZERO));
		tv4 = A.Multiply(tv4).Mod(p);
		tv2 = tv3.ModPow(BigInteger.ValueOf(2), p);
		BigInteger tv6 = tv4.ModPow(BigInteger.ValueOf(2), p);
		BigInteger tv5 = A.Multiply(tv6).Mod(p);
		tv2 = tv2.Add(tv5).Mod(p);
		tv2 = tv2.Multiply(tv3).Mod(p);
		tv6 = tv6.Multiply(tv4).Mod(p);
		tv5 = B.Multiply(tv6).Mod(p);
		tv2 = tv2.Add(tv5).Mod(p);
		BigInteger x = tv1.Multiply(tv3).Mod(p);
		SqrtRatio sqrtRatio = this.sqrtRatioCalculator.SqrtRatio(tv2, tv6);
		bool isGx1Square = sqrtRatio.IsQR;
		BigInteger y1 = sqrtRatio.Ratio;
		BigInteger y = tv1.Multiply(u).Mod(p);
		y = y.Multiply(y1).Mod(p);
		x = H2cUtils.Cmov(x, tv3, isGx1Square);
		y = H2cUtils.Cmov(y, y1, isGx1Square);
		bool e1 = H2cUtils.Sgn0(u, this.curve) == H2cUtils.Sgn0(y, this.curve);
		y = H2cUtils.Cmov(y.Negate(), y, e1).Mod(p);
		x = x.Multiply(tv4.ModPow(BigInteger.ONE.Negate(), p)).Mod(p);
		return this.curve.CreatePoint(x, y);
	}
}

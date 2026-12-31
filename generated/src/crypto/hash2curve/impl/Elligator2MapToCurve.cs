namespace Org.BouncyCastle.Crypto.Hash2curve.Impl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using H2cUtils = Org.BouncyCastle.Crypto.Hash2curve.H2cUtils;
using IMapToCurve = Org.BouncyCastle.Crypto.Hash2curve.IMapToCurve;

/// <summary>
/// Implements the Elligator 2 Map to curve according to section 6.7.1 of RFC 9380 This is the
/// straight-line implementation optimized for Montgomery curves as defined in section F.3.
/// </summary>
public partial class Elligator2MapToCurve : IMapToCurve {
	/// <summary>The elliptic curve for the instance</summary>
	private readonly ECCurve curve;

	/// <summary>A non-square element of F</summary>
	private readonly BigInteger z;

	/* Montgomery equation A constant */
	//    private final BigInteger J;
	/// <summary>Montgomery equation B constant</summary>
	private readonly BigInteger K;

	private readonly BigInteger c1;

	// J / K
	private readonly BigInteger c2;

	// 1 / K^2
	/// <summary>Curve field characteristic</summary>
	private readonly BigInteger p;

	/// <summary>
	/// Constructs an Elligator2MapToCurve instance using the provided elliptic curve parameters and
	/// constants.
	/// </summary>
	/// <param name="curve">the elliptic curve (ECCurve) to which the input values will be mapped</param>
	/// <param name="z">a non-square element of the elliptic curve field</param>
	/// <param name="J">the Montgomery curve equation A value (Named J in RFC 9380)</param>
	/// <param name="K">the Montgomery curve equation B value (Named K in RFC 9380)</param>
	public Elligator2MapToCurve(ECCurve curve, BigInteger z, BigInteger J, BigInteger K) {
		this.curve = curve;
		this.z = z;
		//        this.J = J;
		this.K = K;
		this.p = curve.Field.Characteristic;
		// c1 = J / K
		BigInteger Kinv = K.ModInverse(p);
		this.c1 = J.Multiply(Kinv).Mod(p);
		// c2 = 1 / K^2 = (K^2)^(-1)
		BigInteger K2inv = Kinv.Multiply(Kinv).Mod(p);
		this.c2 = K2inv;
	}

	/// <summary>
	/// Processes the given input value to map it to an elliptic curve point using the Elligator 2
	/// algorithm, optimized for Montgomery curves. This implementation adheres to the specifications
	/// outlined in RFC 9380, section 6.7.1, and section F.3 for efficient computation.
	/// </summary>
	/// <param name="u">the input value to be mapped to a point on the elliptic curve</param>
	/// <returns>the computed point on the elliptic curve represented as an ECPoint</returns>
	public virtual ECPoint Process(BigInteger u) {
		// map_to_curve_elligator2(u)
		BigInteger tv1 = u.Multiply(u).Mod(p);
		// tv1 = u^2
		tv1 = z.Multiply(tv1).Mod(p);
		// tv1 = Z * u^2
		// e1 = (tv1 == -1)
		BigInteger minusOne = p.Subtract(BigInteger.ONE);
		bool e1 = tv1.Equals(minusOne);
		// if tv1 == -1 then tv1 = 0
		tv1 = H2cUtils.Cmov(tv1, BigInteger.ZERO, e1);
		BigInteger x1 = tv1.Add(BigInteger.ONE).Mod(p);
		// x1 = 1 + tv1
		x1 = H2cUtils.Inv0(x1, p);
		// x1 = inv0(x1)
		x1 = x1.Multiply(c1).Negate().Mod(p);
		// x1 = -c1 * x1
		// gx1 = x1^3 + (J / K)*x1^2 + x1 / K^2
		BigInteger gx1 = x1.Add(c1).Mod(p);
		// gx1 = x1 + c1
		gx1 = gx1.Multiply(x1).Mod(p);
		// gx1 = (x1 + c1)*x1
		gx1 = gx1.Add(c2).Mod(p);
		// gx1 = gx1 + c2
		gx1 = gx1.Multiply(x1).Mod(p);
		// gx1 = gx1 * x1
		BigInteger x2 = x1.Negate().Subtract(c1).Mod(p);
		// x2 = -x1 - c1
		BigInteger gx2 = tv1.Multiply(gx1).Mod(p);
		// gx2 = tv1 * gx1
		// e2 = is_square(gx1)
		bool e2 = H2cUtils.IsSquare(gx1, p);
		// x = e2 ? x1 : x2
		BigInteger x = H2cUtils.Cmov(x2, x1, e2);
		// y2 = e2 ? gx1 : gx2
		BigInteger y2 = H2cUtils.Cmov(gx2, gx1, e2);
		// y = sqrt(y2)
		BigInteger y = H2cUtils.Sqrt(y2, p);
		// e3 = (sgn0(y) == 1)
		bool e3 = H2cUtils.Sgn0(y, curve) == 1;
		// y = CMOV(y, -y, e2 XOR e3)
		bool flip = e2 ^ e3;
		BigInteger yNeg = y.Negate().Mod(p);
		y = H2cUtils.Cmov(y, yNeg, flip);
		// s = x * K
		// t = y * K
		BigInteger s = x.Multiply(K).Mod(p);
		BigInteger t = y.Multiply(K).Mod(p);
		return this.curve.CreatePoint(s, t);
	}
}

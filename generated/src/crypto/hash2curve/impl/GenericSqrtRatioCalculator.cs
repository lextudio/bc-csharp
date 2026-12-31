namespace Org.BouncyCastle.Crypto.Hash2curve.Impl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using H2cUtils = Org.BouncyCastle.Crypto.Hash2curve.H2cUtils;
using ISqrtRatioCalculator = Org.BouncyCastle.Crypto.Hash2curve.ISqrtRatioCalculator;

/// <summary>Generic implementation of the sqrt_ratio(u, v) operation defined in RFC 9380.</summary>
/// <remarks>
/// <para>
/// This computes a square root of u/v in the prime field Fp associated with an elliptic curve, when
/// such a square root exists, and otherwise returns a valid square root of z·u/v for a fixed
/// quadratic non-residue z. This function is a required component of all map-to-curve constructions
/// in RFC 9380, including the Simplified SWU and Elligator 2 maps.
/// </para>
///
/// <para>
/// RFC 9380 defines optimized sqrt_ratio formulas for certain curves where the field prime p
/// satisfies special congruences (e.g. p ≡ 3 mod 4 or p ≡ 5 mod 8). However, those optimizations are
/// curve-specific and do not apply to all hash-to-curve suites. This implementation instead follows
/// the fully generic algorithm from Appendix F.2.1.1 of RFC 9380, which is valid for any elliptic curve
/// defined over a prime field Fp.
/// </para>
///
/// <para>
/// This generic version supports all curves used in the RFC 9380 test vectors, including the NIST
/// P-256 / P-384 / P-521 curves, Curve25519, Edwards25519 (Ristretto255), Curve448, and Edwards448
/// (Decaf448). It provides a single uniform implementation suitable for all supported hash-to-curve
/// suites.
/// </para>
/// </remarks>
public partial class GenericSqrtRatioCalculator : ISqrtRatioCalculator {
	/* The elliptic curve for the instance */
	//    private final ECCurve curve;
	/// <summary>A non-square element of F</summary>
	//    private final BigInteger z;
	private readonly BigInteger q;

	private readonly int c1;

	private readonly BigInteger c2;

	private readonly BigInteger c3;

	private readonly BigInteger c4;

	private readonly BigInteger c5;

	private readonly BigInteger c6;

	private readonly BigInteger c7;

	/// <summary>
	/// Constructs a <c>GenericSqrtRatioCalculator</c> instance with the specified elliptic curve and a
	/// given value z.
	/// </summary>
	/// <param name="curve">
	/// the elliptic curve over a finite field to be used for square root and ratio
	/// calculations
	/// </param>
	/// <param name="z">a non-square element of F</param>
	public GenericSqrtRatioCalculator(ECCurve curve, BigInteger z) {
		//        this.curve = curve;
		this.q = curve.Field.Characteristic;
		//        this.z = z;
		this.c1 = this.CalculateC1();
		this.c2 = this.q.Subtract(BigInteger.ONE).Divide(BigInteger.ValueOf(2).Pow(this.c1));
		this.c3 = this.c2.Subtract(BigInteger.ONE).Divide(BigInteger.ValueOf(2));
		this.c4 = BigInteger.ValueOf(2).Pow(this.c1).Subtract(BigInteger.ONE);
		this.c5 = BigInteger.ValueOf(2).Pow(this.c1 - 1);
		// c2 = 2*c3 + 1: share z^c3 between the two constants (RFC 9380, F.2.1.1).
		BigInteger zToC3 = z.ModPow(this.c3, this.q);
		this.c7 = zToC3.Multiply(z).Mod(this.q);
		this.c6 = zToC3.Multiply(this.c7).Mod(this.q);
	}

	private int CalculateC1() {
		BigInteger qMinusOne = this.q.Subtract(BigInteger.ONE);
		int c1 = 0;
		while (qMinusOne.Mod(BigInteger.ValueOf(2)).Equals(BigInteger.ZERO)) {
			qMinusOne = qMinusOne.Divide(BigInteger.ValueOf(2));
			c1++;
		}
		return c1;
	}

	/// <inheritdoc/>
	public virtual global::Org.BouncyCastle.Crypto.Hash2curve.Impl.SqrtRatio SqrtRatio(BigInteger u, BigInteger v) {
		BigInteger tv1 = this.c6;
		BigInteger tv2 = v.ModPow(this.c4, this.q);
		BigInteger tv3 = tv2.ModPow(BigInteger.ValueOf(2), this.q);
		tv3 = tv3.Multiply(v).Mod(this.q);
		BigInteger tv5 = u.Multiply(tv3).Mod(this.q);
		tv5 = tv5.ModPow(this.c3, this.q);
		tv5 = tv5.Multiply(tv2).Mod(this.q);
		tv2 = tv5.Multiply(v).Mod(this.q);
		tv3 = tv5.Multiply(u).Mod(this.q);
		BigInteger tv4 = tv3.Multiply(tv2).Mod(this.q);
		tv5 = tv4.ModPow(this.c5, this.q);
		bool isQR = tv5.Equals(BigInteger.ONE);
		tv2 = tv3.Multiply(this.c7).Mod(this.q);
		tv5 = tv4.Multiply(tv1).Mod(this.q);
		tv3 = H2cUtils.Cmov(tv2, tv3, isQR);
		tv4 = H2cUtils.Cmov(tv5, tv4, isQR);
		for (int i = this.c1; i >= 2; i--) {
			tv5 = BigInteger.ValueOf(i - 2);
			tv5 = BigInteger.ValueOf(2).Pow(tv5.IntValue());
			tv5 = tv4.ModPow(tv5, this.q);
			bool e1 = tv5.Equals(BigInteger.ONE);
			tv2 = tv3.Multiply(tv1).Mod(this.q);
			tv1 = tv1.Multiply(tv1).Mod(this.q);
			tv5 = tv4.Multiply(tv1).Mod(this.q);
			tv3 = H2cUtils.Cmov(tv2, tv3, e1);
			tv4 = H2cUtils.Cmov(tv5, tv4, e1);
		}
		return new global::Org.BouncyCastle.Crypto.Hash2curve.Impl.SqrtRatio(isQR, tv3);
	}
}

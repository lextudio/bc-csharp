namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/// <summary>
/// Class holding methods for point multiplication based on the window
/// &amp;tau;-adic nonadjacent form (WTNAF). The algorithms are based on the
/// paper "Improved Algorithms for Arithmetic on Anomalous Binary Curves"
/// by Jerome A. Solinas. The paper first appeared in the Proceedings of
/// Crypto 1997.
/// </summary>
internal partial class Tnaf {
	private static readonly BigInteger MINUS_ONE = IECConstants.One.Negate();

	private static readonly BigInteger MINUS_TWO = IECConstants.Two.Negate();

	private static readonly BigInteger MINUS_THREE = IECConstants.Three.Negate();

	/// <summary>
	/// The window width of WTNAF. The standard value of 4 is slightly less
	/// than optimal for running time, but keeps space requirements for
	/// precomputation low. For typical curves, a value of 5 or 6 results in
	/// a better running time. When changing this value, the
	/// <c>&amp;alpha;u</c>'s must be computed differently, see
	/// e.g. "Guide to Elliptic Curve Cryptography", Darrel Hankerson,
	/// Alfred Menezes, Scott Vanstone, Springer-Verlag New York Inc., 2004,
	/// p. 121-122
	/// </summary>
	public const byte WIDTH = 4;

	/// <summary>
	/// The <c>&amp;alpha;u</c>'s for <c>a=0</c> as an array
	/// of <c>ZTauElement</c>s.
	/// </summary>
	public static readonly ZTauElement[] alpha0 = new ZTauElement[] { null, new ZTauElement(IECConstants.One, IECConstants.Zero), null, new ZTauElement(MINUS_THREE, MINUS_ONE), null, new ZTauElement(MINUS_ONE, MINUS_ONE), null, new ZTauElement(IECConstants.One, MINUS_ONE), null, new ZTauElement(MINUS_ONE, IECConstants.One), null, new ZTauElement(IECConstants.One, IECConstants.One), null, new ZTauElement(IECConstants.Three, IECConstants.One), null, new ZTauElement(MINUS_ONE, IECConstants.Zero) };

	/// <summary>
	/// The <c>&amp;alpha;u</c>'s for <c>a=0</c> as an array
	/// of TNAFs.
	/// </summary>
	public static readonly byte[][] alpha0Tnaf = new byte[][] { null, new byte[] { 1 }, null, new byte[] { unchecked((byte)(-1)), 0, 1 }, null, new byte[] { 1, 0, 1 }, null, new byte[] { unchecked((byte)(-1)), 0, 0, 1 } };

	/// <summary>
	/// The <c>&amp;alpha;u</c>'s for <c>a=1</c> as an array
	/// of <c>ZTauElement</c>s.
	/// </summary>
	public static readonly ZTauElement[] alpha1 = new ZTauElement[] { null, new ZTauElement(IECConstants.One, IECConstants.Zero), null, new ZTauElement(MINUS_THREE, IECConstants.One), null, new ZTauElement(MINUS_ONE, IECConstants.One), null, new ZTauElement(IECConstants.One, IECConstants.One), null, new ZTauElement(MINUS_ONE, MINUS_ONE), null, new ZTauElement(IECConstants.One, MINUS_ONE), null, new ZTauElement(IECConstants.Three, MINUS_ONE), null, new ZTauElement(MINUS_ONE, IECConstants.Zero) };

	/// <summary>
	/// The <c>&amp;alpha;u</c>'s for <c>a=1</c> as an array
	/// of TNAFs.
	/// </summary>
	public static readonly byte[][] alpha1Tnaf = new byte[][] { null, new byte[] { 1 }, null, new byte[] { unchecked((byte)(-1)), 0, 1 }, null, new byte[] { 1, 0, 1 }, null, new byte[] { unchecked((byte)(-1)), 0, 0, unchecked((byte)(-1)) } };

	/// <summary>
	/// Computes the norm of an element <c>&amp;lambda;</c> of
	/// <c>Z[&amp;tau;]</c>.
	/// </summary>
	/// <param name="mu">The parameter <c>&amp;mu;</c> of the elliptic curve.</param>
	/// <param name="lambda">
	/// The element <c>&amp;lambda;</c> of
	/// <c>Z[&amp;tau;]</c>.
	/// </param>
	/// <returns>The norm of <c>&amp;lambda;</c>.</returns>
	public static BigInteger Norm(byte mu, ZTauElement lambda) {
		// s1 = u^2
		BigInteger s1 = lambda.u.Multiply(lambda.u);
		// s2 = u * v
		//        BigInteger s2 = lambda.u.multiply(lambda.v);
		// s3 = 2 * v^2
		//        BigInteger s3 = lambda.v.multiply(lambda.v).shiftLeft(1);
		if (mu == 1) {
			//            return s1.add(s2).add(s3);
			return lambda.v.ShiftLeft(1).Add(lambda.u).Multiply(lambda.v).Add(s1);
		}
		else if ((sbyte)mu == -1) {
			//            return s1.subtract(s2).add(s3);
			return lambda.v.ShiftLeft(1).Subtract(lambda.u).Multiply(lambda.v).Add(s1);
		}
		else {
			throw new System.ArgumentException("mu must be 1 or -1");
		}
	}

	/// <summary>
	/// Computes the norm of an element <c>&amp;lambda;</c> of
	/// <c>R[&amp;tau;]</c>, where <c>&amp;lambda; = u + v&amp;tau;</c>
	/// and <c>u</c> and <c>u</c> are real numbers (elements of
	/// <c>R</c>).
	/// </summary>
	/// <param name="mu">The parameter <c>&amp;mu;</c> of the elliptic curve.</param>
	/// <param name="u">
	/// The real part of the element <c>&amp;lambda;</c> of
	/// <c>R[&amp;tau;]</c>.
	/// </param>
	/// <param name="v">
	/// The <c>&amp;tau;</c>-adic part of the element
	/// <c>&amp;lambda;</c> of <c>R[&amp;tau;]</c>.
	/// </param>
	/// <returns>The norm of <c>&amp;lambda;</c>.</returns>
	public static SimpleBigDecimal Norm(byte mu, SimpleBigDecimal u, SimpleBigDecimal v) {
		SimpleBigDecimal norm;
		// s1 = u^2
		SimpleBigDecimal s1 = u.Multiply(u);
		// s2 = u * v
		SimpleBigDecimal s2 = u.Multiply(v);
		// s3 = 2 * v^2
		SimpleBigDecimal s3 = v.Multiply(v).ShiftLeft(1);
		if (mu == 1) {
			norm = s1.Add(s2).Add(s3);
		}
		else if ((sbyte)mu == -1) {
			norm = s1.Subtract(s2).Add(s3);
		}
		else {
			throw new System.ArgumentException("mu must be 1 or -1");
		}
		return norm;
	}

	/// <summary>
	/// Rounds an element <c>&amp;lambda;</c> of <c>R[&amp;tau;]</c>
	/// to an element of <c>Z[&amp;tau;]</c>, such that their difference
	/// has minimal norm. <c>&amp;lambda;</c> is given as
	/// <c>&amp;lambda; = &amp;lambda;0 + &amp;lambda;1&amp;tau;</c>.
	/// </summary>
	/// <param name="lambda0">The component <c>&amp;lambda;0</c>.</param>
	/// <param name="lambda1">The component <c>&amp;lambda;1</c>.</param>
	/// <param name="mu">
	/// The parameter <c>&amp;mu;</c> of the elliptic curve. Must
	/// equal 1 or -1.
	/// </param>
	/// <returns>The rounded element of <c>Z[&amp;tau;]</c>.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if <c>lambda0</c> and
	/// <c>lambda1</c> do not have same scale.
	/// </remarks>
	public static ZTauElement Round(SimpleBigDecimal lambda0, SimpleBigDecimal lambda1, byte mu) {
		int scale = lambda0.GetScale();
		if (lambda1.GetScale() != scale) {
			throw new System.ArgumentException("lambda0 and lambda1 do not " + "have same scale");
		}
		if (!((mu == 1) || ((sbyte)mu == -1))) {
			throw new System.ArgumentException("mu must be 1 or -1");
		}
		BigInteger f0 = lambda0.Round();
		BigInteger f1 = lambda1.Round();
		SimpleBigDecimal eta0 = lambda0.Subtract(f0);
		SimpleBigDecimal eta1 = lambda1.Subtract(f1);
		// eta = 2*eta0 + mu*eta1
		SimpleBigDecimal eta = eta0.Add(eta0);
		if (mu == 1) {
			eta = eta.Add(eta1);
		}
		else {
			// mu == -1
			eta = eta.Subtract(eta1);
		}
		// check1 = eta0 - 3*mu*eta1
		// check2 = eta0 + 4*mu*eta1
		SimpleBigDecimal threeEta1 = eta1.Add(eta1).Add(eta1);
		SimpleBigDecimal fourEta1 = threeEta1.Add(eta1);
		SimpleBigDecimal check1;
		SimpleBigDecimal check2;
		if (mu == 1) {
			check1 = eta0.Subtract(threeEta1);
			check2 = eta0.Add(fourEta1);
		}
		else {
			// mu == -1
			check1 = eta0.Add(threeEta1);
			check2 = eta0.Subtract(fourEta1);
		}
		byte h0 = 0;
		byte h1 = 0;
		// if eta >= 1
		if (eta.CompareTo(IECConstants.One) >= 0) {
			if (check1.CompareTo(MINUS_ONE) < 0) {
				h1 = mu;
			}
			else {
				h0 = 1;
			}
		}
		else {
			// eta < 1
			if (check2.CompareTo(IECConstants.Two) >= 0) {
				h1 = mu;
			}
		}
		// if eta < -1
		if (eta.CompareTo(MINUS_ONE) < 0) {
			if (check1.CompareTo(IECConstants.One) >= 0) {
				h1 = (byte)(-(sbyte)mu);
			}
			else {
				h0 = unchecked((byte)(-1));
			}
		}
		else {
			// eta >= -1
			if (check2.CompareTo(MINUS_TWO) < 0) {
				h1 = (byte)(-(sbyte)mu);
			}
		}
		BigInteger q0 = f0.Add(BigInteger.ValueOf((sbyte)h0));
		BigInteger q1 = f1.Add(BigInteger.ValueOf((sbyte)h1));
		return new ZTauElement(q0, q1);
	}

	/// <summary>
	/// Approximate division by <c>n</c>. For an integer
	/// <c>k</c>, the value <c>&amp;lambda; = s k / n</c> is
	/// computed to <c>c</c> bits of accuracy.
	/// </summary>
	/// <param name="k">The parameter <c>k</c>.</param>
	/// <param name="s">
	/// The curve parameter <c>s0</c> or
	/// <c>s1</c>.
	/// </param>
	/// <param name="vm">The Lucas Sequence element <c>Vm</c>.</param>
	/// <param name="a">The parameter <c>a</c> of the elliptic curve.</param>
	/// <param name="m">
	/// The bit length of the finite field
	/// <c>Fm</c>.
	/// </param>
	/// <param name="c">
	/// The number of bits of accuracy, i.e. the scale of the returned
	/// <c>SimpleBigDecimal</c>.
	/// </param>
	/// <returns>
	/// The value <c>&amp;lambda; = s k / n</c> computed to
	/// <c>c</c> bits of accuracy.
	/// </returns>
	public static SimpleBigDecimal ApproximateDivisionByN(BigInteger k, BigInteger s, BigInteger vm, byte a, int m, int c) {
		int _k = (m + 5) / 2 + c;
		BigInteger ns = k.ShiftRight(m - _k - 2 + (sbyte)a);
		BigInteger gs = s.Multiply(ns);
		BigInteger hs = gs.ShiftRight(m);
		BigInteger js = vm.Multiply(hs);
		BigInteger gsPlusJs = gs.Add(js);
		BigInteger ls = gsPlusJs.ShiftRight(_k - c);
		if (gsPlusJs.TestBit(_k - c - 1)) {
			// round up
			ls = ls.Add(IECConstants.One);
		}
		return new SimpleBigDecimal(ls, c);
	}

	/// <summary>
	/// Computes the <c>&amp;tau;</c>-adic NAF (non-adjacent form) of an
	/// element <c>&amp;lambda;</c> of <c>Z[&amp;tau;]</c>.
	/// </summary>
	/// <param name="mu">The parameter <c>&amp;mu;</c> of the elliptic curve.</param>
	/// <param name="lambda">
	/// The element <c>&amp;lambda;</c> of
	/// <c>Z[&amp;tau;]</c>.
	/// </param>
	/// <returns>The <c>&amp;tau;</c>-adic NAF of <c>&amp;lambda;</c>.</returns>
	public static byte[] TauAdicNaf(byte mu, ZTauElement lambda) {
		if (!((mu == 1) || ((sbyte)mu == -1))) {
			throw new System.ArgumentException("mu must be 1 or -1");
		}
		BigInteger norm = Norm(mu, lambda);
		// Ceiling of log2 of the norm
		int log2Norm = norm.BitLength();
		// If length(TNAF) > 30, then length(TNAF) < log2Norm + 3.52
		int maxLength = log2Norm > 30 ? log2Norm + 4 : 34;
		// The array holding the TNAF
		byte[] u = new byte[maxLength];
		int i = 0;
		// The actual length of the TNAF
		int length = 0;
		BigInteger r0 = lambda.u;
		BigInteger r1 = lambda.v;
		while (!((r0.Equals(IECConstants.Zero)) && (r1.Equals(IECConstants.Zero)))) {
			// If r0 is odd
			if (r0.TestBit(0)) {
				u[i] = (byte)IECConstants.Two.Subtract((r0.Subtract(r1.ShiftLeft(1))).Mod(IECConstants.Four)).IntValue();
				// r0 = r0 - u[i]
				if (u[i] == 1) {
					r0 = r0.ClearBit(0);
				}
				else {
					// u[i] == -1
					r0 = r0.Add(IECConstants.One);
				}
				length = i;
			}
			else {
				u[i] = 0;
			}
			BigInteger t = r0;
			BigInteger s = r0.ShiftRight(1);
			if (mu == 1) {
				r0 = r1.Add(s);
			}
			else {
				// mu == -1
				r0 = r1.Subtract(s);
			}
			r1 = t.ShiftRight(1).Negate();
			i++;
		}
		length++;
		// Reduce the TNAF array to its actual length
		byte[] tnaf = new byte[length];
		JavaSystem.Arraycopy(u, 0, tnaf, 0, length);
		return tnaf;
	}

	/// <summary>
	/// Applies the operation <c>&amp;tau;()</c> to an
	/// <c>ECPoint.AbstractF2m</c>.
	/// </summary>
	/// <param name="p">The ECPoint.AbstractF2m to which <c>&amp;tau;()</c> is applied.</param>
	/// <returns><c>&amp;tau;(p)</c></returns>
	public static AbstractF2mPoint Tau(AbstractF2mPoint p) {
		return p.Tau();
	}

	/// <summary>Returns the parameter <c>&amp;mu;</c> of the elliptic curve.</summary>
	/// <param name="curve">
	/// The elliptic curve from which to obtain <c>&amp;mu;</c>.
	/// The curve must be a Koblitz curve, i.e. <c>a</c> equals
	/// <c>0</c> or <c>1</c> and <c>b</c> equals
	/// <c>1</c>.
	/// </param>
	/// <returns><c>&amp;mu;</c> of the elliptic curve.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the given ECCurve is not a Koblitz
	/// curve.
	/// </remarks>
	public static byte GetMu(AbstractF2mCurve curve) {
		if (!curve.IsKoblitz) {
			throw new System.ArgumentException("No Koblitz curve (ABC), TNAF multiplication not possible");
		}
		if (curve.A.IsZero) {
			return unchecked((byte)(-1));
		}
		return 1;
	}

	public static byte GetMu(ECFieldElement curveA) {
		return (byte)(curveA.IsZero ? -1 : 1);
	}

	public static byte GetMu(int curveA) {
		return (byte)(curveA == 0 ? -1 : 1);
	}

	/// <summary>
	/// Calculates the Lucas Sequence elements <c>Uk-1</c> and
	/// <c>Uk</c> or <c>Vk-1</c> and
	/// <c>Vk</c>.
	/// </summary>
	/// <param name="mu">The parameter <c>&amp;mu;</c> of the elliptic curve.</param>
	/// <param name="k">
	/// The index of the second element of the Lucas Sequence to be
	/// returned.
	/// </param>
	/// <param name="doV">
	/// If set to true, computes <c>Vk-1</c> and
	/// <c>Vk</c>, otherwise <c>Uk-1</c> and
	/// <c>Uk</c>.
	/// </param>
	/// <returns>
	/// An array with 2 elements, containing <c>Uk-1</c>
	/// and <c>Uk</c> or <c>Vk-1</c>
	/// and <c>Vk</c>.
	/// </returns>
	public static BigInteger[] GetLucas(byte mu, int k, bool doV) {
		if (!((mu == 1) || ((sbyte)mu == -1))) {
			throw new System.ArgumentException("mu must be 1 or -1");
		}
		BigInteger u0;
		BigInteger u1;
		BigInteger u2;
		if (doV) {
			u0 = IECConstants.Two;
			u1 = BigInteger.ValueOf((sbyte)mu);
		}
		else {
			u0 = IECConstants.Zero;
			u1 = IECConstants.One;
		}
		for (int i = 1; i < k; i++) {
			// u2 = mu*u1 - 2*u0;
			BigInteger s = u1;
			if ((sbyte)mu < 0) {
				s = s.Negate();
			}
			u2 = s.Subtract(u0.ShiftLeft(1));
			u0 = u1;
			u1 = u2;
		}
		return new BigInteger[] { u0, u1 };
	}

	/// <summary>
	/// Computes the auxiliary value <c>tw</c>. If the width is
	/// 4, then for <c>mu = 1</c>, <c>tw = 6</c> and for
	/// <c>mu = -1</c>, <c>tw = 10</c>
	/// </summary>
	/// <param name="mu">The parameter <c>&amp;mu;</c> of the elliptic curve.</param>
	/// <param name="w">The window width of the WTNAF.</param>
	/// <returns>the auxiliary value <c>tw</c></returns>
	public static BigInteger GetTw(byte mu, int w) {
		if (w == 4) {
			if (mu == 1) {
				return BigInteger.ValueOf(6);
			}
			else {
				// mu == -1
				return BigInteger.ValueOf(10);
			}
		}
		else {
			// For w <> 4, the values must be computed
			BigInteger[] us = GetLucas(mu, w, false);
			BigInteger twoToW = IECConstants.Zero.SetBit(w);
			BigInteger u1invert = us[1].ModInverse(twoToW);
			return us[0].ShiftLeft(1).Multiply(u1invert).Mod(twoToW);
		}
	}

	/// <summary>
	/// Computes the auxiliary values <c>s0</c> and
	/// <c>s1</c> used for partial modular reduction.
	/// </summary>
	/// <param name="curve">
	/// The elliptic curve for which to compute
	/// <c>s0</c> and <c>s1</c>.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if <c>curve</c> is not a
	/// Koblitz curve (Anomalous Binary Curve, ABC).
	/// </remarks>
	public static BigInteger[] GetSi(AbstractF2mCurve curve) {
		if (!curve.IsKoblitz) {
			throw new System.ArgumentException("si is defined for Koblitz curves only");
		}
		return GetSi(curve.FieldSize, curve.A.ToBigInteger().IntValue(), curve.Cofactor);
	}

	public static BigInteger[] GetSi(int fieldSize, int curveA, BigInteger cofactor) {
		byte mu = GetMu(curveA);
		int shifts = GetShiftsForCofactor(cofactor);
		int index = fieldSize + 3 - curveA;
		BigInteger[] ui = GetLucas(mu, index, false);
		if (mu == 1) {
			ui[0] = ui[0].Negate();
			ui[1] = ui[1].Negate();
		}
		BigInteger dividend0 = IECConstants.One.Add(ui[1]).ShiftRight(shifts);
		BigInteger dividend1 = IECConstants.One.Add(ui[0]).ShiftRight(shifts).Negate();
		return new BigInteger[] { dividend0, dividend1 };
	}

	protected static int GetShiftsForCofactor(BigInteger h) {
		if (h != null) {
			if (h.Equals(IECConstants.Two)) {
				return 1;
			}
			if (h.Equals(IECConstants.Four)) {
				return 2;
			}
		}
		throw new System.ArgumentException("h (Cofactor) must be 2 or 4");
	}

	/// <summary>
	/// Partial modular reduction modulo
	/// <c>(&amp;tau;m - 1)/(&amp;tau; - 1)</c>.
	/// </summary>
	/// <param name="k">The integer to be reduced.</param>
	/// <param name="a">The parameter <c>a</c> of the elliptic curve.</param>
	/// <param name="mu">The parameter &amp;mu; of the elliptic curve.</param>
	/// <param name="c">
	/// The precision (number of bits of accuracy) of the partial
	/// modular reduction.
	/// </param>
	/// <returns><c>&amp;rho; := k partmod (&amp;tau;m - 1)/(&amp;tau; - 1)</c></returns>
	public static ZTauElement PartModReduction(AbstractF2mCurve curve, BigInteger k, byte a, byte mu, byte c) {
		int m = curve.FieldSize;
		BigInteger[] s = curve.GetSi();
		// d0 = s[0] + mu*s[1]; mu is either 1 or -1
		BigInteger d0;
		if (mu == 1) {
			d0 = s[0].Add(s[1]);
		}
		else {
			d0 = s[0].Subtract(s[1]);
		}
		BigInteger vm;
		if (curve.IsKoblitz) {
			/*
			 * Jerome A. Solinas, "Improved Algorithms for Arithmetic on Anomalous Binary Curves", (21).
			 */
			vm = IECConstants.One.ShiftLeft(m).Add(IECConstants.One).Subtract(curve.Order.Multiply(curve.Cofactor));
		}
		else {
			BigInteger[] v = GetLucas(mu, m, true);
			vm = v[1];
		}
		SimpleBigDecimal lambda0 = ApproximateDivisionByN(k, s[0], vm, a, m, (sbyte)c);
		SimpleBigDecimal lambda1 = ApproximateDivisionByN(k, s[1], vm, a, m, (sbyte)c);
		ZTauElement q = Round(lambda0, lambda1, mu);
		// r0 = n - d0*q0 - 2*s1*q1
		BigInteger r0 = k.Subtract(d0.Multiply(q.u)).Subtract(s[1].Multiply(q.v).ShiftLeft(1));
		// r1 = s1*q0 - s0*q1
		BigInteger r1 = s[1].Multiply(q.u).Subtract(s[0].Multiply(q.v));
		return new ZTauElement(r0, r1);
	}

	/// <summary>
	/// Multiplies a <see cref="AbstractF2mPoint">ECPoint.AbstractF2m</see>
	/// by a <c>BigInteger</c> using the reduced <c>&amp;tau;</c>-adic
	/// NAF (RTNAF) method.
	/// </summary>
	/// <param name="p">The ECPoint.AbstractF2m to multiply.</param>
	/// <param name="k">The <c>BigInteger</c> by which to multiply <c>p</c>.</param>
	/// <returns><c>k * p</c></returns>
	public static AbstractF2mPoint MultiplyRTnaf(AbstractF2mPoint p, BigInteger k) {
		AbstractF2mCurve curve = (AbstractF2mCurve)p.Curve;
		int a = curve.A.ToBigInteger().IntValue();
		byte mu = GetMu(a);
		ZTauElement rho = PartModReduction(curve, k, (byte)a, mu, unchecked((byte)(10)));
		return MultiplyTnaf(p, rho);
	}

	/// <summary>
	/// Multiplies a <see cref="AbstractF2mPoint">ECPoint.AbstractF2m</see>
	/// by an element <c>&amp;lambda;</c> of <c>Z[&amp;tau;]</c>
	/// using the <c>&amp;tau;</c>-adic NAF (TNAF) method.
	/// </summary>
	/// <param name="p">The ECPoint.AbstractF2m to multiply.</param>
	/// <param name="lambda">
	/// The element <c>&amp;lambda;</c> of
	/// <c>Z[&amp;tau;]</c>.
	/// </param>
	/// <returns><c>&amp;lambda; * p</c></returns>
	public static AbstractF2mPoint MultiplyTnaf(AbstractF2mPoint p, ZTauElement lambda) {
		AbstractF2mCurve curve = (AbstractF2mCurve)p.Curve;
		AbstractF2mPoint pNeg = (AbstractF2mPoint)p.Negate();
		byte mu = GetMu(curve.A);
		byte[] u = TauAdicNaf(mu, lambda);
		return MultiplyFromTnaf(p, pNeg, u);
	}

	/// <summary>
	/// Multiplies a <see cref="AbstractF2mPoint">ECPoint.AbstractF2m</see>
	/// by an element <c>&amp;lambda;</c> of <c>Z[&amp;tau;]</c>
	/// using the <c>&amp;tau;</c>-adic NAF (TNAF) method, given the TNAF
	/// of <c>&amp;lambda;</c>.
	/// </summary>
	/// <param name="p">The ECPoint.AbstractF2m to multiply.</param>
	/// <param name="u">The the TNAF of <c>&amp;lambda;</c>..</param>
	/// <returns><c>&amp;lambda; * p</c></returns>
	public static AbstractF2mPoint MultiplyFromTnaf(AbstractF2mPoint p, AbstractF2mPoint pNeg, byte[] u) {
		ECCurve curve = p.Curve;
		AbstractF2mPoint q = (AbstractF2mPoint)curve.Infinity;
		int tauCount = 0;
		for (int i = u.Length - 1; i >= 0; i--) {
			++tauCount;
			byte ui = u[i];
			if (ui != 0) {
				q = q.TauPow(tauCount);
				tauCount = 0;
				ECPoint x = (sbyte)ui > 0 ? p : pNeg;
				q = (AbstractF2mPoint)q.Add(x);
			}
		}
		if (tauCount > 0) {
			q = q.TauPow(tauCount);
		}
		return q;
	}

	/// <summary>
	/// Computes the <c>[&amp;tau;]</c>-adic window NAF of an element
	/// <c>&amp;lambda;</c> of <c>Z[&amp;tau;]</c>.
	/// </summary>
	/// <param name="mu">The parameter &amp;mu; of the elliptic curve.</param>
	/// <param name="lambda">
	/// The element <c>&amp;lambda;</c> of
	/// <c>Z[&amp;tau;]</c> of which to compute the
	/// <c>[&amp;tau;]</c>-adic NAF.
	/// </param>
	/// <param name="width">The window width of the resulting WNAF.</param>
	/// <param name="tw">The auxiliary value <c>tw</c>.</param>
	/// <param name="alpha">The <c>&amp;alpha;u</c>'s for the window width.</param>
	/// <returns>
	/// The <c>[&amp;tau;]</c>-adic window NAF of
	/// <c>&amp;lambda;</c>.
	/// </returns>
	public static byte[] TauAdicWNaf(byte mu, ZTauElement lambda, int width, int tw, ZTauElement[] alpha) {
		if (!(mu == 1 || (sbyte)mu == -1)) {
			throw new System.ArgumentException("mu must be 1 or -1");
		}
		BigInteger norm = Norm(mu, lambda);
		// Ceiling of log2 of the norm
		int log2Norm = norm.BitLength();
		// If length(TNAF) > 30, then length(TNAF) < log2Norm + 3.52
		int maxLength = log2Norm > 30 ? log2Norm + 4 + width : 34 + width;
		// The array holding the TNAF
		byte[] u = new byte[maxLength];
		int pow2Width = 1 << width;
		int pow2Mask = pow2Width - 1;
		int s = 32 - width;
		// Split lambda into two BigIntegers to simplify calculations
		BigInteger R0 = lambda.u;
		BigInteger R1 = lambda.v;
		int uPos = 0;
		// while lambda <> (0, 0)
		while (R0.BitLength() > 62 || R1.BitLength() > 62) {
			if (R0.TestBit(0)) {
				int uVal = R0.IntValue() + (R1.IntValue() * tw);
				int alphaPos = uVal & pow2Mask;
				u[uPos] = (byte)((uVal << s) >> s);
				R0 = R0.Subtract(alpha[alphaPos].u);
				R1 = R1.Subtract(alpha[alphaPos].v);
			}
			++uPos;
			BigInteger t = R0.ShiftRight(1);
			if (mu == 1) {
				R0 = R1.Add(t);
			}
			else {
				R0 = R1.Subtract(t);
			}
			R1 = t.Negate();
		}
		long r0_64 = BigIntegers.LongValueExact(R0);
		long r1_64 = BigIntegers.LongValueExact(R1);
		// while lambda <> (0, 0)
		while ((r0_64 | r1_64) != 0L) {
			if ((r0_64 & 1L) != 0L) {
				int uVal = (int)r0_64 + ((int)r1_64 * tw);
				int alphaPos = uVal & pow2Mask;
				u[uPos] = (byte)((uVal << s) >> s);
				r0_64 -= alpha[alphaPos].u.IntValue();
				r1_64 -= alpha[alphaPos].v.IntValue();
			}
			++uPos;
			long t_64 = r0_64 >> 1;
			if (mu == 1) {
				r0_64 = r1_64 + t_64;
			}
			else {
				r0_64 = r1_64 - t_64;
			}
			r1_64 = -t_64;
		}
		return u;
	}

	/// <summary>Does the precomputation for WTNAF multiplication.</summary>
	/// <param name="p">The <c>ECPoint</c> for which to do the precomputation.</param>
	/// <param name="a">The parameter <c>a</c> of the elliptic curve.</param>
	/// <returns>The precomputation array for <c>p</c>.</returns>
	public static AbstractF2mPoint[] GetPreComp(AbstractF2mPoint p, byte a) {
		AbstractF2mPoint pNeg = (AbstractF2mPoint)p.Negate();
		byte[][] alphaTnaf = (a == 0) ? alpha0Tnaf : alpha1Tnaf;
		AbstractF2mPoint[] pu = new AbstractF2mPoint[(alphaTnaf.Length + 1) >>> 1];
		pu[0] = p;
		int precompLen = alphaTnaf.Length;
		for (int i = 3; i < precompLen; i += 2) {
			pu[i >>> 1] = MultiplyFromTnaf(p, pNeg, alphaTnaf[i]);
		}
		p.Curve.NormalizeAll(pu);
		return pu;
	}
}

namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/*
 * Class holding methods for point multiplication based on the window
 * &tau;-adic nonadjacent form (WTNAF). The algorithms are based on the
 * paper "Improved Algorithms for Arithmetic on Anomalous Binary Curves"
 * by Jerome A. Solinas. The paper first appeared in the Proceedings of
 * Crypto 1997.
 */
internal partial class Tnaf {
	private static readonly BigInteger MINUS_ONE = IECConstants.ONE.Negate();

	private static readonly BigInteger MINUS_TWO = IECConstants.TWO.Negate();

	private static readonly BigInteger MINUS_THREE = IECConstants.THREE.Negate();

	/*
	 * The window width of WTNAF. The standard value of 4 is slightly less
	 * than optimal for running time, but keeps space requirements for
	 * precomputation low. For typical curves, a value of 5 or 6 results in
	 * a better running time. When changing this value, the
	 * <code>&alpha;<sub>u</sub></code>'s must be computed differently, see
	 * e.g. "Guide to Elliptic Curve Cryptography", Darrel Hankerson,
	 * Alfred Menezes, Scott Vanstone, Springer-Verlag New York Inc., 2004,
	 * p. 121-122
	 */
	public const byte WIDTH = 4;

	/*
	 * The <code>&alpha;<sub>u</sub></code>'s for <code>a=0</code> as an array
	 * of <code>ZTauElement</code>s.
	 */
	public static readonly ZTauElement[] alpha0 = new ZTauElement[] { null, new ZTauElement(IECConstants.ONE, IECConstants.ZERO), null, new ZTauElement(MINUS_THREE, MINUS_ONE), null, new ZTauElement(MINUS_ONE, MINUS_ONE), null, new ZTauElement(IECConstants.ONE, MINUS_ONE), null, new ZTauElement(MINUS_ONE, IECConstants.ONE), null, new ZTauElement(IECConstants.ONE, IECConstants.ONE), null, new ZTauElement(IECConstants.THREE, IECConstants.ONE), null, new ZTauElement(MINUS_ONE, IECConstants.ZERO) };

	/*
	 * The <code>&alpha;<sub>u</sub></code>'s for <code>a=0</code> as an array
	 * of TNAFs.
	 */
	public static readonly byte[][] alpha0Tnaf = new byte[][] { null, new byte[] { 1 }, null, new byte[] { unchecked((byte)(-1)), 0, 1 }, null, new byte[] { 1, 0, 1 }, null, new byte[] { unchecked((byte)(-1)), 0, 0, 1 } };

	/*
	 * The <code>&alpha;<sub>u</sub></code>'s for <code>a=1</code> as an array
	 * of <code>ZTauElement</code>s.
	 */
	public static readonly ZTauElement[] alpha1 = new ZTauElement[] { null, new ZTauElement(IECConstants.ONE, IECConstants.ZERO), null, new ZTauElement(MINUS_THREE, IECConstants.ONE), null, new ZTauElement(MINUS_ONE, IECConstants.ONE), null, new ZTauElement(IECConstants.ONE, IECConstants.ONE), null, new ZTauElement(MINUS_ONE, MINUS_ONE), null, new ZTauElement(IECConstants.ONE, MINUS_ONE), null, new ZTauElement(IECConstants.THREE, MINUS_ONE), null, new ZTauElement(MINUS_ONE, IECConstants.ZERO) };

	/*
	 * The <code>&alpha;<sub>u</sub></code>'s for <code>a=1</code> as an array
	 * of TNAFs.
	 */
	public static readonly byte[][] alpha1Tnaf = new byte[][] { null, new byte[] { 1 }, null, new byte[] { unchecked((byte)(-1)), 0, 1 }, null, new byte[] { 1, 0, 1 }, null, new byte[] { unchecked((byte)(-1)), 0, 0, unchecked((byte)(-1)) } };

	/*
	 * Computes the norm of an element <code>&lambda;</code> of
	 * <code><b>Z</b>[&tau;]</code>.
	 * @param mu The parameter <code>&mu;</code> of the elliptic curve.
	 * @param lambda The element <code>&lambda;</code> of
	 * <code><b>Z</b>[&tau;]</code>.
	 * @return The norm of <code>&lambda;</code>.
	 */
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

	/*
	 * Computes the norm of an element <code>&lambda;</code> of
	 * <code><b>R</b>[&tau;]</code>, where <code>&lambda; = u + v&tau;</code>
	 * and <code>u</code> and <code>u</code> are real numbers (elements of
	 * <code><b>R</b></code>).
	 * @param mu The parameter <code>&mu;</code> of the elliptic curve.
	 * @param u The real part of the element <code>&lambda;</code> of
	 * <code><b>R</b>[&tau;]</code>.
	 * @param v The <code>&tau;</code>-adic part of the element
	 * <code>&lambda;</code> of <code><b>R</b>[&tau;]</code>.
	 * @return The norm of <code>&lambda;</code>.
	 */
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

	/*
	 * Rounds an element <code>&lambda;</code> of <code><b>R</b>[&tau;]</code>
	 * to an element of <code><b>Z</b>[&tau;]</code>, such that their difference
	 * has minimal norm. <code>&lambda;</code> is given as
	 * <code>&lambda; = &lambda;<sub>0</sub> + &lambda;<sub>1</sub>&tau;</code>.
	 * @param lambda0 The component <code>&lambda;<sub>0</sub></code>.
	 * @param lambda1 The component <code>&lambda;<sub>1</sub></code>.
	 * @param mu The parameter <code>&mu;</code> of the elliptic curve. Must
	 * equal 1 or -1.
	 * @return The rounded element of <code><b>Z</b>[&tau;]</code>.
	 * @throws IllegalArgumentException if <code>lambda0</code> and
	 * <code>lambda1</code> do not have same scale.
	 */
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
		if (eta.CompareTo(IECConstants.ONE) >= 0) {
			if (check1.CompareTo(MINUS_ONE) < 0) {
				h1 = mu;
			}
			else {
				h0 = 1;
			}
		}
		else {
			// eta < 1
			if (check2.CompareTo(IECConstants.TWO) >= 0) {
				h1 = mu;
			}
		}
		// if eta < -1
		if (eta.CompareTo(MINUS_ONE) < 0) {
			if (check1.CompareTo(IECConstants.ONE) >= 0) {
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

	/*
	 * Approximate division by <code>n</code>. For an integer
	 * <code>k</code>, the value <code>&lambda; = s k / n</code> is
	 * computed to <code>c</code> bits of accuracy.
	 * @param k The parameter <code>k</code>.
	 * @param s The curve parameter <code>s<sub>0</sub></code> or
	 * <code>s<sub>1</sub></code>.
	 * @param vm The Lucas Sequence element <code>V<sub>m</sub></code>.
	 * @param a The parameter <code>a</code> of the elliptic curve.
	 * @param m The bit length of the finite field
	 * <code><b>F</b><sub>m</sub></code>.
	 * @param c The number of bits of accuracy, i.e. the scale of the returned
	 * <code>SimpleBigDecimal</code>.
	 * @return The value <code>&lambda; = s k / n</code> computed to
	 * <code>c</code> bits of accuracy.
	 */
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
			ls = ls.Add(IECConstants.ONE);
		}
		return new SimpleBigDecimal(ls, c);
	}

	/*
	 * Computes the <code>&tau;</code>-adic NAF (non-adjacent form) of an
	 * element <code>&lambda;</code> of <code><b>Z</b>[&tau;]</code>.
	 * @param mu The parameter <code>&mu;</code> of the elliptic curve.
	 * @param lambda The element <code>&lambda;</code> of
	 * <code><b>Z</b>[&tau;]</code>.
	 * @return The <code>&tau;</code>-adic NAF of <code>&lambda;</code>.
	 */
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
		while (!((r0.Equals(IECConstants.ZERO)) && (r1.Equals(IECConstants.ZERO)))) {
			// If r0 is odd
			if (r0.TestBit(0)) {
				u[i] = (byte)IECConstants.TWO.Subtract((r0.Subtract(r1.ShiftLeft(1))).Mod(IECConstants.FOUR)).IntValue();
				// r0 = r0 - u[i]
				if (u[i] == 1) {
					r0 = r0.ClearBit(0);
				}
				else {
					// u[i] == -1
					r0 = r0.Add(IECConstants.ONE);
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

	/*
	 * Applies the operation <code>&tau;()</code> to an
	 * <code>ECPoint.AbstractF2m</code>.
	 * @param p The ECPoint.AbstractF2m to which <code>&tau;()</code> is applied.
	 * @return <code>&tau;(p)</code>
	 */
	public static AbstractF2mPoint Tau(AbstractF2mPoint p) {
		return p.Tau();
	}

	/*
	 * Returns the parameter <code>&mu;</code> of the elliptic curve.
	 * @param curve The elliptic curve from which to obtain <code>&mu;</code>.
	 * The curve must be a Koblitz curve, i.e. <code>a</code> equals
	 * <code>0</code> or <code>1</code> and <code>b</code> equals
	 * <code>1</code>.
	 * @return <code>&mu;</code> of the elliptic curve.
	 * @throws IllegalArgumentException if the given ECCurve is not a Koblitz
	 * curve.
	 */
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

	/*
	 * Calculates the Lucas Sequence elements <code>U<sub>k-1</sub></code> and
	 * <code>U<sub>k</sub></code> or <code>V<sub>k-1</sub></code> and
	 * <code>V<sub>k</sub></code>.
	 * @param mu The parameter <code>&mu;</code> of the elliptic curve.
	 * @param k The index of the second element of the Lucas Sequence to be
	 * returned.
	 * @param doV If set to true, computes <code>V<sub>k-1</sub></code> and
	 * <code>V<sub>k</sub></code>, otherwise <code>U<sub>k-1</sub></code> and
	 * <code>U<sub>k</sub></code>.
	 * @return An array with 2 elements, containing <code>U<sub>k-1</sub></code>
	 * and <code>U<sub>k</sub></code> or <code>V<sub>k-1</sub></code>
	 * and <code>V<sub>k</sub></code>.
	 */
	public static BigInteger[] GetLucas(byte mu, int k, bool doV) {
		if (!((mu == 1) || ((sbyte)mu == -1))) {
			throw new System.ArgumentException("mu must be 1 or -1");
		}
		BigInteger u0;
		BigInteger u1;
		BigInteger u2;
		if (doV) {
			u0 = IECConstants.TWO;
			u1 = BigInteger.ValueOf((sbyte)mu);
		}
		else {
			u0 = IECConstants.ZERO;
			u1 = IECConstants.ONE;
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

	/*
	 * Computes the auxiliary value <code>t<sub>w</sub></code>. If the width is
	 * 4, then for <code>mu = 1</code>, <code>t<sub>w</sub> = 6</code> and for
	 * <code>mu = -1</code>, <code>t<sub>w</sub> = 10</code>
	 * @param mu The parameter <code>&mu;</code> of the elliptic curve.
	 * @param w The window width of the WTNAF.
	 * @return the auxiliary value <code>t<sub>w</sub></code>
	 */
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
			BigInteger twoToW = IECConstants.ZERO.SetBit(w);
			BigInteger u1invert = us[1].ModInverse(twoToW);
			return us[0].ShiftLeft(1).Multiply(u1invert).Mod(twoToW);
		}
	}

	/*
	 * Computes the auxiliary values <code>s<sub>0</sub></code> and
	 * <code>s<sub>1</sub></code> used for partial modular reduction.
	 * @param curve The elliptic curve for which to compute
	 * <code>s<sub>0</sub></code> and <code>s<sub>1</sub></code>.
	 * @throws IllegalArgumentException if <code>curve</code> is not a
	 * Koblitz curve (Anomalous Binary Curve, ABC).
	 */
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
		BigInteger dividend0 = IECConstants.ONE.Add(ui[1]).ShiftRight(shifts);
		BigInteger dividend1 = IECConstants.ONE.Add(ui[0]).ShiftRight(shifts).Negate();
		return new BigInteger[] { dividend0, dividend1 };
	}

	protected static int GetShiftsForCofactor(BigInteger h) {
		if (h != null) {
			if (h.Equals(IECConstants.TWO)) {
				return 1;
			}
			if (h.Equals(IECConstants.FOUR)) {
				return 2;
			}
		}
		throw new System.ArgumentException("h (Cofactor) must be 2 or 4");
	}

	/*
	 * Partial modular reduction modulo
	 * <code>(&tau;<sup>m</sup> - 1)/(&tau; - 1)</code>.
	 * @param k The integer to be reduced.
	 * @param m The bitlength of the underlying finite field.
	 * @param a The parameter <code>a</code> of the elliptic curve.
	 * @param s The auxiliary values <code>s<sub>0</sub></code> and
	 * <code>s<sub>1</sub></code>.
	 * @param mu The parameter &mu; of the elliptic curve.
	 * @param c The precision (number of bits of accuracy) of the partial
	 * modular reduction.
	 * @return <code>&rho; := k partmod (&tau;<sup>m</sup> - 1)/(&tau; - 1)</code>
	 */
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
			vm = IECConstants.ONE.ShiftLeft(m).Add(IECConstants.ONE).Subtract(curve.Order.Multiply(curve.Cofactor));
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

	/*
	 * Multiplies a {@link org.bouncycastle.math.ec.ECPoint.AbstractF2m ECPoint.AbstractF2m}
	 * by a <code>BigInteger</code> using the reduced <code>&tau;</code>-adic
	 * NAF (RTNAF) method.
	 * @param p The ECPoint.AbstractF2m to multiply.
	 * @param k The <code>BigInteger</code> by which to multiply <code>p</code>.
	 * @return <code>k * p</code>
	 */
	public static AbstractF2mPoint MultiplyRTnaf(AbstractF2mPoint p, BigInteger k) {
		AbstractF2mCurve curve = (AbstractF2mCurve)p.Curve;
		int a = curve.A.ToBigInteger().IntValue();
		byte mu = GetMu(a);
		ZTauElement rho = PartModReduction(curve, k, (byte)a, mu, unchecked((byte)(10)));
		return MultiplyTnaf(p, rho);
	}

	/*
	 * Multiplies a {@link org.bouncycastle.math.ec.ECPoint.AbstractF2m ECPoint.AbstractF2m}
	 * by an element <code>&lambda;</code> of <code><b>Z</b>[&tau;]</code>
	 * using the <code>&tau;</code>-adic NAF (TNAF) method.
	 * @param p The ECPoint.AbstractF2m to multiply.
	 * @param lambda The element <code>&lambda;</code> of
	 * <code><b>Z</b>[&tau;]</code>.
	 * @return <code>&lambda; * p</code>
	 */
	public static AbstractF2mPoint MultiplyTnaf(AbstractF2mPoint p, ZTauElement lambda) {
		AbstractF2mCurve curve = (AbstractF2mCurve)p.Curve;
		AbstractF2mPoint pNeg = (AbstractF2mPoint)p.Negate();
		byte mu = GetMu(curve.A);
		byte[] u = TauAdicNaf(mu, lambda);
		return MultiplyFromTnaf(p, pNeg, u);
	}

	/*
	 * Multiplies a {@link org.bouncycastle.math.ec.ECPoint.AbstractF2m ECPoint.AbstractF2m}
	 * by an element <code>&lambda;</code> of <code><b>Z</b>[&tau;]</code>
	 * using the <code>&tau;</code>-adic NAF (TNAF) method, given the TNAF
	 * of <code>&lambda;</code>.
	 * @param p The ECPoint.AbstractF2m to multiply.
	 * @param u The the TNAF of <code>&lambda;</code>..
	 * @return <code>&lambda; * p</code>
	 */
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

	/*
	 * Computes the <code>[&tau;]</code>-adic window NAF of an element
	 * <code>&lambda;</code> of <code><b>Z</b>[&tau;]</code>.
	 * @param mu The parameter &mu; of the elliptic curve.
	 * @param lambda The element <code>&lambda;</code> of
	 * <code><b>Z</b>[&tau;]</code> of which to compute the
	 * <code>[&tau;]</code>-adic NAF.
	 * @param width The window width of the resulting WNAF.
	 * @param pow2w 2<sup>width</sup>.
	 * @param tw The auxiliary value <code>t<sub>w</sub></code>.
	 * @param alpha The <code>&alpha;<sub>u</sub></code>'s for the window width.
	 * @return The <code>[&tau;]</code>-adic window NAF of
	 * <code>&lambda;</code>.
	 */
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

	/*
	 * Does the precomputation for WTNAF multiplication.
	 * @param p The <code>ECPoint</code> for which to do the precomputation.
	 * @param a The parameter <code>a</code> of the elliptic curve.
	 * @return The precomputation array for <code>p</code>.
	 */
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

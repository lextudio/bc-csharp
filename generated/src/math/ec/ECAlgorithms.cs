namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using IECEndomorphism = Org.BouncyCastle.Math.EC.Endo.IECEndomorphism;
using EndoUtilities = Org.BouncyCastle.Math.EC.Endo.EndoUtilities;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using FixedPointPreCompInfo = Org.BouncyCastle.Math.EC.Multiplier.FixedPointPreCompInfo;
using FixedPointUtilities = Org.BouncyCastle.Math.EC.Multiplier.FixedPointUtilities;
using IGlvEndomorphism = Org.BouncyCastle.Math.EC.Endo.IGlvEndomorphism;
using IFiniteField = Org.BouncyCastle.Math.Field.IFiniteField;
using IPolynomialExtensionField = Org.BouncyCastle.Math.Field.IPolynomialExtensionField;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using WNafPreCompInfo = Org.BouncyCastle.Math.EC.Multiplier.WNafPreCompInfo;
using WNafUtilities = Org.BouncyCastle.Math.EC.Multiplier.WNafUtilities;

public partial class ECAlgorithms {
	public static bool IsF2mCurve(ECCurve c) {
		return IsF2mField(c.Field);
	}

	public static bool IsF2mField(IFiniteField @field) {
		return @field.Dimension > 1 && @field.Characteristic.Equals(IECConstants.Two) && @field is IPolynomialExtensionField;
	}

	public static bool IsFpCurve(ECCurve c) {
		return IsFpField(c.Field);
	}

	public static bool IsFpField(IFiniteField @field) {
		return @field.Dimension == 1;
	}

	public static ECPoint SumOfMultiplies(ECPoint[] ps, BigInteger[] ks) {
		if (ps == null || ks == null || ps.Length != ks.Length || ps.Length < 1) {
			throw new System.ArgumentException("point and scalar arrays should be non-null, and of equal, non-zero, length");
		}
		int count = ps.Length;
		switch (count) {
		case 1:
			return ps[0].Multiply(ks[0]);
		case 2:
			return SumOfTwoMultiplies(ps[0], ks[0], ps[1], ks[1]);
		default:
			break;
		}
		ECPoint p = ps[0];
		ECCurve c = p.Curve;
		ECPoint[] imported = new ECPoint[count];
		imported[0] = p;
		for (int i = 1; i < count; ++i) {
			imported[i] = ImportPoint(c, ps[i]);
		}
		IECEndomorphism endomorphism = c.Endomorphism;
		if (endomorphism is IGlvEndomorphism) {
			return ImplCheckResult(ImplSumOfMultipliesGLV(imported, ks, (IGlvEndomorphism)endomorphism));
		}
		return ImplCheckResult(ImplSumOfMultiplies(imported, ks));
	}

	public static ECPoint SumOfTwoMultiplies(ECPoint P, BigInteger a, ECPoint Q, BigInteger b) {
		ECCurve cp = P.Curve;
		Q = ImportPoint(cp, Q);
		// Point multiplication for Koblitz curves (using WTNAF) beats Shamir's trick
		if (cp is AbstractF2mCurve) {
			AbstractF2mCurve f2mCurve = (AbstractF2mCurve)cp;
			if (f2mCurve.IsKoblitz) {
				return ImplCheckResult(P.Multiply(a).Add(Q.Multiply(b)));
			}
		}
		IECEndomorphism endomorphism = cp.Endomorphism;
		if (endomorphism is IGlvEndomorphism) {
			return ImplCheckResult(ImplSumOfMultipliesGLV(new ECPoint[] { P, Q }, new BigInteger[] { a, b }, (IGlvEndomorphism)endomorphism));
		}
		return ImplCheckResult(ImplShamirsTrickWNaf(P, a, Q, b));
	}

	public static ECPoint SumOfTwoMultipliesSecret(ECPoint P, BigInteger a, ECPoint Q, BigInteger b) {
		// TODO[ec] Replace with constant-time Straus ladder
		ECPoint R1 = MultiplySecret(P, a);
		ECPoint R2 = MultiplySecret(Q, b);
		return R1.Add(R2);
	}

	public static ECPoint SumOfTwoMultipliesSecret(ECPoint P, BigInteger a, ECPoint Q, BigInteger b, BigInteger order) {
		// TODO[ec] Replace with constant-time Straus ladder
		ECPoint R1 = MultiplySecret(P, a, order);
		ECPoint R2 = MultiplySecret(Q, b, order);
		return R1.Add(R2);
	}

	/*
	 * "Shamir's Trick", originally due to E. G. Straus
	 * (Addition chains of vectors. American Mathematical Monthly,
	 * 71(7):806-808, Aug./Sept. 1964)
	 * <pre>
	 * Input: The points P, Q, scalar k = (km?, ... , k1, k0)
	 * and scalar l = (lm?, ... , l1, l0).
	 * Output: R = k * P + l * Q.
	 * 1: Z <- P + Q
	 * 2: R <- O
	 * 3: for i from m-1 down to 0 do
	 * 4:        R <- R + R        {point doubling}
	 * 5:        if (ki = 1) and (li = 0) then R <- R + P end if
	 * 6:        if (ki = 0) and (li = 1) then R <- R + Q end if
	 * 7:        if (ki = 1) and (li = 1) then R <- R + Z end if
	 * 8: end for
	 * 9: return R
	 * </pre>
	 */
	public static ECPoint ShamirsTrick(ECPoint P, BigInteger k, ECPoint Q, BigInteger l) {
		ECCurve cp = P.Curve;
		Q = ImportPoint(cp, Q);
		return ImplCheckResult(ImplShamirsTrickJsf(P, k, Q, l));
	}

	public static ECPoint ImportPoint(ECCurve c, ECPoint p) {
		ECCurve cp = p.Curve;
		if (!c.Equals(cp)) {
			throw new System.ArgumentException("Point must be on the same curve");
		}
		return c.ImportPoint(p);
	}

	public static void MontgomeryTrick(ECFieldElement[] zs, int off, int len) {
		MontgomeryTrick(zs, off, len, null);
	}

	public static void MontgomeryTrick(ECFieldElement[] zs, int off, int len, ECFieldElement scale) {
		/*
		 * Uses the "Montgomery Trick" to invert many field elements, with only a single actual
		 * field inversion. See e.g. the paper:
		 * "Fast Multi-scalar Multiplication Methods on Elliptic Curves with Precomputation Strategy Using Montgomery Trick"
		 * by Katsuyuki Okeya, Kouichi Sakurai.
		 */
		ECFieldElement[] c = new ECFieldElement[len];
		c[0] = zs[off];
		int i = 0;
		while (++i < len) {
			c[i] = c[i - 1].Multiply(zs[off + i]);
		}
		--i;
		if (scale != null) {
			c[i] = c[i].Multiply(scale);
		}
		ECFieldElement u = c[i].Invert();
		while (i > 0) {
			int j = off + i--;
			ECFieldElement tmp = zs[j];
			zs[j] = c[i].Multiply(u);
			u = u.Multiply(tmp);
		}
		zs[off] = u;
	}

	/// <summary>
	/// Simple shift-and-add multiplication. Serves as reference implementation to verify (possibly
	/// faster) implementations, and for very small scalars. CAUTION: This implementation is NOT
	/// constant-time in any way. It is only intended to be used for diagnostics.
	/// </summary>
	/// <param name="p">The point to multiply.</param>
	/// <param name="k">The multiplier.</param>
	/// <returns>The result of the point multiplication <c>kP</c>.</returns>
	public static ECPoint ReferenceMultiply(ECPoint p, BigInteger k) {
		BigInteger x = k.Abs();
		ECPoint q = p.Curve.Infinity;
		int t = x.BitLength();
		if (t > 0) {
			if (x.TestBit(0)) {
				q = p;
			}
			for (int i = 1; i < t; i++) {
				p = p.Twice();
				if (x.TestBit(i)) {
					q = q.Add(p);
				}
			}
		}
		return k.Signum() < 0 ? q.Negate() : q;
	}

	public static ECPoint Multiply(ECPoint p, BigInteger k) {
		return p.Multiply(k);
	}

	/// <summary>
	/// Multiply a point by a scalar that must not be leaked - a private key, or any value derived
	/// from one - without exposing the scalar through control flow or memory-access pattern.
	/// </summary>
	/// <param name="p">
	/// the point to multiply, typically a peer's public key; must lie in the subgroup
	///          whose order is the curve's.
	/// </param>
	/// <param name="k">the secret scalar; must be less than the curve order.</param>
	/// <returns><c>kP</c>.</returns>
	/// <remarks>
	/// <para>
	/// <see cref="ECPoint.Multiply"/> uses the curve's configured multiplier, which for most
	/// curves is a windowed-NAF implementation whose timing depends on the scalar; it is the right
	/// choice for a public scalar (verification, for instance) but not for a secret one. Use this
	/// method wherever the scalar is secret and the point is supplied by a peer.
	/// </para><para>
	/// The result is the same point <see cref="ECPoint.Multiply"/> would return; only the
	/// timing profile differs. See <see cref="ECConstantTimeMultiplier"/> for what is and is not covered.</para>
	/// </remarks>
	public static ECPoint MultiplySecret(ECPoint p, BigInteger k) {
		return (new ECConstantTimeMultiplier()).Multiply(p, k);
	}

	/// <summary>
	/// As <see cref="ECAlgorithms.MultiplySecret"/>, with the group order supplied rather than
	/// taken from the curve. Prefer this form wherever the order is to hand - domain parameters
	/// always carry it, whereas <see cref="ECCurve.Order"/> is null for a curve built without one.
	/// </summary>
	/// <param name="p">
	/// the point to multiply, typically a peer's public key; must lie in the subgroup of
	///          order <c>order</c>.
	/// </param>
	/// <param name="k">the secret scalar; must be less than <c>order</c>.</param>
	/// <param name="order">the group order; must be odd, as every standard EC group order is.</param>
	/// <returns><c>kP</c>.</returns>
	public static ECPoint MultiplySecret(ECPoint p, BigInteger k, BigInteger order) {
		return (new ECConstantTimeMultiplier(order)).Multiply(p, k);
	}

	public static ECPoint ValidatePoint(ECPoint p) {
		if (!p.IsValid) {
			throw new System.InvalidOperationException("Invalid point");
		}
		return p;
	}

	public static ECPoint CleanPoint(ECCurve c, ECPoint p) {
		ECCurve cp = p.Curve;
		if (!c.Equals(cp)) {
			throw new System.ArgumentException("Point must be on the same curve");
		}
		return c.DecodePoint(p.GetEncoded(false));
	}

	internal static ECPoint ImplCheckResult(ECPoint p) {
		if (!p.IsValidPartial()) {
			throw new System.InvalidOperationException("Invalid result");
		}
		return p;
	}

	internal static ECPoint ImplShamirsTrickJsf(ECPoint P, BigInteger k, ECPoint Q, BigInteger l) {
		ECCurve curve = P.Curve;
		ECPoint infinity = curve.Infinity;
		// TODO conjugate co-Z addition (ZADDC) can return both of these
		ECPoint PaddQ = P.Add(Q);
		ECPoint PsubQ = P.Subtract(Q);
		ECPoint[] points = new ECPoint[] { Q, PsubQ, P, PaddQ };
		curve.NormalizeAll(points);
		ECPoint[] table = new ECPoint[] { points[3].Negate(), points[2].Negate(), points[1].Negate(), points[0].Negate(), infinity, points[0], points[1], points[2], points[3] };
		byte[] jsf = WNafUtilities.GenerateJsf(k, l);
		ECPoint R = infinity;
		int i = jsf.Length;
		while (--i >= 0) {
			int jsfi = (sbyte)jsf[i];
			// NOTE: The shifting ensures the sign is extended correctly
			int kDigit = ((jsfi << 24) >> 28);
			int lDigit = ((jsfi << 28) >> 28);
			int index = 4 + (kDigit * 3) + lDigit;
			R = R.TwicePlus(table[index]);
		}
		return R;
	}

	internal static ECPoint ImplShamirsTrickWNaf(ECPoint P, BigInteger k, ECPoint Q, BigInteger l) {
		bool negK = k.Signum() < 0;
		bool negL = l.Signum() < 0;
		BigInteger kAbs = k.Abs();
		BigInteger lAbs = l.Abs();
		int minWidthP = WNafUtilities.GetWindowSize(kAbs.BitLength(), 8);
		int minWidthQ = WNafUtilities.GetWindowSize(lAbs.BitLength(), 8);
		WNafPreCompInfo infoP = WNafUtilities.Precompute(P, minWidthP, true);
		WNafPreCompInfo infoQ = WNafUtilities.Precompute(Q, minWidthQ, true);
		// When P, Q are 'promoted' (i.e. reused several times), switch to fixed-point algorithm
		{
			ECCurve c = P.Curve;
			int combSize = FixedPointUtilities.GetCombSize(c);
			if (!negK && !negL && k.BitLength() <= combSize && l.BitLength() <= combSize && infoP.IsPromoted && infoQ.IsPromoted) {
				return ImplShamirsTrickFixedPoint(P, k, Q, l);
			}
		}
		int widthP = JavaMath.Min(8, infoP.Width);
		int widthQ = JavaMath.Min(8, infoQ.Width);
		ECPoint[] preCompP = negK ? infoP.PreCompNeg : infoP.PreComp;
		ECPoint[] preCompQ = negL ? infoQ.PreCompNeg : infoQ.PreComp;
		ECPoint[] preCompNegP = negK ? infoP.PreComp : infoP.PreCompNeg;
		ECPoint[] preCompNegQ = negL ? infoQ.PreComp : infoQ.PreCompNeg;
		byte[] wnafP = WNafUtilities.GenerateWindowNaf(widthP, kAbs);
		byte[] wnafQ = WNafUtilities.GenerateWindowNaf(widthQ, lAbs);
		return ImplShamirsTrickWNaf(preCompP, preCompNegP, wnafP, preCompQ, preCompNegQ, wnafQ);
	}

	internal static ECPoint ImplShamirsTrickWNaf(IECEndomorphism endomorphism, ECPoint P, BigInteger k, BigInteger l) {
		bool negK = k.Signum() < 0;
		bool negL = l.Signum() < 0;
		k = k.Abs();
		l = l.Abs();
		int minWidth = WNafUtilities.GetWindowSize(JavaMath.Max(k.BitLength(), l.BitLength()), 8);
		WNafPreCompInfo infoP = WNafUtilities.Precompute(P, minWidth, true);
		ECPoint Q = EndoUtilities.MapPoint(endomorphism, P);
		WNafPreCompInfo infoQ = WNafUtilities.PrecomputeWithPointMap(Q, endomorphism.PointMap, infoP, true);
		int widthP = JavaMath.Min(8, infoP.Width);
		int widthQ = JavaMath.Min(8, infoQ.Width);
		ECPoint[] preCompP = negK ? infoP.PreCompNeg : infoP.PreComp;
		ECPoint[] preCompQ = negL ? infoQ.PreCompNeg : infoQ.PreComp;
		ECPoint[] preCompNegP = negK ? infoP.PreComp : infoP.PreCompNeg;
		ECPoint[] preCompNegQ = negL ? infoQ.PreComp : infoQ.PreCompNeg;
		byte[] wnafP = WNafUtilities.GenerateWindowNaf(widthP, k);
		byte[] wnafQ = WNafUtilities.GenerateWindowNaf(widthQ, l);
		return ImplShamirsTrickWNaf(preCompP, preCompNegP, wnafP, preCompQ, preCompNegQ, wnafQ);
	}

	private static ECPoint ImplShamirsTrickWNaf(ECPoint[] preCompP, ECPoint[] preCompNegP, byte[] wnafP, ECPoint[] preCompQ, ECPoint[] preCompNegQ, byte[] wnafQ) {
		int len = JavaMath.Max(wnafP.Length, wnafQ.Length);
		ECCurve curve = preCompP[0].Curve;
		ECPoint infinity = curve.Infinity;
		ECPoint R = infinity;
		int zeroes = 0;
		for (int i = len - 1; i >= 0; --i) {
			int wiP = (sbyte)(i < wnafP.Length ? wnafP[i] : (byte)0);
			int wiQ = (sbyte)(i < wnafQ.Length ? wnafQ[i] : (byte)0);
			if ((wiP | wiQ) == 0) {
				++zeroes;
				continue;
			}
			ECPoint r = infinity;
			if (wiP != 0) {
				int nP = JavaMath.Abs(wiP);
				ECPoint[] tableP = wiP < 0 ? preCompNegP : preCompP;
				r = r.Add(tableP[nP >>> 1]);
			}
			if (wiQ != 0) {
				int nQ = JavaMath.Abs(wiQ);
				ECPoint[] tableQ = wiQ < 0 ? preCompNegQ : preCompQ;
				r = r.Add(tableQ[nQ >>> 1]);
			}
			if (zeroes > 0) {
				R = R.TimesPow2(zeroes);
				zeroes = 0;
			}
			R = R.TwicePlus(r);
		}
		if (zeroes > 0) {
			R = R.TimesPow2(zeroes);
		}
		return R;
	}

	internal static ECPoint ImplSumOfMultiplies(ECPoint[] ps, BigInteger[] ks) {
		int count = ps.Length;
		bool[] negs = new bool[count];
		WNafPreCompInfo[] infos = new WNafPreCompInfo[count];
		byte[][] wnafs = new byte[count][];
		for (int i = 0; i < count; ++i) {
			BigInteger ki = ks[i];
			negs[i] = ki.Signum() < 0;
			ki = ki.Abs();
			int minWidth = WNafUtilities.GetWindowSize(ki.BitLength(), 8);
			WNafPreCompInfo info = WNafUtilities.Precompute(ps[i], minWidth, true);
			int width = JavaMath.Min(8, info.Width);
			infos[i] = info;
			wnafs[i] = WNafUtilities.GenerateWindowNaf(width, ki);
		}
		return ImplSumOfMultiplies(negs, infos, wnafs);
	}

	internal static ECPoint ImplSumOfMultipliesGLV(ECPoint[] ps, BigInteger[] ks, IGlvEndomorphism glvEndomorphism) {
		BigInteger n = ps[0].Curve.Order;
		int len = ps.Length;
		BigInteger[] abs = new BigInteger[len << 1];
		for (int i = 0, j = 0; i < len; ++i) {
			BigInteger[] ab = glvEndomorphism.DecomposeScalar(ks[i].Mod(n));
			abs[j++] = ab[0];
			abs[j++] = ab[1];
		}
		if (glvEndomorphism.HasEfficientPointMap) {
			return ImplSumOfMultiplies(glvEndomorphism, ps, abs);
		}
		ECPoint[] pqs = new ECPoint[len << 1];
		for (int i = 0, j = 0; i < len; ++i) {
			ECPoint p = ps[i];
			ECPoint q = EndoUtilities.MapPoint(glvEndomorphism, p);
			pqs[j++] = p;
			pqs[j++] = q;
		}
		return ImplSumOfMultiplies(pqs, abs);
	}

	internal static ECPoint ImplSumOfMultiplies(IECEndomorphism endomorphism, ECPoint[] ps, BigInteger[] ks) {
		int halfCount = ps.Length;
		int fullCount = halfCount << 1;
		bool[] negs = new bool[fullCount];
		WNafPreCompInfo[] infos = new WNafPreCompInfo[fullCount];
		byte[][] wnafs = new byte[fullCount][];
		IECPointMap pointMap = endomorphism.PointMap;
		for (int i = 0; i < halfCount; ++i) {
			int j0 = i << 1;
			int j1 = j0 + 1;
			BigInteger kj0 = ks[j0];
			negs[j0] = kj0.Signum() < 0;
			kj0 = kj0.Abs();
			BigInteger kj1 = ks[j1];
			negs[j1] = kj1.Signum() < 0;
			kj1 = kj1.Abs();
			int minWidth = WNafUtilities.GetWindowSize(JavaMath.Max(kj0.BitLength(), kj1.BitLength()), 8);
			ECPoint P = ps[i];
			WNafPreCompInfo infoP = WNafUtilities.Precompute(P, minWidth, true);
			ECPoint Q = EndoUtilities.MapPoint(endomorphism, P);
			WNafPreCompInfo infoQ = WNafUtilities.PrecomputeWithPointMap(Q, pointMap, infoP, true);
			int widthP = JavaMath.Min(8, infoP.Width);
			int widthQ = JavaMath.Min(8, infoQ.Width);
			infos[j0] = infoP;
			infos[j1] = infoQ;
			wnafs[j0] = WNafUtilities.GenerateWindowNaf(widthP, kj0);
			wnafs[j1] = WNafUtilities.GenerateWindowNaf(widthQ, kj1);
		}
		return ImplSumOfMultiplies(negs, infos, wnafs);
	}

	private static ECPoint ImplSumOfMultiplies(bool[] negs, WNafPreCompInfo[] infos, byte[][] wnafs) {
		int len = 0;
		int count = wnafs.Length;
		for (int i = 0; i < count; ++i) {
			len = JavaMath.Max(len, wnafs[i].Length);
		}
		ECCurve curve = infos[0].PreComp[0].Curve;
		ECPoint infinity = curve.Infinity;
		ECPoint R = infinity;
		int zeroes = 0;
		for (int i = len - 1; i >= 0; --i) {
			ECPoint r = infinity;
			for (int j = 0; j < count; ++j) {
				byte[] wnaf = wnafs[j];
				int wi = (sbyte)(i < wnaf.Length ? wnaf[i] : (byte)0);
				if (wi != 0) {
					int n = JavaMath.Abs(wi);
					WNafPreCompInfo info = infos[j];
					ECPoint[] table = (wi < 0 == negs[j]) ? info.PreComp : info.PreCompNeg;
					r = r.Add(table[n >>> 1]);
				}
			}
			if (r == infinity) {
				++zeroes;
				continue;
			}
			if (zeroes > 0) {
				R = R.TimesPow2(zeroes);
				zeroes = 0;
			}
			R = R.TwicePlus(r);
		}
		if (zeroes > 0) {
			R = R.TimesPow2(zeroes);
		}
		return R;
	}

	private static ECPoint ImplShamirsTrickFixedPoint(ECPoint p, BigInteger k, ECPoint q, BigInteger l) {
		ECCurve c = p.Curve;
		int combSize = FixedPointUtilities.GetCombSize(c);
		if (k.BitLength() > combSize || l.BitLength() > combSize) {
			/*
			 * TODO The comb works best when the scalars are less than the (possibly unknown) order.
			 * Still, if we want to handle larger scalars, we could allow customization of the comb
			 * size, or alternatively we could deal with the 'extra' bits either by running the comb
			 * multiple times as necessary, or by using an alternative multiplier as prelude.
			 */
			throw new System.InvalidOperationException("fixed-point comb doesn't support scalars larger than the curve order");
		}
		FixedPointPreCompInfo infoP = FixedPointUtilities.Precompute(p);
		FixedPointPreCompInfo infoQ = FixedPointUtilities.Precompute(q);
		IECLookupTable lookupTableP = infoP.LookupTable;
		IECLookupTable lookupTableQ = infoQ.LookupTable;
		int widthP = infoP.Width;
		int widthQ = infoQ.Width;
		// TODO This shouldn't normally happen, but a better "solution" is desirable anyway
		if (widthP != widthQ) {
			FixedPointCombMultiplier m = new FixedPointCombMultiplier();
			ECPoint r1 = m.Multiply(p, k);
			ECPoint r2 = m.Multiply(q, l);
			return r1.Add(r2);
		}
		int width = widthP;
		int d = (combSize + width - 1) / width;
		ECPoint R = c.Infinity;
		int fullComb = d * width;
		int[] K = ((int[])(object)Nat.FromBigInteger(fullComb, k));
		int[] L = ((int[])(object)Nat.FromBigInteger(fullComb, l));
		int top = fullComb - 1;
		for (int i = 0; i < d; ++i) {
			int secretIndexK = 0;
			int secretIndexL = 0;
			for (int j = top - i; j >= 0; j -= d) {
				int secretBitK = K[j >>> 5] >>> (j & 0x1F);
				secretIndexK ^= secretBitK >>> 1;
				secretIndexK <<= 1;
				secretIndexK ^= secretBitK;
				int secretBitL = L[j >>> 5] >>> (j & 0x1F);
				secretIndexL ^= secretBitL >>> 1;
				secretIndexL <<= 1;
				secretIndexL ^= secretBitL;
			}
			ECPoint addP = lookupTableP.LookupVar(secretIndexK);
			ECPoint addQ = lookupTableQ.LookupVar(secretIndexL);
			ECPoint T = addP.Add(addQ);
			R = R.TwicePlus(T);
		}
		return R.Add(infoP.Offset).Add(infoQ.Offset);
	}
}

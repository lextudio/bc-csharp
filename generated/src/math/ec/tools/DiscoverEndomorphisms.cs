namespace Org.BouncyCastle.Math.EC.Tools;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECNamedCurveTable = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

public partial class DiscoverEndomorphisms {
	private const int radix = 16;

	public static void Main(string[] args) {
		if (args.Length > 0) {
			for (int i = 0; i < args.Length; ++i) {
				DoDiscoverEndomorphisms(args[i]);
			}
		}
		else {
			SortedSet<object> curveNames = new TreeSet<object>(EnumToList(Org.BouncyCastle.Sharpen.NetCollections.From(ECNamedCurveTable.Names, (Enumeration<object>)null)));
			curveNames.AddAll(EnumToList(Org.BouncyCastle.Sharpen.NetCollections.From(CustomNamedCurves.Names, (Enumeration<object>)null)));
			Iterator<object> it = curveNames.Iterator();
			while (it.HasNext()) {
				DoDiscoverEndomorphisms((string)it.Next());
			}
		}
	}

	public static void DoDiscoverEndomorphisms(X9ECParameters x9) {
		if (x9 == null) {
			throw new System.ArgumentNullException(null, "x9");
		}
		DoDiscoverEndomorphisms(x9, "<UNKNOWN>");
	}

	private static void DoDiscoverEndomorphisms(string curveName) {
		X9ECParameters x9 = CustomNamedCurves.GetByName(curveName);
		if (x9 == null) {
			x9 = ECNamedCurveTable.GetByName(curveName);
			if (x9 == null) {
				// -DM System.err.println
				JavaSystem.err.Println("Unknown curve: " + curveName);
				return;
			}
		}
		//        System.out.println("[" + curveName + "]");
		DoDiscoverEndomorphisms(x9, curveName);
	}

	private static void DoDiscoverEndomorphisms(X9ECParameters x9, string displayName) {
		ECCurve c = x9.Curve;
		if (ECAlgorithms.IsFpCurve(c)) {
			BigInteger characteristic = c.Field.Characteristic;
			if (c.B.IsZero && characteristic.Mod(IECConstants.FOUR).Equals(IECConstants.ONE)) {
				// -DM System.out.println
				JavaSystem.@out.Println("Curve '" + displayName + "' has a 'GLV Type A' endomorphism with these parameters:");
				PrintGLVTypeAParameters(x9);
			}
			if (c.A.IsZero && characteristic.Mod(IECConstants.THREE).Equals(IECConstants.ONE)) {
				// -DM System.out.println
				JavaSystem.@out.Println("Curve '" + displayName + "' has a 'GLV Type B' endomorphism with these parameters:");
				PrintGLVTypeBParameters(x9);
			}
		}
	}

	private static void PrintGLVTypeAParameters(X9ECParameters x9) {
		// x^2 + 1 = 0 mod n
		BigInteger[] lambdas = SolveQuadraticEquation(x9.N, IECConstants.ONE, IECConstants.ZERO, IECConstants.ONE);
		/*
		 * The 'i' values are field elements of order 4. There are only two such values besides 1
		 * and -1, each corresponding to one choice for 'lambda'.
		 */
		ECFieldElement[] iValues = FindNonTrivialOrder4FieldElements(x9.Curve);
		PrintGLVTypeAParameters(x9, lambdas[0], iValues);
		// -DM System.out.println
		JavaSystem.@out.Println("OR");
		PrintGLVTypeAParameters(x9, lambdas[1], iValues);
	}

	private static void PrintGLVTypeAParameters(X9ECParameters x9, BigInteger lambda, ECFieldElement[] iValues) {
		/*
		 * Check the basic premise of the endomorphism: that multiplying a point by lambda negates the x-coordinate
		 */
		ECPoint G = x9.G.Normalize();
		ECPoint mapG = G.Multiply(lambda).Normalize();
		if (!G.XCoord.Negate().Equals(mapG.XCoord)) {
			throw new System.InvalidOperationException("Derivation of GLV Type A parameters failed unexpectedly");
		}
		/*
		 * Determine which of the i values corresponds with this choice of lambda, by checking that it scales
		 * the y-coordinate the same way a point-multiplication by lambda does.
		 */
		ECFieldElement i = iValues[0];
		if (!G.YCoord.Multiply(i).Equals(mapG.YCoord)) {
			i = iValues[1];
			if (!G.YCoord.Multiply(i).Equals(mapG.YCoord)) {
				throw new System.InvalidOperationException("Derivation of GLV Type A parameters failed unexpectedly");
			}
		}
		PrintProperty("Point map", "lambda * (x, y) = (-x, i * y)");
		PrintProperty("i", i.ToBigInteger().ToString(radix));
		PrintProperty("lambda", lambda.ToString(radix));
		PrintScalarDecompositionParameters(x9.N, lambda);
	}

	private static void PrintGLVTypeBParameters(X9ECParameters x9) {
		// x^2 + x + 1 = 0 mod n
		BigInteger[] lambdas = SolveQuadraticEquation(x9.N, IECConstants.ONE, IECConstants.ONE, IECConstants.ONE);
		/*
		 * The 'beta' values are field elements of order 3. There are only two such values besides
		 * 1, each corresponding to one choice for 'lambda'.
		 */
		ECFieldElement[] betaValues = FindNonTrivialOrder3FieldElements(x9.Curve);
		PrintGLVTypeBParameters(x9, lambdas[0], betaValues);
		// -DM System.out.println
		JavaSystem.@out.Println("OR");
		PrintGLVTypeBParameters(x9, lambdas[1], betaValues);
	}

	private static void PrintGLVTypeBParameters(X9ECParameters x9, BigInteger lambda, ECFieldElement[] betaValues) {
		/*
		 * Check the basic premise of the endomorphism: that multiplying a point by lambda preserves the y-coordinate
		 */
		ECPoint G = x9.G.Normalize();
		ECPoint mapG = G.Multiply(lambda).Normalize();
		if (!G.YCoord.Equals(mapG.YCoord)) {
			throw new System.InvalidOperationException("Derivation of GLV Type B parameters failed unexpectedly");
		}
		/*
		 * Determine which of the beta values corresponds with this choice of lambda, by checking that it scales
		 * the x-coordinate the same way a point-multiplication by lambda does.
		 */
		ECFieldElement beta = betaValues[0];
		if (!G.XCoord.Multiply(beta).Equals(mapG.XCoord)) {
			beta = betaValues[1];
			if (!G.XCoord.Multiply(beta).Equals(mapG.XCoord)) {
				throw new System.InvalidOperationException("Derivation of GLV Type B parameters failed unexpectedly");
			}
		}
		PrintProperty("Point map", "lambda * (x, y) = (beta * x, y)");
		PrintProperty("beta", beta.ToBigInteger().ToString(radix));
		PrintProperty("lambda", lambda.ToString(radix));
		PrintScalarDecompositionParameters(x9.N, lambda);
	}

	private static void PrintProperty(string name, object value) {
		StringBuilder sb = new StringBuilder("  ");
		sb.Append(name);
		while (sb.Length() < 20) {
			sb.Append(' ');
		}
		sb.Append(": ");
		sb.Append(value.ToString());
		// -DM System.out.println
		JavaSystem.@out.Println(sb.ToString());
	}

	private static void PrintScalarDecompositionParameters(BigInteger n, BigInteger lambda) {
		/*
		 * Search for parameters to allow efficient decomposition of full-length scalars
		 */
		BigInteger[] v1 = null;
		BigInteger[] v2 = null;
		BigInteger[] rt = ExtEuclidGLV(n, lambda);
		v1 = new BigInteger[] { rt[2], rt[3].Negate() };
		v2 = ChooseShortest(new BigInteger[] { rt[0], rt[1].Negate() }, new BigInteger[] { rt[4], rt[5].Negate() });
		/*
		 * If elements of v2 are not bounded by sqrt(n), then if r1/t1 are relatively prime there
		 * _may_ yet be a GLV generator, so search for it. See
		 * "Integer Decomposition for Fast Scalar Multiplication on Elliptic Curves", D. Kim, S. Lim
		 * (SAC 2002)
		 */
		if (!IsVectorBoundedBySqrt(v2, n) && AreRelativelyPrime(v1[0], v1[1])) {
			BigInteger r = v1[0];
			BigInteger t = v1[1];
			BigInteger s = r.Add(t.Multiply(lambda)).Divide(n);
			BigInteger[] vw = ExtEuclidBezout(new BigInteger[] { s.Abs(), t.Abs() });
			if (vw != null) {
				BigInteger v = vw[0];
				BigInteger w = vw[1];
				if (s.Signum() < 0) {
					v = v.Negate();
				}
				if (t.Signum() > 0) {
					w = w.Negate();
				}
				BigInteger check = s.Multiply(v).Subtract(t.Multiply(w));
				if (!check.Equals(IECConstants.ONE)) {
					throw new System.InvalidOperationException();
				}
				BigInteger x = w.Multiply(n).Subtract(v.Multiply(lambda));
				BigInteger base1 = v.Negate();
				BigInteger base2 = x.Negate();
				/*
				 * We calculate the range(s) conservatively large to avoid messy rounding issues, so
				 * there may be spurious candidate generators, but we won't miss any.
				 */
				BigInteger sqrtN = Isqrt(n.Subtract(IECConstants.ONE)).Add(IECConstants.ONE);
				BigInteger[] I1 = CalculateRange(base1, sqrtN, t);
				BigInteger[] I2 = CalculateRange(base2, sqrtN, r);
				BigInteger[] range = Intersect(I1, I2);
				if (range != null) {
					for (BigInteger alpha = range[0]; alpha.CompareTo(range[1]) <= 0; alpha = alpha.Add(IECConstants.ONE)) {
						BigInteger[] candidate = new BigInteger[] { x.Add(alpha.Multiply(r)), v.Add(alpha.Multiply(t)) };
						if (IsShorter(candidate, v2)) {
							v2 = candidate;
						}
					}
				}
			}
		}
		BigInteger d = (v1[0].Multiply(v2[1])).Subtract(v1[1].Multiply(v2[0]));
		/*
		 * These parameters are used to avoid division when decomposing the scalar in a GLV point multiplication.
		 * The precision is determined by 'bits', even 2 bits is enough, but we try to get more whilst keeping it
		 * 8-bit aligned and limiting the possible growth of product sizes on a 32-bit machine.
		 */
		int bits = n.BitLength() + 16 - (n.BitLength() & 7);
		BigInteger g1 = RoundQuotient(v2[1].ShiftLeft(bits), d);
		BigInteger g2 = RoundQuotient(v1[1].ShiftLeft(bits), d).Negate();
		PrintProperty("v1", "{ " + v1[0].ToString(radix) + ", " + v1[1].ToString(radix) + " }");
		PrintProperty("v2", "{ " + v2[0].ToString(radix) + ", " + v2[1].ToString(radix) + " }");
		PrintProperty("d", d.ToString(radix));
		PrintProperty("(OPT) g1", g1.ToString(radix));
		PrintProperty("(OPT) g2", g2.ToString(radix));
		PrintProperty("(OPT) bits", Integer.ToString(bits));
	}

	private static bool AreRelativelyPrime(BigInteger a, BigInteger b) {
		return a.Gcd(b).Equals(IECConstants.ONE);
	}

	private static BigInteger[] CalculateRange(BigInteger mid, BigInteger off, BigInteger div) {
		BigInteger i1 = mid.Subtract(off).Divide(div);
		BigInteger i2 = mid.Add(off).Divide(div);
		return Order(i1, i2);
	}

	private static List<object> EnumToList(Enumeration<object> en) {
		List<object> rv = new ArrayList<object>();
		while (en.HasMoreElements()) {
			rv.Add(en.NextElement());
		}
		return rv;
	}

	private static BigInteger[] ExtEuclidBezout(BigInteger[] ab) {
		bool swap = ab[0].CompareTo(ab[1]) < 0;
		if (swap) {
			Swap(ab);
		}
		BigInteger r0 = ab[0];
		BigInteger r1 = ab[1];
		BigInteger s0 = IECConstants.ONE;
		BigInteger s1 = IECConstants.ZERO;
		BigInteger t0 = IECConstants.ZERO;
		BigInteger t1 = IECConstants.ONE;
		while (r1.CompareTo(IECConstants.ONE) > 0) {
			BigInteger[] qr = r0.DivideAndRemainder(r1);
			BigInteger q = qr[0];
			BigInteger r2 = qr[1];
			BigInteger s2 = s0.Subtract(q.Multiply(s1));
			BigInteger t2 = t0.Subtract(q.Multiply(t1));
			r0 = r1;
			r1 = r2;
			s0 = s1;
			s1 = s2;
			t0 = t1;
			t1 = t2;
		}
		if (r1.Signum() <= 0) {
			/*
			 * NOTE: This case occurred while testing on curves over tiny fields; probably due to a 0 input.
			 */
			return null;
		}
		BigInteger[] st = new BigInteger[] { s1, t1 };
		if (swap) {
			Swap(st);
		}
		return st;
	}

	private static BigInteger[] ExtEuclidGLV(BigInteger n, BigInteger lambda) {
		BigInteger r0 = n;
		BigInteger r1 = lambda;
		// BigInteger s0 = ECConstants.ONE, s1 = ECConstants.ZERO;
		BigInteger t0 = IECConstants.ZERO;
		BigInteger t1 = IECConstants.ONE;
		for (; ; ) {
			BigInteger[] qr = r0.DivideAndRemainder(r1);
			BigInteger q = qr[0];
			BigInteger r2 = qr[1];
			// BigInteger s2 = s0.subtract(q.multiply(s1));
			BigInteger t2 = t0.Subtract(q.Multiply(t1));
			if (IsLessThanSqrt(r1, n)) {
				return new BigInteger[] { r0, t0, r1, t1, r2, t2 };
			}
			r0 = r1;
			r1 = r2;
			// s0 = s1;
			// s1 = s2;
			t0 = t1;
			t1 = t2;
		}
	}

	private static BigInteger[] ChooseShortest(BigInteger[] u, BigInteger[] v) {
		return IsShorter(u, v) ? u : v;
	}

	private static BigInteger[] Intersect(BigInteger[] ab, BigInteger[] cd) {
		BigInteger min = ab[0].Max(cd[0]);
		BigInteger max = ab[1].Min(cd[1]);
		if (min.CompareTo(max) > 0) {
			return null;
		}
		return new BigInteger[] { min, max };
	}

	private static bool IsLessThanSqrt(BigInteger a, BigInteger b) {
		a = a.Abs();
		b = b.Abs();
		int target = b.BitLength();
		int maxBits = a.BitLength() * 2;
		int minBits = maxBits - 1;
		return minBits <= target && (maxBits < target || a.Multiply(a).CompareTo(b) < 0);
	}

	private static bool IsShorter(BigInteger[] u, BigInteger[] v) {
		BigInteger u1 = u[0].Abs();
		BigInteger u2 = u[1].Abs();
		BigInteger v1 = v[0].Abs();
		BigInteger v2 = v[1].Abs();
		// TODO Check whether "shorter" just means by rectangle norm:
		// return u1.max(u2).compareTo(v1.max(v2)) < 0;
		bool c1 = u1.CompareTo(v1) < 0;
		bool c2 = u2.CompareTo(v2) < 0;
		if (c1 == c2) {
			return c1;
		}
		BigInteger du = u1.Multiply(u1).Add(u2.Multiply(u2));
		BigInteger dv = v1.Multiply(v1).Add(v2.Multiply(v2));
		return du.CompareTo(dv) < 0;
	}

	private static bool IsVectorBoundedBySqrt(BigInteger[] v, BigInteger n) {
		BigInteger max = v[0].Abs().Max(v[1].Abs());
		return IsLessThanSqrt(max, n);
	}

	private static BigInteger[] Order(BigInteger a, BigInteger b) {
		if (a.CompareTo(b) <= 0) {
			return new BigInteger[] { a, b };
		}
		return new BigInteger[] { b, a };
	}

	private static BigInteger RoundQuotient(BigInteger x, BigInteger y) {
		bool negative = (x.Signum() != y.Signum());
		x = x.Abs();
		y = y.Abs();
		BigInteger result = x.Add(y.ShiftRight(1)).Divide(y);
		return negative ? result.Negate() : result;
	}

	private static BigInteger[] SolveQuadraticEquation(BigInteger n, BigInteger a, BigInteger b, BigInteger c) {
		BigInteger det = b.Multiply(b).Subtract(a.Multiply(c).ShiftLeft(2)).Mod(n);
		BigInteger root = ModSqrt(det, n);
		if (root == null) {
			throw new System.InvalidOperationException("Solving quadratic equation failed unexpectedly");
		}
		BigInteger invDenom = a.ShiftLeft(1).ModInverse(n);
		BigInteger s1 = root.Subtract(b).Multiply(invDenom).Mod(n);
		BigInteger s2 = root.Negate().Subtract(b).Multiply(invDenom).Mod(n);
		return new BigInteger[] { s1, s2 };
	}

	private static ECFieldElement[] FindNonTrivialOrder3FieldElements(ECCurve c) {
		BigInteger q = c.Field.Characteristic;
		BigInteger e = q.Divide(IECConstants.THREE);
		// Search for a random value that generates a non-trival cube root of 1
		SecureRandom random = new SecureRandom();
		BigInteger b;
		do {
			BigInteger r = BigIntegers.CreateRandomInRange(IECConstants.TWO, q.Subtract(IECConstants.TWO), random);
			b = r.ModPow(e, q);
		} while (b.Equals(IECConstants.ONE));
		ECFieldElement beta = c.FromBigInteger(b);
		return new ECFieldElement[] { beta, beta.Square() };
	}

	private static ECFieldElement[] FindNonTrivialOrder4FieldElements(ECCurve c) {
		ECFieldElement i = c.FromBigInteger(IECConstants.ONE).Negate().Sqrt();
		if (i == null) {
			throw new System.InvalidOperationException("Calculation of non-trivial order-4  field elements failed unexpectedly");
		}
		return new ECFieldElement[] { i, i.Negate() };
	}

	private static BigInteger Isqrt(BigInteger x) {
		BigInteger g0 = x.ShiftRight(x.BitLength() / 2);
		for (; ; ) {
			BigInteger g1 = g0.Add(x.Divide(g0)).ShiftRight(1);
			if (g1.Equals(g0)) {
				return g1;
			}
			g0 = g1;
		}
	}

	private static void Swap(BigInteger[] ab) {
		BigInteger tmp = ab[0];
		ab[0] = ab[1];
		ab[1] = tmp;
	}

	private static BigInteger ModSqrt(BigInteger x, BigInteger p) {
		if (!p.TestBit(0)) {
			throw new System.InvalidOperationException();
		}
		BigInteger pSub1Halved = p.Subtract(IECConstants.ONE).ShiftRight(1);
		BigInteger q = pSub1Halved;
		if (!x.ModPow(q, p).Equals(IECConstants.ONE)) {
			return null;
		}
		while (!q.TestBit(0)) {
			q = q.ShiftRight(1);
			if (!x.ModPow(q, p).Equals(IECConstants.ONE)) {
				return ModSqrtComplex(x, q, p, pSub1Halved);
			}
		}
		q = q.Add(IECConstants.ONE).ShiftRight(1);
		return x.ModPow(q, p);
	}

	private static BigInteger ModSqrtComplex(BigInteger x, BigInteger q, BigInteger p, BigInteger pSub1Halved) {
		BigInteger a = FirstNonResidue(p, pSub1Halved);
		BigInteger t = pSub1Halved;
		BigInteger negPow = t;
		while (!q.TestBit(0)) {
			q = q.ShiftRight(1);
			t = t.ShiftRight(1);
			if (!x.ModPow(q, p).Equals(a.ModPow(t, p))) {
				t = t.Add(negPow);
			}
		}
		q = q.Subtract(IECConstants.ONE).ShiftRight(1);
		t = t.ShiftRight(1);
		BigInteger invX = x.ModInverse(p);
		BigInteger u = invX.ModPow(q, p);
		BigInteger v = a.ModPow(t, p);
		return u.Multiply(v).Mod(p);
	}

	private static BigInteger FirstNonResidue(BigInteger p, BigInteger pSub1Halved) {
		for (int a = 2; a < 1000; ++a) {
			BigInteger A = BigInteger.ValueOf(a);
			if (!A.ModPow(pSub1Halved, p).Equals(IECConstants.ONE)) {
				return A;
			}
		}
		throw new System.InvalidOperationException();
	}
}

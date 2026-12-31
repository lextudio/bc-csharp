namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Isogenies of degree 4 and their chains, and the Montgomery normal form of a curve: port of
/// <c>src/ec/ref/lvlx/isog.c</c> and <c>src/ec/ref/lvlx/normalize.c</c>.
/// </summary>
/// <remarks>
/// The normal form is how v3 names a curve canonically. A point of order 4 of a curve, not above (0, 0), read as a
/// level-2 theta null point (x : z), gives three Montgomery coefficients A1, A2, A3 of curves isomorphic to it; with
/// their negatives they are the six Montgomery coefficients of the isomorphism class, and the normal form takes the
/// largest of the six under <c>Fp2Field.fp2LessThan</c> (the first one on a tie). The public key, the signature's
/// auxiliary curve and the commitment curve that is hashed all come out in this form. For a chain of 2-isogenies
/// this is what <c>EC_EXTRA_TORSION</c> = 2 is for: the kernel generator of an isogeny of degree 2^n has order
/// 2^(n + 2), and its image, of order 4, fixes the normal form of the codomain.
/// </remarks>
internal sealed partial class EcIsogeny {
	private readonly Fp2Field gf;

	private readonly EcArith ec;

	internal EcIsogeny(Fp2Field gf, EcArith ec) {
		this.gf = gf;
		this.ec = ec;
	}

	// ---- normalize.c -------------------------------------------------------------------------------------------
	/// <summary><c>ec_apply_isomorphism</c>: P = (aX + bZ : cX + dZ) for M = [a, b; c, d].</summary>
	internal void ApplyIsomorphism(EcPoint P, EcChangeMatrix M) {
		Fp2 x = new Fp2();
		Fp2 z = new Fp2();
		Fp2 u = new Fp2();
		Fp2 v = new Fp2();
		gf.Fp2Mul(x, P.x, M.a);
		gf.Fp2Mul(z, P.z, M.b);
		gf.Fp2Mul(u, P.x, M.c);
		gf.Fp2Mul(v, P.z, M.d);
		gf.Fp2Add(P.x, x, z);
		gf.Fp2Add(P.z, u, v);
	}

	/// <summary>
	/// <c>ec_compute_montgomery_coefficient</c>: mont = (2(x^4 + z^4) : x^4 - z^4) for th = (x : z).
	/// </summary>
	private void ComputeMontgomeryCoefficient(EcPoint mont, EcPoint th) {
		Fp2 xx = new Fp2();
		Fp2 zz = new Fp2();
		gf.Fp2Sqr(xx, th.x);
		gf.Fp2Sqr(zz, th.z);
		gf.Fp2Sqr(xx, xx);
		gf.Fp2Sqr(zz, zz);
		gf.Fp2Add(mont.x, xx, zz);
		gf.Fp2Sub(mont.z, xx, zz);
		gf.Fp2Add(mont.x, mont.x, mont.x);
	}

	/// <summary>
	/// <c>ec_find_max_coefficient_in_list</c>: max = the largest of list[0..len), returning its first index.
	/// </summary>
	private int FindMaxCoefficientInList(Fp2 max, Fp2[] list, int len) {
		int maxIndex = 0;
		gf.Fp2Copy(max, list[0]);
		for (int i = 1; i < len; i++) {
			int ctl = gf.Fp2LessThan(max, list[i]);
			gf.Fp2Select(max, max, list[i], ctl);
			maxIndex = maxIndex ^ ((maxIndex ^ i) & ctl);
		}
		return maxIndex;
	}

	/// <summary>
	/// <c>ec_theta_to_montgomery</c>: E = the curve of the theta null point th, in normal form, with A24 normalised,
	/// and, when M is not null, the change of x-coordinates from the curve th lies on to E. Returns false when th is
	/// not a valid theta null point (a Montgomery coefficient has a zero denominator).
	/// </summary>
	internal bool ThetaToMontgomery(EcCurve E, EcChangeMatrix M, EcPoint th) {
		EcPoint mont1 = new EcPoint(gf);
		EcPoint mont2 = new EcPoint(gf);
		EcPoint mont3 = new EcPoint(gf);
		EcPoint th2 = new EcPoint(gf);
		EcPoint th3 = new EcPoint(gf);
		Fp2 ma = new Fp2();
		Fp2 mb = new Fp2();
		Fp2 ia = new Fp2();
		Fp2 ib = new Fp2();
		Fp2[] coefs = new Fp2[6];
		for (int i = 0; i < 6; i++) {
			coefs[i] = new Fp2();
		}
		gf.Fp2Neg(ma, th.x);
		gf.Fp2Neg(mb, th.z);
		gf.Fp2MulByI(ia, th.x, 0);
		// -i * x
		gf.Fp2MulByI(ib, th.z, 0);
		// -i * z
		EcCurve.Copy(E, new EcCurve(gf));
		ComputeMontgomeryCoefficient(mont1, th);
		// a2, b2 = a + b, a - b
		gf.Fp2Add(th2.x, th.x, th.z);
		gf.Fp2Sub(th2.z, th.x, th.z);
		ComputeMontgomeryCoefficient(mont2, th2);
		// a3, b3 = ia + b, a + ib
		gf.Fp2Add(th3.x, ia, th.z);
		gf.Fp2Add(th3.z, th.x, ib);
		ComputeMontgomeryCoefficient(mont3, th3);
		gf.Fp2Copy(coefs[0], mont1.z);
		gf.Fp2Copy(coefs[1], mont2.z);
		gf.Fp2Copy(coefs[2], mont3.z);
		gf.Fp2BatchedInv(coefs, 3);
		// If one of the three denominators is 0, the batched inversion returns only zeros: th was not valid
		if (gf.Fp2IsZero(coefs[0]) != 0) {
			return false;
		}
		gf.Fp2Mul(coefs[0], mont1.x, coefs[0]);
		// A1
		gf.Fp2Mul(coefs[1], mont2.x, coefs[1]);
		// A2
		gf.Fp2Mul(coefs[2], mont3.x, coefs[2]);
		// A3
		gf.Fp2Neg(coefs[3], coefs[0]);
		// A1'
		gf.Fp2Neg(coefs[4], coefs[1]);
		// A2'
		gf.Fp2Neg(coefs[5], coefs[2]);
		// A3'
		int max = FindMaxCoefficientInList(E.A, coefs, 6);
		ec.NormalizeCurveAndA24(E);
		// max =
		// 0:  M   = [ b,  a;  b, -a]
		// 1:  M2  = [-a,  b;  b, -a]
		// 2:  M3  = [ia, ib: -b,  a]
		// 3:  M'  = [ b,  a; -b,  a]
		// 4:  M2' = [-a,  b; -b,  a]
		// 5:  M3' = [ia, ib:  b, -a]
		if (M != null) {
			gf.Fp2Select(M.a, th.z, ma, Eq(max, 1) | Eq(max, 4));
			gf.Fp2Select(M.a, M.a, ia, Eq(max, 2) | Eq(max, 5));
			gf.Fp2Select(M.b, th.x, th.z, Eq(max, 1) | Eq(max, 4));
			gf.Fp2Select(M.b, M.b, ib, Eq(max, 2) | Eq(max, 5));
			gf.Fp2Select(M.c, th.z, mb, Eq(max, 2) | Eq(max, 3) | Eq(max, 4));
			gf.Fp2Select(M.d, th.x, ma, Eq(max, 0) | Eq(max, 1) | Eq(max, 5));
		}
		return true;
	}

	/// <summary>
	/// <c>ec_normalize_montgomery</c>: replaces E by the isomorphic curve in normal form, taking fourTorsion, a point
	/// of order 4 of E not above (0, 0), as the theta null point, and maps B, when not null, to it. Returns false if
	/// fourTorsion is not valid.
	/// </summary>
	internal bool NormalizeMontgomery(EcCurve E, EcPoint fourTorsion, EcBasis B) {
		EcChangeMatrix M = new EcChangeMatrix();
		if (!ThetaToMontgomery(E, M, fourTorsion)) {
			return false;
		}
		if (B != null) {
			ApplyIsomorphism(B.P, M);
			ApplyIsomorphism(B.Q, M);
			ApplyIsomorphism(B.PmQ, M);
		}
		return true;
	}

	// ---- isog.c ------------------------------------------------------------------------------------------------
	/// <summary>
	/// <c>iso_xisog_4</c>: the isogeny of degree 4 with kernel generated by P, [2]P != (0, 0). Sets B to the codomain
	/// as A24 = (A + 2C : 4C) and K[0..2] to the constants <c>xeval4</c> needs.
	/// </summary>
	internal void Xisog4(Fp2[] K, EcPoint B, EcPoint P) {
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		Fp2 t3 = new Fp2();
		Fp2 t4 = new Fp2();
		Fp2 px = new Fp2(P.x.re, P.x.im);
		Fp2 pz = new Fp2(P.z.re, P.z.im);
		// C takes P by value
		gf.Fp2Sqr(t1, px);
		gf.Fp2Sqr(t2, pz);
		gf.Fp2Add(t3, t2, t1);
		gf.Fp2Sub(t4, t2, t1);
		gf.Fp2Mul(B.x, t3, t4);
		gf.Fp2Sqr(B.z, t2);
		// Constants for xeval_4
		gf.Fp2Add(K[2], px, pz);
		gf.Fp2Sub(K[1], px, pz);
		gf.Fp2Add(t2, t2, t2);
		gf.Fp2Add(K[0], t2, t2);
	}

	/// <summary>
	/// <c>iso_xeval_4</c>: R[i] = the image of Q[i] under the isogeny of <c>xisog4</c>, for i below lenQ.
	/// </summary>
	internal void Xeval4(EcPoint[] R, EcPoint[] Q, int lenQ, Fp2[] K) {
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		for (int i = 0; i < lenQ; i++) {
			gf.Fp2Add(t0, Q[i].x, Q[i].z);
			gf.Fp2Sub(t1, Q[i].x, Q[i].z);
			gf.Fp2Mul(R[i].x, t0, K[1]);
			gf.Fp2Mul(R[i].z, t1, K[2]);
			gf.Fp2Mul(t0, t0, t1);
			gf.Fp2Mul(t0, t0, K[0]);
			gf.Fp2Add(t1, R[i].x, R[i].z);
			gf.Fp2Sub(R[i].z, R[i].x, R[i].z);
			gf.Fp2Sqr(t1, t1);
			gf.Fp2Sqr(R[i].z, R[i].z);
			gf.Fp2Add(R[i].x, t0, t1);
			gf.Fp2Sub(t0, t0, R[i].z);
			gf.Fp2Mul(R[i].x, R[i].x, t1);
			gf.Fp2Mul(R[i].z, R[i].z, t0);
		}
	}

	/// <summary>
	/// <c>iso_isogeny_2chain</c>: image = the codomain, in normal form, of the isogeny of degree 2^(length - 2) from
	/// <c>domain</c> with kernel generated by [4]<c>kernel</c>, for <c>kernel</c> of order 2^length; length must
	/// be even and at least 2. The isogeny is computed as length/2 - 1 isogenies of degree 4 by the usual strategy of
	/// saving split points; the image of <c>kernel</c>, of order 4, then fixes the normal form. Returns false if
	/// the kernel is above (0, 0) or is not of the right order, as far as C checks it: for length &gt; 2,
	/// [2^(length - 2)]kernel must have order 4 and [2^(length - 1)]kernel must not be (0, 0). The domain is not
	/// modified.
	/// </summary>
	internal bool Isogeny2Chain(EcCurve image, EcCurve domain, EcPoint kernel, int length) {
		EcCurve.Copy(image, domain);
		return Isogeny2ChainWithStrategy(image, kernel, length);
	}

	private bool Isogeny2ChainWithStrategy(EcCurve curve, EcPoint kernel, int isogLen) {
		ec.CurveNormalizeA24(curve);
		EcPoint A24 = EcPoint.CopyOf(curve.A24);
		int space = 1;
		for (int i = 1; i < isogLen; i *= 2) {
			++space;
		}
		// Stack of remaining kernel points and their associated orders
		EcPoint[] splits = new EcPoint[space];
		int[] todo = new int[space];
		for (int i = 0; i < space; i++) {
			splits[i] = new EcPoint(gf);
		}
		EcPoint.Copy(splits[0], kernel);
		todo[0] = isogLen;
		int current = 0;
		// Pointer to current top of stack
		// Chain of 4-isogenies
		Fp2[] kps4 = new Fp2[] { new Fp2(), new Fp2(), new Fp2() };
		for (int j = 0; j < isogLen / 2 - 1; ++j) {
			// Get the next point of order 4
			while (todo[current] != 2) {
				// A new split will be added
				++current;
				// We set the seed of the new split to be computed and saved
				EcPoint.Copy(splits[current], splits[current - 1]);
				// if we copied from the very first element, then we perform one additional doubling
				int numDbls = todo[current - 1] / 4 * 2 + todo[current - 1] % 2;
				todo[current] = todo[current - 1] - numDbls;
				while (numDbls-- > 0) {
					ec.XDBL_A24(splits[current], splits[current], A24, false);
				}
			}
			if (j == 0) {
				if (!ec.IsFourTorsion(splits[current], curve)) {
					return false;
				}
				EcPoint T = new EcPoint(gf);
				ec.XDBL_A24(T, splits[current], A24, false);
				if (gf.Fp2IsZero(T.x) != 0) {
					return false;
					// kernel above a canonical 4 torsion point: special isogenies not allowed
				}
			}
			// Evaluate 4-isogeny
			Xisog4(kps4, A24, splits[current]);
			Xeval4(splits, splits, current, kps4);
			for (int i = 0; i < current; ++i) {
				todo[i] -= 2;
			}
			--current;
		}
		return NormalizeMontgomery(curve, splits[current], null);
	}

	/// <summary>
	/// 0xFFFFFFFF when a == b, else 0, without branching (the index of the normal form depends on the curve).
	/// </summary>
	private static int Eq(int a, int b) {
		int d = a ^ b;
		return ((d | -d) >> 31) ^ -1;
	}
}

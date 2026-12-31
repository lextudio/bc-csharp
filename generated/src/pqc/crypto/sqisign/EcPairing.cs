namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// Discrete logarithms in the 2^e-torsion by Tate pairings computed with cubical (biextension) arithmetic: port of
/// <c>src/ec/ref/lvlx/biextension.c</c>.
/// </summary>
/// <remarks>
/// <para>
/// Only <c>pairing_dlog_2_tate</c> is ported: it is the one function of the file the protocol calls (to compute the
/// change-of-basis matrices of key generation and signing). <c>pairing_reduced_tate</c> has no caller outside the C
/// tests. The differences P - R, P - S, R - Q and S - Q that the pairings need are computed x-only, before the
/// normalisation that batches all twelve inversions into one.
/// </para>
/// <para>
/// As C notes, the cubical addition is off by a factor 4 from the true cubical arithmetic, which the final
/// exponentiation of a Tate pairing over GF(p^2) removes.
/// </para>
/// <para>
/// Key generation computes the private key's change-of-basis matrix here from the secret torsion basis, so the methods
/// zero the points, field elements and digits they allocate before they return.
/// </para>
/// </remarks>
internal sealed partial class EcPairing {
	private readonly SQIsignEngine engine;

	private readonly Fp2Field gf;

	private readonly EcArith ec;

	private readonly BigInteger pCofactorFor2f;

	internal EcPairing(SQIsignEngine engine, EcArith ec) {
		this.engine = engine;
		this.gf = engine.gf;
		this.ec = ec;
		this.pCofactorFor2f = BigInteger.ValueOf(engine.pCofactorFor2f);
	}

	/// <summary>pairing_dlog_params_t, for two bases (P, Q) of E[2^f] and (R, S) of E[2^e].</summary>
	internal sealed partial class DlogParams {
		internal int e;

		internal readonly EcBasis PQ;

		internal readonly EcBasis RS;

		internal readonly EcPoint PmR;

		internal readonly EcPoint PmS;

		internal readonly EcPoint RmQ;

		internal readonly EcPoint SmQ;

		internal readonly Fp2 ixP = new Fp2();

		internal readonly Fp2 ixQ = new Fp2();

		internal readonly EcPoint A24;

		internal DlogParams(Fp2Field gf) {
			this.PQ = new EcBasis(gf);
			this.RS = new EcBasis(gf);
			this.PmR = new EcPoint(gf);
			this.PmS = new EcPoint(gf);
			this.RmQ = new EcPoint(gf);
			this.SmQ = new EcPoint(gf);
			this.A24 = new EcPoint(gf);
		}

		/// <summary>Zeroes the bases, the difference points, the inverses and A24.</summary>
		internal void Clear() {
			PQ.Clear();
			RS.Clear();
			PmR.Clear();
			PmS.Clear();
			RmQ.Clear();
			SmQ.Clear();
			ixP.Clear();
			ixQ.Clear();
			A24.Clear();
		}
	}

	/// <summary>cubicalADD: like xADD with the difference given as (1 : ixPQ).</summary>
	private void CubicalADD(EcPoint R, EcPoint P, EcPoint Q, Fp2 ixPQ) {
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		Fp2 t3 = new Fp2();
		gf.Fp2Add(t0, P.x, P.z);
		gf.Fp2Sub(t1, P.x, P.z);
		gf.Fp2Add(t2, Q.x, Q.z);
		gf.Fp2Sub(t3, Q.x, Q.z);
		gf.Fp2Mul(t0, t0, t3);
		gf.Fp2Mul(t1, t1, t2);
		gf.Fp2Add(t2, t0, t1);
		gf.Fp2Sub(t3, t0, t1);
		gf.Fp2Sqr(R.z, t3);
		gf.Fp2Sqr(t2, t2);
		gf.Fp2Mul(R.x, ixPQ, t2);
		t0.Clear();
		t1.Clear();
		t2.Clear();
		t3.Clear();
	}

	/// <summary>
	/// cubicalDBLADD: given cubical representatives of P, Q and x(P - Q) = (1 : ixPQ), PpQ = P + Q and QQ = [2]Q.
	/// </summary>
	private void CubicalDBLADD(EcPoint PpQ, EcPoint QQ, EcPoint P, EcPoint Q, Fp2 ixPQ, EcPoint A24) {
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		Fp2 t3 = new Fp2();
		gf.Fp2Add(t0, P.x, P.z);
		gf.Fp2Sub(t1, P.x, P.z);
		gf.Fp2Add(PpQ.x, Q.x, Q.z);
		gf.Fp2Sub(t3, Q.x, Q.z);
		gf.Fp2Sqr(t2, PpQ.x);
		gf.Fp2Sqr(QQ.z, t3);
		gf.Fp2Mul(t0, t0, t3);
		gf.Fp2Mul(t1, t1, PpQ.x);
		gf.Fp2Add(PpQ.x, t0, t1);
		gf.Fp2Sub(t3, t0, t1);
		gf.Fp2Sqr(PpQ.z, t3);
		gf.Fp2Sqr(PpQ.x, PpQ.x);
		gf.Fp2Mul(PpQ.x, ixPQ, PpQ.x);
		gf.Fp2Sub(t3, t2, QQ.z);
		gf.Fp2Mul(QQ.x, t2, QQ.z);
		gf.Fp2Mul(t0, t3, A24.x);
		gf.Fp2Add(t0, t0, QQ.z);
		gf.Fp2Mul(QQ.z, t0, t3);
		t0.Clear();
		t1.Clear();
		t2.Clear();
		t3.Clear();
	}

	/// <summary>
	/// point_ratio: the monodromy ratio as the point (nQ.x * P.x : PnQ.x), (1 : 0) standing for the zero of E.
	/// </summary>
	private void PointRatio(EcPoint R, EcPoint PnQ, EcPoint nQ, EcPoint P) {
		gf.Fp2Mul(R.x, nQ.x, P.x);
		gf.Fp2Copy(R.z, PnQ.x);
	}

	/// <summary>
	/// translate: the cubical translation of P by the 2-torsion point T: (X : Z) when T = (A : 0), (Z : X) when
	/// T = (0 : B), (AX - BZ : BX - AZ) otherwise. P and T may be the same point.
	/// </summary>
	private void Translate(EcPoint P, EcPoint T) {
		Fp2 pxNew = new Fp2();
		Fp2 pzNew = new Fp2();
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		// PX_new = AX - BZ
		gf.Fp2Mul(t0, T.x, P.x);
		gf.Fp2Mul(t1, T.z, P.z);
		gf.Fp2Sub(pxNew, t0, t1);
		// PZ_new = BX - AZ
		gf.Fp2Mul(t0, T.z, P.x);
		gf.Fp2Mul(t1, T.x, P.z);
		gf.Fp2Sub(pzNew, t0, t1);
		// When we have A zero we should return (Z : X)
		int taIsZero = gf.Fp2IsZero(T.x);
		gf.Fp2Select(pxNew, pxNew, P.z, taIsZero);
		gf.Fp2Select(pzNew, pzNew, P.x, taIsZero);
		// When we have B zero we should return (X : Z)
		int tbIsZero = gf.Fp2IsZero(T.z);
		gf.Fp2Select(pxNew, pxNew, P.x, tbIsZero);
		gf.Fp2Select(pzNew, pzNew, P.z, tbIsZero);
		gf.Fp2Copy(P.x, pxNew);
		gf.Fp2Copy(P.z, pzNew);
		pxNew.Clear();
		pzNew.Clear();
		t0.Clear();
		t1.Clear();
	}

	/// <summary>clear_cofac: r = a^((p + 1) / 2^f).</summary>
	private void ClearCofac(Fp2 r, Fp2 a) {
		gf.Fp2PowVartime(r, a, pCofactorFor2f);
	}

	/// <summary>
	/// fp2_dlog_2e_rec: the recursive discrete logarithm in a group of order 2^len, splitting len into a right half
	/// len/2 (rounded down) solved first and a left half. C returns a = dlp1 + 2^right dlp2 with dlp1 &lt; 2^right, so
	/// each digit of a has a place fixed by the recursion alone: the digit found at depth len == 1 is bit
	/// <c>offset</c> of the result, and this sets it there in <c>a</c>, as C does without branching on its value.
	/// Only the validity bit is branched on; it fails only on invalid input.
	/// </summary>
	private bool Fp2Dlog2eRec(int[] a, int offset, int len, Fp2[] powsF, Fp2[] powsG, int stacklen) {
		if (len == 0) {
			return true;
		}
		else if (len == 1) {
			int fIsOne = gf.Fp2IsOne(powsF[stacklen - 1]);
			int fEqualsG = gf.Fp2IsEqual(powsF[stacklen - 1], powsG[stacklen - 1]);
			a[offset >>> 5] |= ((fIsOne + 1) & 1) << (offset & 31);
			// bit = 1 iff f != 1
			Fp2 fg = new Fp2();
			for (int i = 0; i < stacklen - 1; ++i) {
				gf.Fp2Mul(fg, powsF[i], powsG[i]);
				// always computed
				gf.Fp2Select(powsF[i], powsF[i], fg, ~fIsOne);
				// f = bit ? f*g : f
				gf.Fp2Sqr(powsG[i], powsG[i]);
				// g = g^2
			}
			fg.Clear();
			return (fIsOne | fEqualsG) != 0;
		}
		else {
			int right = len / 2;
			int left = len - right;
			gf.Fp2Copy(powsF[stacklen], powsF[stacklen - 1]);
			gf.Fp2Copy(powsG[stacklen], powsG[stacklen - 1]);
			for (int i = 0; i < left; i++) {
				gf.Fp2Sqr(powsF[stacklen], powsF[stacklen]);
				gf.Fp2Sqr(powsG[stacklen], powsG[stacklen]);
			}
			// a = dlp1 + 2^right * dlp2
			return Fp2Dlog2eRec(a, offset, right, powsF, powsG, stacklen + 1) && Fp2Dlog2eRec(a, offset + right, left, powsF, powsG, stacklen);
		}
	}

	/// <summary>
	/// fp2_dlog_2e: the scalar s with f = g^s, given f and 1/g in a group of order 2^e. When f is not a power of g it
	/// returns 0 for e &gt; 1, and for e = 1 the digit the single step finds, as C does. The digits are converted to a
	/// BigInteger at the end, as C's callers convert the digit array to an integer.
	/// </summary>
	internal BigInteger Fp2Dlog2e(Fp2 f, Fp2 gInverse, int e) {
		int log = 0;
		for (int len = e; len > 1; len >>= 1) {
			log++;
		}
		log += 1;
		Fp2[] powsF = new Fp2[log];
		Fp2[] powsG = new Fp2[log];
		for (int i = 0; i < log; i++) {
			powsF[i] = new Fp2();
			powsG[i] = new Fp2();
		}
		gf.Fp2Copy(powsF[0], f);
		gf.Fp2Copy(powsG[0], gInverse);
		int[] scal = new int[(e + 31) >>> 5];
		BigInteger s;
		if (!Fp2Dlog2eRec(scal, 0, e, powsF, powsG, 1) && e > 1) {
			s = BigIntegers.Zero;
		}
		else {
			byte[] be = new byte[4 * scal.Length];
			for (int i = 0; i < scal.Length; i++) {
				Pack.IntToBigEndian(scal[scal.Length - 1 - i], be, 4 * i);
			}
			s = new BigInteger(1, be);
			Arrays.Fill(be, unchecked((byte)(0)));
		}
		for (int i = 0; i < log; i++) {
			powsF[i].Clear();
			powsG[i].Clear();
		}
		Arrays.Fill(scal, 0);
		return s;
	}

	/// <summary>
	/// cubical_normalization_dlog: normalises x(P), x(Q), x(R), x(S), x(P - Q) and the four difference points to
	/// Z = 1, stores PZ/PX and QZ/QX, and normalises the curve to (A/C : 1), all with one batched inversion.
	/// </summary>
	private void CubicalNormalizationDlog(EcPairing.DlogParams d, EcCurve curve) {
		EcBasis PQ = d.PQ;
		EcBasis RS = d.RS;
		Fp2[] t = new Fp2[12];
		for (int i = 0; i < 12; i++) {
			t[i] = new Fp2();
		}
		gf.Fp2Copy(t[0], curve.C);
		gf.Fp2Copy(t[1], PQ.P.x);
		gf.Fp2Copy(t[2], PQ.Q.x);
		gf.Fp2Copy(t[3], PQ.P.z);
		gf.Fp2Copy(t[4], PQ.Q.z);
		gf.Fp2Copy(t[5], RS.P.z);
		gf.Fp2Copy(t[6], RS.Q.z);
		gf.Fp2Copy(t[7], PQ.PmQ.z);
		gf.Fp2Copy(t[8], d.PmR.z);
		gf.Fp2Copy(t[9], d.PmS.z);
		gf.Fp2Copy(t[10], d.RmQ.z);
		gf.Fp2Copy(t[11], d.SmQ.z);
		gf.Fp2BatchedInv(t, 12);
		gf.Fp2Mul(curve.A, curve.A, t[0]);
		gf.Fp2SetOne(curve.C);
		gf.Fp2Mul(d.ixP, PQ.P.z, t[1]);
		gf.Fp2Mul(d.ixQ, PQ.Q.z, t[2]);
		NormalizeX(PQ.P, t[3]);
		NormalizeX(PQ.Q, t[4]);
		NormalizeX(RS.P, t[5]);
		NormalizeX(RS.Q, t[6]);
		NormalizeX(PQ.PmQ, t[7]);
		NormalizeX(d.PmR, t[8]);
		NormalizeX(d.PmS, t[9]);
		NormalizeX(d.RmQ, t[10]);
		NormalizeX(d.SmQ, t[11]);
		for (int i = 0; i < 12; i++) {
			t[i].Clear();
		}
	}

	private void NormalizeX(EcPoint P, Fp2 inverseZ) {
		gf.Fp2Mul(P.x, P.x, inverseZ);
		gf.Fp2SetOne(P.z);
	}

	/// <summary>
	/// compute_kappa: the coefficients of k11 X^2 - k01 XZ + k00 Z^2, whose roots are x(P + Q) and x(P - Q).
	/// </summary>
	private void ComputeKappa(Fp2 k00, Fp2 k01, Fp2 k11, EcPoint P, EcPoint Q, EcCurve E) {
		Fp2 xP1xP2 = new Fp2();
		Fp2 xP1zP2 = new Fp2();
		Fp2 zP1xP2 = new Fp2();
		Fp2 zP1zP2 = new Fp2();
		gf.Fp2Mul(xP1xP2, P.x, Q.x);
		gf.Fp2Mul(xP1zP2, P.x, Q.z);
		gf.Fp2Mul(zP1xP2, P.z, Q.x);
		gf.Fp2Mul(zP1zP2, P.z, Q.z);
		gf.Fp2Sub(k00, xP1xP2, zP1zP2);
		gf.Fp2Sqr(k00, k00);
		// k00=(XP1*XP2-ZP1*ZP2)**2
		gf.Fp2Sub(k11, xP1zP2, zP1xP2);
		gf.Fp2Sqr(k11, k11);
		// k11=(XP1*ZP2-XP2*ZP1)**2
		gf.Fp2Mul(k01, xP1xP2, zP1zP2);
		gf.Fp2Mul(k01, k01, E.A);
		gf.Fp2Add(k01, k01, k01);
		gf.Fp2Add(xP1xP2, xP1xP2, zP1zP2);
		gf.Fp2Add(xP1zP2, xP1zP2, zP1xP2);
		gf.Fp2Mul(xP1xP2, xP1xP2, xP1zP2);
		gf.Fp2Mul(xP1xP2, xP1xP2, E.C);
		gf.Fp2Add(k01, k01, xP1xP2);
		gf.Fp2Add(k01, k01, k01);
		// k01=2*((XP1*XP2+ZP1*ZP2)*(XP1*ZP2+XP2*ZP1)*C+2*A*XP1*XP2*ZP1*ZP2)
		xP1xP2.Clear();
		xP1zP2.Clear();
		zP1xP2.Clear();
		zP1zP2.Clear();
	}

	/// <summary>
	/// shared_difference_point: x(P1 - P2) as the root shared by the quadratics of (P1, P2) and (P1 + Q, P2 + Q),
	/// given x(P1 + Q) = P1Q and x(P2 + Q) = P2Q.
	/// </summary>
	private void SharedDifferencePoint(EcPoint P1mP2, EcPoint P1, EcPoint P2, EcPoint P1Q, EcPoint P2Q, EcCurve curve) {
		Fp2 k00 = new Fp2();
		Fp2 k01 = new Fp2();
		Fp2 k11 = new Fp2();
		Fp2 k00b = new Fp2();
		Fp2 k01b = new Fp2();
		Fp2 k11b = new Fp2();
		ComputeKappa(k00, k01, k11, P1, P2, curve);
		ComputeKappa(k00b, k01b, k11b, P1Q, P2Q, curve);
		// XP1mP2 = k01b*k00 - k01*k00b, ZP1mP2 = (k11b*k00 - k11*k00b)*C
		Fp2 t = new Fp2();
		gf.Fp2Mul(t, k01, k00b);
		gf.Fp2Mul(P1mP2.x, k01b, k00);
		gf.Fp2Sub(P1mP2.x, P1mP2.x, t);
		gf.Fp2Mul(t, k11, k00b);
		gf.Fp2Mul(P1mP2.z, k11b, k00);
		gf.Fp2Sub(P1mP2.z, P1mP2.z, t);
		gf.Fp2Mul(P1mP2.z, P1mP2.z, curve.C);
		k00.Clear();
		k01.Clear();
		k11.Clear();
		k00b.Clear();
		k01b.Clear();
		k11b.Clear();
		t.Clear();
	}

	/// <summary>
	/// compute_shared_difference_points: x(P - R), x(P - S), x(R - Q), x(S - Q) for the bases (P, Q) and (R, S).
	/// </summary>
	private void ComputeSharedDifferencePoints(EcPairing.DlogParams d, EcCurve curve) {
		Fp2 k00 = new Fp2();
		Fp2 k01 = new Fp2();
		Fp2 k11 = new Fp2();
		ComputeKappa(k00, k01, k11, d.PQ.P, d.RS.P, curve);
		// (X:Z) is solution of k11 X^2 - k01 XZ + k00 Z^2 = 0, delta = k01^2 - 4 k00 k11
		EcPoint PmR = d.PmR;
		gf.Fp2Mul(PmR.z, k00, k11);
		gf.Fp2Add(PmR.z, PmR.z, PmR.z);
		gf.Fp2Add(PmR.z, PmR.z, PmR.z);
		gf.Fp2Sqr(PmR.x, k01);
		gf.Fp2Sub(PmR.x, PmR.x, PmR.z);
		// k01^2-4k00 k11
		gf.Fp2SqrtVerify(PmR.x);
		gf.Fp2Add(PmR.x, k01, PmR.x);
		// k01+sqrt(k01^2-4k00 k11)
		gf.Fp2Add(PmR.z, k11, k11);
		// 2k11
		// Q-R = (P-R) - (P-Q)
		SharedDifferencePoint(d.RmQ, d.RS.P, d.PQ.Q, PmR, d.PQ.PmQ, curve);
		// S-P = (R-P) - (R-S)
		SharedDifferencePoint(d.PmS, d.PQ.P, d.RS.Q, PmR, d.RS.PmQ, curve);
		// Q-S = (P-S) - (P-Q)
		SharedDifferencePoint(d.SmQ, d.RS.Q, d.PQ.Q, d.PmS, d.PQ.PmQ, curve);
		k00.Clear();
		k01.Clear();
		k11.Clear();
	}

	/// <summary>
	/// tate_dlog_partial: the Tate pairings t(P, Q), t(R, P), t(R, Q), t(S, P), t(S, Q) by cubical ladders, reduced
	/// together, and the four discrete logarithms against t(P, Q).
	/// </summary>
	private BigInteger[] TateDlogPartial(EcPairing.DlogParams d) {
		int eFull = engine.f;
		int eDiff = eFull - d.e;
		EcPoint nP = EcPoint.CopyOf(d.PQ.P);
		EcPoint nR = EcPoint.CopyOf(d.RS.P);
		EcPoint nS = EcPoint.CopyOf(d.RS.Q);
		EcPoint nPQ = EcPoint.CopyOf(d.PQ.PmQ);
		EcPoint PnR = EcPoint.CopyOf(d.PmR);
		EcPoint PnS = EcPoint.CopyOf(d.PmS);
		EcPoint nRQ = EcPoint.CopyOf(d.RmQ);
		EcPoint nSQ = EcPoint.CopyOf(d.SmQ);
		for (int i = 0; i < eFull - 1; i++) {
			CubicalDBLADD(nPQ, nP, nPQ, nP, d.ixQ, d.A24);
		}
		for (int i = 0; i < d.e - 1; i++) {
			CubicalADD(PnR, PnR, nR, d.ixP);
			CubicalDBLADD(nRQ, nR, nRQ, nR, d.ixQ, d.A24);
			CubicalADD(PnS, PnS, nS, d.ixP);
			CubicalDBLADD(nSQ, nS, nSQ, nS, d.ixQ, d.A24);
		}
		Translate(nPQ, nP);
		Translate(PnR, nR);
		Translate(nRQ, nR);
		Translate(PnS, nS);
		Translate(nSQ, nS);
		Translate(nP, nP);
		Translate(nR, nR);
		Translate(nS, nS);
		// computation of the reference Tate pairing
		EcPoint T0 = new EcPoint(gf);
		Fp2[] w1 = new Fp2[5];
		Fp2[] w2 = new Fp2[5];
		for (int i = 0; i < 5; i++) {
			w1[i] = new Fp2();
			w2[i] = new Fp2();
		}
		// t(P, Q)^(2^e_diff) = w0
		PointRatio(T0, nPQ, nP, d.PQ.Q);
		gf.Fp2Copy(w1[0], T0.x);
		gf.Fp2Copy(w2[0], T0.z);
		// t(R,P) = w0^r2
		PointRatio(T0, PnR, nR, d.PQ.P);
		gf.Fp2Copy(w1[1], T0.x);
		gf.Fp2Copy(w2[1], T0.z);
		// t(R,Q) = w0^r1
		PointRatio(T0, nRQ, nR, d.PQ.Q);
		gf.Fp2Copy(w2[2], T0.x);
		gf.Fp2Copy(w1[2], T0.z);
		// t(S,P) = w0^s2
		PointRatio(T0, PnS, nS, d.PQ.P);
		gf.Fp2Copy(w1[3], T0.x);
		gf.Fp2Copy(w2[3], T0.z);
		// t(S,Q) = w0^s1
		PointRatio(T0, nSQ, nS, d.PQ.Q);
		gf.Fp2Copy(w2[4], T0.x);
		gf.Fp2Copy(w1[4], T0.z);
		// batched reduction using projective representation
		Fp2 frob = new Fp2();
		Fp2 tmp = new Fp2();
		for (int i = 0; i < 5; i++) {
			gf.Fp2Copy(tmp, w1[i]);
			// inline frobenius for ^p, multiply by inverse to get ^(p-1)
			gf.Fp2Frob(frob, w1[i]);
			gf.Fp2Mul(w1[i], w2[i], frob);
			// repeat for denom
			gf.Fp2Frob(frob, w2[i]);
			gf.Fp2Mul(w2[i], tmp, frob);
		}
		// batched normalization
		gf.Fp2BatchedInv(w2, 5);
		for (int i = 0; i < 5; i++) {
			gf.Fp2Mul(w1[i], w1[i], w2[i]);
		}
		for (int i = 0; i < 5; i++) {
			ClearCofac(w1[i], w1[i]);
			// removes 2^e_diff
			for (int j = 0; j < eDiff; j++) {
				gf.Fp2Sqr(w1[i], w1[i]);
			}
		}
		BigInteger r2 = Fp2Dlog2e(w1[1], w1[0], d.e);
		BigInteger r1 = Fp2Dlog2e(w1[2], w1[0], d.e);
		BigInteger s2 = Fp2Dlog2e(w1[3], w1[0], d.e);
		BigInteger s1 = Fp2Dlog2e(w1[4], w1[0], d.e);
		nP.Clear();
		nR.Clear();
		nS.Clear();
		nPQ.Clear();
		PnR.Clear();
		PnS.Clear();
		nRQ.Clear();
		nSQ.Clear();
		T0.Clear();
		for (int i = 0; i < 5; i++) {
			w1[i].Clear();
			w2[i].Clear();
		}
		frob.Clear();
		tmp.Clear();
		return new BigInteger[] { r1, r2, s1, s2 };
	}

	/// <summary>
	/// <c>pairing_dlog_2_tate</c>: for a basis PQ of E[2^f] (f = <c>TORSION_EVEN_POWER</c>) and a basis RS of
	/// E[2^e], returns {r1, r2, s1, s2} with R = [r1]P + [r2]Q and S = [s1]P + [s2]Q (as points of order 2^e, the
	/// coefficients mod 2^e). The curve must have C = 1, as at every call in C: the difference points come from
	/// quadratics whose outer coefficients omit the factor C (compute_kappa). As in C this normalises the curve's A24
	/// and then the curve itself to (A/C : 1).
	/// </summary>
	internal BigInteger[] Dlog2Tate(EcBasis PQ, EcBasis RS, EcCurve curve, int e) {
		// precomputing the correct curve data
		ec.CurveNormalizeA24(curve);
		EcPairing.DlogParams d = new EcPairing.DlogParams(gf);
		try {
			d.e = e;
			EcBasis.Copy(d.PQ, PQ);
			EcBasis.Copy(d.RS, RS);
			EcPoint.Copy(d.A24, curve.A24);
			ComputeSharedDifferencePoints(d, curve);
			CubicalNormalizationDlog(d, curve);
			return TateDlogPartial(d);
		}
		finally {
			d.Clear();
		}
	}
}

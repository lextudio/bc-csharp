namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// The gluing isogeny, the first step of a chain of (2, 2)-isogenies, from a product E1 x E2 to an abelian surface in
/// theta coordinates: port of <c>src/hd/ref/lvlx/gluing.c</c>.
/// </summary>
/// <remarks>
/// The kernel points are doubled with x-only ladders that keep ([2^k]P, [2^k - 1]P), the change of theta coordinates
/// comes from the "symmetric elements" of the 4-torsion, and the kernel points of higher order are pushed through the
/// gluing from barycentric coordinates. The later steps depend on the projective representatives this produces, so
/// they follow the C code exactly.
/// </remarks>
internal sealed partial class HdGluing {
	/// <summary>What <c>startChain</c> returns when the gluing fails; <see cref="HdChain"/> then stops.</summary>
	internal const int FAILED = -2;

	private readonly Fp2Field gf;

	private readonly EcArith ec;

	private readonly HdTheta theta;

	internal HdGluing(Fp2Field gf, EcArith ec, HdTheta theta) {
		this.gf = gf;
		this.ec = ec;
		this.theta = theta;
	}

	/// <summary><c>gluing_symmetric_element_t</c>: the entries 00, 01 and 10 of a 2 x 2 matrix.</summary>
	internal sealed partial class SymmetricElement {
		internal readonly Fp2 s00 = new Fp2();

		internal readonly Fp2 s01 = new Fp2();

		internal readonly Fp2 s10 = new Fp2();
	}

	/// <summary>
	/// <c>gluing_symmetric_element_basis_t</c>: three symmetric elements and their common determinant delta.
	/// </summary>
	internal sealed partial class SymmetricElementBasis {
		internal readonly Fp2 delta = new Fp2();

		internal readonly HdGluing.SymmetricElement g1 = new HdGluing.SymmetricElement();

		internal readonly HdGluing.SymmetricElement g2 = new HdGluing.SymmetricElement();

		internal readonly HdGluing.SymmetricElement g3 = new HdGluing.SymmetricElement();
	}

	/// <summary>
	/// <c>verify_two_torsion</c>: whether K1_2 and K2_2 are of order exactly 2 in each component and independent in
	/// each component. Only a malformed signature fails it.
	/// </summary>
	private bool VerifyTwoTorsion(ThetaCouplePoint K1_2, ThetaCouplePoint K2_2, ThetaCoupleCurve E12) {
		// First check if all points in K1_2 or K2_2 are exactly two torsion
		// if they are not then the points did not have order 8 when we started gluing
		if (!ec.IsTwoTorsion(K1_2.P1, E12.E1) || !ec.IsTwoTorsion(K1_2.P2, E12.E2) || !ec.IsTwoTorsion(K2_2.P1, E12.E1) || !ec.IsTwoTorsion(K2_2.P2, E12.E2)) {
			return false;
		}
		// Now ensure that P1, Q1 and P2, Q2 are independent. For points of order two this means that they're not the
		// same
		if (ec.IsEqual(K1_2.P1, K2_2.P1) || ec.IsEqual(K1_2.P2, K2_2.P2)) {
			return false;
		}
		return true;
	}

	/// <summary>
	/// <c>gluing_special_xDBLADD</c>: R = [2]P and S = P + Q for PQ = P - Q = (XPQ : 1) and the normalised A24 =
	/// ((A + 2C) / 4C : 1); only the x-coordinates of PQ and A24 are read.
	/// </summary>
	private void SpecialXDBLADD(EcPoint R, EcPoint S, EcPoint P, EcPoint Q, EcPoint PQ, EcPoint A24) {
		Fp2 t0 = new Fp2();
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		gf.Fp2Add(t0, P.x, P.z);
		gf.Fp2Sub(t1, P.x, P.z);
		gf.Fp2Sqr(R.x, t0);
		gf.Fp2Sub(t2, Q.x, Q.z);
		gf.Fp2Add(S.x, Q.x, Q.z);
		gf.Fp2Mul(t0, t0, t2);
		gf.Fp2Sqr(R.z, t1);
		gf.Fp2Mul(t1, t1, S.x);
		gf.Fp2Sub(t2, R.x, R.z);
		gf.Fp2Mul(R.x, R.x, R.z);
		gf.Fp2Mul(S.x, A24.x, t2);
		gf.Fp2Sub(S.z, t0, t1);
		gf.Fp2Add(R.z, R.z, S.x);
		gf.Fp2Add(S.x, t0, t1);
		gf.Fp2Mul(R.z, R.z, t2);
		gf.Fp2Sqr(S.z, S.z);
		gf.Fp2Sqr(S.x, S.x);
		gf.Fp2Mul(S.z, S.z, PQ.x);
	}

	/// <summary>
	/// <c>batch_ec_normalise_points</c>: (X : Z) -&gt; (X/Z : 1) for pts[0..len) with one inversion. As in C, a point
	/// with Z = 0 makes every point (0 : 1).
	/// </summary>
	private void BatchEcNormalisePoints(EcPoint[] pts, int len) {
		Fp2[] mem = new Fp2[len];
		for (int i = 0; i < len; i++) {
			mem[i] = new Fp2();
			gf.Fp2Copy(mem[i], pts[i].z);
		}
		gf.Fp2BatchedInv(mem, len);
		for (int i = 0; i < len; i++) {
			gf.Fp2Mul(pts[i].x, pts[i].x, mem[i]);
			gf.Fp2SetOne(pts[i].z);
		}
	}

	/// <summary>
	/// <c>gluing_ladder</c>: for P = [2^k]D, Q = [2^k - 1]D and PmQ = D = (X : 1), sets Reven = [2^(k + pow2)]D and
	/// Rodd = [2^(k + pow2) - 1]D, by pow2 doublings each combined with a differential addition. The curve's A24 must
	/// be normalised.
	/// </summary>
	internal void Ladder(EcPoint Reven, EcPoint Rodd, EcPoint P, EcPoint Q, EcPoint PmQ, int pow2, EcCurve curve) {
		EcPoint R0 = new EcPoint(gf);
		EcPoint R1 = new EcPoint(gf);
		// R1 <- P, R0 <- Q
		gf.Fp2Copy(R1.x, P.x);
		gf.Fp2Copy(R1.z, P.z);
		gf.Fp2Copy(R0.x, Q.x);
		gf.Fp2Copy(R0.z, Q.z);
		// Main loop
		for (int i = pow2; i > 0; i--) {
			SpecialXDBLADD(R1, R0, R1, R0, PmQ, curve.A24);
		}
		gf.Fp2Copy(Reven.x, R1.x);
		gf.Fp2Copy(Reven.z, R1.z);
		gf.Fp2Copy(Rodd.x, R0.x);
		gf.Fp2Copy(Rodd.z, R0.z);
	}

	/// <summary>
	/// <c>gluing_double_kernel_couple_points</c>: for in = ([2^k]P, [2^k - 1]P) and diff = P,
	/// out = ([2^(k + pow2)]P, [2^(k + pow2) - 1]P).
	/// </summary>
	private void DoubleKernelCouplePoints(ThetaCouplePoint @out, ThetaCouplePoint @in, EcPoint diff, int pow2, EcCurve E) {
		Ladder(@out.P1, @out.P2, @in.P1, @in.P2, diff, pow2, E);
	}

	/// <summary>
	/// <c>gluing_apply_change_coord</c>: res = M P; the last column is skipped when ptNotZero is false (P.t is known
	/// to be zero). res may alias P.
	/// </summary>
	private void ApplyChangeCoord(ThetaPoint res, Fp2[][] M, ThetaPoint P, bool ptNotZero) {
		Fp2 x1 = new Fp2();
		ThetaPoint temp = new ThetaPoint();
		gf.Fp2Mul(temp.x, P.x, M[0][0]);
		gf.Fp2Mul(x1, P.y, M[0][1]);
		gf.Fp2Add(temp.x, temp.x, x1);
		gf.Fp2Mul(x1, P.z, M[0][2]);
		gf.Fp2Add(temp.x, temp.x, x1);
		gf.Fp2Mul(temp.y, P.x, M[1][0]);
		gf.Fp2Mul(x1, P.y, M[1][1]);
		gf.Fp2Add(temp.y, temp.y, x1);
		gf.Fp2Mul(x1, P.z, M[1][2]);
		gf.Fp2Add(temp.y, temp.y, x1);
		gf.Fp2Mul(temp.z, P.x, M[2][0]);
		gf.Fp2Mul(x1, P.y, M[2][1]);
		gf.Fp2Add(temp.z, temp.z, x1);
		gf.Fp2Mul(x1, P.z, M[2][2]);
		gf.Fp2Add(temp.z, temp.z, x1);
		gf.Fp2Mul(temp.t, P.x, M[3][0]);
		gf.Fp2Mul(x1, P.y, M[3][1]);
		gf.Fp2Add(temp.t, temp.t, x1);
		gf.Fp2Mul(x1, P.z, M[3][2]);
		gf.Fp2Add(temp.t, temp.t, x1);
		if (ptNotZero) {
			gf.Fp2Mul(x1, P.t, M[0][3]);
			gf.Fp2Add(temp.x, temp.x, x1);
			gf.Fp2Mul(x1, P.t, M[1][3]);
			gf.Fp2Add(temp.y, temp.y, x1);
			gf.Fp2Mul(x1, P.t, M[2][3]);
			gf.Fp2Add(temp.z, temp.z, x1);
			gf.Fp2Mul(x1, P.t, M[3][3]);
			gf.Fp2Add(temp.t, temp.t, x1);
		}
		ThetaPoint.Copy(res, temp);
	}

	/// <summary>
	/// <c>gluing_couple_point_to_theta</c>: the theta point of the couple T = ((x1 : z1), (x2 : z2)), the product
	/// theta point (x1 x2 : x1 z2 : z1 x2 : z1 z2) moved by M.
	/// </summary>
	internal void CouplePointToTheta(ThetaPoint @out, Fp2[][] M, ThetaCouplePoint T) {
		ThetaPoint nullPoint = new ThetaPoint();
		// null_point = (a : b : c : d)
		// a = P1.x P2.x, b = P1.x P2.z, c = P1.z P2.x, d = P1.z P2.z
		gf.Fp2Mul(nullPoint.x, T.P1.x, T.P2.x);
		gf.Fp2Mul(nullPoint.y, T.P1.x, T.P2.z);
		gf.Fp2Mul(nullPoint.z, T.P2.x, T.P1.z);
		gf.Fp2Mul(nullPoint.t, T.P1.z, T.P2.z);
		// Apply the basis change
		ApplyChangeCoord(@out, M, nullPoint, true);
	}

	/// <summary><c>ct_eq_mask</c>: all ones if a == b, else 0, by bit arithmetic as in C.</summary>
	private static int CtEqMask(int a, int b) {
		int d = a ^ b;
		return ((d | -d) >>> 31) - 1;
	}

	/// <summary>
	/// <c>compute_symmetric_element</c>: for a basis T1_4, T2_4 of E[4], the symmetric elements above T1_4, T2_4 and
	/// their sum, from which the theta structure induced by them is built.
	/// </summary>
	/// <remarks>
	/// Exactly one of T1_4, T2_4 and T1_4 + T2_4 lies above (0, 0), with x = 1 or x = -1; the case is recorded in pos
	/// (0/1: T1_4 with x = 1/-1, 2/3: T2_4, 4/5: the sum, 255 if none) and selects how the three elements are laid
	/// out. The method returns pos, which C keeps local, so that the tests can check every case is reached.
	/// </remarks>
	internal int ComputeSymmetricElement(HdGluing.SymmetricElementBasis basis, EcPoint T1_4, EcPoint T2_4) {
		Fp2 r1 = new Fp2();
		Fp2 r2 = new Fp2();
		Fp2 s1 = new Fp2();
		Fp2 s2 = new Fp2();
		Fp2 tmp1 = new Fp2();
		Fp2 tmp2 = new Fp2();
		int pos = 255;
		// Test if T1_4 or T2_4 is canonical one
		gf.Fp2Add(r1, T1_4.x, T1_4.z);
		gf.Fp2Sub(s1, T1_4.x, T1_4.z);
		gf.Fp2Add(r2, T2_4.x, T2_4.z);
		gf.Fp2Sub(s2, T2_4.x, T2_4.z);
		pos ^= (pos ^ 0) & gf.Fp2IsZero(s1);
		pos ^= (pos ^ 1) & gf.Fp2IsZero(r1);
		pos ^= (pos ^ 2) & gf.Fp2IsZero(s2);
		pos ^= (pos ^ 3) & gf.Fp2IsZero(r2);
		// Test if T1_4 + T2_4 is canonical point
		gf.Fp2Mul(s2, r1, s2);
		// s2 =  (x1 + z1)(x2 - z2)
		gf.Fp2MulByI(r1, s2, 1);
		// r1 = i(x1 + z1)(x2 - z2)
		gf.Fp2Mul(r2, r2, s1);
		// r2 =  (x1 - z1)(x2 + z2)
		gf.Fp2Add(s1, r1, r2);
		gf.Fp2Sub(s2, r1, r2);
		pos ^= (pos ^ 4) & gf.Fp2IsZero(s1);
		pos ^= (pos ^ 5) & gf.Fp2IsZero(s2);
		gf.Fp2Copy(tmp1, T1_4.x);
		gf.Fp2Copy(tmp2, T1_4.z);
		gf.Fp2Select(tmp1, tmp1, T2_4.x, CtEqMask(pos >>> 1, 0));
		// pos == 0 or 1
		gf.Fp2Select(tmp2, tmp2, T2_4.z, CtEqMask(pos >>> 1, 0));
		gf.Fp2Sqr(s1, tmp1);
		gf.Fp2Sqr(s2, tmp2);
		gf.Fp2Sub(basis.delta, s1, s2);
		// delta = x2^2 - z2^2
		gf.Fp2Add(r1, s1, s2);
		// r1 = x2^2 +z2^2
		gf.Fp2Mul(r2, tmp1, tmp2);
		gf.Fp2Add(r2, r2, r2);
		// r2 = 2x2z2
		// g1 = (-r1,-r2),(r2,r1)
		gf.Fp2Neg(basis.g1.s00, r1);
		gf.Fp2Copy(basis.g1.s01, r2);
		gf.Fp2Neg(basis.g1.s10, r2);
		// g2 = (0,-d),(-d,0)
		gf.Fp2SetZero(basis.g2.s00);
		gf.Fp2Neg(basis.g2.s01, basis.delta);
		// g2 = (0,d),(d,0)
		gf.Fp2Select(basis.g2.s01, basis.g2.s01, basis.delta, -(pos & 1));
		gf.Fp2Copy(basis.g2.s10, basis.g2.s01);
		// g1 = (-r1,-r2), (r2,r1); g2 = (0,-d),(-d,0)
		gf.Fp2Cswap(basis.g1.s00, basis.g2.s00, CtEqMask(pos >>> 1, 0));
		// pos == 0 or 1
		gf.Fp2Cswap(basis.g1.s01, basis.g2.s01, CtEqMask(pos >>> 1, 0));
		gf.Fp2Cswap(basis.g1.s10, basis.g2.s10, CtEqMask(pos >>> 1, 0));
		// g3 = (ir2,ir1),(-ir1,-ir2)
		int flg1 = (CtEqMask(pos, 0) | CtEqMask(pos, 3) | CtEqMask(pos, 4)) & 1;
		// g3 = (-ir2,-ir1),(ir1,ir2)
		int flg2 = (CtEqMask(pos, 1) | CtEqMask(pos, 2) | CtEqMask(pos, 5)) & 1;
		gf.Fp2MulByI(basis.g3.s00, r2, flg1);
		gf.Fp2MulByI(basis.g3.s01, r1, flg2);
		gf.Fp2MulByI(basis.g3.s10, r1, flg1);
		// g2 = (-ir2,-ir1),(ir1,ir2); g3 = (0,-d),(-d,0)
		gf.Fp2Cswap(basis.g2.s00, basis.g3.s00, CtEqMask(pos >>> 1, 2));
		// pos == 4 or 5
		gf.Fp2Cswap(basis.g2.s01, basis.g3.s01, CtEqMask(pos >>> 1, 2));
		gf.Fp2Cswap(basis.g2.s10, basis.g3.s10, CtEqMask(pos >>> 1, 2));
		return pos;
	}

	/// <summary>
	/// <c>gluing_basis_compute</c>: the change of theta coordinates M for the gluing whose kernel lies above the
	/// 4-torsion K1_4, K2_4 of E1 x E2.
	/// </summary>
	internal void BasisCompute(Fp2[][] M, ThetaCouplePoint K1_4, ThetaCouplePoint K2_4) {
		// Compute the four 2x2 matrices for the action by translation on the four points:
		HdGluing.SymmetricElementBasis basis1 = new HdGluing.SymmetricElementBasis();
		HdGluing.SymmetricElementBasis basis2 = new HdGluing.SymmetricElementBasis();
		Fp2 delta12 = new Fp2();
		Fp2 tmp1 = new Fp2();
		ComputeSymmetricElement(basis1, K1_4.P1, K2_4.P1);
		ComputeSymmetricElement(basis2, K1_4.P2, K2_4.P2);
		gf.Fp2Mul(delta12, basis1.delta, basis2.delta);
		// Compute the first row
		gf.Fp2Copy(M[0][0], delta12);
		gf.Fp2Mul(tmp1, basis1.g1.s00, basis2.g1.s00);
		gf.Fp2Add(M[0][0], M[0][0], tmp1);
		gf.Fp2Mul(tmp1, basis1.g2.s00, basis2.g2.s00);
		gf.Fp2Add(M[0][0], M[0][0], tmp1);
		gf.Fp2Mul(tmp1, basis1.g3.s00, basis2.g3.s00);
		gf.Fp2Sub(M[0][0], M[0][0], tmp1);
		gf.Fp2Mul(M[0][1], basis1.g1.s00, basis2.g1.s01);
		gf.Fp2Mul(tmp1, basis1.g2.s00, basis2.g2.s01);
		gf.Fp2Add(M[0][1], M[0][1], tmp1);
		gf.Fp2Mul(tmp1, basis1.g3.s00, basis2.g3.s01);
		gf.Fp2Sub(M[0][1], M[0][1], tmp1);
		gf.Fp2Mul(M[0][2], basis1.g1.s01, basis2.g1.s00);
		gf.Fp2Mul(tmp1, basis1.g2.s01, basis2.g2.s00);
		gf.Fp2Add(M[0][2], M[0][2], tmp1);
		gf.Fp2Mul(tmp1, basis1.g3.s01, basis2.g3.s00);
		gf.Fp2Sub(M[0][2], M[0][2], tmp1);
		gf.Fp2Mul(M[0][3], basis1.g1.s01, basis2.g1.s01);
		gf.Fp2Mul(tmp1, basis1.g2.s01, basis2.g2.s01);
		gf.Fp2Add(M[0][3], M[0][3], tmp1);
		gf.Fp2Mul(tmp1, basis1.g3.s01, basis2.g3.s01);
		gf.Fp2Sub(M[0][3], M[0][3], tmp1);
		// Compute the second row
		gf.Fp2Mul(M[1][0], basis2.g2.s00, M[0][0]);
		gf.Fp2Mul(tmp1, basis2.g2.s10, M[0][1]);
		gf.Fp2Add(M[1][0], M[1][0], tmp1);
		gf.Fp2Mul(M[1][1], basis2.g2.s01, M[0][0]);
		gf.Fp2Mul(tmp1, basis2.g2.s00, M[0][1]);
		gf.Fp2Sub(M[1][1], M[1][1], tmp1);
		gf.Fp2Mul(M[1][2], basis2.g2.s00, M[0][2]);
		gf.Fp2Mul(tmp1, basis2.g2.s10, M[0][3]);
		gf.Fp2Add(M[1][2], M[1][2], tmp1);
		gf.Fp2Mul(M[1][3], basis2.g2.s01, M[0][2]);
		gf.Fp2Mul(tmp1, basis2.g2.s00, M[0][3]);
		gf.Fp2Sub(M[1][3], M[1][3], tmp1);
		// Compute the third row
		gf.Fp2Mul(M[2][0], basis1.g1.s00, M[0][0]);
		gf.Fp2Mul(tmp1, basis1.g1.s10, M[0][2]);
		gf.Fp2Add(M[2][0], M[2][0], tmp1);
		gf.Fp2Mul(M[2][1], basis1.g1.s00, M[0][1]);
		gf.Fp2Mul(tmp1, basis1.g1.s10, M[0][3]);
		gf.Fp2Add(M[2][1], M[2][1], tmp1);
		gf.Fp2Mul(M[2][2], basis1.g1.s01, M[0][0]);
		gf.Fp2Mul(tmp1, basis1.g1.s00, M[0][2]);
		gf.Fp2Sub(M[2][2], M[2][2], tmp1);
		gf.Fp2Mul(M[2][3], basis1.g1.s01, M[0][1]);
		gf.Fp2Mul(tmp1, basis1.g1.s00, M[0][3]);
		gf.Fp2Sub(M[2][3], M[2][3], tmp1);
		// Compute the last row
		gf.Fp2Mul(M[3][0], basis1.g1.s00, M[1][0]);
		gf.Fp2Mul(tmp1, basis1.g1.s10, M[1][2]);
		gf.Fp2Add(M[3][0], M[3][0], tmp1);
		gf.Fp2Mul(M[3][1], basis1.g1.s00, M[1][1]);
		gf.Fp2Mul(tmp1, basis1.g1.s10, M[1][3]);
		gf.Fp2Add(M[3][1], M[3][1], tmp1);
		gf.Fp2Mul(M[3][2], basis1.g1.s01, M[1][0]);
		gf.Fp2Mul(tmp1, basis1.g1.s00, M[1][2]);
		gf.Fp2Sub(M[3][2], M[3][2], tmp1);
		gf.Fp2Mul(M[3][3], basis1.g1.s01, M[1][1]);
		gf.Fp2Mul(tmp1, basis1.g1.s00, M[1][3]);
		gf.Fp2Sub(M[3][3], M[3][3], tmp1);
		// scalar realignment:
		for (int i = 0; i < 4; i++) {
			gf.Fp2Mul(M[0][i], M[0][i], delta12);
			gf.Fp2Mul(M[1][i], M[1][i], basis1.delta);
			gf.Fp2Mul(M[2][i], M[2][i], basis2.delta);
		}
	}

	/// <summary>
	/// <c>gluing_compute</c>: the gluing out : E1 x E2 -&gt; A of kernel [4]&lt;K1_8, K2_8&gt; for couples of points of
	/// order 8. With verify set it first checks that [4]K1_8 and [4]K2_8 are independent points of order 2. Returns
	/// false when a check fails, or when the theta coordinates show the kernel is not one a gluing can have.
	/// </summary>
	internal bool Compute(ThetaGluing @out, ThetaCoupleCurve E12, ThetaCouplePoint K1_8, ThetaCouplePoint K2_8, bool dualCodomain, bool verify) {
		// Given points in E[8] x E[8] we need the four torsion below
		ThetaCouplePoint K1_4 = new ThetaCouplePoint(gf);
		ThetaCouplePoint K2_4 = new ThetaCouplePoint(gf);
		ThetaCouplePoint K1_2 = new ThetaCouplePoint(gf);
		ThetaCouplePoint K2_2 = new ThetaCouplePoint(gf);
		theta.DblCouplePoint(K1_4, K1_8, E12);
		theta.DblCouplePoint(K2_4, K2_8, E12);
		theta.DblCouplePoint(K1_2, K1_4, E12);
		theta.DblCouplePoint(K2_2, K2_4, E12);
		if (verify) {
			if (!VerifyTwoTorsion(K1_2, K2_2, E12)) {
				return false;
			}
		}
		BasisCompute(@out.M, K1_4, K2_4);
		// apply the base change to the kernel
		ThetaPoint TT1 = new ThetaPoint();
		ThetaPoint TT2 = new ThetaPoint();
		CouplePointToTheta(TT1, @out.M, K1_8);
		CouplePointToTheta(TT2, @out.M, K2_8);
		// compute the codomain
		theta.ToSquaredTheta(TT1, TT1);
		theta.ToSquaredTheta(TT2, TT2);
		// If the kernel is well formed then TT1.t and TT2.t are zero
		// if they are not, we exit early as the signature we are validating is probably malformed
		int tCoordsZero = gf.Fp2IsZero(TT1.t) & gf.Fp2IsZero(TT2.t);
		if (tCoordsZero == 0) {
			return false;
		}
		// Test our projective factors are non zero
		int projFactorZero = gf.Fp2IsZero(TT1.x) | gf.Fp2IsZero(TT2.x) | gf.Fp2IsZero(TT1.y) | gf.Fp2IsZero(TT2.z) | gf.Fp2IsZero(TT1.z);
		if (projFactorZero != 0) {
			return false;
			// invalid input
		}
		// Projective factor: Ax
		gf.Fp2Mul(@out.codomain.x, TT1.x, TT2.x);
		gf.Fp2Mul(@out.codomain.y, TT1.y, TT2.x);
		gf.Fp2Mul(@out.codomain.z, TT1.x, TT2.z);
		gf.Fp2SetZero(@out.codomain.t);
		// Projective factor: ABCxz
		gf.Fp2Mul(@out.invDualThetaNull.x, TT1.y, TT2.z);
		gf.Fp2Copy(@out.invDualThetaNull.y, @out.codomain.z);
		gf.Fp2Copy(@out.invDualThetaNull.z, @out.codomain.y);
		gf.Fp2SetZero(@out.invDualThetaNull.t);
		// Compute the two components of phi(K1_8) = (x:x:y:y), so inv is (y:y:x:x).
		gf.Fp2Mul(@out.invImageK1_8.x, TT1.z, @out.invDualThetaNull.z);
		gf.Fp2Mul(@out.invImageK1_8.z, TT1.x, @out.invDualThetaNull.x);
		gf.Fp2Copy(@out.invImageK1_8.y, @out.invImageK1_8.x);
		gf.Fp2Copy(@out.invImageK1_8.t, @out.invImageK1_8.z);
		// Compute the two components of phi(K2_8) = (z:w:z:w), so inv is (w:z:w:z)
		gf.Fp2Mul(@out.invImageK2_8.x, TT2.y, @out.invDualThetaNull.y);
		gf.Fp2Mul(@out.invImageK2_8.y, TT2.x, @out.invDualThetaNull.x);
		gf.Fp2Copy(@out.invImageK2_8.z, @out.invImageK2_8.x);
		gf.Fp2Copy(@out.invImageK2_8.t, @out.invImageK2_8.y);
		// compute the final codomain
		if (!dualCodomain) {
			theta.Hadamard(@out.codomain, @out.codomain);
		}
		return true;
	}

	/// <summary>
	/// <c>gluing_eval_point_bary</c>: the image under phi of the couple (P1, P2) given by the barycentric coordinates
	/// addComp1 of (P1, Q1) and addComp2 of (P2, Q2), where auxPointInv is the inverse of the image of (Q1, Q2).
	/// </summary>
	internal void EvalPointBary(ThetaPoint image, EcBaryCoordinates addComp1, EcBaryCoordinates addComp2, ThetaGluing phi, ThetaPoint auxPointInv, bool dualCodomain) {
		ThetaPoint T1 = new ThetaPoint();
		ThetaPoint T2 = new ThetaPoint();
		// Compute T1 and T2 derived from the cross addition components.
		gf.Fp2Mul(T1.x, addComp1.u, addComp2.u);
		// T1x = u1u2
		gf.Fp2Mul(T2.t, addComp1.v, addComp2.v);
		// T2t = v1v2
		gf.Fp2Add(T1.x, T1.x, T2.t);
		// T1x = u1u2 + v1v2
		gf.Fp2Mul(T1.y, addComp1.u, addComp2.w);
		// T1y = u1w2
		gf.Fp2Mul(T1.z, addComp1.w, addComp2.u);
		// T1z = w1u2
		gf.Fp2Mul(T1.t, addComp1.w, addComp2.w);
		// T1t = w1w2
		gf.Fp2Add(T2.x, addComp1.u, addComp1.v);
		// T2x = (u1+v1)
		gf.Fp2Add(T2.y, addComp2.u, addComp2.v);
		// T2y = (u2+v2)
		gf.Fp2Mul(T2.x, T2.x, T2.y);
		// T2x = (u1+v1)(u2+v2)
		gf.Fp2Sub(T2.x, T2.x, T1.x);
		// T2x = v1u2 + u1v2
		gf.Fp2Mul(T2.y, addComp1.v, addComp2.w);
		// T2y = v1w2
		gf.Fp2Mul(T2.z, addComp1.w, addComp2.v);
		// T2z = w1v2
		gf.Fp2SetZero(T2.t);
		// T2t = 0
		// Apply the basis change and compute their respective square
		// theta(P+Q) = M.T1 - M.T2 and theta(P-Q) = M.T1 + M.T2
		ApplyChangeCoord(T1, phi.M, T1, true);
		ApplyChangeCoord(T2, phi.M, T2, false);
		theta.PointwiseSquare(T1, T1);
		theta.PointwiseSquare(T2, T2);
		// the difference between the two is therefore theta(P+Q)theta(P-Q) whose theta_hadamard transform is then the
		// product of the dual theta_points of phi(P) and phi(Q).
		gf.Fp2Sub(T1.x, T1.x, T2.x);
		gf.Fp2Sub(T1.y, T1.y, T2.y);
		gf.Fp2Sub(T1.z, T1.z, T2.z);
		gf.Fp2Sub(T1.t, T1.t, T2.t);
		theta.Hadamard(T1, T1);
		// Compute (x, y, z, t)
		// As imageK1_8 = (x:x:y:y), its inverse is (y:y:x:x).
		gf.Fp2Mul(image.x, T1.x, auxPointInv.x);
		gf.Fp2Mul(image.y, T1.y, auxPointInv.y);
		gf.Fp2Mul(image.z, T1.z, auxPointInv.z);
		gf.Fp2Mul(image.t, T1.t, auxPointInv.t);
		if (!dualCodomain) {
			theta.Hadamard(image, image);
		}
	}

	/// <summary>
	/// <c>gluing_eval_point_special_case</c>: the image under phi of a couple P with one component zero, where the
	/// zero coordinate of the dual theta null point does not get in the way. Returns false if the image does not have
	/// the zero coordinate it must have.
	/// </summary>
	internal bool EvalPointSpecialCase(ThetaPoint image, ThetaCouplePoint P, ThetaGluing phi, bool dualCodomain) {
		ThetaPoint T = new ThetaPoint();
		// Apply the basis change
		CouplePointToTheta(T, phi.M, P);
		// Apply the to_squared_theta transform
		theta.ToSquaredTheta(T, T);
		// This coordinate should always be 0 in a gluing because D=0. If this is not the case, something went very
		// wrong, so reject
		if (gf.Fp2IsZero(T.t) == 0) {
			return false;
		}
		// Compute (x, y, z, t)
		gf.Fp2Mul(image.x, T.x, phi.invDualThetaNull.x);
		gf.Fp2Mul(image.y, T.y, phi.invDualThetaNull.y);
		gf.Fp2Mul(image.z, T.z, phi.invDualThetaNull.z);
		gf.Fp2SetZero(image.t);
		if (!dualCodomain) {
			theta.Hadamard(image, image);
		}
		return true;
	}

	/// <summary>
	/// <c>gluing_start_chain</c>: computes the gluing firstStep from the kernel ker of order 2^(todo[0] + 2) on E12
	/// (whose A24 must be normalised), the images pts of the couples P12[0..numP) (each with a zero component), and
	/// the images thetaQ1, thetaQ2 of the multiples of the kernel generators the strategy keeps for the later steps,
	/// updating the strategy counts todo. Returns the index of the last kept multiple, -1 if none, or <c>FAILED</c>.
	/// </summary>
	internal int StartChain(ThetaGluing firstStep, ThetaPoint[] thetaQ1, ThetaPoint[] thetaQ2, ThetaPoint[] pts, int[] todo, int space, int numP, ThetaCoupleCurve E12, ThetaCouplePoint[] P12, ThetaKernelCouplePoints ker, int mode) {
		int current = 0;
		// T_11, T_21 are both over E1, T_12, T_22 are over E2
		ThetaCouplePoint[] T11 = ThetaCouplePoint.NewArray(gf, space);
		ThetaCouplePoint[] T12 = ThetaCouplePoint.NewArray(gf, space);
		ThetaCouplePoint[] T21 = ThetaCouplePoint.NewArray(gf, space);
		ThetaCouplePoint[] T22 = ThetaCouplePoint.NewArray(gf, space);
		// normalise points
		{
			EcPoint[] kerPts = new EcPoint[4];
			kerPts[0] = EcPoint.CopyOf(ker.T1.P1);
			kerPts[1] = EcPoint.CopyOf(ker.T1.P2);
			kerPts[2] = EcPoint.CopyOf(ker.T2.P1);
			kerPts[3] = EcPoint.CopyOf(ker.T2.P2);
			BatchEcNormalisePoints(kerPts, 4);
			// init couple point to (P,0); P2 of a new couple point is already (1 : 0)
			EcPoint.Copy(T11[0].P1, kerPts[0]);
			EcPoint.Copy(T12[0].P1, kerPts[1]);
			EcPoint.Copy(T21[0].P1, kerPts[2]);
			EcPoint.Copy(T22[0].P1, kerPts[3]);
		}
		while (todo[current] != 1) {
			++current;
			// the gluing isogeny is quite a bit more expensive than the others, so we adjust the usual splitting rule
			// here a little bit: towards the end of the doubling chain it will be cheaper to recompute the doublings
			// after evaluation than to push the intermediate points.
			int numDbls = todo[current - 1] >= 16 ? todo[current - 1] / 2 : todo[current - 1] - 1;
			DoubleKernelCouplePoints(T11[current], T11[current - 1], T11[0].P1, numDbls, E12.E1);
			DoubleKernelCouplePoints(T12[current], T12[current - 1], T12[0].P1, numDbls, E12.E2);
			DoubleKernelCouplePoints(T21[current], T21[current - 1], T21[0].P1, numDbls, E12.E1);
			DoubleKernelCouplePoints(T22[current], T22[current - 1], T22[0].P1, numDbls, E12.E2);
			todo[current] = todo[current - 1] - numDbls;
		}
		// kernel points for the remaining isogeny steps
		// compute the gluing isogeny
		ThetaCouplePoint K1_8 = new ThetaCouplePoint(gf);
		ThetaCouplePoint K2_8 = new ThetaCouplePoint(gf);
		EcPoint.Copy(K1_8.P1, T11[current].P1);
		EcPoint.Copy(K1_8.P2, T12[current].P1);
		EcPoint.Copy(K2_8.P1, T21[current].P1);
		EcPoint.Copy(K2_8.P2, T22[current].P1);
		if (!Compute(firstStep, E12, K1_8, K2_8, false, mode == HdChain.MODE_VERIFY)) {
			return FAILED;
		}
		// evaluate special points
		for (int j = 0; j < numP; ++j) {
			if (!EvalPointSpecialCase(pts[j], P12[j], firstStep, false)) {
				return FAILED;
			}
		}
		// push kernel points through gluing isogeny
		EcBaryCoordinates addComp1 = new EcBaryCoordinates();
		EcBaryCoordinates addComp2 = new EcBaryCoordinates();
		// compute the first point
		ec.PointsToBaryCoordinates(addComp1, K1_8.P1, T11[0].P1, T11[current].P2);
		// [2^{f-3}]P, P, [2^{f-3}-1]P
		ec.PointsToBaryCoordinates(addComp2, K1_8.P2, T12[0].P1, T12[current].P2);
		// [2^{f-3}]Q, Q, [2^{f-3}-1]Q
		EvalPointBary(thetaQ1[0], addComp1, addComp2, firstStep, firstStep.invImageK1_8, true);
		ec.PointsToBaryCoordinates(addComp1, K2_8.P1, T21[0].P1, T21[current].P2);
		// [2^{f-3}]P, P, [2^{f-3}-1]P
		ec.PointsToBaryCoordinates(addComp2, K2_8.P2, T22[0].P1, T22[current].P2);
		// [2^{f-3}]Q, Q, [2^{f-3}-1]Q
		EvalPointBary(thetaQ2[0], addComp1, addComp2, firstStep, firstStep.invImageK2_8, true);
		--todo[0];
		// compute the inverse of both points
		ThetaPoint invPhiK1 = new ThetaPoint();
		ThetaPoint invPhiK2 = new ThetaPoint();
		theta.InvertPoint(invPhiK1, thetaQ1[0]);
		theta.InvertPoint(invPhiK2, thetaQ2[0]);
		theta.Hadamard(thetaQ1[0], thetaQ1[0]);
		theta.Hadamard(thetaQ2[0], thetaQ2[0]);
		for (int j = 1; j < current; ++j) {
			ec.PointsToBaryCoordinates(addComp1, T11[j].P1, T11[0].P1, T11[j].P2);
			//[2^x]P, P, [2^x-1]P
			ec.PointsToBaryCoordinates(addComp2, T12[j].P1, T12[0].P1, T12[j].P2);
			//[2^x]Q, Q, [2^x-1]Q
			EvalPointBary(thetaQ1[j], addComp1, addComp2, firstStep, invPhiK1, false);
			ec.PointsToBaryCoordinates(addComp1, T21[j].P1, T21[0].P1, T21[j].P2);
			//[2^x]P, P, [2^x-1]P
			ec.PointsToBaryCoordinates(addComp2, T22[j].P1, T22[0].P1, T22[j].P2);
			//[2^x]Q, Q, [2^x-1]Q
			EvalPointBary(thetaQ2[j], addComp1, addComp2, firstStep, invPhiK2, false);
			--todo[j];
		}
		--current;
		return current;
	}
}

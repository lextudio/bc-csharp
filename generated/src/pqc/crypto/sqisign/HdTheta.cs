namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * Theta points and structures, and points of a product of two curves: port of
 * {@code src/hd/ref/lvlx/theta_structure.h}, {@code theta_structure.c} and {@code hd.c}.
 * <p>
 * As in the elliptic-curve layer each method follows its C function step for step, so that the projective
 * representatives agree with C, and outputs may alias inputs exactly where the C function allows it (all the
 * transforms here do).
 * </p>
 */
internal sealed partial class HdTheta {
	private readonly Fp2Field gf;

	private readonly EcArith ec;

	internal HdTheta(Fp2Field gf, EcArith ec) {
		this.gf = gf;
		this.ec = ec;
	}

	// ---- theta_structure.h -------------------------------------------------------------------------------------
	/*
	 * {@code theta_hadamard}: out = (x + y + z + t, x - y + z - t, x + y - z - t, x - y - z + t) for
	 * in = (x, y, z, t).
	 */
	internal void Hadamard(ThetaPoint @out, ThetaPoint @in) {
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		Fp2 t3 = new Fp2();
		Fp2 t4 = new Fp2();
		gf.Fp2Add(t1, @in.x, @in.y);
		gf.Fp2Sub(t2, @in.x, @in.y);
		gf.Fp2Add(t3, @in.z, @in.t);
		gf.Fp2Sub(t4, @in.z, @in.t);
		gf.Fp2Add(@out.x, t1, t3);
		gf.Fp2Add(@out.y, t2, t4);
		gf.Fp2Sub(@out.z, t1, t3);
		gf.Fp2Sub(@out.t, t2, t4);
	}

	/* {@code theta_invert_point}: inv = (yzt, xzt, xyt, xyz), the projective inverse when no coordinate is zero. */
	internal void InvertPoint(ThetaPoint inv, ThetaPoint @in) {
		Fp2 a = new Fp2();
		Fp2 b = new Fp2();
		Fp2 c = new Fp2();
		Fp2 d = new Fp2();
		gf.Fp2Mul(a, @in.x, @in.y);
		gf.Fp2Mul(d, @in.z, @in.t);
		gf.Fp2Copy(b, @in.x);
		gf.Fp2Copy(c, @in.z);
		gf.Fp2Mul(inv.x, @in.y, d);
		gf.Fp2Mul(inv.y, b, d);
		gf.Fp2Mul(inv.z, @in.t, a);
		gf.Fp2Mul(inv.t, c, a);
	}

	/* {@code pointwise_square}: out = (x^2, y^2, z^2, t^2). */
	internal void PointwiseSquare(ThetaPoint @out, ThetaPoint @in) {
		gf.Fp2Sqr(@out.x, @in.x);
		gf.Fp2Sqr(@out.y, @in.y);
		gf.Fp2Sqr(@out.z, @in.z);
		gf.Fp2Sqr(@out.t, @in.t);
	}

	/* {@code pointwise_product}: out = (xa, yb, zc, td) for P = (x, y, z, t) and Q = (a, b, c, d). */
	internal void PointwiseProduct(ThetaPoint @out, ThetaPoint P, ThetaPoint Q) {
		gf.Fp2Mul(@out.x, P.x, Q.x);
		gf.Fp2Mul(@out.y, P.y, Q.y);
		gf.Fp2Mul(@out.z, P.z, Q.z);
		gf.Fp2Mul(@out.t, P.t, Q.t);
	}

	/* {@code to_squared_theta}: the Hadamard transform of the pointwise square. */
	internal void ToSquaredTheta(ThetaPoint @out, ThetaPoint @in) {
		PointwiseSquare(@out, @in);
		Hadamard(@out, @out);
	}

	// ---- theta_structure.c -------------------------------------------------------------------------------------
	/*
	 * {@code theta_extract_dual_null_point}: the dual theta null point of A, rebuilt from its inverse and the
	 * products in {@code dbl_data} without an inversion.
	 */
	internal void ExtractDualNullPoint(ThetaPoint dualNullPoint, ThetaStructure A) {
		// Reminder, inv_dual_null_point is
		// A^{-1} = CzBxDw = (BCD)(xzw)
		// C^{-1} = AzBxDw = (ABD)(xzw)
		// B^{-1} = AxCzDw = (ACD)(xzw)
		// D^{-1} = AxCzBw = (ABC)(xzw)
		// and dbl_data := (Az, Ax, Bx, Bw), so
		// C = AxCzBw = C(ABxzw) = D^{-1}
		// D = AzBxDw = D(ABxzw) = C^{-1}
		// A = AzAxBw = A(ABxzw) = Az * Ax * Bw
		// B = AzBxBw = B(ABxzw) = Az * Bx * Bw
		Fp2 tmp = new Fp2();
		gf.Fp2Copy(dualNullPoint.t, A.invDualNullPoint.z);
		gf.Fp2Copy(dualNullPoint.z, A.invDualNullPoint.t);
		gf.Fp2Mul(tmp, A.dblData.x, A.dblData.t);
		gf.Fp2Mul(dualNullPoint.x, tmp, A.dblData.y);
		gf.Fp2Mul(dualNullPoint.y, tmp, A.dblData.z);
	}

	/*
	 * {@code theta_precomputation}: unless done already, sets the inverse of the squared theta null point, the
	 * inverse of to_squared_theta of the dual theta null point.
	 */
	internal void Precomputation(ThetaStructure A) {
		if (A.precomputation) {
			return;
		}
		ThetaPoint dualNullPoint = new ThetaPoint();
		ExtractDualNullPoint(dualNullPoint, A);
		ToSquaredTheta(dualNullPoint, dualNullPoint);
		InvertPoint(A.invSqrNullPoint, dualNullPoint);
		A.precomputation = true;
	}

	/* {@code theta_DBL}: out = [2]in on A; assumes no coordinate of A's null points is zero. */
	internal void Dbl(ThetaPoint @out, ThetaStructure A, ThetaPoint @in) {
		if (!A.precomputation) {
			Precomputation(A);
		}
		ToSquaredTheta(@out, @in);
		PointwiseSquare(@out, @out);
		PointwiseProduct(@out, @out, A.invSqrNullPoint);
		Hadamard(@out, @out);
		PointwiseProduct(@out, @out, A.invDualNullPoint);
	}

	/* {@code theta_DBL_iter}: out = [2^exp]in on A. */
	internal void DblIter(ThetaPoint @out, ThetaStructure A, ThetaPoint @in, int exp) {
		if (exp == 0) {
			ThetaPoint.Copy(@out, @in);
		}
		else {
			Dbl(@out, A, @in);
			for (int i = 1; i < exp; i++) {
				Dbl(@out, A, @out);
			}
		}
	}

	/* {@code theta_is_product_theta_point}: whether xt = yz. */
	internal bool IsProductThetaPoint(ThetaPoint P) {
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		gf.Fp2Mul(t1, P.x, P.t);
		gf.Fp2Mul(t2, P.y, P.z);
		return gf.Fp2IsEqual(t1, t2) != 0;
	}

	// ---- hd.c --------------------------------------------------------------------------------------------------
	/* {@code theta_DBL_couple_point}: out = [2]in on E1 x E2. */
	internal void DblCouplePoint(ThetaCouplePoint @out, ThetaCouplePoint @in, ThetaCoupleCurve E1E2) {
		ec.Dbl(@out.P1, @in.P1, E1E2.E1);
		ec.Dbl(@out.P2, @in.P2, E1E2.E2);
	}

	/* {@code theta_DBL_couple_point_iter}: out = [2^n]in on E1 x E2. */
	internal void DblCouplePointIter(ThetaCouplePoint @out, int n, ThetaCouplePoint @in, ThetaCoupleCurve E1E2) {
		if (n == 0) {
			ThetaCouplePoint.Copy(@out, @in);
		}
		else {
			DblCouplePoint(@out, @in, E1E2);
			for (int i = 0; i < n - 1; i++) {
				DblCouplePoint(@out, @out, E1E2);
			}
		}
	}

	/*
	 * {@code theta_copy_bases_to_kernel}: the kernel T1 = (B1.P, B2.P), T2 = (B1.Q, B2.Q) on E1 x E2 for bases
	 * B1 of E1 and B2 of E2.
	 */
	internal static void CopyBasesToKernel(ThetaKernelCouplePoints ker, EcBasis B1, EcBasis B2) {
		// Copy the basis on E1 to (P, _) on T1, T2
		EcPoint.Copy(ker.T1.P1, B1.P);
		EcPoint.Copy(ker.T2.P1, B1.Q);
		// Copy the basis on E2 to (_, P) on T1, T2
		EcPoint.Copy(ker.T1.P2, B2.P);
		EcPoint.Copy(ker.T2.P2, B2.Q);
	}
}

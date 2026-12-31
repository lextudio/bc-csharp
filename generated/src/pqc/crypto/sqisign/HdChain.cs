namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Chains of (2, 2)-isogenies between products of elliptic curves, in the theta model: port of
/// <c>src/hd/ref/lvlx/theta_isogenies.c</c>.
/// </summary>
/// <remarks>
/// <para>
/// A chain of length n takes a kernel &lt;T1, T2&gt; of order 2^(n + 2) on E1 x E2 and computes the isogeny of
/// kernel [4]&lt;T1, T2&gt;, of degree 2^(2n): a gluing (<see cref="HdGluing"/>), n - 1 generic steps, and a splitting
/// (<see cref="HdSplitting"/>) into a product E3 x E4 of curves in Montgomery normal form, evaluating on the way couples of
/// points with one zero component. The kernel multiples each step needs are scheduled by the usual balanced strategy
/// (halve the remaining count; the gluing, being expensive to push points through, switches to doubling all the way
/// below 16). The four entry points differ in the mode passed down to the splitting: both curves (signing), only E3
/// or only E4 (the ideal-to-isogeny translation uses E4), and verification, which computes E3 and also runs the checks
/// a malformed signature fails.
/// </para>
/// <para>
/// A chain stops and returns false as soon as its gluing fails. Chains of length 1 are not supported: the protocol
/// only builds chains of length RESPONSE_BITS and QUAT_qlapoty_used_power_of_two.
/// </para>
/// </remarks>
internal sealed partial class HdChain {
	/// <summary>
	/// The modes of a chain, which the gluing and the splitting see too: compute both codomain curves, only the first
	/// or only the second, or the first with the checks of verification.
	/// </summary>
	internal const int MODE_BOTH = 0;

	internal const int MODE_FIRST = 1;

	internal const int MODE_SECOND = 2;

	internal const int MODE_VERIFY = -1;

	private readonly Fp2Field gf;

	private readonly EcArith ec;

	private readonly HdTheta theta;

	private readonly HdGluing gluing;

	private readonly HdSplitting splitting;

	internal HdChain(Fp2Field gf, EcArith ec, HdTheta theta, HdGluing gluing, HdSplitting splitting) {
		this.gf = gf;
		this.ec = ec;
		this.theta = theta;
		this.gluing = gluing;
		this.splitting = splitting;
	}

	/// <summary>
	/// <c>theta_isogeny_compute</c>: the (2, 2)-isogeny of kernel [4]&lt;T1_8, T2_8&gt; for points of order 8, whose
	/// domain is in dual coordinates when dualDomain is set; sets codomain (C's <c>theta_isogeny_t</c> holds nothing
	/// else) and leaves its precomputation to be done. With verify set, returns false when the codomain would have a
	/// zero coordinate or [2]T1_8 and [2]T2_8 are not isotropic.
	/// </summary>
	internal bool IsogenyCompute(ThetaStructure codomain, ThetaPoint T1_8, ThetaPoint T2_8, bool dualDomain, bool verify) {
		codomain.precomputation = false;
		ThetaPoint TT1 = new ThetaPoint();
		ThetaPoint TT2 = new ThetaPoint();
		if (dualDomain) {
			theta.Hadamard(TT1, T1_8);
			theta.ToSquaredTheta(TT1, TT1);
			theta.Hadamard(TT2, T2_8);
			theta.ToSquaredTheta(TT2, TT2);
		}
		else {
			theta.ToSquaredTheta(TT1, T1_8);
			theta.ToSquaredTheta(TT2, T2_8);
		}
		// Test that our projective factor ABCDxzw is non zero, where
		// TT1=(Ax, Bx, Cy, Dy), TT2=(Az, Bw, Cz, Dw)
		// But ABCDxzw=0 can only happen if we had an unexpected splitting in
		// the isogeny chain. In either case reject
		// (this is not strictly necessary, we could just return (0:0:0:0))
		if (verify && (gf.Fp2IsZero(TT2.x) | gf.Fp2IsZero(TT2.y) | gf.Fp2IsZero(TT2.z) | gf.Fp2IsZero(TT2.t) | gf.Fp2IsZero(TT1.x) | gf.Fp2IsZero(TT1.y)) != 0) {
			return false;
		}
		Fp2 t1 = new Fp2();
		Fp2 t2 = new Fp2();
		// compute inverse dual theta null point
		gf.Fp2Mul(t1, TT1.y, TT2.t);
		// BxDw
		gf.Fp2Mul(t2, TT1.x, TT2.z);
		// AxCz
		gf.Fp2Mul(codomain.invDualNullPoint.x, t1, TT2.z);
		// A^{-1} = CzBxDw = (BCD)(xzw)
		gf.Fp2Mul(codomain.invDualNullPoint.z, t1, TT2.x);
		// C^{-1} = AzBxDw = (ABD)(xzw)
		gf.Fp2Mul(codomain.invDualNullPoint.y, t2, TT2.t);
		// B^{-1} = AxCzDw = (ACD)(xzw)
		gf.Fp2Mul(codomain.invDualNullPoint.t, t2, TT2.y);
		// D^{-1} = AxCzBw = (ABC)(xzw)
		// Keep in memory intermediary values to compute dual theta null point faster if necessary.
		// C = AxCzBw = C(ABxzw) = inv_dual_null_point.t
		// D = AzBxDw = D(ABxzw) = inv_dual_null_point.z
		// A = AzAxBw = A(ABxzw) = TT2.x * TT1.x * TT2.y
		// B = AzBxBw = B(ABxzw) = TT2.x * TT1.y * TT2.y
		gf.Fp2Copy(codomain.dblData.x, TT2.x);
		gf.Fp2Copy(codomain.dblData.y, TT1.x);
		gf.Fp2Copy(codomain.dblData.z, TT1.y);
		gf.Fp2Copy(codomain.dblData.t, TT2.y);
		// If T1_8 and T2_8 are our 8-torsion points, this ensures that the
		// 4-torsion points 2T1_8 and 2T2_8 are isotropic.
		// All 3 others equalities are a natural consequence of the interpolation formula.
		if (verify) {
			gf.Fp2Mul(t1, TT1.z, codomain.invDualNullPoint.z);
			gf.Fp2Mul(t2, TT1.t, codomain.invDualNullPoint.t);
			if (gf.Fp2IsEqual(t1, t2) == 0) {
				return false;
			}
		}
		return true;
	}

	/// <summary><c>theta_isogeny_eval</c>: out = the image of P under the step of codomain <c>codomain</c>.</summary>
	internal void IsogenyEval(ThetaPoint @out, ThetaStructure codomain, ThetaPoint P, bool dualDomain) {
		if (dualDomain) {
			theta.Hadamard(@out, P);
			theta.ToSquaredTheta(@out, @out);
		}
		else {
			theta.ToSquaredTheta(@out, P);
		}
		gf.Fp2Mul(@out.x, @out.x, codomain.invDualNullPoint.x);
		gf.Fp2Mul(@out.y, @out.y, codomain.invDualNullPoint.y);
		gf.Fp2Mul(@out.z, @out.z, codomain.invDualNullPoint.z);
		gf.Fp2Mul(@out.t, @out.t, codomain.invDualNullPoint.t);
	}

	/// <summary><c>theta_chain_compute_impl</c>; see the class comment for where the port departs from it.</summary>
	private bool ChainComputeImpl(int n, ThetaCoupleCurve E12, ThetaKernelCouplePoints ker, ThetaCoupleCurve E34, ThetaCouplePoint[] P12, int numP, int mode) {
		ec.CurveNormalizeA24(E12.E1);
		ec.CurveNormalizeA24(E12.E2);
		// points to evaluate throughout the chain
		ThetaPoint[] pts = ThetaPoint.NewArray(numP != 0 ? numP : 1);
		// init chain
		int space = 1;
		for (int i = 1; i < n; i *= 2) {
			++space;
		}
		int[] todo = new int[space];
		todo[0] = n;
		// kernel points for the remaining isogeny steps
		ThetaPoint[] thetaQ1 = ThetaPoint.NewArray(space);
		ThetaPoint[] thetaQ2 = ThetaPoint.NewArray(space);
		//-------------- GLUING STEP --------------------
		// start new gluing
		ThetaGluing firstStep = new ThetaGluing();
		int current = gluing.StartChain(firstStep, thetaQ1, thetaQ2, pts, todo, space, numP, E12, P12, ker, mode);
		if (current == HdGluing.FAILED) {
			return false;
		}
		//-------------- GENERIC STEPS --------------------
		ThetaStructure step = new ThetaStructure();
		// set-up the generic theta_structure for the chain
		// here, we are not in dual but in regular mode (done to avoid zero in DBL formula)
		theta.InvertPoint(step.invDualNullPoint, firstStep.codomain);
		theta.ToSquaredTheta(step.invSqrNullPoint, firstStep.codomain);
		theta.InvertPoint(step.invSqrNullPoint, step.invSqrNullPoint);
		step.precomputation = true;
		// The generic steps
		for (int i = 1; current >= 0 && todo[current] != 0; ++i) {
			bool isNotStep2 = (i != 1);
			while (todo[current] != 1) {
				++current;
				int numDbls = todo[current - 1] / 2;
				theta.DblIter(thetaQ1[current], step, thetaQ1[current - 1], numDbls);
				theta.DblIter(thetaQ2[current], step, thetaQ2[current - 1], numDbls);
				todo[current] = todo[current - 1] - numDbls;
			}
			// computing the next step
			bool ret;
			if (i == n - 1) {
				ret = IsogenyCompute(step, thetaQ1[current], thetaQ2[current], isNotStep2, false);
			}
			else {
				ret = IsogenyCompute(step, thetaQ1[current], thetaQ2[current], isNotStep2, mode == MODE_VERIFY);
			}
			if (!ret) {
				return false;
			}
			// pushing the points
			for (int j = 0; j < numP; ++j) {
				IsogenyEval(pts[j], step, pts[j], isNotStep2);
			}
			// pushing the kernel
			for (int j = 0; j < current; ++j) {
				IsogenyEval(thetaQ1[j], step, thetaQ1[j], isNotStep2);
				IsogenyEval(thetaQ2[j], step, thetaQ2[j], isNotStep2);
				--todo[j];
			}
			--current;
		}
		//-------------- SPLITTING STEP --------------------
		ThetaPoint dualNullPt = new ThetaPoint();
		theta.ExtractDualNullPoint(dualNullPt, step);
		return splitting.ToEllipticProduct(E34, P12, dualNullPt, pts, numP, mode);
	}

	/// <summary>
	/// <c>theta_chain_compute_and_eval</c>: the chain of length n with kernel ker on E12 (whose A24 it normalises),
	/// setting E34 to both codomain curves and moving the couples P12[0..numP), each with a zero component, to their
	/// images. Returns false if the codomain does not split (or a computation shows the input is not as assumed).
	/// </summary>
	internal bool ComputeAndEval(int n, ThetaCoupleCurve E12, ThetaKernelCouplePoints ker, ThetaCoupleCurve E34, ThetaCouplePoint[] P12, int numP) {
		return ChainComputeImpl(n, E12, ker, E34, P12, numP, MODE_BOTH);
	}

	/// <summary>
	/// <c>theta_chain_compute_and_eval_E1</c>: as <c>computeAndEval</c>, computing only E3 and the P1 images.
	/// </summary>
	internal bool ComputeAndEvalE1(int n, ThetaCoupleCurve E12, ThetaKernelCouplePoints ker, ThetaCoupleCurve E34, ThetaCouplePoint[] P12, int numP) {
		return ChainComputeImpl(n, E12, ker, E34, P12, numP, MODE_FIRST);
	}

	/// <summary>
	/// <c>theta_chain_compute_and_eval_E2</c>: as <c>computeAndEval</c>, computing only E4 and the P2 images.
	/// </summary>
	internal bool ComputeAndEvalE2(int n, ThetaCoupleCurve E12, ThetaKernelCouplePoints ker, ThetaCoupleCurve E34, ThetaCouplePoint[] P12, int numP) {
		return ChainComputeImpl(n, E12, ker, E34, P12, numP, MODE_SECOND);
	}

	/// <summary>
	/// <c>theta_chain_compute_and_eval_verify</c>: as <c>computeAndEvalE1</c>, adding the checks a malformed
	/// signature fails: that the kernel's 2-torsion is as it must be at the gluing, that every step but the last finds
	/// no zero coordinate and an isotropic kernel, and that the null point of E4 is valid too.
	/// </summary>
	internal bool ComputeAndEvalVerify(int n, ThetaCoupleCurve E12, ThetaKernelCouplePoints ker, ThetaCoupleCurve E34, ThetaCouplePoint[] P12, int numP) {
		return ChainComputeImpl(n, E12, ker, E34, P12, numP, MODE_VERIFY);
	}
}

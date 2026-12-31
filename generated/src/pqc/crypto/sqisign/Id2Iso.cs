namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// Between ideals of the maximal order O0 and isogenies from E0: port of <c>src/id2iso/ref/lvlx/id2iso.c</c> and
/// <c>dim2id2iso.c</c>.
/// </summary>
/// <remarks>
/// An ideal I of O0 becomes its isogeny (the codomain and the images of the basis of E0[2^f]) through qlapoty and one
/// chain of (2, 2)-isogenies: qlapoty finds beta1 in I and an endomorphism theta with d1 + d2 = 2^(f - 2), d1 =
/// norm(beta1) / norm(I), and the kernel ([theta / d1] B0, B0) on E0 x E0, B0 the basis of E0[2^f], defines a chain of
/// length f - 2 whose second codomain curve is the codomain of I; the images of [beta1 / d1] B0 on it are the images
/// of B0. The other functions move between bases and matrices: the action of an endomorphism of E0 on B0, a kernel
/// given by its coordinates on B0 to its ideal of norm 2^f, and change-of-basis matrices from Tate-pairing discrete
/// logarithms.
/// </remarks>
internal sealed partial class Id2Iso {
	private readonly Fp2Field gf;

	private readonly Mp mp;

	private readonly QuatArith arith;

	private readonly QuatLattices lat;

	private readonly QuatIdeals ideals;

	private readonly QuatQlapoty qlapoty;

	private readonly EcArith ec;

	private readonly EcPairing pairing;

	private readonly HdChain hd;

	private readonly SQIsignEngine engine;

	/// <summary><c>TORSION_EVEN_POWER</c>.</summary>
	private readonly int f;

	/// <summary><c>CHALLENGE_POWER</c>.</summary>
	private readonly int lambda;

	/// <summary><c>QUAT_qlapoty_used_power_of_two</c>.</summary>
	private readonly int usedTorsion;

	/// <summary><c>NWORDS_ORDER</c> words of 64 bits: the width of the discrete logarithms.</summary>
	private readonly int orderBits;

	/// <summary><c>TWO_TO_CHALLENGE_BITS</c>.</summary>
	private readonly Ibz twoToChallengeBits;

	/// <summary>
	/// <c>ACTION_I</c>, <c>ACTION_J</c>, <c>ACTION_GEN2</c>, <c>ACTION_GEN3</c>, <c>ACTION_GEN4</c>: read only.
	/// </summary>
	private readonly Ibz[][] actionI;

	private readonly Ibz[][] actionJ;

	private readonly Ibz[][] actionGen2;

	private readonly Ibz[][] actionGen3;

	private readonly Ibz[][] actionGen4;

	internal Id2Iso(SQIsignEngine engine) {
		this.engine = engine;
		this.gf = engine.gf;
		this.mp = engine.mp;
		this.arith = engine.quatArith;
		this.lat = engine.quatLattices;
		this.ideals = engine.quatIdeals;
		this.qlapoty = engine.qlapoty;
		this.ec = engine.ec;
		this.pairing = engine.ecPairing;
		this.hd = engine.hd;
		this.f = engine.f;
		this.lambda = engine.lambda;
		this.usedTorsion = engine.qlapotyUsedPowerOfTwo;
		this.orderBits = engine.orderBits;
		this.twoToChallengeBits = Ibz.Constant(engine.twoToChallengeBits);
		this.actionI = Action(engine, SQIsignEngine.ACTION_I);
		this.actionJ = Action(engine, SQIsignEngine.ACTION_J);
		this.actionGen2 = Action(engine, SQIsignEngine.ACTION_GEN2);
		this.actionGen3 = Action(engine, SQIsignEngine.ACTION_GEN3);
		this.actionGen4 = Action(engine, SQIsignEngine.ACTION_GEN4);
	}

	/// <summary>An action matrix as C stores it: every entry with bound bitsize + 1.</summary>
	private static Ibz[][] Action(SQIsignEngine engine, int which) {
		Ibz[][] m = Arrays.New<Ibz>(2, 2);
		for (int i = 0; i < 2; i++) {
			for (int j = 0; j < 2; j++) {
				m[i][j] = Ibz.Constant(engine.Action(which, i, j));
			}
		}
		return m;
	}

	/// <summary>
	/// <c>CURVE_E0</c>: y^2 = x^3 + x, (A : C) = (0 : 1), with A24 = (1/2 : 1) computed as in the C table.
	/// </summary>
	internal EcCurve CurveE0() {
		EcCurve E0 = new EcCurve(gf);
		ec.CurveNormalizeA24(E0);
		return E0;
	}

	/// <summary><c>BASIS_EVEN</c>: the basis (P, Q, P - Q) of E0[2^f], each point (x : 1).</summary>
	internal EcBasis BasisEven() {
		EcBasis B = new EcBasis(gf);
		gf.Fp2Copy(B.P.x, engine.BasisE0Px());
		gf.Fp2SetOne(B.P.z);
		gf.Fp2Copy(B.Q.x, engine.BasisE0Qx());
		gf.Fp2SetOne(B.Q.z);
		gf.Fp2Copy(B.PmQ.x, engine.BasisE0PmQx());
		gf.Fp2SetOne(B.PmQ.z);
		return B;
	}

	// ---- id2iso.c ----------------------------------------------------------------------------------------------
	/// <summary>
	/// <c>id2iso_matrix_application_even_basis</c>: bas = (P, Q) of E[2^f] replaced by ([a]P + [b]Q, [c]P + [d]Q)
	/// for mat = [[a, c], [b, d]], and P - Q by its image too when lastPoint is set (otherwise left as it was). The
	/// entries of mat are reduced modulo 2^f in place, as in C. A scalar multiplication the formulas cannot do leaves
	/// its point unchanged.
	/// </summary>
	internal void MatrixApplicationEvenBasis(EcBasis bas, EcCurve E, Ibz[][] mat, int f, bool lastPoint) {
		Ibz tmp = new Ibz();
		Ibz powTwo = new Ibz();
		mp.Mul2exp(powTwo, Mp.CONST_ONE, f);
		EcBasis tmpBas = EcBasis.CopyOf(bas);
		// reduction mod 2^f
		mp.Mod(mat[0][0], mat[0][0], powTwo);
		mp.Mod(mat[0][1], mat[0][1], powTwo);
		mp.Mod(mat[1][0], mat[1][0], powTwo);
		mp.Mod(mat[1][1], mat[1][1], powTwo);
		// For a matrix [[a, c], [b, d]] we compute:
		//
		// first basis element R = [a]P + [b]Q
		ec.BiscalarMul(bas.P, mat[0][0].v, mat[1][0].v, f, tmpBas, E);
		// second basis element S = [c]P + [d]Q
		ec.BiscalarMul(bas.Q, mat[0][1].v, mat[1][1].v, f, tmpBas, E);
		if (lastPoint) {
			// Their difference R - S = [a - c]P + [b - d]Q
			mp.Sub(tmp, mat[0][0], mat[0][1]);
			mp.Mod(tmp, tmp, powTwo);
			BigInteger s0 = tmp.v;
			mp.Sub(tmp, mat[1][0], mat[1][1]);
			mp.Mod(tmp, tmp, powTwo);
			ec.BiscalarMul(bas.PmQ, s0, tmp.v, f, tmpBas, E);
		}
	}

	/// <summary>
	/// <c>id2iso_endomorphism_application_even_basis</c>: bas, a basis of E0[2^f] such as <c>basisEven</c>, replaced
	/// by its image under theta, an element of O0 whose content is odd: theta = content * (c0 + c1 gen2 + c2 gen3 +
	/// c3 gen4) on the basis (1, i, (i + j)/2, (1 + ij)/2) of O0 acts on B0 by the matrix content * (c0 + c1 ACTION_GEN2
	/// + c2 ACTION_GEN3 + c3 ACTION_GEN4) modulo 2^f. E only serves the scalar multiplications.
	/// </summary>
	internal void EndomorphismApplicationEvenBasis(EcBasis bas, EcCurve E, QuatAlgElem theta, int f, bool lastPoint) {
		Ibz tmp = new Ibz();
		Ibz twoE = new Ibz();
		Ibz content = new Ibz();
		Ibz[] coeffs = Ibz.Vec(4);
		Ibz[][] mat = Ibz.Mat(2, 2);
		// decomposing theta on the basis
		mp.Mul2exp(twoE, Mp.CONST_ONE, f);
		arith.MakePrimitive(coeffs, content, theta, lat.maxordO0);
		for (int i = 0; i < 4; i++) {
			mp.Mod(coeffs[i], coeffs[i], twoE);
		}
		mp.Mod(content, content, twoE);
		mp.Set(mat[0][0], 0, 0);
		mp.Set(mat[0][1], 0, 0);
		mp.Set(mat[1][0], 0, 0);
		mp.Set(mat[1][1], 0, 0);
		// computing the matrix
		for (int i = 0; i < 2; ++i) {
			mp.Add(mat[i][i], mat[i][i], coeffs[0]);
			for (int j = 0; j < 2; ++j) {
				mp.Mul(tmp, actionGen2[i][j], coeffs[1]);
				mp.Add(mat[i][j], mat[i][j], tmp);
				mp.Mod(mat[i][j], mat[i][j], twoE);
				mp.Mul(tmp, actionGen3[i][j], coeffs[2]);
				mp.Add(mat[i][j], mat[i][j], tmp);
				mp.Mod(mat[i][j], mat[i][j], twoE);
				mp.Mul(tmp, actionGen4[i][j], coeffs[3]);
				mp.Add(mat[i][j], mat[i][j], tmp);
				mp.Mod(mat[i][j], mat[i][j], twoE);
				mp.Mul(mat[i][j], mat[i][j], content);
				mp.Mod(mat[i][j], mat[i][j], twoE);
			}
		}
		// and now we apply it
		MatrixApplicationEvenBasis(bas, E, mat, f, lastPoint);
	}

	/// <summary>
	/// <c>id2iso_kernel_dlogs_to_ideal_even</c>: the O0-ideal of norm 2^f of the isogeny from E0 of kernel
	/// &lt;[v0]P + [v1]Q&gt; for the basis (P, Q) of E0[2^f] and vec2 = (v0, v1), as the inert ideal times split.
	/// The endomorphisms 1 and j + (1 + k)/2 take the kernel point to a basis of the torsion subgroup; decomposing the
	/// image under i on it, a P + b (j + (1 + k)/2) P = i P, gives a - i + b (j + (1 + k)/2), which kills the kernel.
	/// When that generator is divisible by 1 + i, it is multiplied by 1 + i and divided by its content, the norm
	/// becomes 2^(f - 1) and split = 1 - i (C's comment says i - 1); otherwise split = 1.
	/// </summary>
	internal void KernelDlogsToIdealEven(QuatIdeal ideal, QuatAlgElem split, Ibz[] vec2, int f) {
		// algorithm: apply endomorphisms 1 and j+(1+k)/2 to the kernel point,
		// the result should form a basis of the respective torsion subgroup.
		// then apply i to the kernel point and decompose over said basis.
		// hence we have an equation a*P + b*[j+(1+k)/2]P == [i]P,
		// which will easily reveal an endomorphism that kills P.
		Ibz twoPow = new Ibz();
		Ibz[] vec = Ibz.Vec(2);
		if (f == lambda) {
			mp.Copy(twoPow, twoToChallengeBits);
		}
		else {
			mp.Mul2exp(twoPow, Mp.CONST_ONE, f);
		}
		Ibz[][] mat = Ibz.Mat(2, 2);
		mp.Copy(mat[0][0], vec2[0]);
		mp.Copy(mat[1][0], vec2[1]);
		arith.Mat2x2Eval(vec, actionJ, vec2);
		mp.Copy(mat[0][1], vec[0]);
		mp.Copy(mat[1][1], vec[1]);
		arith.Mat2x2Eval(vec, actionGen4, vec2);
		mp.Add(mat[0][1], mat[0][1], vec[0]);
		mp.Add(mat[1][1], mat[1][1], vec[1]);
		mp.Mod(mat[0][1], mat[0][1], twoPow);
		mp.Mod(mat[1][1], mat[1][1], twoPow);
		// the inverse exists: the two images form a basis
		Ibz[][] inv = Ibz.Mat(2, 2);
		arith.Mat2x2InvMod(inv, mat, twoPow);
		arith.Mat2x2Eval(vec, actionI, vec2);
		arith.Mat2x2Eval(vec, inv, vec);
		// reducing mod two_pow to avoid blowing-up the size for nothing
		mp.Mod(vec[0], vec[0], twoPow);
		mp.Mod(vec[1], vec[1], twoPow);
		// final result: a - i + b*(j+(1+k)/2)
		Ibz n = new Ibz();
		Ibz[] content = Ibz.Vec(4);
		QuatAlgElem gen = new QuatAlgElem();
		QuatAlgElem splitTest = new QuatAlgElem();
		mp.Set(gen.denom, 2, 3);
		mp.Add(gen.coord[0], vec[0], vec[0]);
		mp.Set(gen.coord[1], -2, 3);
		mp.Add(gen.coord[2], vec[1], vec[1]);
		mp.Copy(gen.coord[3], vec[1]);
		mp.Add(gen.coord[0], gen.coord[0], vec[1]);
		// adjusting the bound on the coefficient of gen
		mp.SetBound(gen.coord[0], f + 10);
		mp.SetBound(gen.coord[1], f + 10);
		mp.SetBound(gen.coord[2], f + 10);
		mp.SetBound(gen.coord[3], f + 10);
		// we check if a - i + b* (j+(1+k) /2) is divisible by (1+i)
		arith.ElemSet(splitTest, 1, 1, 1, 0, 0);
		arith.Mul(splitTest, gen, splitTest);
		arith.MakePrimitive(content, n, splitTest, lat.maxordO0);
		// if it is, multiply it by 1 + i, divide by the content and record 1 - i as the split part of the challenge
		if (!Mp.IsOdd(n)) {
			arith.Vec4ScalarDiv(splitTest.coord, n, splitTest.coord);
			arith.ElemCopy(gen, splitTest);
			arith.ElemSet(split, 1, 1, -1, 0, 0);
			mp.Mul2exp(twoPow, Mp.CONST_ONE, f - 1);
		}
		else {
			arith.ElemSet(split, 1, 1, 0, 0, 0);
		}
		// this succeeds here, with an ideal of norm two_pow
		ideals.CreateO0PowTwo(ideal, gen, twoPow);
	}

	/// <summary>
	/// <c>id2iso_internal_change_of_basis_matrix_tate_impl</c>: from the discrete logarithms of one basis on the other,
	/// B2 (or B1 when inverting) being a basis of E[2^f] with f = <c>TORSION_EVEN_POWER</c>: without invert, mat =
	/// [[x1, x3], [x2, x4]] with [2^(TORSION_EVEN_POWER - f)] B1.P = [x1] B2.P + [x2] B2.Q and B1.Q likewise; with
	/// invert, the logarithms of B2 on B1, inverted modulo 2^f.
	/// </summary>
	private void ChangeOfBasisMatrixTateImpl(Ibz[][] mat, EcBasis B1, EcBasis B2, EcCurve E, int f, bool invert) {
		BigInteger[] x;
		if (invert) {
			x = pairing.Dlog2Tate(B1, B2, E, f);
		}
		else {
			x = pairing.Dlog2Tate(B2, B1, E, f);
		}
		mp.CopyBits(mat[0][0], x[0], orderBits);
		mp.CopyBits(mat[1][0], x[1], orderBits);
		mp.CopyBits(mat[0][1], x[2], orderBits);
		mp.CopyBits(mat[1][1], x[3], orderBits);
		if (invert) {
			mp.Invmat(mat[0][0], mat[1][0], mat[0][1], mat[1][1], f);
		}
	}

	/// <summary>
	/// <c>id2iso_change_of_basis_matrix_tate</c>: mat with (mat v) . B2 = v . B1 (up to the factor
	/// 2^(TORSION_EVEN_POWER - f)), for B2 a basis of E[2^TORSION_EVEN_POWER] and B1 one of E[2^f]. Normalises E.
	/// </summary>
	internal void ChangeOfBasisMatrixTate(Ibz[][] mat, EcBasis B1, EcBasis B2, EcCurve E, int f) {
		ChangeOfBasisMatrixTateImpl(mat, B1, B2, E, f, false);
	}

	/// <summary>
	/// <c>id2iso_change_of_basis_matrix_tate_invert</c>: mat with (mat v) . B1 = [2^(TORSION_EVEN_POWER - f)] v . B2,
	/// for B1 a basis of E[2^TORSION_EVEN_POWER] and B2 one of E[2^f]. Normalises E.
	/// </summary>
	internal void ChangeOfBasisMatrixTateInvert(Ibz[][] mat, EcBasis B1, EcBasis B2, EcCurve E, int f) {
		ChangeOfBasisMatrixTateImpl(mat, B1, B2, E, f, true);
	}

	// ---- dim2id2iso.c ------------------------------------------------------------------------------------------
	/// <summary>
	/// <c>dim2id2iso_ideal_to_isogeny_qlapoty</c>: the codomain of the isogeny of ideal and the images of
	/// <c>basisEven</c> on it, through qlapoty (beta1 and d1 are its outputs) and the chain of length
	/// <c>QUAT_qlapoty_used_power_of_two</c> from E0 x E0. Returns false when the chain fails. C aborts the process
	/// when qlapoty fails (it does only for ideals with a very short equivalent); this throws instead.
	/// </summary>
	internal bool IdealToIsogenyQlapoty(QuatAlgElem beta1, Ibz d1, EcCurve codomain, EcBasis basis, QuatIdeal ideal, SQIsignPrng.Domain def) {
		QuatAlgElem theta = new QuatAlgElem();
		QuatAlgElem applyToBasis = new QuatAlgElem();
		Ibz d1Inv = new Ibz();
		Ibz twoE = new Ibz();
		ThetaKernelCouplePoints ker = new ThetaKernelCouplePoints(gf);
		ThetaCoupleCurve E0E0 = new ThetaCoupleCurve(gf);
		ThetaCoupleCurve thetaCodomain = new ThetaCoupleCurve(gf);
		// Compute norm equation of Qlapoty
		if (!qlapoty.Qlapoty(beta1, d1, theta, ideal, def)) {
			throw new System.InvalidOperationException("SQIsign qlapoty failed");
		}
		// Evaluate theta over the basis of E0
		mp.Mul2exp(twoE, Mp.CONST_ONE, f);
		mp.Invmod(d1Inv, d1, twoE);
		arith.ElemScalarMul(applyToBasis, d1Inv, theta);
		EcCurve curveE0 = CurveE0();
		EcBasis basisEven = BasisEven();
		EcBasis basisTemp = EcBasis.CopyOf(basisEven);
		EndomorphismApplicationEvenBasis(basisTemp, curveE0, applyToBasis, f, false);
		// Both are normalized to avoid extra scalar mults
		// B2 = E0_basis
		// basis_temp = norm(I1) * basis_temp
		HdTheta.CopyBasesToKernel(ker, basisTemp, basisEven);
		EcCurve.Copy(E0E0.E1, curveE0);
		EcCurve.Copy(E0E0.E2, curveE0);
		EcBasis.Copy(basisTemp, basisEven);
		// compute to be pushed: apply elem * d1^-1
		arith.ElemScalarMul(applyToBasis, d1Inv, beta1);
		EndomorphismApplicationEvenBasis(basisTemp, curveE0, applyToBasis, f, true);
		// the P2 components stay the point at infinity, which C sets with ec_point_init
		ThetaCouplePoint[] push = ThetaCouplePoint.NewArray(gf, 3);
		EcPoint.Copy(push[0].P1, basisTemp.P);
		EcPoint.Copy(push[1].P1, basisTemp.Q);
		EcPoint.Copy(push[2].P1, basisTemp.PmQ);
		if (!hd.ComputeAndEvalE2(usedTorsion, E0E0, ker, thetaCodomain, push, push.Length)) {
			return false;
		}
		// Because we fixed our theta structure, It is always E2
		EcPoint.Copy(basis.P, push[0].P2);
		EcPoint.Copy(basis.Q, push[1].P2);
		EcPoint.Copy(basis.PmQ, push[2].P2);
		EcCurve.Copy(codomain, thetaCodomain.E2);
		return true;
	}

	/// <summary>
	/// <c>dim2id2iso_arbitrary_isogeny_evaluation</c>: <c>idealToIsogenyQlapoty</c> without its quaternion outputs.
	/// </summary>
	internal bool ArbitraryIsogenyEvaluation(EcBasis basis, EcCurve codomain, QuatIdeal ideal, SQIsignPrng.Domain def) {
		return IdealToIsogenyQlapoty(new QuatAlgElem(), new Ibz(), codomain, basis, ideal, def);
	}
}

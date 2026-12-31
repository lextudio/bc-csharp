namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Lattices of O0-ideals, sampling from them, and norm equations in O0: port of
/// <c>src/quaternion/ref/lvlx/stdorder.c</c>, <c>lll_applications.c</c>, <c>quat_lattice_sample_from_ball</c> of
/// <c>lattice.c</c>, and <c>quat_to_lattice</c> and <c>quat_ideal_product_gram_matrix</c> of <c>ideal.c</c>.
/// </summary>
/// <remarks>
/// O0 is the maximal order with basis (1, i, (i+j)/2, (1+ij)/2). The response of a signature is sampled from a box
/// around the ball of a product of two ideals, the box being read off a dual-reduced basis (<see cref="LllDim4"/>); keys and
/// commitments use the reduced basis of an O0-ideal (<see cref="LllDim2"/>).
/// </remarks>
internal sealed partial class QuatLattices {
	private readonly Mp mp;

	private readonly QuatArith arith;

	private readonly LllDim2 lllDim2;

	private readonly LllDim4 lllDim4;

	/// <summary><c>QUATALG_PINFTY.p</c>.</summary>
	private readonly Ibz p;

	/// <summary><c>MAXORD_O0</c>: read only.</summary>
	internal readonly QuatLattice maxordO0;

	/// <summary><c>QUAT_primality_num_iter</c>.</summary>
	private readonly int primalityNumIter;

	internal QuatLattices(Mp mp, QuatArith arith, LllDim2 lllDim2, LllDim4 lllDim4, Ibz p, int primalityNumIter) {
		this.mp = mp;
		this.arith = arith;
		this.lllDim2 = lllDim2;
		this.lllDim4 = lllDim4;
		this.p = p;
		this.primalityNumIter = primalityNumIter;
		this.maxordO0 = new QuatLattice();
		O0Set(maxordO0);
	}

	// ---- stdorder.c --------------------------------------------------------------------------------------------
	/// <summary><c>quat_lattice_O0_set</c>: O0 = (1, i, (i+j)/2, (1+ij)/2).</summary>
	internal void O0Set(QuatLattice o0) {
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				mp.Set(o0.basis[i][j], 0, 0);
			}
		}
		mp.Set(o0.denom, 2, 3);
		mp.Set(o0.basis[0][0], 2, 3);
		mp.Set(o0.basis[1][1], 2, 3);
		mp.Set(o0.basis[2][2], 1, 2);
		mp.Set(o0.basis[1][2], 1, 2);
		mp.Set(o0.basis[3][3], 1, 2);
		mp.Set(o0.basis[0][3], 1, 2);
	}

	/// <summary><c>quat_mod_O0</c>: x reduced modulo mod O0 (x must lie in O0); red may be x.</summary>
	internal void ModO0(QuatAlgElem red, QuatAlgElem x, Ibz mod) {
		Ibz[] coords = Ibz.Vec(4);
		ChangeToO0Basis(coords, x);
		mp.Mod(coords[0], coords[0], mod);
		mp.Mod(coords[1], coords[1], mod);
		mp.Mod(coords[2], coords[2], mod);
		mp.Mod(coords[3], coords[3], mod);
		mp.Copy(red.denom, maxordO0.denom);
		arith.Mat4x4Eval(red.coord, maxordO0.basis, coords);
		int lenN = mod.bitlen;
		mp.SetBound(red.coord[0], lenN + 2);
		mp.SetBound(red.coord[1], lenN + 2);
		mp.SetBound(red.coord[2], lenN + 2);
		mp.SetBound(red.coord[3], lenN + 2);
	}

	/// <summary>
	/// <c>quat_represent_integer</c>: a primitive gamma in O0 of the odd norm n_gamma, as x + yi + zj + tij with z, t
	/// drawn from domain and x^2 + y^2 = n_gamma - p (z^2 + t^2) solved by Cornacchia when that is a prime; returns
	/// whether one was found within about n_gamma / p tries.
	/// </summary>
	internal bool RepresentInteger(QuatAlgElem gamma, Ibz nGamma, SQIsignPrng.Domain domain) {
		bool found = false;
		Ibz cornacchiaTarget = new Ibz();
		Ibz bound = new Ibz();
		Ibz sqBound = new Ibz();
		Ibz temp = new Ibz();
		Ibz[] coeffs = Ibz.Vec(4);
		int bitBound = Mp.Bitsize(p);
		Ibz counter = new Ibz();
		mp.Mul(temp, p, p);
		mp.SqrtFloor(temp, temp);
		mp.Div(counter, temp, nGamma, temp);
		mp.SetBound(counter, bitBound);
		mp.Div(sqBound, bound, nGamma, p);
		mp.Sub(sqBound, sqBound, Mp.CONST_ONE);
		mp.SetBound(sqBound, bitBound);
		mp.SqrtFloor(bound, sqBound);
		while (!found && Mp.Cmp(counter, Mp.CONST_ZERO) != 0) {
			mp.Sub(counter, counter, Mp.CONST_ONE);
			mp.SetBound(counter, bitBound);
			mp.RandInterval(coeffs[2], Mp.CONST_ONE, bound, domain);
			mp.Mul(cornacchiaTarget, coeffs[2], coeffs[2]);
			mp.Mul(temp, cornacchiaTarget, p);
			mp.Sub(temp, nGamma, temp);
			mp.Div(temp, sqBound, temp, p);
			mp.SetBound(temp, bitBound);
			mp.SqrtFloor(temp, temp);
			if (Mp.Cmp(temp, Mp.CONST_ZERO) == 0) {
				continue;
			}
			mp.RandInterval(coeffs[3], Mp.CONST_ONE, temp, domain);
			mp.Mul(temp, coeffs[3], coeffs[3]);
			mp.Add(cornacchiaTarget, cornacchiaTarget, temp);
			mp.Mul(cornacchiaTarget, cornacchiaTarget, p);
			mp.Sub(cornacchiaTarget, nGamma, cornacchiaTarget);
			mp.SetBound(cornacchiaTarget, nGamma.bitlen);
			if (mp.ProbabPrime(cornacchiaTarget, primalityNumIter, domain.def)) {
				found = arith.CornacchiaPrime(coeffs[0], coeffs[1], cornacchiaTarget);
			}
			else {
				found = false;
			}
			if (found) {
				for (int i = 0; i < 2; i++) {
					mp.SetBound(coeffs[i], cornacchiaTarget.bitlen / 2 + 2);
				}
			}
		}
		if (found) {
			mp.Copy(gamma.coord[0], coeffs[0]);
			mp.Copy(gamma.coord[1], coeffs[1]);
			mp.Copy(gamma.coord[2], coeffs[2]);
			mp.Copy(gamma.coord[3], coeffs[3]);
			mp.Set(gamma.denom, 1, 2);
		}
		return found;
	}

	/// <summary><c>quat_change_to_O0_basis</c>: the coordinates of el (in O0) on (1, i, (i+j)/2, (1+ij)/2).</summary>
	internal void ChangeToO0Basis(Ibz[] vec, QuatAlgElem el) {
		Ibz tmp = new Ibz();
		mp.Copy(vec[2], el.coord[2]);
		mp.Mul2exp(vec[2], vec[2], 1);
		mp.Copy(vec[3], el.coord[3]);
		mp.Mul2exp(vec[3], vec[3], 1);
		mp.Sub(vec[0], el.coord[0], el.coord[3]);
		mp.Sub(vec[1], el.coord[1], el.coord[2]);
		mp.Div(vec[0], tmp, vec[0], el.denom);
		mp.Div(vec[1], tmp, vec[1], el.denom);
		mp.Div(vec[2], tmp, vec[2], el.denom);
		mp.Div(vec[3], tmp, vec[3], el.denom);
	}

	// ---- ideal.c: the lattice of an ideal and the Gram matrix of a product ---------------------------------------
	/// <summary><c>quat_to_lattice</c>: the inert-HNF basis (over the denominator 2) of the ideal.</summary>
	internal void ToLattice(QuatLattice lattice, QuatIdeal ideal) {
		O0Set(lattice);
		mp.Mul2exp(lattice.basis[0][0], ideal.norm, 1);
		mp.SetBound(lattice.basis[0][0], ideal.norm.bitlen + 1);
		mp.Copy(lattice.basis[1][1], lattice.basis[0][0]);
		mp.Set(lattice.basis[2][2], 1, 2);
		mp.Mul2exp(lattice.basis[0][2], ideal.x, 1);
		mp.Mul2exp(lattice.basis[1][2], ideal.y, 1);
		mp.SetBound(lattice.basis[0][2], ideal.norm.bitlen + 1);
		mp.SetBound(lattice.basis[1][2], ideal.norm.bitlen + 1);
		mp.Add(lattice.basis[1][2], lattice.basis[1][2], Mp.CONST_ONE);
		mp.Copy(lattice.basis[1][3], lattice.basis[0][2]);
		mp.Sub(lattice.basis[0][3], lattice.basis[0][0], lattice.basis[1][2]);
		mp.SetBound(lattice.basis[0][3], ideal.norm.bitlen + 1);
	}

	/// <summary>
	/// <c>quat_ideal_product_gram_matrix</c>: the Gram matrix, divided by the norm, of a lattice exactly as
	/// <c>QuatIdeals.mulO0</c> outputs it.
	/// </summary>
	internal void ProductGramMatrix(Ibz[][] gram, QuatLattice lat) {
		Ibz tmp = new Ibz();
		Ibz r = new Ibz();
		Ibz s = new Ibz();
		Ibz t = new Ibz();
		Ibz ax2 = new Ibz();
		Ibz bx2 = new Ibz();
		Ibz nanb = new Ibz();
		Ibz ay = new Ibz();
		Ibz by = new Ibz();
		arith.Mat4x4Zero(gram);
		mp.Sub(ax2, lat.basis[0][2], lat.basis[1][3]);
		mp.Add(bx2, lat.basis[0][2], lat.basis[1][3]);
		mp.Div2exp(ax2, ax2, 1);
		mp.Div2exp(bx2, bx2, 1);
		mp.Add(by, lat.basis[0][3], lat.basis[1][2]);
		mp.Neg(by, by);
		mp.Sub(ay, lat.basis[1][2], lat.basis[0][3]);
		mp.Div2exp(ay, ay, 1);
		mp.Div2exp(by, by, 1);
		mp.Div2exp(nanb, lat.basis[0][0], 1);
		mp.Copy(gram[1][1], lat.basis[0][0]);
		mp.Copy(gram[0][0], gram[1][1]);
		mp.Add(tmp, ax2, bx2);
		mp.Mul(gram[2][2], tmp, tmp);
		mp.Sub(tmp, ay, by);
		mp.Mul(tmp, tmp, tmp);
		mp.Add(gram[2][2], gram[2][2], tmp);
		mp.Add(gram[2][2], gram[2][2], p);
		mp.Div(gram[2][2], tmp, gram[2][2], gram[0][0]);
		mp.Mul(r, ay, by);
		mp.Mul(s, ax2, bx2);
		mp.Add(tmp, ax2, by);
		mp.Add(t, bx2, ay);
		mp.Mul(t, t, tmp);
		mp.Sub(gram[3][3], r, s);
		mp.Div(gram[3][3], tmp, gram[3][3], nanb);
		mp.Mul2exp(gram[3][3], gram[3][3], 1);
		mp.Add(gram[3][3], gram[3][3], gram[2][2]);
		mp.Add(gram[2][3], r, s);
		mp.Sub(gram[2][3], gram[2][3], t);
		mp.Div(gram[2][3], tmp, gram[2][3], nanb);
		mp.Add(gram[0][2], ax2, bx2);
		mp.Add(gram[0][3], ay, by);
		mp.Neg(gram[0][3], gram[0][3]);
		mp.Sub(gram[1][2], ay, by);
		mp.Sub(gram[1][3], bx2, ax2);
		int upper = nanb.bitlen;
		if (Mp.Bitsize(p) > upper) {
			upper = Mp.Bitsize(p);
		}
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j <= i; j++) {
				mp.SetBound(gram[j][i], upper + 5);
				if (i != j) {
					mp.Copy(gram[i][j], gram[j][i]);
				}
			}
		}
	}

	// ---- lll_applications.c ------------------------------------------------------------------------------------
	/// <summary>
	/// <c>quat_ideal_reduce_basis</c>: the reduced basis (v1, i v1, v2, i v2 over the denominator 2) of the ideal's
	/// lattice, with the bounds the C code sets.
	/// </summary>
	internal void IdealReduceBasis(QuatLattice reduced, QuatIdeal ideal) {
		QuatLattice ipt = new QuatLattice();
		ToLattice(ipt, ideal);
		int bound = ideal.norm.bitlen + 2;
		lllDim2.ReduceO0Ideal(reduced, ipt, bound);
		mp.Set(reduced.denom, 2, 3);
		int pBits = Mp.Bitsize(p);
		int nBits = ideal.norm.bitlen;
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				int b = 1 + (((i < 2) ? pBits : 0) + nBits) / 2;
				mp.SetBoundCt(reduced.basis[i][j], b);
			}
		}
		for (int j = 0; j < 2; j++) {
			int b = 1 + ((pBits / 2 + nBits) / 2) + 1;
			mp.SetBoundCt(reduced.basis[j][0], b);
		}
		for (int j = 2; j < 4; j++) {
			int b = 1 + (-pBits / 2 + nBits) + 1;
			if (b < 1) {
				b = 1;
			}
			mp.SetBoundCt(reduced.basis[j][0], b);
		}
	}

	/// <summary>
	/// <c>quat_lattice_bound_parallelogram</c>: the parallelogram x U with |x_i| &lt;= box_i around the ball of the
	/// given radius of the product lattice lat (radius relative to its Gram matrix divided by 2N); returns false when
	/// the box holds only the origin.
	/// </summary>
	internal bool BoundParallelogram(Ibz[] box, Ibz[][] U, QuatLattice lat, Ibz radius) {
		QuatLattice reduced = new QuatLattice();
		Ibz[][] ainv = Ibz.Mat(4, 4);
		Ibz[] gramDiag = Ibz.Vec(4);
		Ibz num = new Ibz();
		Ibz den = new Ibz();
		Ibz rem = new Ibz();
		lllDim4.DualReduceIdeal(reduced, gramDiag, ainv, lat, p);
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				mp.Copy(U[i][j], ainv[j][i]);
			}
		}
		mp.Mul(den, lat.basis[0][0], p);
		bool trivial = true;
		for (int i = 0; i < 4; i++) {
			mp.Mul(num, gramDiag[i], radius);
			mp.Div(num, rem, num, den);
			mp.SqrtFloor(box[i], num);
			trivial &= Mp.IsZero(box[i]);
		}
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				mp.SetBound(U[i][j], Mp.Bitsize(U[i][j]) + 1);
			}
		}
		for (int i = 0; i < 4; i++) {
			mp.SetBound(box[i], Mp.Bitsize(box[i]) + 1);
		}
		return !trivial;
	}

	// ---- lattice.c: sampling -----------------------------------------------------------------------------------
	/// <summary>
	/// How many candidates <c>sampleFromBall</c> draws before it gives up. For a key from key generation about one
	/// candidate in ten is accepted, so this is far more than it needs; a private key that did not come from key
	/// generation can leave none inside the ball.
	/// </summary>
	private const int MAX_BALL_SAMPLES = 1 << 12;

	/// <summary>
	/// <c>quat_lattice_sample_from_ball</c>: a non-zero element of the product lattice (as <c>QuatIdeals.mulO0</c>
	/// outputs it) of norm at most radius times its norm, uniform by rejection from the bounding parallelogram, the
	/// rejection also discarding elements whose norm quotient is even; res_ideal_norm (may be null) receives that
	/// quotient. Returns false when the ball holds only 0, and throws an <c>IllegalStateException</c> when
	/// <c>MAX_BALL_SAMPLES</c> candidates in a row are rejected.
	/// </summary>
	internal bool SampleFromBall(QuatAlgElem res, Ibz resIdealNorm, QuatLattice lattice, Ibz radius, SQIsignPrng.Domain domain) {
		Ibz[] box = Ibz.Vec(4);
		QuatLattice lat = new QuatLattice();
		Ibz[][] U = Ibz.Mat(4, 4);
		Ibz[][] G = Ibz.Mat(4, 4);
		Ibz[] x = Ibz.Vec(4);
		Ibz rad = new Ibz();
		Ibz tmp = new Ibz();
		Ibz d2 = new Ibz();
		arith.Mat4x4Copy(lat.basis, lattice.basis);
		mp.Copy(lat.denom, lattice.denom);
		mp.Mul(d2, lat.denom, lat.denom);
		ProductGramMatrix(G, lat);
		mp.Mul2exp(rad, radius, 1);
		bool ok = BoundParallelogram(box, U, lat, rad);
		if (!ok) {
			return false;
		}
		int tries = 0;
		do {
			if (++tries > MAX_BALL_SAMPLES) {
				throw new System.InvalidOperationException("SQIsign sampling: no element found in the ball");
			}
			for (int i = 0; i < 4; i++) {
				if (Mp.IsZero(box[i])) {
					mp.Copy(x[i], Mp.CONST_ZERO);
				}
				else {
					mp.Mul2exp(tmp, box[i], 1);
					mp.RandInterval(x[i], Mp.CONST_ZERO, tmp, domain);
					mp.Sub(x[i], x[i], box[i]);
					mp.SetBound(x[i], box[i].bitlen);
				}
			}
			arith.Mat4x4EvalT(x, x, U);
			arith.QfEval(tmp, G, x);
		} while (Mp.Get(tmp) % 4 == 0 || Mp.Cmp(tmp, rad) > 0);
		if (resIdealNorm != null) {
			mp.Div2exp(resIdealNorm, tmp, 1);
		}
		arith.Mat4x4Eval(res.coord, lat.basis, x);
		mp.Copy(res.denom, lat.denom);
		arith.Normalize(res);
		mp.SetBound(res.denom, 3);
		for (int i = 0; i < 4; i++) {
			mp.SetBound(res.coord[i], (radius.bitlen + lat.basis[0][0].bitlen) / 2 + res.denom.bitlen + 3);
		}
		if (resIdealNorm != null) {
			mp.SetBound(resIdealNorm, radius.bitlen);
		}
		return true;
	}
}

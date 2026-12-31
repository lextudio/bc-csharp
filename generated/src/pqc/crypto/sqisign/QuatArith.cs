namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Arithmetic on quaternions, integer vectors and matrices, and Gaussian integers: port of
/// <c>src/quaternion/ref/lvlx/algebra.c</c>, <c>dim2.c</c>, <c>dim4.c</c>, <c>integers.c</c> and of
/// <c>quat_lattice_contains</c> from <c>lattice.c</c>, as far as the protocol uses them.
/// </summary>
/// <remarks>
/// The algebra is B(-1, -p) with i^2 = -1, j^2 = -p, k = ij. Vectors are <c>Ibz[]</c> and matrices <c>Ibz[][]</c>
/// (row-major); every function goes through <see cref="Mp"/> in the C order of operations, so the bounds of the results are
/// those of the C code. Outputs may alias inputs wherever the C code allows it.
/// </remarks>
internal sealed partial class QuatArith {
	private readonly Mp mp;

	/// <summary><c>QUATALG_PINFTY.p</c>.</summary>
	private readonly Ibz p;

	private readonly LllDim2 lllDim2;

	internal QuatArith(Mp mp, Ibz p, LllDim2 lllDim2) {
		this.mp = mp;
		this.p = p;
		this.lllDim2 = lllDim2;
	}

	// ---- algebra.c ---------------------------------------------------------------------------------------------
	/// <summary><c>quat_alg_coord_mul</c>: the product of two coordinate vectors in the algebra.</summary>
	internal void CoordMul(Ibz[] res, Ibz[] a, Ibz[] b) {
		Ibz prod = new Ibz();
		Ibz[] sum = Ibz.Vec(4);
		mp.Set(prod, 0, 0);
		for (int i = 0; i < 4; i++) {
			mp.Set(sum[i], 0, 0);
		}
		// 1 coordinate
		mp.Mul(prod, a[2], b[2]);
		mp.Sub(sum[0], sum[0], prod);
		mp.Mul(prod, a[3], b[3]);
		mp.Sub(sum[0], sum[0], prod);
		mp.Mul(sum[0], sum[0], p);
		mp.Mul(prod, a[0], b[0]);
		mp.Add(sum[0], sum[0], prod);
		mp.Mul(prod, a[1], b[1]);
		mp.Sub(sum[0], sum[0], prod);
		// i coordinate
		mp.Mul(prod, a[2], b[3]);
		mp.Add(sum[1], sum[1], prod);
		mp.Mul(prod, a[3], b[2]);
		mp.Sub(sum[1], sum[1], prod);
		mp.Mul(sum[1], sum[1], p);
		mp.Mul(prod, a[0], b[1]);
		mp.Add(sum[1], sum[1], prod);
		mp.Mul(prod, a[1], b[0]);
		mp.Add(sum[1], sum[1], prod);
		// j coordinate
		mp.Mul(prod, a[0], b[2]);
		mp.Add(sum[2], sum[2], prod);
		mp.Mul(prod, a[2], b[0]);
		mp.Add(sum[2], sum[2], prod);
		mp.Mul(prod, a[1], b[3]);
		mp.Sub(sum[2], sum[2], prod);
		mp.Mul(prod, a[3], b[1]);
		mp.Add(sum[2], sum[2], prod);
		// ij coordinate
		mp.Mul(prod, a[0], b[3]);
		mp.Add(sum[3], sum[3], prod);
		mp.Mul(prod, a[3], b[0]);
		mp.Add(sum[3], sum[3], prod);
		mp.Mul(prod, a[2], b[1]);
		mp.Sub(sum[3], sum[3], prod);
		mp.Mul(prod, a[1], b[2]);
		mp.Add(sum[3], sum[3], prod);
		for (int i = 0; i < 4; i++) {
			mp.Copy(res[i], sum[i]);
		}
	}

	/// <summary><c>quat_alg_equal_denom</c>: res_a = a and res_b = b over their common denominator.</summary>
	internal void EqualDenom(QuatAlgElem resA, QuatAlgElem resB, QuatAlgElem a, QuatAlgElem b) {
		Ibz gcd = new Ibz();
		Ibz r = new Ibz();
		mp.Gcd(gcd, a.denom, b.denom);
		mp.Div(resA.denom, r, a.denom, gcd);
		mp.Div(resB.denom, r, b.denom, gcd);
		for (int i = 0; i < 4; i++) {
			mp.Mul(resA.coord[i], a.coord[i], resB.denom);
			mp.Mul(resB.coord[i], b.coord[i], resA.denom);
		}
		mp.Mul(resA.denom, resA.denom, resB.denom);
		mp.Mul(resB.denom, resA.denom, gcd);
		mp.Mul(resA.denom, resA.denom, gcd);
	}

	/// <summary><c>quat_alg_add</c>.</summary>
	internal void Add(QuatAlgElem res, QuatAlgElem a, QuatAlgElem b) {
		QuatAlgElem resA = new QuatAlgElem();
		QuatAlgElem resB = new QuatAlgElem();
		EqualDenom(resA, resB, a, b);
		mp.Copy(res.denom, resA.denom);
		Vec4Add(res.coord, resA.coord, resB.coord);
	}

	/// <summary><c>quat_alg_mul</c>: res = a b.</summary>
	internal void Mul(QuatAlgElem res, QuatAlgElem a, QuatAlgElem b) {
		mp.Mul(res.denom, a.denom, b.denom);
		CoordMul(res.coord, a.coord, b.coord);
	}

	/// <summary>
	/// <c>quat_alg_norm</c>: the reduced norm of a as a reduced fraction num / denom, both non-negative.
	/// </summary>
	internal void Norm(Ibz resNum, Ibz resDenom, QuatAlgElem a) {
		Ibz r = new Ibz();
		Ibz g = new Ibz();
		Ibz norm = new Ibz();
		Ibz nd = new Ibz();
		mp.Mul(nd, a.coord[2], a.coord[2]);
		mp.Mul(norm, a.coord[3], a.coord[3]);
		mp.Add(norm, norm, nd);
		mp.Mul(norm, norm, p);
		mp.Mul(nd, a.coord[0], a.coord[0]);
		mp.Add(norm, norm, nd);
		mp.Mul(nd, a.coord[1], a.coord[1]);
		mp.Add(norm, norm, nd);
		mp.Mul(nd, a.denom, a.denom);
		mp.Gcd(g, norm, nd);
		mp.Div(resNum, r, norm, g);
		mp.Div(resDenom, r, nd, g);
		mp.Abs(resDenom, resDenom);
		mp.Abs(resNum, resNum);
	}

	/// <summary><c>quat_alg_conj</c>: the standard involution.</summary>
	internal void Conj(QuatAlgElem conj, QuatAlgElem x) {
		mp.Copy(conj.denom, x.denom);
		mp.Copy(conj.coord[0], x.coord[0]);
		mp.Neg(conj.coord[1], x.coord[1]);
		mp.Neg(conj.coord[2], x.coord[2]);
		mp.Neg(conj.coord[3], x.coord[3]);
	}

	/// <summary>
	/// <c>quat_alg_make_primitive</c>: x = content * (primitiveX in the basis of order); order must have a triangular
	/// basis containing x.
	/// </summary>
	internal void MakePrimitive(Ibz[] primitiveX, Ibz content, QuatAlgElem x, QuatLattice order) {
		LatticeContains(primitiveX, order, x);
		Vec4Content(content, primitiveX);
		if (!Mp.IsZero(content)) {
			Ibz r = new Ibz();
			for (int i = 0; i < 4; i++) {
				mp.Div(primitiveX[i], r, primitiveX[i], content);
			}
		}
	}

	/// <summary><c>quat_alg_normalize</c>: divide out the content and make the denominator positive.</summary>
	internal void Normalize(QuatAlgElem x) {
		Ibz gcd = new Ibz();
		Ibz sign = new Ibz();
		Ibz r = new Ibz();
		Vec4Content(gcd, x.coord);
		mp.Gcd(gcd, gcd, x.denom);
		mp.Div(x.denom, r, x.denom, gcd);
		Vec4ScalarDiv(x.coord, gcd, x.coord);
		mp.Set(sign, Mp.Cmp(Mp.CONST_ZERO, x.denom) < 0 ? 1 : -1, 2);
		Vec4ScalarMul(x.coord, sign, x.coord);
		mp.Mul(x.denom, sign, x.denom);
	}

	/// <summary><c>quat_alg_elem_set</c>.</summary>
	internal void ElemSet(QuatAlgElem elem, int denom, int c0, int c1, int c2, int c3) {
		mp.Set(elem.coord[0], c0, 32);
		mp.Set(elem.coord[1], c1, 32);
		mp.Set(elem.coord[2], c2, 32);
		mp.Set(elem.coord[3], c3, 32);
		mp.Set(elem.denom, denom, 32);
	}

	/// <summary><c>quat_alg_elem_copy</c>.</summary>
	internal void ElemCopy(QuatAlgElem copy, QuatAlgElem copied) {
		mp.Copy(copy.denom, copied.denom);
		for (int i = 0; i < 4; i++) {
			mp.Copy(copy.coord[i], copied.coord[i]);
		}
	}

	/// <summary><c>quat_alg_elem_is_zero</c>.</summary>
	internal static bool ElemIsZero(QuatAlgElem x) {
		return Vec4IsZero(x.coord);
	}

	/// <summary><c>quat_alg_elem_scalar_mul</c>: prod = scalar * elem, without normalising.</summary>
	internal void ElemScalarMul(QuatAlgElem prod, Ibz scalar, QuatAlgElem elem) {
		for (int i = 0; i < 4; i++) {
			mp.Mul(prod.coord[i], elem.coord[i], scalar);
		}
		mp.Copy(prod.denom, elem.denom);
	}

	// ---- dim2.c ------------------------------------------------------------------------------------------------
	/// <summary><c>ibz_vec_2_set</c>.</summary>
	internal void Vec2Set(Ibz[] vec, int a0, int a1) {
		mp.Set(vec[0], a0, 32);
		mp.Set(vec[1], a1, 32);
	}

	/// <summary><c>ibz_mat_2x2_copy</c>.</summary>
	internal void Mat2x2Copy(Ibz[][] copy, Ibz[][] copied) {
		mp.Copy(copy[0][0], copied[0][0]);
		mp.Copy(copy[0][1], copied[0][1]);
		mp.Copy(copy[1][0], copied[1][0]);
		mp.Copy(copy[1][1], copied[1][1]);
	}

	/// <summary><c>ibz_mat_2x2_eval</c>: res = mat * vec.</summary>
	internal void Mat2x2Eval(Ibz[] res, Ibz[][] mat, Ibz[] vec) {
		Ibz prod = new Ibz();
		Ibz[] matvec = Ibz.Vec(2);
		mp.Mul(prod, mat[0][0], vec[0]);
		mp.Copy(matvec[0], prod);
		mp.Mul(prod, mat[0][1], vec[1]);
		mp.Add(matvec[0], matvec[0], prod);
		mp.Mul(prod, mat[1][0], vec[0]);
		mp.Copy(matvec[1], prod);
		mp.Mul(prod, mat[1][1], vec[1]);
		mp.Add(matvec[1], matvec[1], prod);
		mp.Copy(res[0], matvec[0]);
		mp.Copy(res[1], matvec[1]);
	}

	/// <summary><c>ibz_mat_2x2_mul</c>: prod = a * b.</summary>
	internal void Mat2x2Mul(Ibz[][] prod, Ibz[][] a, Ibz[][] b) {
		Ibz mul = new Ibz();
		Ibz[][] sums = Ibz.Mat(2, 2);
		for (int i = 0; i < 2; i++) {
			for (int j = 0; j < 2; j++) {
				mp.Set(sums[i][j], 0, 0);
			}
		}
		for (int i = 0; i < 2; i++) {
			for (int j = 0; j < 2; j++) {
				for (int k = 0; k < 2; k++) {
					mp.Mul(mul, a[i][k], b[k][j]);
					mp.Add(sums[i][j], sums[i][j], mul);
				}
			}
		}
		for (int i = 0; i < 2; i++) {
			for (int j = 0; j < 2; j++) {
				mp.Copy(prod[i][j], sums[i][j]);
			}
		}
	}

	/// <summary>
	/// <c>ibz_mat_2x2_inv_with_det_as_denom</c>: inv = the adjugate of mat (when the determinant is not zero) and det;
	/// either output may be null.
	/// </summary>
	internal bool Mat2x2InvWithDetAsDenom(Ibz[][] inv, Ibz det, Ibz[][] mat) {
		Ibz deti = new Ibz();
		Ibz prod = new Ibz();
		mp.Mul(deti, mat[0][0], mat[1][1]);
		mp.Mul(prod, mat[0][1], mat[1][0]);
		mp.Sub(deti, deti, prod);
		bool res = !Mp.IsZero(deti);
		if (res && inv != null) {
			mp.Copy(prod, mat[0][0]);
			mp.Copy(inv[0][0], mat[1][1]);
			mp.Copy(inv[1][1], prod);
			mp.Neg(inv[1][0], mat[1][0]);
			mp.Neg(inv[0][1], mat[0][1]);
		}
		if (det != null) {
			mp.Copy(det, deti);
		}
		return res;
	}

	/// <summary><c>ibz_mat_2x2_inv_mod</c>: inv = mat^-1 mod m, the zero matrix when it does not exist.</summary>
	internal bool Mat2x2InvMod(Ibz[][] inv, Ibz[][] mat, Ibz m) {
		Ibz det = new Ibz();
		Ibz prod = new Ibz();
		mp.Mul(det, mat[0][0], mat[1][1]);
		mp.Mod(det, det, m);
		mp.Mul(prod, mat[0][1], mat[1][0]);
		mp.Sub(det, det, prod);
		mp.Mod(det, det, m);
		bool res = mp.Invmod(det, det, m);
		mp.Set(prod, res ? 1 : 0, 2);
		mp.Mul(det, det, prod);
		mp.Copy(prod, mat[0][0]);
		mp.Copy(inv[0][0], mat[1][1]);
		mp.Copy(inv[1][1], prod);
		mp.Neg(inv[1][0], mat[1][0]);
		mp.Neg(inv[0][1], mat[0][1]);
		for (int i = 0; i < 2; i++) {
			for (int j = 0; j < 2; j++) {
				mp.Mul(inv[i][j], inv[i][j], det);
				mp.Mod(inv[i][j], inv[i][j], m);
			}
		}
		return res;
	}

	/// <summary>
	/// <c>ibz_mat_2x2_normalize</c> (NormalizeMatrix): for entries in [0, 2^e), negate the matrix modulo 2^e when its
	/// first entry that is neither 0 nor 2^(e-1) is above 2^(e-1). As in C, the negation is 2^e - m without a
	/// reduction, so a zero entry becomes 2^e.
	/// </summary>
	internal void Mat2x2Normalize(Ibz[][] mat, int e) {
		Ibz tmp = new Ibz();
		mp.Mul2exp(tmp, Mp.CONST_ONE, e - 1);
		for (int i = 0; i < 2; ++i) {
			for (int j = 0; j < 2; ++j) {
				if (Mp.IsZero(mat[i][j])) {
					continue;
				}
				int r = Mp.Cmp(mat[i][j], tmp);
				if (r < 0) {
					return;
				}
				if (r > 0) {
					mp.Mul2exp(tmp, tmp, 1);
					for (int k = 0; k < 2; ++k) {
						for (int l = 0; l < 2; ++l) {
							mp.Sub(mat[k][l], tmp, mat[k][l]);
						}
					}
					return;
				}
			}
		}
	}

	/// <summary><c>ibz_vec_2_sub</c>.</summary>
	internal void Vec2Sub(Ibz[] diff, Ibz[] a, Ibz[] b) {
		mp.Sub(diff[0], a[0], b[0]);
		mp.Sub(diff[1], a[1], b[1]);
	}

	/// <summary><c>ibz_vec_2_copy</c>.</summary>
	internal void Vec2Copy(Ibz[] copy, Ibz[] copied) {
		mp.Copy(copy[0], copied[0]);
		mp.Copy(copy[1], copied[1]);
	}

	/// <summary><c>ibz_vec_2_is_zero</c>.</summary>
	internal static bool Vec2IsZero(Ibz[] x) {
		return Mp.IsZero(x[0]) && Mp.IsZero(x[1]);
	}

	/// <summary><c>ibz_vec_2_gaussian_mul</c>: prod = a b in Z[i], with Gauss's three products.</summary>
	internal void GaussianMul(Ibz[] prod, Ibz[] a, Ibz[] b) {
		Ibz r = new Ibz();
		Ibz s = new Ibz();
		Ibz t = new Ibz();
		mp.Add(r, a[0], a[1]);
		mp.Sub(s, a[0], a[1]);
		mp.Add(t, b[0], b[1]);
		mp.Mul(r, r, b[0]);
		mp.Mul(s, s, b[1]);
		mp.Mul(t, t, a[1]);
		mp.Sub(prod[0], r, t);
		mp.Add(prod[1], t, s);
	}

	/// <summary>
	/// <c>ibz_vec_2_gaussian_euclidean_division</c>: a = q b + r in Z[i] with q = round(a conj(b) / N(b))
	/// coordinatewise (halves rounded towards zero); q or r may be null.
	/// </summary>
	internal void GaussianEuclideanDivision(Ibz[] q, Ibz[] r, Ibz[] a, Ibz[] b) {
		Ibz n = new Ibz();
		Ibz[] tmpQ = Ibz.Vec(2);
		Ibz[] prod = Ibz.Vec(2);
		Ibz[] tmpR = Ibz.Vec(2);
		SumTwoSquares(n, b[0], b[1]);
		Vec2Copy(tmpQ, b);
		mp.Neg(tmpQ[1], tmpQ[1]);
		GaussianMul(tmpQ, tmpQ, a);
		RoundedDiv(tmpQ[1], tmpQ[1], n);
		RoundedDiv(tmpQ[0], tmpQ[0], n);
		GaussianMul(prod, tmpQ, b);
		Vec2Sub(tmpR, a, prod);
		int maxA = a[1].bitlen;
		if (a[0].bitlen > maxA) {
			maxA = a[0].bitlen;
		}
		mp.SetBound(tmpR[0], b[0].bitlen);
		mp.SetBound(tmpR[1], b[1].bitlen);
		mp.SetBound(tmpQ[0], maxA);
		mp.SetBound(tmpQ[1], maxA);
		if (r != null) {
			Vec2Copy(r, tmpR);
		}
		if (q != null) {
			Vec2Copy(q, tmpQ);
		}
	}

	/// <summary>
	/// <c>ibz_vec_2_gaussian_gcd</c>: a gcd of a and b in Z[i] by Euclid's algorithm; not both may be 0.
	/// </summary>
	internal void GaussianGcd(Ibz[] gcd, Ibz[] a, Ibz[] b) {
		Ibz[] q = Ibz.Vec(2);
		Ibz[] r = Ibz.Vec(2);
		Vec2Copy(r, b);
		Vec2Copy(q, a);
		if (Vec2IsZero(a)) {
			Vec2Copy(r, a);
			Vec2Copy(q, b);
		}
		while (!Vec2IsZero(r)) {
			GaussianEuclideanDivision(null, q, q, r);
			mp.Swap(q[0], r[0]);
			mp.Swap(q[1], r[1]);
		}
		Vec2Copy(gcd, q);
	}

	// ---- dim4.c ------------------------------------------------------------------------------------------------
	/// <summary><c>ibz_vec_4_set</c>.</summary>
	internal void Vec4Set(Ibz[] vec, int c0, int c1, int c2, int c3) {
		mp.Set(vec[0], c0, 32);
		mp.Set(vec[1], c1, 32);
		mp.Set(vec[2], c2, 32);
		mp.Set(vec[3], c3, 32);
	}

	/// <summary><c>ibz_vec_4_copy</c>.</summary>
	internal void Vec4Copy(Ibz[] copy, Ibz[] copied) {
		for (int i = 0; i < 4; i++) {
			mp.Copy(copy[i], copied[i]);
		}
	}

	/// <summary><c>ibz_vec_4_copy_ibz</c>.</summary>
	internal void Vec4CopyIbz(Ibz[] res, Ibz c0, Ibz c1, Ibz c2, Ibz c3) {
		mp.Copy(res[0], c0);
		mp.Copy(res[1], c1);
		mp.Copy(res[2], c2);
		mp.Copy(res[3], c3);
	}

	/// <summary><c>ibz_vec_4_content</c>: the gcd of the entries.</summary>
	internal void Vec4Content(Ibz content, Ibz[] v) {
		mp.Gcd(content, v[0], v[1]);
		mp.Gcd(content, v[2], content);
		mp.Gcd(content, v[3], content);
	}

	/// <summary><c>ibz_vec_4_add</c>.</summary>
	internal void Vec4Add(Ibz[] res, Ibz[] a, Ibz[] b) {
		for (int i = 0; i < 4; i++) {
			mp.Add(res[i], a[i], b[i]);
		}
	}

	/// <summary><c>ibz_vec_4_sub</c>.</summary>
	internal void Vec4Sub(Ibz[] res, Ibz[] a, Ibz[] b) {
		for (int i = 0; i < 4; i++) {
			mp.Sub(res[i], a[i], b[i]);
		}
	}

	/// <summary><c>ibz_vec_4_is_zero</c>.</summary>
	internal static bool Vec4IsZero(Ibz[] x) {
		for (int i = 0; i < 4; i++) {
			if (!Mp.IsZero(x[i])) {
				return false;
			}
		}
		return true;
	}

	/// <summary><c>ibz_vec_4_scalar_mul</c>.</summary>
	internal void Vec4ScalarMul(Ibz[] prod, Ibz scalar, Ibz[] vec) {
		for (int i = 0; i < 4; i++) {
			mp.Mul(prod[i], vec[i], scalar);
		}
	}

	/// <summary>
	/// <c>ibz_vec_4_scalar_div</c>: quot = vec / scalar (towards zero); returns whether every division was exact.
	/// </summary>
	internal bool Vec4ScalarDiv(Ibz[] quot, Ibz scalar, Ibz[] vec) {
		bool res = true;
		Ibz r = new Ibz();
		for (int i = 0; i < 4; i++) {
			mp.Div(quot[i], r, vec[i], scalar);
			res = res && Mp.IsZero(r);
		}
		return res;
	}

	/// <summary><c>ibz_mat_4x4_copy</c>.</summary>
	internal void Mat4x4Copy(Ibz[][] copy, Ibz[][] copied) {
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				mp.Copy(copy[i][j], copied[i][j]);
			}
		}
	}

	/// <summary><c>ibz_mat_4x4_zero</c>.</summary>
	internal void Mat4x4Zero(Ibz[][] zero) {
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				mp.Set(zero[i][j], 0, 0);
			}
		}
	}

	/// <summary><c>ibz_mat_4x4_identity</c>.</summary>
	internal void Mat4x4Identity(Ibz[][] id) {
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				mp.Set(id[i][j], 0, 0);
			}
			mp.Set(id[i][i], 1, 2);
		}
	}

	/// <summary><c>ibz_mat_4x4_scalar_mul</c>.</summary>
	internal void Mat4x4ScalarMul(Ibz[][] prod, Ibz scalar, Ibz[][] mat) {
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				mp.Mul(prod[i][j], mat[i][j], scalar);
			}
		}
	}

	/// <summary><c>ibz_mat_4x4_eval</c>: res = mat * vec.</summary>
	internal void Mat4x4Eval(Ibz[] res, Ibz[][] mat, Ibz[] vec) {
		Ibz[] sum = Ibz.Vec(4);
		Ibz prod = new Ibz();
		for (int i = 0; i < 4; i++) {
			mp.Set(sum[i], 0, 0);
		}
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				mp.Mul(prod, mat[i][j], vec[j]);
				mp.Add(sum[i], sum[i], prod);
			}
		}
		Vec4Copy(res, sum);
	}

	/// <summary><c>ibz_mat_4x4_eval_t</c>: res = vec * mat.</summary>
	internal void Mat4x4EvalT(Ibz[] res, Ibz[] vec, Ibz[][] mat) {
		Ibz[] sum = Ibz.Vec(4);
		Ibz prod = new Ibz();
		for (int i = 0; i < 4; i++) {
			mp.Set(sum[i], 0, 0);
		}
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				mp.Mul(prod, mat[j][i], vec[j]);
				mp.Add(sum[i], sum[i], prod);
			}
		}
		Vec4Copy(res, sum);
	}

	/// <summary><c>quat_qf_eval</c>: res = coord^T qf coord.</summary>
	internal void QfEval(Ibz res, Ibz[][] qf, Ibz[] coord) {
		Ibz[] sum = Ibz.Vec(4);
		Ibz prod = new Ibz();
		Mat4x4Eval(sum, qf, coord);
		for (int i = 0; i < 4; i++) {
			mp.Mul(prod, sum[i], coord[i]);
			if (i > 0) {
				mp.Add(sum[0], sum[0], prod);
			}
			else {
				mp.Copy(sum[0], prod);
			}
		}
		mp.Copy(res, sum[0]);
	}

	// ---- lattice.c: membership ----------------------------------------------------------------------------------
	/// <summary>
	/// <c>quat_lattice_contains</c>: whether x lies in lat (whose basis must be upper triangular and of full rank),
	/// with its coordinates in coords when not null (computed even when x is not in lat, as in C).
	/// </summary>
	internal bool LatticeContains(Ibz[] coords, QuatLattice lat, QuatAlgElem elem) {
		bool res = true;
		Ibz r = new Ibz();
		Ibz[] replaceCoords = Ibz.Vec(4);
		Ibz[] elemVec = Ibz.Vec(4);
		Ibz[] tmp = Ibz.Vec(4);
		Ibz[][] prod = Ibz.Mat(4, 4);
		Vec4ScalarMul(elemVec, lat.denom, elem.coord);
		Mat4x4ScalarMul(prod, elem.denom, lat.basis);
		for (int i = 3; i > -1; i--) {
			mp.Div(replaceCoords[i], r, elemVec[i], prod[i][i]);
			res = res && Mp.IsZero(r);
			Vec4CopyIbz(tmp, prod[0][i], prod[1][i], prod[2][i], prod[3][i]);
			Vec4ScalarMul(tmp, replaceCoords[i], tmp);
			Vec4Sub(elemVec, elemVec, tmp);
		}
		if (coords != null) {
			Vec4Copy(coords, replaceCoords);
		}
		return res;
	}

	// ---- integers.c --------------------------------------------------------------------------------------------
	/// <summary><c>ibz_sum_two_squares</c>: sum = a^2 + b^2.</summary>
	internal void SumTwoSquares(Ibz sum, Ibz a, Ibz b) {
		Ibz prod = new Ibz();
		mp.Mul(prod, b, b);
		mp.Mul(sum, a, a);
		mp.Add(sum, sum, prod);
	}

	/// <summary><c>ibz_rounded_div</c>: q = a / b rounded to the nearest integer, halves towards zero.</summary>
	internal void RoundedDiv(Ibz q, Ibz a, Ibz b) {
		Ibz r = new Ibz();
		Ibz signQ = new Ibz();
		Ibz absB = new Ibz();
		mp.Abs(absB, b);
		int sa = Mp.Cmp(a, Mp.CONST_ZERO) >= 0 ? 1 : -1;
		int sb = Mp.Cmp(b, Mp.CONST_ZERO) >= 0 ? 1 : -1;
		mp.Set(signQ, sa * sb, 2);
		mp.Div(q, r, a, b);
		mp.Abs(r, r);
		mp.Add(r, r, r);
		mp.Set(signQ, (Mp.Cmp(signQ, Mp.CONST_ZERO) < 0 ? -1 : 1) * (Mp.Cmp(r, absB) > 0 ? 1 : 0), 2);
		mp.Add(q, q, signQ);
	}

	/// <summary>
	/// <c>ibz_cornacchia_prime</c>: x^2 + y^2 = p with 0 &lt;= x &lt;= y for a prime p (also p = 1, 2), from a verified
	/// square root of -1 mod p and a rank-2 lattice reduction; returns whether the decomposition was found.
	/// </summary>
	internal bool CornacchiaPrime(Ibz x, Ibz y, Ibz p) {
		Ibz x2 = new Ibz();
		Ibz y2 = new Ibz();
		Ibz root = new Ibz();
		if (Mp.Cmp(p, Mp.CONST_TWO) == 0) {
			mp.Set(x, 1, 2);
			mp.Set(y, 1, 2);
			return true;
		}
		if (Mp.Cmp(p, Mp.CONST_ONE) == 0) {
			mp.Set(x, 0, 0);
			mp.Set(y, 1, 2);
			return true;
		}
		if ((Mp.Get(p) & 3) != 1) {
			return false;
		}
		if (!Mp.SqrtM1ModVerified(root, p)) {
			return false;
		}
		lllDim2.SumOfSquares(x, y, p, root);
		mp.Mul(x2, x, x);
		mp.Mul(y2, y, y);
		mp.Add(x2, x2, y2);
		if (Mp.Cmp(x, y) > 0) {
			mp.Swap(x, y);
		}
		return Mp.Cmp(x2, p) == 0;
	}
}

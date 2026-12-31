namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Qlapoty, the norm equation behind the ideal-to-isogeny translation: port of
/// <c>src/quaternion/ref/lvlx/qlapoty.c</c>.
/// </summary>
/// <remarks>
/// For an ideal I it finds two equivalent ideals whose norms add up to 2^<c>QUAT_qlapoty_used_power_of_two</c>,
/// through the shortest equivalent ideal of I and a two-step search in a rank-2 lattice: the first loop draws a
/// Gaussian integer from the "def" stream (or takes a fixed one when the bounds are tiny), the second walks the odd
/// lambda deterministically until a prime remainder admits a sum of two squares. Every bound truncation of the C code
/// is reproduced, since the second loop's search order depends on them.
/// </remarks>
internal sealed partial class QuatQlapoty {
	private readonly Mp mp;

	private readonly QuatArith arith;

	private readonly QuatIdeals ideals;

	private readonly LllDim2 lllDim2;

	/// <summary><c>QUATALG_PINFTY.p</c>.</summary>
	private readonly Ibz p;

	/// <summary><c>QUAT_qlapoty_used_power_of_two</c>.</summary>
	private readonly int usedPowerOfTwo;

	/// <summary><c>QUAT_primality_num_iter</c>.</summary>
	private readonly int primalityNumIter;

	internal QuatQlapoty(Mp mp, QuatArith arith, QuatIdeals ideals, LllDim2 lllDim2, Ibz p, int usedPowerOfTwo, int primalityNumIter) {
		this.mp = mp;
		this.arith = arith;
		this.ideals = ideals;
		this.lllDim2 = lllDim2;
		this.p = p;
		this.usedPowerOfTwo = usedPowerOfTwo;
		this.primalityNumIter = primalityNumIter;
	}

	private static Ibz[] Low(QuatAlgElem q) {
		return new Ibz[] { q.coord[0], q.coord[1] };
	}

	/// <summary><c>quat_qlapoty_dim2_reduce_last_step</c>: size-reduce the second column against the first.</summary>
	internal void Dim2ReduceLastStep(Ibz[][] red, Ibz[][] ipt) {
		Ibz[][] mat = Ibz.Mat(2, 2);
		Ibz n0 = new Ibz();
		Ibz t = new Ibz();
		Ibz tmp = new Ibz();
		arith.SumTwoSquares(n0, ipt[0][0], ipt[1][0]);
		mp.Mul(tmp, ipt[0][0], ipt[0][1]);
		mp.Mul(t, ipt[1][0], ipt[1][1]);
		mp.Add(t, tmp, t);
		arith.RoundedDiv(tmp, t, n0);
		mp.Copy(mat[0][0], ipt[0][0]);
		mp.Copy(mat[1][0], ipt[1][0]);
		mp.Mul(mat[0][1], tmp, ipt[0][0]);
		mp.Sub(mat[0][1], ipt[0][1], mat[0][1]);
		mp.Mul(mat[1][1], tmp, ipt[1][0]);
		mp.Sub(mat[1][1], ipt[1][1], mat[1][1]);
		arith.Mat2x2Copy(red, mat);
	}

	/// <summary>
	/// <c>quat_qlapoty_gen_to_dim2_lattice</c>: the rank-2 lattice (columns) of the canonical generator (x + yi + j)/2
	/// modulo 4N, and the target vector when target is not null.
	/// </summary>
	internal void GenToDim2Lattice(Ibz[][] lat, Ibz[] target, QuatAlgElem gen, Ibz N) {
		Ibz[] uv = Ibz.Vec(2);
		Ibz[] ab = Ibz.Vec(2);
		Ibz[] kl = Ibz.Vec(2);
		Ibz c = new Ibz();
		Ibz gcd = new Ibz();
		Ibz n4div = new Ibz();
		Ibz n4 = new Ibz();
		Ibz r = new Ibz();
		mp.Copy(ab[0], gen.coord[0]);
		mp.Copy(ab[1], gen.coord[1]);
		mp.Mul2exp(n4, N, 2);
		mp.Gcd(gcd, ab[0], n4);
		mp.Div(n4div, r, n4, gcd);
		mp.Div(c, r, ab[0], gcd);
		mp.Invmod(c, c, n4div);
		mp.Mul(c, c, ab[1]);
		mp.Neg(c, c);
		mp.Mod(c, c, n4div);
		mp.Copy(lat[0][0], c);
		mp.Copy(lat[1][0], gcd);
		mp.Copy(lat[0][1], n4div);
		mp.Copy(lat[1][1], Mp.CONST_ZERO);
		if (target != null) {
			mp.Xgcd(gcd, uv[0], uv[1], ab[0], ab[1]);
			mp.Xgcd(gcd, kl[0], kl[1], gcd, n4);
			mp.Xgcd(gcd, uv[0], uv[1], ab[0], ab[1]);
			mp.Mul(target[0], kl[0], uv[0]);
			mp.Mul(target[1], kl[0], uv[1]);
			mp.Mod(target[0], target[0], n4);
			mp.Mod(target[1], target[1], n4);
		}
	}

	/// <summary><c>quat_qlapoty_dim2_ct_reduce</c>: swap the columns, then the constant-time reduction.</summary>
	private void Dim2CtReduce(Ibz[][] li, Ibz N) {
		Ibz tmp = new Ibz();
		mp.Copy(tmp, li[0][0]);
		mp.Copy(li[0][0], li[0][1]);
		mp.Copy(li[0][1], tmp);
		mp.Copy(tmp, li[1][0]);
		mp.Copy(li[1][0], li[1][1]);
		mp.Copy(li[1][1], tmp);
		int detBits = N.bitlen + 2;
		lllDim2.ShortBasis(li, li, detBits);
	}

	/// <summary>
	/// <c>quat_qlapoty_get_short_basis</c>: a basis of the lattice of alpha0 whose first column is st.
	/// </summary>
	internal void GetShortBasis(Ibz[][] basis, Ibz[] target, Ibz[] st, QuatAlgElem alpha0, Ibz N) {
		Ibz gcd = new Ibz();
		Ibz n4 = new Ibz();
		Ibz tmp = new Ibz();
		Ibz r = new Ibz();
		Ibz nMod = new Ibz();
		Ibz c = new Ibz();
		Ibz[] omega = Ibz.Vec(2);
		Ibz[][] xy = Ibz.Mat(2, 2);
		mp.Mul2exp(n4, N, 2);
		arith.Vec2Copy(omega, st);
		GenToDim2Lattice(basis, target, alpha0, N);
		mp.Copy(c, basis[0][0]);
		mp.Copy(gcd, basis[1][0]);
		mp.Copy(nMod, basis[0][1]);
		// a1
		arith.Vec2Copy(omega, st);
		mp.Div(xy[0][0], r, omega[1], gcd);
		// a2
		mp.Mul(xy[1][0], c, omega[1]);
		mp.Mul(tmp, gcd, omega[0]);
		mp.Sub(xy[1][0], tmp, xy[1][0]);
		mp.Div(xy[1][0], r, xy[1][0], n4);
		// a3, a4
		mp.Xgcd(r, xy[1][1], xy[0][1], xy[0][0], xy[1][0]);
		mp.Neg(xy[0][1], xy[0][1]);
		arith.Mat2x2Mul(basis, basis, xy);
		int nLen = N.bitlen;
		mp.SetBound(basis[0][0], nLen + 10);
		mp.SetBound(basis[0][1], nLen + 10);
		mp.SetBound(basis[1][0], nLen + 10);
		mp.SetBound(basis[1][1], nLen + 10);
		Dim2ReduceLastStep(basis, basis);
	}

	/// <summary>
	/// <c>quat_qlapoty_initialize_bounds</c>: the sampling bounds ab of the first loop, the short vector omega, and
	/// fAndBigInterval = {f, big interval}, removing a power of 5 from omega (and gen) when the interval is small.
	/// Returns false when the norm is too low.
	/// </summary>
	internal bool InitializeBounds(Ibz[] ab, Ibz[] omega, QuatAlgElem gen, int[] fAndBigInterval, Ibz N, Ibz[][] li, Ibz twoe) {
		Ibz[] B = Ibz.Vec(2);
		QuatAlgElem fivevec = new QuatAlgElem();
		Ibz l = new Ibz();
		Ibz ba = new Ibz();
		Ibz tmp = new Ibz();
		Ibz gcd = new Ibz();
		Ibz fivef = new Ibz();
		Ibz r = new Ibz();
		Ibz cst = new Ibz();
		Ibz cst2 = new Ibz();
		mp.Copy(omega[0], li[0][0]);
		mp.Copy(omega[1], li[1][0]);
		arith.SumTwoSquares(l, omega[0], omega[1]);
		// B2^2 = 5N/2, B1^2 = N/2
		mp.Set(tmp, 5, 4);
		mp.Mul(B[1], N, tmp);
		mp.Div2exp(B[1], B[1], 1);
		mp.Div2exp(B[0], N, 1);
		// Ba^2 = (2^(e+3) N - 16 N^2) / p
		mp.Mul2exp(ba, twoe, 3);
		mp.Mul2exp(tmp, N, 4);
		mp.Sub(ba, ba, tmp);
		mp.Mul(ba, ba, N);
		mp.Div(ba, r, ba, p);
		// l <= 2 B[0] / Ba: fail
		mp.Mul(r, l, ba);
		mp.Mul2exp(tmp, B[0], 1);
		if (Mp.Cmp(r, tmp) <= 0) {
			return false;
		}
		// a = B[0] / l rounded up
		mp.Div(ab[0], r, B[0], l);
		if (!Mp.IsZero(r)) {
			mp.Add(ab[0], ab[0], Mp.CONST_ONE);
		}
		// b = min(Ba / 2, B[1] / l)
		mp.Div(ab[1], r, B[1], l);
		mp.Div2exp(tmp, ba, 1);
		if (Mp.Cmp(ab[1], tmp) > 0) {
			mp.Copy(ab[1], tmp);
		}
		mp.Sub(tmp, ab[1], ab[0]);
		mp.Set(cst, Mp.Bitsize(N), 32);
		mp.Mul(cst, cst, cst);
		fAndBigInterval[1] = (Mp.Cmp(tmp, cst) > 0) ? 1 : 0;
		if (fAndBigInterval[1] == 0) {
			mp.Gcd(gcd, omega[0], omega[1]);
			fAndBigInterval[0] = 0;
			mp.Set(tmp, 5, 4);
			mp.Set(fivef, 1, 2);
			mp.Mul(cst2, cst, cst);
			while (mp.Divides(gcd, tmp) && Mp.Cmp(fivef, cst2) < 0) {
				mp.Div(gcd, r, gcd, tmp);
				mp.Mul(fivef, fivef, tmp);
				fAndBigInterval[0] = fAndBigInterval[0] + 1;
			}
			if (fAndBigInterval[0] != 0) {
				mp.Div(omega[0], r, omega[0], fivef);
				mp.Div(omega[1], r, omega[1], fivef);
				mp.Mul2exp(r, omega[0], 1);
				mp.Sub(r, r, omega[1]);
				arith.ElemSet(fivevec, 1, 2, 1, 0, 0);
				// tmp is still 5
				if (mp.Divides(r, tmp)) {
					mp.Neg(fivevec.coord[1], fivevec.coord[1]);
				}
				for (int i = 1; i < fAndBigInterval[0]; i++) {
					arith.GaussianMul(Low(fivevec), Low(fivevec), Low(fivevec));
				}
				arith.GaussianMul(omega, Low(fivevec), omega);
				arith.Mul(gen, fivevec, gen);
			}
			mp.Mul(ab[0], fivef, ab[0]);
			mp.Mul(ab[1], fivef, ab[1]);
			mp.Sub(tmp, ab[1], ab[0]);
			fAndBigInterval[1] = (Mp.Cmp(tmp, cst) > 0) ? 1 : 0;
		}
		else {
			fAndBigInterval[0] = 0;
		}
		return true;
	}

	/// <summary>
	/// <c>quat_qlapoty_loop_one</c>: alpha0 = k gen for a Gaussian integer k with k^2 + l^2 in the bounds absq and the
	/// right parity and coprimality, drawn from def (fixed when the bounds are tiny); short_solution = k omega.
	/// </summary>
	internal void LoopOne(QuatAlgElem alpha0, Ibz[] shortSolution, QuatAlgElem gen, Ibz N, Ibz[] absq, Ibz[] omega, int f, bool bigInterval, SQIsignPrng.Domain def) {
		Ibz[] k = Ibz.Vec(2);
		Ibz[] onebounds = Ibz.Vec(2);
		Ibz[] twobounds = Ibz.Vec(2);
		Ibz[] gamma = Ibz.Vec(2);
		Ibz[] st = Ibz.Vec(2);
		Ibz tmp = new Ibz();
		Ibz r = new Ibz();
		Ibz sum = new Ibz();
		Ibz ksq = new Ibz();
		Ibz ngamma = new Ibz();
		Ibz gcdomega = new Ibz();
		QuatAlgElem work = new QuatAlgElem();
		mp.Gcd(gcdomega, omega[0], omega[1]);
		// sqrt(a^2 / 2), rounded up
		mp.Div2exp(tmp, absq[0], 1);
		mp.SqrtFloor(onebounds[0], tmp);
		mp.Mul(sum, onebounds[0], onebounds[0]);
		if (!(Mp.Cmp(sum, tmp) == 0) && Mp.IsEven(absq[0])) {
			mp.Add(onebounds[0], onebounds[0], Mp.CONST_ONE);
		}
		mp.SqrtFloor(onebounds[1], absq[1]);
		bool needRandomSampling = true;
		mp.Set(tmp, 11, 5);
		if (Mp.Cmp(onebounds[1], tmp) != 1) {
			mp.Set(k[0], 4, 4);
			mp.Set(k[1], 3, 4);
			needRandomSampling = false;
		}
		mp.Set(tmp, 4, 4);
		if (Mp.Cmp(onebounds[1], tmp) != 1) {
			mp.Set(k[0], 2, 3);
			mp.Set(k[1], 1, 3);
			needRandomSampling = false;
		}
		mp.Set(tmp, 2, 3);
		if (Mp.Cmp(onebounds[1], tmp) != 1) {
			mp.Set(k[0], 1, 2);
			mp.Set(k[1], 0, 2);
			needRandomSampling = false;
		}
		while (true) {
			if (needRandomSampling) {
				mp.RandInterval(k[0], onebounds[0], onebounds[1], def);
				mp.Mul(ksq, k[0], k[0]);
				if (Mp.Cmp(absq[0], ksq) > 0) {
					mp.Sub(tmp, absq[0], ksq);
					mp.SqrtFloor(twobounds[0], tmp);
					mp.Mul(sum, twobounds[0], twobounds[0]);
					if (Mp.Cmp(sum, tmp) < 0) {
						mp.Add(twobounds[0], twobounds[0], Mp.CONST_ONE);
					}
				}
				else {
					mp.Set(twobounds[0], 0, 0);
				}
				mp.Sub(tmp, absq[1], ksq);
				mp.SqrtFloor(twobounds[1], tmp);
				if (Mp.Cmp(twobounds[0], twobounds[1]) > 0) {
					continue;
				}
				mp.RandInterval(k[1], twobounds[0], twobounds[1], def);
			}
			if (Mp.IsEven(k[0]) == Mp.IsEven(k[1])) {
				CheckProgress(needRandomSampling);
				continue;
			}
			mp.Gcd(tmp, k[1], k[0]);
			if (!Mp.IsOne(tmp)) {
				CheckProgress(needRandomSampling);
				continue;
			}
			mp.Mul(tmp, k[1], k[1]);
			mp.Mul(ksq, k[0], k[0]);
			mp.Add(tmp, ksq, tmp);
			if (bigInterval) {
				mp.Gcd(tmp, tmp, N);
			}
			else {
				mp.Gcd(tmp, tmp, gcdomega);
			}
			if (!Mp.IsOne(tmp)) {
				CheckProgress(needRandomSampling);
				continue;
			}
			if (Mp.IsOdd(k[0])) {
				mp.Swap(k[0], k[1]);
			}
			if ((f & 1) != 0) {
				mp.Swap(k[0], k[1]);
				mp.Neg(k[0], k[0]);
			}
			mp.Neg(k[1], k[1]);
			arith.GaussianGcd(gamma, k, omega);
			mp.Neg(k[1], k[1]);
			arith.SumTwoSquares(ngamma, gamma[0], gamma[1]);
			int sizeK = 2 * k[0].bitlen;
			if (sizeK < 2 * k[1].bitlen) {
				sizeK = 2 * k[1].bitlen;
			}
			while (!Mp.IsOne(ngamma)) {
				arith.GaussianMul(gamma, gamma, gamma);
				arith.GaussianMul(k, k, gamma);
				mp.Div(k[0], r, k[0], ngamma);
				mp.Div(k[1], r, k[1], ngamma);
				mp.SetBound(k[0], sizeK);
				mp.SetBound(k[1], sizeK);
				mp.Neg(k[1], k[1]);
				arith.GaussianGcd(gamma, k, omega);
				mp.Neg(k[1], k[1]);
				arith.SumTwoSquares(ngamma, gamma[0], gamma[1]);
			}
			arith.GaussianMul(gamma, gamma, gamma);
			arith.GaussianMul(k, k, gamma);
			mp.Div(k[0], r, k[0], ngamma);
			mp.Div(k[1], r, k[1], ngamma);
			int kBound = (N.bitlen + Mp.Bitsize(p)) / 2;
			mp.SetBound(k[0], kBound);
			mp.SetBound(k[1], kBound);
			// alpha0
			arith.ElemSet(work, 1, 0, 0, 0, 0);
			arith.Vec2Copy(Low(work), k);
			arith.Mul(work, work, gen);
			mp.Gcd(tmp, work.coord[0], work.coord[1]);
			mp.Gcd(tmp, N, tmp);
			if (!Mp.IsOne(tmp)) {
				CheckProgress(needRandomSampling);
				continue;
			}
			break;
		}
		arith.GaussianMul(st, k, omega);
		arith.ElemCopy(alpha0, work);
		arith.Vec2Copy(shortSolution, st);
	}

	/// <summary>With k fixed a retry would repeat the same computation, so stop there.</summary>
	private static void CheckProgress(bool needRandomSampling) {
		if (!needRandomSampling) {
			throw new System.InvalidOperationException("SQIsign qlapoty: no solution for the fixed small k");
		}
	}

	/// <summary>
	/// <c>quat_qlapoty_loop_two</c>: the odd lambda, starting at 1, for which the remainder z = 2k - s^2 - t^2 of the
	/// closest lattice vector (s, t) is a prime 1 mod 4 that is a sum of two squares sc^2 + tc^2.
	/// </summary>
	internal bool LoopTwo(Ibz l, Ibz s, Ibz t, Ibz sc, Ibz tc, QuatAlgElem alpha0, Ibz r, Ibz[] st0, Ibz N, Ibz twoe, SQIsignPrng.Domain def) {
		bool found = false;
		Ibz lambda = new Ibz();
		Ibz lambdainv = new Ibz();
		Ibz k = new Ibz();
		Ibz tmp = new Ibz();
		Ibz rtwo = new Ibz();
		Ibz twoemdN = new Ibz();
		Ibz quadN = new Ibz();
		Ibz sum = new Ibz();
		Ibz z = new Ibz();
		Ibz bound = new Ibz();
		Ibz rdet = new Ibz();
		Ibz deltaN = new Ibz();
		Ibz[] target = Ibz.Vec(2);
		Ibz[] target0 = Ibz.Vec(2);
		Ibz[] targetl = Ibz.Vec(2);
		Ibz[][] R = Ibz.Mat(2, 2);
		Ibz[][] rinv = Ibz.Mat(2, 2);
		mp.Set(deltaN, 1 + 2 * (Mp.IsOdd(r) ? 0 : 1), 3);
		mp.Mul(deltaN, deltaN, N);
		GetShortBasis(R, target0, st0, alpha0, N);
		arith.Mat2x2InvWithDetAsDenom(rinv, rdet, R);
		mp.Neg(target0[0], target0[0]);
		mp.Neg(target0[1], target0[1]);
		int nLen = N.bitlen;
		int e = twoe.bitlen;
		mp.SetBound(target0[0], 2 * nLen + 10);
		mp.SetBound(target0[1], 2 * nLen + 10);
		mp.Set(lambda, 1, 2);
		mp.Neg(lambda, lambda);
		mp.Mul2exp(rtwo, r, 1);
		mp.Sub(twoemdN, twoe, deltaN);
		mp.Mul2exp(quadN, N, 2);
		mp.Div(bound, z, twoe, r);
		mp.SqrtFloor(bound, bound);
		while (Mp.Cmp(lambda, bound) <= 0) {
			mp.Add(lambda, lambda, Mp.CONST_TWO);
			mp.SetBound(lambda, 50);
			mp.Gcd(tmp, lambda, quadN);
			if (!Mp.IsOne(tmp)) {
				continue;
			}
			// s, t
			mp.Mul(tmp, rtwo, lambda);
			mp.Mul(tmp, tmp, lambda);
			mp.Sub(sum, twoemdN, tmp);
			mp.SetBound(sum, e);
			mp.Invmod(lambdainv, lambda, quadN);
			mp.Mul(tmp, sum, lambdainv);
			mp.Mod(tmp, tmp, quadN);
			mp.SetBound(tmp, nLen + 10);
			mp.Mul(targetl[0], target0[0], tmp);
			mp.Mul(targetl[1], target0[1], tmp);
			mp.Neg(targetl[0], targetl[0]);
			mp.Neg(targetl[1], targetl[1]);
			mp.Mod(targetl[0], targetl[0], quadN);
			mp.Mod(targetl[1], targetl[1], quadN);
			arith.Mat2x2Eval(target, rinv, targetl);
			arith.RoundedDiv(target[0], target[0], rdet);
			arith.RoundedDiv(target[1], target[1], rdet);
			arith.Mat2x2Eval(target, R, target);
			mp.Sub(target[0], targetl[0], target[0]);
			mp.Sub(target[1], targetl[1], target[1]);
			mp.SetBound(target[0], 2 * nLen + 10);
			mp.SetBound(target[1], 2 * nLen + 10);
			// alternating parity
			if (Mp.IsEven(target[0]) == Mp.IsEven(target[1])) {
				continue;
			}
			// k = (2^e - 2 r lambda^2 - 2 (as + bt) lambda) / N
			mp.Add(k, sum, deltaN);
			mp.Mul(tmp, target[0], alpha0.coord[0]);
			mp.Mul(sum, target[1], alpha0.coord[1]);
			mp.Add(sum, tmp, sum);
			mp.Mul(tmp, sum, lambda);
			mp.SetBound(tmp, 2 * nLen + 20);
			mp.Sub(k, k, tmp);
			mp.Div(k, tmp, k, N);
			mp.SetBound(k, e);
			// z
			mp.Add(z, k, k);
			mp.Mul(sum, target[0], target[0]);
			mp.Mul(tmp, target[1], target[1]);
			mp.Sub(z, z, tmp);
			mp.Sub(z, z, sum);
			mp.SetBound(z, 2 * nLen + 10);
			if (Mp.Cmp(z, Mp.CONST_ZERO) < 0) {
				continue;
			}
			if (((Mp.Get(z) & 3) == 1) && mp.ProbabPrime(z, primalityNumIter, def)) {
				found = arith.CornacchiaPrime(sc, tc, z);
			}
			else {
				found = false;
			}
			if (found) {
				break;
			}
		}
		if (found) {
			mp.Copy(s, target[0]);
			mp.Copy(t, target[1]);
			mp.SetBound(s, nLen + 10);
			mp.SetBound(t, nLen + 10);
			mp.Copy(l, lambda);
		}
		return found;
	}

	/// <summary>
	/// <c>quat_qlapoty_normeq</c>: mu1, mu2 with norm(mu1) + norm(mu2) = 2^e N for the shortest equivalent of ideal
	/// (N its norm, smallest the element it comes from), and theta = mu2 conj(mu1) / N.
	/// </summary>
	internal bool Normeq(QuatAlgElem mu1, QuatAlgElem mu2, QuatAlgElem theta, QuatAlgElem smallest, QuatIdeal ideal, SQIsignPrng.Domain def) {
		Ibz s = new Ibz();
		Ibz t = new Ibz();
		Ibz r = new Ibz();
		Ibz sc = new Ibz();
		Ibz tc = new Ibz();
		Ibz lambda = new Ibz();
		Ibz twoe = new Ibz();
		QuatAlgElem gen = new QuatAlgElem();
		QuatAlgElem temp = new QuatAlgElem();
		QuatAlgElem alpha0 = new QuatAlgElem();
		QuatIdeal small = new QuatIdeal();
		Ibz[] ab = Ibz.Vec(2);
		Ibz[] omega = Ibz.Vec(2);
		Ibz[] st0 = Ibz.Vec(2);
		Ibz[][] li = Ibz.Mat(2, 2);
		int[] fAndBigInterval = new int[] { 0, 0 };
		ideals.ShortestEquivalent(null, smallest, small, ideal, def);
		mp.SetBound(small.norm, Mp.Bitsize(p) / 2 + 10);
		ideals.OddInertGen(gen, small);
		mp.SetBound(gen.coord[0], small.norm.bitlen);
		mp.SetBound(gen.coord[1], small.norm.bitlen);
		mp.SetBound(gen.coord[2], 2);
		mp.SetBound(gen.coord[3], 1);
		mp.SetBound(gen.denom, 3);
		GenToDim2Lattice(li, null, gen, small.norm);
		Dim2CtReduce(li, small.norm);
		mp.Mul2exp(twoe, Mp.CONST_ONE, usedPowerOfTwo);
		bool found = InitializeBounds(ab, omega, gen, fAndBigInterval, small.norm, li, twoe);
		if (!found) {
			return false;
		}
		LoopOne(alpha0, st0, gen, small.norm, ab, omega, fAndBigInterval[0], fAndBigInterval[1] != 0, def);
		arith.Norm(r, t, alpha0);
		mp.Div(r, t, r, small.norm);
		found = LoopTwo(lambda, s, t, sc, tc, alpha0, r, st0, small.norm, twoe, def);
		if (!found) {
			return false;
		}
		if (Mp.IsEven(s) != Mp.IsEven(sc)) {
			mp.Swap(sc, tc);
		}
		arith.ElemSet(mu1, 2, 0, 0, 0, 0);
		arith.ElemSet(mu2, 2, 0, 0, 0, 0);
		mp.Add(mu1.coord[0], s, sc);
		mp.Add(mu1.coord[1], t, tc);
		mp.Sub(mu2.coord[0], s, sc);
		mp.Sub(mu2.coord[1], t, tc);
		arith.ElemScalarMul(temp, lambda, alpha0);
		arith.ElemScalarMul(mu1, small.norm, mu1);
		arith.ElemScalarMul(mu2, small.norm, mu2);
		arith.Add(mu1, mu1, temp);
		arith.Add(mu2, mu2, temp);
		arith.Conj(temp, mu1);
		mp.Mul(temp.denom, temp.denom, small.norm);
		arith.Mul(theta, mu2, temp);
		return true;
	}

	/// <summary>
	/// <c>quat_qlapoty</c>: beta1 in ideal with d1 = norm(beta1) / norm(ideal) and theta = conj(beta2 conj(beta1) /
	/// norm(ideal)), norm(beta1) + norm(beta2) = norm(ideal) 2^e; false on failure (only for ideals with a very short
	/// equivalent).
	/// </summary>
	internal bool Qlapoty(QuatAlgElem beta1, Ibz d1, QuatAlgElem theta, QuatIdeal ideal, SQIsignPrng.Domain def) {
		QuatAlgElem mu1 = new QuatAlgElem();
		QuatAlgElem mu2 = new QuatAlgElem();
		QuatAlgElem small = new QuatAlgElem();
		Ibz d = new Ibz();
		Ibz n = new Ibz();
		bool found = Normeq(mu1, mu2, theta, small, ideal, def);
		if (found) {
			arith.Normalize(theta);
			arith.Conj(theta, theta);
			arith.Norm(n, d, small);
			mp.Div(n, d, n, ideal.norm);
			mp.SetBound(n, Mp.Bitsize(p) / 2 + 1);
			arith.Norm(d1, d, mu1);
			mp.Div(d1, d, d1, n);
			mp.SetBound(d1, usedPowerOfTwo + 2);
			arith.Mul(beta1, mu1, small);
			mp.Mul(beta1.denom, beta1.denom, n);
			arith.Normalize(beta1);
			for (int i = 0; i < 4; i++) {
				mp.SetBound(beta1.coord[i], (ideal.norm.bitlen + d1.bitlen) / 2 + 3);
			}
			mp.SetBound(beta1.denom, 3);
			for (int i = 0; i < 4; i++) {
				mp.SetBound(theta.coord[i], 2 * (beta1.coord[0].bitlen + 1));
			}
			mp.SetBound(theta.denom, 4);
		}
		return found;
	}
}

namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using GF256Aes = Org.BouncyCastle.Math.Raw.GF256Aes;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>
/// ComputePAlpha / RecomputePAlpha (spec algorithms 6-9). Supports both
/// r3 (Gamma = identity) and r5 variants (Gamma drawn via XOF8). The
/// field arithmetic dispatches on the (base, ext) field combination of
/// the parameter set.
/// </summary>
/// <remarks>
/// Instances are not thread-safe — large scratch buffers (notably the
/// per-equation matrix A_hat, which can reach ~864 KB on Cat5
/// short-r5 parameter sets) are reused across calls.
/// </remarks>
internal sealed partial class MqomPiop {
	private readonly MqomParameters @params;

	private readonly MqomSymmetric sym;

	private readonly MqomExpand expand;

	private readonly int n;

	private readonly int m;

	private readonly int eta;

	private readonly int tau;

	private readonly int baseLog2;

	private readonly int extLog2;

	private readonly int extBytesPerElt;

	private readonly bool batching;

	/*
	 * Scratch — only buffers holding *public* derivatives are kept as instance
	 * fields. aHat / bHat / gamma are deterministic from the public mseed_eq
	 * (which lives in the public key), so they're effectively public knowledge
	 * and safe to retain. The verify-side vt / tmp / vz buffers receive
	 * derivatives of the public sig-derived xEval / y, also safe.
	 *
	 * Sign-side t0, t1, t1Cache, z0, z1 contain values linear in the witness
	 * x (notably t1Cache[i] = A_i·x + b_i, which directly reveals x once m of
	 * them are known) and are now allocated per call so they do not linger in
	 * the engine's heap state.
	 */
	private readonly byte[] scratchAHat;

	// m*n*n*extBytes  (public, mseed_eq-derived)
	private readonly byte[] scratchBHat;

	// m*n*extBytes    (public)
	private readonly byte[] scratchGamma;

	// eta*m*extBytes  (public; null when not batching)
	private readonly byte[] scratchVt;

	// n*extBytes      (verify-side, public)
	private readonly byte[] scratchTmp;

	// n*extBytes      (verify-side, public)
	private readonly byte[] scratchVz;

	// m*extBytes      (verify-side, public)
	internal MqomPiop(MqomSymmetric sym) {
		this.@params = sym.GetParameters();
		this.sym = sym;
		this.expand = new MqomExpand(sym);
		this.n = @params.MqN;
		this.m = @params.MqM / @params.Mu;
		this.eta = @params.Eta;
		this.tau = @params.Tau;
		this.baseLog2 = @params.BaseFieldLog2;
		this.extLog2 = @params.ExtFieldLog2;
		this.extBytesPerElt = extLog2 / 8;
		this.batching = @params.Variant == MqomParameters.VariantR5;
		int nBytesExt = n * extBytesPerElt;
		int mBytesExt = m * extBytesPerElt;
		this.scratchAHat = new byte[m * n * n * extBytesPerElt];
		this.scratchBHat = new byte[m * n * extBytesPerElt];
		this.scratchGamma = batching ? new byte[eta * m * extBytesPerElt] : null;
		this.scratchVt = new byte[nBytesExt];
		this.scratchTmp = new byte[nBytesExt];
		this.scratchVz = new byte[mBytesExt];
	}

	internal void ComputePAlpha(byte[] com, byte[] mseedEq, byte[] xPacked, byte[][] x0, byte[][] u0, byte[][] u1, byte[][] alpha0, byte[][] alpha1) {
		byte[] aHat = scratchAHat;
		byte[] bHat = scratchBHat;
		expand.Expand(mseedEq, aHat, bHat);
		// Optionally expand the Gamma batching matrix (eta * m elements in K).
		byte[] gamma = null;
		if (batching) {
			gamma = scratchGamma;
			ShakeDigest xof = sym.NewXof();
			sym.XofUpdateTag(xof, 8);
			xof.BlockUpdate(com, 0, @params.DigestSize);
			sym.XofSqueeze(xof, gamma, 0, gamma.Length);
		}
		int nBytesExt = n * extBytesPerElt;
		int mBytesExt = m * extBytesPerElt;
		// Witness-derived scratch — per-call so it does not outlive this
		// computePAlpha() invocation. t1Cache[i] = A_i·x + b_i is linear in
		// the secret x; with m such rows and public A_i / b_i, an attacker
		// who can read process memory could recover x.
		byte[] t0 = new byte[nBytesExt];
		byte[] t1 = new byte[nBytesExt];
		byte[][] t1Cache = Arrays.New<byte>(m, nBytesExt);
		bool[] t1Cached = new bool[m];
		byte[] z0 = new byte[mBytesExt];
		byte[] z1 = new byte[mBytesExt];
		for (int e = 0; e < tau; e++) {
			for (int i = 0; i < m; i++) {
				ExtMatMultTriInf(aHat, i * n * n * extBytesPerElt, x0[e], 0, t0, 0);
				if (!t1Cached[i]) {
					ExtBaseMatMultTriInf(aHat, i * n * n * extBytesPerElt, xPacked, 0, t1Cache[i], 0);
					// t1Cache[i] ^= bHat[i*...]
					for (int b = 0; b < nBytesExt; b++) {
						t1Cache[i][b] = (byte)(((sbyte)t1Cache[i][b] ^ (sbyte)bHat[i * nBytesExt + b]) & 0xFF);
					}
					t1Cached[i] = true;
				}
				JavaSystem.Arraycopy(t1Cache[i], 0, t1, 0, nBytesExt);
				int z0i = ExtVectMult(t0, 0, x0[e], 0, n);
				int t0x = ExtVectMult(t1, 0, x0[e], 0, n);
				int t1x0 = BaseExtVectMult(xPacked, 0, t0, 0, n);
				int z1i = (t0x ^ t1x0) & MaskExt();
				PackExt(z0, i, z0i);
				PackExt(z1, i, z1i);
			}
			if (!batching) {
				// alpha0[e] = u0[e] XOR z0; alpha1[e] = u1[e] XOR z1
				int len = eta * extBytesPerElt;
				for (int b = 0; b < len; b++) {
					alpha0[e][b] = (byte)(((sbyte)u0[e][b] ^ (sbyte)z0[b]) & 0xFF);
					alpha1[e][b] = (byte)(((sbyte)u1[e][b] ^ (sbyte)z1[b]) & 0xFF);
				}
			}
			else {
				// alpha0[e][i] = u0[e][i] + sum_j Gamma[i][j] * z0[j]
				// alpha1[e][i] = u1[e][i] + sum_j Gamma[i][j] * z1[j]
				for (int i = 0; i < eta; i++) {
					int g0 = GammaDot(gamma, i, z0);
					int g1 = GammaDot(gamma, i, z1);
					int u0i = UnpackExt(u0[e], i);
					int u1i = UnpackExt(u1[e], i);
					PackExt(alpha0[e], i, u0i ^ g0);
					PackExt(alpha1[e], i, u1i ^ g1);
				}
			}
		}
	}

	internal void RecomputePAlpha(byte[] com, byte[] mseedEq, byte[] y, int[] iStar, byte[][] xEval, byte[][] uEval, byte[][] alpha1, byte[][] alpha0) {
		byte[] aHat = scratchAHat;
		byte[] bHat = scratchBHat;
		expand.Expand(mseedEq, aHat, bHat);
		byte[] gamma = null;
		if (batching) {
			gamma = scratchGamma;
			ShakeDigest xof = sym.NewXof();
			sym.XofUpdateTag(xof, 8);
			xof.BlockUpdate(com, 0, @params.DigestSize);
			sym.XofSqueeze(xof, gamma, 0, gamma.Length);
		}
		int nBytesExt = n * extBytesPerElt;
		byte[] vt = scratchVt;
		byte[] tmp = scratchTmp;
		byte[] vz = scratchVz;
		for (int e = 0; e < tau; e++) {
			int r = MqomField.EvaluationPoint(iStar[e], extLog2);
			int r2 = ExtMult(r, r);
			for (int i = 0; i < m; i++) {
				ExtMatMultTriInf(aHat, i * n * n * extBytesPerElt, xEval[e], 0, tmp, 0);
				ExtConstantVectMult(r, bHat, i * nBytesExt, vt, 0, n);
				for (int b = 0; b < nBytesExt; b++) {
					vt[b] = (byte)(((sbyte)vt[b] ^ (sbyte)tmp[b]) & 0xFF);
				}
				int vzi = ExtVectMult(vt, 0, xEval[e], 0, n);
				int yi = UnpackExt(y, i);
				vzi ^= ExtMult(yi, r2);
				PackExt(vz, i, vzi);
			}
			if (!batching) {
				for (int i = 0; i < eta; i++) {
					int vAlpha = UnpackExt(uEval[e], i) ^ UnpackExt(vz, i);
					int alpha1r = ExtMult(UnpackExt(alpha1[e], i), r);
					PackExt(alpha0[e], i, vAlpha ^ alpha1r);
				}
			}
			else {
				for (int i = 0; i < eta; i++) {
					int vAlpha = UnpackExt(uEval[e], i) ^ GammaDot(gamma, i, vz);
					int alpha1r = ExtMult(UnpackExt(alpha1[e], i), r);
					PackExt(alpha0[e], i, vAlpha ^ alpha1r);
				}
			}
		}
	}

	/* ----------------------- ext-field helpers ----------------------- */
	private int MaskExt() {
		return (extLog2 == 8) ? 0xFF : 0xFFFF;
	}

	private int UnpackExt(byte[] vec, int i) {
		if (extLog2 == 8) {
			return vec[i] & 0xFF;
		}
		return MqomField.Gf256to2GetElt(vec, 0, i);
	}

	private void PackExt(byte[] vec, int i, int v) {
		if (extLog2 == 8) {
			vec[i] = (byte)(v & 0xFF);
		}
		else {
			MqomField.Gf256to2PutElt(vec, 0, i, v);
		}
	}

	private int ExtMult(int a, int b) {
		return (extLog2 == 8) ? GF256Aes.Mul(a, b) : MqomField.Gf256to2Mult(a, b);
	}

	private int ExtVectMult(byte[] a, int aOff, byte[] b, int bOff, int len) {
		return (extLog2 == 8) ? MqomField.Gf256VectMult(a, aOff, b, bOff, len) : MqomField.Gf256to2VectMult(a, aOff, b, bOff, len);
	}

	private void ExtConstantVectMult(int s, byte[] b, int bOff, byte[] c, int cOff, int n) {
		if (extLog2 == 8) {
			MqomField.Gf256ConstantVectMult(s, b, bOff, c, cOff, n);
		}
		else {
			MqomField.Gf256to2ConstantVectMult(s, b, bOff, c, cOff, n);
		}
	}

	private void ExtMatMultTriInf(byte[] a, int aOff, byte[] x, int xOff, byte[] y, int yOff) {
		if (extLog2 == 8) {
			MqomField.Gf256MatMultTriInf(a, aOff, x, xOff, y, yOff, n);
		}
		else {
			MqomField.Gf256to2MatMultTriInf(a, aOff, x, xOff, y, yOff, n);
		}
	}

	private void ExtBaseMatMultTriInf(byte[] a, int aOff, byte[] xBase, int xOff, byte[] y, int yOff) {
		if (extLog2 == 8) {
			MqomField.ExtBaseMatMultTriInf_gf256(baseLog2, a, aOff, xBase, xOff, y, yOff, n);
		}
		else {
			MqomField.ExtBaseMatMultTriInf_gf256to2(baseLog2, a, aOff, xBase, xOff, y, yOff, n);
		}
	}

	private int BaseExtVectMult(byte[] aBase, int aOff, byte[] bExt, int bOff, int n) {
		return (extLog2 == 8) ? MqomField.BaseExtVectMult_baseToGf256(baseLog2, aBase, aOff, bExt, bOff, n) : MqomField.BaseExtVectMult_baseToGf256to2(baseLog2, aBase, aOff, bExt, bOff, n);
	}

	/// <summary>sum_j Gamma[i][j] * z[j] in K.</summary>
	private int GammaDot(byte[] gamma, int i, byte[] z) {
		int rowOff = i * m * extBytesPerElt;
		return ExtVectMult(gamma, rowOff, z, 0, m);
	}
}

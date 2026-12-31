namespace Org.BouncyCastle.Pqc.Crypto.Sdith;

using Org.BouncyCastle.Sharpen;
using GF256Aes = Org.BouncyCastle.Math.Raw.GF256Aes;
using KeccakDigest = Org.BouncyCastle.Crypto.Digests.KeccakDigest;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>Stateful engine implementing the SDitH-Threshold (nfpr, non-FPR) signature scheme.</summary>
/// <remarks>
/// <para>
/// Port of the reference C implementation under
/// <c>sdith/Reference_Implementation/Threshold_Variant/sdith_threshold_cat*_*</c>.
/// The threshold variant differs from the hypercube variant in that parties'
/// input shares are produced by linear secret sharing (Shamir-style over the
/// base field) rather than via a seed tree, and the protocol commits each
/// party-share into a Merkle tree per execution; only <c>PARAM_NB_REVEALED</c>
/// party indices per execution are then opened.
/// </para><para>
/// Key generation (the SD instance, witness, etc.) is identical to the hypercube
/// variant — the threshold engine delegates to
/// <c>SDitHEngine.generateIsdInstance(byte[])</c> for that part.</para>
/// </remarks>
internal sealed partial class SDitHThresholdEngine {
	private readonly SDitHParameters @params;

	private readonly SecureRandom random;

	// Cached parameter fields.
	private readonly int seedSize;

	private readonly int saltSize;

	private readonly int hashSize;

	private readonly int commitSize;

	private readonly int extDegree;

	private readonly int paramK;

	private readonly int paramD;

	private readonly int paramT;

	// PARAM_NB_EVALS_PER_POLY
	private readonly int paramTau;

	// PARAM_NB_EXECUTIONS
	private readonly int paramLogNbParties;

	private readonly int paramNbParties;

	private readonly int paramNbRevealed;

	private readonly int paramWd;

	private readonly int paramMd;

	private readonly int paramYSize;

	private readonly int paramHaNSlice;

	private readonly int hashBits;

	private readonly int xofBits;

	// Sizes of share fragments.
	private readonly int witSize;

	// = k + 2*d*wd
	private readonly int unifSize;

	// = 2*d*t*ext
	private readonly int corrSize;

	// = t*ext
	private readonly int shareSize;

	// = wit + unif + corr  (no alignment padding for threshold)
	private readonly int brSize;

	// = (2*d + 1) * t * ext  (alpha + beta + v)
	private readonly int compressedBrSize;

	// = sizeof(unif) = 2*d*t*ext
	private readonly int alphaBetaPerExecBytes;

	// d*t*ext (per alpha and per beta block)
	// Offsets inside a share buffer.
	private readonly int shareSA;

	private readonly int shareQ;

	private readonly int shareP;

	private readonly int shareA;

	private readonly int shareB;

	private readonly int shareC;

	// Offsets inside a broadcast buffer.
	private readonly int brAlpha;

	private readonly int brBeta;

	private readonly int brV;

	public SDitHThresholdEngine(SDitHParameters @params, SecureRandom random) {
		if (@params.Variant != SDitHParameters.VariantThreshold) {
			throw new System.ArgumentException("not a threshold parameter set: " + @params.Name);
		}
		this.@params = @params;
		this.random = random;
		this.seedSize = @params.SeedSize;
		this.saltSize = @params.SaltSize;
		this.hashSize = @params.HashSize;
		this.commitSize = @params.CommitSize;
		this.extDegree = @params.FpointSize;
		this.paramK = @params.K;
		this.paramD = @params.D;
		this.paramT = @params.T;
		this.paramTau = @params.Tau;
		this.paramLogNbParties = @params.DimD;
		this.paramNbParties = @params.NbParties;
		this.paramNbRevealed = @params.NbRevealed;
		this.paramWd = @params.Wd;
		this.paramMd = @params.Md;
		this.paramYSize = @params.YSize;
		this.paramHaNSlice = @params.HaNSlice;
		this.hashBits = @params.HashBits;
		this.xofBits = @params.XofBits;
		this.witSize = paramK + 2 * paramD * paramWd;
		this.unifSize = 2 * paramD * paramT * extDegree;
		this.corrSize = paramT * extDegree;
		this.shareSize = witSize + unifSize + corrSize;
		this.compressedBrSize = unifSize;
		this.brSize = 2 * paramD * paramT * extDegree + paramT * extDegree;
		this.alphaBetaPerExecBytes = paramD * paramT * extDegree;
		this.shareSA = 0;
		this.shareQ = shareSA + paramK;
		this.shareP = shareQ + paramD * paramWd;
		this.shareA = shareP + paramD * paramWd;
		// no padding for threshold
		this.shareB = shareA + paramD * paramT * extDegree;
		this.shareC = shareB + paramD * paramT * extDegree;
		this.brAlpha = 0;
		this.brBeta = brAlpha + paramD * paramT * extDegree;
		this.brV = brBeta + paramD * paramT * extDegree;
	}

	public SDitHParameters GetParameters() {
		return @params;
	}

	// ----- field-aware byte helpers (duplicated from SDitHEngine to keep the engines independent) -----
	private bool IsP251() {
		return @params.Field == SDitHParameters.FieldP251;
	}

	private int FieldByteAdd(int a, int b) {
		return IsP251() ? SDitHp251.Add(a, b) : ((a ^ b) & 0xff);
	}

	private int FieldByteSub(int a, int b) {
		return IsP251() ? SDitHp251.Sub(a, b) : ((a ^ b) & 0xff);
	}

	private int FieldByteMul(int a, int b) {
		return IsP251() ? SDitHp251.MulNaive(a, b) : GF256Aes.Mul(a, b);
	}

	private int FieldByteNeg(int a) {
		return IsP251() ? SDitHp251.Neg(a) : (a & 0xff);
	}

	/// <summary>vz[i] ^= vx[i] (gf256) or vz[i] = (vz[i] + vx[i]) mod 251 — over a byte block.</summary>
	private void AddTabPoints(byte[] vz, int vzOff, byte[] vx, int vxOff, int size) {
		if (!IsP251()) {
			for (int i = 0; i < size; ++i) {
				vz[vzOff + i] ^= vx[vxOff + i];
			}
		}
		else {
			for (int i = 0; i < size; ++i) {
				int v = (vz[vzOff + i] & 0xff) + (vx[vxOff + i] & 0xff);
				vz[vzOff + i] = (byte)SDitHp251.Reduce16(v);
			}
		}
	}

	/// <summary>vz[i] -= vx[i] (gf256 = XOR) or vz[i] = (vz[i] - vx[i] + 251) mod 251.</summary>
	private void SubTabPoints(byte[] vz, int vzOff, byte[] vx, int vxOff, int size) {
		if (!IsP251()) {
			for (int i = 0; i < size; ++i) {
				vz[vzOff + i] ^= vx[vxOff + i];
			}
		}
		else {
			for (int i = 0; i < size; ++i) {
				int v = (vz[vzOff + i] & 0xff) + 251 - (vx[vxOff + i] & 0xff);
				vz[vzOff + i] = (byte)SDitHp251.Reduce16(v);
			}
		}
	}

	/// <summary>vz[i] = vz[i] * y + vx[i] over the base field, treating bytes as field elements.</summary>
	private void MulAndAddTabPoints(byte[] vz, int vzOff, int y, byte[] vx, int vxOff, int size) {
		if (!IsP251()) {
			// vz = vz*y + vx over GF(256): word-parallel scalar-times-vector
			// multiply (mulFx8) per 8-byte block, scalar tail for the rest.
			int i = 0;
			for (; i + 8 <= size; i += 8) {
				long prod = GF256Aes.MulFx8(y, Pack.LittleEndianToLong(vz, vzOff + i));
				long vxb = Pack.LittleEndianToLong(vx, vxOff + i);
				Pack.LongToLittleEndian(prod ^ vxb, vz, vzOff + i);
			}
			for (; i < size; ++i) {
				int p = GF256Aes.Mul(vz[vzOff + i] & 0xff, y);
				vz[vzOff + i] = (byte)(p ^ (vx[vxOff + i] & 0xff));
			}
		}
		else {
			for (int i = 0; i < size; ++i) {
				int p = (vz[vzOff + i] & 0xff) * y + (vx[vxOff + i] & 0xff);
				vz[vzOff + i] = (byte)SDitHp251.Reduce32(p);
			}
		}
	}

	/// <summary>vz[i] = -vz[i] (no-op for gf256, mod-251 negation otherwise).</summary>
	private void NegTabPoints(byte[] vz, int vzOff, int size) {
		if (!IsP251()) {
			return;
		}
		for (int i = 0; i < size; ++i) {
			int v = vz[vzOff + i] & 0xff;
			vz[vzOff + i] = (byte)((v != 0) ? (251 - v) : 0);
		}
	}

	/// <summary>vecMat-cols-muladd over the sliced H_A representation (GF(256)/p251).</summary>
	private void VecMatNColsMulAdd(byte[] vz, int vzOff, byte[] vx, int vxOff, byte[] my, int myOff, int m, int n) {
		if (IsP251()) {
			SDitHp251.VecMatNColsMulAdd(vz, vzOff, vx, vxOff, my, myOff, m, n);
		}
		else {
			SDitHgf256.VecMatNColsMulAdd(vz, vzOff, vx, vxOff, my, myOff, m, n);
		}
	}

	// ----- extension-field byte-array helpers -----
	private void FpointAddBytes(byte[] dst, int dstOff, byte[] a, int aOff, byte[] b, int bOff) {
		if (!IsP251()) {
			for (int i = 0; i < extDegree; ++i) {
				dst[dstOff + i] = (byte)(((sbyte)a[aOff + i] ^ (sbyte)b[bOff + i]) & 0xff);
			}
		}
		else {
			for (int i = 0; i < extDegree; ++i) {
				int v = (a[aOff + i] & 0xff) + (b[bOff + i] & 0xff);
				dst[dstOff + i] = (byte)(v >= 251 ? v - 251 : v);
			}
		}
	}

	private void FpointSubBytes(byte[] dst, int dstOff, byte[] a, int aOff, byte[] b, int bOff) {
		if (!IsP251()) {
			for (int i = 0; i < extDegree; ++i) {
				dst[dstOff + i] = (byte)(((sbyte)a[aOff + i] ^ (sbyte)b[bOff + i]) & 0xff);
			}
		}
		else {
			for (int i = 0; i < extDegree; ++i) {
				int v = (a[aOff + i] & 0xff) + 251 - (b[bOff + i] & 0xff);
				dst[dstOff + i] = (byte)(v >= 251 ? v - 251 : v);
			}
		}
	}

	private void FpointMulBytes(byte[] dst, int dstOff, byte[] a, int aOff, byte[] b, int bOff) {
		int av = Pack.LittleEndianToInt(a, aOff);
		int bv = Pack.LittleEndianToInt(b, bOff);
		int r = IsP251() ? SDitHp251p4.MulNaive(av, bv) : SDitHgf2p32.MulNaive(av, bv);
		Pack.IntToLittleEndian(r, dst, dstOff);
	}

	/// <summary>Mixed (base × ext) multiplication: each byte of b multiplied by the base-field scalar a.</summary>
	private void FpointMulMixedBytes(byte[] dst, int dstOff, int a, byte[] b, int bOff) {
		if (!IsP251()) {
			for (int i = 0; i < extDegree; ++i) {
				dst[dstOff + i] = (byte)GF256Aes.Mul(a, b[bOff + i] & 0xff);
			}
		}
		else {
			for (int i = 0; i < extDegree; ++i) {
				dst[dstOff + i] = (byte)SDitHp251.MulNaive(a, b[bOff + i] & 0xff);
			}
		}
	}

	// ----- XOF / hash helpers -----
	private ShakeDigest NewXof() {
		return new ShakeDigest(xofBits);
	}

	private ShakeDigest PrgInit(byte[] seed, byte[] salt) {
		ShakeDigest x = NewXof();
		if (salt != null) {
			x.BlockUpdate(salt, 0, saltSize);
		}
		x.BlockUpdate(seed, 0, seedSize);
		return x;
	}

	private void Squeeze(ShakeDigest x, byte[] @out, int off, int len) {
		x.Output(@out, off, len);
	}

	/// <summary>
	/// Threshold-variant p251 rejection sampling. Matches the reference
	/// <c>gf251_random_elements</c> byte-for-byte: read <c>len-pos</c> bytes
	/// per iteration, filter accepted (&lt; 251) bytes in place, repeat until
	/// full. This differs from the hypercube engine's <c>sdith_xof_next_bytes_mod251</c>
	/// which oversamples by ~1.03x in a single read.
	/// </summary>
	private void SqueezeFieldBytes(ShakeDigest x, byte[] @out, int off, int len) {
		if (!IsP251()) {
			Squeeze(x, @out, off, len);
			return;
		}
		int pos = 0;
		byte[] buf = new byte[len];
		while (pos < len) {
			int need = len - pos;
			Squeeze(x, buf, 0, need);
			for (int i = 0; i < need; ++i) {
				int b = buf[i] & 0xff;
				if (b < 251) {
					@out[off + (pos++)] = (byte)b;
				}
			}
		}
	}

	// ----- key generation: identical instance generation as the hypercube engine -----
	public byte[][] GenerateKeyPair() {
		SDitHEngine helper = new SDitHEngine(@params, random);
		return helper.GenerateKeyPairThreshold();
	}

	public SDitHEngine.SDitHPrivateKeyExpanded ExpandPrivateKey(byte[] hASeed, byte[] y, byte[] sA, byte[] qPoly, byte[] pPoly) {
		return (new SDitHEngine(@params, random)).ExpandPrivateKey(hASeed, y, sA, qPoly, pPoly);
	}

	public SDitHEngine.SDitHPublicKeyExpanded ExpandPublicKey(byte[] hASeed, byte[] y) {
		return (new SDitHEngine(@params, random)).ExpandPublicKey(hASeed, y);
	}

	// ----- precomputed tables -----
	private byte[] GetFPoly() {
		if (IsP251()) {
			switch (@params.Category) {
			case 1:
				return SDitHPrecomputed.F_POLY_P251_CAT1;
			case 3:
				return SDitHPrecomputed.F_POLY_P251_CAT3;
			case 5:
				return SDitHPrecomputed.F_POLY_P251_CAT5;
			}
		}
		else {
			switch (@params.Category) {
			case 1:
				return SDitHPrecomputed.F_POLY_CAT1;
			case 3:
				return SDitHPrecomputed.F_POLY_CAT3;
			case 5:
				return SDitHPrecomputed.F_POLY_CAT5;
			}
		}
		throw new System.InvalidOperationException("unknown SDitH parameter set: " + @params.Name);
	}

	// ----- share-build helpers (Shamir-style polynomial evaluation) -----
	/// <summary>
	/// share = plain * eval^r + rnd[0]*eval^(r-1) + ... + rnd[r-1]
	/// Operates over the share byte buffer. For eval = 0, share = rnd[r-1] (no
	/// polynomial evaluation).
	/// </summary>
	private void ComputeCompleteShare(byte[] @out, byte[] plain, byte[][] rnd, int eval) {
		JavaSystem.Arraycopy(rnd[paramNbRevealed - 1], 0, @out, 0, shareSize);
		if (eval != 0) {
			for (int k = paramNbRevealed - 2; k >= 0; --k) {
				MulAndAddTabPoints(@out, 0, eval, rnd[k], 0, shareSize);
			}
			MulAndAddTabPoints(@out, 0, eval, plain, 0, shareSize);
		}
	}

	private void ComputeShareWit(byte[] outWit, byte[] plain, byte[][] rnd, int eval) {
		JavaSystem.Arraycopy(rnd[paramNbRevealed - 1], 0, outWit, 0, witSize);
		if (eval != 0) {
			for (int k = paramNbRevealed - 2; k >= 0; --k) {
				MulAndAddTabPoints(outWit, 0, eval, rnd[k], 0, witSize);
			}
			MulAndAddTabPoints(outWit, 0, eval, plain, 0, witSize);
		}
	}

	private void ComputeShareBroadcast(byte[] outBr, byte[] plainBr, byte[][] rndBr, int eval) {
		JavaSystem.Arraycopy(rndBr[paramNbRevealed - 1], 0, outBr, 0, brSize);
		if (eval != 0) {
			for (int k = paramNbRevealed - 2; k >= 0; --k) {
				MulAndAddTabPoints(outBr, 0, eval, rndBr[k], 0, brSize);
			}
			MulAndAddTabPoints(outBr, 0, eval, plainBr, 0, brSize);
		}
	}

	// ----- MPC challenge expansion -----
	/// <summary>Container for one MPC challenge instance.</summary>
	internal sealed partial class MpcChallenge {
		internal byte[] eval;

		// [t*ext]
		internal byte[] eps;

		// [d*t*ext]
		internal byte[][] powersOfCh;

		// [chunk_len+1][t*ext]
		internal byte[] fEval;
	}

	private SDitHThresholdEngine.MpcChallenge ExpandMpcChallenge(byte[] digest) {
		ShakeDigest x = NewXof();
		x.BlockUpdate(digest, 0, hashSize);
		SDitHThresholdEngine.MpcChallenge ch = new SDitHThresholdEngine.MpcChallenge();
		ch.eval = new byte[paramT * extDegree];
		ch.eps = new byte[paramD * paramT * extDegree];
		SqueezeFieldBytes(x, ch.eval, 0, ch.eval.Length);
		SqueezeFieldBytes(x, ch.eps, 0, ch.eps.Length);
		int chunkLen = paramMd;
		ch.powersOfCh = Arrays.New<byte>(chunkLen + 1, paramT * extDegree);
		for (int j = 0; j < paramT; ++j) {
			int off = j * extDegree;
			// powers_of_ch[0][off..off+ext-1] = 1 in ext field, i.e. [1, 0, 0, 0]
			ch.powersOfCh[0][off] = 1;
			// powers_of_ch[1] = eval[j]
			JavaSystem.Arraycopy(ch.eval, off, ch.powersOfCh[1], off, extDegree);
			// powers_of_ch[i] = powers_of_ch[i-1] * eval[j] (ext field)
			for (int i = 2; i <= chunkLen; ++i) {
				FpointMulBytes(ch.powersOfCh[i], off, ch.powersOfCh[i - 1], off, ch.eval, off);
			}
		}
		// f_eval[j] = sum_i f_poly[i] * eval[j]^i in ext field, for i=0..chunk_len
		ch.fEval = new byte[paramT * extDegree];
		byte[] fPoly = GetFPoly();
		GetEvalsInAllPoints(ch.fEval, fPoly, 0, chunkLen + 1, ch.powersOfCh);
		return ch;
	}

	private void GetEvalsInAllPoints(byte[] evals, byte[] poly, int polyOff, int nbCoefs, byte[][] powersOfCh) {
		int outLen = paramT * extDegree;
		Arrays.Fill(evals, unchecked((byte)(0)));
		// No zero-coefficient skip: the polynomial here is frequently secret
		// share data (Q / P / S — and on the plain-broadcast path the actual
		// witness polynomials), so work must not depend on coefficient values.
		// The C reference's matcols_muladd is likewise skip-free.
		if (!IsP251()) {
			for (int j = 0; j < nbCoefs; ++j) {
				int coef = poly[polyOff + j] & 0xff;
				byte[] row = powersOfCh[j];
				int i = 0;
				for (; i + 8 <= outLen; i += 8) {
					long e = Pack.LittleEndianToLong(evals, i) ^ GF256Aes.MulFx8(coef, Pack.LittleEndianToLong(row, i));
					Pack.LongToLittleEndian(e, evals, i);
				}
				for (; i < outLen; ++i) {
					evals[i] = (byte)((evals[i] & 0xff) ^ GF256Aes.Mul(coef, row[i] & 0xff));
				}
			}
		}
		else {
			int[] acc = new int[outLen];
			for (int j = 0; j < nbCoefs; ++j) {
				int coef = poly[polyOff + j] & 0xff;
				byte[] row = powersOfCh[j];
				for (int i = 0; i < outLen; ++i) {
					acc[i] += (row[i] & 0xff) * coef;
				}
			}
			for (int i = 0; i < outLen; ++i) {
				evals[i] = (byte)SDitHp251.Reduce32(acc[i]);
			}
		}
	}

	// ----- MPC compute communications -----
	/// <summary>
	/// Runs the simulated MPC protocol on the given share, producing the
	/// broadcast output. Matches <c>run_multiparty_computation</c> in the
	/// reference, with field-aware sub/neg semantics.
	/// </summary>
	/// <param name="outBr">broadcast output buffer (size <c>brSize</c>)</param>
	/// <param name="mpcCh">MPC challenge (eval/eps/powers/f_eval)</param>
	/// <param name="share">input share (size <c>shareSize</c>)</param>
	/// <param name="plainBr">plaintext broadcast (used in the v term)</param>
	/// <param name="hA">expanded SD matrix (slices)</param>
	/// <param name="y">syndrome (only used when <c>hasSharingOffset</c>)</param>
	/// <param name="hasSharingOffset">1 if this share carries the SD offset (s_B = y - H s_A), 0 otherwise</param>
	/// <param name="entireComputation">if true compute the v term too; if false only alpha and beta are set</param>
	private void RunMultipartyComputation(byte[] outBr, SDitHThresholdEngine.MpcChallenge mpcCh, byte[] share, byte[] plainBr, byte[][] hA, byte[] y, bool hasSharingOffset, bool entireComputation) {
		// s = s_A || s_B; size = paramD * paramMd = m bytes (codeword length).
		byte[] s = new byte[paramD * paramMd];
		JavaSystem.Arraycopy(share, shareSA, s, 0, paramK);
		// Compute syndrome in a paramHaNSlice*128 byte buffer (matches sliced H_A layout),
		// then copy the meaningful first paramYSize bytes into s[paramK..].
		byte[] syndromeBuf = new byte[paramHaNSlice * 128];
		if (hasSharingOffset) {
			JavaSystem.Arraycopy(y, 0, syndromeBuf, 0, paramYSize);
		}
		// s_B = y - H_A s_A
		NegTabPoints(syndromeBuf, 0, paramYSize);
		for (int slice = 0; slice < paramHaNSlice; ++slice) {
			VecMatNColsMulAdd(syndromeBuf, slice * 128, share, shareSA, hA[slice], 0, paramK, 128);
		}
		NegTabPoints(syndromeBuf, 0, paramYSize);
		JavaSystem.Arraycopy(syndromeBuf, 0, s, paramK, paramYSize);
		// Initialize broadcast alpha and beta to zero.
		Arrays.Fill(outBr, brAlpha, brV, unchecked((byte)(0)));
		// Q evaluations -> alpha
		byte[] alphaTmp = new byte[paramT * extDegree];
		for (int np = 0; np < paramD; ++np) {
			int qOff = shareQ + np * paramWd;
			// For q (monic of degree wd, stored as wd non-leading coeffs), we evaluate
			// a wd-degree monic polynomial. But the reference passes PARAM_CHUNK_WEIGHT
			// (= wd) coefficients to get_evals_in_all_points — which is wd coefficients
			// corresponding to the non-leading terms. The leading 1*r^w is added later
			// (the "add r^w" step inside the alpha update).
			GetEvalsInAllPoints(alphaTmp, share, qOff, paramWd, mpcCh.powersOfCh);
			JavaSystem.Arraycopy(alphaTmp, 0, outBr, brAlpha + np * paramT * extDegree, paramT * extDegree);
		}
		// S evaluations -> beta
		for (int np = 0; np < paramD; ++np) {
			int sOff = np * paramMd;
			GetEvalsInAllPoints(alphaTmp, s, sOff, paramMd, mpcCh.powersOfCh);
			JavaSystem.Arraycopy(alphaTmp, 0, outBr, brBeta + np * paramT * extDegree, paramT * extDegree);
		}
		// P evaluations (only for entire_computation)
		byte[][] pEvals = null;
		if (entireComputation) {
			pEvals = Arrays.New<byte>(paramD, paramT * extDegree);
			for (int np = 0; np < paramD; ++np) {
				int pOff = shareP + np * paramWd;
				GetEvalsInAllPoints(pEvals[np], share, pOff, paramWd, mpcCh.powersOfCh);
			}
		}
		// Per j: combine alpha, beta, v with shares of a,b,c.
		byte[] tmp = new byte[extDegree];
		for (int j = 0; j < paramT; ++j) {
			int jOff = j * extDegree;
			// v[j] init = 0; if entire_computation: v[j] -= corr.c[j]
			for (int b = 0; b < extDegree; ++b) {
				outBr[brV + jOff + b] = 0;
			}
			if (entireComputation) {
				FpointSubBytes(outBr, brV + jOff, outBr, brV + jOff, share, shareC + jOff);
			}
			for (int np = 0; np < paramD; ++np) {
				int alphaOff = brAlpha + (np * paramT + j) * extDegree;
				int betaOff = brBeta + (np * paramT + j) * extDegree;
				int aOff = shareA + (np * paramT + j) * extDegree;
				int bOff = shareB + (np * paramT + j) * extDegree;
				int epsOff = (np * paramT + j) * extDegree;
				// alpha = eps * (r^w + Q(r)) + a
				if (hasSharingOffset) {
					FpointAddBytes(outBr, alphaOff, outBr, alphaOff, mpcCh.powersOfCh[paramWd], jOff);
				}
				FpointMulBytes(outBr, alphaOff, outBr, alphaOff, mpcCh.eps, epsOff);
				FpointAddBytes(outBr, alphaOff, outBr, alphaOff, share, aOff);
				// beta = S(r) + b
				FpointAddBytes(outBr, betaOff, outBr, betaOff, share, bOff);
				if (entireComputation) {
					// v += eps * F(r) * P(r)
					FpointMulBytes(tmp, 0, pEvals[np], jOff, mpcCh.eps, epsOff);
					FpointMulBytes(tmp, 0, tmp, 0, mpcCh.fEval, jOff);
					FpointAddBytes(outBr, brV + jOff, outBr, brV + jOff, tmp, 0);
					// v += plain_alpha * b
					FpointMulBytes(tmp, 0, plainBr, brAlpha + (np * paramT + j) * extDegree, share, bOff);
					FpointAddBytes(outBr, brV + jOff, outBr, brV + jOff, tmp, 0);
					// v += plain_beta * a
					FpointMulBytes(tmp, 0, plainBr, brBeta + (np * paramT + j) * extDegree, share, aOff);
					FpointAddBytes(outBr, brV + jOff, outBr, brV + jOff, tmp, 0);
					// v -= plain_alpha * plain_beta (only when sharing offset)
					if (hasSharingOffset) {
						FpointMulBytes(tmp, 0, plainBr, brAlpha + (np * paramT + j) * extDegree, plainBr, brBeta + (np * paramT + j) * extDegree);
						FpointSubBytes(outBr, brV + jOff, outBr, brV + jOff, tmp, 0);
					}
				}
			}
		}
	}

	/// <summary>
	/// The plain broadcast = run MPC on plain share, hasSharingOffset=true,
	/// entireComputation=false (the v term is zero by construction so we skip it).
	/// </summary>
	private void MpcComputePlainBroadcast(byte[] outBr, SDitHThresholdEngine.MpcChallenge mpcCh, byte[] plain, byte[][] hA, byte[] y) {
		RunMultipartyComputation(outBr, mpcCh, plain, outBr, hA, y, true, false);
	}

	/// <summary>
	/// Per-rnd-share broadcast = run MPC on a random share, hasSharingOffset=false,
	/// entireComputation=true (full v term).
	/// </summary>
	private void MpcComputeCommunications(byte[] outBr, SDitHThresholdEngine.MpcChallenge mpcCh, byte[] share, byte[] plainBr, byte[][] hA, byte[] y, bool hasSharingOffset) {
		RunMultipartyComputation(outBr, mpcCh, share, plainBr, hA, y, hasSharingOffset, true);
	}

	/// <summary>
	/// Reverse: given a share's witness portion and a broadcast, recover the
	/// (unif, corr) parts. Used in verification.
	/// </summary>
	private void MpcComputeCommunicationsInverse(byte[] share, SDitHThresholdEngine.MpcChallenge mpcCh, byte[] broadcast, byte[] plainBr, byte[][] hA, byte[] y, bool hasSharingOffset) {
		// Build s = s_A || s_B (same layout as forward) for the polynomial evaluations.
		byte[] s = new byte[paramD * paramMd];
		JavaSystem.Arraycopy(share, shareSA, s, 0, paramK);
		byte[] syndromeBuf = new byte[paramHaNSlice * 128];
		if (hasSharingOffset) {
			JavaSystem.Arraycopy(y, 0, syndromeBuf, 0, paramYSize);
		}
		NegTabPoints(syndromeBuf, 0, paramYSize);
		for (int slice = 0; slice < paramHaNSlice; ++slice) {
			VecMatNColsMulAdd(syndromeBuf, slice * 128, share, shareSA, hA[slice], 0, paramK, 128);
		}
		NegTabPoints(syndromeBuf, 0, paramYSize);
		JavaSystem.Arraycopy(syndromeBuf, 0, s, paramK, paramYSize);
		// share.unif.a[np][j] = Q evaluations
		byte[] tmpEvals = new byte[paramT * extDegree];
		for (int np = 0; np < paramD; ++np) {
			int qOff = shareQ + np * paramWd;
			GetEvalsInAllPoints(tmpEvals, share, qOff, paramWd, mpcCh.powersOfCh);
			JavaSystem.Arraycopy(tmpEvals, 0, share, shareA + np * paramT * extDegree, paramT * extDegree);
		}
		// share.unif.b[np][j] = S evaluations
		for (int np = 0; np < paramD; ++np) {
			int sOff = np * paramMd;
			GetEvalsInAllPoints(tmpEvals, s, sOff, paramMd, mpcCh.powersOfCh);
			JavaSystem.Arraycopy(tmpEvals, 0, share, shareB + np * paramT * extDegree, paramT * extDegree);
		}
		// P evals
		byte[][] pEvals = Arrays.New<byte>(paramD, paramT * extDegree);
		for (int np = 0; np < paramD; ++np) {
			int pOff = shareP + np * paramWd;
			GetEvalsInAllPoints(pEvals[np], share, pOff, paramWd, mpcCh.powersOfCh);
		}
		byte[] tmp = new byte[extDegree];
		for (int j = 0; j < paramT; ++j) {
			int jOff = j * extDegree;
			// corr.c[j] = -broadcast.v[j]
			for (int b = 0; b < extDegree; ++b) {
				share[shareC + jOff + b] = 0;
			}
			FpointSubBytes(share, shareC + jOff, share, shareC + jOff, broadcast, brV + jOff);
			for (int np = 0; np < paramD; ++np) {
				int aOff = shareA + (np * paramT + j) * extDegree;
				int bOff = shareB + (np * paramT + j) * extDegree;
				int alphaOff = brAlpha + (np * paramT + j) * extDegree;
				int betaOff = brBeta + (np * paramT + j) * extDegree;
				int epsOff = (np * paramT + j) * extDegree;
				// a = -eps*(r^w + Q(r)) + alpha
				if (hasSharingOffset) {
					FpointAddBytes(share, aOff, share, aOff, mpcCh.powersOfCh[paramWd], jOff);
				}
				FpointMulBytes(share, aOff, share, aOff, mpcCh.eps, epsOff);
				NegTabPoints(share, aOff, extDegree);
				// For GF(256), negation is identity, so the add becomes XOR
				FpointAddBytes(share, aOff, share, aOff, broadcast, alphaOff);
				// b = -S(r) + beta
				NegTabPoints(share, bOff, extDegree);
				FpointAddBytes(share, bOff, share, bOff, broadcast, betaOff);
				// corr.c[j] += eps * f_eval * pEvals[np][j]
				FpointMulBytes(tmp, 0, pEvals[np], jOff, mpcCh.eps, epsOff);
				FpointMulBytes(tmp, 0, tmp, 0, mpcCh.fEval, jOff);
				FpointAddBytes(share, shareC + jOff, share, shareC + jOff, tmp, 0);
				// corr.c[j] += plain_alpha * b
				FpointMulBytes(tmp, 0, plainBr, alphaOff, share, bOff);
				FpointAddBytes(share, shareC + jOff, share, shareC + jOff, tmp, 0);
				// corr.c[j] += plain_beta * a
				FpointMulBytes(tmp, 0, plainBr, betaOff, share, aOff);
				FpointAddBytes(share, shareC + jOff, share, shareC + jOff, tmp, 0);
				// corr.c[j] -= plain_alpha * plain_beta (if sharing offset)
				if (hasSharingOffset) {
					FpointMulBytes(tmp, 0, plainBr, alphaOff, plainBr, betaOff);
					FpointSubBytes(share, shareC + jOff, share, shareC + jOff, tmp, 0);
				}
			}
		}
	}

	// ----- commit / merkle tree -----
	private void CommitShare(byte[] outCommit, byte[] share, byte[] salt, int e, int i) {
		SDitHHash h = SDitHHash.Sha3(hashBits, SDitHHash.HASH_COM);
		h.Update(salt, 0, saltSize);
		h.Update((byte)(e & 0xff));
		h.Update((byte)((e >>> 8) & 0xff));
		h.Update((byte)(i & 0xff));
		h.Update((byte)((i >>> 8) & 0xff));
		h.Update(share, 0, shareSize);
		h.DoFinal(outCommit, 0);
	}

	/// <summary>
	/// Build a Merkle tree over an array of leaf commitments and return the
	/// root. The tree height = ceilLog2(nbLeaves).
	/// </summary>
	private static int CeilLog2(int x) {
		if (x <= 1) {
			return 0;
		}
		int n = 0;
		int v = x - 1;
		while (v > 0) {
			v >>>= 1;
			n++;
		}
		return n;
	}

	/// <summary>
	/// Per-execution Merkle tree. Stored as a flat node array (1-based: nodes[index-1]).
	/// Build via build_merkle_tree, open via open_merkle_tree.
	/// </summary>
	internal sealed partial class MerkleTree {
		internal readonly int nbLeaves;

		internal readonly int height;

		internal readonly int nbNodes;

		internal readonly byte[][] nodes;

		internal MerkleTree(SDitHThresholdEngine outer_, int nbLeaves) {
			this.outer_ = outer_;
			this.nbLeaves = nbLeaves;
			this.height = SDitHThresholdEngine.CeilLog2(nbLeaves);
			this.nbNodes = (1 << height) + nbLeaves - 1;
			this.nodes = Arrays.New<byte>(nbNodes, outer_.hashSize);
		}

		internal void Build(byte[][] leafData) {
			int firstIndex = nbNodes - nbLeaves + 1;
			int lastIndex = nbNodes;
			for (int i = 0; i < nbLeaves; ++i) {
				JavaSystem.Arraycopy(leafData[i], 0, nodes[firstIndex - 1 + i], 0, outer_.hashSize);
			}
			for (int h = height - 1; h >= 0; --h) {
				int lastIsIsolated = 1 - (lastIndex & 1);
				firstIndex >>>= 1;
				lastIndex >>>= 1;
				for (int parent = firstIndex; parent <= lastIndex; ++parent) {
					SDitHHash ctx = SDitHHash.Sha3(outer_.hashBits, SDitHHash.HASH_TREE);
					// salt is null for threshold merkle tree
					ctx.Update((byte)(parent & 0xff));
					ctx.Update((byte)((parent >>> 8) & 0xff));
					ctx.Update(nodes[2 * parent - 1], 0, outer_.hashSize);
					if ((parent < lastIndex) || (lastIsIsolated == 0)) {
						ctx.Update(nodes[2 * parent], 0, outer_.hashSize);
					}
					ctx.DoFinal(nodes[parent - 1], 0);
				}
			}
		}

		internal byte[] GetRoot() {
			return nodes[0];
		}

		internal readonly SDitHThresholdEngine outer_;
	}

	/// <summary>
	/// Compute the indices of internal nodes that need to be revealed for
	/// authenticating the given leaves. Returns the list of node indices (each
	/// relative to a 1-based tree numbering). The list is in BFS/parent order
	/// as the C reference walks them.
	/// </summary>
	private int[] GetRevealedNodes(int treeDepth, int nbLeaves, int[] leavesIndexes) {
		int nbRevealedLeaves = leavesIndexes.Length;
		int[] queue = new int[nbRevealedLeaves];
		int firstIndex = 1 << treeDepth;
		int lastIndex = firstIndex + nbLeaves - 1;
		for (int i = 0; i < nbRevealedLeaves; ++i) {
			queue[i] = firstIndex + leavesIndexes[i];
		}
		int queueStart = 0;
		int queueStop = 0;
		int[] revealed = new int[treeDepth * nbRevealedLeaves];
		int nbRevealedNodes = 0;
		while (queue[queueStart] != 1) {
			int index = queue[queueStart];
			queueStart++;
			if (queueStart == nbRevealedLeaves) {
				queueStart = 0;
			}
			if (index < firstIndex) {
				firstIndex >>>= 1;
				lastIndex >>>= 1;
			}
			bool isLeftChild = ((index & 1) == 0);
			if (isLeftChild && index == lastIndex) {
				// isolated — no sibling
			}
			else {
				int candidateIndex = queue[queueStart];
				bool queueIsEmpty = (queueStart == queueStop);
				if (isLeftChild && candidateIndex == index + 1 && !queueIsEmpty) {
					queueStart++;
					if (queueStart == nbRevealedLeaves) {
						queueStart = 0;
					}
				}
				else {
					revealed[nbRevealedNodes++] = isLeftChild ? (index + 1) : (index - 1);
				}
			}
			int parent = index >>> 1;
			queue[queueStop] = parent;
			queueStop++;
			if (queueStop == nbRevealedLeaves) {
				queueStop = 0;
			}
		}
		int[] @out = new int[nbRevealedNodes];
		JavaSystem.Arraycopy(revealed, 0, @out, 0, nbRevealedNodes);
		return @out;
	}

	/// <summary>
	/// Returns the bytes (concatenated digests) of the revealed nodes for
	/// authenticating <c>openLeaves</c> in the tree.
	/// </summary>
	private byte[] OpenMerkleTree(SDitHThresholdEngine.MerkleTree tree, int[] openLeaves) {
		int[] revealed = GetRevealedNodes(tree.height, tree.nbLeaves, openLeaves);
		byte[] auth = new byte[revealed.Length * hashSize];
		for (int i = 0; i < revealed.Length; ++i) {
			JavaSystem.Arraycopy(tree.nodes[revealed[i] - 1], 0, auth, i * hashSize, hashSize);
		}
		return auth;
	}

	private int GetAuthSize(int treeDepth, int nbLeaves, int[] openLeaves) {
		return GetRevealedNodes(treeDepth, nbLeaves, openLeaves).Length * hashSize;
	}

	/// <summary>
	/// Recompute Merkle root from authentication path. Modifies the leaves
	/// buffer (treated as a circular queue). Returns the root or null on error.
	/// </summary>
	private byte[] GetMerkleRootFromAuth(int treeDepth, int nbLeaves, int[] openLeaves, byte[] leavesQueue, int leavesQueueOff, byte[] auth, int authOff, int authSize) {
		int nbRevealedLeaves = openLeaves.Length;
		int firstIndex = 1 << treeDepth;
		int lastIndex = firstIndex + nbLeaves - 1;
		int[] queueIndexes = new int[nbRevealedLeaves];
		for (int i = 0; i < nbRevealedLeaves; ++i) {
			queueIndexes[i] = firstIndex + openLeaves[i];
		}
		int queueStart = 0;
		int queueStop = 0;
		byte[] root = new byte[hashSize];
		while (queueIndexes[queueStart] != 1) {
			int index = queueIndexes[queueStart];
			int nodeOff = leavesQueueOff + queueStart * hashSize;
			queueStart++;
			if (queueStart == nbRevealedLeaves) {
				queueStart = 0;
			}
			if (index < firstIndex) {
				firstIndex >>>= 1;
				lastIndex >>>= 1;
			}
			bool isLeftChild = ((index & 1) == 0);
			byte[] siblingNode = null;
			int siblingOff = 0;
			int leftNodeOff = nodeOff;
			int rightNodeOff = 0;
			bool rightFromAuth = false;
			byte[] leftHost = leavesQueue;
			byte[] rightHost = leavesQueue;
			if (isLeftChild && index == lastIndex) {
				// isolated — only one child
				siblingNode = null;
			}
			else {
				int candidateIndex = queueIndexes[queueStart];
				bool queueIsEmpty = (queueStart == queueStop);
				if (isLeftChild && candidateIndex == index + 1 && !queueIsEmpty) {
					siblingNode = leavesQueue;
					siblingOff = leavesQueueOff + queueStart * hashSize;
					queueStart++;
					if (queueStart == nbRevealedLeaves) {
						queueStart = 0;
					}
					rightHost = leavesQueue;
					rightNodeOff = siblingOff;
				}
				else {
					if (authSize >= hashSize) {
						siblingNode = auth;
						siblingOff = authOff;
						authOff += hashSize;
						authSize -= hashSize;
					}
					else {
						return null;
					}
					if (!isLeftChild) {
						// swap
						leftHost = siblingNode;
						leftNodeOff = siblingOff;
						rightHost = leavesQueue;
						rightNodeOff = nodeOff;
					}
					else {
						rightHost = siblingNode;
						rightNodeOff = siblingOff;
					}
					rightFromAuth = true;
				}
			}
			int parent = index >>> 1;
			SDitHHash ctx = SDitHHash.Sha3(hashBits, SDitHHash.HASH_TREE);
			ctx.Update((byte)(parent & 0xff));
			ctx.Update((byte)((parent >>> 8) & 0xff));
			ctx.Update(leftHost, leftNodeOff, hashSize);
			if (siblingNode != null || !isLeftChild || (rightFromAuth)) {
				if (siblingNode != null) {
					ctx.Update(rightHost, rightNodeOff, hashSize);
				}
			}
			ctx.DoFinal(leavesQueue, leavesQueueOff + queueStop * hashSize);
			queueIndexes[queueStop] = parent;
			queueStop++;
			if (queueStop == nbRevealedLeaves) {
				queueStop = 0;
			}
		}
		JavaSystem.Arraycopy(leavesQueue, leavesQueueOff + queueStart * hashSize, root, 0, hashSize);
		if (authSize != 0) {
			return null;
		}
		return root;
	}

	// ----- view-challenge expansion -----
	/// <summary>
	/// Raw-Keccak XOF wrapper. The reference implementation's
	/// <c>expand_view_challenge_hash</c> calls <c>xof_squeeze</c> without a
	/// preceding <c>xof_final</c>, which the XKCP Keccak handles by padding
	/// with the raw <c>0x01</c> suffix (i.e. no NIST domain separator). To
	/// match this byte-for-byte, the Java port uses Keccak[1600] directly via
	/// a <see cref="KeccakDigest"/> subclass that skips the SHAKE 4-bit <c>0x0F</c>
	/// absorbBits step. The <c>xof_init/xof_update</c> and <c>xof_final</c>
	/// paths (used by <c>expand_mpc_challenge_hash</c> and <c>prg_init</c>)
	/// remain standard SHAKE.
	/// </summary>
	internal sealed partial class RawKeccakXof : KeccakDigest {
		internal RawKeccakXof(int bitLength) : base(bitLength) {
		}

		internal void Output(byte[] @out, int off, int len) {
			Squeeze(@out, off, ((long)len) * 8);
		}
	}

	private int[][] ExpandViewChallenge(byte[] digest) {
		SDitHThresholdEngine.RawKeccakXof x = new SDitHThresholdEngine.RawKeccakXof(xofBits);
		x.BlockUpdate(digest, 0, hashSize);
		int[][] views = Arrays.New<int>(paramTau, paramNbRevealed);
		int mask = (1 << paramLogNbParties) - 1;
		byte[] tmp = new byte[2];
		for (int e = 0; e < paramTau; ++e) {
			for (int p = 0; p < paramNbRevealed; ++p) {
				int value;
				while (true) {
					while (true) {
						x.Output(tmp, 0, 2);
						value = (tmp[0] & 0xff) | ((tmp[1] & 0xff) << 8);
						value &= mask;
						if (value < paramNbParties) {
							break;
						}
					}
					bool unique = true;
					for (int j = 0; j < p; ++j) {
						if (views[e][j] == value) {
							unique = false;
							break;
						}
					}
					if (unique) {
						break;
					}
				}
				views[e][p] = value;
			}
			// Sort views[e] ascending
			Arrays.Sort(views[e]);
		}
		return views;
	}

	// ----- hash builders -----
	private byte[] HashForMpcChallenge(SDitHEngine.SDitHPublicKeyExpanded inst, byte[] salt, byte[][] merkleRoots) {
		SDitHHash h = SDitHHash.Sha3(hashBits, SDitHHash.HASH_H1);
		h.Update(inst.hASeed, 0, seedSize);
		h.Update(inst.y, 0, paramYSize);
		h.Update(salt, 0, saltSize);
		for (int e = 0; e < paramTau; ++e) {
			h.Update(merkleRoots[e], 0, hashSize);
		}
		byte[] @out = new byte[hashSize];
		h.DoFinal(@out, 0);
		return @out;
	}

	private byte[] HashForViewChallenge(byte[] mpcChallengeHash, byte[][][] broadcasts, byte[] plainBroadcast, byte[] salt, byte[] msg, int msgOff, int msgLen) {
		SDitHHash h = SDitHHash.Sha3(hashBits, SDitHHash.HASH_H2);
		if (msgLen > 0) {
			h.Update(msg, msgOff, msgLen);
		}
		h.Update(salt, 0, saltSize);
		h.Update(mpcChallengeHash, 0, hashSize);
		// Absorb only the unif-sized prefix of plain_broadcast (alpha + beta). v is zero.
		h.Update(plainBroadcast, 0, compressedBrSize);
		for (int e = 0; e < paramTau; ++e) {
			for (int p = 0; p < paramNbRevealed; ++p) {
				h.Update(broadcasts[e][p], 0, brSize);
			}
		}
		byte[] @out = new byte[hashSize];
		h.DoFinal(@out, 0);
		return @out;
	}

	// ----- signing top-level -----
	public byte[] Sign(SDitHEngine.SDitHPrivateKeyExpanded sk, byte[] msg, int msgOff, int msgLen) {
		byte[] salt = new byte[saltSize];
		random.NextBytes(salt);
		byte[] seed = new byte[seedSize];
		random.NextBytes(seed);
		return SignCore(sk, msg, msgOff, msgLen, salt, seed);
	}

	private byte[] SignCore(SDitHEngine.SDitHPrivateKeyExpanded sk, byte[] msg, int msgOff, int msgLen, byte[] salt, byte[] seed) {
		ShakeDigest entropy = PrgInit(seed, salt);
		// Build plain share: wit = (sA, qPoly, pPoly); unif = random; corr = computeCorrelated(unif).
		byte[] plain = new byte[shareSize];
		JavaSystem.Arraycopy(sk.sA, 0, plain, shareSA, paramK);
		JavaSystem.Arraycopy(sk.qPoly, 0, plain, shareQ, paramD * paramWd);
		JavaSystem.Arraycopy(sk.pPoly, 0, plain, shareP, paramD * paramWd);
		// a + b: random field bytes (unifSize)
		SqueezeFieldBytes(entropy, plain, shareA, unifSize);
		// corr.c[j] = sum_np ext-mul(a[np][j], b[np][j])
		ComputeCorrelated(plain);
		// Sample rnd shares — NB_EXEC * NB_REVEALED * SHARE_SIZE bytes
		byte[][][] rndShares = Arrays.New<byte>(paramTau, paramNbRevealed, shareSize);
		// The reference uses one big vec_rnd into a contiguous buffer
		byte[] rndBuf = new byte[paramTau * paramNbRevealed * shareSize];
		SqueezeFieldBytes(entropy, rndBuf, 0, rndBuf.Length);
		int idx = 0;
		for (int e = 0; e < paramTau; ++e) {
			for (int p = 0; p < paramNbRevealed; ++p) {
				JavaSystem.Arraycopy(rndBuf, idx, rndShares[e][p], 0, shareSize);
				idx += shareSize;
			}
		}
		// Per-execution: compute share for each party, commit, build merkle tree.
		// The commitments buffer holds SHA3 outputs (public hashes), so it can
		// safely be reused across executions — every party slot is overwritten
		// before the merkle tree is built.
		byte[][] merkleRoots = Arrays.New<byte>(paramTau, hashSize);
		SDitHThresholdEngine.MerkleTree[] merkleTrees = new SDitHThresholdEngine.MerkleTree[paramTau];
		byte[] curShare = new byte[shareSize];
		byte[][] commitments = Arrays.New<byte>(paramNbParties, commitSize);
		for (int e = 0; e < paramTau; ++e) {
			for (int i = 0; i < paramNbParties; ++i) {
				ComputeCompleteShare(curShare, plain, rndShares[e], i);
				CommitShare(commitments[i], curShare, salt, e, i);
			}
			merkleTrees[e] = new SDitHThresholdEngine.MerkleTree(this, paramNbParties);
			merkleTrees[e].Build(commitments);
			JavaSystem.Arraycopy(merkleTrees[e].GetRoot(), 0, merkleRoots[e], 0, hashSize);
		}
		// Construct an instance bag (for the H1 hash)
		SDitHEngine.SDitHPublicKeyExpanded instBag = new SDitHEngine.SDitHPublicKeyExpanded();
		instBag.hASeed = sk.hASeed;
		instBag.y = sk.y;
		instBag.hA = sk.hA;
		// Hash for MPC challenge
		byte[] mpcChallengeHash = HashForMpcChallenge(instBag, salt, merkleRoots);
		SDitHThresholdEngine.MpcChallenge mpcCh = ExpandMpcChallenge(mpcChallengeHash);
		// Compute plain broadcast
		byte[] plainBr = new byte[brSize];
		MpcComputePlainBroadcast(plainBr, mpcCh, plain, sk.hA, sk.y);
		// Compute broadcasts for each rnd share
		byte[][][] broadcasts = Arrays.New<byte>(paramTau, paramNbRevealed, brSize);
		for (int e = 0; e < paramTau; ++e) {
			for (int p = 0; p < paramNbRevealed; ++p) {
				MpcComputeCommunications(broadcasts[e][p], mpcCh, rndShares[e][p], plainBr, sk.hA, sk.y, false);
			}
		}
		// Hash for view challenge
		byte[] viewChalHash = HashForViewChallenge(mpcChallengeHash, broadcasts, plainBr, salt, msg, msgOff, msgLen);
		int[][] openViews = ExpandViewChallenge(viewChalHash);
		// Build cv_info (auth path) per execution and witness shares for opened parties
		byte[][] cvInfos = new byte[paramTau][];
		byte[][][] witShares = Arrays.New<byte>(paramTau, paramNbRevealed, witSize);
		for (int e = 0; e < paramTau; ++e) {
			cvInfos[e] = OpenMerkleTree(merkleTrees[e], openViews[e]);
			for (int p = 0; p < paramNbRevealed; ++p) {
				ComputeShareWit(witShares[e][p], plain, rndShares[e], openViews[e][p]);
			}
		}
		// Serialize signature
		int totalAuth = 0;
		for (int e = 0; e < paramTau; ++e) {
			totalAuth += cvInfos[e].Length;
		}
		int sigSize = saltSize + hashSize + compressedBrSize + paramTau * paramNbRevealed * (brSize + witSize) + totalAuth;
		byte[] sig = new byte[sigSize];
		int off = 0;
		JavaSystem.Arraycopy(salt, 0, sig, off, saltSize);
		off += saltSize;
		JavaSystem.Arraycopy(mpcChallengeHash, 0, sig, off, hashSize);
		off += hashSize;
		JavaSystem.Arraycopy(plainBr, 0, sig, off, compressedBrSize);
		off += compressedBrSize;
		for (int e = 0; e < paramTau; ++e) {
			for (int p = 0; p < paramNbRevealed; ++p) {
				JavaSystem.Arraycopy(broadcasts[e][p], 0, sig, off, brSize);
				off += brSize;
				JavaSystem.Arraycopy(witShares[e][p], 0, sig, off, witSize);
				off += witSize;
			}
		}
		for (int e = 0; e < paramTau; ++e) {
			JavaSystem.Arraycopy(cvInfos[e], 0, sig, off, cvInfos[e].Length);
			off += cvInfos[e].Length;
		}
		return sig;
	}

	private void ComputeCorrelated(byte[] share) {
		// c[j] = sum_np mul_ext(a[np][j], b[np][j])
		byte[] tmp = new byte[extDegree];
		for (int j = 0; j < paramT; ++j) {
			int jOff = j * extDegree;
			for (int b = 0; b < extDegree; ++b) {
				share[shareC + jOff + b] = 0;
			}
			for (int np = 0; np < paramD; ++np) {
				FpointMulBytes(tmp, 0, share, shareA + (np * paramT + j) * extDegree, share, shareB + (np * paramT + j) * extDegree);
				FpointAddBytes(share, shareC + jOff, share, shareC + jOff, tmp, 0);
			}
		}
	}

	// ----- verification top-level -----
	public bool Verify(SDitHEngine.SDitHPublicKeyExpanded pk, byte[] msg, int msgOff, int msgLen, byte[] sig, int sigOff, int sigLen) {
		return DoVerify(pk, msg, msgOff, msgLen, sig, sigOff, sigLen);
	}

	private bool DoVerify(SDitHEngine.SDitHPublicKeyExpanded pk, byte[] msg, int msgOff, int msgLen, byte[] sig, int sigOff, int sigLen) {
		int minSize = saltSize + hashSize + compressedBrSize + paramTau * paramNbRevealed * (brSize + witSize);
		if (sigLen < minSize) {
			return false;
		}
		int off = sigOff;
		byte[] salt = new byte[saltSize];
		JavaSystem.Arraycopy(sig, off, salt, 0, saltSize);
		off += saltSize;
		byte[] mpcChallengeHash = new byte[hashSize];
		JavaSystem.Arraycopy(sig, off, mpcChallengeHash, 0, hashSize);
		off += hashSize;
		byte[] plainBr = new byte[brSize];
		// Plain broadcast is stored compressed (no v term).
		JavaSystem.Arraycopy(sig, off, plainBr, 0, compressedBrSize);
		// v portion is implicitly zero.
		off += compressedBrSize;
		byte[][][] broadcasts = Arrays.New<byte>(paramTau, paramNbRevealed, brSize);
		byte[][][] witShares = Arrays.New<byte>(paramTau, paramNbRevealed, witSize);
		for (int e = 0; e < paramTau; ++e) {
			for (int p = 0; p < paramNbRevealed; ++p) {
				JavaSystem.Arraycopy(sig, off, broadcasts[e][p], 0, brSize);
				off += brSize;
				JavaSystem.Arraycopy(sig, off, witShares[e][p], 0, witSize);
				off += witSize;
			}
		}
		// Recompute view challenge hash and expand to get open_views
		byte[] viewChalHash = HashForViewChallenge(mpcChallengeHash, broadcasts, plainBr, salt, msg, msgOff, msgLen);
		int[][] openViews = ExpandViewChallenge(viewChalHash);
		// Determine total cv_info size expected; the remaining bytes must match exactly.
		int expectedAuthTotal = 0;
		int[] perExecAuth = new int[paramTau];
		for (int e = 0; e < paramTau; ++e) {
			perExecAuth[e] = GetAuthSize(paramLogNbParties, paramNbParties, openViews[e]);
			expectedAuthTotal += perExecAuth[e];
		}
		int expectedTotalSize = (off - sigOff) + expectedAuthTotal;
		if (sigLen != expectedTotalSize) {
			return false;
		}
		// Expand MPC challenge and reconstruct per-execution merkle roots.
		// leavesQueue and shareCommitments hold only public SHA3 commit outputs;
		// they are fully overwritten on each execution so reuse is safe.
		SDitHThresholdEngine.MpcChallenge mpcCh = ExpandMpcChallenge(mpcChallengeHash);
		byte[][] merkleRoots = Arrays.New<byte>(paramTau, hashSize);
		byte[] share = new byte[shareSize];
		byte[] shBroadcast = new byte[brSize];
		byte[] leavesQueue = new byte[paramNbRevealed * hashSize];
		byte[] shareCommitments = new byte[paramNbRevealed * hashSize];
		for (int e = 0; e < paramTau; ++e) {
			for (int p = 0; p < paramNbRevealed; ++p) {
				int i = openViews[e][p];
				// sh_broadcast = compute_share_broadcast(plain_br, broadcasts[e][*], i)
				ComputeShareBroadcast(shBroadcast, plainBr, broadcasts[e], i);
				// Build share: copy wit, then derive unif and corr via inverse MPC
				Arrays.Fill(share, unchecked((byte)(0)));
				JavaSystem.Arraycopy(witShares[e][p], 0, share, shareSA, witSize);
				MpcComputeCommunicationsInverse(share, mpcCh, shBroadcast, plainBr, pk.hA, pk.y, i != 0);
				// Commit
				CommitShare(shareCommitments, p * hashSize, share, salt, e, i);
			}
			// Recompute merkle root from auth path
			// The leavesQueue starts as the share commitments (in order)
			JavaSystem.Arraycopy(shareCommitments, 0, leavesQueue, 0, paramNbRevealed * hashSize);
			byte[] root = GetMerkleRootFromAuth(paramLogNbParties, paramNbParties, openViews[e], leavesQueue, 0, sig, off, perExecAuth[e]);
			if (root == null) {
				return false;
			}
			off += perExecAuth[e];
			JavaSystem.Arraycopy(root, 0, merkleRoots[e], 0, hashSize);
		}
		// Build the instance bag (just hASeed and y) for h1 recomputation
		SDitHEngine.SDitHPublicKeyExpanded instBag = new SDitHEngine.SDitHPublicKeyExpanded();
		instBag.hASeed = pk.hASeed;
		instBag.y = pk.y;
		instBag.hA = pk.hA;
		byte[] recomputed = HashForMpcChallenge(instBag, salt, merkleRoots);
		return global::Org.BouncyCastle.Utilities.Arrays.AreEqual(recomputed, mpcChallengeHash);
	}

	// commit_share that writes into an offset within a buffer (for the verifier's leavesQueue assembly)
	private void CommitShare(byte[] outBuf, int outOff, byte[] share, byte[] salt, int e, int i) {
		SDitHHash h = SDitHHash.Sha3(hashBits, SDitHHash.HASH_COM);
		h.Update(salt, 0, saltSize);
		h.Update((byte)(e & 0xff));
		h.Update((byte)((e >>> 8) & 0xff));
		h.Update((byte)(i & 0xff));
		h.Update((byte)((i >>> 8) & 0xff));
		h.Update(share, 0, shareSize);
		h.DoFinal(outBuf, outOff);
	}

	public int MaxSignatureSize() {
		// Max possible signature size: bounded by treeMaxOpenLeaves authentication nodes per execution.
		return saltSize + hashSize + compressedBrSize + paramTau * paramNbRevealed * (brSize + witSize) + paramTau * @params.TreeMaxOpenLeaves * hashSize;
	}
}

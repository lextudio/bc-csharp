namespace Org.BouncyCastle.Pqc.Crypto.Qruov;

using Org.BouncyCastle.Sharpen;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>Port of the QR-UOV Round 2 reference implementation.</summary>
/// <remarks>
/// <para>
/// The original C code (file <c>qruov-round2-main/src/ref/qruov.c</c>) implements
/// the algorithm in terms of fixed-size C arrays driven by macro parameters; this
/// Java port carries the same dimensions inside a <see cref="QruovParameters"/> instance
/// so a single engine implementation covers every parameter set.
/// </para><para>
/// Element-level field ops are over F_q with q in {7, 31, 127} (each Fq fits in
/// a byte). F_q^L = F_q[X] / (x^L - fc * x^fe - fc0) is represented as an L-byte
/// array. Matrices follow the C indexing conventions: <c>MATRIX_VxV[i][k][j]</c>
/// is V rows, each row holds an L-tuple of length-V vectors.
/// </para><para>
/// Constant-time properties. Field arithmetic on secret-derived values
/// (<c>fqAdd</c>, <c>fqSub</c>, <c>fqInv</c>) is implemented branchlessly
/// with mask-select / linear-scan idioms so it is L1 (no data-dependent branch)
/// and L3 (no data-dependent memory access) safe. <c>fqMul</c> and the final
/// <c>% q</c> reductions in the polynomial-multiply kernels delegate to the
/// JVM's integer division, which is constant-latency on all modern x86-64 /
/// Arm64 microarchitectures (the same assumption the QR-UOV reference C makes).
/// </para><para>
/// The following code paths inherit the QR-UOV reference's variable-time
/// behaviour and are not constant-time, matching what the reference C
/// implementation does:
/// </para><list type="bullet">
///   <item><description>Rejection sampling in <c>rejSampPostProcess</c> — its iteration count
///       depends on PRG output bytes. The PRG output is mixed from a secret
///       seed in some call sites (e.g. <c>expandSk</c>), so timing of these
///       expansions leaks rejection statistics. Making this constant-time would
///       require touching every byte of the auxiliary buffer unconditionally;
///       neither the reference C nor the published AVX2 variant do so.</description></item>
///   <item><description><c>luDecompose</c> / <c>consistent</c> / <c>sampleASolution</c> —
///       the linear-algebra step that solves for the oil part of the signature
///       uses a Gaussian-elimination-with-row-pivoting on a matrix
///       (<c>eqn</c>) derived from the per-signature secret <c>y</c> and the
///       secret <c>Sd</c>. Pivot positions and zero-tests therefore depend on
///       secret data, and the access pattern through the row-permutation index
///       <c>ef.eqnIdx</c> is secret-derived (an L3 cache-line leak). The
///       linear system is a fresh random object per signature, so the leaked
///       structure is per-signature rather than long-term key material; the
///       same trade-off is made in the QR-UOV reference C. Note it is not shared
///       by the sibling UOV-family schemes in this tree: MAYO's <c>MayoSigner.ef</c> follows the reference's constant-time echelon form and
///       Snova's <c>performGaussianElimination</c> was made branchless, so
///       QR-UOV is the one left with a secret-dependent pivot search.</description></item>
///   <item><description>The <c>do { … } while (!consistent(…))</c> rejection loop in
///       <c>sign</c> retries on rank-deficient systems. The number of
///       iterations leaks via timing; for the standard parameter sets the
///       linear system has full rank with overwhelming probability so the loop
///       runs once in practice.</description></item>
/// </list>
/// </remarks>
internal partial class QruovEngine {
	private const int PRG_AES = QruovParameters.PrgAes;

	private const int PRG_SHAKE = QruovParameters.PrgShake;

	private readonly QruovParameters @params;

	private readonly int q;

	private readonly int L;

	private readonly int v;

	private readonly int m;

	private readonly int fc;

	private readonly int fe;

	private readonly int fc0;

	private readonly int V;

	private readonly int M;

	private readonly int N;

	private readonly int seedLen;

	private readonly int saltLen;

	private readonly int muLen;

	private readonly int ceilLog2Q;

	private readonly int tau1;

	private readonly int tau2;

	private readonly int tau3;

	private readonly int tau4;

	private readonly int prgType;

	private readonly byte[] fqInv;

	// Reusable accumulators for the polynomial-multiply kernels. The engine is
	// single-threaded per operation and these kernels are leaves (never nested
	// or reentrant), so a per-engine buffer avoids allocating a fresh
	// length-(2L-1) array on every one of the O(m*(V+M)) kernel invocations.
	// Each kernel clears its buffer on entry since it accumulates with '+='.
	private readonly long[] dotScratchV;

	private readonly long[] dotScratchM;

	private readonly int[] fqlScratch;

	// Reusable scratch for the matrix kernels. expandPk's r1/r2 hold public
	// (seedPk-derived) PRG output and are fully overwritten on each of the m
	// calls; the transpose buffer ([M][L][V]) and the MxM product buffer
	// ([M][L][M]) are likewise overwritten before use and are never live in two
	// overlapping calls. matrixTranspose / the matrix multiplies touch every
	// element in a fixed, value-independent order, so reusing these buffers
	// does not change any data-dependent branch or memory-access pattern.
	private readonly byte[] pkExpandR1;

	private readonly byte[] pkExpandR2;

	private readonly byte[][][] tmpMLV;

	private readonly byte[][][] tmpMLM;

	internal QruovEngine(QruovParameters @params) {
		this.@params = @params;
		this.q = @params.Q;
		this.L = @params.GetL();
		this.v = @params.GetV();
		this.m = @params.GetM();
		this.fc = @params.Fc;
		this.fe = @params.Fe;
		this.fc0 = @params.Fc0;
		this.V = @params.BigV;
		this.M = @params.BigM;
		this.N = @params.BigN;
		this.seedLen = @params.SeedLen;
		this.saltLen = @params.SaltLen;
		this.muLen = @params.MuLen;
		this.ceilLog2Q = @params.CeilLog2Q;
		this.tau1 = @params.Tau1;
		this.tau2 = @params.Tau2;
		this.tau3 = @params.Tau3;
		this.tau4 = @params.Tau4;
		this.prgType = @params.PrgType;
		this.fqInv = BuildInverseTable(q);
		this.dotScratchV = new long[2 * L - 1];
		this.dotScratchM = new long[2 * L - 1];
		this.fqlScratch = new int[2 * L - 1];
		this.pkExpandR1 = new byte[tau1];
		this.pkExpandR2 = new byte[tau2];
		this.tmpMLV = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(M, L, V);
		this.tmpMLM = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(M, L, M);
	}

	private static byte[] BuildInverseTable(int q) {
		byte[] inv = new byte[q];
		inv[0] = 0;
		for (int x = 1; x < q; x++) {
			for (int y = 1; y < q; y++) {
				if (((x * y) % q) == 1) {
					inv[x] = (byte)y;
					break;
				}
			}
		}
		return inv;
	}

	internal virtual int FqInv(int x) {
		// Constant-time table read: the secret-indexed lookup fqInv[x & 0xFF]
		// reveals which cache line was touched when the table spans more than
		// one line (q=127 occupies two 64-byte lines). Scan every slot under a
		// mask-select so the access pattern is fixed and content-independent.
		int xm = x & 0xFF;
		int result = 0;
		for (int i = 0; i < q; i++) {
			// ((xm ^ i) - 1) >> 31: -1 if xm == i, else 0.
			int mask = ((xm ^ i) - 1) >> 31;
			result |= (fqInv[i] & 0xFF) & mask;
		}
		return result;
	}

	internal virtual int FqAdd(int a, int b) {
		// Branchless reduction: (a+b) is in [0, 2q-2] for a,b in [0,q-1], so
		// a single conditional subtract suffices in place of the variable-
		// latency '% q'.
		int r = (a & 0xFF) + (b & 0xFF) - q;
		return r + (q & (r >> 31));
		// r<0 ? r+q : r
	}

	internal virtual int FqSub(int a, int b) {
		// Branchless add-back: (a-b) is in [-(q-1), q-1].
		int r = (a & 0xFF) - (b & 0xFF);
		return r + (q & (r >> 31));
		// r<0 ? r+q : r
	}

	internal virtual int FqMul(int a, int b) {
		// (a*b) is in [0, (q-1)^2] <= 15876 for q <= 127. The '% q' compiles to
		// a single idiv, which is constant-latency on modern x86-64 / Arm64.
		return ((a & 0xFF) * (b & 0xFF)) % q;
	}

	// -----------------------------------------------------------------------
	//  PRG primitives (AES-CTR and SHAKE)
	// -----------------------------------------------------------------------
	internal sealed partial class Prg {
		internal AesEngine aes;

		internal ShakeDigest shake;

		internal readonly bool useShake;

		internal KeyParameter aesKeyHolder;

		// Per-instance state for yieldBytes():
		// - SHAKE: BC's {@link SHAKEDigest#doFinal} resets the state after
		//   squeezing, so consecutive {@code doFinal} calls do NOT produce a
		//   continuous SHAKE stream. We instead use {@link SHAKEDigest#doOutput}
		//   throughout — the first call absorbs the suffix and starts squeezing,
		//   subsequent calls continue the same squeeze. This matches the legacy
		//   QR-UOV {@code MGF_yield} byte-by-byte stream behaviour the KAT
		//   vectors were generated against (the rewritten "max_size = 2*n1"
		//   MGF in mgf.c can only emit two yields and would have failed on KAT
		//   vectors needing 3+ salt iterations).
		// - AES: 128-bit big-endian block counter (matches OpenSSL EVP AES-CTR),
		//   plus a 16-byte buffer holding the unused tail of the last keystream
		//   block. OpenSSL's AES-CTR EVP_EncryptUpdate is byte-aligned (it
		//   keeps the partial trailing block across calls), so non-multiple-of-16
		//   yields (e.g. the 24-byte salt for cat-3) must not throw the partial
		//   block away — otherwise a second yield diverges from the C reference.
		internal byte[] aesCtr;

		internal byte[] aesPartial;

		// last keystream block (only the trailing bytes are unused)
		internal int aesPartialOff;

		// first unused byte in aesPartial; == 16 means empty
		internal Prg(QruovEngine outer_, byte[] seed) {
			this.outer_ = outer_;
			this.useShake = (outer_.prgType == PRG_SHAKE);
			if (useShake) {
				int shakeBits = (outer_.seedLen == 16) ? 128 : 256;
				shake = new ShakeDigest(shakeBits);
				shake.BlockUpdate(seed, 0, outer_.seedLen);
			}
			else {
				aesKeyHolder = new KeyParameter(seed);
				aes = new AesEngine();
				aes.Init(true, aesKeyHolder);
				aesCtr = new byte[16];
				aesPartial = new byte[16];
				aesPartialOff = 16;
				// empty
			}
		}

		internal Prg(QruovEngine outer_) {
			this.outer_ = outer_;
			this.useShake = (outer_.prgType == PRG_SHAKE);
		}

		internal QruovEngine.Prg Copy() {
			QruovEngine.Prg c = new QruovEngine.Prg(this.outer_);
			if (useShake) {
				c.shake = new ShakeDigest(shake);
			}
			else {
				c.aesKeyHolder = aesKeyHolder;
				c.aes = new AesEngine();
				c.aes.Init(true, aesKeyHolder);
				c.aesCtr = new byte[16];
				JavaSystem.Arraycopy(aesCtr, 0, c.aesCtr, 0, 16);
				c.aesPartial = new byte[16];
				JavaSystem.Arraycopy(aesPartial, 0, c.aesPartial, 0, 16);
				c.aesPartialOff = aesPartialOff;
			}
			return c;
		}

		/// <summary>
		/// Stateful XOF yield for the salt-PRG path. Successive calls must produce
		/// fresh bytes (the <c>do/while</c> in <c>sign</c> relies on it to find
		/// a salt whose hashed message yields a consistent linear system).
		/// </summary>
		internal void YieldBytes(int length, byte[] dst, int dstOff) {
			if (useShake) {
				shake.Output(dst, dstOff, length);
			}
			else {
				// Note: AES yield writes raw keystream directly to dst (no zero-fill needed).
				AesYieldFromCounter(dst, dstOff, length);
			}
		}

		/// <summary>
		/// Rejection sampling driven by this PRG, indexed by <c>index</c>.
		/// For AES-CTR this re-keys the IV to <c>save64(index, iv)</c>; for
		/// SHAKE it absorbs a 16-bit little-endian index then squeezes.
		/// </summary>
		internal void RejSamp(long index, int length, int tau, byte[] dst, int dstOff) {
			if (useShake) {
				// append 2-byte big-endian counter (C save16 writes hi byte first), then squeeze tau bytes
				shake.Update((byte)((index >>> 8) & 0xFF));
				shake.Update((byte)(index & 0xFF));
				shake.OutputFinal(dst, dstOff, tau);
			}
			else {
				Arrays.Fill(dst, dstOff, dstOff + tau, unchecked((byte)(0)));
				AesCounter(dst, dstOff, tau, index);
			}
			outer_.RejSampPostProcess(length, tau, dst, dstOff);
		}

		internal void AesCounter(byte[] dst, int dstOff, int length, long ivIndex) {
			byte[] ctr = new byte[16];
			// C save64() writes hi byte first into iv[0..7]; iv[8..15] are zero.
			QruovEngine.Store64BE(ivIndex, ctr, 0);
			AesCounterStream(dst, dstOff, length, ctr);
		}

		/// <summary>
		/// Byte-aligned AES-CTR keystream yield. Mirrors OpenSSL's
		/// <c>EVP_EncryptUpdate</c> on an AES-CTR context: partial-block bytes
		/// are preserved across calls so a 24-byte yield (cat-3 salt) doesn't
		/// waste the tail of the second block.
		/// </summary>
		internal void AesYieldFromCounter(byte[] dst, int dstOff, int length) {
			int pos = 0;
			// First, drain any bytes left over from the previous yield's last block.
			while (pos < length && aesPartialOff < 16) {
				dst[dstOff + pos++] = aesPartial[aesPartialOff++];
			}
			// Then encrypt full blocks against the running counter until we either
			// finish or only have a tail left.
			while (length - pos >= 16) {
				aes.ProcessBlock(aesCtr, 0, dst, dstOff + pos);
				pos += 16;
				IncrementAesCtr();
			}
			// Tail: emit one more block, write part of it to dst, save the rest.
			if (pos < length) {
				aes.ProcessBlock(aesCtr, 0, aesPartial, 0);
				IncrementAesCtr();
				aesPartialOff = 0;
				while (pos < length) {
					dst[dstOff + pos++] = aesPartial[aesPartialOff++];
				}
			}
		}

		internal void IncrementAesCtr() {
			for (int j = 15; j >= 0; j--) {
				aesCtr[j] = (byte)((aesCtr[j] & 0xFF) + 1);
				if (aesCtr[j] != 0) {
					break;
				}
			}
		}

		internal void AesCounterStream(byte[] dst, int dstOff, int length, byte[] ctr) {
			byte[] @out = new byte[16];
			int remaining = length;
			int pos = 0;
			while (remaining > 0) {
				aes.ProcessBlock(ctr, 0, @out, 0);
				int take = JavaMath.Min(16, remaining);
				for (int i = 0; i < take; i++) {
					dst[dstOff + pos + i] ^= @out[i];
				}
				pos += take;
				remaining -= take;
				// Increment counter as a 128-bit big-endian counter (matches OpenSSL EVP_CIPHER aes-ctr)
				for (int j = 15; j >= 0; j--) {
					ctr[j] = (byte)((ctr[j] & 0xFF) + 1);
					if (ctr[j] != 0) {
						break;
					}
				}
			}
		}

		internal readonly QruovEngine outer_;
	}

	private static void Store64BE(long v, byte[] dst, int off) {
		dst[off] = (byte)((v >>> 56) & 0xFF);
		dst[off + 1] = (byte)((v >>> 48) & 0xFF);
		dst[off + 2] = (byte)((v >>> 40) & 0xFF);
		dst[off + 3] = (byte)((v >>> 32) & 0xFF);
		dst[off + 4] = (byte)((v >>> 24) & 0xFF);
		dst[off + 5] = (byte)((v >>> 16) & 0xFF);
		dst[off + 6] = (byte)((v >>> 8) & 0xFF);
		dst[off + 7] = (byte)(v & 0xFF);
	}

	/// <summary>
	/// The C <c>RejSamp(length, tau, dst)</c> routine:
	/// mask each byte with <c>q</c> (which is one of {7, 31, 127} so the
	/// mask is the field upper bound; values equal to q are rejected), then
	/// replace any rejected slots from the auxiliary tail.
	/// </summary>
	private void RejSampPostProcess(int length, int tau, byte[] dst, int dstOff) {
		int qMask = q;
		for (int i = 0; i < tau; i++) {
			dst[dstOff + i] &= (byte)qMask;
		}
		int auxIdx = dstOff + length;
		while ((dst[auxIdx] & 0xFF) == q) {
			auxIdx++;
		}
		for (int i = 0; i < length; i++) {
			if ((dst[dstOff + i] & 0xFF) == q) {
				dst[dstOff + i] = dst[auxIdx++];
				while ((dst[auxIdx] & 0xFF) == q) {
					auxIdx++;
				}
			}
		}
	}

	// -----------------------------------------------------------------------
	//  Expand_* helpers — turn PRG bytes into matrices/vectors
	// -----------------------------------------------------------------------
	private void ExpandVectorV(byte[] src, int srcOff, byte[][] A) {
		// A[L][V_padded] but V_padded = V (no SIMD alignment in ref port)
		int s = srcOff;
		for (int i = 0; i < V; i++) {
			for (int k = 0; k < L; k++) {
				A[k][i] = src[s++];
			}
		}
	}

	private void ExpandMatrixVxM(byte[] src, int srcOff, byte[][][] A) {
		// A[V][L][M]
		int s = srcOff;
		for (int i = 0; i < V; i++) {
			for (int j = 0; j < M; j++) {
				for (int k = 0; k < L; k++) {
					A[i][k][j] = src[s++];
				}
			}
		}
	}

	private void ExpandSymmetricMatrixVxV(byte[] src, int srcOff, byte[][][] A) {
		// A[V][L][V], symmetric in the (i,j) outer indices
		int s = srcOff;
		for (int i = 0; i < V; i++) {
			for (int j = 0; j < V; j++) {
				if (j < i) {
					for (int k = 0; k < L; k++) {
						A[i][k][j] = A[j][k][i];
					}
				}
				else {
					for (int k = 0; k < L; k++) {
						A[i][k][j] = src[s++];
					}
				}
			}
		}
	}

	// -----------------------------------------------------------------------
	//  PRG expansion of sk/pk/y/sol
	// -----------------------------------------------------------------------
	private void ExpandSk(byte[] seedSk, byte[][][] Sd, byte[][][] SdT) {
		int n2 = L * V * M;
		byte[] r2 = new byte[tau2];
		QruovEngine.Prg prg = new QruovEngine.Prg(this, seedSk);
		prg.RejSamp(0L, n2, tau2, r2, 0);
		ExpandMatrixVxM(r2, 0, Sd);
		MatrixTransposeVxM(Sd, SdT);
		Arrays.Fill(r2, unchecked((byte)(0)));
	}

	private QruovEngine.Prg InitPkPrg(byte[] seedPk) {
		return new QruovEngine.Prg(this, seedPk);
	}

	private void ExpandPk(QruovEngine.Prg ctx0, long index, byte[][][] Pi1, byte[][][] Pi2) {
		int n1 = L * V * (V + 1) / 2;
		int n2 = L * V * M;
		// r1/r2 hold public seedPk-derived bytes and are fully rewritten by each
		// rejSamp call, so the per-engine buffers can be reused across the m calls.
		byte[] r1 = pkExpandR1;
		byte[] r2 = pkExpandR2;
		QruovEngine.Prg ctx1 = ctx0.Copy();
		ctx1.RejSamp(2L * index, n1, tau1, r1, 0);
		ExpandSymmetricMatrixVxV(r1, 0, Pi1);
		QruovEngine.Prg ctx2 = ctx0.Copy();
		ctx2.RejSamp(2L * index + 1L, n2, tau2, r2, 0);
		ExpandMatrixVxM(r2, 0, Pi2);
	}

	private void ExpandY(byte[] seedY, byte[][] y) {
		int n3 = L * V;
		byte[] r3 = new byte[tau3];
		QruovEngine.Prg prg = new QruovEngine.Prg(this, seedY);
		prg.RejSamp(0L, n3, tau3, r3, 0);
		ExpandVectorV(r3, 0, y);
		Arrays.Fill(r3, unchecked((byte)(0)));
	}

	private void ExpandSol(byte[] seedSol, byte[] dst) {
		int n4 = L * M;
		byte[] r4 = new byte[tau4];
		QruovEngine.Prg prg = new QruovEngine.Prg(this, seedSol);
		prg.RejSamp(0L, n4, tau4, r4, 0);
		JavaSystem.Arraycopy(r4, 0, dst, 0, n4);
		Arrays.Fill(r4, unchecked((byte)(0)));
	}

	// -----------------------------------------------------------------------
	//  Fql arithmetic: F_q[X]/(x^L - fc*x^fe - fc0)
	// -----------------------------------------------------------------------
	internal virtual void FqlAdd(byte[] X, byte[] Y, byte[] Z) {
		for (int i = 0; i < L; i++) {
			Z[i] = (byte)FqAdd(X[i] & 0xFF, Y[i] & 0xFF);
		}
	}

	internal virtual void FqlSub(byte[] X, byte[] Y, byte[] Z) {
		for (int i = 0; i < L; i++) {
			Z[i] = (byte)FqSub(X[i] & 0xFF, Y[i] & 0xFF);
		}
	}

	internal virtual void FqlMul(byte[] X, byte[] Y, byte[] Z) {
		int[] T = fqlScratch;
		Arrays.Fill(T, 0);
		for (int i = 0; i < L; i++) {
			int xi = X[i] & 0xFF;
			for (int j = 0; j < L; j++) {
				T[i + j] += xi * (Y[j] & 0xFF);
			}
		}
		for (int i = 2 * L - 2; i >= L; i--) {
			int t = T[i];
			T[i - L] += fc0 * t;
			T[i - L + fe] += fc * t;
		}
		for (int i = 0; i < L; i++) {
			Z[i] = (byte)(T[i] % q);
		}
	}

	internal virtual int Fql2Fq(byte[] Z, int i) {
		return Z[i] & 0xFF;
	}

	internal virtual void Fq2Fql(byte[] c, byte[] @out) {
		JavaSystem.Arraycopy(c, 0, @out, 0, L);
	}

	// -----------------------------------------------------------------------
	//  bit-packed serialization
	// -----------------------------------------------------------------------
	private static void StoreBits(int x, int numBits, byte[] pool, long[] poolBits) {
		int shift = (int)(poolBits[0] & 7);
		int index = (int)(poolBits[0] >>> 3);
		int mask = (1 << numBits) - 1;
		x &= mask;
		x <<= shift;
		byte x0 = (byte)(x & 0xFF);
		if (shift == 0) {
			pool[index] = x0;
		}
		else {
			pool[index] |= x0;
		}
		if (shift + numBits > 8) {
			pool[index + 1] = (byte)((x >>> 8) & 0xFF);
		}
		poolBits[0] += numBits;
	}

	private static int RestoreBits(byte[] pool, long[] poolBits, int numBits) {
		int shift = (int)(poolBits[0] & 7);
		int index = (int)(poolBits[0] >>> 3);
		int mask = (1 << numBits) - 1;
		int x = (pool[index] & 0xFF) | (((shift + numBits > 8) ? (pool[index + 1] & 0xFF) : 0) << 8);
		x >>>= shift;
		x &= mask;
		poolBits[0] += numBits;
		return x;
	}

	internal virtual void StoreFq(int x, byte[] pool, long[] poolBits) {
		StoreBits(x, ceilLog2Q, pool, poolBits);
	}

	internal virtual int RestoreFq(byte[] pool, long[] poolBits) {
		return RestoreBits(pool, poolBits, ceilLog2Q);
	}

	internal virtual void StoreSeed(byte[] seed, byte[] pool, long[] poolBits) {
		int index = (int)(poolBits[0] >>> 3);
		JavaSystem.Arraycopy(seed, 0, pool, index, seedLen);
		poolBits[0] += (long)seedLen << 3;
	}

	internal virtual void RestoreSeed(byte[] pool, long[] poolBits, byte[] seedOut) {
		int index = (int)(poolBits[0] >>> 3);
		JavaSystem.Arraycopy(pool, index, seedOut, 0, seedLen);
		poolBits[0] += (long)seedLen << 3;
	}

	internal virtual void StoreSalt(byte[] salt, byte[] pool, long[] poolBits) {
		int index = (int)(poolBits[0] >>> 3);
		JavaSystem.Arraycopy(salt, 0, pool, index, saltLen);
		poolBits[0] += (long)saltLen << 3;
	}

	internal virtual void RestoreSalt(byte[] pool, long[] poolBits, byte[] saltOut) {
		int index = (int)(poolBits[0] >>> 3);
		JavaSystem.Arraycopy(pool, index, saltOut, 0, saltLen);
		poolBits[0] += (long)saltLen << 3;
	}

	internal virtual void StoreP3(byte[][][][] P3, byte[] pool, long[] poolBits) {
		// P3 dimensions: [m][M][L][M]
		for (int i = 0; i < m; i++) {
			for (int j = 0; j < M; j++) {
				for (int k = 0; k < M; k++) {
					if (k < j) {
						continue;
					}
					for (int n = 0; n < L; n++) {
						StoreFq(P3[i][j][n][k] & 0xFF, pool, poolBits);
					}
				}
			}
		}
	}

	internal virtual void RestoreP3(byte[] pool, long[] poolBits, byte[][][][] P3) {
		for (int i = 0; i < m; i++) {
			for (int j = 0; j < M; j++) {
				for (int k = 0; k < M; k++) {
					if (k < j) {
						for (int n = 0; n < L; n++) {
							P3[i][j][n][k] = P3[i][k][n][j];
						}
					}
					else {
						for (int n = 0; n < L; n++) {
							P3[i][j][n][k] = (byte)RestoreFq(pool, poolBits);
						}
					}
				}
			}
		}
	}

	internal virtual void StoreSignature(byte[] r, byte[][] s, byte[] pool) {
		long[] pb = new long[] { 0L };
		StoreSalt(r, pool, pb);
		for (int i = 0; i < N; i++) {
			for (int j = 0; j < L; j++) {
				StoreFq(s[i][j] & 0xFF, pool, pb);
			}
		}
	}

	/// <summary>Decode a signature, rejecting a non-canonical encoding.</summary>
	/// <returns>false if any element is outside <c>[0, q)</c> or any padding bit is set.</returns>
	/// <remarks>
	/// An F_q element is stored in <c>ceilLog2Q</c> bits, one more bit pattern than the field has
	/// elements: <c>q</c> itself is representable and is arithmetically congruent to zero, so
	/// accepting it would give every zero element of a signature a second encoding that verifies
	/// just as well. The bits that pad the last element out to the byte boundary are likewise never
	/// read. Both are the non-unique encoding github #2403 closed for trailing bytes, applied inside
	/// the signature: for the q = 7 parameter sets roughly one element in seven is zero, so a single
	/// signature would otherwise have astronomically many equivalent byte strings.
	/// </remarks>
	internal virtual bool RestoreSignature(byte[] pool, byte[] rOut, byte[][] sOut) {
		long[] pb = new long[] { 0L };
		RestoreSalt(pool, pb, rOut);
		for (int i = 0; i < N; i++) {
			for (int j = 0; j < L; j++) {
				int fq = RestoreFq(pool, pb);
				if (fq >= q) {
					return false;
				}
				sOut[i][j] = (byte)fq;
			}
		}
		int padBits = (pool.Length << 3) - (int)pb[0];
		if (padBits > 0 && (pool[(int)(pb[0] >>> 3)] & 0xFF) >>> (8 - padBits) != 0) {
			return false;
		}
		return true;
	}

	// -----------------------------------------------------------------------
	//  Matrix / vector primitives
	// -----------------------------------------------------------------------
	private void VectorMSub(byte[][] A, byte[][] B, byte[][] C) {
		for (int k = 0; k < L; k++) {
			for (int i = 0; i < M; i++) {
				C[k][i] = (byte)FqSub(A[k][i] & 0xFF, B[k][i] & 0xFF);
			}
		}
	}

	private void VectorVdotVectorV(byte[][] A, byte[][] B, byte[] C) {
		long[] T = dotScratchV;
		Arrays.Fill((ulong[])(object)(T), unchecked((ulong)(0L)));
		for (int i = 0; i < L; i++) {
			byte[] ai = A[i];
			for (int j = 0; j < L; j++) {
				byte[] bj = B[j];
				// acc <= V*(q-1)^2 <= 149*126^2 < 2^31, so int accumulation is
				// exact and lets C2 vectorise the byte->int widening multiply.
				int acc = 0;
				for (int k = 0; k < V; k++) {
					acc += (ai[k] & 0xFF) * (bj[k] & 0xFF);
				}
				T[i + j] += acc;
			}
		}
		for (int i = 2 * L - 2; i >= L; i--) {
			long t = T[i];
			T[i - L] += (long)fc0 * t;
			T[i - L + fe] += (long)fc * t;
		}
		for (int i = 0; i < L; i++) {
			C[i] = (byte)(T[i] % q);
		}
	}

	private void VectorMdotVectorM(byte[][] A, byte[][] B, byte[] C) {
		long[] T = dotScratchM;
		Arrays.Fill((ulong[])(object)(T), unchecked((ulong)(0L)));
		for (int i = 0; i < L; i++) {
			byte[] ai = A[i];
			for (int j = 0; j < L; j++) {
				byte[] bj = B[j];
				// acc <= M*(q-1)^2 <= 38*126^2 < 2^31, so int accumulation is
				// exact and lets C2 vectorise the byte->int widening multiply.
				int acc = 0;
				for (int k = 0; k < M; k++) {
					acc += (ai[k] & 0xFF) * (bj[k] & 0xFF);
				}
				T[i + j] += acc;
			}
		}
		for (int i = 2 * L - 2; i >= L; i--) {
			long t = T[i];
			T[i - L] += (long)fc0 * t;
			T[i - L + fe] += (long)fc * t;
		}
		for (int i = 0; i < L; i++) {
			C[i] = (byte)(T[i] % q);
		}
	}

	private void VectorVmulSymmetricMatrixVxV(byte[][] A, byte[][][] B, byte[][] C) {
		byte[] tmp = new byte[L];
		for (int i = 0; i < V; i++) {
			VectorVdotVectorV(A, B[i], tmp);
			for (int k = 0; k < L; k++) {
				C[k][i] = tmp[k];
			}
		}
	}

	private void MatrixTransposeVxM(byte[][][] A, byte[][][] C) {
		// A is [V][L][M], C is [M][L][V]
		for (int i = 0; i < V; i++) {
			for (int k = 0; k < L; k++) {
				for (int j = 0; j < M; j++) {
					C[j][k][i] = A[i][k][j];
				}
			}
		}
	}

	private void VectorVmulMatrixVxM(byte[][] A, byte[][][] B, byte[][] C) {
		MatrixTransposeVxM(B, tmpMLV);
		VectorVmulMatrixVxMTransposed(A, tmpMLV, C);
	}

	// BT is B already transposed to [M][L][V]; hoisting the transpose to the
	// caller avoids recomputing it for every row when B is loop-invariant.
	private void VectorVmulMatrixVxMTransposed(byte[][] A, byte[][][] BT, byte[][] C) {
		byte[] tmp = new byte[L];
		for (int i = 0; i < M; i++) {
			VectorVdotVectorV(A, BT[i], tmp);
			for (int k = 0; k < L; k++) {
				C[k][i] = tmp[k];
			}
		}
	}

	private void MatrixMxVmulSymmetricMatrixVxV(byte[][][] A, byte[][][] B, byte[][][] C) {
		for (int i = 0; i < M; i++) {
			VectorVmulSymmetricMatrixVxV(A[i], B, C[i]);
		}
	}

	private void MatrixMulMxVVxM(byte[][][] A, byte[][][] B, byte[][][] C) {
		// B is constant across the M rows, so transpose it once here (into the
		// reusable scratch) rather than re-transposing inside each row's multiply.
		MatrixTransposeVxM(B, tmpMLV);
		MatrixMulMxVVxMTransposed(A, tmpMLV, C);
	}

	// BT is B already transposed to [M][L][V]; lets a caller holding a
	// loop-invariant transpose (e.g. SdT) skip the per-call transpose+allocation.
	private void MatrixMulMxVVxMTransposed(byte[][][] A, byte[][][] BT, byte[][][] C) {
		for (int i = 0; i < M; i++) {
			VectorVmulMatrixVxMTransposed(A[i], BT, C[i]);
		}
	}

	private void MatrixAddMxM(byte[][][] A, byte[][][] B, byte[][][] C) {
		for (int i = 0; i < M; i++) {
			for (int k = 0; k < L; k++) {
				for (int j = 0; j < M; j++) {
					C[i][k][j] = (byte)FqAdd(A[i][k][j] & 0xFF, B[i][k][j] & 0xFF);
				}
			}
		}
	}

	private void MatrixMulAddMxVVxM(byte[][][] A, byte[][][] B, byte[][][] C) {
		// tmpMLM is fully written by the multiply before matrixAddMxM reads it;
		// tmpMLV (used inside matrixMulMxVVxM) is a distinct buffer.
		MatrixMulMxVVxM(A, B, tmpMLM);
		MatrixAddMxM(C, tmpMLM, C);
	}

	private void MatrixSubMxV(byte[][][] A, byte[][][] B, byte[][][] C) {
		for (int i = 0; i < M; i++) {
			for (int k = 0; k < L; k++) {
				for (int j = 0; j < V; j++) {
					C[i][k][j] = (byte)FqSub(A[i][k][j] & 0xFF, B[i][k][j] & 0xFF);
				}
			}
		}
	}

	// -----------------------------------------------------------------------
	//  Expand_mu / Hash
	// -----------------------------------------------------------------------
	private void ExpandMu(byte[] seedPk, byte[] message, byte[] muOut) {
		ShakeDigest shake = new ShakeDigest(256);
		shake.BlockUpdate(seedPk, 0, seedLen);
		shake.BlockUpdate(message, 0, message.Length);
		shake.OutputFinal(muOut, 0, muLen);
	}

	private void HashToM(byte[] mu, byte[] salt, byte[] msgOut) {
		byte[] tmp = new byte[tau4];
		ShakeDigest shake = new ShakeDigest(256);
		shake.BlockUpdate(mu, 0, muLen);
		shake.BlockUpdate(salt, 0, saltLen);
		shake.OutputFinal(tmp, 0, tau4);
		RejSampPostProcess(m, tau4, tmp, 0);
		JavaSystem.Arraycopy(tmp, 0, msgOut, 0, m);
	}

	// -----------------------------------------------------------------------
	//  Echelon form / linear-algebra helpers
	// -----------------------------------------------------------------------
	internal sealed partial class EchelonForm {
		internal readonly byte[][] rowCol;

		internal readonly int[] rowOrig;

		internal int[] eqnIdx;

		internal int rank;

		internal int[] index;

		internal EchelonForm(int m) {
			rowCol = new byte[m][];
			rowOrig = new int[m];
			eqnIdx = new int[m];
			index = new int[m];
		}
	}

	private void EchelonFormInit(byte[][] mat, QruovEngine.EchelonForm ef) {
		for (int i = 0; i < m; i++) {
			ef.rowCol[i] = mat[i];
			ef.rowOrig[i] = i;
			ef.eqnIdx[i] = i;
		}
		ef.rank = 0;
		Arrays.Fill(ef.index, -1);
	}

	private static void RowSwap(int[] eqn, int i, int j) {
		int tmp = eqn[i];
		eqn[i] = eqn[j];
		eqn[j] = tmp;
	}

	private int EqnVal(byte[][] rowCol, int[] eqn, int i, int j) {
		return rowCol[eqn[i]][j] & 0xFF;
	}

	private void SetEqn(byte[][] rowCol, int[] eqn, int i, int j, int val) {
		rowCol[eqn[i]][j] = (byte)val;
	}

	private void LuDecompose(byte[][] A, QruovEngine.EchelonForm ef) {
		EchelonFormInit(A, ef);
		int[] eqn = ef.eqnIdx;
		byte[][] rc = ef.rowCol;
		int c = -1;
		for (int i = 0; i < m; i++) {
			c++;
			if (c >= m) {
				return;
			}
			int j = i;
			while (EqnVal(rc, eqn, j, c) == 0) {
				j++;
				if (j >= m) {
					c++;
					if (c >= m) {
						return;
					}
					j = i;
				}
			}
			RowSwap(eqn, i, j);
			ef.index[ef.rank++] = c;
			int pivot = EqnVal(rc, eqn, i, c);
			int inv = FqInv(pivot);
			SetEqn(rc, eqn, i, i, pivot);
			for (int k = c + 1; k < m; k++) {
				SetEqn(rc, eqn, i, k, FqMul(inv, EqnVal(rc, eqn, i, k)));
			}
			for (j = i + 1; j < m; j++) {
				int mul = EqnVal(rc, eqn, j, c);
				SetEqn(rc, eqn, j, i, mul);
				for (int k = c + 1; k < m; k++) {
					SetEqn(rc, eqn, j, k, FqSub(EqnVal(rc, eqn, j, k), FqMul(mul, EqnVal(rc, eqn, i, k))));
				}
			}
		}
	}

	private void FqMatrixIdentity(byte[][] A) {
		for (int i = 0; i < m; i++) {
			Arrays.Fill(A[i], unchecked((byte)(0)));
			A[i][i] = 1;
		}
	}

	private void LInverse(QruovEngine.EchelonForm ef, byte[][] R) {
		int[] eqn = ef.eqnIdx;
		byte[][] rc = ef.rowCol;
		int rank = ef.rank;
		FqMatrixIdentity(R);
		for (int i = 0; i < rank; i++) {
			int pivot = EqnVal(rc, eqn, i, i);
			int inv = FqInv(pivot);
			for (int k = 0; k <= i; k++) {
				R[i][k] = (byte)FqMul(R[i][k] & 0xFF, inv);
			}
			for (int j = i + 1; j < m; j++) {
				int factor = EqnVal(rc, eqn, j, i);
				for (int k = 0; k <= i; k++) {
					R[j][k] = (byte)FqSub(R[j][k] & 0xFF, FqMul(factor, R[i][k] & 0xFF));
				}
			}
		}
	}

	private bool Consistent(QruovEngine.EchelonForm ef, byte[] b, bool[] cacheR, byte[][] R) {
		int rank = ef.rank;
		if (rank == m) {
			return true;
		}
		if (!cacheR[0]) {
			LInverse(ef, R);
			cacheR[0] = true;
		}
		int[] eqn = ef.eqnIdx;
		byte[][] rc = ef.rowCol;
		for (int i = rank; i < m; i++) {
			long t = 0;
			for (int j = 0; j < rank; j++) {
				int k = ef.rowOrig[eqn[j]];
				t += (long)(R[i][j] & 0xFF) * (long)(b[k] & 0xFF);
			}
			int k_1 = ef.rowOrig[eqn[i]];
			t += (long)(R[i][i] & 0xFF) * (long)(b[k_1] & 0xFF);
			t %= q;
			if (t != 0) {
				return false;
			}
		}
		return true;
	}

	private void SampleASolution(byte[] seedSol, QruovEngine.EchelonForm ef, byte[] b, byte[] x, byte[] b2) {
		int rank = ef.rank;
		int[] index = ef.index;
		int[] eqn = ef.eqnIdx;
		byte[][] rc = ef.rowCol;
		byte[] randomBuff = new byte[m];
		int randomIdx = 0;
		if (rank < m) {
			ExpandSol(seedSol, randomBuff);
		}
		for (int i = 0; i < rank; i++) {
			long t = 0;
			for (int j = 0; j < i; j++) {
				t += (long)EqnVal(rc, eqn, i, j) * (long)(b2[j] & 0xFF);
			}
			int tmp = (int)(t % q);
			int k = ef.rowOrig[eqn[i]];
			tmp = FqSub(b[k] & 0xFF, tmp);
			b2[i] = (byte)FqMul(tmp, FqInv(EqnVal(rc, eqn, i, i)));
		}
		int i_1 = m - 1;
		for (int j = rank - 1; j >= 0; j--) {
			int k = index[j];
			for (; i_1 > k; i_1--) {
				x[i_1] = randomBuff[randomIdx++];
			}
			long t = 0;
			for (int kk = k + 1; kk < m; kk++) {
				t += (long)EqnVal(rc, eqn, j, kk) * (long)(x[kk] & 0xFF);
			}
			x[i_1] = (byte)FqSub(b2[j] & 0xFF, (int)(t % q));
			i_1--;
		}
		for (; i_1 >= 0; i_1--) {
			x[i_1] = randomBuff[randomIdx++];
		}
	}

	private void Pack0(byte[] oilU, byte[][] oil) {
		int s = 0;
		for (int i = 0; i < M; i++) {
			for (int k = 0; k < L; k++) {
				oil[k][i] = oilU[s++];
			}
		}
	}

	// -----------------------------------------------------------------------
	//  KeyGen, Sign, Verify
	// -----------------------------------------------------------------------
	internal virtual void KeyGen(byte[] seedSk, byte[] seedPk, byte[][][][] P3) {
		byte[][][] Sd = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(V, L, M);
		byte[][][] SdT = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(M, L, V);
		byte[][][] Pi1 = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(V, L, V);
		byte[][][] Pi2 = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(V, L, M);
		byte[][][] Pi2T = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(M, L, V);
		byte[][][] TMP = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(M, L, V);
		ExpandSk(seedSk, Sd, SdT);
		QruovEngine.Prg ctx = InitPkPrg(seedPk);
		for (int i = 0; i < m; i++) {
			ExpandPk(ctx, i, Pi1, Pi2);
			MatrixTransposeVxM(Pi2, Pi2T);
			MatrixMxVmulSymmetricMatrixVxV(SdT, Pi1, TMP);
			MatrixSubMxV(Pi2T, TMP, TMP);
			// Sd is loop-invariant; SdT already holds its transpose.
			MatrixMulMxVVxMTransposed(TMP, SdT, P3[i]);
			MatrixMulAddMxVVxM(SdT, Pi2, P3[i]);
		}
	}

	internal virtual void Sign(byte[] seedSk, byte[] seedPk, byte[] seedY, byte[] seedR, byte[] seedSol, byte[] message, byte[] sigR, byte[][] sigS) {
		byte[][][] Sd = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(V, L, M);
		byte[][][] SdT = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(M, L, V);
		byte[][][] Pi1 = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(V, L, V);
		byte[][][] Pi2 = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(V, L, M);
		byte[][] y = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(L, V);
		byte[][] yTPi1 = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(L, V);
		byte[][] yTPi1Sd = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(L, M);
		byte[][] yTPi2 = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(L, M);
		byte[][] yTFi2 = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(L, M);
		byte[][] eqn = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(m, m);
		byte[][] R = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(m, m);
		byte[] c = new byte[m];
		ExpandSk(seedSk, Sd, SdT);
		ExpandY(seedY, y);
		byte[] yTFi1j = new byte[L];
		byte[] yj = new byte[L];
		byte[] prod = new byte[L];
		QruovEngine.Prg ctxPk = InitPkPrg(seedPk);
		for (int i = 0; i < m; i++) {
			ExpandPk(ctxPk, i, Pi1, Pi2);
			VectorVmulSymmetricMatrixVxV(y, Pi1, yTPi1);
			// Sd is loop-invariant; reuse the transpose expandSk already computed
			// into SdT rather than re-transposing (and re-allocating) it per row.
			VectorVmulMatrixVxMTransposed(yTPi1, SdT, yTPi1Sd);
			VectorVmulMatrixVxM(y, Pi2, yTPi2);
			VectorMSub(yTPi2, yTPi1Sd, yTFi2);
			for (int j = 0; j < M; j++) {
				for (int k = 0; k < L; k++) {
					int u = yTFi2[@params.Perm(k)][j] & 0xFF;
					eqn[i][L * j + k] = (byte)FqAdd(u, u);
				}
			}
			long ci = 0;
			for (int j = 0; j < V; j++) {
				for (int k = 0; k < L; k++) {
					yTFi1j[k] = yTPi1[k][j];
				}
				for (int k = 0; k < L; k++) {
					yj[k] = y[k][j];
				}
				FqlMul(yTFi1j, yj, prod);
				ci += prod[@params.Perm(0)] & 0xFF;
			}
			c[i] = (byte)(ci % q);
		}
		QruovEngine.EchelonForm ef = new QruovEngine.EchelonForm(m);
		LuDecompose(eqn, ef);
		byte[] mu = new byte[muLen];
		ExpandMu(seedPk, message, mu);
		byte[] msgArr = new byte[m];
		byte[] b = new byte[m];
		byte[] b2 = new byte[m];
		bool[] cacheR = new bool[] { false };
		QruovEngine.Prg ctxR = new QruovEngine.Prg(this, seedR);
		do {
			ctxR.YieldBytes(saltLen, sigR, 0);
			HashToM(mu, sigR, msgArr);
			for (int i = 0; i < m; i++) {
				b[i] = (byte)FqSub(msgArr[i] & 0xFF, c[i] & 0xFF);
			}
		} while (!Consistent(ef, b, cacheR, R));
		byte[] oilU = new byte[m];
		SampleASolution(seedSol, ef, b, oilU, b2);
		byte[][] oil = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(L, M);
		Pack0(oilU, oil);
		// SIG_GEN
		byte[] u_1 = new byte[L];
		byte[] t = new byte[L];
		byte[] usubt = new byte[L];
		for (int i = 0; i < V; i++) {
			for (int j = 0; j < L; j++) {
				u_1[j] = y[j][i];
			}
			VectorMdotVectorM(oil, Sd[i], t);
			FqlSub(u_1, t, usubt);
			JavaSystem.Arraycopy(usubt, 0, sigS[i], 0, L);
		}
		for (int i = V; i < N; i++) {
			for (int j = 0; j < L; j++) {
				u_1[j] = oil[j][i - V];
			}
			JavaSystem.Arraycopy(u_1, 0, sigS[i], 0, L);
		}
	}

	internal virtual bool Verify(byte[] seedPk, byte[][][][] P3, byte[] message, byte[] sigR, byte[][] sigS) {
		byte[] mu = new byte[muLen];
		ExpandMu(seedPk, message, mu);
		byte[] msgArr = new byte[m];
		HashToM(mu, sigR, msgArr);
		byte[][][] Pi1 = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(V, L, V);
		byte[][][] Pi2 = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(V, L, M);
		byte[][] y = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(L, V);
		byte[][] oil = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(L, M);
		for (int i = 0; i < V; i++) {
			for (int k = 0; k < L; k++) {
				y[k][i] = sigS[i][k];
			}
		}
		for (int i = 0; i < M; i++) {
			for (int k = 0; k < L; k++) {
				oil[k][i] = sigS[i + V][k];
			}
		}
		bool okay = true;
		QruovEngine.Prg ctxPk = InitPkPrg(seedPk);
		for (int i = 0; i < m && okay; i++) {
			ExpandPk(ctxPk, i, Pi1, Pi2);
			okay &= VerifyI(Pi1, Pi2, P3[i], oil, y, msgArr[i]);
		}
		return okay;
	}

	private bool VerifyI(byte[][][] Pi1, byte[][][] Pi2, byte[][][] Pi3, byte[][] oil, byte[][] vine, byte msgI) {
		byte[][] tmpV = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(L, V);
		byte[][] tmpO = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(L, M);
		byte[] t = new byte[L];
		byte[] u = new byte[L];
		for (int j = 0; j < V; j++) {
			VectorMdotVectorM(oil, Pi2[j], t);
			VectorVdotVectorV(vine, Pi1[j], u);
			for (int k = 0; k < L; k++) {
				int tt = FqAdd(t[k] & 0xFF, t[k] & 0xFF);
				tmpV[k][j] = (byte)FqAdd(tt, u[k] & 0xFF);
			}
		}
		for (int j = 0; j < M; j++) {
			VectorMdotVectorM(oil, Pi3[j], t);
			for (int k = 0; k < L; k++) {
				tmpO[k][j] = t[k];
			}
		}
		VectorVdotVectorV(vine, tmpV, t);
		VectorMdotVectorM(oil, tmpO, u);
		int actual = FqAdd(t[@params.Perm(0)] & 0xFF, u[@params.Perm(0)] & 0xFF);
		return (msgI & 0xFF) == actual;
	}
}

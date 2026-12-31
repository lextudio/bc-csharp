namespace Org.BouncyCastle.Pqc.Crypto.Sdith;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using GF256Aes = Org.BouncyCastle.Math.Raw.GF256Aes;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>Stateful engine implementing the SDitH-Hypercube signature scheme.</summary>
/// <remarks>
/// Port of the reference C implementation under
/// <c>sdith/Reference_Implementation/Hypercube_Variant/sdith_hypercube_cat1_gf256/</c>.
/// Currently only the <c>sdith_hypercube_cat1_gf256</c> parameter set is wired
/// in; the engine is structured so other categories / fields can be added by
/// extending the parameter-table lookups and precomputed-table arrays without
/// touching the algorithm flow.
/// </remarks>
internal sealed partial class SDitHEngine {
	private readonly SDitHParameters @params;

	private readonly SecureRandom random;

	// Cached parameter fields, all from params; copied for hot-path readability.
	private readonly int seedSize;

	private readonly int saltSize;

	private readonly int hashSize;

	private readonly int commitSize;

	private readonly int fpointSize;

	private readonly int paramK;

	private readonly int paramD;

	private readonly int paramT;

	private readonly int paramTau;

	private readonly int paramDimD;

	private readonly int paramWd;

	private readonly int paramMd;

	private readonly int paramYSize;

	private readonly int paramHaNSlice;

	private readonly int hashBits;

	private readonly int xofBits;

	/// <summary>
	/// Layout of one MPC share (in bytes):
	/// s_A[k] || q_poly[d * wd] || p_poly[d * wd] || a[d * t * 4] || b[d * t * 4] || c[t * 4]
	/// Field element widths in the a/b/c blocks are always 4 bytes (uint32_t in the
	/// reference), masked down to fpointSize bytes when interpreted.
	/// </summary>
	private readonly int shareSize;

	private readonly int shareSA;

	private readonly int shareQ;

	private readonly int shareP;

	private readonly int shareA;

	private readonly int shareB;

	private readonly int shareC;

	/// <summary>Auxiliary share layout written into the signature: s_A || q_poly || p_poly || c.</summary>
	private readonly int auxSize;

	/// <summary>Compressed-alpha / compressed-beta per-iteration size: d * t * fpointSize.</summary>
	private readonly int alphaBetaBytes;

	public SDitHEngine(SDitHParameters @params, SecureRandom random) {
		this.@params = @params;
		this.random = random;
		this.seedSize = @params.SeedSize;
		this.saltSize = @params.SaltSize;
		this.hashSize = @params.HashSize;
		this.commitSize = @params.CommitSize;
		this.fpointSize = @params.FpointSize;
		this.paramK = @params.K;
		this.paramD = @params.D;
		this.paramT = @params.T;
		this.paramTau = @params.Tau;
		this.paramDimD = @params.DimD;
		this.paramWd = @params.Wd;
		this.paramMd = @params.Md;
		this.paramYSize = @params.YSize;
		this.paramHaNSlice = @params.HaNSlice;
		this.hashBits = @params.HashBits;
		this.xofBits = @params.XofBits;
		// Share-block layout. The C reference's mpc_share_t struct is NOT packed,
		// so the compiler inserts padding between the byte arrays (s_A, q_poly, p_poly)
		// and the uint32_t arrays (a, b, c) so that the uint32_t arrays land on a
		// 4-byte boundary. For cat1/cat3 (k + 2*d*wd) is already a multiple of 4 —
		// no padding. For cat5 (k=282, d=2, wd=78 → 594) two bytes of padding are
		// inserted; the XOF squeeze, share XOR accumulation, and per-leaf hashing
		// all see those bytes, so the Java port must mirror the alignment exactly.
		this.shareSA = 0;
		this.shareQ = shareSA + paramK;
		this.shareP = shareQ + paramD * paramWd;
		int afterByteFields = shareP + paramD * paramWd;
		this.shareA = (afterByteFields + 3) & ~3;
		this.shareB = shareA + paramD * paramT * 4;
		this.shareC = shareB + paramD * paramT * 4;
		this.shareSize = shareC + paramT * 4;
		this.auxSize = paramK + 2 * paramD * paramWd + paramT * fpointSize;
		this.alphaBetaBytes = paramD * paramT * fpointSize;
	}

	public SDitHParameters GetParameters() {
		return @params;
	}

	// ----- byte-level helpers -----
	private static int ReadField32(byte[] buf, int off) {
		return Pack.LittleEndianToInt(buf, off);
	}

	private static void WriteField32(byte[] buf, int off, int v) {
		Pack.IntToLittleEndian(v, buf, off);
	}

	private int FpointMask() {
		if (fpointSize >= 4) {
			return -1;
		}
		return (1 << (fpointSize * 8)) - 1;
	}

	/// <summary>Pull a fresh XOF context seeded with the given byte array.</summary>
	private ShakeDigest NewXof(byte[] seed, int off, int len) {
		ShakeDigest x = new ShakeDigest(xofBits);
		x.BlockUpdate(seed, off, len);
		// Reference squeezes after this, which Bouncy Castle's SHAKEDigest handles
		// implicitly via doOutput(...) / doFinal(...).
		return x;
	}

	private void Squeeze(ShakeDigest x, byte[] @out, int off, int len) {
		x.Output(@out, off, len);
	}

	/// <summary>
	/// Squeeze <c>len</c> field-element bytes from the XOF. For GF(256) every
	/// byte is valid; for GF(p251) the reference rejection-samples bytes &lt; 251
	/// with ~1.03x oversampling — see <c>sdith_xof_next_bytes_mod251</c>.
	/// </summary>
	private void SqueezeFieldBytes(ShakeDigest x, byte[] @out, int off, int len) {
		if (!IsP251()) {
			Squeeze(x, @out, off, len);
			return;
		}
		int oversample = len + (len >> 5);
		byte[] buf = new byte[oversample];
		int written = 0;
		while (written < len) {
			Squeeze(x, buf, 0, oversample);
			for (int i = 0; i < oversample && written < len; ++i) {
				int b = buf[i] & 0xff;
				if (b < 251) {
					@out[off + (written++)] = (byte)b;
				}
			}
		}
	}

	// ----- field-aware arithmetic -----
	private bool IsP251() {
		return @params.Field == SDitHParameters.FieldP251;
	}

	/// <summary>SD-base-field byte add: XOR for GF(256), mod-251 add for GF(p251).</summary>
	private int FieldByteAdd(int a, int b) {
		return IsP251() ? SDitHp251.Add(a, b) : ((a ^ b) & 0xff);
	}

	/// <summary>SD-base-field byte sub: XOR for GF(256), mod-251 sub for GF(p251).</summary>
	private int FieldByteSub(int a, int b) {
		return IsP251() ? SDitHp251.Sub(a, b) : ((a ^ b) & 0xff);
	}

	/// <summary>SD-base-field byte mul: naive GF(256) mul or mod-251 mul.</summary>
	private int FieldByteMul(int a, int b) {
		return IsP251() ? SDitHp251.MulNaive(a, b) : GF256Aes.Mul(a, b);
	}

	/// <summary>SD-base-field byte negate: identity for GF(256), 251-x for GF(p251).</summary>
	private int FieldByteNeg(int a) {
		return IsP251() ? SDitHp251.Neg(a) : (a & 0xff);
	}

	/// <summary>Extension-field (uint32_t) add.</summary>
	private int FpointAdd(int a, int b) {
		return IsP251() ? SDitHp251p4.Add(a, b) : (a ^ b);
	}

	/// <summary>Extension-field (uint32_t) sub.</summary>
	private int FpointSub(int a, int b) {
		return IsP251() ? SDitHp251p4.Sub(a, b) : (a ^ b);
	}

	/// <summary>Extension-field multiplication.</summary>
	private int FpointMul(int a, int b) {
		return IsP251() ? SDitHp251p4.MulNaive(a, b) : SDitHgf2p32.MulNaive(a, b);
	}

	private int FpointDlog(int a) {
		return IsP251() ? SDitHp251p4.Dlog(a) : SDitHgf2p32.Dlog(a);
	}

	private int FpointDexp(int a) {
		return IsP251() ? SDitHp251p4.Dexp(a) : SDitHgf2p32.Dexp(a);
	}

	private int FpointDlogPow(int logx, int p) {
		return IsP251() ? SDitHp251p4.DlogPow(logx, p) : SDitHgf2p32.DlogPow(logx, p);
	}

	private int FpointDlogMul(int logx, int logy) {
		return IsP251() ? SDitHp251p4.DlogMul(logx, logy) : SDitHgf2p32.DlogMul(logx, logy);
	}

	private void VecMat16ColsMulAdd(byte[] vz, int vzOff, byte[] vx, int vxOff, byte[] my, int myOff, int m) {
		if (IsP251()) {
			SDitHp251.VecMat16ColsMulAdd(vz, vzOff, vx, vxOff, my, myOff, m);
		}
		else {
			SDitHgf256.VecMat16ColsMulAdd(vz, vzOff, vx, vxOff, my, myOff, m);
		}
	}

	private void VecMatNColsMulAdd(byte[] vz, int vzOff, byte[] vx, int vxOff, byte[] my, int myOff, int m, int n) {
		if (IsP251()) {
			SDitHp251.VecMatNColsMulAdd(vz, vzOff, vx, vxOff, my, myOff, m, n);
		}
		else {
			SDitHgf256.VecMatNColsMulAdd(vz, vzOff, vx, vxOff, my, myOff, m, n);
		}
	}

	/// <summary>Share accumulation: GF(256) XOR or mod-251 add over every byte of the share buffer.</summary>
	private void ShareAccumulate(byte[] dst, byte[] src) {
		if (!IsP251()) {
			for (int b = 0; b < shareSize; ++b) {
				dst[b] ^= src[b];
			}
		}
		else {
			for (int b = 0; b < shareSize; ++b) {
				int v = (dst[b] & 0xff) + (src[b] & 0xff);
				dst[b] = (byte)SDitHp251.Reduce16(v);
			}
		}
	}

	// ----- key generation -----
	/// <summary>Generate a fresh SDitH key pair. Returns <c>{pk, sk}</c> where:</summary>
	/// <remarks>
	/// <list type="bullet">
	///   <item><description><c>pk</c> is <c>H_a_seed || y</c>.</description></item>
	///   <item><description><c>sk</c> is the full expanded form
	///       <c>H_a_seed || y || s_A || q_poly || p_poly</c>.</description></item>
	/// </list>
	/// The master seed <c>m_seed</c> is sampled from the configured RNG and
	/// thrown away (the reference does not persist it in the PKCS-style
	/// encoding — only the expanded sk and compressed pk).
	/// </remarks>
	public byte[][] GenerateKeyPair() {
		byte[] mSeed = new byte[seedSize];
		random.NextBytes(mSeed);
		SDitHEngine.IsdInstance inst = GenerateIsdInstance(mSeed);
		byte[] pk = Arrays.Concatenate(inst.hASeed, inst.y);
		byte[] sk = Arrays.Concatenate(new byte[][] { inst.hASeed, inst.y, inst.sA, inst.qPoly, inst.pPoly });
		return new byte[][] { pk, sk, mSeed };
	}

	internal sealed partial class IsdInstance {
		internal byte[] hASeed;

		internal byte[] y;

		// m-k bytes
		internal byte[] sA;

		// k bytes
		internal byte[] qPoly;

		// d * wd bytes
		internal byte[] pPoly;

		// d * wd bytes
		// Internal: H_a matrix laid out as ha_nslice slices, each k rows × 128 cols (zero-padded).
		internal byte[][] hA;
	}

	/// <summary>Threshold-variant keygen. Differs from the hypercube path in two ways:</summary>
	/// <remarks>
	/// <list type="number">
	///   <item><description>Position and value bytes are sampled one byte at a time from a
	///       single XOF, interleaved per chunk — matching the reference
	///       <c>expand_extended_witness</c> which calls <c>byte_sample</c> /
	///       <c>random_points</c> per accepted byte.</description></item>
	///   <item><description>For GF(p251), value sampling rejects bytes &amp;ge; 251 one byte at a
	///       time (the hypercube bulk-mod251 tape would consume the XOF stream
	///       differently).</description></item>
	/// </list>
	/// </remarks>
	internal SDitHEngine.IsdInstance GenerateIsdInstanceForThreshold(byte[] mSeed) {
		SDitHEngine.IsdInstance inst = new SDitHEngine.IsdInstance();
		ShakeDigest entropy = NewXof(mSeed, 0, seedSize);
		byte[] one = new byte[1];
		byte[] x = new byte[paramD * paramMd];
		byte[] s = new byte[paramD * paramMd];
		byte[] qCoeffs = new byte[paramD * (paramWd + 1)];
		inst.pPoly = new byte[paramD * paramWd];
		for (int iD = 0; iD < paramD; ++iD) {
			int[] nonZeroPos = new int[paramWd];
			int[] nonZeroVal = new int[paramWd];
			// positions: single byte per attempt, reject if >= md or duplicate.
			int i = 0;
			while (i < paramWd) {
				Squeeze(entropy, one, 0, 1);
				int p = one[0] & 0xff;
				if (p >= paramMd) {
					continue;
				}
				bool redundant = false;
				for (int jPos = 0; jPos < i; ++jPos) {
					if (nonZeroPos[jPos] == p) {
						redundant = true;
						break;
					}
				}
				if (!redundant) {
					nonZeroPos[i++] = p;
				}
			}
			// values: for p251, rejection-sample to < 251 per byte; for both
			// fields, reject 0 outer-loop (matches the reference's nested loops).
			i = 0;
			while (i < paramWd) {
				int v;
				while (true) {
					Squeeze(entropy, one, 0, 1);
					v = one[0] & 0xff;
					if (!IsP251() || v < 251) {
						break;
					}
				}
				if (v == 0) {
					continue;
				}
				nonZeroVal[i++] = v;
			}
			for (int j = 0; j < paramWd; ++j) {
				x[iD * paramMd + nonZeroPos[j]] = (byte)nonZeroVal[j];
			}
			byte[] q = new byte[paramWd + 1];
			q[0] = 1;
			for (int ii = 0; ii < paramWd; ++ii) {
				int minusPos = FieldByteNeg(nonZeroPos[ii]);
				for (int jj = ii + 1; jj >= 1; --jj) {
					q[jj] = (byte)FieldByteAdd(q[jj - 1] & 0xff, FieldByteMul(minusPos, q[jj] & 0xff));
				}
				q[0] = (byte)FieldByteMul(minusPos, q[0] & 0xff);
			}
			JavaSystem.Arraycopy(q, 0, qCoeffs, iD * (paramWd + 1), paramWd + 1);
			byte[] p_1 = new byte[paramWd];
			byte[] tempF = new byte[paramMd];
			byte[] tempQ = new byte[paramWd];
			byte[] fPoly = GetFPoly();
			byte[] ljS = GetLeadingCoefficientsLjForS();
			for (int ii = 0; ii < paramMd; ++ii) {
				// No skip for zero positions: the zero/non-zero pattern of x IS
				// the SD secret (the non-zero support), so the Lagrange
				// accumulation must run uniformly over all md positions, as the
				// C reference does. A zero x_i yields scalar = 0 and the
				// multiply-accumulate contributes nothing.
				int xi = x[iD * paramMd + ii] & 0xff;
				int scalar = FieldByteMul(ljS[ii] & 0xff, xi);
				RemoveOneDegreeFactorFromMonic(tempF, fPoly, paramMd, ii);
				for (int jj = 0; jj < paramMd; ++jj) {
					int sIdx = iD * paramMd + jj;
					s[sIdx] = (byte)FieldByteAdd(s[sIdx] & 0xff, FieldByteMul(tempF[jj] & 0xff, scalar));
				}
				RemoveOneDegreeFactorFromMonic(tempQ, q, paramWd, ii);
				for (int jj = 0; jj < paramWd; ++jj) {
					p_1[jj] = (byte)FieldByteAdd(p_1[jj] & 0xff, FieldByteMul(tempQ[jj] & 0xff, scalar));
				}
			}
			JavaSystem.Arraycopy(p_1, 0, inst.pPoly, iD * paramWd, paramWd);
		}
		// q_poly storage: non-leading coefficients only.
		inst.qPoly = new byte[paramD * paramWd];
		for (int iD = 0; iD < paramD; ++iD) {
			JavaSystem.Arraycopy(qCoeffs, iD * (paramWd + 1), inst.qPoly, iD * paramWd, paramWd);
		}
		// Split s into s_A || s_B.
		inst.sA = Arrays.CopyOfRange(s, 0, paramK);
		byte[] sB = Arrays.CopyOfRange(s, paramK, paramK + paramYSize);
		// H_a seed: raw bytes (no rejection sampling).
		byte[] hASeed = new byte[seedSize];
		Squeeze(entropy, hASeed, 0, seedSize);
		inst.hASeed = hASeed;
		// H_a matrix derived from hASeed (fresh XOF, with rejection sampling for p251).
		byte[] hAFlat = new byte[paramK * paramYSize];
		ShakeDigest hARng = NewXof(hASeed, 0, seedSize);
		SqueezeFieldBytes(hARng, hAFlat, 0, hAFlat.Length);
		inst.hA = new byte[paramHaNSlice][];
		for (int slice = 0; slice < paramHaNSlice; ++slice) {
			inst.hA[slice] = new byte[paramK * 128];
		}
		for (int j = 0; j < paramK; ++j) {
			int rowOff = j * paramYSize;
			for (int slice = 0; slice < paramHaNSlice - 1; ++slice) {
				JavaSystem.Arraycopy(hAFlat, rowOff + slice * 128, inst.hA[slice], j * 128, 128);
			}
			int remaining = paramYSize - (paramHaNSlice - 1) * 128;
			JavaSystem.Arraycopy(hAFlat, rowOff + (paramHaNSlice - 1) * 128, inst.hA[paramHaNSlice - 1], j * 128, remaining);
		}
		// y = s_B + H s_A per slice. The threshold reference uses the standard SD
		// equation y - H s_A = s_B (i.e. y = s_B + H s_A), without negation of
		// s_A — different from the hypercube reference which uses y = s_B - H s_A
		// and therefore negates s_A in p251.
		byte[] yFlat = new byte[paramHaNSlice * 128];
		JavaSystem.Arraycopy(sB, 0, yFlat, 0, sB.Length);
		for (int slice = 0; slice < paramHaNSlice; ++slice) {
			VecMatNColsMulAdd(yFlat, slice * 128, inst.sA, 0, inst.hA[slice], 0, paramK, 128);
		}
		inst.y = Arrays.CopyOfRange(yFlat, 0, paramYSize);
		return inst;
	}

	/// <summary>
	/// Variant-aware key pair generation. For threshold variants this delegates
	/// to <c>generateIsdInstanceForThreshold(byte[])</c> (per-byte interleaved
	/// sampling) so the resulting bytes match the reference C signer.
	/// </summary>
	public byte[][] GenerateKeyPairThreshold() {
		byte[] mSeed = new byte[seedSize];
		random.NextBytes(mSeed);
		SDitHEngine.IsdInstance inst = GenerateIsdInstanceForThreshold(mSeed);
		byte[] pk = Arrays.Concatenate(inst.hASeed, inst.y);
		byte[] sk = Arrays.Concatenate(new byte[][] { inst.hASeed, inst.y, inst.sA, inst.qPoly, inst.pPoly });
		return new byte[][] { pk, sk, mSeed };
	}

	internal SDitHEngine.IsdInstance GenerateIsdInstance(byte[] mSeed) {
		SDitHEngine.IsdInstance inst = new SDitHEngine.IsdInstance();
		// GF(256) keygen takes one 8192-byte regular-XOF tape and consumes it for
		// both positions and values. GF(p251) keygen splits into two 4096-byte tapes:
		// valueTape is rejection-sampled to bytes < 251, posTape is regular bytes used
		// for position sampling (mod m/d) and the H_a seed.
		ShakeDigest rng = NewXof(mSeed, 0, seedSize);
		byte[] valueTape;
		byte[] posTape;
		if (IsP251()) {
			valueTape = new byte[4096];
			SqueezeFieldBytes(rng, valueTape, 0, 4096);
			posTape = new byte[4096];
			Squeeze(rng, posTape, 0, 4096);
		}
		else {
			byte[] one = new byte[8192];
			Squeeze(rng, one, 0, one.Length);
			posTape = one;
			valueTape = one;
			// shared — gf256 keygen uses one tape for both
		}
		int posIdx = 0;
		int valIdx = 0;
		// x[d][md], laid out row-major
		byte[] x = new byte[paramD * paramMd];
		// s[d][md]
		byte[] s = new byte[paramD * paramMd];
		// q[wd + 1] per twist (monic of degree wd)
		byte[] qCoeffs = new byte[paramD * (paramWd + 1)];
		inst.pPoly = new byte[paramD * paramWd];
		for (int iD = 0; iD < paramD; ++iD) {
			int[] nonZeroPos = new int[paramWd];
			int[] nonZeroVal = new int[paramWd];
			int i = 0;
			while (i < paramWd) {
				int p = posTape[posIdx++] & 0xff;
				if (p >= paramMd) {
					continue;
				}
				bool redundant = false;
				for (int jPos = 0; jPos < i; ++jPos) {
					if (nonZeroPos[jPos] == p) {
						redundant = true;
						break;
					}
				}
				if (!redundant) {
					nonZeroPos[i++] = p;
				}
			}
			// For GF(256) the value bytes follow the position bytes in the SAME tape;
			// sync the value cursor to the position cursor before reading values.
			if (!IsP251()) {
				valIdx = posIdx;
			}
			i = 0;
			while (i < paramWd) {
				int v = valueTape[valIdx++] & 0xff;
				if (v == 0) {
					continue;
				}
				nonZeroVal[i++] = v;
			}
			// For GF(256), sync position cursor back so the next twist reads from
			// the byte just past this twist's last value sample.
			if (!IsP251()) {
				posIdx = valIdx;
			}
			// Reconstruct x: x[i_d][nonZeroPos[j]] = nonZeroVal[j]
			for (int j = 0; j < paramWd; ++j) {
				x[iD * paramMd + nonZeroPos[j]] = (byte)nonZeroVal[j];
			}
			// Build q polynomial: q(X) = prod_{j} (X - nonZeroPos[j]).
			// The "X - alpha" factor is implemented by multiplying coefficients by
			// (-alpha) — for GF(256) negation is the identity, but for GF(p251)
			// we must explicitly negate.
			byte[] q = new byte[paramWd + 1];
			q[0] = 1;
			for (int ii = 0; ii < paramWd; ++ii) {
				int minusPos = FieldByteNeg(nonZeroPos[ii]);
				for (int jj = ii + 1; jj >= 1; --jj) {
					q[jj] = (byte)FieldByteAdd(q[jj - 1] & 0xff, FieldByteMul(minusPos, q[jj] & 0xff));
				}
				q[0] = (byte)FieldByteMul(minusPos, q[0] & 0xff);
			}
			JavaSystem.Arraycopy(q, 0, qCoeffs, iD * (paramWd + 1), paramWd + 1);
			// p polynomial accumulator (length wd; degree at most wd-1).
			byte[] p_1 = new byte[paramWd];
			// For each position i in 0..md-1, accumulate L_i(0) * x_i * F(X)/(X - i) into s,
			// and L_i(0) * x_i * Q(X)/(X - i) into p.
			byte[] tempF = new byte[paramMd];
			byte[] tempQ = new byte[paramWd];
			byte[] fPoly = GetFPoly();
			byte[] ljS = GetLeadingCoefficientsLjForS();
			for (int ii = 0; ii < paramMd; ++ii) {
				// No skip for zero positions: the zero/non-zero pattern of x IS
				// the SD secret (the non-zero support), so the Lagrange
				// accumulation must run uniformly over all md positions, as the
				// C reference does. A zero x_i yields scalar = 0 and the
				// multiply-accumulate contributes nothing.
				int xi = x[iD * paramMd + ii] & 0xff;
				int scalar = FieldByteMul(ljS[ii] & 0xff, xi);
				RemoveOneDegreeFactorFromMonic(tempF, fPoly, paramMd, ii);
				for (int jj = 0; jj < paramMd; ++jj) {
					int sIdx = iD * paramMd + jj;
					s[sIdx] = (byte)FieldByteAdd(s[sIdx] & 0xff, FieldByteMul(tempF[jj] & 0xff, scalar));
				}
				RemoveOneDegreeFactorFromMonic(tempQ, q, paramWd, ii);
				for (int jj = 0; jj < paramWd; ++jj) {
					p_1[jj] = (byte)FieldByteAdd(p_1[jj] & 0xff, FieldByteMul(tempQ[jj] & 0xff, scalar));
				}
			}
			JavaSystem.Arraycopy(p_1, 0, inst.pPoly, iD * paramWd, paramWd);
		}
		// q_poly storage in the secret key is the non-leading coefficients only — the C reference
		// memcpys [PAR_wd] bytes from a [PAR_wd+1]-byte buffer where the leading coefficient (q[wd]=1)
		// is implicit. Match that layout.
		inst.qPoly = new byte[paramD * paramWd];
		for (int iD = 0; iD < paramD; ++iD) {
			JavaSystem.Arraycopy(qCoeffs, iD * (paramWd + 1), inst.qPoly, iD * paramWd, paramWd);
		}
		// Split s into s_A (first k bytes) || s_B (last m-k bytes).
		inst.sA = Arrays.CopyOfRange(s, 0, paramK);
		byte[] sB = Arrays.CopyOfRange(s, paramK, paramK + paramYSize);
		// Read H_a_seed from the position tape (which is the only random source for gf256,
		// and the regular-bytes tape for p251), then expand H_a via a fresh XOF.
		byte[] hASeed = new byte[seedSize];
		JavaSystem.Arraycopy(posTape, posIdx, hASeed, 0, seedSize);
		inst.hASeed = hASeed;
		// H_a[k][m-k] flat — squeezed as field bytes (mod-251 sampling for p251).
		byte[] hAFlat = new byte[paramK * paramYSize];
		ShakeDigest hARng = NewXof(hASeed, 0, seedSize);
		SqueezeFieldBytes(hARng, hAFlat, 0, hAFlat.Length);
		// Slice H_a row-major as [ha_nslice][k][128], zero-padding the last slice.
		inst.hA = new byte[paramHaNSlice][];
		for (int slice = 0; slice < paramHaNSlice; ++slice) {
			inst.hA[slice] = new byte[paramK * 128];
		}
		for (int j = 0; j < paramK; ++j) {
			int rowOff = j * paramYSize;
			for (int slice = 0; slice < paramHaNSlice - 1; ++slice) {
				JavaSystem.Arraycopy(hAFlat, rowOff + slice * 128, inst.hA[slice], j * 128, 128);
			}
			int remaining = paramYSize - (paramHaNSlice - 1) * 128;
			JavaSystem.Arraycopy(hAFlat, rowOff + (paramHaNSlice - 1) * 128, inst.hA[paramHaNSlice - 1], j * 128, remaining);
		}
		// y = s_B + ε * s_A * H_a (per slice).
		// GF(256): ε = +1 (XOR is self-inverse, so addition = subtraction).
		// GF(p251): ε = -1 (compute -s_A first, since the SD equation rearranges as
		//                   y - s_A·H_a = s_B → y = s_B + (-s_A)·H_a).
		byte[] sAForY;
		if (IsP251()) {
			sAForY = new byte[paramK];
			for (int k = 0; k < paramK; ++k) {
				sAForY[k] = (byte)FieldByteNeg(inst.sA[k] & 0xff);
			}
		}
		else {
			sAForY = inst.sA;
		}
		byte[] yFlat = new byte[paramHaNSlice * 128];
		JavaSystem.Arraycopy(sB, 0, yFlat, 0, sB.Length);
		for (int slice = 0; slice < paramHaNSlice; ++slice) {
			VecMatNColsMulAdd(yFlat, slice * 128, sAForY, 0, inst.hA[slice], 0, paramK, 128);
		}
		inst.y = Arrays.CopyOfRange(yFlat, 0, paramYSize);
		return inst;
	}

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

	private byte[] GetLeadingCoefficientsLjForS() {
		if (IsP251()) {
			switch (@params.Category) {
			case 1:
				return SDitHPrecomputed.LEADING_COEFFICIENTS_OF_LJ_FOR_S_P251_CAT1;
			case 3:
				return SDitHPrecomputed.LEADING_COEFFICIENTS_OF_LJ_FOR_S_P251_CAT3;
			case 5:
				return SDitHPrecomputed.LEADING_COEFFICIENTS_OF_LJ_FOR_S_P251_CAT5;
			}
		}
		else {
			switch (@params.Category) {
			case 1:
				return SDitHPrecomputed.LEADING_COEFFICIENTS_OF_LJ_FOR_S_CAT1;
			case 3:
				return SDitHPrecomputed.LEADING_COEFFICIENTS_OF_LJ_FOR_S_CAT3;
			case 5:
				return SDitHPrecomputed.LEADING_COEFFICIENTS_OF_LJ_FOR_S_CAT5;
			}
		}
		throw new System.InvalidOperationException("unknown SDitH parameter set: " + @params.Name);
	}

	/// <summary>
	/// Synthetic division by (X - alpha). If P_in is monic of degree <c>inDegree</c>
	/// (so <c>in</c> has <c>inDegree+1</c> coefficients) and (X - alpha) divides P_in,
	/// writes P_in / (X - alpha) into <c>out</c> — a monic polynomial of degree
	/// <c>inDegree - 1</c>, taking <c>inDegree</c> slots. The last slot of <c>out</c>
	/// holds the new leading coefficient (1).
	/// </summary>
	private void RemoveOneDegreeFactorFromMonic(byte[] @out, byte[] @in, int inDegree, int alpha) {
		@out[inDegree - 1] = 1;
		for (int i = inDegree - 2; i >= 0; --i) {
			@out[i] = (byte)FieldByteAdd(@in[i + 1] & 0xff, FieldByteMul(alpha, @out[i + 1] & 0xff));
		}
	}

	/// <summary>Expand the public key's compressed form back into a usable H_a matrix.</summary>
	internal byte[][] ExpandHa(byte[] hASeed) {
		byte[] hAFlat = new byte[paramK * paramYSize];
		ShakeDigest hARng = NewXof(hASeed, 0, seedSize);
		SqueezeFieldBytes(hARng, hAFlat, 0, hAFlat.Length);
		byte[][] hA = new byte[paramHaNSlice][];
		for (int slice = 0; slice < paramHaNSlice; ++slice) {
			hA[slice] = new byte[paramK * 128];
		}
		for (int j = 0; j < paramK; ++j) {
			int rowOff = j * paramYSize;
			for (int slice = 0; slice < paramHaNSlice - 1; ++slice) {
				JavaSystem.Arraycopy(hAFlat, rowOff + slice * 128, hA[slice], j * 128, 128);
			}
			int remaining = paramYSize - (paramHaNSlice - 1) * 128;
			JavaSystem.Arraycopy(hAFlat, rowOff + (paramHaNSlice - 1) * 128, hA[paramHaNSlice - 1], j * 128, remaining);
		}
		return hA;
	}

	// ===== signing & verification =====
	// The hot-path of sign / verify is broken into helpers that mirror the C
	// reference closely so each section can be cross-checked against the source.
	/// <summary>
	/// Holds the per-iteration sign-side state (aux share, sum share, full seeds /
	/// commits, salt). Allocated once per sign call.
	/// </summary>
	internal sealed partial class SignCtx {
		internal byte[] salt;

		internal SDitHHash h1Hash;

		internal byte[][] aux;

		internal byte[][] sumShares;

		internal byte[][][] mainPartyShares;

		internal byte[][] rootSeeds;

		internal byte[][][] allSeeds;

		// [tau][2^(D+1)] seeds, layout: nodes 1..2^(D+1)-1 stored at index node-1
		internal byte[][][] allCommits;

		public SignCtx(SDitHEngine outer_) {
			this.outer_ = outer_;
			Init_();
		}

		private void Init_() {
			salt = new byte[outer_.saltSize];
			aux = new byte[outer_.paramTau][];
			sumShares = new byte[outer_.paramTau][];
			mainPartyShares = global::Org.BouncyCastle.Sharpen.Arrays.New<byte[]>(outer_.paramTau, outer_.paramDimD);
			rootSeeds = new byte[outer_.paramTau][];
		}

		internal readonly SDitHEngine outer_;
	}

	/// <summary>Sign a message. Returns the raw signature bytes (no message appended).</summary>
	/// <remarks>
	/// The reference defines the signed-message format as <c>sig || msg</c>;
	/// the higher-level API in this module returns just the signature and lets
	/// the caller decide whether to prepend/append the message.
	/// </remarks>
	public byte[] Sign(SDitHEngine.SDitHPrivateKeyExpanded sk, byte[] msg, int msgOff, int msgLen) {
		SDitHEngine.SignCtx ctx = new SDitHEngine.SignCtx(this);
		SignOffline(ctx, sk);
		return SignOnline(ctx, sk, msg, msgOff, msgLen);
	}

	/// <summary>Verify a signature against a message. Returns true iff valid.</summary>
	public bool Verify(SDitHEngine.SDitHPublicKeyExpanded pk, byte[] msg, int msgOff, int msgLen, byte[] sig, int sigOff, int sigLen) {
		if (sigLen != SignatureSize()) {
			return false;
		}
		return DoVerify(pk, msg, msgOff, msgLen, sig, sigOff);
	}

	/// <summary>Returns the fixed signature byte size for the current parameter set.</summary>
	public int SignatureSize() {
		int treeSeeds = paramTau * paramDimD * seedSize;
		int coms = paramTau * commitSize;
		int auxes = paramTau * auxSize;
		int alphas = paramTau * alphaBetaBytes;
		int betas = paramTau * alphaBetaBytes;
		return saltSize + hashSize + treeSeeds + coms + auxes + alphas + betas;
	}

	private void SignOffline(SDitHEngine.SignCtx ctx, SDitHEngine.SDitHPrivateKeyExpanded sk) {
		random.NextBytes(ctx.salt);
		ctx.h1Hash = SDitHHash.Sha3(hashBits, SDitHHash.HASH_H1);
		ctx.h1Hash.Update(sk.hASeed, 0, seedSize);
		ctx.h1Hash.Update(ctx.salt, 0, saltSize);
		// Allocate per-iteration arrays.
		for (int e = 0; e < paramTau; ++e) {
			ctx.aux[e] = new byte[shareSize];
			ctx.sumShares[e] = new byte[shareSize];
			for (int d = 0; d < paramDimD; ++d) {
				ctx.mainPartyShares[e][d] = new byte[shareSize];
			}
			ctx.rootSeeds[e] = new byte[seedSize];
			random.NextBytes(ctx.rootSeeds[e]);
		}
		// Full-tree storage (matches FULL_TREE feature define).
		int numNodes = (1 << (paramDimD + 1));
		int numLeafs = (1 << paramDimD);
		ctx.allSeeds = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(paramTau, numNodes, seedSize);
		ctx.allCommits = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(paramTau, numLeafs, commitSize);
		for (int e = 0; e < paramTau; ++e) {
			ExpandSeedTreeBfs(sk, ctx.rootSeeds[e], ctx.salt, ctx.h1Hash, e, ctx.aux[e], ctx.sumShares[e], ctx.mainPartyShares[e], ctx.allSeeds[e], ctx.allCommits[e]);
		}
	}

	private byte[] SignOnline(SDitHEngine.SignCtx ctx, SDitHEngine.SDitHPrivateKeyExpanded sk, byte[] msg, int msgOff, int msgLen) {
		// IDS_3_ROUND defined: H1 does NOT absorb msg; only the H2 hash does.
		byte[] h1 = new byte[hashSize];
		ctx.h1Hash.DoFinal(h1, 0);
		SDitHHash h2Hash = SDitHHash.Sha3(hashBits, SDitHHash.HASH_H2);
		h2Hash.Update(msg, msgOff, msgLen);
		h2Hash.Update(ctx.salt, 0, saltSize);
		h2Hash.Update(h1, 0, hashSize);
		// Sample r, eps from h1.
		int[][][] r = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramTau, paramD, paramT);
		int[][][] eps = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramTau, paramD, paramT);
		SampleChallenge(h1, r, eps);
		// Precompute MPC helpers.
		SDitHEngine.MpcHelper[][] helpers = BuildHelpers(r, eps);
		int[][][] alpha = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramTau, paramD, paramT);
		int[][][] beta = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramTau, paramD, paramT);
		SDitHEngine.SDitHPublicKeyExpanded pk = new SDitHEngine.SDitHPublicKeyExpanded();
		pk.hASeed = sk.hASeed;
		pk.y = sk.y;
		pk.hA = sk.hA;
		for (int e = 0; e < paramTau; ++e) {
			MpcPlainBroadcasts(ctx.sumShares[e], helpers[e], pk, alpha[e], beta[e]);
			// Absorb full-precision alpha and beta (as uint32_t) into H2.
			byte[] tmp = new byte[paramD * paramT * 4];
			PackIntsLE(alpha[e], tmp);
			h2Hash.Update(tmp, 0, tmp.Length);
			PackIntsLE(beta[e], tmp);
			h2Hash.Update(tmp, 0, tmp.Length);
			for (int i = 0; i < paramDimD; ++i) {
				int[][] shA = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramD, paramT);
				int[][] shB = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramD, paramT);
				int[] shV = new int[paramT];
				MpcCommunications(ctx.mainPartyShares[e][i], false, helpers[e], pk, alpha[e], beta[e], shA, shB, shV);
				// Absorb sh_alpha[0], sh_beta[0], sh_v[0].
				PackIntsLE(shA, tmp);
				h2Hash.Update(tmp, 0, tmp.Length);
				PackIntsLE(shB, tmp);
				h2Hash.Update(tmp, 0, tmp.Length);
				byte[] tmpv = new byte[paramT * 4];
				PackIntsLE(shV, tmpv);
				h2Hash.Update(tmpv, 0, tmpv.Length);
			}
		}
		byte[] h2 = new byte[hashSize];
		h2Hash.DoFinal(h2, 0);
		// Sample challenge from h2 — 8 bytes (uint64_t) per iteration in the reference.
		ShakeDigest chalPrg = NewXof(h2, 0, hashSize);
		byte[] chalBytes = new byte[paramTau * 8];
		Squeeze(chalPrg, chalBytes, 0, chalBytes.Length);
		int chalMask = (1 << paramDimD) - 1;
		// Layout the signature bytes.
		byte[] sig = new byte[SignatureSize()];
		int sigOff = 0;
		JavaSystem.Arraycopy(ctx.salt, 0, sig, sigOff, saltSize);
		sigOff += saltSize;
		JavaSystem.Arraycopy(h2, 0, sig, sigOff, hashSize);
		sigOff += hashSize;
		int treePrgSeedsOff = sigOff;
		sigOff += paramTau * paramDimD * seedSize;
		int commitsOff = sigOff;
		sigOff += paramTau * commitSize;
		int auxOff = sigOff;
		sigOff += paramTau * auxSize;
		int alphaOff = sigOff;
		sigOff += paramTau * alphaBetaBytes;
		int betaOff = sigOff;
		for (int e = 0; e < paramTau; ++e) {
			// chal_party = chal[e] (uint64_t, little-endian) & chal_mask
			long chalE = ReadUint64LE(chalBytes, e * 8);
			int challenge = (int)(chalE & chalMask);
			if (challenge != chalMask) {
				WriteAux(sig, auxOff + e * auxSize, ctx.aux[e]);
			}
			// else: aux for this iteration is left zero (no leak).
			WalkFullTreePrgBfs(ctx.allSeeds[e], ctx.allCommits[e], challenge, sig, treePrgSeedsOff + e * paramDimD * seedSize, sig, commitsOff + e * commitSize);
		}
		// compressed_alpha[e][i_d][i_t]: take fpointSize lowest bytes of each uint32_t.
		CompressedPack(alpha, sig, alphaOff);
		CompressedPack(beta, sig, betaOff);
		return sig;
	}

	// ===== signing helpers =====
	private void ExpandSeedTreeBfs(SDitHEngine.SDitHPrivateKeyExpanded sk, byte[] rootSeed, byte[] salt, SDitHHash msgCommit, int iteration, byte[] aux, byte[] sumShare, byte[][] mainPartyShares, byte[][] seeds, byte[][] commits) {
		int numLeafs = 1 << paramDimD;
		// Layout: seeds[0] = root, seeds[1..2] = level 1, etc.; total 2*numLeafs entries used.
		JavaSystem.Arraycopy(rootSeed, 0, seeds[0], 0, seedSize);
		SDitHTreePrg tree = new SDitHTreePrg(hashBits, seedSize, salt);
		// Concatenate seeds into a flat buffer for the BFS expand. Each level lives at
		// contiguous indices starting at the level's first-tweak position.
		int prevOff = 0;
		int curOff = 1;
		int curN = 2;
		int firstTweak = 1;
		for (int d = 1; d <= paramDimD; ++d) {
			byte[] inFlat = new byte[(curN / 2) * seedSize];
			for (int i = 0; i < curN / 2; ++i) {
				JavaSystem.Arraycopy(seeds[prevOff + i], 0, inFlat, i * seedSize, seedSize);
			}
			byte[] outFlat = new byte[curN * seedSize];
			tree.SeedExpand(outFlat, 0, inFlat, 0, firstTweak, iteration, curN);
			for (int i = 0; i < curN; ++i) {
				JavaSystem.Arraycopy(outFlat, i * seedSize, seeds[curOff + i], 0, seedSize);
			}
			prevOff = curOff;
			curOff = prevOff + curN;
			curN <<= 1;
			firstTweak <<= 1;
		}
		int leafLevelOff = prevOff;
		byte[] curShare = new byte[shareSize];
		for (int i = 0; i < numLeafs - 1; ++i) {
			byte[] leafSeed = seeds[leafLevelOff + i];
			CommitLeaf(commits[i], leafSeed, salt, iteration, i);
			ExpandShareFromSeed(curShare, leafSeed);
			ShareAccumulate(aux, curShare);
			// main_party_shares[j][0] gets each share where bit-(D-1-j) of i is 0.
			for (int j = 0; j < paramDimD; ++j) {
				if (((i >> (paramDimD - 1 - j)) & 1) == 0) {
					ShareAccumulate(mainPartyShares[j], curShare);
				}
			}
		}
		// Last leaf — special handling: only a/b/c are random; s_A/q/p are derived from sk.
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(curShare, unchecked((byte)(0)));
		byte[] leafLast = seeds[leafLevelOff + numLeafs - 1];
		ExpandLastShareFromSeed(curShare, leafLast);
		ShareAccumulate(aux, curShare);
		// Build the sum_share = sk-style plaintext for s_A, q, p
		JavaSystem.Arraycopy(sk.sA, 0, sumShare, shareSA, paramK);
		JavaSystem.Arraycopy(sk.qPoly, 0, sumShare, shareQ, paramD * paramWd);
		JavaSystem.Arraycopy(sk.pPoly, 0, sumShare, shareP, paramD * paramWd);
		// cur_share.c[i] = (sum_{i_d} aux.a[i_d][i] * aux.b[i_d][i]) - aux.c[i]
		// (XOR for GF(256), mod-251 subtraction for GF(p251))
		for (int i = 0; i < paramT; ++i) {
			int dotAb = 0;
			for (int iD = 0; iD < paramD; ++iD) {
				int a = ReadField32(aux, shareA + (iD * paramT + i) * 4) & FpointMask();
				int b = ReadField32(aux, shareB + (iD * paramT + i) * 4) & FpointMask();
				WriteField32(sumShare, shareA + (iD * paramT + i) * 4, a);
				WriteField32(sumShare, shareB + (iD * paramT + i) * 4, b);
				dotAb = FpointAdd(dotAb, FpointMul(a, b));
			}
			int auxC = ReadField32(aux, shareC + i * 4) & FpointMask();
			WriteField32(curShare, shareC + i * 4, FpointSub(dotAb, auxC));
		}
		// cur_share.s_A = sk.s_A - aux.s_A; cur_share.q = sk.q - aux.q; cur_share.p = sk.p - aux.p
		// (operand order matters for GF(p251) — XOR is order-agnostic for GF(256))
		for (int b = 0; b < paramK; ++b) {
			curShare[shareSA + b] = (byte)FieldByteSub(sk.sA[b] & 0xff, aux[shareSA + b] & 0xff);
		}
		int qpLen = paramD * paramWd;
		for (int b = 0; b < qpLen; ++b) {
			curShare[shareQ + b] = (byte)FieldByteSub(sk.qPoly[b] & 0xff, aux[shareQ + b] & 0xff);
			curShare[shareP + b] = (byte)FieldByteSub(sk.pPoly[b] & 0xff, aux[shareP + b] & 0xff);
		}
		// aux <- cur_share (the corrected last leaf becomes the published aux).
		JavaSystem.Arraycopy(curShare, 0, aux, 0, shareSize);
		CommitLastLeaf(commits[numLeafs - 1], leafLast, aux, salt, iteration);
		// Absorb commits into H1.
		for (int i = 0; i < numLeafs; ++i) {
			msgCommit.Update(commits[i], 0, commitSize);
		}
	}

	private void CommitLeaf(byte[] outCommit, byte[] leafSeed, byte[] salt, int iteration, int leafIdx) {
		SDitHHash h = SDitHHash.Sha3(hashBits, SDitHHash.HASH_COM);
		h.Update(salt, 0, saltSize);
		h.Update((byte)(iteration & 0xff));
		h.Update((byte)((iteration >> 8) & 0xff));
		h.Update((byte)(leafIdx & 0xff));
		h.Update((byte)((leafIdx >> 8) & 0xff));
		h.Update(leafSeed, 0, seedSize);
		h.DoFinal(outCommit, 0);
	}

	private void CommitLastLeaf(byte[] outCommit, byte[] leafSeed, byte[] aux, byte[] salt, int iteration) {
		SDitHHash h = SDitHHash.Sha3(hashBits, SDitHHash.HASH_COM);
		h.Update(salt, 0, saltSize);
		h.Update((byte)(iteration & 0xff));
		h.Update((byte)((iteration >> 8) & 0xff));
		int leafIdx = (1 << paramDimD) - 1;
		h.Update((byte)(leafIdx & 0xff));
		h.Update((byte)((leafIdx >> 8) & 0xff));
		h.Update(leafSeed, 0, seedSize);
		// The reference absorbs (s_A || q_poly || p_poly) followed by c[t] of uint32_t.
		h.Update(aux, shareSA, paramK + 2 * paramD * paramWd);
		h.Update(aux, shareC, paramT * 4);
		h.DoFinal(outCommit, 0);
	}

	private void ExpandShareFromSeed(byte[] outShare, byte[] seed) {
		ShakeDigest x = NewXof(seed, 0, seedSize);
		// For p251 every byte of the share struct — including the bytes that pack the
		// uint32_t a/b/c arrays — is rejection-sampled to be < 251; the field-element
		// mask is then applied to those packed words. GF(256) just takes raw XOF bytes.
		SqueezeFieldBytes(x, outShare, 0, shareSize);
		// Mask a, b, c to fpointSize bytes (reference does the same after the squeeze).
		int mask = FpointMask();
		for (int iD = 0; iD < paramD; ++iD) {
			for (int i = 0; i < paramT; ++i) {
				int v = ReadField32(outShare, shareA + (iD * paramT + i) * 4) & mask;
				WriteField32(outShare, shareA + (iD * paramT + i) * 4, v);
				v = ReadField32(outShare, shareB + (iD * paramT + i) * 4) & mask;
				WriteField32(outShare, shareB + (iD * paramT + i) * 4, v);
			}
		}
		for (int i = 0; i < paramT; ++i) {
			int v = ReadField32(outShare, shareC + i * 4) & mask;
			WriteField32(outShare, shareC + i * 4, v);
		}
	}

	/// <summary>Only the a/b blocks come from the seed; s_A/q/p/c are derived in-place later.</summary>
	private void ExpandLastShareFromSeed(byte[] outShare, byte[] seed) {
		ShakeDigest x = NewXof(seed, 0, seedSize);
		int abBytes = paramD * paramT * 2 * 4;
		byte[] tmp = new byte[abBytes];
		SqueezeFieldBytes(x, tmp, 0, abBytes);
		JavaSystem.Arraycopy(tmp, 0, outShare, shareA, abBytes);
		int mask = FpointMask();
		for (int iD = 0; iD < paramD; ++iD) {
			for (int i = 0; i < paramT; ++i) {
				int v = ReadField32(outShare, shareA + (iD * paramT + i) * 4) & mask;
				WriteField32(outShare, shareA + (iD * paramT + i) * 4, v);
				v = ReadField32(outShare, shareB + (iD * paramT + i) * 4) & mask;
				WriteField32(outShare, shareB + (iD * paramT + i) * 4, v);
			}
		}
	}

	private void WalkFullTreePrgBfs(byte[][] seeds, byte[][] commits, int path, byte[] sigSeeds, int sigSeedsOff, byte[] sigCom, int sigComOff) {
		int pp = path ^ 1;
		for (int j = 0; j < paramDimD; ++j) {
			int idx = (1 << (paramDimD - j)) - 1 + pp;
			JavaSystem.Arraycopy(seeds[idx], 0, sigSeeds, sigSeedsOff + (paramDimD - j - 1) * seedSize, seedSize);
			pp = (pp >> 1) ^ 1;
		}
		JavaSystem.Arraycopy(commits[path], 0, sigCom, sigComOff, commitSize);
	}

	// ===== MPC helpers =====
	internal sealed partial class MpcHelper {
		/// <summary>compressed_pow_r[p][16] — for each evaluation point t, log(r^p) ⊕ packing.</summary>
		internal byte[][] compressedPowR;

		internal byte[][] compressedEpsPowR;

		internal int[] epsFr;
	}

	private SDitHEngine.MpcHelper[][] BuildHelpers(int[][][] r, int[][][] eps) {
		SDitHEngine.MpcHelper[][] @out = global::Org.BouncyCastle.Sharpen.Arrays.New<SDitHEngine.MpcHelper>(paramTau, paramD);
		byte[] fPoly = GetFPoly();
		for (int e = 0; e < paramTau; ++e) {
			for (int iD = 0; iD < paramD; ++iD) {
				SDitHEngine.MpcHelper h = new SDitHEngine.MpcHelper();
				h.compressedPowR = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(paramMd + 1, 16);
				h.compressedEpsPowR = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(paramMd + 1, 16);
				h.epsFr = new int[paramT];
				for (int iT = 0; iT < paramT; ++iT) {
					int logEps = FpointDlog(eps[e][iD][iT]);
					int logR = FpointDlog(r[e][iD][iT]);
					for (int p = 0; p < paramMd + 1; ++p) {
						int logRp = FpointDlogPow(logR, p);
						int epsRp = FpointDexp(FpointDlogMul(logEps, logRp));
						int rp = FpointDexp(logRp);
						// pack fpointSize bytes of rp at offset iT * fpointSize
						for (int b = 0; b < fpointSize; ++b) {
							h.compressedPowR[p][iT * fpointSize + b] = (byte)((rp >>> (b * 8)) & 0xff);
							h.compressedEpsPowR[p][iT * fpointSize + b] = (byte)((epsRp >>> (b * 8)) & 0xff);
						}
					}
				}
				// eps_f_r = f_poly · compressedEpsPowR — produces 16 bytes (4 fpoint ints).
				// The reference uses gf256_vec_mat16cols_muladd / p251_vec_mat16cols_muladd
				// (which folds the row-accumulator and the final reduction together).
				byte[] epsFrBytes = new byte[16];
				byte[] flat = new byte[(paramMd + 1) * 16];
				for (int p = 0; p < paramMd + 1; ++p) {
					JavaSystem.Arraycopy(h.compressedEpsPowR[p], 0, flat, p * 16, 16);
				}
				VecMat16ColsMulAdd(epsFrBytes, 0, fPoly, 0, flat, 0, paramMd + 1);
				for (int iT = 0; iT < paramT; ++iT) {
					int v = 0;
					for (int b = 0; b < fpointSize; ++b) {
						v |= (epsFrBytes[iT * fpointSize + b] & 0xff) << (b * 8);
					}
					h.epsFr[iT] = v;
				}
				@out[e][iD] = h;
			}
		}
		return @out;
	}

	private void SampleChallenge(byte[] h1, int[][][] r, int[][][] eps) {
		ShakeDigest x = NewXof(h1, 0, hashSize);
		int rBytes = paramTau * paramD * paramT * 4;
		byte[] tmp = new byte[rBytes];
		// Sample r — GF(256) just raw squeeze, GF(p251) rejection-samples to bytes < 251.
		SqueezeFieldBytes(x, tmp, 0, rBytes);
		int p = 0;
		for (int e = 0; e < paramTau; ++e) {
			for (int iD = 0; iD < paramD; ++iD) {
				for (int iT = 0; iT < paramT; ++iT) {
					r[e][iD][iT] = ReadField32(tmp, p) & FpointMask();
					p += 4;
				}
			}
		}
		SqueezeFieldBytes(x, tmp, 0, rBytes);
		p = 0;
		for (int e = 0; e < paramTau; ++e) {
			for (int iD = 0; iD < paramD; ++iD) {
				for (int iT = 0; iT < paramT; ++iT) {
					eps[e][iD][iT] = ReadField32(tmp, p) & FpointMask();
					p += 4;
				}
			}
		}
	}

	private void MpcPlainBroadcasts(byte[] share, SDitHEngine.MpcHelper[] helper, SDitHEngine.SDitHPublicKeyExpanded pk, int[][] alpha, int[][] beta) {
		// Build x = s_A || s_B, where s_B = y XOR s_A·H_a (matches the C path).
		byte[] x = new byte[paramK + paramHaNSlice * 128];
		JavaSystem.Arraycopy(share, shareSA, x, 0, paramK);
		JavaSystem.Arraycopy(pk.y, 0, x, paramK, paramYSize);
		for (int slice = 0; slice < paramHaNSlice; ++slice) {
			VecMatNColsMulAdd(x, paramK + slice * 128, share, shareSA, pk.hA[slice], 0, paramK, 128);
		}
		for (int iD = 0; iD < paramD; ++iD) {
			// compressed_s_r = x[iD*md..] · helper.compressed_pow_r[0..md-1]
			byte[] flatPow = FlattenCompressed(helper[iD].compressedPowR, paramMd);
			byte[] compSr = new byte[16];
			VecMat16ColsMulAdd(compSr, 0, x, iD * paramMd, flatPow, 0, paramMd);
			// compressed_alpha = helper.compressed_eps_pow_r[wd] XOR (share.q_poly[iD] · helper.compressed_eps_pow_r[0..wd-1])
			byte[] flatEps = FlattenCompressed(helper[iD].compressedEpsPowR, paramWd);
			byte[] compAlpha = new byte[16];
			JavaSystem.Arraycopy(helper[iD].compressedEpsPowR[paramWd], 0, compAlpha, 0, 16);
			VecMat16ColsMulAdd(compAlpha, 0, share, shareQ + iD * paramWd, flatEps, 0, paramWd);
			int[] sr = UnpackCompressedRow(compSr);
			int[] al = UnpackCompressedRow(compAlpha);
			for (int iT = 0; iT < paramT; ++iT) {
				int aShare = ReadField32(share, shareA + (iD * paramT + iT) * 4) & FpointMask();
				int bShare = ReadField32(share, shareB + (iD * paramT + iT) * 4) & FpointMask();
				alpha[iD][iT] = FpointAdd(al[iT], aShare);
				beta[iD][iT] = FpointAdd(bShare, sr[iT]);
			}
		}
	}

	private void MpcCommunications(byte[] share, bool withOffsets, SDitHEngine.MpcHelper[] helper, SDitHEngine.SDitHPublicKeyExpanded pk, int[][] alphas, int[][] betas, int[][] outAlpha, int[][] outBeta, int[] outV) {
		byte[] x = new byte[paramK + paramHaNSlice * 128];
		JavaSystem.Arraycopy(share, shareSA, x, 0, paramK);
		if (withOffsets) {
			JavaSystem.Arraycopy(pk.y, 0, x, paramK, paramYSize);
		}
		for (int slice = 0; slice < paramHaNSlice; ++slice) {
			VecMatNColsMulAdd(x, paramK + slice * 128, share, shareSA, pk.hA[slice], 0, paramK, 128);
		}
		for (int iT = 0; iT < paramT; ++iT) {
			outV[iT] = 0;
		}
		for (int iD = 0; iD < paramD; ++iD) {
			byte[] flatPow = FlattenCompressed(helper[iD].compressedPowR, paramMd);
			byte[] compSr = new byte[16];
			VecMat16ColsMulAdd(compSr, 0, x, iD * paramMd, flatPow, 0, paramMd);
			int[] sr = UnpackCompressedRow(compSr);
			byte[] compAlpha = new byte[16];
			if (withOffsets) {
				JavaSystem.Arraycopy(helper[iD].compressedEpsPowR[paramWd], 0, compAlpha, 0, 16);
			}
			byte[] flatEps = FlattenCompressed(helper[iD].compressedEpsPowR, paramWd);
			VecMat16ColsMulAdd(compAlpha, 0, share, shareQ + iD * paramWd, flatEps, 0, paramWd);
			int[] al = UnpackCompressedRow(compAlpha);
			// sh_p_r = share.p_poly[iD] · helper.compressed_pow_r[0..wd-1]
			byte[] compShPr = new byte[16];
			byte[] flatPowWd = FlattenCompressed(helper[iD].compressedPowR, paramWd);
			VecMat16ColsMulAdd(compShPr, 0, share, shareP + iD * paramWd, flatPowWd, 0, paramWd);
			int[] shPr = UnpackCompressedRow(compShPr);
			for (int iT = 0; iT < paramT; ++iT) {
				int aShare = ReadField32(share, shareA + (iD * paramT + iT) * 4) & FpointMask();
				int bShare = ReadField32(share, shareB + (iD * paramT + iT) * 4) & FpointMask();
				outAlpha[iD][iT] = FpointAdd(al[iT], aShare);
				outBeta[iD][iT] = FpointAdd(bShare, sr[iT]);
				int abc = FpointAdd(FpointAdd(FpointMul(shPr[iT], helper[iD].epsFr[iT]), FpointMul(alphas[iD][iT], bShare)), FpointMul(betas[iD][iT], aShare));
				int offset = withOffsets ? FpointMul(alphas[iD][iT], betas[iD][iT]) : 0;
				int v = FpointSub(abc, offset);
				outV[iT] = FpointAdd(outV[iT], v);
			}
		}
		for (int iT = 0; iT < paramT; ++iT) {
			int cShare = ReadField32(share, shareC + iT * 4) & FpointMask();
			outV[iT] = FpointSub(outV[iT], cShare);
		}
	}

	private byte[] FlattenCompressed(byte[][] rows, int n) {
		byte[] @out = new byte[n * 16];
		for (int i = 0; i < n; ++i) {
			JavaSystem.Arraycopy(rows[i], 0, @out, i * 16, 16);
		}
		return @out;
	}

	private int[] UnpackCompressedRow(byte[] row) {
		int[] @out = new int[paramT];
		for (int iT = 0; iT < paramT; ++iT) {
			int v = 0;
			for (int b = 0; b < fpointSize; ++b) {
				v |= (row[iT * fpointSize + b] & 0xff) << (b * 8);
			}
			@out[iT] = v;
		}
		return @out;
	}

	// ===== signature byte layout helpers =====
	private void WriteAux(byte[] sig, int off, byte[] share) {
		// s_A || q_poly || p_poly || c[t] (c is t * fpointSize bytes in the on-wire form, packed)
		JavaSystem.Arraycopy(share, shareSA, sig, off, paramK + 2 * paramD * paramWd);
		int p = off + paramK + 2 * paramD * paramWd;
		for (int iT = 0; iT < paramT; ++iT) {
			int v = ReadField32(share, shareC + iT * 4) & FpointMask();
			for (int b = 0; b < fpointSize; ++b) {
				sig[p + b] = (byte)((v >>> (b * 8)) & 0xff);
			}
			p += fpointSize;
		}
	}

	private void CompressedPack(int[][][] values, byte[] sig, int off) {
		for (int e = 0; e < paramTau; ++e) {
			for (int iD = 0; iD < paramD; ++iD) {
				for (int iT = 0; iT < paramT; ++iT) {
					int v = values[e][iD][iT];
					for (int b = 0; b < fpointSize; ++b) {
						sig[off++] = (byte)((v >>> (b * 8)) & 0xff);
					}
				}
			}
		}
	}

	private void PackIntsLE(int[][] src, byte[] dst) {
		int p = 0;
		for (int i = 0; i < src.Length; ++i) {
			for (int j = 0; j < src[i].Length; ++j) {
				WriteField32(dst, p, src[i][j]);
				p += 4;
			}
		}
	}

	private void PackIntsLE(int[] src, byte[] dst) {
		for (int i = 0; i < src.Length; ++i) {
			WriteField32(dst, i * 4, src[i]);
		}
	}

	private static long ReadUint64LE(byte[] buf, int off) {
		return Pack.LittleEndianToLong(buf, off);
	}

	// ===== verify =====
	private bool DoVerify(SDitHEngine.SDitHPublicKeyExpanded pk, byte[] msg, int msgOff, int msgLen, byte[] sig, int sigOff) {
		int saltOff = sigOff;
		int h2Off = saltOff + saltSize;
		int treeSeedsOff = h2Off + hashSize;
		int comsOff = treeSeedsOff + paramTau * paramDimD * seedSize;
		int auxesOff = comsOff + paramTau * commitSize;
		int alphasOff = auxesOff + paramTau * auxSize;
		int betasOff = alphasOff + paramTau * alphaBetaBytes;
		byte[] salt = Arrays.CopyOfRange(sig, saltOff, saltOff + saltSize);
		byte[] h2Sig = Arrays.CopyOfRange(sig, h2Off, h2Off + hashSize);
		ShakeDigest chalPrg = NewXof(h2Sig, 0, hashSize);
		byte[] chalBytes = new byte[paramTau * 8];
		Squeeze(chalPrg, chalBytes, 0, chalBytes.Length);
		int chalMask = (1 << paramDimD) - 1;
		SDitHHash h1Hash = SDitHHash.Sha3(hashBits, SDitHHash.HASH_H1);
		h1Hash.Update(pk.hASeed, 0, seedSize);
		h1Hash.Update(salt, 0, saltSize);
		byte[][][] mainPartyShares = global::Org.BouncyCastle.Sharpen.Arrays.New<byte[]>(paramTau, paramDimD);
		for (int e = 0; e < paramTau; ++e) {
			for (int d = 0; d < paramDimD; ++d) {
				mainPartyShares[e][d] = new byte[shareSize];
			}
		}
		for (int e = 0; e < paramTau; ++e) {
			long chalE = ReadUint64LE(chalBytes, e * 8);
			int challenge = (int)(chalE & chalMask);
			if (challenge == chalMask) {
				// aux must be all-zero; otherwise reject.
				int aOff = auxesOff + e * auxSize;
				for (int b = 0; b < auxSize; ++b) {
					if (sig[aOff + b] != 0) {
						return false;
					}
				}
			}
			ExpandSeedTreeWithHintBfs(sig, treeSeedsOff + e * paramDimD * seedSize, challenge, salt, h1Hash, e, sig, comsOff + e * commitSize, sig, auxesOff + e * auxSize, mainPartyShares[e]);
		}
		byte[] h1 = new byte[hashSize];
		h1Hash.DoFinal(h1, 0);
		int[][][] r = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramTau, paramD, paramT);
		int[][][] eps = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramTau, paramD, paramT);
		SampleChallenge(h1, r, eps);
		SDitHHash h2Hash = SDitHHash.Sha3(hashBits, SDitHHash.HASH_H2);
		h2Hash.Update(msg, msgOff, msgLen);
		h2Hash.Update(salt, 0, saltSize);
		h2Hash.Update(h1, 0, hashSize);
		SDitHEngine.MpcHelper[][] helpers = BuildHelpers(r, eps);
		// Unpack alpha, beta.
		int[][][] alpha = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramTau, paramD, paramT);
		int[][][] beta = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramTau, paramD, paramT);
		UnpackCompressed(alpha, sig, alphasOff);
		UnpackCompressed(beta, sig, betasOff);
		for (int e = 0; e < paramTau; ++e) {
			long chalE = ReadUint64LE(chalBytes, e * 8);
			int challenge = (int)(chalE & chalMask);
			byte[] tmp = new byte[paramD * paramT * 4];
			PackIntsLE(alpha[e], tmp);
			h2Hash.Update(tmp, 0, tmp.Length);
			PackIntsLE(beta[e], tmp);
			h2Hash.Update(tmp, 0, tmp.Length);
			for (int i = 0; i < paramDimD; ++i) {
				int chalParty = (challenge >> (paramDimD - 1 - i)) & 1;
				int[][] shA = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramD, paramT);
				int[][] shB = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramD, paramT);
				int[] shV = new int[paramT];
				int[][] shAa = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramD, paramT);
				int[][] shBb = global::Org.BouncyCastle.Sharpen.Arrays.New<int>(paramD, paramT);
				int[] shVv = new int[paramT];
				if (chalParty == 1) {
					MpcCommunications(mainPartyShares[e][i], false, helpers[e], pk, alpha[e], beta[e], shA, shB, shV);
					// sh_alpha[0] / sh_beta[0] / sh_v[0] are the computed party (= party 0).
					PackIntsLE(shA, tmp);
					h2Hash.Update(tmp, 0, tmp.Length);
					PackIntsLE(shB, tmp);
					h2Hash.Update(tmp, 0, tmp.Length);
					byte[] tmpv = new byte[paramT * 4];
					PackIntsLE(shV, tmpv);
					h2Hash.Update(tmpv, 0, tmpv.Length);
				}
				else {
					MpcCommunications(mainPartyShares[e][i], true, helpers[e], pk, alpha[e], beta[e], shA, shB, shV);
					// sh_alpha[0] = alpha - sh_alpha[1]  (the computed party).
					// GF(256): subtraction is XOR; GF(p251): true subtraction.
					// sh_v[0] = -sh_v[1] for GF(p251); = sh_v[1] for GF(256) (XOR-self-inverse).
					for (int iD = 0; iD < paramD; ++iD) {
						for (int iT = 0; iT < paramT; ++iT) {
							shAa[iD][iT] = FpointSub(alpha[e][iD][iT], shA[iD][iT]);
							shBb[iD][iT] = FpointSub(beta[e][iD][iT], shB[iD][iT]);
						}
					}
					for (int iT = 0; iT < paramT; ++iT) {
						shVv[iT] = FpointSub(0, shV[iT]);
					}
					PackIntsLE(shAa, tmp);
					h2Hash.Update(tmp, 0, tmp.Length);
					PackIntsLE(shBb, tmp);
					h2Hash.Update(tmp, 0, tmp.Length);
					byte[] tmpv = new byte[paramT * 4];
					PackIntsLE(shVv, tmpv);
					h2Hash.Update(tmpv, 0, tmpv.Length);
				}
			}
		}
		byte[] h2Computed = new byte[hashSize];
		h2Hash.DoFinal(h2Computed, 0);
		return Arrays.ConstantTimeAreEqual(h2Computed, h2Sig);
	}

	private void UnpackCompressed(int[][][] dst, byte[] sig, int off) {
		for (int e = 0; e < paramTau; ++e) {
			for (int iD = 0; iD < paramD; ++iD) {
				for (int iT = 0; iT < paramT; ++iT) {
					int v = 0;
					for (int b = 0; b < fpointSize; ++b) {
						v |= (sig[off++] & 0xff) << (b * 8);
					}
					dst[e][iD][iT] = v;
				}
			}
		}
	}

	private void ExpandSeedTreeWithHintBfs(byte[] seedHints, int seedHintsOff, int hint, byte[] salt, SDitHHash msgCommit, int iteration, byte[] sigCom, int sigComOff, byte[] sigAux, int sigAuxOff, byte[][] mainPartyShares) {
		int numLeafs = 1 << paramDimD;
		byte[][] seeds = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(numLeafs * 2, seedSize);
		byte[][] commits = global::Org.BouncyCastle.Sharpen.Arrays.New<byte>(numLeafs, commitSize);
		SDitHTreePrg tree = new SDitHTreePrg(hashBits, seedSize, salt);
		int prevOff = 0;
		int curOff = 1;
		int curN = 2;
		int currentTweak = 1;
		for (int d = 1; d <= paramDimD; ++d) {
			byte[] inFlat = new byte[(curN / 2) * seedSize];
			for (int i = 0; i < curN / 2; ++i) {
				JavaSystem.Arraycopy(seeds[prevOff + i], 0, inFlat, i * seedSize, seedSize);
			}
			byte[] outFlat = new byte[curN * seedSize];
			tree.SeedExpand(outFlat, 0, inFlat, 0, currentTweak, iteration, curN);
			for (int i = 0; i < curN; ++i) {
				JavaSystem.Arraycopy(outFlat, i * seedSize, seeds[curOff + i], 0, seedSize);
			}
			int idxSibling = ((hint >> (paramDimD - d)) ^ 1);
			JavaSystem.Arraycopy(seedHints, seedHintsOff + (d - 1) * seedSize, seeds[curOff + idxSibling], 0, seedSize);
			prevOff = curOff;
			curOff = prevOff + curN;
			curN <<= 1;
			currentTweak <<= 1;
		}
		int leafLevelOff = prevOff;
		byte[] curShare = new byte[shareSize];
		for (int i = 0; i < numLeafs - 1; ++i) {
			CommitLeaf(commits[i], seeds[leafLevelOff + i], salt, iteration, i);
			if (i == hint) {
				continue;
			}
			ExpandShareFromSeed(curShare, seeds[leafLevelOff + i]);
			// For each tree-bit j: when leaf i differs from hint at bit (D-1-j), it lies on
			// the available (= 1 - h_j) side and must be accumulated into the single
			// mainPartyShares[j] slot we keep (which represents that side).
			for (int j = 0; j < paramDimD; ++j) {
				if ((((i ^ hint) >> (paramDimD - 1 - j)) & 1) == 1) {
					ShareAccumulate(mainPartyShares[j], curShare);
				}
			}
		}
		// Replace hidden-leaf commit with the on-wire commitment.
		JavaSystem.Arraycopy(sigCom, sigComOff, commits[hint], 0, commitSize);
		if (hint != numLeafs - 1) {
			CommitLastLeafFromSig(commits[numLeafs - 1], seeds[leafLevelOff + numLeafs - 1], sigAux, sigAuxOff, salt, iteration);
			// Last leaf cur_share: a/b from seed, s_A/q/p/c from aux.
			byte[] last = new byte[shareSize];
			ExpandLastShareFromSeed(last, seeds[leafLevelOff + numLeafs - 1]);
			JavaSystem.Arraycopy(sigAux, sigAuxOff, last, shareSA, paramK + 2 * paramD * paramWd);
			int cOff = sigAuxOff + paramK + 2 * paramD * paramWd;
			for (int iT = 0; iT < paramT; ++iT) {
				int v = 0;
				for (int b = 0; b < fpointSize; ++b) {
					v |= (sigAux[cOff + iT * fpointSize + b] & 0xff) << (b * 8);
				}
				WriteField32(last, shareC + iT * 4, v);
			}
			int leafIdx = numLeafs - 1;
			for (int j = 0; j < paramDimD; ++j) {
				if ((((leafIdx ^ hint) >> (paramDimD - 1 - j)) & 1) == 1) {
					ShareAccumulate(mainPartyShares[j], last);
				}
			}
		}
		for (int i = 0; i < numLeafs; ++i) {
			msgCommit.Update(commits[i], 0, commitSize);
		}
	}

	private void CommitLastLeafFromSig(byte[] outCommit, byte[] leafSeed, byte[] sigAux, int sigAuxOff, byte[] salt, int iteration) {
		SDitHHash h = SDitHHash.Sha3(hashBits, SDitHHash.HASH_COM);
		h.Update(salt, 0, saltSize);
		h.Update((byte)(iteration & 0xff));
		h.Update((byte)((iteration >> 8) & 0xff));
		int leafIdx = (1 << paramDimD) - 1;
		h.Update((byte)(leafIdx & 0xff));
		h.Update((byte)((leafIdx >> 8) & 0xff));
		h.Update(leafSeed, 0, seedSize);
		h.Update(sigAux, sigAuxOff, paramK + 2 * paramD * paramWd);
		// The c block in the sig is fpointSize bytes per entry; the commit hash absorbs 4 bytes per
		// entry (matching the in-memory aux_share_t which carries c as uint32_t). Pad as needed.
		for (int iT = 0; iT < paramT; ++iT) {
			int v = 0;
			for (int b = 0; b < fpointSize; ++b) {
				v |= (sigAux[sigAuxOff + paramK + 2 * paramD * paramWd + iT * fpointSize + b] & 0xff) << (b * 8);
			}
			byte[] le = new byte[4];
			WriteField32(le, 0, v);
			h.Update(le, 0, 4);
		}
		h.DoFinal(outCommit, 0);
	}

	// ===== expanded-key helpers exposed to the higher-level signer =====
	/// <summary>Bag of pre-expanded private-key fields, including H_a matrix.</summary>
	public sealed partial class SDitHPrivateKeyExpanded {
		public byte[] hASeed;

		public byte[] y;

		public byte[] sA;

		public byte[] qPoly;

		public byte[] pPoly;

		public byte[][] hA;
	}

	/// <summary>Bag of pre-expanded public-key fields, including H_a matrix.</summary>
	public sealed partial class SDitHPublicKeyExpanded {
		public byte[] hASeed;

		public byte[] y;

		public byte[][] hA;
	}

	public SDitHEngine.SDitHPrivateKeyExpanded ExpandPrivateKey(byte[] hASeed, byte[] y, byte[] sA, byte[] qPoly, byte[] pPoly) {
		SDitHEngine.SDitHPrivateKeyExpanded @out = new SDitHEngine.SDitHPrivateKeyExpanded();
		@out.hASeed = hASeed;
		@out.y = y;
		@out.sA = sA;
		@out.qPoly = qPoly;
		@out.pPoly = pPoly;
		@out.hA = ExpandHa(hASeed);
		return @out;
	}

	public SDitHEngine.SDitHPublicKeyExpanded ExpandPublicKey(byte[] hASeed, byte[] y) {
		SDitHEngine.SDitHPublicKeyExpanded @out = new SDitHEngine.SDitHPublicKeyExpanded();
		@out.hASeed = hASeed;
		@out.y = y;
		@out.hA = ExpandHa(hASeed);
		return @out;
	}
}

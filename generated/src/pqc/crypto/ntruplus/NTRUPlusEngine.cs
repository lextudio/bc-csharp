namespace Org.BouncyCastle.Pqc.Crypto.Ntruplus;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal partial class NtruPlusEngine {
	private const short QINV = 12929;

	private const short OMEGA = unchecked((short)(-886));

	private const short RINV = unchecked((short)(-682));

	private const short R = unchecked((short)(-147));

	// R mod q (reference NTRUPLUS_R); see finalizeWithAddition
	private const short RSQ = 867;

	private const short Q = 3457;

	private const short Q_HALF = unchecked((short)(Q >> 1));

	private const short QPlus1_Half = unchecked((short)((Q + 1) >> 1));

	private const short QMinus1_Half = unchecked((short)((Q - 1) >> 1));

	private const short V = unchecked((short)(((1 << 26) + Q_HALF) / Q));

	private const byte hash_f_domain = unchecked((byte)(0x00));

	private const byte hash_g_domain = unchecked((byte)(0x01));

	private const byte hash_h_domain = unchecked((byte)(0x02));

	internal const int SSBytes = 32;

	private readonly int n;

	private readonly int halfN;

	private readonly int quarterN;

	private readonly int eighthN;

	private readonly int blockSize;

	private readonly int doubleBlockSize;

	private readonly int zetaOffset;

	public short polyBytes;

	public short[] zetas;

	private readonly NtruPlusParameters @params;

	public NtruPlusEngine(NtruPlusParameters @params) {
		this.@params = @params;
		this.n = @params.N;
		this.halfN = this.n >> 1;
		this.quarterN = this.n >> 2;
		this.eighthN = this.n >> 3;
		this.blockSize = n == 864 ? 3 : 4;
		this.doubleBlockSize = blockSize << 1;
		this.zetaOffset = @params.GetZetasOffset();
		this.polyBytes = (short)@params.PublicKeyBytes;
		this.zetas = @params.Zetas;
	}

	/// <summary>
	/// ***********************************************
	/// Name:        genf_derand
	/// Description: Deterministically generates a secret polynomial f and its
	///              multiplicative inverse finv in the NTT domain.
	/// Returns 0 on success; non-zero if f is not invertible in the NTT domain.
	///      *************************************************
	/// </summary>
	public virtual int Genf_derand(short[] f, short[] finv, byte[] coins) {
		byte[] buf = new byte[quarterN];
		Shake256(buf, 0, buf.Length, coins, 32);
		Poly_cbd1(f, buf, 0);
		Poly_triple(f, f);
		f[0] = unchecked((short)(f[0] + (1)));
		Poly_ntt(f);
		return Poly_baseinv(finv, f);
	}

	/// <summary>
	/// ***********************************************
	/// Name:        poly_cbd1
	/// Description: Sample a polynomial deterministically from a random,
	///              with output polynomial close to centered binomial distribution
	///      *************************************************
	/// </summary>
	private void Poly_cbd1(short[] r, byte[] buf, int bufPos) {
		for (int i = 0, pos = 0; i < eighthN; i++, pos += 8) {
			int t1 = buf[bufPos + i] & 0xFF;
			// Convert to unsigned
			int t2 = buf[bufPos + i + eighthN] & 0xFF;
			for (int j = 0; j < 8; j++) {
				r[pos + j] = (short)((t1 & 0x1) - (t2 & 0x1));
				t1 >>= 1;
				t2 >>= 1;
			}
		}
	}

	/// <summary>
	/// ***********************************************
	/// Name:        poly_triple
	/// Description: Multiply polynomial by 3; no modular reduction is performed
	///      *************************************************
	/// </summary>
	public virtual void Poly_triple(short[] r, short[] a) {
		for (int i = 0; i < n; ++i) {
			r[i] = (short)(3 * a[i]);
		}
	}

	/// <summary>
	/// Number-theoretic transform (NTT) in R_q.
	/// Transforms the coefficient representation into NTT representation.
	/// </summary>
	/// <param name="r">Output vector in NTT representation</param>
	/// <remarks>
	/// This merged function supports N=768 (4-coefficient blocks),
	/// N=864 (3-coefficient blocks), and N=1152 (4-coefficient blocks).
	/// </remarks>
	private void Poly_ntt(short[] r) {
		short t1;
		short t2;
		short t3;
		short zeta1;
		short zeta2;
		int k = 1;
		zeta1 = zetas[k++];
		for (int i = 0, pos = halfN; i < halfN; i++, pos++) {
			t1 = Fqmul(zeta1, r[pos]);
			r[pos] = (short)(r[i] + r[pos] - t1);
			r[i] = (short)(r[i] + t1);
		}
		int baseStep = @params.GetBaseStep();
		int minStep = @params.GetMinStep();
		for (int step = n / 6; step >= (baseStep << 1); step /= 3) {
			int twoSteps = step << 1;
			int threeSteps = twoSteps + step;
			for (int start = 0; start < n; start += threeSteps) {
				zeta1 = zetas[k++];
				zeta2 = zetas[k++];
				for (int i = start, pos1 = start + step, pos2 = start + twoSteps; i < start + step; i++, pos1++, pos2++) {
					t1 = Fqmul(zeta1, r[pos1]);
					t2 = Fqmul(zeta2, r[pos2]);
					t3 = Fqmul(OMEGA, (short)(t1 - t2));
					r[pos2] = (short)(r[i] - t1 - t3);
					r[pos1] = (short)(r[i] - t2 + t3);
					r[i] = (short)(r[i] + t1 + t2);
				}
			}
		}
		// Final butterflies: step from 24 down to 3
		for (int step = baseStep; step >= minStep; step >>= 1) {
			for (int start = 0; start < n; start += (step << 1)) {
				zeta1 = zetas[k++];
				for (int i = start, pos = start + step; i < start + step; i++, pos++) {
					t1 = Fqmul(zeta1, r[pos]);
					r[pos] = Barrett_reduce((short)(r[i] - t1));
					r[i] = Barrett_reduce((short)(r[i] + t1));
				}
			}
		}
	}

	/// <summary>
	/// ***********************************************
	/// Name:        fqmul
	/// Description: Multiplication followed by Montgomery reduction.
	/// Returns:     16-bit integer congruent to a*b*R^-1 mod q.
	///      *************************************************
	/// </summary>
	private static short Fqmul(short a, short b) {
		return Montgomery_reduce((int)a * b);
	}

	/// <summary>
	/// ***********************************************
	/// Name:        montgomery_reduce
	/// Description: Montgomery reduction; given a 32-bit integer a, computes
	///              a 16-bit integer congruent to a * R^-1 mod q,
	///              where R = 2^16.
	///      *************************************************
	/// </summary>
	private static short Montgomery_reduce(int a) {
		return (short)((a - (short)(a * QINV) * Q) >> 16);
	}

	/// <summary>
	/// ***********************************************
	/// Name:        barrett_reduce
	/// Description: Barrett reduction; given a 16-bit integer a, computes a
	///              centered representative congruent to a mod q.
	///      *************************************************
	/// </summary>
	private static short Barrett_reduce(short a) {
		return (short)(a - ((V * a + (1 << 25)) >> 26) * Q);
	}

	/// <summary>
	/// ***********************************************
	/// Name:        poly_baseinv
	/// Description: Inversion of polynomial in NTT domain
	///      *************************************************
	/// </summary>
	private int Poly_baseinv(short[] r, short[] a) {
		if (n == 864) {
			// Special handling for N=864 with 3-coefficient blocks
			for (int i = 0, pos = 0, zetaOff = zetaOffset; i < n / 6; ++i, pos += 6, zetaOff++) {
				// Use baseinv3 for 3-coefficient blocks
				if (Baseinv3(r, pos, a, pos, zetas[zetaOff]) == 1) {
					Arrays.Fill(r, unchecked((short)(0)));
					return 1;
				}
				if (Baseinv3(r, pos + 3, a, pos + 3, (short)(-zetas[zetaOff])) == 1) {
					Arrays.Fill(r, unchecked((short)(0)));
					return 1;
				}
			}
		}
		else {
			// Use existing logic for N=768 and N=1152
			for (int i = 0, pos = 0, zetaOff = zetaOffset; i < eighthN; ++i, pos += 8, zetaOff++) {
				if (Baseinv(r, pos, a, pos, zetas[zetaOff]) == 1) {
					Arrays.Fill(r, unchecked((short)(0)));
					return 1;
				}
				if (Baseinv(r, pos + 4, a, pos + 4, (short)(-zetas[zetaOff])) == 1) {
					Arrays.Fill(r, unchecked((short)(0)));
					return 1;
				}
			}
		}
		return 0;
	}

	/// <summary>
	/// Inversion of a polynomial in Zq[X]/(X^3 - zeta), used as
	/// a building block for inversion of elements in R_q in the NTT domain.
	/// This version is specifically for N=864 with 3-coefficient blocks.
	/// </summary>
	/// <param name="r">Output polynomial array (3 elements)</param>
	/// <param name="rPos">Starting position in r array</param>
	/// <param name="a">Input polynomial array (3 elements)</param>
	/// <param name="aPos">Starting position in a array</param>
	/// <param name="zeta">Parameter defining X^3 - zeta</param>
	/// <returns>0 if a is invertible, 1 otherwise</returns>
	private int Baseinv3(short[] r, int rPos, short[] a, int aPos, short zeta) {
		short a0 = a[aPos];
		short a1 = a[aPos + 1];
		short a2 = a[aPos + 2];
		short r0 = Montgomery_reduce(a1 * a2);
		short r1 = Montgomery_reduce(a2 * a2);
		short r2 = Montgomery_reduce(a1 * a1 - a0 * a2);
		r0 = Montgomery_reduce(a0 * a0 - r0 * zeta);
		r1 = Montgomery_reduce(r1 * zeta - a0 * a1);
		short t = Montgomery_reduce(r2 * a1 + r1 * a2);
		t = Montgomery_reduce(t * zeta + r0 * a0);
		if (t == 0) {
			return 1;
			// Not invertible
		}
		t = Fqinv(t);
		t = Montgomery_reduce(t * RINV);
		r[rPos] = Montgomery_reduce(r0 * t);
		r[rPos + 1] = Montgomery_reduce(r1 * t);
		r[rPos + 2] = Montgomery_reduce(r2 * t);
		return 0;
		// Success
	}

	/// <summary>
	/// ***********************************************
	/// Name:        baseinv
	/// Description: Inversion of a polynomial in Zq[X]/(X^4 - zeta)
	/// Returns:     0 if a is invertible, 1 otherwise.
	///      *************************************************
	/// </summary>
	public virtual int Baseinv(short[] r, int rOff, short[] a, int aOff, short zeta) {
		short a0 = a[aOff];
		short a1 = a[aOff + 1];
		short a2 = a[aOff + 2];
		short a3 = a[aOff + 3];
		short t0;
		short t1;
		short t2;
		short t3;
		t0 = Montgomery_reduce(a2 * a2 - 2 * a1 * a3);
		t1 = Montgomery_reduce(a3 * a3);
		t0 = Montgomery_reduce(a0 * a0 + t0 * zeta);
		t1 = Montgomery_reduce(a1 * a1 + t1 * zeta - 2 * a0 * a2);
		t2 = Montgomery_reduce(t1 * zeta);
		t3 = Montgomery_reduce(t0 * t0 - t1 * t2);
		if (t3 == 0) {
			return 1;
		}
		short r0 = Montgomery_reduce(a0 * t0 + a2 * t2);
		short r1 = Montgomery_reduce(a3 * t2 + a1 * t0);
		short r2 = Montgomery_reduce(a2 * t0 + a0 * t1);
		short r3 = Montgomery_reduce(a1 * t1 + a3 * t0);
		t3 = Fqinv(t3);
		t3 = Montgomery_reduce(t3 * RINV);
		r[rOff] = Montgomery_reduce(r0 * t3);
		r[rOff + 1] = (short)(-Montgomery_reduce(r1 * t3));
		r[rOff + 2] = Montgomery_reduce(r2 * t3);
		r[rOff + 3] = (short)(-Montgomery_reduce(r3 * t3));
		return 0;
	}

	public virtual void Shake256(byte[] output, int outOff, int outLen, byte[] input, int inLen) {
		// a SHAKE instance is mutable state, so it is built per call rather than shared -
		// an engine may be reached concurrently through a cached extractor
		ShakeDigest shakeDigest = new ShakeDigest(256);
		shakeDigest.BlockUpdate(input, 0, inLen);
		shakeDigest.OutputFinal(output, outOff, outLen);
	}

	/// <summary>
	/// Computes the multiplicative inverse of a value in the finite field Z_q,
	/// using Montgomery arithmetic.
	/// </summary>
	/// <param name="a">The input value a = x mod q, as a signed 16-bit integer.</param>
	/// <returns>A 16-bit integer congruent to x^{-1} * R^2 mod q.</returns>
	/// <remarks>
	/// The input is an ordinary field element x (no scaling), and the function
	/// returns x^{-1} scaled by R^2 modulo q, where R = 2^16 is the Montgomery radix.
	/// </remarks>
	public virtual short Fqinv(short a) {
		short t1;
		short t2;
		short t3;
		// Follow the exact exponentiation sequence from the original C code
		// This efficiently computes a^(q-2) mod q using a fixed addition chain.
		t1 = Fqmul(a, a);
		// a^2
		t2 = Fqmul(t1, t1);
		// a^4
		t2 = Fqmul(t2, t2);
		// a^8
		t3 = Fqmul(t2, t2);
		// a^16
		t1 = Fqmul(t1, t2);
		// a^10
		t2 = Fqmul(t1, t3);
		// a^26
		t2 = Fqmul(t2, t2);
		// a^52
		t2 = Fqmul(t2, a);
		// a^53
		t1 = Fqmul(t1, t2);
		// a^63
		t2 = Fqmul(t2, t2);
		// a^106
		t2 = Fqmul(t2, t2);
		// a^212
		t2 = Fqmul(t2, t2);
		// a^424
		t2 = Fqmul(t2, t2);
		// a^848
		t2 = Fqmul(t2, t2);
		// a^1696
		t2 = Fqmul(t2, t2);
		// a^3392
		t2 = Fqmul(t2, t1);
		// a^3455
		return t2;
	}

	/// <summary>
	/// Multiplication of two polynomials in NTT domain.
	/// This merged function supports all three parameter sets:
	/// - N=768: 8-coefficient blocks, zeta offset 96
	/// - N=864: 6-coefficient blocks, zeta offset 144
	/// - N=1152: 8-coefficient blocks, zeta offset 144
	/// </summary>
	/// <param name="r">Output polynomial</param>
	/// <param name="a">First input polynomial</param>
	/// <param name="b">Second input polynomial</param>
	/// <remarks>All cases perform: r = a * b (in NTT domain)</remarks>
	private void Poly_basemul(short[] r, short[] a, short[] b) {
		for (int i = 0; i < n / doubleBlockSize; ++i) {
			Basemul(r, doubleBlockSize * i, a, doubleBlockSize * i, b, doubleBlockSize * i, zetas[zetaOffset + i]);
			Basemul(r, doubleBlockSize * i + blockSize, a, doubleBlockSize * i + blockSize, b, doubleBlockSize * i + blockSize, (short)(-zetas[zetaOffset + i]));
		}
	}

	/// <summary>Serialization of a polynomial</summary>
	/// <param name="r">Output byte array (must have space for NTRUPLUS_POLYBYTES bytes)</param>
	/// <param name="a">Input polynomial</param>
	public virtual void Poly_tobytes(byte[] r, int rOff, short[] a) {
		int t0;
		int t1;
		for (int i = 0, inOff = 0, outOff = rOff; i < halfN; i++) {
			t0 = a[inOff++];
			t0 += (t0 >> 15) & Q;
			t1 = a[inOff++];
			t1 += (t1 >> 15) & Q;
			// Pack two 13-bit coefficients into three bytes
			r[outOff++] = (byte)t0;
			// Lower 8 bits of first coefficient
			r[outOff++] = (byte)((t0 >> 8) | (t1 << 4));
			// Upper 5 bits of t0, lower 4 bits of t1
			r[outOff++] = (byte)(t1 >> 4);
			// Upper 8 bits of t1
		}
	}

	/// <summary>
	/// Deterministically generates a secret polynomial g and its
	/// multiplicative inverse ginv in the NTT domain.
	/// </summary>
	/// <param name="g">Output polynomial g (in NTT domain)</param>
	/// <param name="ginv">Output multiplicative inverse of g in the NTT domain</param>
	/// <param name="coins">32-byte deterministic seed</param>
	/// <returns>0 on success; non-zero if g is not invertible in the NTT domain</returns>
	public virtual int Geng_derand(short[] g, short[] ginv, byte[] coins) {
		byte[] buf = new byte[quarterN];
		Shake256(buf, 0, buf.Length, coins, 32);
		Poly_cbd1(g, buf, 0);
		Poly_triple(g, g);
		Poly_ntt(g);
		return Poly_baseinv(ginv, g);
	}

	/// <summary>
	/// Computes the deterministic public and secret key pair from
	/// the secret polynomials f and g and their multiplicative
	/// inverses finv and ginv in the NTT domain.
	/// </summary>
	/// <param name="pk">Output public key (must have length params.getPublicKeyBytes())</param>
	/// <param name="sk">Output secret key (must have length params.getSecretKeyBytes())</param>
	/// <param name="f">Secret polynomial f (in NTT domain)</param>
	/// <param name="finv">Multiplicative inverse of f (in NTT domain)</param>
	/// <param name="g">Secret polynomial g (in NTT domain)</param>
	/// <param name="ginv">Multiplicative inverse of g (in NTT domain)</param>
	public virtual void Crypto_kem_keypair_derand(byte[] pk, byte[] sk, short[] f, short[] finv, short[] g, short[] ginv) {
		short[] h = new short[n];
		short[] hinv = new short[n];
		// Compute h = g * finv (in NTT domain)
		Poly_basemul(h, g, finv);
		// Compute hinv = f * ginv (in NTT domain)
		Poly_basemul(hinv, f, ginv);
		// Serialize h to get the public key
		Poly_tobytes(pk, 0, h);
		// Serialize f to the first part of the secret key
		Poly_tobytes(sk, 0, f);
		// Serialize hinv to the second part of the secret key (offset by NTRUPLUS_POLYBYTES)
		Poly_tobytes(sk, polyBytes, hinv);
		// Compute hash of public key and store in the third part of secret key
		Shake256(sk, polyBytes << 1, 32, hash_f_domain, pk, 0, polyBytes);
	}

	/// <summary>SOTP encoding</summary>
	private void Poly_sotp_encode(short[] r, byte[] msg, byte[] buf) {
		Bytes.XorTo(eighthN, msg, buf);
		Poly_cbd1(r, buf, 0);
	}

	/// <summary>Deserialization of a polynomial from bytes.</summary>
	/// <returns>
	/// 0 if every coefficient is canonical (less than q), 1 otherwise, as the reference
	/// poly_frombytes returns.
	/// </returns>
	private int Poly_frombytes(short[] r, byte[] a, int aPos) {
		int fail = 0;
		for (int i = 0, inOff = aPos, outOff = 0; i < halfN; i++, inOff += 3) {
			int t0 = ((a[inOff] & 0xFF) | ((a[inOff + 1] & 0xFF) << 8)) & 0xFFF;
			int t1 = ((a[inOff + 1] & 0xFF) >> 4 | ((a[inOff + 2] & 0xFF) << 4)) & 0xFFF;
			r[outOff++] = (short)t0;
			r[outOff++] = (short)t1;
			fail |= (Q - 1) - t0;
			fail |= (Q - 1) - t1;
		}
		return fail >>> 31;
	}

	/// <summary>
	/// Multiplication then addition of three polynomials in NTT domain.
	/// This merged function supports all three parameter sets:
	/// - N=768: 8-coefficient blocks, zeta offset 96
	/// - N=864: 6-coefficient blocks, zeta offset 144
	/// - N=1152: 8-coefficient blocks, zeta offset 144
	/// </summary>
	/// <param name="r">Output polynomial</param>
	/// <param name="a">First input polynomial</param>
	/// <param name="b">Second input polynomial</param>
	/// <param name="c">Third input polynomial to add</param>
	/// <remarks>All cases perform: r = a * b + c (in NTT domain)</remarks>
	private void Poly_basemul_add(short[] r, short[] a, short[] b, short[] c) {
		for (int i = 0, pos = 0, zetaOff = zetaOffset; i < n / doubleBlockSize; ++i, zetaOff++) {
			Basemul_add(r, pos, a, pos, b, pos, c, pos, zetas[zetaOff], blockSize);
			pos += blockSize;
			Basemul_add(r, pos, a, pos, b, pos, c, pos, (short)(-zetas[zetaOff]), blockSize);
			pos += blockSize;
		}
	}

	/// <summary>
	/// Multiplication then addition of polynomials in Zq[X]/(X^d - zeta),
	/// used for multiplication of elements in R_q in the NTT domain.
	/// </summary>
	/// <remarks>
	/// Supports:
	/// - 4-coefficient blocks (d=4) for N=768, 1152
	/// - 3-coefficient blocks (d=3) for N=864
	/// </remarks>
	private void Basemul_add(short[] r, int rPos, short[] a, int aPos, short[] b, int bPos, short[] c, int cPos, short zeta, int blockSize) {
		// Common multiplication core
		MultiplyCore(r, rPos, a, aPos, b, bPos, zeta, blockSize);
		// Addition and final scaling
		FinalizeWithAddition(r, rPos, c, cPos, blockSize);
	}

	/// <summary>Multiplication of polynomials in Zq[X]/(X^d - zeta)</summary>
	private void Basemul(short[] r, int rPos, short[] a, int aPos, short[] b, int bPos, short zeta) {
		// Common multiplication core
		MultiplyCore(r, rPos, a, aPos, b, bPos, zeta, blockSize);
		// Final scaling (multiplication only)
		FinalizeMultiplication(r, rPos, blockSize);
	}

	/// <summary>Core multiplication logic shared by both basemul and basemul_add</summary>
	private void MultiplyCore(short[] r, int rPos, short[] a, int aPos, short[] b, int bPos, short zeta, int blockSize) {
		// Extract common coefficients (a0, a1, a2, b0, b1, b2)
		short a0 = a[aPos];
		short a1 = a[aPos + 1];
		short a2 = a[aPos + 2];
		short b0 = b[bPos];
		short b1 = b[bPos + 1];
		short b2 = b[bPos + 2];
		short r0;
		short r1;
		int temp;
		if (blockSize == 4) {
			// 4-coefficient specific logic
			short a3 = a[aPos + 3];
			short b3 = b[bPos + 3];
			// High-degree terms (held in locals until the low-degree fold below)
			r0 = Montgomery_reduce((int)a1 * b3 + (int)a2 * b2 + (int)a3 * b1);
			r1 = Montgomery_reduce((int)a2 * b3 + (int)a3 * b2);
			temp = Montgomery_reduce((int)a3 * b3);
			// Apply zeta to middle terms
			temp = temp * zeta + (int)a0 * b2 + (int)a1 * b1 + (int)a2 * b0;
			r[rPos + 2] = Montgomery_reduce(temp);
			// Compute r3 term
			temp = (int)a0 * b3 + (int)a1 * b2 + (int)a2 * b1 + (int)a3 * b0;
			r[rPos + 3] = Montgomery_reduce(temp);
		}
		else {
			// 3-coefficient specific logic
			// High-degree terms (held in locals until the low-degree fold below)
			r0 = Montgomery_reduce((int)a2 * b1 + (int)a1 * b2);
			r1 = Montgomery_reduce((int)a2 * b2);
			// Compute r2 term
			temp = (int)a2 * b0 + (int)a1 * b1 + (int)a0 * b2;
			r[rPos + 2] = Montgomery_reduce(temp);
		}
		// Common low-degree terms (apply zeta to r0 and r1)
		r[rPos] = Montgomery_reduce((int)r0 * zeta + (int)a0 * b0);
		r[rPos + 1] = Montgomery_reduce((int)r1 * zeta + (int)a0 * b1 + (int)a1 * b0);
	}

	/// <summary>Final scaling for multiplication with addition (basemul_add)</summary>
	private void FinalizeWithAddition(short[] r, int rPos, short[] c, int cPos, int blockSize) {
		// Multiply the addend c[cPos] by R *reduced mod q* (the constant R = -147), exactly as the
		// reference does (NTRUPLUS_R). Using the unreduced literal 2^16 here is congruent mod q -- so
		// KAT output is unchanged -- but ~445x larger, so for a centred c[cPos] near +/-(q-1)/2 the
		// term c[cPos] * 2^16 pushes |temp| past montgomery_reduce's valid input range (+/- q * 2^15).
		// montgomery_reduce then returns a value outside (-Q, Q); poly_tobytes folds only a single +Q,
		// so a result below -Q is packed incorrectly, corrupting that ciphertext coefficient and making
		// roughly 0.2% of encapsulations fail to decapsulate. With R reduced, |temp| stays well inside
		// the valid range and the result is always a correct in-range representative.
		for (int i = 0; i < blockSize; i++) {
			int temp = c[cPos++] * R + (int)r[rPos] * RSQ;
			r[rPos++] = Montgomery_reduce(temp);
		}
	}

	/// <summary>Final scaling for multiplication only (basemul)</summary>
	private void FinalizeMultiplication(short[] r, int rPos, int blockSize) {
		for (int i = 0; i < blockSize; i++) {
			r[rPos] = Montgomery_reduce((int)r[rPos++] * RSQ);
		}
	}

	/// <summary>Deterministic KEM encapsulation.</summary>
	/// <returns>
	/// 0 on success, 1 if the public key is not a canonical encoding, in which case nothing
	/// is written to ct or ss.
	/// </returns>
	public virtual int Crypto_kem_enc_derand(byte[] ct, int ctPos, byte[] ss, int ssPos, byte[] pk, int pkPos, byte[] coins, int coinsPos) {
		byte[] msg = new byte[eighthN + SSBytes];
		byte[] buf1 = new byte[SSBytes + quarterN];
		byte[] buf2 = new byte[polyBytes];
		short[] c = new short[n];
		short[] h = new short[n];
		short[] r = new short[n];
		short[] m = new short[n];
		// Copy first n/8 bytes of coins to msg
		JavaSystem.Arraycopy(coins, coinsPos, msg, 0, eighthN);
		// Compute hash_f of pk and store in remaining part of msg
		Shake256(msg, eighthN, 32, hash_f_domain, pk, pkPos, polyBytes);
		// Compute hash_h of msg, result in buf1
		Shake256(buf1, 0, buf1.Length, hash_h_domain, msg, 0, msg.Length);
		// Generate r from second part of buf1
		Poly_cbd1(r, buf1, SSBytes);
		Poly_ntt(r);
		// Convert r to bytes and then hash_g
		Poly_tobytes(buf2, 0, r);
		Shake256(buf2, 0, quarterN, hash_g_domain, buf2, 0, polyBytes);
		// Generate m by encoding msg and buf2
		Poly_sotp_encode(m, msg, buf2);
		Poly_ntt(m);
		// Convert pk to polynomial h
		if (Poly_frombytes(h, pk, pkPos) != 0) {
			return 1;
		}
		// Compute c = h*r + m in NTT domain
		Poly_basemul_add(c, h, r, m);
		// Convert c to ciphertext
		Poly_tobytes(ct, ctPos, c);
		// Copy first ssBytes of buf1 to ss
		JavaSystem.Arraycopy(buf1, 0, ss, ssPos, SSBytes);
		return 0;
	}

	/// <summary>Updated SHAKE256 with offsets</summary>
	private void Shake256(byte[] output, int outOff, int outLen, byte domainSeperation, byte[] input, int inOff, int inLen) {
		// a SHAKE instance is mutable state, so it is built per call rather than shared -
		// an engine may be reached concurrently through a cached extractor
		ShakeDigest shakeDigest = new ShakeDigest(256);
		shakeDigest.Update(domainSeperation);
		shakeDigest.BlockUpdate(input, inOff, inLen);
		shakeDigest.OutputFinal(output, outOff, outLen);
	}

	/// <summary>
	/// Inverse number-theoretic transform (NTT) in R_q.
	/// Transforms the NTT representation back to the coefficient representation in R_q.
	/// </summary>
	/// <param name="r">Output vector (coefficient representation)</param>
	/// <remarks>
	/// Supports:
	/// - N=768: 4-coefficient blocks, step 4-64, 384-block processing
	/// - N=864: 3-coefficient blocks, step 3-24, multiplication by 3 in second loop
	/// - N=1152: 4-coefficient blocks, step 4-32, multiplication by 3 in second loop
	/// </remarks>
	private void Poly_invntt(short[] r) {
		short t1;
		short t2;
		short t3;
		short zeta1;
		short zeta2;
		short a1;
		short a2;
		int k;
		if (n == 768) {
			a1 = unchecked((short)(-811));
			a2 = unchecked((short)(-1622));
			k = 191;
		}
		else {
			a1 = unchecked((short)(-1693));
			a2 = unchecked((short)(71));
			k = 287;
		}
		int minStep = @params.GetMinStep();
		int baseStep = @params.GetBaseStep();
		for (; minStep <= baseStep; minStep <<= 1) {
			for (int start = 0; start < n; start += (minStep << 1)) {
				zeta1 = zetas[k--];
				for (int i = start, pos = start + minStep; i < start + minStep; i++, pos++) {
					t1 = r[pos];
					r[pos] = Fqmul(zeta1, (short)(t1 - r[i]));
					r[i] = Barrett_reduce((short)(r[i] + t1));
				}
			}
		}
		for (int step = baseStep << 1; step <= n / 6; step *= 3) {
			int twoStep = step << 1;
			for (int start = 0; start < n; start += 3 * step) {
				zeta2 = zetas[k--];
				zeta1 = zetas[k--];
				for (int i = start, pos1 = start + step, pos2 = start + twoStep; i < start + step; i++, pos1++, pos2++) {
					t1 = Fqmul(OMEGA, (short)(r[pos1] - r[i]));
					t2 = Fqmul(zeta1, (short)(r[pos2] - r[i] + t1));
					t3 = Fqmul(zeta2, (short)(r[pos2] - r[pos1] - t1));
					r[i] = Barrett_reduce((short)(r[i] + r[pos1] + r[pos2]));
					r[pos1] = t2;
					r[pos2] = t3;
				}
			}
		}
		for (int i = 0; i < halfN; i++) {
			t1 = (short)(r[i] + r[i + halfN]);
			t2 = Fqmul(unchecked((short)(-1665)), (short)(r[i] - r[i + halfN]));
			r[i] = Fqmul(a1, (short)(t1 - t2));
			r[i + halfN] = Fqmul(a2, t2);
		}
	}

	/// <summary>Compute modulus 3 operation to polynomial</summary>
	private void Poly_crepmod3(short[] r, short[] a) {
		for (int i = 0; i < n; i++) {
			r[i] = Crepmod3(a[i]);
		}
	}

	/// <summary>Compute modulus 3 operation</summary>
	private short Crepmod3(short a) {
		short t;
		short v = unchecked((short)(((1 << 15) + 1) / 3));
		// Reduce a to range [0, q-1]
		// Center around 0: subtract (q+1)/2
		a += (short)(((a >> 15) & Q) - QPlus1_Half);
		// If negative, add q back
		// Subtract (q-1)/2 to get centered around 0
		a += (short)(((a >> 15) & Q) - QMinus1_Half);
		// Barrett reduction for mod 3
		t = (short)((v * a + (1 << 14)) >> 15);
		t = unchecked((short)(t * (3)));
		return (short)(a - t);
	}

	/// <summary>Subtract two polynomials; no modular reduction is performed</summary>
	private void Poly_sub(short[] r, short[] a, short[] b) {
		for (int i = 0; i < n; ++i) {
			r[i] = (short)(a[i] - b[i]);
		}
	}

	/// <summary>Decode a message using SOTP_INV and a random</summary>
	private int Poly_sotp_decode(byte[] msg, short[] a, byte[] buf) {
		int r = 0;
		byte mask;
		for (int i = 0; i < eighthN; i++) {
			int t1 = buf[i] & 0xFF;
			// Convert to unsigned
			int t2 = buf[i + eighthN] & 0xFF;
			byte t3 = 0;
			for (int j = 0; j < 8; j++) {
				// the reference's t2 is a uint16_t: keep 16 bits, so a coefficient of -1 sets the high bits
				int t4 = ((t2 & 0x1) + a[8 * i + j]) & 0xFFFF;
				r |= t4;
				t4 = (t4 ^ t1) & 0x1;
				t3 ^= (byte)(t4 << j);
				t1 >>= 1;
				t2 >>= 1;
			}
			msg[i] = t3;
		}
		// the reference's fail is a uint32_t, so both shifts are unsigned: r becomes exactly 0 or 1
		r = r >>> 1;
		r = (-r) >>> 31;
		mask = (byte)(r - 1);
		for (int i = 0; i < eighthN; i++) {
			msg[i] &= mask;
		}
		return r;
	}

	/// <summary>Compares two byte arrays for equality in constant time</summary>
	private int Verify(byte[] a, byte[] b, int len) {
		int acc = 0;
		for (int i = 0; i < len; i++) {
			acc |= ((sbyte)a[i] ^ (sbyte)b[i]) & 0xFF;
		}
		// Return 0 if equal, 1 otherwise, without branching on the (secret-derived) comparison
		// result: the decapsulation fail flag feeds a constant-time select, so a branch here would
		// reintroduce a Fujisaki-Okamoto decryption-failure timing oracle. acc is in [0,255], so
		// -acc has its sign bit set iff acc != 0 (the 32-bit form of the C trick (-acc) >> 63).
		return (-acc) >>> 31;
	}

	/*
	 * Performs NTRU+ KEM decapsulation
	 */
	/// <summary>
	/// KEM decapsulation. NTRU+ rejects explicitly: on failure ss is set to zero and 1 is returned,
	/// and the caller must not use ss - every rejected ciphertext gives the same zero value.
	/// </summary>
	/// <returns>
	/// 0 on success, 1 if the ciphertext or secret key is not a canonical encoding or the
	/// ciphertext does not re-encrypt.
	/// </returns>
	public virtual int Crypto_kem_dec(byte[] ss, int ssPos, byte[] ct, int ctPos, byte[] sk, int skPos) {
		byte[] msg = new byte[eighthN + SSBytes];
		byte[] buf1 = new byte[polyBytes];
		byte[] buf2 = new byte[polyBytes];
		byte[] buf3 = new byte[polyBytes + SSBytes];
		int fail;
		short[] c = new short[n];
		short[] f = new short[n];
		short[] hinv = new short[n];
		short[] r1 = new short[n];
		short[] r2 = new short[n];
		short[] m1 = new short[n];
		short[] m2 = new short[n];
		// Load ciphertext and secret key components
		if ((Poly_frombytes(c, ct, ctPos) | Poly_frombytes(f, sk, skPos) | Poly_frombytes(hinv, sk, skPos + polyBytes)) != 0) {
			Arrays.Fill(ss, ssPos, ssPos + SSBytes, unchecked((byte)(0)));
			return 1;
		}
		// m1 = c * f
		Poly_basemul(m1, c, f);
		Poly_invntt(m1);
		// Convert from NTT domain
		Poly_crepmod3(m1, m1);
		// Reduce mod 3
		// m2 = NTT(m1)
		JavaSystem.Arraycopy(m1, 0, m2, 0, n);
		Poly_ntt(m2);
		// c = c - m2
		Poly_sub(c, c, m2);
		// r2 = c * hinv
		Poly_basemul(r2, c, hinv);
		// Convert r2 to bytes and hash
		Poly_tobytes(buf1, 0, r2);
		Shake256(buf2, 0, quarterN, hash_g_domain, buf1, 0, polyBytes);
		// Decode message
		fail = Poly_sotp_decode(msg, m1, buf2);
		// Append hash of pk from secret key
		JavaSystem.Arraycopy(sk, skPos + 2 * polyBytes, msg, eighthN, SSBytes);
		// Hash H
		Shake256(buf3, 0, buf3.Length, hash_h_domain, msg, 0, msg.Length);
		// Generate r1 from second part of buf3
		Poly_cbd1(r1, buf3, SSBytes);
		Poly_ntt(r1);
		Poly_tobytes(buf2, 0, r1);
		// Verify that buf1 (from r2) equals buf2 (from r1)
		fail |= Verify(buf1, buf2, polyBytes);
		// Copy shared secret, zeroing on failure, as the reference does (ss[i] = buf3[i] & ~(-fail))
		byte mask = (byte)(fail - 1);
		for (int i = 0; i < SSBytes; i++) {
			ss[ssPos + i] = (byte)((sbyte)buf3[i] & (sbyte)mask);
		}
		return fail;
	}
}

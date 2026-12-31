namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>GF(2^256) arithmetic for FAEST v2.0.</summary>
/// <remarks>
/// <para>
/// Reduction polynomial: x^256 + x^10 + x^5 + x^2 + 1 (modulus low-word 0x425).
/// Elements are stored as four 64-bit limbs little-endian.
/// </para><para>
/// faest-ref source of truth: <c>fields.c</c> (bf256_*).</para>
/// </remarks>
internal sealed partial class Bf256 {
	/// <summary>Reduction-polynomial low word. faest-ref: fields.c:21.</summary>
	internal const long MODULUS = (1L << 10) | (1L << 5) | (1L << 2) | 1L;

	internal const int LIMBS = 4;

	internal const int BYTES = 32;

	/// <summary>Precomputed alpha^1..alpha^7 for GF(2^8) embedded in GF(2^256). faest-ref: bf256_alpha.</summary>
	internal static readonly long[][] ALPHA = new long[][] { new long[] { unchecked((long)0x969788420bdefee7UL), unchecked((long)0xbed68d38a0474e67UL), unchecked((long)0xdf229845f8f1e16aUL), 0x04c9a8cf20c95833L }, new long[] { unchecked((long)0xa95af52ad52289c1UL), 0x2ba5c48d2c42072fL, unchecked((long)0xd14a0d376c00b0eaUL), 0x064e4d699c5b4af1L }, new long[] { 0x55dab3833f809d1dL, 0x1771831e533b0f57L, unchecked((long)0xfb96573fad3fac10UL), 0x6195e3db7011f68dL }, new long[] { unchecked((long)0xde010519b01bcdd5UL), 0x752758911a30e3f6L, 0x2a0778b6489ea03fL, 0x56c24fd64f768838L }, new long[] { unchecked((long)0x98c2f529e98a30b6UL), 0x1bc4dbd440f18482L, 0x2fbe09947d49a981L, 0x22270b6d71574ffcL }, new long[] { unchecked((long)0x9e75afb9de44670bUL), unchecked((long)0xaced66c666f1afbcUL), unchecked((long)0xf001253ff2991f7eUL), unchecked((long)0xc03d372fd1fa29f3UL) }, new long[] { unchecked((long)0xba43b698b332e88bUL), 0x5237c4d625b86f0dL, 0x2f652b2af4e81545L, 0x133eea09d26b7bb8L } };

	private Bf256() {
	}

	internal static void GetAlpha(long[] dst, int dOff, int idx) {
		dst[dOff] = ALPHA[idx][0];
		dst[dOff + 1] = ALPHA[idx][1];
		dst[dOff + 2] = ALPHA[idx][2];
		dst[dOff + 3] = ALPHA[idx][3];
	}

	internal static void FromBit(long[] dst, int dOff, int bit) {
		dst[dOff] = bit & 1L;
		dst[dOff + 1] = 0L;
		dst[dOff + 2] = 0L;
		dst[dOff + 3] = 0L;
	}

	internal static void MulBit(long[] dst, int dOff, long[] a, int aOff, int bit) {
		long mask = -((long)bit & 1L);
		dst[dOff] = a[aOff] & mask;
		dst[dOff + 1] = a[aOff + 1] & mask;
		dst[dOff + 2] = a[aOff + 2] & mask;
		dst[dOff + 3] = a[aOff + 3] & mask;
	}

	internal static void SqBit(long[] @out, int outOff, long[] @in, int inOff) {
		long i00 = @in[inOff];
		long i01 = @in[inOff + 1];
		long i02 = @in[inOff + 2];
		long i03 = @in[inOff + 3];
		long i10 = @in[inOff + 4];
		long i11 = @in[inOff + 5];
		long i12 = @in[inOff + 6];
		long i13 = @in[inOff + 7];
		long i20 = @in[inOff + 8];
		long i21 = @in[inOff + 9];
		long i22 = @in[inOff + 10];
		long i23 = @in[inOff + 11];
		long i30 = @in[inOff + 12];
		long i31 = @in[inOff + 13];
		long i32 = @in[inOff + 14];
		long i33 = @in[inOff + 15];
		long i40 = @in[inOff + 16];
		long i41 = @in[inOff + 17];
		long i42 = @in[inOff + 18];
		long i43 = @in[inOff + 19];
		long i50 = @in[inOff + 20];
		long i51 = @in[inOff + 21];
		long i52 = @in[inOff + 22];
		long i53 = @in[inOff + 23];
		long i60 = @in[inOff + 24];
		long i61 = @in[inOff + 25];
		long i62 = @in[inOff + 26];
		long i63 = @in[inOff + 27];
		long i70 = @in[inOff + 28];
		long i71 = @in[inOff + 29];
		long i72 = @in[inOff + 30];
		long i73 = @in[inOff + 31];
		// out[0] = in[0]^in[4]^in[6]
		@out[outOff] = i00 ^ i40 ^ i60;
		@out[outOff + 1] = i01 ^ i41 ^ i61;
		@out[outOff + 2] = i02 ^ i42 ^ i62;
		@out[outOff + 3] = i03 ^ i43 ^ i63;
		// out[1] = in[4]^in[6]^in[7]
		@out[outOff + 4] = i40 ^ i60 ^ i70;
		@out[outOff + 5] = i41 ^ i61 ^ i71;
		@out[outOff + 6] = i42 ^ i62 ^ i72;
		@out[outOff + 7] = i43 ^ i63 ^ i73;
		// out[2] = in[1]^in[5]
		@out[outOff + 8] = i10 ^ i50;
		@out[outOff + 9] = i11 ^ i51;
		@out[outOff + 10] = i12 ^ i52;
		@out[outOff + 11] = i13 ^ i53;
		// out[3] = in[4]^in[5]^in[6]^in[7]
		@out[outOff + 12] = i40 ^ i50 ^ i60 ^ i70;
		@out[outOff + 13] = i41 ^ i51 ^ i61 ^ i71;
		@out[outOff + 14] = i42 ^ i52 ^ i62 ^ i72;
		@out[outOff + 15] = i43 ^ i53 ^ i63 ^ i73;
		// out[4] = in[2]^in[4]^in[7]
		@out[outOff + 16] = i20 ^ i40 ^ i70;
		@out[outOff + 17] = i21 ^ i41 ^ i71;
		@out[outOff + 18] = i22 ^ i42 ^ i72;
		@out[outOff + 19] = i23 ^ i43 ^ i73;
		// out[5] = in[5]^in[6]
		@out[outOff + 20] = i50 ^ i60;
		@out[outOff + 21] = i51 ^ i61;
		@out[outOff + 22] = i52 ^ i62;
		@out[outOff + 23] = i53 ^ i63;
		// out[6] = in[3]^in[5]
		@out[outOff + 24] = i30 ^ i50;
		@out[outOff + 25] = i31 ^ i51;
		@out[outOff + 26] = i32 ^ i52;
		@out[outOff + 27] = i33 ^ i53;
		// out[7] = in[6]^in[7]
		@out[outOff + 28] = i60 ^ i70;
		@out[outOff + 29] = i61 ^ i71;
		@out[outOff + 30] = i62 ^ i72;
		@out[outOff + 31] = i63 ^ i73;
	}

	internal static void ByteCombine(long[] dst, int dOff, long[] x, int xOff) {
		long l0 = x[xOff];
		long l1 = x[xOff + 1];
		long l2 = x[xOff + 2];
		long l3 = x[xOff + 3];
		long[] tmp = new long[LIMBS];
		for (int i = 1; i < 8; i++) {
			Mul(tmp, 0, x, xOff + i * LIMBS, ALPHA[i - 1], 0);
			l0 ^= tmp[0];
			l1 ^= tmp[1];
			l2 ^= tmp[2];
			l3 ^= tmp[3];
		}
		dst[dOff] = l0;
		dst[dOff + 1] = l1;
		dst[dOff + 2] = l2;
		dst[dOff + 3] = l3;
	}

	internal static void ByteCombineBits(long[] dst, int dOff, byte[] bits, int bitsOff) {
		long l0 = (bits[bitsOff] & 1L);
		long l1 = 0L;
		long l2 = 0L;
		long l3 = 0L;
		for (int i = 1; i < 8; i++) {
			long mask = -((long)(sbyte)bits[bitsOff + i] & 1L);
			l0 ^= ALPHA[i - 1][0] & mask;
			l1 ^= ALPHA[i - 1][1] & mask;
			l2 ^= ALPHA[i - 1][2] & mask;
			l3 ^= ALPHA[i - 1][3] & mask;
		}
		dst[dOff] = l0;
		dst[dOff + 1] = l1;
		dst[dOff + 2] = l2;
		dst[dOff + 3] = l3;
	}

	internal static void ByteCombineSq(long[] dst, int dOff, long[] x, int xOff) {
		long[] sq = new long[8 * LIMBS];
		SqBit(sq, 0, x, xOff);
		ByteCombine(dst, dOff, sq, 0);
	}

	internal static void ByteCombineBitsSq(long[] dst, int dOff, byte[] bits, int bitsOff) {
		byte[] y = new byte[8];
		JavaSystem.Arraycopy(bits, bitsOff, y, 0, 8);
		Bf8.Bits_sq(y);
		ByteCombineBits(dst, dOff, y, 0);
	}

	internal static void Zero(long[] dst, int off) {
		dst[off] = 0L;
		dst[off + 1] = 0L;
		dst[off + 2] = 0L;
		dst[off + 3] = 0L;
	}

	internal static void One(long[] dst, int off) {
		dst[off] = 1L;
		dst[off + 1] = 0L;
		dst[off + 2] = 0L;
		dst[off + 3] = 0L;
	}

	internal static bool Equals(long[] a, int aOff, long[] b, int bOff) {
		return a[aOff] == b[bOff] && a[aOff + 1] == b[bOff + 1] && a[aOff + 2] == b[bOff + 2] && a[aOff + 3] == b[bOff + 3];
	}

	internal static void Add(long[] dst, int dOff, long[] a, int aOff, long[] b, int bOff) {
		long l0 = a[aOff] ^ b[bOff];
		long l1 = a[aOff + 1] ^ b[bOff + 1];
		long l2 = a[aOff + 2] ^ b[bOff + 2];
		long l3 = a[aOff + 3] ^ b[bOff + 3];
		dst[dOff] = l0;
		dst[dOff + 1] = l1;
		dst[dOff + 2] = l2;
		dst[dOff + 3] = l3;
	}

	internal static void AddInPlace(long[] acc, int accOff, long[] x, int xOff) {
		acc[accOff] ^= x[xOff];
		acc[accOff + 1] ^= x[xOff + 1];
		acc[accOff + 2] ^= x[xOff + 2];
		acc[accOff + 3] ^= x[xOff + 3];
	}

	/// <summary>
	/// <c>dst := a * x</c> — multiplication by the field generator. faest-ref:
	///  <c>bf256_dbl</c>, fields.c:653.
	/// </summary>
	internal static void Dbl(long[] dst, int dOff, long[] a, int aOff) {
		long a0 = a[aOff];
		long a1 = a[aOff + 1];
		long a2 = a[aOff + 2];
		long a3 = a[aOff + 3];
		long mask = -((a3 >>> 63) & 1L);
		dst[dOff] = (a0 << 1) ^ (mask & MODULUS);
		dst[dOff + 1] = (a1 << 1) | (a0 >>> 63);
		dst[dOff + 2] = (a2 << 1) | (a1 >>> 63);
		dst[dOff + 3] = (a3 << 1) | (a2 >>> 63);
	}

	/// <summary><c>sumPoly(xs)</c> per faest-ref <c>bf256_sum_poly</c>.</summary>
	internal static void SumPoly(long[] dst, int dOff, long[] xs, int xsOff) {
		long[] ret = new long[LIMBS];
		JavaSystem.Arraycopy(xs, xsOff + (256 - 1) * LIMBS, ret, 0, LIMBS);
		for (int i = 1; i < 256; i++) {
			Dbl(ret, 0, ret, 0);
			int o = xsOff + (256 - 1 - i) * LIMBS;
			ret[0] ^= xs[o];
			ret[1] ^= xs[o + 1];
			ret[2] ^= xs[o + 2];
			ret[3] ^= xs[o + 3];
		}
		dst[dOff] = ret[0];
		dst[dOff + 1] = ret[1];
		dst[dOff + 2] = ret[2];
		dst[dOff + 3] = ret[3];
	}

	/// <summary>
	/// <c>dst := a * b</c> in GF(2^256). Bit-serial shift-and-reduce. faest-ref:
	/// <c>bf256_mul</c>, fields.c:609.
	/// </summary>
	internal static void Mul(long[] dst, int dOff, long[] a, int aOff, long[] b, int bOff) {
		long a0 = a[aOff];
		long a1 = a[aOff + 1];
		long a2 = a[aOff + 2];
		long a3 = a[aOff + 3];
		long b0 = b[bOff];
		long b1 = b[bOff + 1];
		long b2 = b[bOff + 2];
		long b3 = b[bOff + 3];
		long mask = -(b0 & 1L);
		long r0 = a0 & mask;
		long r1 = a1 & mask;
		long r2 = a2 & mask;
		long r3 = a3 & mask;
		for (int idx = 1; idx != 256; ++idx) {
			long carry = a3 >>> 63;
			a3 = (a3 << 1) | (a2 >>> 63);
			a2 = (a2 << 1) | (a1 >>> 63);
			a1 = (a1 << 1) | (a0 >>> 63);
			a0 = (a0 << 1) ^ (-carry & MODULUS);
			long bit;
			if (idx < 64) {
				bit = b0 >>> idx;
			}
			else if (idx < 128) {
				bit = b1 >>> (idx - 64);
			}
			else if (idx < 192) {
				bit = b2 >>> (idx - 128);
			}
			else {
				bit = b3 >>> (idx - 192);
			}
			mask = -(bit & 1L);
			r0 ^= a0 & mask;
			r1 ^= a1 & mask;
			r2 ^= a2 & mask;
			r3 ^= a3 & mask;
		}
		dst[dOff] = r0;
		dst[dOff + 1] = r1;
		dst[dOff + 2] = r2;
		dst[dOff + 3] = r3;
	}

	/// <summary>
	/// <c>dst := a * b</c> for <c>b</c> in GF(2^64). 64-iteration variant of
	/// <c>mul</c>. faest-ref: <c>bf256_mul_64</c>, fields.c:628.
	/// </summary>
	internal static void Mul64(long[] dst, int dOff, long[] a, int aOff, long b) {
		long a0 = a[aOff];
		long a1 = a[aOff + 1];
		long a2 = a[aOff + 2];
		long a3 = a[aOff + 3];
		long mask = -(b & 1L);
		long r0 = a0 & mask;
		long r1 = a1 & mask;
		long r2 = a2 & mask;
		long r3 = a3 & mask;
		for (int idx = 1; idx != 64; ++idx) {
			long carry = a3 >>> 63;
			a3 = (a3 << 1) | (a2 >>> 63);
			a2 = (a2 << 1) | (a1 >>> 63);
			a1 = (a1 << 1) | (a0 >>> 63);
			a0 = (a0 << 1) ^ (-carry & MODULUS);
			mask = -((b >>> idx) & 1L);
			r0 ^= a0 & mask;
			r1 ^= a1 & mask;
			r2 ^= a2 & mask;
			r3 ^= a3 & mask;
		}
		dst[dOff] = r0;
		dst[dOff + 1] = r1;
		dst[dOff + 2] = r2;
		dst[dOff + 3] = r3;
	}

	internal static void Load(long[] dst, int off, byte[] src, int srcOff) {
		dst[off] = Pack.LittleEndianToLong(src, srcOff);
		dst[off + 1] = Pack.LittleEndianToLong(src, srcOff + 8);
		dst[off + 2] = Pack.LittleEndianToLong(src, srcOff + 16);
		dst[off + 3] = Pack.LittleEndianToLong(src, srcOff + 24);
	}

	internal static void Store(byte[] dst, int dstOff, long[] src, int off) {
		Pack.LongToLittleEndian(src[off], dst, dstOff);
		Pack.LongToLittleEndian(src[off + 1], dst, dstOff + 8);
		Pack.LongToLittleEndian(src[off + 2], dst, dstOff + 16);
		Pack.LongToLittleEndian(src[off + 3], dst, dstOff + 24);
	}
}

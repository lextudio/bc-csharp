namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>GF(2^192) arithmetic for FAEST v2.0.</summary>
/// <remarks>
/// <para>
/// Reduction polynomial: x^192 + x^7 + x^2 + x + 1 (modulus low-word 0x87, same
/// shape as GF(2^128) but the high-bit overflow lives at bit 192). Elements are
/// stored as three 64-bit limbs little-endian: <c>limbs[off]</c> is bits 0..63,
/// <c>limbs[off+2]</c> is bits 128..191.
/// </para><para>
/// faest-ref source of truth: <c>fields.c</c> (bf192_*).</para>
/// </remarks>
internal sealed partial class Bf192 {
	/// <summary>Reduction-polynomial low word. faest-ref: fields.c:19.</summary>
	internal const long MODULUS = (1L << 7) | (1L << 2) | (1L << 1) | 1L;

	internal const int LIMBS = 3;

	internal const int BYTES = 24;

	/// <summary>Precomputed alpha^1..alpha^7 for GF(2^8) embedded in GF(2^192). faest-ref: bf192_alpha.</summary>
	internal static readonly long[][] ALPHA = new long[][] { new long[] { unchecked((long)0xccc8a3d56f389763UL), unchecked((long)0xe665d76c966ebdeaUL), 0x310bc8140e6b3662L }, new long[] { unchecked((long)0xb233619e7cf450bbUL), 0x7bf61f19d5633f26L, unchecked((long)0xda933726d491db34UL) }, new long[] { unchecked((long)0x9c6d2c13f5398a0dUL), unchecked((long)0x8232e37706328d19UL), 0x0c3b0d703c754ef6L }, new long[] { unchecked((long)0xdd20747cbd2bf75dUL), 0x7a5542ab0058d22eL, 0x45ec519c94bc1251L }, new long[] { unchecked((long)0xd8d50ce28ace2bf8UL), 0x08168cb767debe84L, unchecked((long)0xd67d146a4ba67045UL) }, new long[] { unchecked((long)0x970f9c76eed5e1baUL), unchecked((long)0xf3eaf7ae5fd72048UL), 0x29a6bd5f696cea43L }, new long[] { unchecked((long)0xf5945dc265068571UL), 0x6019fd623906e9d3L, unchecked((long)0xc77c56540f87c4b0UL) } };

	private Bf192() {
	}

	/// <summary>Write <c>ALPHA[idx]</c> into <c>dst[dOff..dOff+LIMBS]</c>.</summary>
	internal static void GetAlpha(long[] dst, int dOff, int idx) {
		dst[dOff] = ALPHA[idx][0];
		dst[dOff + 1] = ALPHA[idx][1];
		dst[dOff + 2] = ALPHA[idx][2];
	}

	internal static void FromBit(long[] dst, int dOff, int bit) {
		dst[dOff] = bit & 1L;
		dst[dOff + 1] = 0L;
		dst[dOff + 2] = 0L;
	}

	internal static void MulBit(long[] dst, int dOff, long[] a, int aOff, int bit) {
		long mask = -((long)bit & 1L);
		dst[dOff] = a[aOff] & mask;
		dst[dOff + 1] = a[aOff + 1] & mask;
		dst[dOff + 2] = a[aOff + 2] & mask;
	}

	/// <summary>Bit-vector squaring of 8 GF(2^192) elements; same coefficient pattern as <c>BF8.bits_sq</c>.</summary>
	internal static void SqBit(long[] @out, int outOff, long[] @in, int inOff) {
		long i00 = @in[inOff];
		long i01 = @in[inOff + 1];
		long i02 = @in[inOff + 2];
		long i10 = @in[inOff + 3];
		long i11 = @in[inOff + 4];
		long i12 = @in[inOff + 5];
		long i20 = @in[inOff + 6];
		long i21 = @in[inOff + 7];
		long i22 = @in[inOff + 8];
		long i30 = @in[inOff + 9];
		long i31 = @in[inOff + 10];
		long i32 = @in[inOff + 11];
		long i40 = @in[inOff + 12];
		long i41 = @in[inOff + 13];
		long i42 = @in[inOff + 14];
		long i50 = @in[inOff + 15];
		long i51 = @in[inOff + 16];
		long i52 = @in[inOff + 17];
		long i60 = @in[inOff + 18];
		long i61 = @in[inOff + 19];
		long i62 = @in[inOff + 20];
		long i70 = @in[inOff + 21];
		long i71 = @in[inOff + 22];
		long i72 = @in[inOff + 23];
		// out[0] = in[0]^in[4]^in[6]
		@out[outOff] = i00 ^ i40 ^ i60;
		@out[outOff + 1] = i01 ^ i41 ^ i61;
		@out[outOff + 2] = i02 ^ i42 ^ i62;
		// out[1] = in[4]^in[6]^in[7]
		@out[outOff + 3] = i40 ^ i60 ^ i70;
		@out[outOff + 4] = i41 ^ i61 ^ i71;
		@out[outOff + 5] = i42 ^ i62 ^ i72;
		// out[2] = in[1]^in[5]
		@out[outOff + 6] = i10 ^ i50;
		@out[outOff + 7] = i11 ^ i51;
		@out[outOff + 8] = i12 ^ i52;
		// out[3] = in[4]^in[5]^in[6]^in[7]
		@out[outOff + 9] = i40 ^ i50 ^ i60 ^ i70;
		@out[outOff + 10] = i41 ^ i51 ^ i61 ^ i71;
		@out[outOff + 11] = i42 ^ i52 ^ i62 ^ i72;
		// out[4] = in[2]^in[4]^in[7]
		@out[outOff + 12] = i20 ^ i40 ^ i70;
		@out[outOff + 13] = i21 ^ i41 ^ i71;
		@out[outOff + 14] = i22 ^ i42 ^ i72;
		// out[5] = in[5]^in[6]
		@out[outOff + 15] = i50 ^ i60;
		@out[outOff + 16] = i51 ^ i61;
		@out[outOff + 17] = i52 ^ i62;
		// out[6] = in[3]^in[5]
		@out[outOff + 18] = i30 ^ i50;
		@out[outOff + 19] = i31 ^ i51;
		@out[outOff + 20] = i32 ^ i52;
		// out[7] = in[6]^in[7]
		@out[outOff + 21] = i60 ^ i70;
		@out[outOff + 22] = i61 ^ i71;
		@out[outOff + 23] = i62 ^ i72;
	}

	internal static void ByteCombine(long[] dst, int dOff, long[] x, int xOff) {
		long l0 = x[xOff];
		long l1 = x[xOff + 1];
		long l2 = x[xOff + 2];
		long[] tmp = new long[LIMBS];
		for (int i = 1; i < 8; i++) {
			Mul(tmp, 0, x, xOff + i * LIMBS, ALPHA[i - 1], 0);
			l0 ^= tmp[0];
			l1 ^= tmp[1];
			l2 ^= tmp[2];
		}
		dst[dOff] = l0;
		dst[dOff + 1] = l1;
		dst[dOff + 2] = l2;
	}

	internal static void ByteCombineBits(long[] dst, int dOff, byte[] bits, int bitsOff) {
		long l0 = (bits[bitsOff] & 1L);
		long l1 = 0L;
		long l2 = 0L;
		for (int i = 1; i < 8; i++) {
			long mask = -((long)(sbyte)bits[bitsOff + i] & 1L);
			l0 ^= ALPHA[i - 1][0] & mask;
			l1 ^= ALPHA[i - 1][1] & mask;
			l2 ^= ALPHA[i - 1][2] & mask;
		}
		dst[dOff] = l0;
		dst[dOff + 1] = l1;
		dst[dOff + 2] = l2;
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
	}

	internal static void One(long[] dst, int off) {
		dst[off] = 1L;
		dst[off + 1] = 0L;
		dst[off + 2] = 0L;
	}

	internal static bool Equals(long[] a, int aOff, long[] b, int bOff) {
		return a[aOff] == b[bOff] && a[aOff + 1] == b[bOff + 1] && a[aOff + 2] == b[bOff + 2];
	}

	internal static void Add(long[] dst, int dOff, long[] a, int aOff, long[] b, int bOff) {
		long l0 = a[aOff] ^ b[bOff];
		long l1 = a[aOff + 1] ^ b[bOff + 1];
		long l2 = a[aOff + 2] ^ b[bOff + 2];
		dst[dOff] = l0;
		dst[dOff + 1] = l1;
		dst[dOff + 2] = l2;
	}

	internal static void AddInPlace(long[] acc, int accOff, long[] x, int xOff) {
		acc[accOff] ^= x[xOff];
		acc[accOff + 1] ^= x[xOff + 1];
		acc[accOff + 2] ^= x[xOff + 2];
	}

	/// <summary>
	/// <c>dst := a * x</c> — multiplication by the field generator. faest-ref:
	///  <c>bf192_dbl</c>, fields.c:455.
	/// </summary>
	internal static void Dbl(long[] dst, int dOff, long[] a, int aOff) {
		long a0 = a[aOff];
		long a1 = a[aOff + 1];
		long a2 = a[aOff + 2];
		long mask = -((a2 >>> 63) & 1L);
		dst[dOff] = (a0 << 1) ^ (mask & MODULUS);
		dst[dOff + 1] = (a1 << 1) | (a0 >>> 63);
		dst[dOff + 2] = (a2 << 1) | (a1 >>> 63);
	}

	/// <summary><c>sumPoly(xs)</c> per faest-ref <c>bf192_sum_poly</c>, fields.c:464.</summary>
	internal static void SumPoly(long[] dst, int dOff, long[] xs, int xsOff) {
		long[] ret = new long[LIMBS];
		JavaSystem.Arraycopy(xs, xsOff + (192 - 1) * LIMBS, ret, 0, LIMBS);
		for (int i = 1; i < 192; i++) {
			Dbl(ret, 0, ret, 0);
			int o = xsOff + (192 - 1 - i) * LIMBS;
			ret[0] ^= xs[o];
			ret[1] ^= xs[o + 1];
			ret[2] ^= xs[o + 2];
		}
		dst[dOff] = ret[0];
		dst[dOff + 1] = ret[1];
		dst[dOff + 2] = ret[2];
	}

	/// <summary>
	/// <c>dst := a * b</c> in GF(2^192). Bit-serial shift-and-reduce. faest-ref:
	/// <c>bf192_mul</c>, fields.c:425.
	/// </summary>
	internal static void Mul(long[] dst, int dOff, long[] a, int aOff, long[] b, int bOff) {
		long a0 = a[aOff];
		long a1 = a[aOff + 1];
		long a2 = a[aOff + 2];
		long b0 = b[bOff];
		long b1 = b[bOff + 1];
		long b2 = b[bOff + 2];
		long mask = -(b0 & 1L);
		long r0 = a0 & mask;
		long r1 = a1 & mask;
		long r2 = a2 & mask;
		for (int idx = 1; idx != 192; ++idx) {
			long carry = a2 >>> 63;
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
			else {
				bit = b2 >>> (idx - 128);
			}
			mask = -(bit & 1L);
			r0 ^= a0 & mask;
			r1 ^= a1 & mask;
			r2 ^= a2 & mask;
		}
		dst[dOff] = r0;
		dst[dOff + 1] = r1;
		dst[dOff + 2] = r2;
	}

	/// <summary>
	/// <c>dst := a * b</c> for <c>b</c> in GF(2^64). 64-iteration variant of
	/// <c>mul</c>. faest-ref: <c>bf192_mul_64</c>, fields.c:437.
	/// </summary>
	internal static void Mul64(long[] dst, int dOff, long[] a, int aOff, long b) {
		long a0 = a[aOff];
		long a1 = a[aOff + 1];
		long a2 = a[aOff + 2];
		long mask = -(b & 1L);
		long r0 = a0 & mask;
		long r1 = a1 & mask;
		long r2 = a2 & mask;
		for (int idx = 1; idx != 64; ++idx) {
			long carry = a2 >>> 63;
			a2 = (a2 << 1) | (a1 >>> 63);
			a1 = (a1 << 1) | (a0 >>> 63);
			a0 = (a0 << 1) ^ (-carry & MODULUS);
			mask = -((b >>> idx) & 1L);
			r0 ^= a0 & mask;
			r1 ^= a1 & mask;
			r2 ^= a2 & mask;
		}
		dst[dOff] = r0;
		dst[dOff + 1] = r1;
		dst[dOff + 2] = r2;
	}

	internal static void Load(long[] dst, int off, byte[] src, int srcOff) {
		dst[off] = Pack.LittleEndianToLong(src, srcOff);
		dst[off + 1] = Pack.LittleEndianToLong(src, srcOff + 8);
		dst[off + 2] = Pack.LittleEndianToLong(src, srcOff + 16);
	}

	internal static void Store(byte[] dst, int dstOff, long[] src, int off) {
		Pack.LongToLittleEndian(src[off], dst, dstOff);
		Pack.LongToLittleEndian(src[off + 1], dst, dstOff + 8);
		Pack.LongToLittleEndian(src[off + 2], dst, dstOff + 16);
	}
}

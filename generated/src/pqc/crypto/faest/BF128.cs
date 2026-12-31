namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>GF(2^128) arithmetic for FAEST v2.0.</summary>
/// <remarks>
/// <para>
/// Reduction polynomial: x^128 + x^7 + x^2 + x + 1 (modulus low-word 0x87).
/// </para><para>
/// Elements are stored as a pair of unsigned 64-bit limbs in little-endian
/// order: <c>limbs[off]</c> is the low 64 bits, <c>limbs[off + 1]</c> is the
/// high 64 bits. All operations take output / input arrays + offsets so callers
/// can pack many elements into a single <c>long[]</c> without per-element
/// allocation — matching how <c>faest-ref/fields.c</c> packs the
/// <c>bf128_t</c> arrays used by the VOLE-AES inner loops.
/// </para><para>
/// faest-ref source of truth: <c>fields.c</c> (bf128_*).</para>
/// </remarks>
internal sealed partial class Bf128 {
	/// <summary>Reduction-polynomial low word. faest-ref: fields.c:17.</summary>
	internal const long MODULUS = (1L << 7) | (1L << 2) | (1L << 1) | 1L;

	/// <summary>Number of 64-bit limbs per element.</summary>
	internal const int LIMBS = 2;

	/// <summary>Byte width of a packed element.</summary>
	internal const int BYTES = 16;

	/// <summary>
	/// Precomputed <c>alpha^i</c> for <c>i</c> in 1..7, where alpha is the
	/// generator of the GF(2^8) subfield embedded in GF(2^128). Used by the
	/// byte-combine helpers. Values copied verbatim from faest-ref fields.c
	/// <c>bf128_alpha</c>.
	/// </summary>
	internal static readonly long[][] ALPHA = new long[][] { new long[] { unchecked((long)0xa13fe8ac5560ce0dUL), 0x053d8555a9979a1cL }, new long[] { unchecked((long)0xec7759ca3488aee1UL), 0x4cf4b7439cbfbb84L }, new long[] { unchecked((long)0xbfcf02ae363946a8UL), 0x35ad604f7d51d2c6L }, new long[] { 0x6b8330483c2e9849L, 0x0dcb364640a222feL }, new long[] { 0x252b49277b1b82b4L, 0x549810e11a88dea5L }, new long[] { unchecked((long)0xc72bf2ef2521ff22UL), unchecked((long)0xd681a5686c0c1f75UL) }, new long[] { 0x7a7a8e94e136f9bcL, 0x0950311a4fb78fe0L } };

	private Bf128() {
	}

	/// <summary>
	/// Write <c>ALPHA[idx]</c> into <c>dst[dOff..dOff+LIMBS]</c>. faest-ref: <c>bf128_get_alpha</c>.
	/// </summary>
	internal static void GetAlpha(long[] dst, int dOff, int idx) {
		dst[dOff] = ALPHA[idx][0];
		dst[dOff + 1] = ALPHA[idx][1];
	}

	/// <summary><c>dst := bit &amp; 1</c>. faest-ref: <c>bf128_from_bit</c>.</summary>
	internal static void FromBit(long[] dst, int dOff, int bit) {
		dst[dOff] = bit & 1L;
		dst[dOff + 1] = 0L;
	}

	/// <summary><c>dst := a &amp; -(bit &amp; 1)</c>. faest-ref: <c>bf128_mul_bit</c>.</summary>
	internal static void MulBit(long[] dst, int dOff, long[] a, int aOff, int bit) {
		long mask = -((long)bit & 1L);
		dst[dOff] = a[aOff] & mask;
		dst[dOff + 1] = a[aOff + 1] & mask;
	}

	/// <summary>
	/// Bit-vector squaring: 8 GF(2^128) elements squared simultaneously via
	/// the GF(2^8) bit-recurrence. Same coefficient pattern as
	/// <c>BF8.bits_sq</c>. faest-ref: <c>bf128_sq_bit</c>, fields.c:157.
	/// </summary>
	internal static void SqBit(long[] @out, int outOff, long[] @in, int inOff) {
		// Capture the eight input elements first; in/out may alias.
		long i0lo = @in[inOff];
		long i0hi = @in[inOff + 1];
		long i1lo = @in[inOff + 2];
		long i1hi = @in[inOff + 3];
		long i2lo = @in[inOff + 4];
		long i2hi = @in[inOff + 5];
		long i3lo = @in[inOff + 6];
		long i3hi = @in[inOff + 7];
		long i4lo = @in[inOff + 8];
		long i4hi = @in[inOff + 9];
		long i5lo = @in[inOff + 10];
		long i5hi = @in[inOff + 11];
		long i6lo = @in[inOff + 12];
		long i6hi = @in[inOff + 13];
		long i7lo = @in[inOff + 14];
		long i7hi = @in[inOff + 15];
		@out[outOff] = i0lo ^ i4lo ^ i6lo;
		@out[outOff + 1] = i0hi ^ i4hi ^ i6hi;
		@out[outOff + 2] = i4lo ^ i6lo ^ i7lo;
		@out[outOff + 3] = i4hi ^ i6hi ^ i7hi;
		@out[outOff + 4] = i1lo ^ i5lo;
		@out[outOff + 5] = i1hi ^ i5hi;
		@out[outOff + 6] = i4lo ^ i5lo ^ i6lo ^ i7lo;
		@out[outOff + 7] = i4hi ^ i5hi ^ i6hi ^ i7hi;
		@out[outOff + 8] = i2lo ^ i4lo ^ i7lo;
		@out[outOff + 9] = i2hi ^ i4hi ^ i7hi;
		@out[outOff + 10] = i5lo ^ i6lo;
		@out[outOff + 11] = i5hi ^ i6hi;
		@out[outOff + 12] = i3lo ^ i5lo;
		@out[outOff + 13] = i3hi ^ i5hi;
		@out[outOff + 14] = i6lo ^ i7lo;
		@out[outOff + 15] = i6hi ^ i7hi;
	}

	/// <summary>
	/// <c>dst := x[0] + sum_{i=1..7} x[i] * alpha^i</c>. Folds 8 GF(2^128)
	/// elements into one via the alpha basis. faest-ref: <c>bf128_byte_combine</c>,
	/// fields.c:149.
	/// </summary>
	internal static void ByteCombine(long[] dst, int dOff, long[] x, int xOff) {
		long lo = x[xOff];
		long hi = x[xOff + 1];
		long[] tmp = new long[LIMBS];
		for (int i = 1; i < 8; i++) {
			Mul(tmp, 0, x, xOff + i * LIMBS, ALPHA[i - 1], 0);
			lo ^= tmp[0];
			hi ^= tmp[1];
		}
		dst[dOff] = lo;
		dst[dOff + 1] = hi;
	}

	/// <summary>
	/// <c>dst := from_bit(bits[0]) + sum_{i=1..7} mul_bit(alpha^i, bits[i])</c>.
	/// <c>bits[i]</c> is a byte holding a single bit in the lsb. faest-ref:
	/// <c>bf128_byte_combine_bits</c>, fields.c:174.
	/// </summary>
	internal static void ByteCombineBits(long[] dst, int dOff, byte[] bits, int bitsOff) {
		long lo = (bits[bitsOff] & 1L);
		long hi = 0L;
		for (int i = 1; i < 8; i++) {
			long mask = -((long)(sbyte)bits[bitsOff + i] & 1L);
			lo ^= ALPHA[i - 1][0] & mask;
			hi ^= ALPHA[i - 1][1] & mask;
		}
		dst[dOff] = lo;
		dst[dOff + 1] = hi;
	}

	/// <summary>Convenience: <c>sqBit</c> followed by <c>byteCombine</c>.</summary>
	internal static void ByteCombineSq(long[] dst, int dOff, long[] x, int xOff) {
		long[] sq = new long[8 * LIMBS];
		SqBit(sq, 0, x, xOff);
		ByteCombine(dst, dOff, sq, 0);
	}

	/// <summary>Convenience: <c>BF8.bits_sq</c> followed by <c>byteCombineBits</c>.</summary>
	internal static void ByteCombineBitsSq(long[] dst, int dOff, byte[] bits, int bitsOff) {
		byte[] y = new byte[8];
		JavaSystem.Arraycopy(bits, bitsOff, y, 0, 8);
		Bf8.Bits_sq(y);
		ByteCombineBits(dst, dOff, y, 0);
	}

	/// <summary>Write the additive identity into <c>dst[off..off+LIMBS]</c>.</summary>
	internal static void Zero(long[] dst, int off) {
		dst[off] = 0L;
		dst[off + 1] = 0L;
	}

	/// <summary>Write the multiplicative identity into <c>dst[off..off+LIMBS]</c>.</summary>
	internal static void One(long[] dst, int off) {
		dst[off] = 1L;
		dst[off + 1] = 0L;
	}

	/// <summary><c>a == b</c> on limb tuples.</summary>
	internal static bool Equals(long[] a, int aOff, long[] b, int bOff) {
		return a[aOff] == b[bOff] && a[aOff + 1] == b[bOff + 1];
	}

	/// <summary><c>dst := a + b</c> (XOR). Safe with overlap. faest-ref: bf128_add macro.</summary>
	internal static void Add(long[] dst, int dOff, long[] a, int aOff, long[] b, int bOff) {
		long lo = a[aOff] ^ b[bOff];
		long hi = a[aOff + 1] ^ b[bOff + 1];
		dst[dOff] = lo;
		dst[dOff + 1] = hi;
	}

	/// <summary><c>acc ^= x</c>.</summary>
	internal static void AddInPlace(long[] acc, int accOff, long[] x, int xOff) {
		acc[accOff] ^= x[xOff];
		acc[accOff + 1] ^= x[xOff + 1];
	}

	/// <summary>
	/// <c>dst := a * x</c> — multiplication by the field generator. faest-ref:
	///  <c>bf128_dbl</c>, fields.c:276.
	/// </summary>
	internal static void Dbl(long[] dst, int dOff, long[] a, int aOff) {
		long aLo = a[aOff];
		long aHi = a[aOff + 1];
		long mask = -((aHi >>> 63) & 1L);
		dst[dOff] = (aLo << 1) ^ (mask & MODULUS);
		dst[dOff + 1] = (aHi << 1) | (aLo >>> 63);
	}

	/// <summary>
	/// <c>dst := sum_{i=0..127} xs[127-i] * alpha^i</c> — Horner evaluation at
	///  alpha (= the field generator x). faest-ref: <c>bf128_sum_poly</c>,
	///  fields.c:284.
	/// </summary>
	internal static void SumPoly(long[] dst, int dOff, long[] xs, int xsOff) {
		long[] ret = new long[LIMBS];
		JavaSystem.Arraycopy(xs, xsOff + (128 - 1) * LIMBS, ret, 0, LIMBS);
		for (int i = 1; i < 128; i++) {
			Dbl(ret, 0, ret, 0);
			ret[0] ^= xs[xsOff + (128 - 1 - i) * LIMBS];
			ret[1] ^= xs[xsOff + (128 - 1 - i) * LIMBS + 1];
		}
		dst[dOff] = ret[0];
		dst[dOff + 1] = ret[1];
	}

	/// <summary>
	/// <c>dst := a * b</c> in GF(2^128). Bit-serial shift-and-reduce: at each
	/// step shift <c>a</c> left by one bit, fold the high-bit overflow into
	/// <c>a[0]</c> via <c>MODULUS</c>, and XOR <c>a</c> into the result when
	/// the corresponding bit of <c>b</c> is set. faest-ref: <c>bf128_mul</c>,
	/// fields.c:246.
	/// </summary>
	internal static void Mul(long[] dst, int dOff, long[] a, int aOff, long[] b, int bOff) {
		long aLo = a[aOff];
		long aHi = a[aOff + 1];
		long bLo = b[bOff];
		long bHi = b[bOff + 1];
		// bit 0 of b
		long mask = -(bLo & 1L);
		long rLo = aLo & mask;
		long rHi = aHi & mask;
		for (int idx = 1; idx != 128; ++idx) {
			// shift a left by one, with reduction
			long carry = aHi >>> 63;
			aHi = (aHi << 1) | (aLo >>> 63);
			aLo = (aLo << 1) ^ (-carry & MODULUS);
			// bit idx of b
			long bit = idx < 64 ? (bLo >>> idx) : (bHi >>> (idx - 64));
			mask = -(bit & 1L);
			rLo ^= aLo & mask;
			rHi ^= aHi & mask;
		}
		dst[dOff] = rLo;
		dst[dOff + 1] = rHi;
	}

	/// <summary>
	/// <c>dst := a * b</c> where <c>b</c> is a 64-bit field element from GF(2^64)
	/// embedded into BF128. Same bit-serial reduction as <c>mul</c> but only 64
	/// iterations. faest-ref: <c>bf128_mul_64</c>, fields.c:258.
	/// </summary>
	internal static void Mul64(long[] dst, int dOff, long[] a, int aOff, long b) {
		long aLo = a[aOff];
		long aHi = a[aOff + 1];
		long mask = -(b & 1L);
		long rLo = aLo & mask;
		long rHi = aHi & mask;
		for (int idx = 1; idx != 64; ++idx) {
			long carry = aHi >>> 63;
			aHi = (aHi << 1) | (aLo >>> 63);
			aLo = (aLo << 1) ^ (-carry & MODULUS);
			mask = -((b >>> idx) & 1L);
			rLo ^= aLo & mask;
			rHi ^= aHi & mask;
		}
		dst[dOff] = rLo;
		dst[dOff + 1] = rHi;
	}

	/// <summary>
	/// Load element from <c>src[srcOff..srcOff+BYTES]</c> (little-endian) into
	/// <c>dst[off..off+LIMBS]</c>.
	/// </summary>
	internal static void Load(long[] dst, int off, byte[] src, int srcOff) {
		dst[off] = Pack.LittleEndianToLong(src, srcOff);
		dst[off + 1] = Pack.LittleEndianToLong(src, srcOff + 8);
	}

	/// <summary>
	/// Store element from <c>src[off..off+LIMBS]</c> into <c>dst[dstOff..dstOff+BYTES]</c>
	/// little-endian.
	/// </summary>
	internal static void Store(byte[] dst, int dstOff, long[] src, int off) {
		Pack.LongToLittleEndian(src[off], dst, dstOff);
		Pack.LongToLittleEndian(src[off + 1], dst, dstOff + 8);
	}
}

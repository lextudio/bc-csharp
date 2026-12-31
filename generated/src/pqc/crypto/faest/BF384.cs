namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>GF(2^384) arithmetic for FAEST v2.0 universal-hashing accumulators.</summary>
/// <remarks>
/// <para>
/// Reduction polynomial: x^384 + x^12 + x^3 + x^2 + 1 (modulus low-word 0x100D).
/// Elements are stored as six 64-bit limbs little-endian.
/// </para><para>
/// The only multiplication exposed is asymmetric: a BF384 element times
/// a BF128 element, returning a BF384 element. This mirrors <c>bf384_mul_128</c>
/// in <c>faest-ref/fields.c:727</c> — universal hashing never multiplies
/// two BF384 elements together.
/// </para><para>
/// faest-ref source of truth: <c>fields.c</c> (bf384_*).</para>
/// </remarks>
internal sealed partial class Bf384 {
	/// <summary>Reduction-polynomial low word. faest-ref: fields.c:23.</summary>
	internal const long MODULUS = (1L << 12) | (1L << 3) | (1L << 2) | 1L;

	internal const int LIMBS = 6;

	internal const int BYTES = 48;

	private Bf384() {
	}

	internal static void Zero(long[] dst, int off) {
		for (int i = 0; i < LIMBS; i++) {
			dst[off + i] = 0L;
		}
	}

	internal static void One(long[] dst, int off) {
		dst[off] = 1L;
		for (int i = 1; i < LIMBS; i++) {
			dst[off + i] = 0L;
		}
	}

	internal static bool Equals(long[] a, int aOff, long[] b, int bOff) {
		for (int i = 0; i < LIMBS; i++) {
			if (a[aOff + i] != b[bOff + i]) {
				return false;
			}
		}
		return true;
	}

	internal static void Add(long[] dst, int dOff, long[] a, int aOff, long[] b, int bOff) {
		for (int i = 0; i < LIMBS; i++) {
			dst[dOff + i] = a[aOff + i] ^ b[bOff + i];
		}
	}

	internal static void AddInPlace(long[] acc, int accOff, long[] x, int xOff) {
		for (int i = 0; i < LIMBS; i++) {
			acc[accOff + i] ^= x[xOff + i];
		}
	}

	/// <summary>
	/// <c>dst := a * b</c> where <c>a</c> lives in GF(2^384) and <c>b</c>
	/// lives in GF(2^128). The multiplication is bit-serial over the 128 bits
	/// of <c>b</c>; at each step <c>a</c> is shifted left by one with
	/// reduction against the BF384 modulus. faest-ref: <c>bf384_mul_128</c>,
	/// fields.c:727.
	/// </summary>
	internal static void Mul128(long[] dst, int dOff, long[] a, int aOff, long[] b, int bOff) {
		long a0 = a[aOff];
		long a1 = a[aOff + 1];
		long a2 = a[aOff + 2];
		long a3 = a[aOff + 3];
		long a4 = a[aOff + 4];
		long a5 = a[aOff + 5];
		long b0 = b[bOff];
		long b1 = b[bOff + 1];
		long mask = -(b0 & 1L);
		long r0 = a0 & mask;
		long r1 = a1 & mask;
		long r2 = a2 & mask;
		long r3 = a3 & mask;
		long r4 = a4 & mask;
		long r5 = a5 & mask;
		for (int idx = 1; idx != 128; ++idx) {
			long carry = a5 >>> 63;
			a5 = (a5 << 1) | (a4 >>> 63);
			a4 = (a4 << 1) | (a3 >>> 63);
			a3 = (a3 << 1) | (a2 >>> 63);
			a2 = (a2 << 1) | (a1 >>> 63);
			a1 = (a1 << 1) | (a0 >>> 63);
			a0 = (a0 << 1) ^ (-carry & MODULUS);
			long bit = idx < 64 ? (b0 >>> idx) : (b1 >>> (idx - 64));
			mask = -(bit & 1L);
			r0 ^= a0 & mask;
			r1 ^= a1 & mask;
			r2 ^= a2 & mask;
			r3 ^= a3 & mask;
			r4 ^= a4 & mask;
			r5 ^= a5 & mask;
		}
		dst[dOff] = r0;
		dst[dOff + 1] = r1;
		dst[dOff + 2] = r2;
		dst[dOff + 3] = r3;
		dst[dOff + 4] = r4;
		dst[dOff + 5] = r5;
	}

	internal static void Load(long[] dst, int off, byte[] src, int srcOff) {
		for (int i = 0; i < LIMBS; i++) {
			dst[off + i] = Pack.LittleEndianToLong(src, srcOff + i * 8);
		}
	}

	internal static void Store(byte[] dst, int dstOff, long[] src, int off) {
		for (int i = 0; i < LIMBS; i++) {
			Pack.LongToLittleEndian(src[off + i], dst, dstOff + i * 8);
		}
	}
}

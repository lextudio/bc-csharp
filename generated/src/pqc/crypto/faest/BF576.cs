namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>GF(2^576) arithmetic for FAEST v2.0 universal-hashing accumulators.</summary>
/// <remarks>
/// <para>
/// Reduction polynomial: x^576 + x^13 + x^4 + x^3 + 1 (modulus low-word 0x2019).
/// Elements are stored as nine 64-bit limbs little-endian.
/// </para><para>
/// Asymmetric multiplication: BF576 &amp;times; BF192 → BF576. Mirrors
/// <c>bf576_mul_192</c> in <c>faest-ref/fields.c:806</c>.
/// </para><para>
/// faest-ref source of truth: <c>fields.c</c> (bf576_*).</para>
/// </remarks>
internal sealed partial class Bf576 {
	/// <summary>Reduction-polynomial low word. faest-ref: fields.c:25.</summary>
	internal const long MODULUS = (1L << 13) | (1L << 4) | (1L << 3) | 1L;

	internal const int LIMBS = 9;

	internal const int BYTES = 72;

	private Bf576() {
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
	/// <c>dst := a * b</c> where <c>a</c> lives in GF(2^576) and <c>b</c>
	/// lives in GF(2^192). Bit-serial over the 192 bits of <c>b</c>; the lhs
	/// is shifted left by one bit per iteration with reduction against the
	/// BF576 modulus. faest-ref: <c>bf576_mul_192</c>, fields.c:806.
	/// </summary>
	internal static void Mul192(long[] dst, int dOff, long[] a, int aOff, long[] b, int bOff) {
		long a0 = a[aOff];
		long a1 = a[aOff + 1];
		long a2 = a[aOff + 2];
		long a3 = a[aOff + 3];
		long a4 = a[aOff + 4];
		long a5 = a[aOff + 5];
		long a6 = a[aOff + 6];
		long a7 = a[aOff + 7];
		long a8 = a[aOff + 8];
		long b0 = b[bOff];
		long b1 = b[bOff + 1];
		long b2 = b[bOff + 2];
		long mask = -(b0 & 1L);
		long r0 = a0 & mask;
		long r1 = a1 & mask;
		long r2 = a2 & mask;
		long r3 = a3 & mask;
		long r4 = a4 & mask;
		long r5 = a5 & mask;
		long r6 = a6 & mask;
		long r7 = a7 & mask;
		long r8 = a8 & mask;
		for (int idx = 1; idx != 192; ++idx) {
			long carry = a8 >>> 63;
			a8 = (a8 << 1) | (a7 >>> 63);
			a7 = (a7 << 1) | (a6 >>> 63);
			a6 = (a6 << 1) | (a5 >>> 63);
			a5 = (a5 << 1) | (a4 >>> 63);
			a4 = (a4 << 1) | (a3 >>> 63);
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
			else {
				bit = b2 >>> (idx - 128);
			}
			mask = -(bit & 1L);
			r0 ^= a0 & mask;
			r1 ^= a1 & mask;
			r2 ^= a2 & mask;
			r3 ^= a3 & mask;
			r4 ^= a4 & mask;
			r5 ^= a5 & mask;
			r6 ^= a6 & mask;
			r7 ^= a7 & mask;
			r8 ^= a8 & mask;
		}
		dst[dOff] = r0;
		dst[dOff + 1] = r1;
		dst[dOff + 2] = r2;
		dst[dOff + 3] = r3;
		dst[dOff + 4] = r4;
		dst[dOff + 5] = r5;
		dst[dOff + 6] = r6;
		dst[dOff + 7] = r7;
		dst[dOff + 8] = r8;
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

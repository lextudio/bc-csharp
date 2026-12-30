namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/*
 * GF(2^64) arithmetic for FAEST v2.0 universal hashing.
 * <p>
 * Reduction polynomial: x^64 + x^4 + x^3 + x + 1 (modulus low-word 0x1b).
 * Elements are bare {@code long} values (little-endian when serialized).
 * <p>
 * faest-ref source of truth: {@code fields.c} (bf64_*).
 */
internal sealed partial class Bf64 {
	/* Reduction-polynomial low word. faest-ref: fields.c:15. */
	internal const long MODULUS = (1L << 4) | (1L << 3) | (1L << 1) | 1L;

	internal const int BYTES = 8;

	private Bf64() {
	}

	/* {@code a * b} in GF(2^64). faest-ref: {@code bf64_mul}, fields.c:114. */
	internal static long Mul(long a, long b) {
		long result = -(b & 1L) & a;
		for (int idx = 1; idx != 64; ++idx) {
			long mask = -((a >>> 63) & 1L);
			a = (a << 1) ^ (mask & MODULUS);
			result ^= -((b >>> idx) & 1L) & a;
		}
		return result;
	}

	/* Load 8 little-endian bytes into a long. */
	internal static long Load(byte[] src, int srcOff) {
		return Pack.LittleEndianToLong(src, srcOff);
	}

	/* Store a long as 8 little-endian bytes. */
	internal static void Store(byte[] dst, int dstOff, long src) {
		Pack.LongToLittleEndian(src, dst, dstOff);
	}
}

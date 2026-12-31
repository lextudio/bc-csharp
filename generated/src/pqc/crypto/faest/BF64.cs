namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>GF(2^64) arithmetic for FAEST v2.0 universal hashing.</summary>
/// <remarks>
/// <para>
/// Reduction polynomial: x^64 + x^4 + x^3 + x + 1 (modulus low-word 0x1b).
/// Elements are bare <c>long</c> values (little-endian when serialized).
/// </para><para>
/// faest-ref source of truth: <c>fields.c</c> (bf64_*).</para>
/// </remarks>
internal sealed partial class Bf64 {
	/// <summary>Reduction-polynomial low word. faest-ref: fields.c:15.</summary>
	internal const long MODULUS = (1L << 4) | (1L << 3) | (1L << 1) | 1L;

	internal const int BYTES = 8;

	private Bf64() {
	}

	/// <summary><c>a * b</c> in GF(2^64). faest-ref: <c>bf64_mul</c>, fields.c:114.</summary>
	internal static long Mul(long a, long b) {
		long result = -(b & 1L) & a;
		for (int idx = 1; idx != 64; ++idx) {
			long mask = -((a >>> 63) & 1L);
			a = (a << 1) ^ (mask & MODULUS);
			result ^= -((b >>> idx) & 1L) & a;
		}
		return result;
	}

	/// <summary>Load 8 little-endian bytes into a long.</summary>
	internal static long Load(byte[] src, int srcOff) {
		return Pack.LittleEndianToLong(src, srcOff);
	}

	/// <summary>Store a long as 8 little-endian bytes.</summary>
	internal static void Store(byte[] dst, int dstOff, long src) {
		Pack.LongToLittleEndian(src, dst, dstOff);
	}
}

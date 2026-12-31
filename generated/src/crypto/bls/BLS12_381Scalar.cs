namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using Nat = Org.BouncyCastle.Math.Raw.Nat;

/// <summary>
/// Fixed-width handling of secret scalars for the BLS12-381 constant-time
/// multiplications: a scalar as eight 32-bit limbs, least significant first,
/// its reduction mod r, and its four GLS digits in base |x|, each by the same
/// instructions whatever its value.
/// </summary>
/// <remarks>
/// A scalar given as a <c>BigInteger</c> brings the variable-time
/// representation of that class with it; one given as bytes, as a private key
/// is held by <c>BLSPrivateKeyParameters</c>, is converted to limbs by the same
/// instructions whatever its value. Only the choice of path for a
/// <c>BigInteger</c> of more than 256 bits, which no private key is, looks at
/// the value beyond its conversion.
/// </remarks>
internal sealed partial class Bls12_381Scalar {
	internal const int SIZE = 8;

	private const long M = 0xFFFFFFFFL;

	/// <summary>r, the order of G1 and G2.</summary>
	private static readonly int[] R = ((int[])(object)Nat.FromBigInteger(256, Bls12_381G1.Order));

	private static readonly BigInteger MASK_256 = BigIntegers.One.ShiftLeft(256).Subtract(BigIntegers.One);

	/// <summary>|x| for the BLS parameter x = -0xd201000000010000.</summary>
	internal const long ABS_X = unchecked((long)0xd201000000010000UL);

	/// <summary>The low 256 bits of the non-negative k, as limbs.</summary>
	internal static int[] Low256(BigInteger k) {
		if (k.BitLength() > 256) {
			k = k.And(MASK_256);
		}
		return ((int[])(object)Nat.FromBigInteger(256, k));
	}

	/// <summary>The unsigned big-endian value of b, at most 32 bytes, as limbs.</summary>
	internal static int[] FromBytes(byte[] b) {
		if (b == null || b.Length > 32) {
			throw new System.ArgumentException("scalar must be at most 32 bytes");
		}
		int[] z = new int[SIZE];
		for (int i = 0; i < b.Length; ++i) {
			int j = b.Length - 1 - i;
			z[j >>> 2] |= (b[i] & 0xFF) << ((j & 3) << 3);
		}
		return z;
	}

	/// <summary>k, as 32 big-endian bytes.</summary>
	internal static byte[] ToBytes(int[] k) {
		byte[] b = new byte[32];
		for (int i = 0; i < 32; ++i) {
			int j = 31 - i;
			b[i] = (byte)(k[j >>> 2] >>> ((j & 3) << 3));
		}
		return b;
	}

	/// <summary>
	/// Whether k is a valid secret key, in [1, r - 1], the limbs examined
	/// without an early exit.
	/// </summary>
	internal static bool IsValidSecret(int[] k) {
		int d = 0;
		for (int i = 0; i < SIZE; ++i) {
			d |= k[i];
		}
		// lessThan gives -1 if k < r and 0 if not; d is nonzero if k is
		return (Nat.LessThan(SIZE, (uint[])(object)(k), (uint[])(object)(R)) & ((d | -d) >> 31)) != 0;
	}

	/// <summary>
	/// The secret key encoded as sk, the 32 big-endian bytes of
	/// draft-irtf-cfrg-bls-signature, as limbs.
	/// </summary>
	/// <remarks>Throws <c>IllegalArgumentException</c> if sk is not 32 bytes or not in [1, r - 1].</remarks>
	internal static int[] SecretFromBytes(byte[] sk) {
		if (sk == null || sk.Length != 32) {
			throw new System.ArgumentException("invalid secret key");
		}
		int[] k = FromBytes(sk);
		if (!IsValidSecret(k)) {
			Arrays.Fill(k, 0);
			throw new System.ArgumentException("invalid secret key");
		}
		return k;
	}

	/// <summary>
	/// The unsigned big-endian value of buf[off..off + len) mod r, as limbs,
	/// bit by bit from the top: the remainder, below r &lt; 2^255, is doubled
	/// and takes the next bit, staying below 2r &lt; 2^256, and r is subtracted
	/// from it under a mask.
	/// </summary>
	internal static int[] Reduce(byte[] buf, int off, int len) {
		int[] z = new int[SIZE];
		int[] t = new int[SIZE];
		for (int i = 0; i < len << 3; ++i) {
			int bit = ((sbyte)buf[off + (i >>> 3)] >>> (7 - (i & 7))) & 1;
			Nat.ShiftUpBit(SIZE, (uint[])(object)(z), unchecked((uint)(bit << 31)));
			int borrow = Nat.Sub(SIZE, (uint[])(object)(z), (uint[])(object)(R), (uint[])(object)(t));
			Nat.CMov(SIZE, borrow + 1, (uint[])(object)(t), 0, (uint[])(object)(z), 0);
		}
		Arrays.Fill(t, 0);
		return z;
	}

	/// <summary>k mod r for the non-negative k, as limbs.</summary>
	internal static int[] ModOrder(BigInteger k) {
		if (k.BitLength() > 256) {
			k = k.Mod(Bls12_381G1.Order);
		}
		return ModOrder(((int[])(object)Nat.FromBigInteger(256, k)));
	}

	/// <summary>
	/// k mod r for k given as limbs, below 2^256, which is below 3r: two
	/// subtractions of r, each kept or discarded under a mask. k is not changed.
	/// </summary>
	internal static int[] ModOrder(int[] k) {
		int[] z = Arrays.Clone(k);
		int[] t = new int[SIZE];
		for (int i = 0; i < 2; ++i) {
			// the borrow is 0 when z >= r, -1 when not: z - r is kept in the first case
			int borrow = Nat.Sub(SIZE, (uint[])(object)(z), (uint[])(object)(R), (uint[])(object)(t));
			Nat.CMov(SIZE, borrow + 1, (uint[])(object)(t), 0, (uint[])(object)(z), 0);
		}
		Arrays.Fill(t, 0);
		return z;
	}

	/// <summary>
	/// The four base-|x| digits of k, given as limbs below r, least significant
	/// first, each below |x|; as r &lt; |x|^4 the quotient left after three
	/// divisions is the fourth.
	/// </summary>
	/// <remarks>
	/// Each division by |x| is restoring binary long division over all 256 bits:
	/// the remainder, below |x| &lt; 2^64, takes the next bit of the dividend,
	/// and |x| is subtracted from it, the difference kept under a mask taken
	/// from the borrow of the subtraction and the bit shifted out of the top of
	/// the remainder, which together say whether the 65-bit value was at least
	/// |x|.
	/// </remarks>
	internal static long[] GlsDigits(int[] k) {
		long[] d = new long[4];
		int[] q = Arrays.Clone(k);
		int[] n = new int[SIZE];
		for (int j = 0; j < 3; ++j) {
			long rem = 0;
			for (int i = 255; i >= 0; --i) {
				long hi = rem >>> 63;
				rem = (rem << 1) | ((q[i >>> 5] >>> (i & 31)) & 1);
				long diff = rem - ABS_X;
				long borrow = ((~rem & ABS_X) | (~(rem ^ ABS_X) & diff)) >>> 63;
				long take = hi | (borrow ^ 1);
				long mask = -take;
				rem = (diff & mask) | (rem & ~mask);
				n[i >>> 5] |= (int)take << (i & 31);
			}
			d[j] = rem;
			int[] t = q;
			q = n;
			n = t;
			Arrays.Fill(n, 0);
		}
		d[3] = (q[0] & M) | ((long)q[1] << 32);
		Arrays.Fill(q, 0);
		return d;
	}

	private Bls12_381Scalar() {
	}
}

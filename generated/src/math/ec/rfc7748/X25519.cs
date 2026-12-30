namespace Org.BouncyCastle.Math.EC.Rfc7748;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * A low-level implementation of X25519 (RFC 7748).
 * <p>
 * <b>Algorithm map.</b>
 * <ul>
 *   <li>{@link #generatePrivateKey} &mdash; 32 random bytes followed by
 *       {@link #clampPrivateKey} (RFC 7748 sec. 5 clamping: clear bits
 *       254..255 then 0..2, set bit 254).</li>
 *   <li>{@link #generatePublicKey} / {@link #scalarMultBase} &mdash;
 *       computed as {@code k * B} on the birationally-equivalent
 *       {@code edwards25519} curve via
 *       {@link Ed25519#scalarMultBaseYZ(Friend, byte[], int, int[], int[])}
 *       (a signed multi-comb in extended Edwards coordinates), then
 *       converted to the curve25519 {@code u} coordinate using the RFC
 *       7748 sec. 4.1 birational map {@code u = (1 + Y) / (1 - Y)}
 *       where {@code Y = y / z}.</li>
 *   <li>{@link #scalarMult} (key agreement) &mdash; Montgomery ladder on
 *       XZ-only projective coordinates per RFC 7748 sec. 5, with
 *       per-bit constant-time {@code cswap}; the
 *       {@code A24 = (A + 2) / 4} curve constant is precomputed from
 *       {@code A = 486662}. The final three doublings correspond to the
 *       always-cleared low bits of the scalar; these clear the cofactor
 *       to ensure a non-twist result.</li>
 *   <li>{@link #calculateAgreement} &mdash; {@link #scalarMult} followed
 *       by the RFC 7748 sec. 6.1 all-zero rejection.</li>
 * </ul>
 * <p>
 * <b>Side-channel scope.</b> Secret-scalar operations are written to be
 * constant-time at the Java level: the Montgomery ladder in
 * {@link #scalarMult} performs identical field operations per bit with
 * branchless {@code cswap}; {@link #scalarMultBase} routes through the
 * Ed25519 signed-comb, which walks all precomputed entries with mask-based
 * {@code cmov} rather than a secret-indexed array load and applies
 * conditional negation by XOR-with-mask; the final modular inverse uses
 * constant-time {@code Mod.modOddInverse}. The all-zero rejection in
 * {@link #calculateAgreement} runs an OR-accumulator and only leaks the
 * RFC-mandated public rejection criterion. This is sufficient against a
 * remote network timing attacker but is not a substitute for a constant-time
 * native implementation against a co-located cache-line-resolution
 * adversary &mdash; JVM-level timing variance from JIT, GC and cache
 * eviction is not addressable in pure Java.
 */
public abstract partial class X25519 {
	public partial class Friend {
		internal static readonly X25519.Friend INSTANCE = new X25519.Friend();

		internal Friend() {
		}
	}

	public const int PointSize = 32;

	public const int ScalarSize = 32;

	internal partial class F : X25519Field {
	}

	private const int C_A = 486662;

	private const int C_A24 = (C_A + 2) / 4;

	//    private static final int[] SQRT_NEG_486664 = { 0x03457E06, 0x03812ABF, 0x01A82CC6, 0x028A5BE8, 0x018B43A7,
	//        0x03FC4F7E, 0x02C23700, 0x006BBD27, 0x03A30500, 0x001E4DDB };
	public static bool CalculateAgreement(byte[] k, int kOff, byte[] u, int uOff, byte[] r, int rOff) {
		ScalarMult(k, kOff, u, uOff, r, rOff);
		return !Arrays.AreAllZeroes(r, rOff, PointSize);
	}

	public static void ClampPrivateKey(byte[] k) {
		if (k == null) {
			throw new System.ArgumentNullException(null, "'k' cannot be null");
		}
		if (k.Length != ScalarSize) {
			throw new System.ArgumentException("k");
		}
		k[0] = unchecked((byte)(k[0] & (0xF8)));
		k[ScalarSize - 1] = unchecked((byte)(k[ScalarSize - 1] & (0x7F)));
		k[ScalarSize - 1] = unchecked((byte)(k[ScalarSize - 1] | (0x40)));
	}

	private static void DecodeScalar(byte[] k, int kOff, int[] n) {
		for (int i = 0; i < 8; ++i) {
			n[i] = X25519Field.Decode32(k, kOff + i * 4);
		}
		n[0] &= unchecked((int)0xFFFFFFF8);
		n[7] &= 0x7FFFFFFF;
		n[7] |= 0x40000000;
	}

	public static void GeneratePrivateKey(SecureRandom random, byte[] k) {
		if (random == null) {
			throw new System.ArgumentNullException(null, "'random' cannot be null");
		}
		if (k == null) {
			throw new System.ArgumentNullException(null, "'k' cannot be null");
		}
		if (k.Length != ScalarSize) {
			throw new System.ArgumentException("k");
		}
		random.NextBytes(k);
		ClampPrivateKey(k);
	}

	public static void GeneratePublicKey(byte[] k, int kOff, byte[] r, int rOff) {
		ScalarMultBase(k, kOff, r, rOff);
	}

	private static void PointDouble(int[] x, int[] z) {
		int[] a = X25519Field.Create();
		int[] b = X25519Field.Create();
		X25519Field.Apm(x, z, a, b);
		X25519Field.Sqr(a, a);
		X25519Field.Sqr(b, b);
		X25519Field.Mul(a, b, x);
		X25519Field.Sub(a, b, a);
		X25519Field.Mul(a, C_A24, z);
		X25519Field.Add(z, b, z);
		X25519Field.Mul(z, a, z);
	}

	public static void Precompute() {
		Ed25519.Precompute();
	}

	public static void ScalarMult(byte[] k, int kOff, byte[] u, int uOff, byte[] r, int rOff) {
		Arrays.ValidateSegment(k, kOff, ScalarSize);
		Arrays.ValidateSegment(u, uOff, PointSize);
		Arrays.ValidateSegment(r, rOff, PointSize);
		int[] n = new int[8];
		DecodeScalar(k, kOff, n);
		int[] x1 = X25519Field.Create();
		X25519Field.Decode255(u, uOff, x1, 0);
		int[] x2 = X25519Field.Create();
		X25519Field.Copy(x1, 0, x2, 0);
		int[] z2 = X25519Field.Create();
		z2[0] = 1;
		int[] x3 = X25519Field.Create();
		x3[0] = 1;
		int[] z3 = X25519Field.Create();
		int[] t1 = X25519Field.Create();
		int[] t2 = X25519Field.Create();
		//        assert n[7] >>> 30 == 1;
		int bit = 254;
		int swap = 1;
		do {
			X25519Field.Apm(x3, z3, t1, x3);
			X25519Field.Apm(x2, z2, z3, x2);
			X25519Field.Mul(t1, x2, t1);
			X25519Field.Mul(x3, z3, x3);
			X25519Field.Sqr(z3, z3);
			X25519Field.Sqr(x2, x2);
			X25519Field.Sub(z3, x2, t2);
			X25519Field.Mul(t2, C_A24, z2);
			X25519Field.Add(z2, x2, z2);
			X25519Field.Mul(z2, t2, z2);
			X25519Field.Mul(x2, z3, x2);
			X25519Field.Apm(t1, x3, x3, z3);
			X25519Field.Sqr(x3, x3);
			X25519Field.Sqr(z3, z3);
			X25519Field.Mul(z3, x1, z3);
			--bit;
			int word = bit >>> 5;
			int shift = bit & 0x1F;
			int kt = (n[word] >>> shift) & 1;
			swap ^= kt;
			X25519Field.CSwap(swap, x2, x3);
			X25519Field.CSwap(swap, z2, z3);
			swap = kt;
		} while (bit >= 3);
		//        assert swap == 0;
		for (int i = 0; i < 3; ++i) {
			PointDouble(x2, z2);
		}
		X25519Field.Inv(z2, z2);
		X25519Field.Mul(x2, z2, x2);
		X25519Field.Normalize(x2);
		X25519Field.Encode(x2, r, rOff);
	}

	public static void ScalarMultBase(byte[] k, int kOff, byte[] r, int rOff) {
		// Equivalent (but much slower)
		//        byte[] u = new byte[POINT_SIZE];
		//        u[0] = 9;
		//
		//        scalarMult(k, kOff, u, 0, r, rOff);
		Arrays.ValidateSegment(k, kOff, ScalarSize);
		Arrays.ValidateSegment(r, rOff, PointSize);
		int[] y = X25519Field.Create();
		int[] z = X25519Field.Create();
		Ed25519.ScalarMultBaseYZ(X25519.Friend.INSTANCE, k, kOff, y, z);
		// Birational map edwards25519 -> curve25519 (RFC 7748 sec. 4.1):
		//   u = (1 + Y) / (1 - Y),  where Y = y / z.
		// Computed projectively: y' := z + y, z' := z - y, then u = y' / z'.
		X25519Field.Apm(z, y, y, z);
		X25519Field.Inv(z, z);
		X25519Field.Mul(y, z, y);
		X25519Field.Normalize(y);
		X25519Field.Encode(y, r, rOff);
	}

	/*
	 * The Elligator 2 map to this curve, as specified in
	 * <a href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</a> (section 6.7.1, with Z == 2).
	 * <p>
	 * A field element is given as {@link #POINT_SIZE} bytes and decoded as a u-coordinate is: little-endian,
	 * ignoring the top bit and accepting values that are not fully reduced, so that every input is valid. Points are
	 * output as the u-coordinate only, with zero for the neutral element. The calculations are constant time.
	 * </p>
	 */
	public abstract partial class Elligator2 {
		/*
		 * Map two field elements to a point in the prime-order subgroup: the sum of their Elligator 2 maps,
		 * followed by multiplication by the cofactor.
		 *
		 * @param fes    the two field elements, one after the other (2 * {@link X25519#POINT_SIZE} bytes).
		 * @param fesOff the offset into {@code fes} at which the first one starts.
		 * @param r      the buffer to receive the result ({@link X25519#POINT_SIZE} bytes).
		 * @param rOff   the offset into {@code r} at which to start writing.
		 */
		public static void MapSumToSubgroup(byte[] fes, int fesOff, byte[] r, int rOff) {
			Arrays.ValidateSegment(fes, fesOff, PointSize * 2);
			Arrays.ValidateSegment(r, rOff, PointSize);
			int[] fe0 = X25519Field.Create();
			int[] fe1 = X25519Field.Create();
			X25519Field.Decode255(fes, fesOff, fe0, 0);
			X25519Field.Decode255(fes, fesOff + PointSize, fe1, 0);
			int[] u = X25519Field.Create();
			int[] z = X25519Field.Create();
			Ed25519.Elligator2.MapSumToSubgroupYZ(X25519.Friend.INSTANCE, fe0, fe1, u, z);
			ConvertToU(u, z);
			X25519Field.Encode(u, r, rOff);
		}

		/*
		 * Map a field element to a point in the prime-order subgroup: the Elligator 2 map followed by
		 * multiplication by the cofactor.
		 *
		 * @param fe    the field element ({@link X25519#POINT_SIZE} bytes).
		 * @param feOff the offset into {@code fe} at which it starts.
		 * @param r     the buffer to receive the result ({@link X25519#POINT_SIZE} bytes).
		 * @param rOff  the offset into {@code r} at which to start writing.
		 */
		public static void MapToSubgroup(byte[] fe, int feOff, byte[] r, int rOff) {
			Arrays.ValidateSegment(fe, feOff, PointSize);
			Arrays.ValidateSegment(r, rOff, PointSize);
			int[] fe0 = X25519Field.Create();
			X25519Field.Decode255(fe, feOff, fe0, 0);
			int[] u = X25519Field.Create();
			int[] z = X25519Field.Create();
			Ed25519.Elligator2.MapToSubgroupYZ(X25519.Friend.INSTANCE, fe0, u, z);
			ConvertToU(u, z);
			X25519Field.Encode(u, r, rOff);
		}

		internal static void ConvertToU(int[] u, int[] z) {
			/*
			 * The rational map between this curve and edwards25519 is a group isomorphism, and RFC 9380 defines the
			 * Elligator 2 map to edwards25519 as the map to this curve followed by that rational map. So we take the
			 * edwards25519 result (y / z, with y held in u on entry) and calculate u = (1 + y) / (1 - y)
			 * = (z + y) / (z - y), as for scalarMultBase. For the neutral element z - y is zero, as is its "inverse",
			 * giving u = 0.
			 */
			X25519Field.Apm(z, u, u, z);
			X25519Field.Inv(z, z);
			X25519Field.Mul(u, z, u);
			X25519Field.Normalize(u);
		}
	}
}

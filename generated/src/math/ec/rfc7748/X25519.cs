namespace Org.BouncyCastle.Math.EC.Rfc7748;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>A low-level implementation of X25519 (RFC 7748).</summary>
/// <remarks>
/// <para>
/// Algorithm map.
/// </para><list type="bullet">
///   <item><description><see cref="X25519.GeneratePrivateKey"/> — 32 random bytes followed by
///       <see cref="X25519.ClampPrivateKey"/> (RFC 7748 sec. 5 clamping: clear bits
///       254..255 then 0..2, set bit 254).</description></item>
///   <item><description><see cref="X25519.GeneratePublicKey"/> / <see cref="X25519.ScalarMultBase"/> —
///       computed as <c>k * B</c> on the birationally-equivalent
///       <c>edwards25519</c> curve via
///       <see cref="Ed25519.ScalarMultBaseYZ"/>
///       (a signed multi-comb in extended Edwards coordinates), then
///       converted to the curve25519 <c>u</c> coordinate using the RFC
///       7748 sec. 4.1 birational map <c>u = (1 + Y) / (1 - Y)</c>
///       where <c>Y = y / z</c>.</description></item>
///   <item><description><see cref="X25519.ScalarMult"/> (key agreement) — Montgomery ladder on
///       XZ-only projective coordinates per RFC 7748 sec. 5, with
///       per-bit constant-time <c>cswap</c>; the
///       <c>A24 = (A + 2) / 4</c> curve constant is precomputed from
///       <c>A = 486662</c>. The final three doublings correspond to the
///       always-cleared low bits of the scalar; these clear the cofactor
///       to ensure a non-twist result.</description></item>
///   <item><description><see cref="X25519.CalculateAgreement"/> — <see cref="X25519.ScalarMult"/> followed
///       by the RFC 7748 sec. 6.1 all-zero rejection.</description></item>
/// </list>
/// <para>
/// Side-channel scope. Secret-scalar operations are written to be
/// constant-time at the Java level: the Montgomery ladder in
/// <see cref="X25519.ScalarMult"/> performs identical field operations per bit with
/// branchless <c>cswap</c>; <see cref="X25519.ScalarMultBase"/> routes through the
/// Ed25519 signed-comb, which walks all precomputed entries with mask-based
/// <c>cmov</c> rather than a secret-indexed array load and applies
/// conditional negation by XOR-with-mask; the final modular inverse uses
/// constant-time <c>Mod.modOddInverse</c>. The all-zero rejection in
/// <see cref="X25519.CalculateAgreement"/> runs an OR-accumulator and only leaks the
/// RFC-mandated public rejection criterion. This is sufficient against a
/// remote network timing attacker but is not a substitute for a constant-time
/// native implementation against a co-located cache-line-resolution
/// adversary — JVM-level timing variance from JIT, GC and cache
/// eviction is not addressable in pure Java.</para>
/// </remarks>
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

	/// <summary>
	/// The Elligator 2 map to this curve, as specified in
	/// <see href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</see> (section 6.7.1, with Z == 2).
	/// </summary>
	/// <remarks>
	/// A field element is given as <see cref="X25519.PointSize"/> bytes and decoded as a u-coordinate is: little-endian,
	/// ignoring the top bit and accepting values that are not fully reduced, so that every input is valid. Points are
	/// output as the u-coordinate only, with zero for the neutral element. The calculations are constant time.
	/// </remarks>
	public abstract partial class Elligator2 {
		/// <summary>
		/// Map two field elements to a point in the prime-order subgroup: the sum of their Elligator 2 maps,
		/// followed by multiplication by the cofactor.
		/// </summary>
		/// <param name="fes">the two field elements, one after the other (2 * <see cref="X25519.PointSize"/> bytes).</param>
		/// <param name="fesOff">the offset into <c>fes</c> at which the first one starts.</param>
		/// <param name="r">the buffer to receive the result (<see cref="X25519.PointSize"/> bytes).</param>
		/// <param name="rOff">the offset into <c>r</c> at which to start writing.</param>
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

		/// <summary>
		/// Map a field element to a point in the prime-order subgroup: the Elligator 2 map followed by
		/// multiplication by the cofactor.
		/// </summary>
		/// <param name="fe">the field element (<see cref="X25519.PointSize"/> bytes).</param>
		/// <param name="feOff">the offset into <c>fe</c> at which it starts.</param>
		/// <param name="r">the buffer to receive the result (<see cref="X25519.PointSize"/> bytes).</param>
		/// <param name="rOff">the offset into <c>r</c> at which to start writing.</param>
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

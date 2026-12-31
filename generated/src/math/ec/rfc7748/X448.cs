namespace Org.BouncyCastle.Math.EC.Rfc7748;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Ed448 = Org.BouncyCastle.Math.EC.Rfc8032.Ed448;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>A low-level implementation of X448 (RFC 7748).</summary>
/// <remarks>
/// <para>
/// Algorithm map.
/// </para><list type="bullet">
///   <item><description><see cref="X448.GeneratePrivateKey"/> — 56 random bytes followed by
///       <see cref="X448.ClampPrivateKey"/> (RFC 7748 sec. 5 clamping: clear bits
///       0..1, set bit 447).</description></item>
///   <item><description><see cref="X448.GeneratePublicKey"/> / <see cref="X448.ScalarMultBase"/> —
///       computed as <c>k * B</c> on the 4-isogenous <c>edwards448</c> curve
///       via <see cref="Ed448.ScalarMultBaseXY"/>
///       (a signed multi-comb in projective Edwards coordinates), then
///       converted to the curve448 <c>u</c> coordinate using the RFC
///       7748 sec. 4.2 4-isogeny map <c>u = (y / x)^2</c>.</description></item>
///   <item><description><see cref="X448.ScalarMult"/> (key agreement) — Montgomery ladder on
///       XZ-only projective coordinates per RFC 7748 sec. 5, with
///       per-bit constant-time <c>cswap</c>; the
///       <c>A24 = (A + 2) / 4</c> curve constant is precomputed from
///       <c>A = 156326</c>. The final two doublings correspond to the
///       always-cleared low bits of the scalar; these clear the cofactor
///       to ensure a non-twist result.</description></item>
///   <item><description><see cref="X448.CalculateAgreement"/> — <see cref="X448.ScalarMult"/> followed
///       by the RFC 7748 sec. 6.2 all-zero rejection.</description></item>
/// </list>
/// <para>
/// Side-channel scope. Secret-scalar operations are written to be
/// constant-time at the Java level: the Montgomery ladder in
/// <see cref="X448.ScalarMult"/> performs identical field operations per bit with
/// branchless <c>cswap</c>; <see cref="X448.ScalarMultBase"/> routes through the
/// Ed448 signed-comb, which walks all precomputed entries with mask-based
/// <c>cmov</c> rather than a secret-indexed array load and applies
/// conditional negation by XOR-with-mask; the final modular inverse uses
/// constant-time <c>Mod.modOddInverse</c>. The all-zero rejection in
/// <see cref="X448.CalculateAgreement"/> runs an OR-accumulator and only leaks the
/// RFC-mandated public rejection criterion. This is sufficient against a
/// remote network timing attacker but is not a substitute for a constant-time
/// native implementation against a co-located cache-line-resolution
/// adversary — JVM-level timing variance from JIT, GC and cache
/// eviction is not addressable in pure Java.</para>
/// </remarks>
public abstract partial class X448 {
	public partial class Friend {
		internal static readonly X448.Friend INSTANCE = new X448.Friend();

		internal Friend() {
		}
	}

	public const int PointSize = 56;

	public const int ScalarSize = 56;

	internal partial class F : X448Field {
	}

	private const int C_A = 156326;

	private const int C_A24 = (C_A + 2) / 4;

	//    private static final int[] SQRT_156324 = { 0x0551B193, 0x07A21E17, 0x0E635AD3, 0x00812ABB, 0x025B3F99, 0x01605224,
	//        0x0AF8CB32, 0x0D2E7D68, 0x06BA50FD, 0x08E55693, 0x0CB08EB4, 0x02ABEBC1, 0x051BA0BB, 0x02F8812E, 0x0829B611,
	//        0x0BA4D3A0 };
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
		k[0] = unchecked((byte)(k[0] & (0xFC)));
		k[ScalarSize - 1] = unchecked((byte)(k[ScalarSize - 1] | (0x80)));
	}

	private static void DecodeScalar(byte[] k, int kOff, int[] n) {
		for (int i = 0; i < 14; ++i) {
			n[i] = X448Field.Decode32(k, kOff + i * 4);
		}
		n[0] &= unchecked((int)0xFFFFFFFC);
		n[13] |= unchecked((int)0x80000000);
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
		int[] a = ((int[])(object)X448Field.Create());
		int[] b = ((int[])(object)X448Field.Create());
		//        F.apm(x, z, a, b);
		X448Field.Add((uint[])(object)(x), (uint[])(object)(z), (uint[])(object)(a));
		X448Field.Sub((uint[])(object)(x), (uint[])(object)(z), (uint[])(object)(b));
		X448Field.Sqr((uint[])(object)(a), (uint[])(object)(a));
		X448Field.Sqr((uint[])(object)(b), (uint[])(object)(b));
		X448Field.Mul((uint[])(object)(a), (uint[])(object)(b), (uint[])(object)(x));
		X448Field.Sub((uint[])(object)(a), (uint[])(object)(b), (uint[])(object)(a));
		X448Field.Mul((uint[])(object)(a), unchecked((uint)(C_A24)), (uint[])(object)(z));
		X448Field.Add((uint[])(object)(z), (uint[])(object)(b), (uint[])(object)(z));
		X448Field.Mul((uint[])(object)(z), (uint[])(object)(a), (uint[])(object)(z));
	}

	public static void Precompute() {
		Ed448.Precompute();
	}

	public static void ScalarMult(byte[] k, int kOff, byte[] u, int uOff, byte[] r, int rOff) {
		Arrays.ValidateSegment(k, kOff, ScalarSize);
		Arrays.ValidateSegment(u, uOff, PointSize);
		Arrays.ValidateSegment(r, rOff, PointSize);
		int[] n = new int[14];
		DecodeScalar(k, kOff, n);
		int[] x1 = ((int[])(object)X448Field.Create());
		X448Field.Decode448(u, uOff, (uint[])(object)(x1), 0);
		int[] x2 = ((int[])(object)X448Field.Create());
		X448Field.Copy((uint[])(object)(x1), 0, (uint[])(object)(x2), 0);
		int[] z2 = ((int[])(object)X448Field.Create());
		z2[0] = 1;
		int[] x3 = ((int[])(object)X448Field.Create());
		x3[0] = 1;
		int[] z3 = ((int[])(object)X448Field.Create());
		int[] t1 = ((int[])(object)X448Field.Create());
		int[] t2 = ((int[])(object)X448Field.Create());
		//        assert n[13] >>> 31 == 1;
		int bit = 447;
		int swap = 1;
		do {
			//            F.apm(x3, z3, t1, x3);
			X448Field.Add((uint[])(object)(x3), (uint[])(object)(z3), (uint[])(object)(t1));
			X448Field.Sub((uint[])(object)(x3), (uint[])(object)(z3), (uint[])(object)(x3));
			//            F.apm(x2, z2, z3, x2);
			X448Field.Add((uint[])(object)(x2), (uint[])(object)(z2), (uint[])(object)(z3));
			X448Field.Sub((uint[])(object)(x2), (uint[])(object)(z2), (uint[])(object)(x2));
			X448Field.Mul((uint[])(object)(t1), (uint[])(object)(x2), (uint[])(object)(t1));
			X448Field.Mul((uint[])(object)(x3), (uint[])(object)(z3), (uint[])(object)(x3));
			X448Field.Sqr((uint[])(object)(z3), (uint[])(object)(z3));
			X448Field.Sqr((uint[])(object)(x2), (uint[])(object)(x2));
			X448Field.Sub((uint[])(object)(z3), (uint[])(object)(x2), (uint[])(object)(t2));
			X448Field.Mul((uint[])(object)(t2), unchecked((uint)(C_A24)), (uint[])(object)(z2));
			X448Field.Add((uint[])(object)(z2), (uint[])(object)(x2), (uint[])(object)(z2));
			X448Field.Mul((uint[])(object)(z2), (uint[])(object)(t2), (uint[])(object)(z2));
			X448Field.Mul((uint[])(object)(x2), (uint[])(object)(z3), (uint[])(object)(x2));
			//            F.apm(t1, x3, x3, z3);
			X448Field.Sub((uint[])(object)(t1), (uint[])(object)(x3), (uint[])(object)(z3));
			X448Field.Add((uint[])(object)(t1), (uint[])(object)(x3), (uint[])(object)(x3));
			X448Field.Sqr((uint[])(object)(x3), (uint[])(object)(x3));
			X448Field.Sqr((uint[])(object)(z3), (uint[])(object)(z3));
			X448Field.Mul((uint[])(object)(z3), (uint[])(object)(x1), (uint[])(object)(z3));
			--bit;
			int word = bit >>> 5;
			int shift = bit & 0x1F;
			int kt = (n[word] >>> shift) & 1;
			swap ^= kt;
			X448Field.CSwap(swap, (uint[])(object)(x2), (uint[])(object)(x3));
			X448Field.CSwap(swap, (uint[])(object)(z2), (uint[])(object)(z3));
			swap = kt;
		} while (bit >= 2);
		//        assert swap == 0;
		for (int i = 0; i < 2; ++i) {
			PointDouble(x2, z2);
		}
		X448Field.Inv((uint[])(object)(z2), (uint[])(object)(z2));
		X448Field.Mul((uint[])(object)(x2), (uint[])(object)(z2), (uint[])(object)(x2));
		X448Field.Normalize((uint[])(object)(x2));
		X448Field.Encode((uint[])(object)(x2), r, rOff);
	}

	public static void ScalarMultBase(byte[] k, int kOff, byte[] r, int rOff) {
		// Equivalent (but much slower)
		//        byte[] u = new byte[POINT_SIZE];
		//        u[0] = 5;
		//
		//        scalarMult(k, kOff, u, 0, r, rOff);
		Arrays.ValidateSegment(k, kOff, ScalarSize);
		Arrays.ValidateSegment(r, rOff, PointSize);
		int[] x = ((int[])(object)X448Field.Create());
		int[] y = ((int[])(object)X448Field.Create());
		Ed448.ScalarMultBaseXY(X448.Friend.INSTANCE, k, kOff, x, y);
		// 4-isogeny map edwards448 -> curve448 (RFC 7748 sec. 4.2): u = (y / x)^2.
		// The Ed448 comb returns the X, Y of a result in projective coordinates (with Z elided);
		// invert x and square the ratio.
		X448Field.Inv((uint[])(object)(x), (uint[])(object)(x));
		X448Field.Mul((uint[])(object)(x), (uint[])(object)(y), (uint[])(object)(x));
		X448Field.Sqr((uint[])(object)(x), (uint[])(object)(x));
		X448Field.Normalize((uint[])(object)(x));
		X448Field.Encode((uint[])(object)(x), r, rOff);
	}

	/// <summary>
	/// The Elligator 2 map to this curve, as specified in
	/// <see href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</see> (section 6.7.1, with Z == -1).
	/// </summary>
	/// <remarks>
	/// A field element is given as <see cref="X448.PointSize"/> bytes and decoded as a u-coordinate is: little-endian,
	/// accepting values that are not fully reduced, so that every input is valid. Points are output as the
	/// u-coordinate only, with zero for the neutral element. The calculations are constant time.
	/// </remarks>
	public abstract partial class Elligator2 {
		/// <summary>
		/// Map two field elements to a point in the prime-order subgroup: the sum of their Elligator 2 maps,
		/// followed by multiplication by the cofactor.
		/// </summary>
		/// <param name="fes">the two field elements, one after the other (2 * <see cref="X448.PointSize"/> bytes).</param>
		/// <param name="fesOff">the offset into <c>fes</c> at which the first one starts.</param>
		/// <param name="r">the buffer to receive the result (<see cref="X448.PointSize"/> bytes).</param>
		/// <param name="rOff">the offset into <c>r</c> at which to start writing.</param>
		public static void MapSumToSubgroup(byte[] fes, int fesOff, byte[] r, int rOff) {
			Arrays.ValidateSegment(fes, fesOff, PointSize * 2);
			Arrays.ValidateSegment(r, rOff, PointSize);
			int[] fe0 = ((int[])(object)X448Field.Create());
			int[] fe1 = ((int[])(object)X448Field.Create());
			X448Field.Decode448(fes, fesOff, (uint[])(object)(fe0), 0);
			X448Field.Decode448(fes, fesOff + PointSize, (uint[])(object)(fe1), 0);
			int[] u = ((int[])(object)X448Field.Create());
			int[] y = ((int[])(object)X448Field.Create());
			Ed448.Elligator2.MapSumToCurveXY(X448.Friend.INSTANCE, fe0, fe1, u, y);
			ConvertToU(u, y);
			X448Field.Encode((uint[])(object)(u), r, rOff);
		}

		/// <summary>
		/// Map a field element to a point in the prime-order subgroup: the Elligator 2 map followed by
		/// multiplication by the cofactor.
		/// </summary>
		/// <param name="fe">the field element (<see cref="X448.PointSize"/> bytes).</param>
		/// <param name="feOff">the offset into <c>fe</c> at which it starts.</param>
		/// <param name="r">the buffer to receive the result (<see cref="X448.PointSize"/> bytes).</param>
		/// <param name="rOff">the offset into <c>r</c> at which to start writing.</param>
		public static void MapToSubgroup(byte[] fe, int feOff, byte[] r, int rOff) {
			Arrays.ValidateSegment(fe, feOff, PointSize);
			Arrays.ValidateSegment(r, rOff, PointSize);
			int[] fe0 = ((int[])(object)X448Field.Create());
			X448Field.Decode448(fe, feOff, (uint[])(object)(fe0), 0);
			int[] u = ((int[])(object)X448Field.Create());
			int[] y = ((int[])(object)X448Field.Create());
			Ed448.Elligator2.MapToCurveXY(X448.Friend.INSTANCE, fe0, u, y);
			ConvertToU(u, y);
			X448Field.Encode((uint[])(object)(u), r, rOff);
		}

		internal static void ConvertToU(int[] u, int[] y) {
			/*
			 * RFC 9380 defines the Elligator 2 map to edwards448 as the map to this curve followed by a 4-isogeny
			 * (RFC 7748 4.2). The 4-isogeny in the other direction, (x, y) -> u = (y / x)^2 as for scalarMultBase, is
			 * its dual: applying one after the other multiplies by 4, i.e. by the cofactor. So we take the edwards448
			 * map (or sum of maps) BEFORE its multiplication by the cofactor (as projective x and y, with x held in u
			 * on entry), and the dual isogeny then gives the result in the prime-order subgroup of this curve. For
			 * the neutral element x is zero, as is its "inverse", giving u = 0.
			 */
			X448Field.Inv((uint[])(object)(u), (uint[])(object)(u));
			X448Field.Mul((uint[])(object)(u), (uint[])(object)(y), (uint[])(object)(u));
			X448Field.Sqr((uint[])(object)(u), (uint[])(object)(u));
			X448Field.Normalize((uint[])(object)(u));
		}
	}
}

namespace Org.BouncyCastle.Math.EC.Rfc8032;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IXof = Org.BouncyCastle.Crypto.IXof;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;
using X448 = Org.BouncyCastle.Math.EC.Rfc7748.X448;
using X448Field = Org.BouncyCastle.Math.EC.Rfc7748.X448Field;

/// <summary>
/// A low-level implementation of the Ed448 and Ed448ph instantiations of the Edwards-Curve Digital Signature
/// Algorithm specified in <see href="https://www.rfc-editor.org/rfc/rfc8032">RFC 8032</see>.
/// </summary>
/// <remarks>
/// <para>
/// The implementation uses the "signed mult-comb" algorithm (for scalar multiplication by a fixed point) from
/// <see href="https://ia.cr/2012/309">Mike Hamburg, "Fast and compact elliptic-curve cryptography"</see>. Standard
/// <see href="https://hyperelliptic.org/EFD/g1p/auto-edwards-projective.html">projective coordinates</see> are
/// used for most point arithmetic.
/// </para><para>
/// Algorithm map.
/// </para><list type="bullet">
///   <item><description>Key generation — <c>generatePrivateKey</c> returns a 57-byte seed;
///       <c>generatePublicKey</c> (via <c>scalarMultBaseEncoded</c>) computes
///       <c>A = s * B</c> where <c>s</c> is the SHAKE-256-expanded clamped secret scalar
///       (RFC 8032 sec. 5.2.5), using the constant-time signed multi-comb <c>scalarMultBase</c>.</description></item>
///   <item><description>Signing — <c>sign</c> computes <c>R = r * B</c> (signed multi-comb) where
///       <c>r = SHAKE-256(dom4(F, C) || prefix || M, 912 bits) mod L</c>, then
///       <c>S = (r + k * s) mod L</c> (RFC 8032 sec. 5.2.6). Reduction modulo <c>L</c> uses
///       <c>Scalar448.reduce912</c> (Barrett-style, straight-line). No variable-base scalar
///       multiplication is performed.</description></item>
///   <item><description>Verification — <c>verify</c> uses the basis reduction algorithm of
///       <see href="https://ia.cr/2020/454">Pornin</see> via <c>Scalar448.reduceBasisVar</c> then evaluates the
///       combined relation with Strauss-Shamir's trick in <c>scalarMultStraus225Var</c>. Both routines are
///       deliberately variable-time and operate only on public material (signature, message, public key).</description></item>
///   <item><description>Coordinates — the precomputed base-point comb table lives in
///       <see href="https://hyperelliptic.org/EFD/g1p/auto-edwards-projective.html">affine</see> form
///       (matching <c>PointAffine</c> in <c>pointLookup</c>); the signing-side accumulator is
///       projective (X : Y : Z). Verification uses projective coordinates throughout.</description></item>
/// </list>
/// <para>
/// Side-channel scope. The signing path (which operates on the secret seed, the derived secret
/// scalar, and the secret per-message nonce) is written to be constant-time at the Java level: the comb
/// <c>scalarMultBase</c> walks all precomputed entries via mask-based <c>cmov</c> rather than a
/// secret-indexed array load, conditional sign application uses XOR-with-mask <c>cnegate</c>, scalar
/// recoding via <c>toSignedDigits</c> uses mask-driven <c>caddTo</c>, and <c>Scalar448.reduce912</c>
/// is fully unrolled straight-line arithmetic. This is sufficient against a remote network timing attacker
/// but is not a substitute for a constant-time native implementation against a co-located
/// cache-line-resolution adversary — JVM-level timing variance from JIT, GC and cache eviction is not
/// addressable in pure Java. Verification routines (those suffixed <c>Var</c>) are deliberately
/// variable-time and operate only on public material.</para>
/// </remarks>
public abstract partial class Ed448 {
	// x^2 + y^2 == 1 - 39081 * x^2 * y^2
	public sealed partial class Variant {
		public const int Ed448 = 0;

		public const int Ed448ph = 1;
	}

	/// <summary>
	/// A public key held as a decoded point, which allows repeated verification without decoding the key again.
	/// </summary>
	/// <remarks>
	/// More generally this is an opaque point, which need not be a public key. The "Public" in the name contrasts it
	/// with the point representations that are internal to this class. It does not mean that the point is not secret,
	/// nor that operations taking one are variable time (as verification happens to be).
	/// </remarks>
	public sealed partial class PublicPoint {
		internal readonly int[] data;

		internal PublicPoint(int[] data) {
			this.data = data;
		}
	}

	internal partial class F : X448Field {
	}

	private const int COORD_INTS = 14;

	private const int POINT_BYTES = COORD_INTS * 4 + 1;

	private const int SCALAR_INTS = 14;

	private const int SCALAR_BYTES = SCALAR_INTS * 4 + 1;

	private const int XOF_SIZE = SCALAR_BYTES * 2;

	public static readonly int PrehashSize = 64;

	public static readonly int PublicKeySize = POINT_BYTES;

	public static readonly int SecretKeySize = 57;

	public static readonly int SignatureSize = POINT_BYTES + SCALAR_BYTES;

	// "SigEd448"
	private static readonly byte[] DOM4_PREFIX = new byte[] { 0x53, 0x69, 0x67, 0x45, 0x64, 0x34, 0x34, 0x38 };

	private static readonly int[] P = new int[] { unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFE), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF) };

	private static readonly int[] B_x = new int[] { 0x070CC05E, 0x026A82BC, 0x00938E26, 0x080E18B0, 0x0511433B, 0x0F72AB66, 0x0412AE1A, 0x0A3D3A46, 0x0A6DE324, 0x00F1767E, 0x04657047, 0x036DA9E1, 0x05A622BF, 0x0ED221D1, 0x066BED0D, 0x04F1970C };

	private static readonly int[] B_y = new int[] { 0x0230FA14, 0x008795BF, 0x07C8AD98, 0x0132C4ED, 0x09C4FDBD, 0x01CE67C3, 0x073AD3FF, 0x005A0C2D, 0x07789C1E, 0x0A398408, 0x0A73736C, 0x0C7624BE, 0x003756C9, 0x02488762, 0x016EB6BC, 0x0693F467 };

	// 2^225 * B
	private static readonly int[] B225_x = new int[] { 0x06909EE2, 0x01D7605C, 0x0995EC8A, 0x0FC4D970, 0x0CF2B361, 0x02D82E9D, 0x01225F55, 0x007F0EF6, 0x0AEE9C55, 0x0A240C13, 0x05627B54, 0x0D449D1E, 0x03A44575, 0x007164A7, 0x0BD4BD71, 0x061A15FD };

	private static readonly int[] B225_y = new int[] { 0x0D3A9FE4, 0x030696B9, 0x07E7E326, 0x068308C7, 0x0CE0B8C8, 0x03AC222B, 0x0304DB8E, 0x083EE319, 0x05E5DB0B, 0x0ECA503B, 0x0B1C6539, 0x078A8DCE, 0x02D256BC, 0x04A8B05E, 0x0BD9FD57, 0x0A1C3CB8 };

	private const int C_d = 39081;

	//    private static final int WNAF_WIDTH = 6;
	private const int WNAF_WIDTH_225 = 5;

	private const int WNAF_WIDTH_BASE = 7;

	// scalarMultBase supports varying blocks, teeth, spacing so long as their product is in range [449, 479]
	private const int PRECOMP_BLOCKS = 5;

	private const int PRECOMP_TEETH = 5;

	private const int PRECOMP_SPACING = 18;

	private const int PRECOMP_RANGE = PRECOMP_BLOCKS * PRECOMP_TEETH * PRECOMP_SPACING;

	// 448 < range < 480
	private const int PRECOMP_POINTS = 1 << (PRECOMP_TEETH - 1);

	private const int PRECOMP_MASK = PRECOMP_POINTS - 1;

	private static readonly object PRECOMP_LOCK = new object();

	private static Ed448.PointAffine[] PRECOMP_BASE_WNAF = null;

	private static Ed448.PointAffine[] PRECOMP_BASE225_WNAF = null;

	private static int[] PRECOMP_BASE_COMB = null;

	internal partial class PointAffine {
		internal int[] x = ((int[])(object)X448Field.Create());

		internal int[] y = ((int[])(object)X448Field.Create());
	}

	internal partial class PointProjective {
		internal int[] x = ((int[])(object)X448Field.Create());

		internal int[] y = ((int[])(object)X448Field.Create());

		internal int[] z = ((int[])(object)X448Field.Create());
	}

	// Temp space to avoid allocations in point formulae.
	internal partial class PointTemp {
		internal int[] r0 = ((int[])(object)X448Field.Create());

		internal int[] r1 = ((int[])(object)X448Field.Create());

		internal int[] r2 = ((int[])(object)X448Field.Create());

		internal int[] r3 = ((int[])(object)X448Field.Create());

		internal int[] r4 = ((int[])(object)X448Field.Create());

		internal int[] r5 = ((int[])(object)X448Field.Create());

		internal int[] r6 = ((int[])(object)X448Field.Create());

		internal int[] r7 = ((int[])(object)X448Field.Create());
	}

	private static byte[] CalculateS(byte[] r, byte[] k, byte[] s) {
		int[] t = new int[SCALAR_INTS * 2];
		Scalar448.Decode(r, t);
		int[] u = new int[SCALAR_INTS];
		Scalar448.Decode(k, u);
		int[] v = new int[SCALAR_INTS];
		Scalar448.Decode(s, v);
		Nat.MulAddTo(SCALAR_INTS, (uint[])(object)(u), (uint[])(object)(v), (uint[])(object)(t));
		byte[] result = new byte[XOF_SIZE];
		Codec.Encode32((uint[])(object)(t), 0, t.Length, result, 0);
		return Scalar448.Reduce912(result);
	}

	private static bool CheckContextVar(byte[] ctx) {
		return ctx != null && ctx.Length < 256;
	}

	private static int CheckPoint(Ed448.PointAffine p) {
		int[] t = ((int[])(object)X448Field.Create());
		int[] u = ((int[])(object)X448Field.Create());
		int[] v = ((int[])(object)X448Field.Create());
		X448Field.Sqr((uint[])(object)(p.x), (uint[])(object)(u));
		X448Field.Sqr((uint[])(object)(p.y), (uint[])(object)(v));
		X448Field.Mul((uint[])(object)(u), (uint[])(object)(v), (uint[])(object)(t));
		X448Field.Add((uint[])(object)(u), (uint[])(object)(v), (uint[])(object)(u));
		X448Field.Mul((uint[])(object)(t), unchecked((uint)(C_d)), (uint[])(object)(t));
		X448Field.SubOne((uint[])(object)(t));
		X448Field.Add((uint[])(object)(t), (uint[])(object)(u), (uint[])(object)(t));
		X448Field.Normalize((uint[])(object)(t));
		X448Field.Normalize((uint[])(object)(v));
		return X448Field.IsZero((uint[])(object)(t)) & ~X448Field.IsZero((uint[])(object)(v));
	}

	private static int CheckPoint(Ed448.PointProjective p) {
		int[] t = ((int[])(object)X448Field.Create());
		int[] u = ((int[])(object)X448Field.Create());
		int[] v = ((int[])(object)X448Field.Create());
		int[] w = ((int[])(object)X448Field.Create());
		X448Field.Sqr((uint[])(object)(p.x), (uint[])(object)(u));
		X448Field.Sqr((uint[])(object)(p.y), (uint[])(object)(v));
		X448Field.Sqr((uint[])(object)(p.z), (uint[])(object)(w));
		X448Field.Mul((uint[])(object)(u), (uint[])(object)(v), (uint[])(object)(t));
		X448Field.Add((uint[])(object)(u), (uint[])(object)(v), (uint[])(object)(u));
		X448Field.Mul((uint[])(object)(u), (uint[])(object)(w), (uint[])(object)(u));
		X448Field.Sqr((uint[])(object)(w), (uint[])(object)(w));
		X448Field.Mul((uint[])(object)(t), unchecked((uint)(C_d)), (uint[])(object)(t));
		X448Field.Sub((uint[])(object)(t), (uint[])(object)(w), (uint[])(object)(t));
		X448Field.Add((uint[])(object)(t), (uint[])(object)(u), (uint[])(object)(t));
		X448Field.Normalize((uint[])(object)(t));
		X448Field.Normalize((uint[])(object)(v));
		X448Field.Normalize((uint[])(object)(w));
		return X448Field.IsZero((uint[])(object)(t)) & ~X448Field.IsZero((uint[])(object)(v)) & ~X448Field.IsZero((uint[])(object)(w));
	}

	private static bool CheckPointFullVar(byte[] p) {
		if ((p[POINT_BYTES - 1] & 0x7F) != 0x00) {
			return false;
		}
		int y13 = unchecked((int)(Codec.Decode32(p, 52)));
		int t0 = y13;
		int t1 = y13 ^ P[13];
		for (int i = COORD_INTS - 2; i > 0; --i) {
			int yi = unchecked((int)(Codec.Decode32(p, i * 4)));
			// Reject non-canonical encodings (i.e. >= P)
			if (t1 == 0 && Integers.CompareUnsigned(yi, P[i]) > 0) {
				return false;
			}
			t0 |= yi;
			t1 |= yi ^ P[i];
		}
		int y0 = unchecked((int)(Codec.Decode32(p, 0)));
		// Reject 0 and 1
		if (t0 == 0 && Integers.CompareUnsigned(y0, 1) <= 0) {
			return false;
		}
		// Reject P - 1 and non-canonical encodings (i.e. >= P)
		if (t1 == 0 && Integers.CompareUnsigned(y0, P[0] - 1) >= 0) {
			return false;
		}
		return true;
	}

	private static bool CheckPointOrderVar(Ed448.PointAffine p) {
		Ed448.PointProjective r = new Ed448.PointProjective();
		ScalarMultOrderVar(p, r);
		return NormalizeToNeutralElementVar(r);
	}

	private static bool CheckPointVar(byte[] p) {
		if ((p[POINT_BYTES - 1] & 0x7F) != 0x00) {
			return false;
		}
		if (unchecked((int)(Codec.Decode32(p, 52))) != P[13]) {
			return true;
		}
		int[] t = new int[COORD_INTS];
		Codec.Decode32(p, 0, (uint[])(object)(t), 0, COORD_INTS);
		return !Nat.Gte(COORD_INTS, (uint[])(object)(t), (uint[])(object)(P));
	}

	private static byte[] Copy(byte[] buf, int off, int len) {
		byte[] result = new byte[len];
		JavaSystem.Arraycopy(buf, off, result, 0, len);
		return result;
	}

	public static IXof CreatePrehash() {
		return CreateXof();
	}

	private static IXof CreateXof() {
		return new ShakeDigest(256);
	}

	private static bool DecodePointVar(byte[] p, bool negate, Ed448.PointAffine r) {
		int x_0 = (p[POINT_BYTES - 1] & 0x80) >>> 7;
		X448Field.Decode448(p, (uint[])(object)(r.y));
		X448Field.Normalize((uint[])(object)(r.y));
		// Defensive for current usage, kept for clarity
		int[] u = ((int[])(object)X448Field.Create());
		int[] v = ((int[])(object)X448Field.Create());
		X448Field.Sqr((uint[])(object)(r.y), (uint[])(object)(u));
		X448Field.Mul((uint[])(object)(u), unchecked((uint)(C_d)), (uint[])(object)(v));
		X448Field.Negate((uint[])(object)(u), (uint[])(object)(u));
		X448Field.AddOne((uint[])(object)(u));
		X448Field.AddOne((uint[])(object)(v));
		if (!X448Field.SqrtRatioVar((uint[])(object)(u), (uint[])(object)(v), (uint[])(object)(r.x))) {
			return false;
		}
		X448Field.Normalize((uint[])(object)(r.x));
		if (x_0 == 1 && X448Field.IsZeroVar((uint[])(object)(r.x))) {
			return false;
		}
		if (negate ^ (x_0 != (r.x[0] & 1))) {
			X448Field.Negate((uint[])(object)(r.x), (uint[])(object)(r.x));
			X448Field.Normalize((uint[])(object)(r.x));
		}
		return true;
	}

	private static void Dom4(IXof d, byte phflag, byte[] ctx) {
		//        assert ctx != null;
		int n = DOM4_PREFIX.Length;
		byte[] t = new byte[n + 2 + ctx.Length];
		JavaSystem.Arraycopy(DOM4_PREFIX, 0, t, 0, n);
		t[n] = phflag;
		t[n + 1] = (byte)ctx.Length;
		JavaSystem.Arraycopy(ctx, 0, t, n + 2, ctx.Length);
		d.BlockUpdate(t, 0, t.Length);
	}

	private static void EncodePoint(Ed448.PointAffine p, byte[] r, int rOff) {
		X448Field.Encode((uint[])(object)(p.y), r, rOff);
		r[rOff + POINT_BYTES - 1] = (byte)((p.x[0] & 1) << 7);
	}

	public static void EncodePublicPoint(Ed448.PublicPoint publicPoint, byte[] pk, int pkOff) {
		if (publicPoint == null) {
			throw new System.ArgumentNullException(null, "'publicPoint' cannot be null");
		}
		Arrays.ValidateSegment(pk, pkOff, PublicKeySize);
		X448Field.Encode((uint[])(object)(publicPoint.data), X448Field.Size, pk, pkOff);
		pk[pkOff + POINT_BYTES - 1] = (byte)((publicPoint.data[0] & 1) << 7);
	}

	private static int EncodeResult(Ed448.PointProjective p, byte[] r, int rOff) {
		Ed448.PointAffine q = new Ed448.PointAffine();
		NormalizeToAffine(p, q);
		int result = CheckPoint(q);
		EncodePoint(q, r, rOff);
		return result;
	}

	private static void ExpandPrivateKey(IXof d, byte[] sk, int skOff, byte[] h, int hOff) {
		d.BlockUpdate(sk, skOff, SecretKeySize);
		d.OutputFinal(h, hOff, XOF_SIZE);
	}

	private static Ed448.PublicPoint ExportPoint(Ed448.PointAffine p) {
		int[] data = new int[X448Field.Size * 2];
		X448Field.Copy((uint[])(object)(p.x), 0, (uint[])(object)(data), 0);
		X448Field.Copy((uint[])(object)(p.y), 0, (uint[])(object)(data), X448Field.Size);
		return new Ed448.PublicPoint(data);
	}

	public static void GeneratePrivateKey(SecureRandom random, byte[] k) {
		if (random == null) {
			throw new System.ArgumentNullException(null, "'random' cannot be null");
		}
		if (k == null) {
			throw new System.ArgumentNullException(null, "'k' cannot be null");
		}
		if (k.Length != SecretKeySize) {
			throw new System.ArgumentException("k");
		}
		random.NextBytes(k);
	}

	public static void GeneratePublicKey(byte[] sk, int skOff, byte[] pk, int pkOff) {
		Arrays.ValidateSegment(sk, skOff, SecretKeySize);
		Arrays.ValidateSegment(pk, pkOff, PublicKeySize);
		byte[] h = new byte[XOF_SIZE];
		ExpandPrivateKey(CreateXof(), sk, skOff, h, 0);
		byte[] s = new byte[SCALAR_BYTES];
		PruneScalar(h, 0, s);
		ScalarMultBaseEncoded(s, pk, pkOff);
	}

	public static Ed448.PublicPoint GeneratePublicKey(byte[] sk, int skOff) {
		Arrays.ValidateSegment(sk, skOff, SecretKeySize);
		byte[] h = new byte[XOF_SIZE];
		ExpandPrivateKey(CreateXof(), sk, skOff, h, 0);
		return GeneratePublicPoint(h, 0);
	}

	private static Ed448.PublicPoint GeneratePublicPoint(byte[] h, int hOff) {
		byte[] s = new byte[SCALAR_BYTES];
		PruneScalar(h, hOff, s);
		Ed448.PointProjective p = new Ed448.PointProjective();
		ScalarMultBase(s, p);
		Ed448.PointAffine q = new Ed448.PointAffine();
		NormalizeToAffine(p, q);
		if (0 == CheckPoint(q)) {
			throw new System.InvalidOperationException();
		}
		return ExportPoint(q);
	}

	private static int GetWindow4(int[] x, int n) {
		int w = n >>> 3;
		int b = (n & 7) << 2;
		return (x[w] >>> b) & 15;
	}

	private static void ImplSign(IXof d, byte[] h, byte[] s, byte[] pk, int pkOff, byte[] ctx, byte phflag, byte[] m, int mOff, int mLen, byte[] sig, int sigOff) {
		Dom4(d, phflag, ctx);
		d.BlockUpdate(h, SCALAR_BYTES, SCALAR_BYTES);
		d.BlockUpdate(m, mOff, mLen);
		d.OutputFinal(h, 0, h.Length);
		byte[] r = Scalar448.Reduce912(h);
		byte[] R = new byte[POINT_BYTES];
		ScalarMultBaseEncoded(r, R, 0);
		Dom4(d, phflag, ctx);
		d.BlockUpdate(R, 0, POINT_BYTES);
		d.BlockUpdate(pk, pkOff, POINT_BYTES);
		d.BlockUpdate(m, mOff, mLen);
		d.OutputFinal(h, 0, h.Length);
		byte[] k = Scalar448.Reduce912(h);
		byte[] S = CalculateS(r, k, s);
		JavaSystem.Arraycopy(R, 0, sig, sigOff, POINT_BYTES);
		JavaSystem.Arraycopy(S, 0, sig, sigOff + POINT_BYTES, SCALAR_BYTES);
	}

	private static void ImplSign(byte[] sk, int skOff, byte[] ctx, byte phflag, byte[] m, int mOff, int mLen, byte[] sig, int sigOff) {
		if (!CheckContextVar(ctx)) {
			throw new System.ArgumentException("ctx");
		}
		IXof d = CreateXof();
		byte[] h = new byte[XOF_SIZE];
		ExpandPrivateKey(d, sk, skOff, h, 0);
		byte[] s = new byte[SCALAR_BYTES];
		PruneScalar(h, 0, s);
		byte[] pk = new byte[POINT_BYTES];
		ScalarMultBaseEncoded(s, pk, 0);
		ImplSign(d, h, s, pk, 0, ctx, phflag, m, mOff, mLen, sig, sigOff);
	}

	private static void ImplSign(byte[] sk, int skOff, byte[] pk, int pkOff, byte[] ctx, byte phflag, byte[] m, int mOff, int mLen, byte[] sig, int sigOff) {
		if (!CheckContextVar(ctx)) {
			throw new System.ArgumentException("ctx");
		}
		IXof d = CreateXof();
		byte[] h = new byte[XOF_SIZE];
		ExpandPrivateKey(d, sk, skOff, h, 0);
		byte[] s = new byte[SCALAR_BYTES];
		PruneScalar(h, 0, s);
		ImplSign(d, h, s, pk, pkOff, ctx, phflag, m, mOff, mLen, sig, sigOff);
	}

	private static bool ImplVerify(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] ctx, byte phflag, byte[] m, int mOff, int mLen) {
		if (!CheckContextVar(ctx)) {
			throw new System.ArgumentException("ctx");
		}
		byte[] R = Copy(sig, sigOff, POINT_BYTES);
		byte[] S = Copy(sig, sigOff + POINT_BYTES, SCALAR_BYTES);
		byte[] A = Copy(pk, pkOff, PublicKeySize);
		if (!CheckPointVar(R)) {
			return false;
		}
		int[] nS = new int[SCALAR_INTS];
		if (!Scalar448.CheckVar(S, nS)) {
			return false;
		}
		if (!CheckPointFullVar(A)) {
			return false;
		}
		Ed448.PointAffine pR = new Ed448.PointAffine();
		if (!DecodePointVar(R, true, pR)) {
			return false;
		}
		Ed448.PointAffine pA = new Ed448.PointAffine();
		if (!DecodePointVar(A, true, pA)) {
			return false;
		}
		IXof d = CreateXof();
		byte[] h = new byte[XOF_SIZE];
		Dom4(d, phflag, ctx);
		d.BlockUpdate(R, 0, POINT_BYTES);
		d.BlockUpdate(A, 0, POINT_BYTES);
		d.BlockUpdate(m, mOff, mLen);
		d.OutputFinal(h, 0, h.Length);
		byte[] k = Scalar448.Reduce912(h);
		int[] nA = new int[SCALAR_INTS];
		Scalar448.Decode(k, nA);
		int[] v0 = new int[8];
		int[] v1 = new int[8];
		if (!Scalar448.ReduceBasisVar(nA, v0, v1)) {
			throw new System.InvalidOperationException();
		}
		Scalar448.Multiply225Var(nS, v1, nS);
		Ed448.PointProjective pZ = new Ed448.PointProjective();
		ScalarMultStraus225Var(nS, v0, pA, v1, pR, pZ);
		return NormalizeToNeutralElementVar(pZ);
	}

	private static bool ImplVerify(byte[] sig, int sigOff, Ed448.PublicPoint publicPoint, byte[] ctx, byte phflag, byte[] m, int mOff, int mLen) {
		if (!CheckContextVar(ctx)) {
			throw new System.ArgumentException("ctx");
		}
		byte[] R = Copy(sig, sigOff, POINT_BYTES);
		byte[] S = Copy(sig, sigOff + POINT_BYTES, SCALAR_BYTES);
		if (!CheckPointVar(R)) {
			return false;
		}
		int[] nS = new int[SCALAR_INTS];
		if (!Scalar448.CheckVar(S, nS)) {
			return false;
		}
		Ed448.PointAffine pR = new Ed448.PointAffine();
		if (!DecodePointVar(R, true, pR)) {
			return false;
		}
		Ed448.PointAffine pA = new Ed448.PointAffine();
		X448Field.Negate((uint[])(object)(publicPoint.data), (uint[])(object)(pA.x));
		X448Field.Copy((uint[])(object)(publicPoint.data), X448Field.Size, (uint[])(object)(pA.y), 0);
		byte[] A = new byte[PublicKeySize];
		EncodePublicPoint(publicPoint, A, 0);
		IXof d = CreateXof();
		byte[] h = new byte[XOF_SIZE];
		Dom4(d, phflag, ctx);
		d.BlockUpdate(R, 0, POINT_BYTES);
		d.BlockUpdate(A, 0, POINT_BYTES);
		d.BlockUpdate(m, mOff, mLen);
		d.OutputFinal(h, 0, h.Length);
		byte[] k = Scalar448.Reduce912(h);
		int[] nA = new int[SCALAR_INTS];
		Scalar448.Decode(k, nA);
		int[] v0 = new int[8];
		int[] v1 = new int[8];
		if (!Scalar448.ReduceBasisVar(nA, v0, v1)) {
			throw new System.InvalidOperationException();
		}
		Scalar448.Multiply225Var(nS, v1, nS);
		Ed448.PointProjective pZ = new Ed448.PointProjective();
		ScalarMultStraus225Var(nS, v0, pA, v1, pR, pZ);
		return NormalizeToNeutralElementVar(pZ);
	}

	private static void InvertZs(Ed448.PointProjective[] points) {
		int count = points.Length;
		int[] cs = ((int[])(object)X448Field.CreateTable(count));
		int[] u = ((int[])(object)X448Field.Create());
		X448Field.Copy((uint[])(object)(points[0].z), 0, (uint[])(object)(u), 0);
		X448Field.Copy((uint[])(object)(u), 0, (uint[])(object)(cs), 0);
		int i = 0;
		while (++i < count) {
			X448Field.Mul((uint[])(object)(u), (uint[])(object)(points[i].z), (uint[])(object)(u));
			X448Field.Copy((uint[])(object)(u), 0, (uint[])(object)(cs), i * X448Field.Size);
		}
		X448Field.InvVar((uint[])(object)(u), (uint[])(object)(u));
		--i;
		int[] t = ((int[])(object)X448Field.Create());
		while (i > 0) {
			int j = i--;
			X448Field.Copy((uint[])(object)(cs), i * X448Field.Size, (uint[])(object)(t), 0);
			X448Field.Mul((uint[])(object)(t), (uint[])(object)(u), (uint[])(object)(t));
			X448Field.Mul((uint[])(object)(u), (uint[])(object)(points[j].z), (uint[])(object)(u));
			X448Field.Copy((uint[])(object)(t), 0, (uint[])(object)(points[j].z), 0);
		}
		X448Field.Copy((uint[])(object)(u), 0, (uint[])(object)(points[0].z), 0);
	}

	private static void NormalizeToAffine(Ed448.PointProjective p, Ed448.PointAffine r) {
		X448Field.Inv((uint[])(object)(p.z), (uint[])(object)(r.y));
		X448Field.Mul((uint[])(object)(r.y), (uint[])(object)(p.x), (uint[])(object)(r.x));
		X448Field.Mul((uint[])(object)(r.y), (uint[])(object)(p.y), (uint[])(object)(r.y));
		X448Field.Normalize((uint[])(object)(r.x));
		X448Field.Normalize((uint[])(object)(r.y));
	}

	private static bool NormalizeToNeutralElementVar(Ed448.PointProjective p) {
		X448Field.Normalize((uint[])(object)(p.x));
		X448Field.Normalize((uint[])(object)(p.y));
		X448Field.Normalize((uint[])(object)(p.z));
		return X448Field.IsZeroVar((uint[])(object)(p.x)) && !X448Field.IsZeroVar((uint[])(object)(p.y)) && X448Field.AreEqualVar((uint[])(object)(p.y), (uint[])(object)(p.z));
	}

	private static void PointAdd(Ed448.PointAffine p, Ed448.PointProjective r, Ed448.PointTemp t) {
		int[] b = t.r1;
		int[] c = t.r2;
		int[] d = t.r3;
		int[] e = t.r4;
		int[] f = t.r5;
		int[] g = t.r6;
		int[] h = t.r7;
		X448Field.Sqr((uint[])(object)(r.z), (uint[])(object)(b));
		X448Field.Mul((uint[])(object)(p.x), (uint[])(object)(r.x), (uint[])(object)(c));
		X448Field.Mul((uint[])(object)(p.y), (uint[])(object)(r.y), (uint[])(object)(d));
		X448Field.Mul((uint[])(object)(c), (uint[])(object)(d), (uint[])(object)(e));
		X448Field.Mul((uint[])(object)(e), unchecked((uint)(C_d)), (uint[])(object)(e));
		//        F.apm(b, e, f, g);
		X448Field.Add((uint[])(object)(b), (uint[])(object)(e), (uint[])(object)(f));
		X448Field.Sub((uint[])(object)(b), (uint[])(object)(e), (uint[])(object)(g));
		X448Field.Add((uint[])(object)(p.y), (uint[])(object)(p.x), (uint[])(object)(h));
		X448Field.Add((uint[])(object)(r.y), (uint[])(object)(r.x), (uint[])(object)(e));
		X448Field.Mul((uint[])(object)(h), (uint[])(object)(e), (uint[])(object)(h));
		//        F.apm(d, c, b, e);
		X448Field.Add((uint[])(object)(d), (uint[])(object)(c), (uint[])(object)(b));
		X448Field.Sub((uint[])(object)(d), (uint[])(object)(c), (uint[])(object)(e));
		X448Field.Carry((uint[])(object)(b));
		X448Field.Sub((uint[])(object)(h), (uint[])(object)(b), (uint[])(object)(h));
		X448Field.Mul((uint[])(object)(h), (uint[])(object)(r.z), (uint[])(object)(h));
		X448Field.Mul((uint[])(object)(e), (uint[])(object)(r.z), (uint[])(object)(e));
		X448Field.Mul((uint[])(object)(f), (uint[])(object)(h), (uint[])(object)(r.x));
		X448Field.Mul((uint[])(object)(e), (uint[])(object)(g), (uint[])(object)(r.y));
		X448Field.Mul((uint[])(object)(f), (uint[])(object)(g), (uint[])(object)(r.z));
	}

	private static void PointAdd(Ed448.PointProjective p, Ed448.PointProjective r, Ed448.PointTemp t) {
		int[] a = t.r0;
		int[] b = t.r1;
		int[] c = t.r2;
		int[] d = t.r3;
		int[] e = t.r4;
		int[] f = t.r5;
		int[] g = t.r6;
		int[] h = t.r7;
		X448Field.Mul((uint[])(object)(p.z), (uint[])(object)(r.z), (uint[])(object)(a));
		X448Field.Sqr((uint[])(object)(a), (uint[])(object)(b));
		X448Field.Mul((uint[])(object)(p.x), (uint[])(object)(r.x), (uint[])(object)(c));
		X448Field.Mul((uint[])(object)(p.y), (uint[])(object)(r.y), (uint[])(object)(d));
		X448Field.Mul((uint[])(object)(c), (uint[])(object)(d), (uint[])(object)(e));
		X448Field.Mul((uint[])(object)(e), unchecked((uint)(C_d)), (uint[])(object)(e));
		//        F.apm(b, e, f, g);
		X448Field.Add((uint[])(object)(b), (uint[])(object)(e), (uint[])(object)(f));
		X448Field.Sub((uint[])(object)(b), (uint[])(object)(e), (uint[])(object)(g));
		X448Field.Add((uint[])(object)(p.y), (uint[])(object)(p.x), (uint[])(object)(h));
		X448Field.Add((uint[])(object)(r.y), (uint[])(object)(r.x), (uint[])(object)(e));
		X448Field.Mul((uint[])(object)(h), (uint[])(object)(e), (uint[])(object)(h));
		//        F.apm(d, c, b, e);
		X448Field.Add((uint[])(object)(d), (uint[])(object)(c), (uint[])(object)(b));
		X448Field.Sub((uint[])(object)(d), (uint[])(object)(c), (uint[])(object)(e));
		X448Field.Carry((uint[])(object)(b));
		X448Field.Sub((uint[])(object)(h), (uint[])(object)(b), (uint[])(object)(h));
		X448Field.Mul((uint[])(object)(h), (uint[])(object)(a), (uint[])(object)(h));
		X448Field.Mul((uint[])(object)(e), (uint[])(object)(a), (uint[])(object)(e));
		X448Field.Mul((uint[])(object)(f), (uint[])(object)(h), (uint[])(object)(r.x));
		X448Field.Mul((uint[])(object)(e), (uint[])(object)(g), (uint[])(object)(r.y));
		X448Field.Mul((uint[])(object)(f), (uint[])(object)(g), (uint[])(object)(r.z));
	}

	private static void PointAddVar(bool negate, Ed448.PointAffine p, Ed448.PointProjective r, Ed448.PointTemp t) {
		int[] b = t.r1;
		int[] c = t.r2;
		int[] d = t.r3;
		int[] e = t.r4;
		int[] f = t.r5;
		int[] g = t.r6;
		int[] h = t.r7;
		int[] nb;
		int[] ne;
		int[] nf;
		int[] ng;
		if (negate) {
			nb = e;
			ne = b;
			nf = g;
			ng = f;
			X448Field.Sub((uint[])(object)(p.y), (uint[])(object)(p.x), (uint[])(object)(h));
		}
		else {
			nb = b;
			ne = e;
			nf = f;
			ng = g;
			X448Field.Add((uint[])(object)(p.y), (uint[])(object)(p.x), (uint[])(object)(h));
		}
		X448Field.Sqr((uint[])(object)(r.z), (uint[])(object)(b));
		X448Field.Mul((uint[])(object)(p.x), (uint[])(object)(r.x), (uint[])(object)(c));
		X448Field.Mul((uint[])(object)(p.y), (uint[])(object)(r.y), (uint[])(object)(d));
		X448Field.Mul((uint[])(object)(c), (uint[])(object)(d), (uint[])(object)(e));
		X448Field.Mul((uint[])(object)(e), unchecked((uint)(C_d)), (uint[])(object)(e));
		//        F.apm(b, e, nf, ng);
		X448Field.Add((uint[])(object)(b), (uint[])(object)(e), (uint[])(object)(nf));
		X448Field.Sub((uint[])(object)(b), (uint[])(object)(e), (uint[])(object)(ng));
		X448Field.Add((uint[])(object)(r.y), (uint[])(object)(r.x), (uint[])(object)(e));
		X448Field.Mul((uint[])(object)(h), (uint[])(object)(e), (uint[])(object)(h));
		//        F.apm(d, c, nb, e);
		X448Field.Add((uint[])(object)(d), (uint[])(object)(c), (uint[])(object)(nb));
		X448Field.Sub((uint[])(object)(d), (uint[])(object)(c), (uint[])(object)(ne));
		X448Field.Carry((uint[])(object)(nb));
		X448Field.Sub((uint[])(object)(h), (uint[])(object)(b), (uint[])(object)(h));
		X448Field.Mul((uint[])(object)(h), (uint[])(object)(r.z), (uint[])(object)(h));
		X448Field.Mul((uint[])(object)(e), (uint[])(object)(r.z), (uint[])(object)(e));
		X448Field.Mul((uint[])(object)(f), (uint[])(object)(h), (uint[])(object)(r.x));
		X448Field.Mul((uint[])(object)(e), (uint[])(object)(g), (uint[])(object)(r.y));
		X448Field.Mul((uint[])(object)(f), (uint[])(object)(g), (uint[])(object)(r.z));
	}

	private static void PointAddVar(bool negate, Ed448.PointProjective p, Ed448.PointProjective r, Ed448.PointTemp t) {
		int[] a = t.r0;
		int[] b = t.r1;
		int[] c = t.r2;
		int[] d = t.r3;
		int[] e = t.r4;
		int[] f = t.r5;
		int[] g = t.r6;
		int[] h = t.r7;
		int[] nb;
		int[] ne;
		int[] nf;
		int[] ng;
		if (negate) {
			nb = e;
			ne = b;
			nf = g;
			ng = f;
			X448Field.Sub((uint[])(object)(p.y), (uint[])(object)(p.x), (uint[])(object)(h));
		}
		else {
			nb = b;
			ne = e;
			nf = f;
			ng = g;
			X448Field.Add((uint[])(object)(p.y), (uint[])(object)(p.x), (uint[])(object)(h));
		}
		X448Field.Mul((uint[])(object)(p.z), (uint[])(object)(r.z), (uint[])(object)(a));
		X448Field.Sqr((uint[])(object)(a), (uint[])(object)(b));
		X448Field.Mul((uint[])(object)(p.x), (uint[])(object)(r.x), (uint[])(object)(c));
		X448Field.Mul((uint[])(object)(p.y), (uint[])(object)(r.y), (uint[])(object)(d));
		X448Field.Mul((uint[])(object)(c), (uint[])(object)(d), (uint[])(object)(e));
		X448Field.Mul((uint[])(object)(e), unchecked((uint)(C_d)), (uint[])(object)(e));
		//        F.apm(b, e, nf, ng);
		X448Field.Add((uint[])(object)(b), (uint[])(object)(e), (uint[])(object)(nf));
		X448Field.Sub((uint[])(object)(b), (uint[])(object)(e), (uint[])(object)(ng));
		X448Field.Add((uint[])(object)(r.y), (uint[])(object)(r.x), (uint[])(object)(e));
		X448Field.Mul((uint[])(object)(h), (uint[])(object)(e), (uint[])(object)(h));
		//        F.apm(d, c, nb, ne);
		X448Field.Add((uint[])(object)(d), (uint[])(object)(c), (uint[])(object)(nb));
		X448Field.Sub((uint[])(object)(d), (uint[])(object)(c), (uint[])(object)(ne));
		X448Field.Carry((uint[])(object)(nb));
		X448Field.Sub((uint[])(object)(h), (uint[])(object)(b), (uint[])(object)(h));
		X448Field.Mul((uint[])(object)(h), (uint[])(object)(a), (uint[])(object)(h));
		X448Field.Mul((uint[])(object)(e), (uint[])(object)(a), (uint[])(object)(e));
		X448Field.Mul((uint[])(object)(f), (uint[])(object)(h), (uint[])(object)(r.x));
		X448Field.Mul((uint[])(object)(e), (uint[])(object)(g), (uint[])(object)(r.y));
		X448Field.Mul((uint[])(object)(f), (uint[])(object)(g), (uint[])(object)(r.z));
	}

	private static void PointCopy(Ed448.PointAffine p, Ed448.PointProjective r) {
		X448Field.Copy((uint[])(object)(p.x), 0, (uint[])(object)(r.x), 0);
		X448Field.Copy((uint[])(object)(p.y), 0, (uint[])(object)(r.y), 0);
		X448Field.One((uint[])(object)(r.z));
	}

	private static void PointCopy(Ed448.PointProjective p, Ed448.PointProjective r) {
		X448Field.Copy((uint[])(object)(p.x), 0, (uint[])(object)(r.x), 0);
		X448Field.Copy((uint[])(object)(p.y), 0, (uint[])(object)(r.y), 0);
		X448Field.Copy((uint[])(object)(p.z), 0, (uint[])(object)(r.z), 0);
	}

	private static void PointDouble(Ed448.PointProjective r, Ed448.PointTemp t) {
		int[] b = t.r1;
		int[] c = t.r2;
		int[] d = t.r3;
		int[] e = t.r4;
		int[] h = t.r7;
		int[] j = t.r0;
		X448Field.Add((uint[])(object)(r.x), (uint[])(object)(r.y), (uint[])(object)(b));
		X448Field.Sqr((uint[])(object)(b), (uint[])(object)(b));
		X448Field.Sqr((uint[])(object)(r.x), (uint[])(object)(c));
		X448Field.Sqr((uint[])(object)(r.y), (uint[])(object)(d));
		X448Field.Add((uint[])(object)(c), (uint[])(object)(d), (uint[])(object)(e));
		X448Field.Carry((uint[])(object)(e));
		X448Field.Sqr((uint[])(object)(r.z), (uint[])(object)(h));
		X448Field.Add((uint[])(object)(h), (uint[])(object)(h), (uint[])(object)(h));
		X448Field.Carry((uint[])(object)(h));
		X448Field.Sub((uint[])(object)(e), (uint[])(object)(h), (uint[])(object)(j));
		X448Field.Sub((uint[])(object)(b), (uint[])(object)(e), (uint[])(object)(b));
		X448Field.Sub((uint[])(object)(c), (uint[])(object)(d), (uint[])(object)(c));
		X448Field.Mul((uint[])(object)(b), (uint[])(object)(j), (uint[])(object)(r.x));
		X448Field.Mul((uint[])(object)(e), (uint[])(object)(c), (uint[])(object)(r.y));
		X448Field.Mul((uint[])(object)(e), (uint[])(object)(j), (uint[])(object)(r.z));
	}

	private static void PointLookup(int block, int index, Ed448.PointAffine p) {
		//        assert 0 <= block && block < PRECOMP_BLOCKS;
		//        assert 0 <= index && index < PRECOMP_POINTS;
		int off = block * PRECOMP_POINTS * 2 * X448Field.Size;
		for (int i = 0; i < PRECOMP_POINTS; ++i) {
			int cond = ((i ^ index) - 1) >> 31;
			X448Field.CMov(cond, (uint[])(object)(PRECOMP_BASE_COMB), off, (uint[])(object)(p.x), 0);
			off += X448Field.Size;
			X448Field.CMov(cond, (uint[])(object)(PRECOMP_BASE_COMB), off, (uint[])(object)(p.y), 0);
			off += X448Field.Size;
		}
	}

	private static void PointLookup(int[] x, int n, int[] table, Ed448.PointProjective r) {
		// TODO This method is currently hardcoded to 4-bit windows and 8 precomputed points
		int w = GetWindow4(x, n);
		int sign = (w >>> (4 - 1)) ^ 1;
		int abs = (w ^ -sign) & 7;
		//        assert sign == 0 || sign == 1;
		//        assert 0 <= abs && abs < 8;
		for (int i = 0, off = 0; i < 8; ++i) {
			int cond = ((i ^ abs) - 1) >> 31;
			X448Field.CMov(cond, (uint[])(object)(table), off, (uint[])(object)(r.x), 0);
			off += X448Field.Size;
			X448Field.CMov(cond, (uint[])(object)(table), off, (uint[])(object)(r.y), 0);
			off += X448Field.Size;
			X448Field.CMov(cond, (uint[])(object)(table), off, (uint[])(object)(r.z), 0);
			off += X448Field.Size;
		}
		X448Field.CNegate(sign, (uint[])(object)(r.x));
	}

	private static void PointLookup15(int[] table, Ed448.PointProjective r) {
		int off = X448Field.Size * 3 * 7;
		X448Field.Copy((uint[])(object)(table), off, (uint[])(object)(r.x), 0);
		off += X448Field.Size;
		X448Field.Copy((uint[])(object)(table), off, (uint[])(object)(r.y), 0);
		off += X448Field.Size;
		X448Field.Copy((uint[])(object)(table), off, (uint[])(object)(r.z), 0);
	}

	private static int[] PointPrecompute(Ed448.PointProjective p, int count, Ed448.PointTemp t) {
		//        assert count > 0;
		Ed448.PointProjective q = new Ed448.PointProjective();
		PointCopy(p, q);
		Ed448.PointProjective d = new Ed448.PointProjective();
		PointCopy(p, d);
		PointDouble(d, t);
		int[] table = ((int[])(object)X448Field.CreateTable(count * 3));
		int off = 0;
		int i = 0;
		for (; ; ) {
			X448Field.Copy((uint[])(object)(q.x), 0, (uint[])(object)(table), off);
			off += X448Field.Size;
			X448Field.Copy((uint[])(object)(q.y), 0, (uint[])(object)(table), off);
			off += X448Field.Size;
			X448Field.Copy((uint[])(object)(q.z), 0, (uint[])(object)(table), off);
			off += X448Field.Size;
			if (++i == count) {
				break;
			}
			PointAdd(d, q, t);
		}
		return table;
	}

	private static void PointPrecompute(Ed448.PointAffine p, Ed448.PointProjective[] points, int pointsOff, int pointsLen, Ed448.PointTemp t) {
		//        assert pointsLen > 0;
		Ed448.PointProjective d = new Ed448.PointProjective();
		PointCopy(p, d);
		PointDouble(d, t);
		points[pointsOff] = new Ed448.PointProjective();
		PointCopy(p, points[pointsOff]);
		for (int i = 1; i < pointsLen; ++i) {
			points[pointsOff + i] = new Ed448.PointProjective();
			PointCopy(points[pointsOff + i - 1], points[pointsOff + i]);
			PointAdd(d, points[pointsOff + i], t);
		}
	}

	private static void PointSetNeutral(Ed448.PointProjective p) {
		X448Field.Zero((uint[])(object)(p.x));
		X448Field.One((uint[])(object)(p.y));
		X448Field.One((uint[])(object)(p.z));
	}

	public static void Precompute() {
		lock (PRECOMP_LOCK) {
			if (PRECOMP_BASE_COMB != null) {
				return;
			}
			//            assert PRECOMP_RANGE > 448;
			//            assert PRECOMP_RANGE < 480;
			int wnafPoints = 1 << (WNAF_WIDTH_BASE - 2);
			int combPoints = PRECOMP_BLOCKS * PRECOMP_POINTS;
			int totalPoints = wnafPoints * 2 + combPoints;
			Ed448.PointProjective[] points = new Ed448.PointProjective[totalPoints];
			Ed448.PointTemp t = new Ed448.PointTemp();
			Ed448.PointAffine B = new Ed448.PointAffine();
			X448Field.Copy((uint[])(object)(B_x), 0, (uint[])(object)(B.x), 0);
			X448Field.Copy((uint[])(object)(B_y), 0, (uint[])(object)(B.y), 0);
			PointPrecompute(B, points, 0, wnafPoints, t);
			Ed448.PointAffine B225 = new Ed448.PointAffine();
			X448Field.Copy((uint[])(object)(B225_x), 0, (uint[])(object)(B225.x), 0);
			X448Field.Copy((uint[])(object)(B225_y), 0, (uint[])(object)(B225.y), 0);
			PointPrecompute(B225, points, wnafPoints, wnafPoints, t);
			Ed448.PointProjective p = new Ed448.PointProjective();
			PointCopy(B, p);
			int pointsIndex = wnafPoints * 2;
			Ed448.PointProjective[] toothPowers = new Ed448.PointProjective[PRECOMP_TEETH];
			for (int tooth = 0; tooth < PRECOMP_TEETH; ++tooth) {
				toothPowers[tooth] = new Ed448.PointProjective();
			}
			for (int block = 0; block < PRECOMP_BLOCKS; ++block) {
				Ed448.PointProjective sum = new Ed448.PointProjective();
				for (int tooth = 0; tooth < PRECOMP_TEETH; ++tooth) {
					if (tooth == 0) {
						PointCopy(p, sum);
					}
					else {
						PointAdd(p, sum, t);
					}
					PointDouble(p, t);
					PointCopy(p, toothPowers[tooth]);
					if (block + tooth != PRECOMP_BLOCKS + PRECOMP_TEETH - 2) {
						for (int spacing = 1; spacing < PRECOMP_SPACING; ++spacing) {
							PointDouble(p, t);
						}
					}
				}
				X448Field.Negate((uint[])(object)(sum.x), (uint[])(object)(sum.x));
				points[pointsIndex++] = sum;
				for (int tooth = 0; tooth < (PRECOMP_TEETH - 1); ++tooth) {
					int size = 1 << tooth;
					for (int j = 0; j < size; ++j, ++pointsIndex) {
						points[pointsIndex] = new Ed448.PointProjective();
						PointCopy(points[pointsIndex - size], points[pointsIndex]);
						PointAdd(toothPowers[tooth], points[pointsIndex], t);
					}
				}
			}
			//            assert pointsIndex == totalPoints;
			InvertZs(points);
			PRECOMP_BASE_WNAF = new Ed448.PointAffine[wnafPoints];
			for (int i = 0; i < wnafPoints; ++i) {
				Ed448.PointProjective q = points[i];
				Ed448.PointAffine r = new Ed448.PointAffine();
				X448Field.Mul((uint[])(object)(q.x), (uint[])(object)(q.z), (uint[])(object)(r.x));
				X448Field.Normalize((uint[])(object)(r.x));
				X448Field.Mul((uint[])(object)(q.y), (uint[])(object)(q.z), (uint[])(object)(r.y));
				X448Field.Normalize((uint[])(object)(r.y));
				PRECOMP_BASE_WNAF[i] = r;
			}
			PRECOMP_BASE225_WNAF = new Ed448.PointAffine[wnafPoints];
			for (int i = 0; i < wnafPoints; ++i) {
				Ed448.PointProjective q = points[wnafPoints + i];
				Ed448.PointAffine r = new Ed448.PointAffine();
				X448Field.Mul((uint[])(object)(q.x), (uint[])(object)(q.z), (uint[])(object)(r.x));
				X448Field.Normalize((uint[])(object)(r.x));
				X448Field.Mul((uint[])(object)(q.y), (uint[])(object)(q.z), (uint[])(object)(r.y));
				X448Field.Normalize((uint[])(object)(r.y));
				PRECOMP_BASE225_WNAF[i] = r;
			}
			PRECOMP_BASE_COMB = ((int[])(object)X448Field.CreateTable(combPoints * 2));
			int off = 0;
			for (int i = wnafPoints * 2; i < totalPoints; ++i) {
				Ed448.PointProjective q = points[i];
				X448Field.Mul((uint[])(object)(q.x), (uint[])(object)(q.z), (uint[])(object)(q.x));
				X448Field.Normalize((uint[])(object)(q.x));
				X448Field.Mul((uint[])(object)(q.y), (uint[])(object)(q.z), (uint[])(object)(q.y));
				X448Field.Normalize((uint[])(object)(q.y));
				X448Field.Copy((uint[])(object)(q.x), 0, (uint[])(object)(PRECOMP_BASE_COMB), off);
				off += X448Field.Size;
				X448Field.Copy((uint[])(object)(q.y), 0, (uint[])(object)(PRECOMP_BASE_COMB), off);
				off += X448Field.Size;
			}
			//            assert off == PRECOMP_BASE_COMB.length;
		}
	}

	private static void PruneScalar(byte[] n, int nOff, byte[] r) {
		JavaSystem.Arraycopy(n, nOff, r, 0, SCALAR_BYTES - 1);
		r[0] = unchecked((byte)(r[0] & (0xFC)));
		r[SCALAR_BYTES - 2] = unchecked((byte)(r[SCALAR_BYTES - 2] | (0x80)));
		r[SCALAR_BYTES - 1] = 0x00;
	}

	private static void ScalarMult(byte[] k, Ed448.PointProjective p, Ed448.PointProjective r) {
		int[] n = new int[SCALAR_INTS + 1];
		Scalar448.Decode(k, n);
		Scalar448.ToSignedDigits(449, n, n);
		// NOTE: Bit 448 is handled explicitly by an initial addition
		//        assert n[SCALAR_INTS] == 1;
		Ed448.PointProjective q = new Ed448.PointProjective();
		Ed448.PointTemp t = new Ed448.PointTemp();
		int[] table = PointPrecompute(p, 8, t);
		// Replace first 4 doublings (2^4 * P) with 1 addition (P + 15 * P)
		PointLookup15(table, r);
		PointAdd(p, r, t);
		int w = 111;
		for (; ; ) {
			PointLookup(n, w, table, q);
			PointAdd(q, r, t);
			if (--w < 0) {
				break;
			}
			for (int i = 0; i < 4; ++i) {
				PointDouble(r, t);
			}
		}
	}

	private static void ScalarMultBase(byte[] k, Ed448.PointProjective r) {
		// Equivalent (but much slower)
		//        PointProjective p = new PointProjective();
		//        F.copy(B_x, 0, p.x, 0);
		//        F.copy(B_y, 0, p.y, 0);
		//        F.one(p.z);
		//        scalarMult(k, p, r);
		Precompute();
		int[] n = new int[SCALAR_INTS + 1];
		Scalar448.Decode(k, n);
		Scalar448.ToSignedDigits(PRECOMP_RANGE, n, n);
		Ed448.PointAffine p = new Ed448.PointAffine();
		Ed448.PointTemp t = new Ed448.PointTemp();
		PointSetNeutral(r);
		int cOff = PRECOMP_SPACING - 1;
		for (; ; ) {
			int tPos = cOff;
			for (int block = 0; block < PRECOMP_BLOCKS; ++block) {
				int w = 0;
				for (int tooth = 0; tooth < PRECOMP_TEETH; ++tooth) {
					int tBit = n[tPos >>> 5] >>> (tPos & 0x1F);
					w &= ~(1 << tooth);
					w ^= (tBit << tooth);
					tPos += PRECOMP_SPACING;
				}
				int sign = (w >>> (PRECOMP_TEETH - 1)) & 1;
				int abs = (w ^ -sign) & PRECOMP_MASK;
				//                assert sign == 0 || sign == 1;
				//                assert 0 <= abs && abs < PRECOMP_POINTS;
				PointLookup(block, abs, p);
				X448Field.CNegate(sign, (uint[])(object)(p.x));
				PointAdd(p, r, t);
			}
			if (--cOff < 0) {
				break;
			}
			PointDouble(r, t);
		}
	}

	private static void ScalarMultBaseEncoded(byte[] k, byte[] r, int rOff) {
		Ed448.PointProjective p = new Ed448.PointProjective();
		ScalarMultBase(k, p);
		if (0 == EncodeResult(p, r, rOff)) {
			throw new System.InvalidOperationException();
		}
	}

	/// <summary>NOTE: Only for use by X448</summary>
	public static void ScalarMultBaseXY(X448.Friend friend, byte[] k, int kOff, int[] x, int[] y) {
		if (null == friend) {
			throw new System.ArgumentNullException(null, "This method is only for use by X448");
		}
		Arrays.ValidateSegment(k, kOff, X448.ScalarSize);
		if (x == null) {
			throw new System.ArgumentNullException(null, "'x' cannot be null");
		}
		if (x.Length != X448Field.Size) {
			throw new System.ArgumentException("x");
		}
		if (y == null) {
			throw new System.ArgumentNullException(null, "'y' cannot be null");
		}
		if (y.Length != X448Field.Size) {
			throw new System.ArgumentException("y");
		}
		byte[] n = new byte[SCALAR_BYTES];
		PruneScalar(k, kOff, n);
		Ed448.PointProjective p = new Ed448.PointProjective();
		ScalarMultBase(n, p);
		if (0 == CheckPoint(p)) {
			throw new System.InvalidOperationException();
		}
		X448Field.Copy((uint[])(object)(p.x), 0, (uint[])(object)(x), 0);
		X448Field.Copy((uint[])(object)(p.y), 0, (uint[])(object)(y), 0);
	}

	private static void ScalarMultOrderVar(Ed448.PointAffine p, Ed448.PointProjective r) {
		byte[] ws_p = new byte[447];
		// NOTE: WNAF_WIDTH_225 because of the special structure of the order
		Scalar448.GetOrderWnafVar(WNAF_WIDTH_225, ws_p);
		int count = 1 << (WNAF_WIDTH_225 - 2);
		Ed448.PointProjective[] tp = new Ed448.PointProjective[count];
		Ed448.PointTemp t = new Ed448.PointTemp();
		PointPrecompute(p, tp, 0, count, t);
		PointSetNeutral(r);
		for (int bit = 446; ; ) {
			int wp = (sbyte)ws_p[bit];
			if (wp != 0) {
				int index = (wp >> 1) ^ (wp >> 31);
				PointAddVar(wp < 0, tp[index], r, t);
			}
			if (--bit < 0) {
				break;
			}
			PointDouble(r, t);
		}
	}

	private static void ScalarMultStraus225Var(int[] nb, int[] np, Ed448.PointAffine p, int[] nq, Ed448.PointAffine q, Ed448.PointProjective r) {
		//        assert nb.length == SCALAR_INTS;
		//        assert nb[SCALAR_INTS - 1] >>> 30 == 0;
		//        assert np.length == 8;
		//        assert np[7] >> 31 == np[7];
		//        assert nq.length == 8;
		//        assert nq[7] >> 31 == nq[7];
		Precompute();
		byte[] ws_b = new byte[450];
		byte[] ws_p = new byte[225];
		byte[] ws_q = new byte[225];
		Wnaf.GetSignedVar(nb, WNAF_WIDTH_BASE, ws_b);
		Wnaf.GetSignedVar(np, WNAF_WIDTH_225, ws_p);
		Wnaf.GetSignedVar(nq, WNAF_WIDTH_225, ws_q);
		int count = 1 << (WNAF_WIDTH_225 - 2);
		Ed448.PointProjective[] tp = new Ed448.PointProjective[count];
		Ed448.PointProjective[] tq = new Ed448.PointProjective[count];
		Ed448.PointTemp t = new Ed448.PointTemp();
		PointPrecompute(p, tp, 0, count, t);
		PointPrecompute(q, tq, 0, count, t);
		PointSetNeutral(r);
		int bit = 225;
		while (--bit >= 0) {
			if (((sbyte)ws_b[bit] | (sbyte)ws_b[225 + bit] | (sbyte)ws_p[bit] | (sbyte)ws_q[bit]) != 0) {
				break;
			}
		}
		for (; bit >= 0; --bit) {
			int wb = (sbyte)ws_b[bit];
			if (wb != 0) {
				int index = (wb >> 1) ^ (wb >> 31);
				PointAddVar(wb < 0, PRECOMP_BASE_WNAF[index], r, t);
			}
			int wb225 = (sbyte)ws_b[225 + bit];
			if (wb225 != 0) {
				int index = (wb225 >> 1) ^ (wb225 >> 31);
				PointAddVar(wb225 < 0, PRECOMP_BASE225_WNAF[index], r, t);
			}
			int wp = (sbyte)ws_p[bit];
			if (wp != 0) {
				int index = (wp >> 1) ^ (wp >> 31);
				PointAddVar(wp < 0, tp[index], r, t);
			}
			int wq = (sbyte)ws_q[bit];
			if (wq != 0) {
				int index = (wq >> 1) ^ (wq >> 31);
				PointAddVar(wq < 0, tq[index], r, t);
			}
			PointDouble(r, t);
		}
		// NOTE: Together with the final pointDouble of the loop, this clears the cofactor of 4
		PointDouble(r, t);
	}

	public static void Sign(byte[] sk, int skOff, byte[] ctx, byte[] m, int mOff, int mLen, byte[] sig, int sigOff) {
		byte phflag = 0x00;
		ImplSign(sk, skOff, ctx, phflag, m, mOff, mLen, sig, sigOff);
	}

	public static void Sign(byte[] sk, int skOff, byte[] pk, int pkOff, byte[] ctx, byte[] m, int mOff, int mLen, byte[] sig, int sigOff) {
		byte phflag = 0x00;
		ImplSign(sk, skOff, pk, pkOff, ctx, phflag, m, mOff, mLen, sig, sigOff);
	}

	public static void SignPrehash(byte[] sk, int skOff, byte[] ctx, byte[] ph, int phOff, byte[] sig, int sigOff) {
		byte phflag = 0x01;
		ImplSign(sk, skOff, ctx, phflag, ph, phOff, PrehashSize, sig, sigOff);
	}

	public static void SignPrehash(byte[] sk, int skOff, byte[] pk, int pkOff, byte[] ctx, byte[] ph, int phOff, byte[] sig, int sigOff) {
		byte phflag = 0x01;
		ImplSign(sk, skOff, pk, pkOff, ctx, phflag, ph, phOff, PrehashSize, sig, sigOff);
	}

	public static void SignPrehash(byte[] sk, int skOff, byte[] ctx, IXof ph, byte[] sig, int sigOff) {
		byte[] m = new byte[PrehashSize];
		if (PrehashSize != ph.OutputFinal(m, 0, PrehashSize)) {
			throw new System.ArgumentException("ph");
		}
		byte phflag = 0x01;
		ImplSign(sk, skOff, ctx, phflag, m, 0, m.Length, sig, sigOff);
	}

	public static void SignPrehash(byte[] sk, int skOff, byte[] pk, int pkOff, byte[] ctx, IXof ph, byte[] sig, int sigOff) {
		byte[] m = new byte[PrehashSize];
		if (PrehashSize != ph.OutputFinal(m, 0, PrehashSize)) {
			throw new System.ArgumentException("ph");
		}
		byte phflag = 0x01;
		ImplSign(sk, skOff, pk, pkOff, ctx, phflag, m, 0, m.Length, sig, sigOff);
	}

	public static bool ValidatePublicKeyFull(byte[] pk, int pkOff) {
		Arrays.ValidateSegment(pk, pkOff, PublicKeySize);
		byte[] A = Copy(pk, pkOff, PublicKeySize);
		if (!CheckPointFullVar(A)) {
			return false;
		}
		Ed448.PointAffine pA = new Ed448.PointAffine();
		if (!DecodePointVar(A, false, pA)) {
			return false;
		}
		return CheckPointOrderVar(pA);
	}

	public static Ed448.PublicPoint ValidatePublicKeyFullExport(byte[] pk, int pkOff) {
		Arrays.ValidateSegment(pk, pkOff, PublicKeySize);
		byte[] A = Copy(pk, pkOff, PublicKeySize);
		if (!CheckPointFullVar(A)) {
			return null;
		}
		Ed448.PointAffine pA = new Ed448.PointAffine();
		if (!DecodePointVar(A, false, pA)) {
			return null;
		}
		if (!CheckPointOrderVar(pA)) {
			return null;
		}
		return ExportPoint(pA);
	}

	public static bool ValidatePublicKeyPartial(byte[] pk, int pkOff) {
		Arrays.ValidateSegment(pk, pkOff, PublicKeySize);
		byte[] A = Copy(pk, pkOff, PublicKeySize);
		if (!CheckPointFullVar(A)) {
			return false;
		}
		Ed448.PointAffine pA = new Ed448.PointAffine();
		return DecodePointVar(A, false, pA);
	}

	public static Ed448.PublicPoint ValidatePublicKeyPartialExport(byte[] pk, int pkOff) {
		Arrays.ValidateSegment(pk, pkOff, PublicKeySize);
		byte[] A = Copy(pk, pkOff, PublicKeySize);
		if (!CheckPointFullVar(A)) {
			return null;
		}
		Ed448.PointAffine pA = new Ed448.PointAffine();
		if (!DecodePointVar(A, false, pA)) {
			return null;
		}
		return ExportPoint(pA);
	}

	public static bool Verify(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] ctx, byte[] m, int mOff, int mLen) {
		byte phflag = 0x00;
		return ImplVerify(sig, sigOff, pk, pkOff, ctx, phflag, m, mOff, mLen);
	}

	public static bool Verify(byte[] sig, int sigOff, Ed448.PublicPoint publicPoint, byte[] ctx, byte[] m, int mOff, int mLen) {
		byte phflag = 0x00;
		return ImplVerify(sig, sigOff, publicPoint, ctx, phflag, m, mOff, mLen);
	}

	public static bool VerifyPrehash(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] ctx, byte[] ph, int phOff) {
		byte phflag = 0x01;
		return ImplVerify(sig, sigOff, pk, pkOff, ctx, phflag, ph, phOff, PrehashSize);
	}

	public static bool VerifyPrehash(byte[] sig, int sigOff, Ed448.PublicPoint publicPoint, byte[] ctx, byte[] ph, int phOff) {
		byte phflag = 0x01;
		return ImplVerify(sig, sigOff, publicPoint, ctx, phflag, ph, phOff, PrehashSize);
	}

	public static bool VerifyPrehash(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] ctx, IXof ph) {
		byte[] m = new byte[PrehashSize];
		if (PrehashSize != ph.OutputFinal(m, 0, PrehashSize)) {
			throw new System.ArgumentException("ph");
		}
		byte phflag = 0x01;
		return ImplVerify(sig, sigOff, pk, pkOff, ctx, phflag, m, 0, m.Length);
	}

	public static bool VerifyPrehash(byte[] sig, int sigOff, Ed448.PublicPoint publicPoint, byte[] ctx, IXof ph) {
		byte[] m = new byte[PrehashSize];
		if (PrehashSize != ph.OutputFinal(m, 0, PrehashSize)) {
			throw new System.ArgumentException("ph");
		}
		byte phflag = 0x01;
		return ImplVerify(sig, sigOff, publicPoint, ctx, phflag, m, 0, m.Length);
	}

	/// <summary>
	/// The Elligator 2 map to this curve, as specified in
	/// <see href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</see> (section 6.8.2, with Z == -1).
	/// </summary>
	/// <remarks>
	/// A field element is given as 56 bytes and decoded as an X448 u-coordinate is
	/// (<see href="https://www.rfc-editor.org/rfc/rfc7748">RFC 7748</see>): little-endian, accepting values that are not
	/// fully reduced, so that every input is valid. Points are output in the same encoding as public keys. The
	/// calculations are constant time.
	/// </remarks>
	public abstract partial class Elligator2 {
		// The Montgomery curve (curve448) is v^2 == u^3 + A * u^2 + u
		internal const int C_A = 156326;

		internal const int FIELD_BYTES = 56;

		/// <summary>
		/// Map two field elements to a point in the prime-order subgroup: the sum of their Elligator 2 maps,
		/// followed by multiplication by the cofactor.
		/// </summary>
		/// <param name="fes">the two field elements, one after the other (112 bytes).</param>
		/// <param name="fesOff">the offset into <c>fes</c> at which the first one starts.</param>
		/// <param name="p">the buffer to receive the encoded point (<see cref="Ed448.PublicKeySize"/> bytes).</param>
		/// <param name="pOff">the offset into <c>p</c> at which to start writing.</param>
		public static void MapSumToSubgroup(byte[] fes, int fesOff, byte[] p, int pOff) {
			Arrays.ValidateSegment(fes, fesOff, FIELD_BYTES * 2);
			Arrays.ValidateSegment(p, pOff, POINT_BYTES);
			int[] u0 = ((int[])(object)X448Field.Create());
			int[] u1 = ((int[])(object)X448Field.Create());
			X448Field.Decode448(fes, fesOff, (uint[])(object)(u0), 0);
			X448Field.Decode448(fes, fesOff + FIELD_BYTES, (uint[])(object)(u1), 0);
			Ed448.PointProjective r = new Ed448.PointProjective();
			SumInit(u0, r);
			SumAdd(u1, r);
			SumFinish(r);
			if (0 == Ed448.EncodeResult(r, p, pOff)) {
				throw new System.InvalidOperationException();
			}
		}

		/// <summary>
		/// Map a field element to a point in the prime-order subgroup: the Elligator 2 map followed by
		/// multiplication by the cofactor.
		/// </summary>
		/// <param name="fe">the field element (56 bytes).</param>
		/// <param name="feOff">the offset into <c>fe</c> at which it starts.</param>
		/// <param name="p">the buffer to receive the encoded point (<see cref="Ed448.PublicKeySize"/> bytes).</param>
		/// <param name="pOff">the offset into <c>p</c> at which to start writing.</param>
		public static void MapToSubgroup(byte[] fe, int feOff, byte[] p, int pOff) {
			Arrays.ValidateSegment(fe, feOff, FIELD_BYTES);
			Arrays.ValidateSegment(p, pOff, POINT_BYTES);
			int[] u = ((int[])(object)X448Field.Create());
			X448Field.Decode448(fe, feOff, (uint[])(object)(u), 0);
			Ed448.PointProjective r = new Ed448.PointProjective();
			SumInit(u, r);
			SumFinish(r);
			if (0 == Ed448.EncodeResult(r, p, pOff)) {
				throw new System.InvalidOperationException();
			}
		}

		/// <summary>NOTE: Only for use by X448</summary>
		/// <remarks>
		/// The sum of the maps of two field elements, WITHOUT multiplication by the cofactor, as projective
		/// coordinates (x, y). The field elements are decoded ones (as from
		/// <see cref="X448Field.Decode448"/>).
		/// </remarks>
		public static void MapSumToCurveXY(X448.Friend friend, int[] u0, int[] u1, int[] x, int[] y) {
			if (null == friend) {
				throw new System.ArgumentNullException(null, "This method is only for use by X448");
			}
			Ed448.PointProjective r = new Ed448.PointProjective();
			SumInit(u0, r);
			SumAdd(u1, r);
			CopyResultXY(r, x, y);
		}

		/// <summary>NOTE: Only for use by X448</summary>
		/// <remarks>
		/// The map of a field element, WITHOUT multiplication by the cofactor, as projective coordinates (x, y). The
		/// field element is a decoded one (as from <see cref="X448Field.Decode448"/>).
		/// </remarks>
		public static void MapToCurveXY(X448.Friend friend, int[] u, int[] x, int[] y) {
			if (null == friend) {
				throw new System.ArgumentNullException(null, "This method is only for use by X448");
			}
			Ed448.PointProjective r = new Ed448.PointProjective();
			SumInit(u, r);
			CopyResultXY(r, x, y);
		}

		internal static void CopyResultXY(Ed448.PointProjective r, int[] x, int[] y) {
			/*
			 * checkPoint requires y != 0, which excludes the two points of order 4, (1, 0) and (-1, 0). That is safe
			 * here even though r has NOT been multiplied by the cofactor: r is in the image of the 4-isogeny from
			 * curve448 (or is the neutral element), and the dual isogeny would take a point of order 4 to the point
			 * of order 2 on curve448, which is not 4 times any point.
			 */
			if (0 == Ed448.CheckPoint(r)) {
				throw new System.InvalidOperationException();
			}
			X448Field.Copy((uint[])(object)(r.x), 0, (uint[])(object)(x), 0);
			X448Field.Copy((uint[])(object)(r.y), 0, (uint[])(object)(y), 0);
		}

		internal static void Map(int[] u, Ed448.PointProjective r) {
			/*
			 * The Elligator 2 map to the Montgomery curve (RFC 9380 6.7.1, with Z == -1), then the rational map to
			 * this curve (RFC 9380 6.8.2), which is the 4-isogeny of RFC 7748 4.2, in constant time. This follows the
			 * straight-line methods of RFC 9380 G.2.3 and G.2.4, rearranged to take the square root via
			 * F.sqrtRatio.
			 */
			int[] gx1 = ((int[])(object)X448Field.Create());
			int[] gxd = ((int[])(object)X448Field.Create());
			int[] one = ((int[])(object)X448Field.Create());
			int[] t = ((int[])(object)X448Field.Create());
			int[] tv1 = ((int[])(object)X448Field.Create());
			int[] xd = ((int[])(object)X448Field.Create());
			int[] xn = ((int[])(object)X448Field.Create());
			int[] y = ((int[])(object)X448Field.Create());
			int[] zero = ((int[])(object)X448Field.Create());
			X448Field.One((uint[])(object)(one));
			// tv1 = u^2, except in the exceptional case u^2 == 1 where it is set to zero
			X448Field.Sqr((uint[])(object)(u), (uint[])(object)(tv1));
			X448Field.Normalize((uint[])(object)(tv1));
			int isExceptional = X448Field.IsOne((uint[])(object)(tv1));
			X448Field.CMov(isExceptional, (uint[])(object)(zero), 0, (uint[])(object)(tv1), 0);
			// x1 = -A / xd, where xd = 1 - tv1
			X448Field.Sub((uint[])(object)(one), (uint[])(object)(tv1), (uint[])(object)(xd));
			// g(x1) = x1^3 + A * x1^2 + x1 = gx1 / gxd, where gx1 = -A * (A^2 * tv1 + xd^2), gxd = xd^3
			X448Field.Sqr((uint[])(object)(xd), (uint[])(object)(gxd));
			X448Field.Mul((uint[])(object)(tv1), unchecked((uint)(C_A)), (uint[])(object)(gx1));
			X448Field.Mul((uint[])(object)(gx1), unchecked((uint)(C_A)), (uint[])(object)(gx1));
			X448Field.Add((uint[])(object)(gx1), (uint[])(object)(gxd), (uint[])(object)(gx1));
			X448Field.Mul((uint[])(object)(gx1), unchecked((uint)(C_A)), (uint[])(object)(gx1));
			X448Field.Negate((uint[])(object)(gx1), (uint[])(object)(gx1));
			X448Field.Mul((uint[])(object)(gxd), (uint[])(object)(xd), (uint[])(object)(gxd));
			// y = sqrt(g(x1)) if g(x1) is square, otherwise y = sqrt(-g(x1))
			int isSquare = X448Field.SqrtRatio((uint[])(object)(gx1), (uint[])(object)(gxd), (uint[])(object)(y));
			// If not, x2 = -tv1 * x1 and g(x2) = -tv1 * g(x1), so that sqrt(g(x2)) = u * y (0 if exceptional)
			X448Field.Mul((uint[])(object)(y), (uint[])(object)(u), (uint[])(object)(t));
			X448Field.CMov(isExceptional, (uint[])(object)(zero), 0, (uint[])(object)(t), 0);
			X448Field.CMov(~isSquare, (uint[])(object)(t), 0, (uint[])(object)(y), 0);
			// xn = -A if g(x1) is square, otherwise xn = A * tv1
			X448Field.Negate((uint[])(object)(one), (uint[])(object)(t));
			X448Field.CMov(~isSquare, (uint[])(object)(tv1), 0, (uint[])(object)(t), 0);
			X448Field.Mul((uint[])(object)(t), unchecked((uint)(C_A)), (uint[])(object)(xn));
			// Fix the sign of y: sgn0(y) == 1 for x1, sgn0(y) == 0 for x2
			X448Field.Normalize((uint[])(object)(y));
			X448Field.CNegate((y[0] ^ isSquare) & 1, (uint[])(object)(y));
			/*
			 * The 4-isogeny (xn / xd, y) -> (exn / exd, eyn / eyd), where:
			 *     exn = 4 * y * (xn^2 - xd^2) * xd^2
			 *     exd = (4 * y^2 + 1) * xd^4 + (xn^2 - 2 * xd^2) * xn^2
			 *     eyn = (4 * y^2 - 1) * xn * xd^4 - (xn^2 - 2 * xd^2) * xn^3
			 *     eyd = (xn^2 - 2 * xd^2) * xn^3 + xn * xd^4 - 2 * (xn^2 + xd^2) * xd^3 * y^2
			 */
			int[] exd = ((int[])(object)X448Field.Create());
			int[] exn = ((int[])(object)X448Field.Create());
			int[] eyd = ((int[])(object)X448Field.Create());
			int[] eyn = ((int[])(object)X448Field.Create());
			int[] tv2 = ((int[])(object)X448Field.Create());
			int[] tv3 = ((int[])(object)X448Field.Create());
			int[] tv4 = ((int[])(object)X448Field.Create());
			int[] xd2 = ((int[])(object)X448Field.Create());
			int[] xd4 = ((int[])(object)X448Field.Create());
			int[] xn2 = ((int[])(object)X448Field.Create());
			int[] yn2 = ((int[])(object)X448Field.Create());
			X448Field.Sqr((uint[])(object)(xn), (uint[])(object)(xn2));
			X448Field.Sqr((uint[])(object)(xd), (uint[])(object)(xd2));
			X448Field.Sqr((uint[])(object)(xd2), (uint[])(object)(xd4));
			X448Field.Sqr((uint[])(object)(y), (uint[])(object)(yn2));
			X448Field.Sub((uint[])(object)(xn2), (uint[])(object)(xd2), (uint[])(object)(exn));
			X448Field.Sub((uint[])(object)(exn), (uint[])(object)(xd2), (uint[])(object)(tv2));
			X448Field.Mul((uint[])(object)(exn), (uint[])(object)(xd2), (uint[])(object)(exn));
			X448Field.Mul((uint[])(object)(exn), (uint[])(object)(y), (uint[])(object)(exn));
			X448Field.Mul((uint[])(object)(exn), unchecked((uint)(4)), (uint[])(object)(exn));
			X448Field.Mul((uint[])(object)(tv2), (uint[])(object)(xn2), (uint[])(object)(tv2));
			X448Field.Mul((uint[])(object)(yn2), unchecked((uint)(4)), (uint[])(object)(tv3));
			X448Field.Add((uint[])(object)(tv3), (uint[])(object)(one), (uint[])(object)(t));
			X448Field.Mul((uint[])(object)(t), (uint[])(object)(xd4), (uint[])(object)(t));
			X448Field.Add((uint[])(object)(t), (uint[])(object)(tv2), (uint[])(object)(exd));
			X448Field.Mul((uint[])(object)(tv2), (uint[])(object)(xn), (uint[])(object)(tv2));
			X448Field.Mul((uint[])(object)(xn), (uint[])(object)(xd4), (uint[])(object)(tv4));
			X448Field.Sub((uint[])(object)(tv3), (uint[])(object)(one), (uint[])(object)(eyn));
			X448Field.Mul((uint[])(object)(eyn), (uint[])(object)(tv4), (uint[])(object)(eyn));
			X448Field.Sub((uint[])(object)(eyn), (uint[])(object)(tv2), (uint[])(object)(eyn));
			X448Field.Add((uint[])(object)(xn2), (uint[])(object)(xd2), (uint[])(object)(t));
			X448Field.Mul((uint[])(object)(t), (uint[])(object)(xd2), (uint[])(object)(t));
			X448Field.Mul((uint[])(object)(t), (uint[])(object)(xd), (uint[])(object)(t));
			X448Field.Add((uint[])(object)(yn2), (uint[])(object)(yn2), (uint[])(object)(yn2));
			X448Field.Mul((uint[])(object)(t), (uint[])(object)(yn2), (uint[])(object)(t));
			X448Field.Add((uint[])(object)(tv2), (uint[])(object)(tv4), (uint[])(object)(eyd));
			X448Field.Sub((uint[])(object)(eyd), (uint[])(object)(t), (uint[])(object)(eyd));
			X448Field.Mul((uint[])(object)(exn), (uint[])(object)(eyd), (uint[])(object)(r.x));
			X448Field.Mul((uint[])(object)(eyn), (uint[])(object)(exd), (uint[])(object)(r.y));
			X448Field.Mul((uint[])(object)(exd), (uint[])(object)(eyd), (uint[])(object)(r.z));
			// Where either denominator is zero, the result is the neutral element
			X448Field.Normalize((uint[])(object)(r.z));
			int isNeutral = X448Field.IsZero((uint[])(object)(r.z));
			X448Field.CMov(isNeutral, (uint[])(object)(zero), 0, (uint[])(object)(r.x), 0);
			X448Field.CMov(isNeutral, (uint[])(object)(one), 0, (uint[])(object)(r.y), 0);
			X448Field.CMov(isNeutral, (uint[])(object)(one), 0, (uint[])(object)(r.z), 0);
		}

		/*
		 * A sum of maps is accumulated in r by sumInit (for the first, or only, field element), then sumAdd for each
		 * further one, then sumFinish to clear the cofactor.
		 */
		internal static void SumAdd(int[] u, Ed448.PointProjective r) {
			Ed448.PointProjective q = new Ed448.PointProjective();
			Ed448.PointTemp t = new Ed448.PointTemp();
			Map(u, q);
			Ed448.PointAdd(q, r, t);
		}

		internal static void SumFinish(Ed448.PointProjective r) {
			// Clear the cofactor
			Ed448.PointTemp t = new Ed448.PointTemp();
			Ed448.PointDouble(r, t);
			Ed448.PointDouble(r, t);
		}

		internal static void SumInit(int[] u, Ed448.PointProjective r) {
			Map(u, r);
		}
	}
}

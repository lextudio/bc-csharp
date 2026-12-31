namespace Org.BouncyCastle.Math.EC.Rfc8032;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Interleave = Org.BouncyCastle.Math.Raw.Interleave;
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using X25519 = Org.BouncyCastle.Math.EC.Rfc7748.X25519;
using X25519Field = Org.BouncyCastle.Math.EC.Rfc7748.X25519Field;

/// <summary>
/// A low-level implementation of the Ed25519, Ed25519ctx, and Ed25519ph instantiations of the Edwards-Curve
/// Digital Signature Algorithm specified in <see href="https://www.rfc-editor.org/rfc/rfc8032">RFC 8032</see>.
/// </summary>
/// <remarks>
/// <para>
/// The implementation strategy is mostly drawn from <see href="https://ia.cr/2012/309"> Mike Hamburg, "Fast and
/// compact elliptic-curve cryptography"</see>, notably the "signed multi-comb" algorithm (for scalar
/// multiplication by a fixed point), the "half Niels coordinates" (for precomputed points), and the
/// "extensible coordinates" (for accumulators). Standard
/// <see href="https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html">extended coordinates</see> are used
/// during precomputations, needing only a single extra point addition formula.
/// </para><para>
/// Algorithm map.
/// </para><list type="bullet">
///   <item><description>Key generation — <c>generatePrivateKey</c> returns a 32-byte seed;
///       <c>generatePublicKey</c> (via <c>scalarMultBaseEncoded</c>) computes
///       <c>A = s * B</c> where <c>s</c> is the SHA-512-expanded clamped secret scalar (RFC 8032
///       sec. 5.1.5), using the constant-time signed multi-comb <c>scalarMultBase</c>.</description></item>
///   <item><description>Signing — <c>sign</c> computes <c>R = r * B</c> (signed multi-comb) where
///       <c>r = SHA-512(prefix || M) mod L</c>, then <c>S = (r + k * s) mod L</c> (RFC 8032
///       sec. 5.1.6). Reduction modulo <c>L</c> uses <c>Scalar25519.reduce512</c> (Barrett-style,
///       straight-line). No variable-base scalar multiplication is performed.</description></item>
///   <item><description>Verification — <c>verify</c> uses the basis reduction algorithm of
///       <see href="https://ia.cr/2020/454">Pornin</see> via <c>Scalar25519.reduceBasisVar</c> then evaluates the
///       combined relation with Strauss-Shamir's trick in <c>scalarMultStraus128Var</c>. Both routines are
///       deliberately variable-time and operate only on public material (signature, message, public key).</description></item>
///   <item><description>Coordinates — the precomputed base-point comb table lives in
///       <see href="https://ia.cr/2012/309">half-Niels</see> form; signing-side accumulators use extensible
///       (twisted Edwards) coordinates so each step needs only one extra point-addition formula.
///       Verification re-uses projective extended coordinates throughout.</description></item>
/// </list>
/// <para>
/// Side-channel scope. The signing path (which operates on the secret seed, the derived secret
/// scalar, and the secret per-message nonce) is written to be constant-time at the Java level: the comb
/// <c>scalarMultBase</c> walks all precomputed entries via mask-based <c>cmov</c> rather than a
/// secret-indexed array load, conditional sign application uses XOR-with-mask <c>cnegate</c>, scalar
/// recoding via <c>toSignedDigits</c> uses mask-driven <c>caddTo</c>, and <c>Scalar25519.reduce512</c>
/// is fully unrolled straight-line arithmetic. This is sufficient against a remote network timing attacker
/// but is not a substitute for a constant-time native implementation against a co-located
/// cache-line-resolution adversary — JVM-level timing variance from JIT, GC and cache eviction is not
/// addressable in pure Java. Verification routines (those suffixed <c>Var</c>) are deliberately
/// variable-time and operate only on public material.</para>
/// </remarks>
public abstract partial class Ed25519 {
	// -x^2 + y^2 == 1 + 0x52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3 * x^2 * y^2
	public sealed partial class Variant {
		public const int Ed25519 = 0;

		public const int Ed25519ctx = 1;

		public const int Ed25519ph = 2;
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

	internal partial class F : X25519Field {
	}

	private const int COORD_INTS = 8;

	private const int POINT_BYTES = COORD_INTS * 4;

	private const int SCALAR_INTS = 8;

	private const int SCALAR_BYTES = SCALAR_INTS * 4;

	private const int DIGEST_SIZE = 64;

	public static readonly int PrehashSize = DIGEST_SIZE;

	public static readonly int PublicKeySize = POINT_BYTES;

	public static readonly int SecretKeySize = 32;

	public static readonly int SignatureSize = POINT_BYTES + SCALAR_BYTES;

	// "SigEd25519 no Ed25519 collisions"
	private static readonly byte[] DOM2_PREFIX = new byte[] { 0x53, 0x69, 0x67, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x20, 0x6e, 0x6f, 0x20, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x20, 0x63, 0x6f, 0x6c, 0x6c, 0x69, 0x73, 0x69, 0x6f, 0x6e, 0x73 };

	private static readonly int[] P = new int[] { unchecked((int)0xFFFFFFED), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), unchecked((int)0xFFFFFFFF), 0x7FFFFFFF };

	private static readonly int[] ORDER8_y1 = new int[] { 0x706A17C7, 0x4FD84D3D, 0x760B3CBA, 0x0F67100D, unchecked((int)0xFA53202A), unchecked((int)0xC6CC392C), 0x77FDC74E, 0x7A03AC92 };

	private static readonly int[] ORDER8_y2 = new int[] { unchecked((int)0x8F95E826), unchecked((int)0xB027B2C2), unchecked((int)0x89F4C345), unchecked((int)0xF098EFF2), 0x05ACDFD5, 0x3933C6D3, unchecked((int)0x880238B1), 0x05FC536D };

	private static readonly int[] B_x = new int[] { 0x0325D51A, 0x018B5823, 0x007B2C95, 0x0304A92D, 0x00D2598E, 0x01D6DC5C, 0x01388C7F, 0x013FEC0A, 0x029E6B72, 0x0042D26D };

	private static readonly int[] B_y = new int[] { 0x02666658, 0x01999999, 0x00666666, 0x03333333, 0x00CCCCCC, 0x02666666, 0x01999999, 0x00666666, 0x03333333, 0x00CCCCCC };

	// 2^128 * B
	private static readonly int[] B128_x = new int[] { 0x00B7E824, 0x0011EB98, 0x003E5FC8, 0x024E1739, 0x0131CD0B, 0x014E29A0, 0x034E6138, 0x0132C952, 0x03F9E22F, 0x00984F5F };

	private static readonly int[] B128_y = new int[] { 0x03F5A66B, 0x02AF4452, 0x0049E5BB, 0x00F28D26, 0x0121A17C, 0x02C29C3A, 0x0047AD89, 0x0087D95F, 0x0332936E, 0x00BE5933 };

	// Note that d == -121665/121666
	private static readonly int[] C_d = new int[] { 0x035978A3, 0x02D37284, 0x018AB75E, 0x026A0A0E, 0x0000E014, 0x0379E898, 0x01D01E5D, 0x01E738CC, 0x03715B7F, 0x00A406D9 };

	private static readonly int[] C_d2 = new int[] { 0x02B2F159, 0x01A6E509, 0x01156EBD, 0x00D4141D, 0x0001C029, 0x02F3D130, 0x03A03CBB, 0x01CE7198, 0x02E2B6FF, 0x00480DB3 };

	private static readonly int[] C_d4 = new int[] { 0x0165E2B2, 0x034DCA13, 0x002ADD7A, 0x01A8283B, 0x00038052, 0x01E7A260, 0x03407977, 0x019CE331, 0x01C56DFF, 0x00901B67 };

	//    private static final int WNAF_WIDTH = 5;
	private const int WNAF_WIDTH_128 = 4;

	private const int WNAF_WIDTH_BASE = 6;

	// scalarMultBase is hard-coded for these values of blocks, teeth, spacing so they can't be freely changed
	private const int PRECOMP_BLOCKS = 8;

	private const int PRECOMP_TEETH = 4;

	private const int PRECOMP_SPACING = 8;

	private const int PRECOMP_RANGE = PRECOMP_BLOCKS * PRECOMP_TEETH * PRECOMP_SPACING;

	// range == 256
	private const int PRECOMP_POINTS = 1 << (PRECOMP_TEETH - 1);

	private const int PRECOMP_MASK = PRECOMP_POINTS - 1;

	private static readonly object PRECOMP_LOCK = new object();

	private static Ed25519.PointPrecomp[] PRECOMP_BASE_WNAF = null;

	private static Ed25519.PointPrecomp[] PRECOMP_BASE128_WNAF = null;

	private static int[] PRECOMP_BASE_COMB = null;

	internal partial class PointAccum {
		internal int[] x = X25519Field.Create();

		internal int[] y = X25519Field.Create();

		internal int[] z = X25519Field.Create();

		internal int[] u = X25519Field.Create();

		internal int[] v = X25519Field.Create();
	}

	internal partial class PointAffine {
		internal int[] x = X25519Field.Create();

		internal int[] y = X25519Field.Create();
	}

	internal partial class PointExtended {
		internal int[] x = X25519Field.Create();

		internal int[] y = X25519Field.Create();

		internal int[] z = X25519Field.Create();

		internal int[] t = X25519Field.Create();
	}

	internal partial class PointPrecomp {
		internal int[] ymx_h = X25519Field.Create();

		// (y - x)/2
		internal int[] ypx_h = X25519Field.Create();

		// (y + x)/2
		internal int[] xyd = X25519Field.Create();
	}

	internal partial class PointPrecompZ {
		internal int[] ymx_h = X25519Field.Create();

		// (y - x)/2
		internal int[] ypx_h = X25519Field.Create();

		// (y + x)/2
		internal int[] xyd = X25519Field.Create();

		// x.y.d
		internal int[] z = X25519Field.Create();
	}

	// Temp space to avoid allocations in point formulae.
	internal partial class PointTemp {
		internal int[] r0 = X25519Field.Create();

		internal int[] r1 = X25519Field.Create();
	}

	private static byte[] CalculateS(byte[] r, byte[] k, byte[] s) {
		int[] t = new int[SCALAR_INTS * 2];
		Scalar25519.Decode(r, t);
		int[] u = new int[SCALAR_INTS];
		Scalar25519.Decode(k, u);
		int[] v = new int[SCALAR_INTS];
		Scalar25519.Decode(s, v);
		Nat256.MulAddTo((uint[])(object)(u), (uint[])(object)(v), (uint[])(object)(t));
		byte[] result = new byte[SCALAR_BYTES * 2];
		Codec.Encode32((uint[])(object)(t), 0, t.Length, result, 0);
		return Scalar25519.Reduce512(result);
	}

	private static bool CheckContextVar(byte[] ctx, byte phflag) {
		return ctx == null && phflag == 0x00 || ctx != null && ctx.Length < 256;
	}

	private static int CheckPoint(Ed25519.PointAffine p) {
		int[] t = X25519Field.Create();
		int[] u = X25519Field.Create();
		int[] v = X25519Field.Create();
		X25519Field.Sqr(p.x, u);
		X25519Field.Sqr(p.y, v);
		X25519Field.Mul(u, v, t);
		X25519Field.Sub(u, v, u);
		X25519Field.Mul(t, C_d, t);
		X25519Field.AddOne(t);
		X25519Field.Add(t, u, t);
		X25519Field.Normalize(t);
		X25519Field.Normalize(v);
		return X25519Field.IsZero(t) & ~X25519Field.IsZero(v);
	}

	private static int CheckPoint(Ed25519.PointAccum p) {
		int[] t = X25519Field.Create();
		int[] u = X25519Field.Create();
		int[] v = X25519Field.Create();
		int[] w = X25519Field.Create();
		X25519Field.Sqr(p.x, u);
		X25519Field.Sqr(p.y, v);
		X25519Field.Sqr(p.z, w);
		X25519Field.Mul(u, v, t);
		X25519Field.Sub(u, v, u);
		X25519Field.Mul(u, w, u);
		X25519Field.Sqr(w, w);
		X25519Field.Mul(t, C_d, t);
		X25519Field.Add(t, w, t);
		X25519Field.Add(t, u, t);
		X25519Field.Normalize(t);
		X25519Field.Normalize(v);
		X25519Field.Normalize(w);
		return X25519Field.IsZero(t) & ~X25519Field.IsZero(v) & ~X25519Field.IsZero(w);
	}

	private static bool CheckPointFullVar(byte[] p) {
		int y7 = unchecked((int)(Codec.Decode32(p, 28))) & 0x7FFFFFFF;
		int t0 = y7;
		int t1 = y7 ^ P[7];
		int t2 = y7 ^ ORDER8_y1[7];
		int t3 = y7 ^ ORDER8_y2[7];
		for (int i = COORD_INTS - 2; i > 0; --i) {
			int yi = unchecked((int)(Codec.Decode32(p, i * 4)));
			t0 |= yi;
			t1 |= yi ^ P[i];
			t2 |= yi ^ ORDER8_y1[i];
			t3 |= yi ^ ORDER8_y2[i];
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
		t2 |= y0 ^ ORDER8_y1[0];
		t3 |= y0 ^ ORDER8_y2[0];
		// Reject order 8 points
		return (t2 != 0) & (t3 != 0);
	}

	private static bool CheckPointOrderVar(Ed25519.PointAffine p) {
		Ed25519.PointAccum r = new Ed25519.PointAccum();
		ScalarMultOrderVar(p, r);
		return NormalizeToNeutralElementVar(r);
	}

	private static bool CheckPointVar(byte[] p) {
		if ((unchecked((int)(Codec.Decode32(p, 28))) & 0x7FFFFFFF) < P[7]) {
			return true;
		}
		int[] t = new int[COORD_INTS];
		Codec.Decode32(p, 0, (uint[])(object)(t), 0, COORD_INTS);
		t[COORD_INTS - 1] &= 0x7FFFFFFF;
		return !Nat256.Gte((uint[])(object)(t), (uint[])(object)(P));
	}

	private static byte[] Copy(byte[] buf, int off, int len) {
		byte[] result = new byte[len];
		JavaSystem.Arraycopy(buf, off, result, 0, len);
		return result;
	}

	private static IDigest CreateDigest() {
		IDigest d = new Sha512Digest();
		if (d.GetDigestSize() != DIGEST_SIZE) {
			throw new System.InvalidOperationException();
		}
		return d;
	}

	public static IDigest CreatePrehash() {
		return CreateDigest();
	}

	private static bool DecodePointVar(byte[] p, bool negate, Ed25519.PointAffine r) {
		int x_0 = (p[POINT_BYTES - 1] & 0x80) >>> 7;
		X25519Field.Decode255(p, r.y);
		X25519Field.Normalize(r.y);
		// Defensive for current usage, kept for clarity
		int[] u = X25519Field.Create();
		int[] v = X25519Field.Create();
		X25519Field.Sqr(r.y, u);
		X25519Field.Mul(C_d, u, v);
		X25519Field.SubOne(u);
		X25519Field.AddOne(v);
		if (!X25519Field.SqrtRatioVar(u, v, r.x)) {
			return false;
		}
		X25519Field.Normalize(r.x);
		if (x_0 == 1 && X25519Field.IsZeroVar(r.x)) {
			return false;
		}
		if (negate ^ (x_0 != (r.x[0] & 1))) {
			X25519Field.Negate(r.x, r.x);
			X25519Field.Normalize(r.x);
		}
		return true;
	}

	private static void Dom2(IDigest d, byte phflag, byte[] ctx) {
		//        assert ctx != null;
		int n = DOM2_PREFIX.Length;
		byte[] t = new byte[n + 2 + ctx.Length];
		JavaSystem.Arraycopy(DOM2_PREFIX, 0, t, 0, n);
		t[n] = phflag;
		t[n + 1] = (byte)ctx.Length;
		JavaSystem.Arraycopy(ctx, 0, t, n + 2, ctx.Length);
		d.BlockUpdate(t, 0, t.Length);
	}

	private static void EncodePoint(Ed25519.PointAffine p, byte[] r, int rOff) {
		X25519Field.Encode(p.y, r, rOff);
		r[rOff + POINT_BYTES - 1] = unchecked((byte)(r[rOff + POINT_BYTES - 1] | ((p.x[0] & 1) << 7)));
	}

	public static void EncodePublicPoint(Ed25519.PublicPoint publicPoint, byte[] pk, int pkOff) {
		if (publicPoint == null) {
			throw new System.ArgumentNullException(null, "'publicPoint' cannot be null");
		}
		Arrays.ValidateSegment(pk, pkOff, PublicKeySize);
		X25519Field.Encode(publicPoint.data, X25519Field.Size, pk, pkOff);
		pk[pkOff + POINT_BYTES - 1] = unchecked((byte)(pk[pkOff + POINT_BYTES - 1] | ((publicPoint.data[0] & 1) << 7)));
	}

	private static int EncodeResult(Ed25519.PointAccum p, byte[] r, int rOff) {
		Ed25519.PointAffine q = new Ed25519.PointAffine();
		NormalizeToAffine(p, q);
		int result = CheckPoint(q);
		EncodePoint(q, r, rOff);
		return result;
	}

	private static void ExpandPrivateKey(IDigest d, byte[] sk, int skOff, byte[] h, int hOff) {
		d.BlockUpdate(sk, skOff, SecretKeySize);
		d.DoFinal(h, hOff);
	}

	private static Ed25519.PublicPoint ExportPoint(Ed25519.PointAffine p) {
		int[] data = new int[X25519Field.Size * 2];
		X25519Field.Copy(p.x, 0, data, 0);
		X25519Field.Copy(p.y, 0, data, X25519Field.Size);
		return new Ed25519.PublicPoint(data);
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
		byte[] h = new byte[DIGEST_SIZE];
		ExpandPrivateKey(CreateDigest(), sk, skOff, h, 0);
		byte[] s = new byte[SCALAR_BYTES];
		PruneScalar(h, 0, s);
		ScalarMultBaseEncoded(s, pk, pkOff);
	}

	public static Ed25519.PublicPoint GeneratePublicKey(byte[] sk, int skOff) {
		Arrays.ValidateSegment(sk, skOff, SecretKeySize);
		byte[] h = new byte[DIGEST_SIZE];
		ExpandPrivateKey(CreateDigest(), sk, skOff, h, 0);
		return GeneratePublicPoint(h, 0);
	}

	private static Ed25519.PublicPoint GeneratePublicPoint(byte[] h, int hOff) {
		byte[] s = new byte[SCALAR_BYTES];
		PruneScalar(h, hOff, s);
		Ed25519.PointAccum p = new Ed25519.PointAccum();
		ScalarMultBase(s, p);
		Ed25519.PointAffine q = new Ed25519.PointAffine();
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

	private static void GroupCombBits(int[] n) {
		/*
		 * Because we are using 4 teeth and 8 spacing, each limb of n corresponds to one of the 8 blocks.
		 * Therefore we can efficiently group the bits for each comb position using a (double) shuffle.
		 */
		for (int i = 0; i < n.Length; ++i) {
			n[i] = unchecked((int)(Interleave.Shuffle2(unchecked((uint)(n[i])))));
		}
	}

	private static void ImplSign(IDigest d, byte[] h, byte[] s, byte[] pk, int pkOff, byte[] ctx, byte phflag, byte[] m, int mOff, int mLen, byte[] sig, int sigOff) {
		if (ctx != null) {
			Dom2(d, phflag, ctx);
		}
		d.BlockUpdate(h, SCALAR_BYTES, SCALAR_BYTES);
		d.BlockUpdate(m, mOff, mLen);
		d.DoFinal(h, 0);
		byte[] r = Scalar25519.Reduce512(h);
		byte[] R = new byte[POINT_BYTES];
		ScalarMultBaseEncoded(r, R, 0);
		if (ctx != null) {
			Dom2(d, phflag, ctx);
		}
		d.BlockUpdate(R, 0, POINT_BYTES);
		d.BlockUpdate(pk, pkOff, POINT_BYTES);
		d.BlockUpdate(m, mOff, mLen);
		d.DoFinal(h, 0);
		byte[] k = Scalar25519.Reduce512(h);
		byte[] S = CalculateS(r, k, s);
		JavaSystem.Arraycopy(R, 0, sig, sigOff, POINT_BYTES);
		JavaSystem.Arraycopy(S, 0, sig, sigOff + POINT_BYTES, SCALAR_BYTES);
	}

	private static void ImplSign(byte[] sk, int skOff, byte[] ctx, byte phflag, byte[] m, int mOff, int mLen, byte[] sig, int sigOff) {
		if (!CheckContextVar(ctx, phflag)) {
			throw new System.ArgumentException("ctx");
		}
		IDigest d = CreateDigest();
		byte[] h = new byte[DIGEST_SIZE];
		ExpandPrivateKey(d, sk, skOff, h, 0);
		byte[] s = new byte[SCALAR_BYTES];
		PruneScalar(h, 0, s);
		byte[] pk = new byte[POINT_BYTES];
		ScalarMultBaseEncoded(s, pk, 0);
		ImplSign(d, h, s, pk, 0, ctx, phflag, m, mOff, mLen, sig, sigOff);
	}

	private static void ImplSign(byte[] sk, int skOff, byte[] pk, int pkOff, byte[] ctx, byte phflag, byte[] m, int mOff, int mLen, byte[] sig, int sigOff) {
		if (!CheckContextVar(ctx, phflag)) {
			throw new System.ArgumentException("ctx");
		}
		IDigest d = CreateDigest();
		byte[] h = new byte[DIGEST_SIZE];
		ExpandPrivateKey(d, sk, skOff, h, 0);
		byte[] s = new byte[SCALAR_BYTES];
		PruneScalar(h, 0, s);
		ImplSign(d, h, s, pk, pkOff, ctx, phflag, m, mOff, mLen, sig, sigOff);
	}

	private static bool ImplVerify(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] ctx, byte phflag, byte[] m, int mOff, int mLen) {
		if (!CheckContextVar(ctx, phflag)) {
			throw new System.ArgumentException("ctx");
		}
		byte[] R = Copy(sig, sigOff, POINT_BYTES);
		byte[] S = Copy(sig, sigOff + POINT_BYTES, SCALAR_BYTES);
		byte[] A = Copy(pk, pkOff, PublicKeySize);
		if (!CheckPointVar(R)) {
			return false;
		}
		int[] nS = new int[SCALAR_INTS];
		if (!Scalar25519.CheckVar(S, nS)) {
			return false;
		}
		if (!CheckPointFullVar(A)) {
			return false;
		}
		Ed25519.PointAffine pR = new Ed25519.PointAffine();
		if (!DecodePointVar(R, true, pR)) {
			return false;
		}
		Ed25519.PointAffine pA = new Ed25519.PointAffine();
		if (!DecodePointVar(A, true, pA)) {
			return false;
		}
		IDigest d = CreateDigest();
		byte[] h = new byte[DIGEST_SIZE];
		if (ctx != null) {
			Dom2(d, phflag, ctx);
		}
		d.BlockUpdate(R, 0, POINT_BYTES);
		d.BlockUpdate(A, 0, POINT_BYTES);
		d.BlockUpdate(m, mOff, mLen);
		d.DoFinal(h, 0);
		byte[] k = Scalar25519.Reduce512(h);
		int[] nA = new int[SCALAR_INTS];
		Scalar25519.Decode(k, nA);
		int[] v0 = new int[4];
		int[] v1 = new int[4];
		if (!Scalar25519.ReduceBasisVar(nA, v0, v1)) {
			throw new System.InvalidOperationException();
		}
		Scalar25519.Multiply128Var(nS, v1, nS);
		Ed25519.PointAccum pZ = new Ed25519.PointAccum();
		ScalarMultStraus128Var(nS, v0, pA, v1, pR, pZ);
		return NormalizeToNeutralElementVar(pZ);
	}

	private static bool ImplVerify(byte[] sig, int sigOff, Ed25519.PublicPoint publicPoint, byte[] ctx, byte phflag, byte[] m, int mOff, int mLen) {
		if (!CheckContextVar(ctx, phflag)) {
			throw new System.ArgumentException("ctx");
		}
		byte[] R = Copy(sig, sigOff, POINT_BYTES);
		byte[] S = Copy(sig, sigOff + POINT_BYTES, SCALAR_BYTES);
		if (!CheckPointVar(R)) {
			return false;
		}
		int[] nS = new int[SCALAR_INTS];
		if (!Scalar25519.CheckVar(S, nS)) {
			return false;
		}
		Ed25519.PointAffine pR = new Ed25519.PointAffine();
		if (!DecodePointVar(R, true, pR)) {
			return false;
		}
		Ed25519.PointAffine pA = new Ed25519.PointAffine();
		X25519Field.Negate(publicPoint.data, pA.x);
		X25519Field.Copy(publicPoint.data, X25519Field.Size, pA.y, 0);
		byte[] A = new byte[PublicKeySize];
		EncodePublicPoint(publicPoint, A, 0);
		IDigest d = CreateDigest();
		byte[] h = new byte[DIGEST_SIZE];
		if (ctx != null) {
			Dom2(d, phflag, ctx);
		}
		d.BlockUpdate(R, 0, POINT_BYTES);
		d.BlockUpdate(A, 0, POINT_BYTES);
		d.BlockUpdate(m, mOff, mLen);
		d.DoFinal(h, 0);
		byte[] k = Scalar25519.Reduce512(h);
		int[] nA = new int[SCALAR_INTS];
		Scalar25519.Decode(k, nA);
		int[] v0 = new int[4];
		int[] v1 = new int[4];
		if (!Scalar25519.ReduceBasisVar(nA, v0, v1)) {
			throw new System.InvalidOperationException();
		}
		Scalar25519.Multiply128Var(nS, v1, nS);
		Ed25519.PointAccum pZ = new Ed25519.PointAccum();
		ScalarMultStraus128Var(nS, v0, pA, v1, pR, pZ);
		return NormalizeToNeutralElementVar(pZ);
	}

	private static void InvertDoubleZs(Ed25519.PointExtended[] points) {
		int count = points.Length;
		int[] cs = X25519Field.CreateTable(count);
		int[] u = X25519Field.Create();
		X25519Field.Copy(points[0].z, 0, u, 0);
		X25519Field.Copy(u, 0, cs, 0);
		int i = 0;
		while (++i < count) {
			X25519Field.Mul(u, points[i].z, u);
			X25519Field.Copy(u, 0, cs, i * X25519Field.Size);
		}
		X25519Field.Add(u, u, u);
		X25519Field.InvVar(u, u);
		--i;
		int[] t = X25519Field.Create();
		while (i > 0) {
			int j = i--;
			X25519Field.Copy(cs, i * X25519Field.Size, t, 0);
			X25519Field.Mul(t, u, t);
			X25519Field.Mul(u, points[j].z, u);
			X25519Field.Copy(t, 0, points[j].z, 0);
		}
		X25519Field.Copy(u, 0, points[0].z, 0);
	}

	private static void NormalizeToAffine(Ed25519.PointAccum p, Ed25519.PointAffine r) {
		X25519Field.Inv(p.z, r.y);
		X25519Field.Mul(r.y, p.x, r.x);
		X25519Field.Mul(r.y, p.y, r.y);
		X25519Field.Normalize(r.x);
		X25519Field.Normalize(r.y);
	}

	private static bool NormalizeToNeutralElementVar(Ed25519.PointAccum p) {
		X25519Field.Normalize(p.x);
		X25519Field.Normalize(p.y);
		X25519Field.Normalize(p.z);
		return X25519Field.IsZeroVar(p.x) && !X25519Field.IsZeroVar(p.y) && X25519Field.AreEqualVar(p.y, p.z);
	}

	private static void PointAdd(Ed25519.PointExtended p, Ed25519.PointExtended q, Ed25519.PointExtended r, Ed25519.PointTemp t) {
		// p may ref the same point as r (or q), but q may not ref the same point as r.
		//        assert q != r;
		int[] a = r.x;
		int[] b = r.y;
		int[] c = t.r0;
		int[] d = t.r1;
		int[] e = a;
		int[] f = c;
		int[] g = d;
		int[] h = b;
		X25519Field.Apm(p.y, p.x, b, a);
		X25519Field.Apm(q.y, q.x, d, c);
		X25519Field.Mul(a, c, a);
		X25519Field.Mul(b, d, b);
		X25519Field.Mul(p.t, q.t, c);
		X25519Field.Mul(c, C_d2, c);
		X25519Field.Add(p.z, p.z, d);
		X25519Field.Mul(d, q.z, d);
		X25519Field.Apm(b, a, h, e);
		X25519Field.Apm(d, c, g, f);
		X25519Field.Mul(e, h, r.t);
		X25519Field.Mul(f, g, r.z);
		X25519Field.Mul(e, f, r.x);
		X25519Field.Mul(h, g, r.y);
	}

	private static void PointAdd(Ed25519.PointPrecomp p, Ed25519.PointAccum r, Ed25519.PointTemp t) {
		int[] a = r.x;
		int[] b = r.y;
		int[] c = t.r0;
		int[] e = r.u;
		int[] f = a;
		int[] g = b;
		int[] h = r.v;
		X25519Field.Apm(r.y, r.x, b, a);
		X25519Field.Mul(a, p.ymx_h, a);
		X25519Field.Mul(b, p.ypx_h, b);
		X25519Field.Mul(r.u, r.v, c);
		X25519Field.Mul(c, p.xyd, c);
		X25519Field.Apm(b, a, h, e);
		X25519Field.Apm(r.z, c, g, f);
		X25519Field.Mul(f, g, r.z);
		X25519Field.Mul(f, e, r.x);
		X25519Field.Mul(g, h, r.y);
	}

	private static void PointAdd(Ed25519.PointPrecompZ p, Ed25519.PointAccum r, Ed25519.PointTemp t) {
		int[] a = r.x;
		int[] b = r.y;
		int[] c = t.r0;
		int[] d = r.z;
		int[] e = r.u;
		int[] f = a;
		int[] g = b;
		int[] h = r.v;
		X25519Field.Apm(r.y, r.x, b, a);
		X25519Field.Mul(a, p.ymx_h, a);
		X25519Field.Mul(b, p.ypx_h, b);
		X25519Field.Mul(r.u, r.v, c);
		X25519Field.Mul(c, p.xyd, c);
		X25519Field.Mul(r.z, p.z, d);
		X25519Field.Apm(b, a, h, e);
		X25519Field.Apm(d, c, g, f);
		X25519Field.Mul(f, g, r.z);
		X25519Field.Mul(f, e, r.x);
		X25519Field.Mul(g, h, r.y);
	}

	private static void PointAddVar(bool negate, Ed25519.PointPrecomp p, Ed25519.PointAccum r, Ed25519.PointTemp t) {
		int[] a = r.x;
		int[] b = r.y;
		int[] c = t.r0;
		int[] e = r.u;
		int[] f = a;
		int[] g = b;
		int[] h = r.v;
		int[] na;
		int[] nb;
		if (negate) {
			na = b;
			nb = a;
		}
		else {
			na = a;
			nb = b;
		}
		int[] nf = na;
		int[] ng = nb;
		X25519Field.Apm(r.y, r.x, b, a);
		X25519Field.Mul(na, p.ymx_h, na);
		X25519Field.Mul(nb, p.ypx_h, nb);
		X25519Field.Mul(r.u, r.v, c);
		X25519Field.Mul(c, p.xyd, c);
		X25519Field.Apm(b, a, h, e);
		X25519Field.Apm(r.z, c, ng, nf);
		X25519Field.Mul(f, g, r.z);
		X25519Field.Mul(f, e, r.x);
		X25519Field.Mul(g, h, r.y);
	}

	private static void PointAddVar(bool negate, Ed25519.PointPrecompZ p, Ed25519.PointAccum r, Ed25519.PointTemp t) {
		int[] a = r.x;
		int[] b = r.y;
		int[] c = t.r0;
		int[] d = r.z;
		int[] e = r.u;
		int[] f = a;
		int[] g = b;
		int[] h = r.v;
		int[] na;
		int[] nb;
		if (negate) {
			na = b;
			nb = a;
		}
		else {
			na = a;
			nb = b;
		}
		int[] nf = na;
		int[] ng = nb;
		X25519Field.Apm(r.y, r.x, b, a);
		X25519Field.Mul(na, p.ymx_h, na);
		X25519Field.Mul(nb, p.ypx_h, nb);
		X25519Field.Mul(r.u, r.v, c);
		X25519Field.Mul(c, p.xyd, c);
		X25519Field.Mul(r.z, p.z, d);
		X25519Field.Apm(b, a, h, e);
		X25519Field.Apm(d, c, ng, nf);
		X25519Field.Mul(f, g, r.z);
		X25519Field.Mul(f, e, r.x);
		X25519Field.Mul(g, h, r.y);
	}

	private static void PointCopy(Ed25519.PointAccum p, Ed25519.PointExtended r) {
		X25519Field.Copy(p.x, 0, r.x, 0);
		X25519Field.Copy(p.y, 0, r.y, 0);
		X25519Field.Copy(p.z, 0, r.z, 0);
		X25519Field.Mul(p.u, p.v, r.t);
	}

	private static void PointCopy(Ed25519.PointAffine p, Ed25519.PointExtended r) {
		X25519Field.Copy(p.x, 0, r.x, 0);
		X25519Field.Copy(p.y, 0, r.y, 0);
		X25519Field.One(r.z);
		X25519Field.Mul(p.x, p.y, r.t);
	}

	private static void PointCopy(Ed25519.PointExtended p, Ed25519.PointPrecompZ r) {
		// To avoid halving x and y, we double t and z instead.
		X25519Field.Apm(p.y, p.x, r.ypx_h, r.ymx_h);
		X25519Field.Mul(p.t, C_d2, r.xyd);
		X25519Field.Add(p.z, p.z, r.z);
	}

	private static void PointDouble(Ed25519.PointAccum r) {
		int[] a = r.x;
		int[] b = r.y;
		int[] c = r.z;
		int[] e = r.u;
		int[] f = a;
		int[] g = b;
		int[] h = r.v;
		X25519Field.Add(r.x, r.y, e);
		X25519Field.Sqr(r.x, a);
		X25519Field.Sqr(r.y, b);
		X25519Field.Sqr(r.z, c);
		X25519Field.Add(c, c, c);
		X25519Field.Apm(a, b, h, g);
		X25519Field.Sqr(e, e);
		X25519Field.Sub(h, e, e);
		X25519Field.Add(c, g, f);
		X25519Field.Carry(f);
		// Probably unnecessary, but keep until better bounds analysis available
		X25519Field.Mul(f, g, r.z);
		X25519Field.Mul(f, e, r.x);
		X25519Field.Mul(g, h, r.y);
	}

	private static void PointLookup(int block, int index, Ed25519.PointPrecomp p) {
		//        assert 0 <= block && block < PRECOMP_BLOCKS;
		//        assert 0 <= index && index < PRECOMP_POINTS;
		int off = block * PRECOMP_POINTS * 3 * X25519Field.Size;
		for (int i = 0; i < PRECOMP_POINTS; ++i) {
			int cond = ((i ^ index) - 1) >> 31;
			X25519Field.CMov(cond, PRECOMP_BASE_COMB, off, p.ymx_h, 0);
			off += X25519Field.Size;
			X25519Field.CMov(cond, PRECOMP_BASE_COMB, off, p.ypx_h, 0);
			off += X25519Field.Size;
			X25519Field.CMov(cond, PRECOMP_BASE_COMB, off, p.xyd, 0);
			off += X25519Field.Size;
		}
	}

	private static void PointLookupZ(int[] x, int n, int[] table, Ed25519.PointPrecompZ r) {
		// TODO This method is currently hard-coded to 4-bit windows and 8 precomputed points
		int w = GetWindow4(x, n);
		int sign = (w >>> (4 - 1)) ^ 1;
		int abs = (w ^ -sign) & 7;
		//        assert sign == 0 || sign == 1;
		//        assert 0 <= abs && abs < 8;
		for (int i = 0, off = 0; i < 8; ++i) {
			int cond = ((i ^ abs) - 1) >> 31;
			X25519Field.CMov(cond, table, off, r.ymx_h, 0);
			off += X25519Field.Size;
			X25519Field.CMov(cond, table, off, r.ypx_h, 0);
			off += X25519Field.Size;
			X25519Field.CMov(cond, table, off, r.xyd, 0);
			off += X25519Field.Size;
			X25519Field.CMov(cond, table, off, r.z, 0);
			off += X25519Field.Size;
		}
		X25519Field.CSwap(sign, r.ymx_h, r.ypx_h);
		X25519Field.CNegate(sign, r.xyd);
	}

	private static void PointPrecompute(Ed25519.PointAffine p, Ed25519.PointExtended[] points, int pointsOff, int pointsLen, Ed25519.PointTemp t) {
		//        assert pointsLen > 0;
		Ed25519.PointExtended q = new Ed25519.PointExtended();
		PointCopy(p, q);
		points[pointsOff] = q;
		Ed25519.PointExtended d = new Ed25519.PointExtended();
		PointAdd(q, q, d, t);
		for (int i = 1; i < pointsLen; ++i) {
			Ed25519.PointExtended r = new Ed25519.PointExtended();
			PointAdd(points[pointsOff + i - 1], d, r, t);
			points[pointsOff + i] = r;
		}
	}

	private static int[] PointPrecomputeZ(Ed25519.PointAffine p, int count, Ed25519.PointTemp t) {
		//        assert count > 0;
		Ed25519.PointExtended q = new Ed25519.PointExtended();
		PointCopy(p, q);
		Ed25519.PointExtended d = new Ed25519.PointExtended();
		PointAdd(q, q, d, t);
		Ed25519.PointPrecompZ r = new Ed25519.PointPrecompZ();
		int[] table = X25519Field.CreateTable(count * 4);
		int off = 0;
		int i = 0;
		for (; ; ) {
			PointCopy(q, r);
			X25519Field.Copy(r.ymx_h, 0, table, off);
			off += X25519Field.Size;
			X25519Field.Copy(r.ypx_h, 0, table, off);
			off += X25519Field.Size;
			X25519Field.Copy(r.xyd, 0, table, off);
			off += X25519Field.Size;
			X25519Field.Copy(r.z, 0, table, off);
			off += X25519Field.Size;
			if (++i == count) {
				break;
			}
			PointAdd(q, d, q, t);
		}
		return table;
	}

	private static void PointPrecomputeZ(Ed25519.PointAffine p, Ed25519.PointPrecompZ[] points, int count, Ed25519.PointTemp t) {
		//        assert count > 0;
		Ed25519.PointExtended q = new Ed25519.PointExtended();
		PointCopy(p, q);
		Ed25519.PointExtended d = new Ed25519.PointExtended();
		PointAdd(q, q, d, t);
		int i = 0;
		for (; ; ) {
			Ed25519.PointPrecompZ r = new Ed25519.PointPrecompZ();
			PointCopy(q, r);
			points[i] = r;
			if (++i == count) {
				break;
			}
			PointAdd(q, d, q, t);
		}
	}

	private static void PointSetNeutral(Ed25519.PointAccum p) {
		X25519Field.Zero(p.x);
		X25519Field.One(p.y);
		X25519Field.One(p.z);
		X25519Field.Zero(p.u);
		X25519Field.One(p.v);
	}

	public static void Precompute() {
		lock (PRECOMP_LOCK) {
			if (PRECOMP_BASE_COMB != null) {
				return;
			}
			int wnafPoints = 1 << (WNAF_WIDTH_BASE - 2);
			int combPoints = PRECOMP_BLOCKS * PRECOMP_POINTS;
			int totalPoints = wnafPoints * 2 + combPoints;
			Ed25519.PointExtended[] points = new Ed25519.PointExtended[totalPoints];
			Ed25519.PointTemp t = new Ed25519.PointTemp();
			Ed25519.PointAffine B = new Ed25519.PointAffine();
			X25519Field.Copy(B_x, 0, B.x, 0);
			X25519Field.Copy(B_y, 0, B.y, 0);
			PointPrecompute(B, points, 0, wnafPoints, t);
			Ed25519.PointAffine B128 = new Ed25519.PointAffine();
			X25519Field.Copy(B128_x, 0, B128.x, 0);
			X25519Field.Copy(B128_y, 0, B128.y, 0);
			PointPrecompute(B128, points, wnafPoints, wnafPoints, t);
			Ed25519.PointAccum p = new Ed25519.PointAccum();
			X25519Field.Copy(B_x, 0, p.x, 0);
			X25519Field.Copy(B_y, 0, p.y, 0);
			X25519Field.One(p.z);
			X25519Field.Copy(p.x, 0, p.u, 0);
			X25519Field.Copy(p.y, 0, p.v, 0);
			int pointsIndex = wnafPoints * 2;
			Ed25519.PointExtended[] toothPowers = new Ed25519.PointExtended[PRECOMP_TEETH];
			for (int tooth = 0; tooth < PRECOMP_TEETH; ++tooth) {
				toothPowers[tooth] = new Ed25519.PointExtended();
			}
			Ed25519.PointExtended u = new Ed25519.PointExtended();
			for (int block = 0; block < PRECOMP_BLOCKS; ++block) {
				Ed25519.PointExtended sum = new Ed25519.PointExtended();
				for (int tooth = 0; tooth < PRECOMP_TEETH; ++tooth) {
					if (tooth == 0) {
						PointCopy(p, sum);
					}
					else {
						PointCopy(p, u);
						PointAdd(sum, u, sum, t);
					}
					PointDouble(p);
					PointCopy(p, toothPowers[tooth]);
					if (block + tooth != PRECOMP_BLOCKS + PRECOMP_TEETH - 2) {
						for (int spacing = 1; spacing < PRECOMP_SPACING; ++spacing) {
							PointDouble(p);
						}
					}
				}
				X25519Field.Negate(sum.x, sum.x);
				X25519Field.Negate(sum.t, sum.t);
				points[pointsIndex++] = sum;
				for (int tooth = 0; tooth < (PRECOMP_TEETH - 1); ++tooth) {
					int size = 1 << tooth;
					for (int j = 0; j < size; ++j, ++pointsIndex) {
						points[pointsIndex] = new Ed25519.PointExtended();
						PointAdd(points[pointsIndex - size], toothPowers[tooth], points[pointsIndex], t);
					}
				}
			}
			//            assert pointsIndex == totalPoints;
			// Set each z coordinate to 1/(2.z) to avoid calculating halves of x, y in the following code
			InvertDoubleZs(points);
			PRECOMP_BASE_WNAF = new Ed25519.PointPrecomp[wnafPoints];
			for (int i = 0; i < wnafPoints; ++i) {
				Ed25519.PointExtended q = points[i];
				Ed25519.PointPrecomp r = new Ed25519.PointPrecomp();
				// Calculate x/2 and y/2 (because the z value holds half the inverse; see above).
				X25519Field.Mul(q.x, q.z, q.x);
				X25519Field.Mul(q.y, q.z, q.y);
				// y/2 +/- x/2
				X25519Field.Apm(q.y, q.x, r.ypx_h, r.ymx_h);
				// x/2 * y/2 * (4.d) == x.y.d
				X25519Field.Mul(q.x, q.y, r.xyd);
				X25519Field.Mul(r.xyd, C_d4, r.xyd);
				X25519Field.Normalize(r.ymx_h);
				X25519Field.Normalize(r.ypx_h);
				X25519Field.Normalize(r.xyd);
				PRECOMP_BASE_WNAF[i] = r;
			}
			PRECOMP_BASE128_WNAF = new Ed25519.PointPrecomp[wnafPoints];
			for (int i = 0; i < wnafPoints; ++i) {
				Ed25519.PointExtended q = points[wnafPoints + i];
				Ed25519.PointPrecomp r = new Ed25519.PointPrecomp();
				// Calculate x/2 and y/2 (because the z value holds half the inverse; see above).
				X25519Field.Mul(q.x, q.z, q.x);
				X25519Field.Mul(q.y, q.z, q.y);
				// y/2 +/- x/2
				X25519Field.Apm(q.y, q.x, r.ypx_h, r.ymx_h);
				// x/2 * y/2 * (4.d) == x.y.d
				X25519Field.Mul(q.x, q.y, r.xyd);
				X25519Field.Mul(r.xyd, C_d4, r.xyd);
				X25519Field.Normalize(r.ymx_h);
				X25519Field.Normalize(r.ypx_h);
				X25519Field.Normalize(r.xyd);
				PRECOMP_BASE128_WNAF[i] = r;
			}
			PRECOMP_BASE_COMB = X25519Field.CreateTable(combPoints * 3);
			Ed25519.PointPrecomp s = new Ed25519.PointPrecomp();
			int off = 0;
			for (int i = wnafPoints * 2; i < totalPoints; ++i) {
				Ed25519.PointExtended q = points[i];
				// Calculate x/2 and y/2 (because the z value holds half the inverse; see above).
				X25519Field.Mul(q.x, q.z, q.x);
				X25519Field.Mul(q.y, q.z, q.y);
				// y/2 +/- x/2
				X25519Field.Apm(q.y, q.x, s.ypx_h, s.ymx_h);
				// x/2 * y/2 * (4.d) == x.y.d
				X25519Field.Mul(q.x, q.y, s.xyd);
				X25519Field.Mul(s.xyd, C_d4, s.xyd);
				X25519Field.Normalize(s.ymx_h);
				X25519Field.Normalize(s.ypx_h);
				X25519Field.Normalize(s.xyd);
				X25519Field.Copy(s.ymx_h, 0, PRECOMP_BASE_COMB, off);
				off += X25519Field.Size;
				X25519Field.Copy(s.ypx_h, 0, PRECOMP_BASE_COMB, off);
				off += X25519Field.Size;
				X25519Field.Copy(s.xyd, 0, PRECOMP_BASE_COMB, off);
				off += X25519Field.Size;
			}
			//            assert off == PRECOMP_BASE_COMB.length;
		}
	}

	private static void PruneScalar(byte[] s, int sOff) {
		s[sOff] = unchecked((byte)(s[sOff] & (0xF8)));
		s[sOff + SCALAR_BYTES - 1] = unchecked((byte)(s[sOff + SCALAR_BYTES - 1] & (0x7F)));
		s[sOff + SCALAR_BYTES - 1] = unchecked((byte)(s[sOff + SCALAR_BYTES - 1] | (0x40)));
	}

	private static void PruneScalar(byte[] n, int nOff, byte[] s) {
		JavaSystem.Arraycopy(n, nOff, s, 0, SCALAR_BYTES);
		PruneScalar(s, 0);
	}

	private static void ScalarMult(byte[] k, Ed25519.PointAffine p, Ed25519.PointAccum r) {
		int[] n = new int[SCALAR_INTS];
		Scalar25519.Decode(k, n);
		Scalar25519.ToSignedDigits(256, n);
		Ed25519.PointPrecompZ q = new Ed25519.PointPrecompZ();
		Ed25519.PointTemp t = new Ed25519.PointTemp();
		int[] table = PointPrecomputeZ(p, 8, t);
		PointSetNeutral(r);
		int w = 63;
		for (; ; ) {
			PointLookupZ(n, w, table, q);
			PointAdd(q, r, t);
			if (--w < 0) {
				break;
			}
			for (int i = 0; i < 4; ++i) {
				PointDouble(r);
			}
		}
	}

	private static void ScalarMultBase(byte[] k, Ed25519.PointAccum r) {
		// Equivalent (but much slower)
		//        PointAffine p = new PointAffine();
		//        F.copy(B_x, 0, p.x, 0);
		//        F.copy(B_y, 0, p.y, 0);
		//        scalarMult(k, p, r);
		Precompute();
		int[] n = new int[SCALAR_INTS];
		Scalar25519.Decode(k, n);
		Scalar25519.ToSignedDigits(PRECOMP_RANGE, n);
		GroupCombBits(n);
		Ed25519.PointPrecomp p = new Ed25519.PointPrecomp();
		Ed25519.PointTemp t = new Ed25519.PointTemp();
		PointSetNeutral(r);
		int resultSign = 0;
		int cOff = (PRECOMP_SPACING - 1) * PRECOMP_TEETH;
		for (; ; ) {
			for (int block = 0; block < PRECOMP_BLOCKS; ++block) {
				int w = n[block] >>> cOff;
				int sign = (w >>> (PRECOMP_TEETH - 1)) & 1;
				int abs = (w ^ -sign) & PRECOMP_MASK;
				//                assert sign == 0 || sign == 1;
				//                assert 0 <= abs && abs < PRECOMP_POINTS;
				PointLookup(block, abs, p);
				X25519Field.CNegate(resultSign ^ sign, r.x);
				X25519Field.CNegate(resultSign ^ sign, r.u);
				resultSign = sign;
				PointAdd(p, r, t);
			}
			if ((cOff -= PRECOMP_TEETH) < 0) {
				break;
			}
			PointDouble(r);
		}
		X25519Field.CNegate(resultSign, r.x);
		X25519Field.CNegate(resultSign, r.u);
	}

	private static void ScalarMultBaseEncoded(byte[] k, byte[] r, int rOff) {
		Ed25519.PointAccum p = new Ed25519.PointAccum();
		ScalarMultBase(k, p);
		if (0 == EncodeResult(p, r, rOff)) {
			throw new System.InvalidOperationException();
		}
	}

	/// <summary>NOTE: Only for use by X25519</summary>
	public static void ScalarMultBaseYZ(X25519.Friend friend, byte[] k, int kOff, int[] y, int[] z) {
		if (null == friend) {
			throw new System.ArgumentNullException(null, "This method is only for use by X25519");
		}
		Arrays.ValidateSegment(k, kOff, X25519.ScalarSize);
		if (y == null) {
			throw new System.ArgumentNullException(null, "'y' cannot be null");
		}
		if (y.Length != X25519Field.Size) {
			throw new System.ArgumentException("y");
		}
		if (z == null) {
			throw new System.ArgumentNullException(null, "'z' cannot be null");
		}
		if (z.Length != X25519Field.Size) {
			throw new System.ArgumentException("z");
		}
		byte[] s = new byte[SCALAR_BYTES];
		PruneScalar(k, kOff, s);
		Ed25519.PointAccum p = new Ed25519.PointAccum();
		ScalarMultBase(s, p);
		if (0 == CheckPoint(p)) {
			throw new System.InvalidOperationException();
		}
		X25519Field.Copy(p.y, 0, y, 0);
		X25519Field.Copy(p.z, 0, z, 0);
	}

	private static void ScalarMultOrderVar(Ed25519.PointAffine p, Ed25519.PointAccum r) {
		byte[] ws_p = new byte[253];
		// NOTE: WNAF_WIDTH_128 because of the special structure of the order
		Scalar25519.GetOrderWnafVar(WNAF_WIDTH_128, ws_p);
		int count = 1 << (WNAF_WIDTH_128 - 2);
		Ed25519.PointPrecompZ[] tp = new Ed25519.PointPrecompZ[count];
		Ed25519.PointTemp t = new Ed25519.PointTemp();
		PointPrecomputeZ(p, tp, count, t);
		PointSetNeutral(r);
		for (int bit = 252; ; ) {
			int wp = (sbyte)ws_p[bit];
			if (wp != 0) {
				int index = (wp >> 1) ^ (wp >> 31);
				PointAddVar(wp < 0, tp[index], r, t);
			}
			if (--bit < 0) {
				break;
			}
			PointDouble(r);
		}
	}

	private static void ScalarMultStraus128Var(int[] nb, int[] np, Ed25519.PointAffine p, int[] nq, Ed25519.PointAffine q, Ed25519.PointAccum r) {
		//        assert nb.length == SCALAR_INTS;
		//        assert nb[SCALAR_INTS - 1] >>> 29 == 0;
		//        assert np.length == 4;
		//        assert nq.length == 4;
		Precompute();
		byte[] ws_b = new byte[256];
		byte[] ws_p = new byte[128];
		byte[] ws_q = new byte[128];
		Wnaf.GetSignedVar(nb, WNAF_WIDTH_BASE, ws_b);
		Wnaf.GetSignedVar(np, WNAF_WIDTH_128, ws_p);
		Wnaf.GetSignedVar(nq, WNAF_WIDTH_128, ws_q);
		int count = 1 << (WNAF_WIDTH_128 - 2);
		Ed25519.PointPrecompZ[] tp = new Ed25519.PointPrecompZ[count];
		Ed25519.PointPrecompZ[] tq = new Ed25519.PointPrecompZ[count];
		Ed25519.PointTemp t = new Ed25519.PointTemp();
		PointPrecomputeZ(p, tp, count, t);
		PointPrecomputeZ(q, tq, count, t);
		PointSetNeutral(r);
		int bit = 128;
		while (--bit >= 0) {
			if (((sbyte)ws_b[bit] | (sbyte)ws_b[128 + bit] | (sbyte)ws_p[bit] | (sbyte)ws_q[bit]) != 0) {
				break;
			}
		}
		for (; bit >= 0; --bit) {
			int wb = (sbyte)ws_b[bit];
			if (wb != 0) {
				int index = (wb >> 1) ^ (wb >> 31);
				PointAddVar(wb < 0, PRECOMP_BASE_WNAF[index], r, t);
			}
			int wb128 = (sbyte)ws_b[128 + bit];
			if (wb128 != 0) {
				int index = (wb128 >> 1) ^ (wb128 >> 31);
				PointAddVar(wb128 < 0, PRECOMP_BASE128_WNAF[index], r, t);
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
			PointDouble(r);
		}
		// NOTE: Together with the final pointDouble of the loop, this clears the cofactor of 8
		PointDouble(r);
		PointDouble(r);
	}

	public static void Sign(byte[] sk, int skOff, byte[] m, int mOff, int mLen, byte[] sig, int sigOff) {
		byte[] ctx = null;
		byte phflag = 0x00;
		ImplSign(sk, skOff, ctx, phflag, m, mOff, mLen, sig, sigOff);
	}

	public static void Sign(byte[] sk, int skOff, byte[] pk, int pkOff, byte[] m, int mOff, int mLen, byte[] sig, int sigOff) {
		byte[] ctx = null;
		byte phflag = 0x00;
		ImplSign(sk, skOff, pk, pkOff, ctx, phflag, m, mOff, mLen, sig, sigOff);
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

	public static void SignPrehash(byte[] sk, int skOff, byte[] ctx, IDigest ph, byte[] sig, int sigOff) {
		byte[] m = new byte[PrehashSize];
		if (PrehashSize != ph.DoFinal(m, 0)) {
			throw new System.ArgumentException("ph");
		}
		byte phflag = 0x01;
		ImplSign(sk, skOff, ctx, phflag, m, 0, m.Length, sig, sigOff);
	}

	public static void SignPrehash(byte[] sk, int skOff, byte[] pk, int pkOff, byte[] ctx, IDigest ph, byte[] sig, int sigOff) {
		byte[] m = new byte[PrehashSize];
		if (PrehashSize != ph.DoFinal(m, 0)) {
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
		Ed25519.PointAffine pA = new Ed25519.PointAffine();
		if (!DecodePointVar(A, false, pA)) {
			return false;
		}
		return CheckPointOrderVar(pA);
	}

	public static Ed25519.PublicPoint ValidatePublicKeyFullExport(byte[] pk, int pkOff) {
		Arrays.ValidateSegment(pk, pkOff, PublicKeySize);
		byte[] A = Copy(pk, pkOff, PublicKeySize);
		if (!CheckPointFullVar(A)) {
			return null;
		}
		Ed25519.PointAffine pA = new Ed25519.PointAffine();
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
		Ed25519.PointAffine pA = new Ed25519.PointAffine();
		return DecodePointVar(A, false, pA);
	}

	public static Ed25519.PublicPoint ValidatePublicKeyPartialExport(byte[] pk, int pkOff) {
		Arrays.ValidateSegment(pk, pkOff, PublicKeySize);
		byte[] A = Copy(pk, pkOff, PublicKeySize);
		if (!CheckPointFullVar(A)) {
			return null;
		}
		Ed25519.PointAffine pA = new Ed25519.PointAffine();
		if (!DecodePointVar(A, false, pA)) {
			return null;
		}
		return ExportPoint(pA);
	}

	public static bool Verify(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] m, int mOff, int mLen) {
		byte[] ctx = null;
		byte phflag = 0x00;
		return ImplVerify(sig, sigOff, pk, pkOff, ctx, phflag, m, mOff, mLen);
	}

	public static bool Verify(byte[] sig, int sigOff, Ed25519.PublicPoint publicPoint, byte[] m, int mOff, int mLen) {
		byte[] ctx = null;
		byte phflag = 0x00;
		return ImplVerify(sig, sigOff, publicPoint, ctx, phflag, m, mOff, mLen);
	}

	public static bool Verify(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] ctx, byte[] m, int mOff, int mLen) {
		byte phflag = 0x00;
		return ImplVerify(sig, sigOff, pk, pkOff, ctx, phflag, m, mOff, mLen);
	}

	public static bool Verify(byte[] sig, int sigOff, Ed25519.PublicPoint publicPoint, byte[] ctx, byte[] m, int mOff, int mLen) {
		byte phflag = 0x00;
		return ImplVerify(sig, sigOff, publicPoint, ctx, phflag, m, mOff, mLen);
	}

	public static bool VerifyPrehash(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] ctx, byte[] ph, int phOff) {
		byte phflag = 0x01;
		return ImplVerify(sig, sigOff, pk, pkOff, ctx, phflag, ph, phOff, PrehashSize);
	}

	public static bool VerifyPrehash(byte[] sig, int sigOff, Ed25519.PublicPoint publicPoint, byte[] ctx, byte[] ph, int phOff) {
		byte phflag = 0x01;
		return ImplVerify(sig, sigOff, publicPoint, ctx, phflag, ph, phOff, PrehashSize);
	}

	public static bool VerifyPrehash(byte[] sig, int sigOff, byte[] pk, int pkOff, byte[] ctx, IDigest ph) {
		byte[] m = new byte[PrehashSize];
		if (PrehashSize != ph.DoFinal(m, 0)) {
			throw new System.ArgumentException("ph");
		}
		byte phflag = 0x01;
		return ImplVerify(sig, sigOff, pk, pkOff, ctx, phflag, m, 0, m.Length);
	}

	public static bool VerifyPrehash(byte[] sig, int sigOff, Ed25519.PublicPoint publicPoint, byte[] ctx, IDigest ph) {
		byte[] m = new byte[PrehashSize];
		if (PrehashSize != ph.DoFinal(m, 0)) {
			throw new System.ArgumentException("ph");
		}
		byte phflag = 0x01;
		return ImplVerify(sig, sigOff, publicPoint, ctx, phflag, m, 0, m.Length);
	}

	/// <summary>Methods that work with expanded format for private keys (xk/xkOff) i.e. SHA-512(seed).</summary>
	public partial class ExpandedKey {
		public static readonly int ExpandedKeySize = DIGEST_SIZE;

		public static void ExpandPrivateKey(byte[] sk, int skOff, byte[] xk, int xkOff) {
			Arrays.ValidateSegment(sk, skOff, SecretKeySize);
			Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);
			Ed25519.ExpandPrivateKey(Ed25519.CreateDigest(), sk, skOff, xk, xkOff);
		}

		public static void GeneratePrivateKey(SecureRandom random, byte[] xk, int xkOff) {
			if (random == null) {
				throw new System.ArgumentNullException(null, "'random' cannot be null");
			}
			Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);
			byte[] sk = new byte[SecretKeySize];
			Ed25519.GeneratePrivateKey(random, sk);
			Ed25519.ExpandPrivateKey(Ed25519.CreateDigest(), sk, 0, xk, xkOff);
			Arrays.Clear(sk);
		}

		public static void GeneratePublicKey(byte[] xk, int xkOff, byte[] pk, int pkOff) {
			Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);
			Arrays.ValidateSegment(pk, pkOff, PublicKeySize);
			byte[] s = new byte[SCALAR_BYTES];
			Ed25519.PruneScalar(xk, xkOff, s);
			Ed25519.ScalarMultBaseEncoded(s, pk, pkOff);
		}

		public static Ed25519.PublicPoint GeneratePublicKey(byte[] xk, int xkOff) {
			Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);
			return Ed25519.GeneratePublicPoint(xk, xkOff);
		}

		public static void Prune(byte[] xk, int xkOff) {
			Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);
			Ed25519.PruneScalar(xk, xkOff);
		}

		public static void Sign(byte[] xk, int xkOff, byte[] m, int mOff, int mLen, byte[] sig, int sigOff) {
			Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);
			Arrays.ValidateSegment(m, mOff, mLen);
			Arrays.ValidateSegment(sig, sigOff, SignatureSize);
			byte[] h = new byte[DIGEST_SIZE];
			JavaSystem.Arraycopy(xk, xkOff, h, 0, DIGEST_SIZE);
			byte[] s = new byte[SCALAR_BYTES];
			Ed25519.PruneScalar(h, 0, s);
			byte[] pk = new byte[POINT_BYTES];
			Ed25519.ScalarMultBaseEncoded(s, pk, 0);
			Ed25519.ImplSign(Ed25519.CreateDigest(), h, s, pk, 0, null, unchecked((byte)(0x00)), m, mOff, mLen, sig, sigOff);
		}

		public static void Sign(byte[] xk, int xkOff, byte[] pk, int pkOff, byte[] m, int mOff, int mLen, byte[] sig, int sigOff) {
			Arrays.ValidateSegment(xk, xkOff, ExpandedKeySize);
			Arrays.ValidateSegment(pk, pkOff, PublicKeySize);
			Arrays.ValidateSegment(m, mOff, mLen);
			Arrays.ValidateSegment(sig, sigOff, SignatureSize);
			byte[] h = new byte[DIGEST_SIZE];
			JavaSystem.Arraycopy(xk, xkOff, h, 0, DIGEST_SIZE);
			byte[] s = new byte[SCALAR_BYTES];
			Ed25519.PruneScalar(h, 0, s);
			Ed25519.ImplSign(Ed25519.CreateDigest(), h, s, pk, pkOff, null, unchecked((byte)(0x00)), m, mOff, mLen, sig, sigOff);
		}
	}

	/// <summary>
	/// The Elligator 2 map to this curve, as specified in
	/// <see href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</see> (section 6.8.2, with Z == 2).
	/// </summary>
	/// <remarks>
	/// A field element is given as 32 bytes and decoded as an X25519 u-coordinate is
	/// (<see href="https://www.rfc-editor.org/rfc/rfc7748">RFC 7748</see>): little-endian, ignoring the top bit and
	/// accepting values that are not fully reduced, so that every input is valid. Points are output in the same
	/// encoding as public keys. The calculations are constant time.
	/// </remarks>
	public abstract partial class Elligator2 {
		// The birationally equivalent Montgomery curve is v^2 == u^3 + A * u^2 + u
		internal const int C_A = 486662;

		// sqrt(-(A + 2)), the even root
		internal static readonly int[] C_SqrtNegAp2 = new int[] { 0x03457E06, 0x03812ABF, 0x01A82CC6, 0x028A5BE8, 0x018B43A7, 0x03FC4F7E, 0x02C23700, 0x006BBD27, 0x03A30500, 0x001E4DDB };

		// 1 - i, a square root of 2 / i, where i is the square root of -1 used by F.sqrtRatio
		internal static readonly int[] C_OneSubRootNegOne = new int[] { 0x01F15F3E, 0x0079362D, 0x01B873B1, 0x03CA9680, 0x01A179CF, 0x02042858, 0x00BFD9B0, 0x000F4D4B, 0x03FD81F1, 0x00A8F9B6 };

		internal const int FIELD_BYTES = 32;

		/// <summary>
		/// Map two field elements to a point in the prime-order subgroup: the sum of their Elligator 2 maps,
		/// followed by multiplication by the cofactor.
		/// </summary>
		/// <param name="fes">the two field elements, one after the other (64 bytes).</param>
		/// <param name="fesOff">the offset into <c>fes</c> at which the first one starts.</param>
		/// <param name="p">the buffer to receive the encoded point (<see cref="Ed25519.PublicKeySize"/> bytes).</param>
		/// <param name="pOff">the offset into <c>p</c> at which to start writing.</param>
		public static void MapSumToSubgroup(byte[] fes, int fesOff, byte[] p, int pOff) {
			Arrays.ValidateSegment(fes, fesOff, FIELD_BYTES * 2);
			Arrays.ValidateSegment(p, pOff, POINT_BYTES);
			int[] u0 = X25519Field.Create();
			int[] u1 = X25519Field.Create();
			X25519Field.Decode255(fes, fesOff, u0, 0);
			X25519Field.Decode255(fes, fesOff + FIELD_BYTES, u1, 0);
			Ed25519.PointAccum r = new Ed25519.PointAccum();
			SumInit(u0, r);
			SumAdd(u1, r);
			SumFinish(r);
			if (0 == Ed25519.EncodeResult(r, p, pOff)) {
				throw new System.InvalidOperationException();
			}
		}

		/// <summary>
		/// Map a field element to a point in the prime-order subgroup: the Elligator 2 map followed by
		/// multiplication by the cofactor.
		/// </summary>
		/// <param name="fe">the field element (32 bytes).</param>
		/// <param name="feOff">the offset into <c>fe</c> at which it starts.</param>
		/// <param name="p">the buffer to receive the encoded point (<see cref="Ed25519.PublicKeySize"/> bytes).</param>
		/// <param name="pOff">the offset into <c>p</c> at which to start writing.</param>
		public static void MapToSubgroup(byte[] fe, int feOff, byte[] p, int pOff) {
			Arrays.ValidateSegment(fe, feOff, FIELD_BYTES);
			Arrays.ValidateSegment(p, pOff, POINT_BYTES);
			int[] u = X25519Field.Create();
			X25519Field.Decode255(fe, feOff, u, 0);
			Ed25519.PointAccum r = new Ed25519.PointAccum();
			SumInit(u, r);
			SumFinish(r);
			if (0 == Ed25519.EncodeResult(r, p, pOff)) {
				throw new System.InvalidOperationException();
			}
		}

		/// <summary>NOTE: Only for use by X25519</summary>
		/// <remarks>
		/// As <see cref="Ed25519.Elligator2.MapSumToSubgroup"/>, but giving the result as projective coordinates
		/// (y, z). The field elements are decoded ones (as from <see cref="X25519Field.Decode255"/>).
		/// </remarks>
		public static void MapSumToSubgroupYZ(X25519.Friend friend, int[] u0, int[] u1, int[] y, int[] z) {
			if (null == friend) {
				throw new System.ArgumentNullException(null, "This method is only for use by X25519");
			}
			Ed25519.PointAccum r = new Ed25519.PointAccum();
			SumInit(u0, r);
			SumAdd(u1, r);
			SumFinish(r);
			CopyResultYZ(r, y, z);
		}

		/// <summary>NOTE: Only for use by X25519</summary>
		/// <remarks>
		/// As <see cref="Ed25519.Elligator2.MapToSubgroup"/>, but giving the result as projective coordinates
		/// (y, z). The field element is a decoded one (as from <see cref="X25519Field.Decode255"/>).
		/// </remarks>
		public static void MapToSubgroupYZ(X25519.Friend friend, int[] u, int[] y, int[] z) {
			if (null == friend) {
				throw new System.ArgumentNullException(null, "This method is only for use by X25519");
			}
			Ed25519.PointAccum r = new Ed25519.PointAccum();
			SumInit(u, r);
			SumFinish(r);
			CopyResultYZ(r, y, z);
		}

		internal static void CopyResultYZ(Ed25519.PointAccum r, int[] y, int[] z) {
			if (0 == Ed25519.CheckPoint(r)) {
				throw new System.InvalidOperationException();
			}
			X25519Field.Copy(r.y, 0, y, 0);
			X25519Field.Copy(r.z, 0, z, 0);
		}

		internal static void Map(int[] u, Ed25519.PointExtended r) {
			/*
			 * The Elligator 2 map to the Montgomery curve (RFC 9380 6.7.1, with Z == 2), then the rational map to
			 * this curve (RFC 9380 6.8.2), in constant time. This follows the straight-line methods of RFC 9380
			 * G.2, rearranged to take the square root via F.sqrtRatio.
			 */
			int[] gx1 = X25519Field.Create();
			int[] gxd = X25519Field.Create();
			int[] t = X25519Field.Create();
			int[] tv1 = X25519Field.Create();
			int[] xd = X25519Field.Create();
			int[] xn = X25519Field.Create();
			int[] y = X25519Field.Create();
			// x1 = -A / xd, where xd = 1 + 2 * u^2 cannot be zero
			X25519Field.Sqr(u, tv1);
			X25519Field.Add(tv1, tv1, tv1);
			X25519Field.Carry(tv1);
			X25519Field.Copy(tv1, 0, xd, 0);
			X25519Field.AddOne(xd);
			// g(x1) = x1^3 + A * x1^2 + x1 = gx1 / gxd, where gx1 = A * (A^2 * tv1 - xd^2), gxd = xd^3
			X25519Field.Sqr(xd, gxd);
			X25519Field.Mul(tv1, C_A, gx1);
			X25519Field.Mul(gx1, C_A, gx1);
			X25519Field.Sub(gx1, gxd, gx1);
			X25519Field.Mul(gx1, C_A, gx1);
			X25519Field.Mul(gxd, xd, gxd);
			// y = sqrt(g(x1)) if g(x1) is square, otherwise y = sqrt(i * g(x1))
			int isSquare = X25519Field.SqrtRatio(gx1, gxd, y);
			// If not, x2 = tv1 * x1 and g(x2) = tv1 * g(x1), so that sqrt(g(x2)) = u * y * sqrt(2 / i)
			X25519Field.Mul(y, u, t);
			X25519Field.Mul(t, C_OneSubRootNegOne, t);
			X25519Field.CMov(~isSquare, t, 0, y, 0);
			X25519Field.One(xn);
			X25519Field.CMov(~isSquare, tv1, 0, xn, 0);
			X25519Field.Mul(xn, C_A, xn);
			X25519Field.Negate(xn, xn);
			// Fix the sign of y: sgn0(y) == 1 for x1, sgn0(y) == 0 for x2
			X25519Field.Normalize(y);
			X25519Field.CNegate((y[0] ^ isSquare) & 1, y);
			// (xM, yM) -> (sqrt(-(A + 2)) * xM / yM, (xM - 1) / (xM + 1)), as fractions (exn / exd, eyn / eyd)
			int[] exn = gx1;
			int[] exd = gxd;
			int[] eyn = tv1;
			int[] eyd = t;
			X25519Field.Mul(xn, C_SqrtNegAp2, exn);
			X25519Field.Mul(xd, y, exd);
			X25519Field.Apm(xn, xd, eyd, eyn);
			X25519Field.Mul(exn, eyd, r.x);
			X25519Field.Mul(eyn, exd, r.y);
			X25519Field.Mul(exd, eyd, r.z);
			X25519Field.Mul(exn, eyn, r.t);
			// Where either denominator is zero (only possible for u == 0), the result is the neutral element
			X25519Field.Normalize(r.z);
			int isExceptional = X25519Field.IsZero(r.z);
			int[] zero = xn;
			int[] one = xd;
			X25519Field.Zero(zero);
			X25519Field.One(one);
			X25519Field.CMov(isExceptional, zero, 0, r.x, 0);
			X25519Field.CMov(isExceptional, one, 0, r.y, 0);
			X25519Field.CMov(isExceptional, one, 0, r.z, 0);
			X25519Field.CMov(isExceptional, zero, 0, r.t, 0);
		}

		/*
		 * A sum of maps is accumulated in a PointAccum r by sumInit (for the first, or only, field element), then
		 * sumAdd for each further one, then sumFinish to clear the cofactor. Until sumFinish, r is used as a
		 * PointExtended whose t is held in r.u (and r.v is unused), so it is not a valid PointAccum.
		 */
		internal static void SumAdd(int[] u, Ed25519.PointAccum r) {
			Ed25519.PointExtended q = SumPoint(r);
			Ed25519.PointExtended q1 = new Ed25519.PointExtended();
			Ed25519.PointTemp t = new Ed25519.PointTemp();
			Map(u, q1);
			Ed25519.PointAdd(q, q1, q, t);
		}

		internal static void SumFinish(Ed25519.PointAccum r) {
			// Clear the cofactor. pointDouble reads only x, y, z and sets u, v, so r becomes a valid PointAccum.
			Ed25519.PointDouble(r);
			Ed25519.PointDouble(r);
			Ed25519.PointDouble(r);
		}

		internal static void SumInit(int[] u, Ed25519.PointAccum r) {
			Ed25519.PointExtended q = SumPoint(r);
			Map(u, q);
		}

		internal static Ed25519.PointExtended SumPoint(Ed25519.PointAccum r) {
			// Shares the coordinates of r, with r.u holding t
			Ed25519.PointExtended q = new Ed25519.PointExtended();
			q.x = r.x;
			q.y = r.y;
			q.z = r.z;
			q.t = r.u;
			return q;
		}
	}
}

namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;
using AbstractECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.AbstractECMultiplier;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using WNafL2RMultiplier = Org.BouncyCastle.Math.EC.Multiplier.WNafL2RMultiplier;
using WNafUtilities = Org.BouncyCastle.Math.EC.Multiplier.WNafUtilities;

/// <summary>
/// Scalar multiplication of a variable point by a secret scalar, without leaking the scalar
/// through control flow or memory-access pattern.
/// </summary>
/// <seealso cref="ECAlgorithms.MultiplySecret"/>
/// <remarks>
/// <para>
/// <see cref="WNafL2RMultiplier"/> - the default multiplier for most curves - is not suitable for a
/// secret scalar: it selects between two precomputed tables on the sign of a wNAF digit, indexes
/// those tables directly with the digit's magnitude, and performs a run of doublings whose length
/// is the number of zeros in the recoding. All three depend on the scalar.
/// <see cref="FixedPointCombMultiplier"/> is constant-time but fixed-base only, and its precomputation
/// is far too expensive to pay per call on the varying point of a key agreement.
/// </para><para>
/// This multiplier uses a fixed window instead:
/// </para><list type="bullet">
/// <item><description>the scalar is forced odd (by adding the group order, which is odd, under a mask) and
///     recoded into a fixed number of odd signed digits, so no digit is zero, and both
///     the iteration count and the number of doublings are independent of the scalar;</description></item>
/// <item><description>the precomputed table holds the odd multiples and their negations, so a digit's sign is
///     folded into its table index and no conditional point negation is needed;</description></item>
/// <item><description>table entries are fetched with <see cref="IECLookupTable.Lookup"/>, which
///     <see cref="ECCurve.CreateCacheSafeLookupTable"/> implements as a masked scan
///     over the whole table, so the index does not steer a memory access.</description></item>
/// </list>
/// The result is identical to the other multipliers; only the timing profile differs. Expect it to
/// be somewhat slower, and markedly slower on a curve with a GLV endomorphism (secp256k1), whose
/// speedup is deliberately given up here - splitting the scalar for GLV is itself a
/// <c>BigInteger</c> computation on the secret.
/// <para>
/// The point must lie in the subgroup of the given order: forcing the scalar odd computes
/// <c>(k + n)P</c> in place of an even <c>kP</c>, and the two agree exactly when the
/// order of <c>P</c> divides <c>n</c>. Points validated against domain parameters
/// satisfy this (<see cref="ECPoint.IsValid"/> includes the order check); a point decoded straight off
/// the wire on a cofactor curve need not, and for such a point the result differs from
/// <see cref="ECPoint.Multiply"/> by <c>nP</c> on even scalars. For the same reason the
/// order must be odd - true of every standard EC group order, and enforced here, since an even one
/// would break the recoding silently.
/// </para><para>
/// NOTE: every step below is written to avoid branching on, or indexing with, the scalar. Do not
/// "simplify" the masked selections into conditionals. This class addresses the point arithmetic
/// only; a caller whose scalar arrives as a <c>BigInteger</c> still exposes that value's
/// magnitude through the length of its internal representation, and reduction of the scalar
/// before it reaches here (for example a cofactor adjustment) is outside the guarantee. The
/// guarantee also stops at the field layer: on the custom curves the field arithmetic is
/// fixed-length limb arithmetic, but on a generic <see cref="FpCurve"/> or F2m curve - brainpool,
/// the GOST curves, or a caller-built curve - the field operations under the point arithmetic
/// are <c>BigInteger</c>-based and their timing can vary with operand values.</para>
/// </remarks>
public partial class ECConstantTimeMultiplier : AbstractECMultiplier {
	private readonly BigInteger order;

	/// <summary>
	/// Take the group order from the curve. Every curve in <c>ECNamedCurveTable</c> and
	/// <c>CustomNamedCurves</c> carries one, but a caller-built <see cref="ECCurve"/> need not - see
	/// <see cref="ECConstantTimeMultiplier"/>.
	/// </summary>
	public ECConstantTimeMultiplier() : this(null) {
	}

	/// <param name="order">
	/// the group order, or null to take it from the curve; must be odd. The recoding
	///              needs the order to force the scalar odd, and <see cref="ECCurve.Order"/> is null
	///              for a curve built without one - domain parameters always carry it separately,
	///              so a caller that has <c>ECDomainParameters</c> should pass its <c>getN()</c>.
	/// </param>
	public ECConstantTimeMultiplier(BigInteger order) {
		this.order = order;
	}

	protected override ECPoint MultiplyPositive(ECPoint p, BigInteger k) {
		ECCurve c = p.Curve;
		BigInteger order = this.order != null ? this.order : c.Order;
		if (order == null) {
			throw new System.InvalidOperationException("constant-time multiplier requires a known group order");
		}
		if (!order.TestBit(0)) {
			throw new System.InvalidOperationException("constant-time multiplier requires an odd group order");
		}
		if (k.BitLength() > order.BitLength()) {
			throw new System.InvalidOperationException("constant-time multiplier doesn't support scalars larger than the curve order");
		}
		int width = GetWidth(order.BitLength());
		/*
		 * One bit of headroom above the order, so that the odd-scalar adjustment below cannot
		 * overflow: k < order, therefore k + order < 2 * order.
		 */
		int size = order.BitLength() + 1;
		int len = (size + 31) >>> 5;
		int bits = len << 5;
		int[] K = ((int[])(object)Nat.FromBigInteger(bits, k));
		int[] N = ((int[])(object)Nat.FromBigInteger(bits, order));
		int[] KN = new int[len];
		Nat.Add(len, (uint[])(object)(K), (uint[])(object)(N), (uint[])(object)(KN));
		// the recoding needs an odd scalar; the order is odd, so k + order is odd when k is not
		int oddMask = -(K[0] & 1);
		for (int i = 0; i < len; ++i) {
			K[i] = (K[i] & oddMask) | (KN[i] & ~oddMask);
		}
		/*
		 * Recode into 'd' odd digits in [-(2^width - 1), 2^width - 1]. Because K stays odd at
		 * every step, no digit is zero and the final digit is positive - so the main loop below
		 * always adds a real table entry and never has to handle the point at infinity.
		 */
		int d = (size + width - 1) / width;
		int[] digits = new int[d];
		int lowMask = (1 << (width + 1)) - 1;
		int offset = 1 << width;
		for (int i = 0; i < d - 1; ++i) {
			int digit = (K[0] & lowMask) - offset;
			digits[i] = digit;
			AddSigned(len, K, -digit);
			Nat.ShiftDownBits(len, (uint[])(object)(K), width, unchecked((uint)(0)));
		}
		digits[d - 1] = K[0];
		int half = 1 << (width - 1);
		ECPoint[] table = new ECPoint[half << 1];
		// [1]P, [3]P, ... , [2^width - 1]P
		table[0] = p;
		if (half > 1) {
			ECPoint twoP = p.Twice();
			for (int i = 1; i < half; ++i) {
				table[i] = table[i - 1].Add(twoP);
			}
		}
		// the lookup table is built from the raw coordinates, so the points must be affine first
		c.NormalizeAll(table, 0, half, null);
		for (int i = 0; i < half; ++i) {
			table[half + i] = table[i].Negate();
		}
		IECLookupTable lookupTable = c.CreateCacheSafeLookupTable(table, 0, table.Length);
		ECPoint R = lookupTable.Lookup(LookupIndex(digits[d - 1], width));
		for (int i = d - 2; i >= 0; --i) {
			R = R.TimesPow2(width);
			R = R.Add(lookupTable.Lookup(LookupIndex(digits[i], width)));
		}
		return R;
	}

	/// <summary>
	/// Table index for a signed odd digit: the magnitude selects among the odd multiples and the
	/// sign selects the negated half, so no conditional negation is needed.
	/// </summary>
	private static int LookupIndex(int digit, int width) {
		int sign = digit >> 31;
		// 0 or -1
		int abs = (digit ^ sign) - sign;
		return (abs >>> 1) | ((sign & 1) << (width - 1));
	}

	/// <summary>
	/// z += v, where v is a signed 32-bit value sign-extended across z. Used to clear the low
	/// digit before shifting; the caller guarantees the result stays non-negative.
	/// </summary>
	private static void AddSigned(int len, int[] z, int v) {
		long ext = (v >> 31) & 0xFFFFFFFFL;
		long cc = (z[0] & 0xFFFFFFFFL) + (v & 0xFFFFFFFFL);
		z[0] = (int)cc;
		cc >>>= 32;
		for (int i = 1; i < len; ++i) {
			cc += (z[i] & 0xFFFFFFFFL) + ext;
			z[i] = (int)cc;
			cc >>>= 32;
		}
	}

	/// <summary>
	/// Window width. The table costs 2^(width-1) point additions to build and the main loop runs
	/// ceil(size / width) iterations, so the useful range is narrow; these follow the same shape
	/// as the widths <see cref="WNafUtilities"/> picks for comparable scalar sizes.
	/// </summary>
	protected virtual int GetWidth(int size) {
		if (size >= 384) {
			return 6;
		}
		if (size >= 192) {
			return 5;
		}
		return 4;
	}
}

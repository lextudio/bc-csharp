namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Nat = Org.BouncyCastle.Math.Raw.Nat;

/// <summary>
/// Immutable element of <c>Fp^2 = Fp[I] / (I^2 + 1)</c>, used as the base
/// field of BLS12-381 G2.
/// </summary>
/// <remarks>
/// The two Fp components are held as <c>Fp</c> elements, c0 then c1, in one
/// int array: twelve limbs each, in Montgomery form, fully reduced. Addition,
/// subtraction, multiplication and squaring are constant time, and so is the
/// inversion of the norm in <see cref="Fp2Element.Inverse"/>; <see cref="Fp2Element.C0"/> and
/// <see cref="Fp2Element.C1"/> convert to <c>BigInteger</c> on demand.
/// </remarks>
public sealed partial class Fp2Element {
	/// <summary>Field characteristic, identical to the BLS12-381 base field p.</summary>
	public static readonly BigInteger P;

	private const int S = Fp.SIZE;

	/// <summary>The Fp^2 zero element.</summary>
	public static readonly Fp2Element Zero;

	/// <summary>The Fp^2 one element (1 + 0*I).</summary>
	public static readonly Fp2Element One;

	/// <summary>c0 at 0, c1 at <c>Fp.SIZE</c>; never modified once the element is built.</summary>
	internal readonly int[] v;

	internal Fp2Element(int[] v) {
		this.v = v;
	}

	public static Fp2Element Of(BigInteger c0, BigInteger c1) {
		int[] v = new int[2 * S];
		Fp.FromBigInteger(c0, v, 0);
		Fp.FromBigInteger(c1, v, S);
		return new Fp2Element(v);
	}

	public static Fp2Element Of(long c0, long c1) {
		return Of(BigInteger.ValueOf(c0), BigInteger.ValueOf(c1));
	}

	public static Fp2Element FromFp(BigInteger c0) {
		return Of(c0, BigInteger.ZERO);
	}

	/// <returns>real component (the c0 in c0 + c1*I).</returns>
	public BigInteger C0() {
		return Fp.ToBigInteger(v, 0);
	}

	/// <returns>imaginary component (the c1 in c0 + c1*I).</returns>
	public BigInteger C1() {
		return Fp.ToBigInteger(v, S);
	}

	public bool IsZero {
		get {
			return Fp.IsZero(v, 0) & Fp.IsZero(v, S);
		}
	}

	public Fp2Element Add(Fp2Element other) {
		int[] z = new int[2 * S];
		Fp.Add(v, 0, other.v, 0, z, 0);
		Fp.Add(v, S, other.v, S, z, S);
		return new Fp2Element(z);
	}

	public Fp2Element Sub(Fp2Element other) {
		int[] z = new int[2 * S];
		Fp.Sub(v, 0, other.v, 0, z, 0);
		Fp.Sub(v, S, other.v, S, z, S);
		return new Fp2Element(z);
	}

	public Fp2Element Neg() {
		int[] z = new int[2 * S];
		Fp.Neg(v, 0, z, 0);
		Fp.Neg(v, S, z, S);
		return new Fp2Element(z);
	}

	/// <summary>
	/// (a + b*I)(c + d*I) = (ac - bd) + (ad + bc)*I, with Karatsuba's
	/// <c>ad + bc = (a + b)(c + d) - ac - bd</c>: three Fp products, formed in
	/// full and reduced once per component.
	/// </summary>
	public Fp2Element Mul(Fp2Element other) {
		return Fp2Wide.Mul(this, other).Reduce();
	}

	/// <summary>
	/// Multiply by <c>1 + I</c>, the cubic non-residue defining Fp^6:
	/// (a + b*I)(1 + I) = (a - b) + (a + b)*I, with no Fp multiplication.
	/// </summary>
	internal Fp2Element MulByNonResidue() {
		int[] z = new int[2 * S];
		Fp.Sub(v, 0, v, S, z, 0);
		Fp.Add(v, 0, v, S, z, S);
		return new Fp2Element(z);
	}

	/// <summary>Multiply by a Fp scalar.</summary>
	public Fp2Element MulFp(BigInteger fp) {
		int[] s = new int[S];
		Fp.FromBigInteger(fp, s, 0);
		return MulFp(s);
	}

	/// <summary>Multiply by the Fp element s, in the form of <see cref="Fp"/>.</summary>
	internal Fp2Element MulFp(int[] s) {
		int[] z = new int[2 * S];
		Fp.Mul(v, 0, s, 0, z, 0);
		Fp.Mul(v, S, s, 0, z, S);
		return new Fp2Element(z);
	}

	/// <summary>(a + b*I)^2 = (a-b)(a+b) + 2ab*I: two Fp products.</summary>
	public Fp2Element Square() {
		int[] t = new int[2 * S];
		Fp.Add(v, 0, v, S, t, 0);
		Fp.Sub(v, 0, v, S, t, S);
		int[] z = new int[2 * S];
		Fp.Mul(t, 0, t, S, z, 0);
		Fp.Mul(v, 0, v, S, z, S);
		Fp.Add(z, S, z, S, z, S);
		return new Fp2Element(z);
	}

	/// <summary>
	/// Frobenius: (c0 + c1*I)^p = c0 - c1*I when p &amp;equiv; 3 (mod 4),
	/// which holds for the BLS12-381 base field.
	/// </summary>
	public Fp2Element Frobenius() {
		return Conjugate();
	}

	private Fp2Element Conjugate() {
		int[] z = new int[2 * S];
		JavaSystem.Arraycopy(v, 0, z, 0, S);
		Fp.Neg(v, S, z, S);
		return new Fp2Element(z);
	}

	/// <summary>Multiply by I: (c0 + c1*I) * I = -c1 + c0*I.</summary>
	private Fp2Element MulByI() {
		int[] z = new int[2 * S];
		Fp.Neg(v, S, z, 0);
		JavaSystem.Arraycopy(v, 0, z, S, S);
		return new Fp2Element(z);
	}

	/// <summary>
	/// Modular inverse: (c0 + c1*I)^-1 = (c0 - c1*I) / (c0^2 + c1^2), with the
	/// norm inverted by the constant-time <c>Fp.inv</c>.
	/// </summary>
	public Fp2Element Inverse() {
		if (this.IsZero) {
			throw new System.ArithmeticException("Fp2Element zero is not invertible");
		}
		int[] tt = new int[2 * Fp.WIDE];
		Fp.SqrWide(v, 0, tt, 0);
		Fp.SqrWide(v, S, tt, Fp.WIDE);
		Fp.AddWide(tt, 0, tt, Fp.WIDE, tt, 0);
		int[] norm = new int[S];
		Fp.ReduceWide(tt, 0, norm, 0);
		Fp.Inv(norm, 0, norm, 0);
		return Conjugate().MulFp(norm);
	}

	/// <summary>Modular exponentiation in Fp^2 by a non-negative integer exponent.</summary>
	public Fp2Element ModPow(BigInteger exponent) {
		if (exponent.Signum() < 0) {
			throw new System.ArgumentException("negative exponent");
		}
		Fp2Element result = One;
		Fp2Element @base = this;
		for (int i = 0; i < exponent.BitLength(); ++i) {
			if (exponent.TestBit(i)) {
				result = result.Mul(@base);
			}
			@base = @base.Square();
		}
		return result;
	}

	/// <summary>RFC 9380 sec. 4.1 sgn0 for m = 2.</summary>
	/// <remarks>
	/// <code>
	///   sign_0 = c0 mod 2
	///   zero_0 = (c0 == 0)
	///   sign_1 = c1 mod 2
	///   return sign_0 OR (zero_0 AND sign_1)
	/// </code>
	/// </remarks>
	public int Sgn0() {
		int[] t = new int[2 * S];
		Fp.FromMont(v, 0, t, 0);
		Fp.FromMont(v, S, t, S);
		int sign0 = t[0] & 1;
		int zero0 = Fp.IsZero(v, 0) ? 1 : 0;
		int sign1 = t[S] & 1;
		return sign0 | (zero0 & sign1);
	}

	/// <summary>
	/// Tries to compute a square root of <c>this</c> in Fp^2, using the
	/// Wahby-Boneh algorithm specialised to p &amp;equiv; 3 (mod 4)
	/// ("Fast and simple constant-time hashing to the BLS12-381 elliptic
	/// curve", Algorithm 1).
	/// </summary>
	/// <returns>a square root, or <c>null</c> if <c>this</c> is not a square.</returns>
	public Fp2Element SqrtOrNull() {
		if (this.IsZero) {
			return Zero;
		}
		// a1 = a^((p - 3) / 4)
		BigInteger pMinus3Over4 = P.Subtract(BigInteger.ValueOf(3)).ShiftRight(2);
		Fp2Element a1 = ModPow(pMinus3Over4);
		Fp2Element alpha = a1.Square().Mul(this);
		// a0 = alpha^p * alpha = (Frobenius(alpha)) * alpha = norm of alpha in Fp.
		Fp2Element a0 = alpha.Frobenius().Mul(alpha);
		Fp2Element minusOne = One.Neg();
		if (a0.Equals(minusOne)) {
			return null;
		}
		Fp2Element x0 = a1.Mul(this);
		if (alpha.Equals(minusOne)) {
			return x0.MulByI();
		}
		BigInteger pMinus1Over2 = P.Subtract(BigInteger.ONE).ShiftRight(1);
		Fp2Element b = One.Add(alpha).ModPow(pMinus1Over2);
		return b.Mul(x0);
	}

	public bool IsSquare {
		get {
			// a is a square in Fp^2 iff a^((p^2 - 1) / 2) = 1.
			BigInteger qMinus1Over2 = P.Multiply(P).Subtract(BigInteger.ONE).ShiftRight(1);
			return ModPow(qMinus1Over2).Equals(One);
		}
	}

	/// <summary>
	/// a if the low bit of <c>bit</c> is 1 and b if it is 0, by a masked move
	/// of the limbs: the same instructions either way.
	/// </summary>
	internal static Fp2Element Select(int bit, Fp2Element a, Fp2Element b) {
		int[] z = Arrays.Clone(b.v);
		Nat.CMov(2 * S, bit, (uint[])(object)(a.v), 0, (uint[])(object)(z), 0);
		return new Fp2Element(z);
	}

	/// <summary>
	/// t[idx], read by a scan of every entry of t, each masked by whether its
	/// index is idx, so the memory touched does not depend on idx; idx must be
	/// an index of t, and t at most 2^31 entries long.
	/// </summary>
	internal static Fp2Element Lookup(Fp2Element[] t, int idx) {
		int[] z = new int[2 * S];
		for (int i = 0; i < t.Length; ++i) {
			int mask = ((i ^ idx) - 1) >> 31;
			int[] v = t[i].v;
			for (int j = 0; j < 2 * S; ++j) {
				z[j] |= v[j] & mask;
			}
		}
		return new Fp2Element(z);
	}

	/// <summary>Each element has one form, so equal elements have equal limbs.</summary>
	public override bool Equals(object other) {
		if (!(other is Fp2Element)) {
			return false;
		}
		Fp2Element o = (Fp2Element)other;
		return Fp.Eq(v, 0, o.v, 0) & Fp.Eq(v, S, o.v, S);
	}

	public override int GetHashCode() {
		return Arrays.HashCode(v);
	}

	public override string ToString() {
		return "(" + C0().ToString(16) + " + " + C1().ToString(16) + " * I)";
	}

	static Fp2Element() {
		P = Bls12_381G1.Q;
		Zero = new Fp2Element(new int[2 * S]);
		{
			int[] one = new int[2 * S];
			JavaSystem.Arraycopy(Fp.ONE, 0, one, 0, S);
			One = new Fp2Element(one);
		}
	}
}

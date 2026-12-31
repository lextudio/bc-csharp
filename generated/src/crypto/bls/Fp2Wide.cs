namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// An unreduced element of Fp^2: both components are wide values of
/// <c>Fp.WIDE</c>, integers, possibly negative, standing for their
/// Montgomery reductions. Products of <see cref="Fp2Element"/>s are formed here in
/// full, summed, and reduced once by <c>reduce()</c>: "lazy reduction". In
/// the Fp^6 / Fp^12 tower each output coefficient is a sum of several Fp^2
/// products, so this halves the number of reductions there.
/// </summary>
/// <remarks>
/// Bounds: a product of two elements has components in <c>(-2p^2, 2p^2)</c>;
/// the tower formulas add at most a handful of such terms, staying far inside
/// the <c>|x| &lt; 2^768</c> (about 97 p^2) that <c>Fp.reduceWide</c> accepts.
/// It checks that bound rather than assume it.
/// </remarks>
internal sealed partial class Fp2Wide {
	private const int S = Fp.SIZE;

	private const int W = Fp.WIDE;

	/// <summary>c0 at 0, c1 at <c>Fp.WIDE</c>.</summary>
	private readonly int[] w;

	private Fp2Wide(int[] w) {
		this.w = w;
	}

	/// <summary>
	/// <c>a * b</c>, unreduced, by Karatsuba: three products,
	/// <c>a0 b0 - a1 b1</c> and <c>(a0 + a1)(b0 + b1) - a0 b0 - a1 b1</c>.
	/// </summary>
	internal static Fp2Wide Mul(Fp2Element a, Fp2Element b) {
		int[] x = a.v;
		int[] y = b.v;
		int[] s = new int[2 * S];
		Fp.Add(x, 0, x, S, s, 0);
		Fp.Add(y, 0, y, S, s, S);
		int[] t = new int[3 * W];
		Fp.MulWide(x, 0, y, 0, t, 0);
		Fp.MulWide(x, S, y, S, t, W);
		Fp.MulWide(s, 0, s, S, t, 2 * W);
		int[] z = new int[2 * W];
		Fp.SubWide(t, 0, t, W, z, 0);
		Fp.SubWide2(t, 2 * W, t, 0, t, W, z, W);
		return new Fp2Wide(z);
	}

	/// <summary><c>a^2 = (a0 + a1)(a0 - a1) + 2 a0 a1 * I</c>, unreduced: two products.</summary>
	internal static Fp2Wide Square(Fp2Element a) {
		int[] x = a.v;
		int[] s = new int[2 * S];
		Fp.Add(x, 0, x, S, s, 0);
		Fp.Sub(x, 0, x, S, s, S);
		int[] z = new int[2 * W];
		Fp.MulWide(s, 0, s, S, z, 0);
		Fp.MulWide(x, 0, x, S, z, W);
		Fp.AddWide(z, W, z, W, z, W);
		return new Fp2Wide(z);
	}

	internal Fp2Wide Add(Fp2Wide o) {
		int[] z = new int[2 * W];
		Fp.AddWide(w, 0, o.w, 0, z, 0);
		Fp.AddWide(w, W, o.w, W, z, W);
		return new Fp2Wide(z);
	}

	internal Fp2Wide Sub(Fp2Wide o) {
		int[] z = new int[2 * W];
		Fp.SubWide(w, 0, o.w, 0, z, 0);
		Fp.SubWide(w, W, o.w, W, z, W);
		return new Fp2Wide(z);
	}

	/// <summary>Multiply by the Fp^6 non-residue <c>1 + I</c>: <c>(c0 - c1) + (c0 + c1) * I</c>.</summary>
	internal Fp2Wide MulByNonResidue() {
		int[] z = new int[2 * W];
		Fp.SubWide(w, 0, w, W, z, 0);
		Fp.AddWide(w, 0, w, W, z, W);
		return new Fp2Wide(z);
	}

	/// <summary>The reduced element: one reduction per component.</summary>
	internal Fp2Element Reduce() {
		int[] z = new int[2 * S];
		Fp.ReduceWide(w, 0, z, 0);
		Fp.ReduceWide(w, W, z, S);
		return new Fp2Element(z);
	}
}

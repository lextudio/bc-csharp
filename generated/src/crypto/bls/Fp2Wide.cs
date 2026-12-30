namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;

/*
 * An unreduced element of Fp^2: both components are wide values of
 * {@link Fp#WIDE}, integers, possibly negative, standing for their
 * Montgomery reductions. Products of {@link Fp2Element}s are formed here in
 * full, summed, and reduced once by {@link #reduce()}: "lazy reduction". In
 * the Fp^6 / Fp^12 tower each output coefficient is a sum of several Fp^2
 * products, so this halves the number of reductions there.
 * <p>
 * Bounds: a product of two elements has components in {@code (-2p^2, 2p^2)};
 * the tower formulas add at most a handful of such terms, staying far inside
 * the {@code |x| < 2^768} (about 97 p^2) that {@link Fp#reduceWide} accepts.
 * It checks that bound rather than assume it.
 */
internal sealed partial class Fp2Wide {
	private const int S = Fp.SIZE;

	private const int W = Fp.WIDE;

	/* c0 at 0, c1 at {@link Fp#WIDE}. */
	private readonly int[] w;

	private Fp2Wide(int[] w) {
		this.w = w;
	}

	/*
	 * {@code a * b}, unreduced, by Karatsuba: three products,
	 * {@code a0 b0 - a1 b1} and {@code (a0 + a1)(b0 + b1) - a0 b0 - a1 b1}.
	 */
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

	/* {@code a^2 = (a0 + a1)(a0 - a1) + 2 a0 a1 * I}, unreduced: two products. */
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

	/* Multiply by the Fp^6 non-residue {@code 1 + I}: {@code (c0 - c1) + (c0 + c1) * I}. */
	internal Fp2Wide MulByNonResidue() {
		int[] z = new int[2 * W];
		Fp.SubWide(w, 0, w, W, z, 0);
		Fp.AddWide(w, 0, w, W, z, W);
		return new Fp2Wide(z);
	}

	/* The reduced element: one reduction per component. */
	internal Fp2Element Reduce() {
		int[] z = new int[2 * S];
		Fp.ReduceWide(w, 0, z, 0);
		Fp.ReduceWide(w, W, z, S);
		return new Fp2Element(z);
	}
}

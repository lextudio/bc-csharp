namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * A cell holding an element re + im * i of GF(p^2) = GF(p)[i]/(i^2 + 1). The operations belong to the
 * {@link Fp2Field} of the parameter set.
 */
internal sealed partial class Fp2 {
	internal readonly Fp re;

	internal readonly Fp im;

	/* Zero. */
	internal Fp2() {
		this.re = new Fp();
		this.im = new Fp();
	}

	/* A new cell with the values of {@code re} and {@code im}. */
	internal Fp2(Fp re, Fp im) {
		this.re = new Fp();
		this.im = new Fp();
		JavaSystem.Arraycopy(re.v, 0, this.re.v, 0, Fp.LIMBS);
		JavaSystem.Arraycopy(im.v, 0, this.im.v, 0, Fp.LIMBS);
	}

	/* dst = src, as {@link Fp2Field#fp2Copy} ({@code fp2_copy}) does. */
	internal static void Copy(Fp2 dst, Fp2 src) {
		JavaSystem.Arraycopy(src.re.v, 0, dst.re.v, 0, Fp.LIMBS);
		JavaSystem.Arraycopy(src.im.v, 0, dst.im.v, 0, Fp.LIMBS);
	}

	/* Sets this element to zero, to clear a secret value. */
	internal void Clear() {
		re.Clear();
		im.Clear();
	}
}

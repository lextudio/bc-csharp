namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// A cell holding an element re + im * i of GF(p^2) = GF(p)[i]/(i^2 + 1). The operations belong to the
/// <see cref="Fp2Field"/> of the parameter set.
/// </summary>
internal sealed partial class Fp2 {
	internal readonly Fp re;

	internal readonly Fp im;

	/// <summary>Zero.</summary>
	internal Fp2() {
		this.re = new Fp();
		this.im = new Fp();
	}

	/// <summary>A new cell with the values of <c>re</c> and <c>im</c>.</summary>
	internal Fp2(Fp re, Fp im) {
		this.re = new Fp();
		this.im = new Fp();
		JavaSystem.Arraycopy(re.v, 0, this.re.v, 0, Fp.LIMBS);
		JavaSystem.Arraycopy(im.v, 0, this.im.v, 0, Fp.LIMBS);
	}

	/// <summary>dst = src, as <c>Fp2Field.fp2Copy</c> (<c>fp2_copy</c>) does.</summary>
	internal static void Copy(Fp2 dst, Fp2 src) {
		JavaSystem.Arraycopy(src.re.v, 0, dst.re.v, 0, Fp.LIMBS);
		JavaSystem.Arraycopy(src.im.v, 0, dst.im.v, 0, Fp.LIMBS);
	}

	/// <summary>Sets this element to zero, to clear a secret value.</summary>
	internal void Clear() {
		re.Clear();
		im.Clear();
	}
}

namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// <c>ec_curve_t</c>: the Montgomery curve y^2 = x^3 + (A/C) x^2 + x given projectively by (A : C), C != 0,
/// together with A24 = (A + 2C : 4C) once <c>isA24ComputedAndNormalized</c> says it holds ((A + 2C) / 4C : 1).
/// </summary>
internal sealed partial class EcCurve {
	internal readonly Fp2 A;

	internal readonly Fp2 C;

	internal readonly EcPoint A24;

	internal bool isA24ComputedAndNormalized;

	/// <summary>
	/// <c>ec_curve_init</c>: (A : C) = (0 : 1), A24 = (1 : 0) and not computed, over the field <c>gf</c>.
	/// </summary>
	internal EcCurve(Fp2Field gf) {
		this.A = new Fp2();
		this.C = new Fp2();
		gf.Fp2SetOne(this.C);
		this.A24 = new EcPoint(gf);
		this.isA24ComputedAndNormalized = false;
	}

	/// <summary>A new curve with the values of <c>src</c>.</summary>
	private EcCurve(EcCurve src) {
		this.A = new Fp2(src.A.re, src.A.im);
		this.C = new Fp2(src.C.re, src.C.im);
		this.A24 = EcPoint.CopyOf(src.A24);
		this.isA24ComputedAndNormalized = src.isA24ComputedAndNormalized;
	}

	/// <summary><c>ec_copy_curve</c>.</summary>
	internal static void Copy(EcCurve dst, EcCurve src) {
		Fp2.Copy(dst.A, src.A);
		Fp2.Copy(dst.C, src.C);
		dst.isA24ComputedAndNormalized = src.isA24ComputedAndNormalized;
		EcPoint.Copy(dst.A24, src.A24);
	}

	/// <summary>A new curve with the values of <c>src</c>.</summary>
	internal static EcCurve CopyOf(EcCurve src) {
		return new EcCurve(src);
	}
}

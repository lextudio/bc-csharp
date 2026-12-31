namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// <c>ec_point_t</c>: a point (X : Z) of the Kummer line of a Montgomery curve, that is a point up to sign given by
/// its projective x-coordinate.
/// </summary>
internal sealed partial class EcPoint {
	internal readonly Fp2 x;

	internal readonly Fp2 z;

	/// <summary><c>ec_point_init</c>: the point at infinity (1 : 0), over the field <c>gf</c>.</summary>
	internal EcPoint(Fp2Field gf) {
		this.x = new Fp2();
		this.z = new Fp2();
		gf.Fp2SetOne(this.x);
	}

	/// <summary>A new point with the coordinates of <c>src</c>.</summary>
	private EcPoint(EcPoint src) {
		this.x = new Fp2(src.x.re, src.x.im);
		this.z = new Fp2(src.z.re, src.z.im);
	}

	/// <summary><c>ec_copy_point</c>.</summary>
	internal static void Copy(EcPoint dst, EcPoint src) {
		Fp2.Copy(dst.x, src.x);
		Fp2.Copy(dst.z, src.z);
	}

	/// <summary>A new point with the coordinates of <c>src</c>.</summary>
	internal static EcPoint CopyOf(EcPoint src) {
		return new EcPoint(src);
	}

	/// <summary>Zeroes both coordinates, to clear a secret point; the result is not a point.</summary>
	internal void Clear() {
		x.Clear();
		z.Clear();
	}
}

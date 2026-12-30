namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * {@code ec_point_t}: a point (X : Z) of the Kummer line of a Montgomery curve, that is a point up to sign given by
 * its projective x-coordinate.
 */
internal sealed partial class EcPoint {
	internal readonly Fp2 x;

	internal readonly Fp2 z;

	/* {@code ec_point_init}: the point at infinity (1 : 0), over the field {@code gf}. */
	internal EcPoint(Fp2Field gf) {
		this.x = new Fp2();
		this.z = new Fp2();
		gf.Fp2SetOne(this.x);
	}

	/* A new point with the coordinates of {@code src}. */
	private EcPoint(EcPoint src) {
		this.x = new Fp2(src.x.re, src.x.im);
		this.z = new Fp2(src.z.re, src.z.im);
	}

	/* {@code ec_copy_point}. */
	internal static void Copy(EcPoint dst, EcPoint src) {
		Fp2.Copy(dst.x, src.x);
		Fp2.Copy(dst.z, src.z);
	}

	/* A new point with the coordinates of {@code src}. */
	internal static EcPoint CopyOf(EcPoint src) {
		return new EcPoint(src);
	}

	/* Zeroes both coordinates, to clear a secret point; the result is not a point. */
	internal void Clear() {
		x.Clear();
		z.Clear();
	}
}

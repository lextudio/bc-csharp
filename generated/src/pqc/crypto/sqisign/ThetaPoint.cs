namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * {@code theta_point_t}: a point (x : y : z : t) in level-2 theta coordinates of an abelian surface, or, read as its
 * theta null point, the surface itself.
 */
internal sealed partial class ThetaPoint {
	internal readonly Fp2 x = new Fp2();

	internal readonly Fp2 y = new Fp2();

	internal readonly Fp2 z = new Fp2();

	internal readonly Fp2 t = new Fp2();

	/* {@code theta_copy}, and C's assignment of a {@code theta_point_t}. */
	internal static void Copy(ThetaPoint dst, ThetaPoint src) {
		Fp2.Copy(dst.x, src.x);
		Fp2.Copy(dst.y, src.y);
		Fp2.Copy(dst.z, src.z);
		Fp2.Copy(dst.t, src.t);
	}

	/* A new point with the coordinates of {@code src}. */
	internal static ThetaPoint CopyOf(ThetaPoint src) {
		ThetaPoint p = new ThetaPoint();
		Copy(p, src);
		return p;
	}

	/* {@code len} new points, all coordinates zero. */
	internal static ThetaPoint[] NewArray(int len) {
		ThetaPoint[] points = new ThetaPoint[len];
		for (int i = 0; i < len; i++) {
			points[i] = new ThetaPoint();
		}
		return points;
	}
}

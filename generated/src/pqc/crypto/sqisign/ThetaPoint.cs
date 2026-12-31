namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// <c>theta_point_t</c>: a point (x : y : z : t) in level-2 theta coordinates of an abelian surface, or, read as its
/// theta null point, the surface itself.
/// </summary>
internal sealed partial class ThetaPoint {
	internal readonly Fp2 x = new Fp2();

	internal readonly Fp2 y = new Fp2();

	internal readonly Fp2 z = new Fp2();

	internal readonly Fp2 t = new Fp2();

	/// <summary><c>theta_copy</c>, and C's assignment of a <c>theta_point_t</c>.</summary>
	internal static void Copy(ThetaPoint dst, ThetaPoint src) {
		Fp2.Copy(dst.x, src.x);
		Fp2.Copy(dst.y, src.y);
		Fp2.Copy(dst.z, src.z);
		Fp2.Copy(dst.t, src.t);
	}

	/// <summary>A new point with the coordinates of <c>src</c>.</summary>
	internal static ThetaPoint CopyOf(ThetaPoint src) {
		ThetaPoint p = new ThetaPoint();
		Copy(p, src);
		return p;
	}

	/// <summary><c>len</c> new points, all coordinates zero.</summary>
	internal static ThetaPoint[] NewArray(int len) {
		ThetaPoint[] points = new ThetaPoint[len];
		for (int i = 0; i < len; i++) {
			points[i] = new ThetaPoint();
		}
		return points;
	}
}

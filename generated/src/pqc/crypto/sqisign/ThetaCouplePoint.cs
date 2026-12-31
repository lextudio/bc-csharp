namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// <c>theta_couple_point_t</c>: a point (P1, P2) of a product E1 x E2 of Montgomery curves, each coordinate x-only.
/// </summary>
internal sealed partial class ThetaCouplePoint {
	internal readonly EcPoint P1;

	internal readonly EcPoint P2;

	/// <summary>Both points the point at infinity (1 : 0), over the field <c>gf</c>.</summary>
	internal ThetaCouplePoint(Fp2Field gf) {
		this.P1 = new EcPoint(gf);
		this.P2 = new EcPoint(gf);
	}

	/// <summary>C's assignment of a <c>theta_couple_point_t</c>.</summary>
	internal static void Copy(ThetaCouplePoint dst, ThetaCouplePoint src) {
		EcPoint.Copy(dst.P1, src.P1);
		EcPoint.Copy(dst.P2, src.P2);
	}

	/// <summary><c>len</c> new couples over the field <c>gf</c>, both points the point at infinity (1 : 0).</summary>
	internal static ThetaCouplePoint[] NewArray(Fp2Field gf, int len) {
		ThetaCouplePoint[] points = new ThetaCouplePoint[len];
		for (int i = 0; i < len; i++) {
			points[i] = new ThetaCouplePoint(gf);
		}
		return points;
	}
}

namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * {@code theta_couple_point_t}: a point (P1, P2) of a product E1 x E2 of Montgomery curves, each coordinate x-only.
 */
internal sealed partial class ThetaCouplePoint {
	internal readonly EcPoint P1;

	internal readonly EcPoint P2;

	/* Both points the point at infinity (1 : 0), over the field {@code gf}. */
	internal ThetaCouplePoint(Fp2Field gf) {
		this.P1 = new EcPoint(gf);
		this.P2 = new EcPoint(gf);
	}

	/* C's assignment of a {@code theta_couple_point_t}. */
	internal static void Copy(ThetaCouplePoint dst, ThetaCouplePoint src) {
		EcPoint.Copy(dst.P1, src.P1);
		EcPoint.Copy(dst.P2, src.P2);
	}

	/* {@code len} new couples over the field {@code gf}, both points the point at infinity (1 : 0). */
	internal static ThetaCouplePoint[] NewArray(Fp2Field gf, int len) {
		ThetaCouplePoint[] points = new ThetaCouplePoint[len];
		for (int i = 0; i < len; i++) {
			points[i] = new ThetaCouplePoint(gf);
		}
		return points;
	}
}

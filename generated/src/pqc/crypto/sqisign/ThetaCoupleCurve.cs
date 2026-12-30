namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * {@code theta_couple_curve_t}: a product E1 x E2 of Montgomery curves.
 */
internal sealed partial class ThetaCoupleCurve {
	internal readonly EcCurve E1;

	internal readonly EcCurve E2;

	/* Both curves as {@link EcCurve#EcCurve(Fp2Field)} initialises them. */
	internal ThetaCoupleCurve(Fp2Field gf) {
		this.E1 = new EcCurve(gf);
		this.E2 = new EcCurve(gf);
	}
}

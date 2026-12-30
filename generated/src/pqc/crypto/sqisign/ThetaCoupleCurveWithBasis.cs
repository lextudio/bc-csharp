namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * {@code theta_couple_curve_with_basis_t}: a product E1 x E2 of Montgomery curves with a basis B1 of a 2-power
 * torsion subgroup of E1 and B2 of E2.
 */
internal sealed partial class ThetaCoupleCurveWithBasis {
	internal readonly EcCurve E1;

	internal readonly EcCurve E2;

	internal readonly EcBasis B1;

	internal readonly EcBasis B2;

	/* The curves and bases as {@link EcCurve#EcCurve(Fp2Field)} and {@link EcBasis#EcBasis(Fp2Field)} set them. */
	internal ThetaCoupleCurveWithBasis(Fp2Field gf) {
		this.E1 = new EcCurve(gf);
		this.E2 = new EcCurve(gf);
		this.B1 = new EcBasis(gf);
		this.B2 = new EcBasis(gf);
	}
}

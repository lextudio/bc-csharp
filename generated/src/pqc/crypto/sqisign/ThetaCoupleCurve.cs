namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary><c>theta_couple_curve_t</c>: a product E1 x E2 of Montgomery curves.</summary>
internal sealed partial class ThetaCoupleCurve {
	internal readonly EcCurve E1;

	internal readonly EcCurve E2;

	/// <summary>Both curves as <c>EcCurve.EcCurve(Fp2Field)</c> initialises them.</summary>
	internal ThetaCoupleCurve(Fp2Field gf) {
		this.E1 = new EcCurve(gf);
		this.E2 = new EcCurve(gf);
	}
}

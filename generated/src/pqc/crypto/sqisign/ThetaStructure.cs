namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * {@code theta_structure_t}: an abelian surface in theta coordinates as the doubling formula of
 * {@link HdTheta#dbl} needs it: the inverse of its dual theta null point, the inverse of the squared theta null point
 * once {@link HdTheta#precomputation} has run ({@link #precomputation} says whether it has), and in
 * {@link #dblData} the products a step of the chain keeps to rebuild the dual theta null point
 * ({@link HdTheta#extractDualNullPoint}).
 */
internal sealed partial class ThetaStructure {
	internal readonly ThetaPoint invDualNullPoint = new ThetaPoint();

	internal readonly ThetaPoint dblData = new ThetaPoint();

	internal readonly ThetaPoint invSqrNullPoint = new ThetaPoint();

	internal bool precomputation;
}

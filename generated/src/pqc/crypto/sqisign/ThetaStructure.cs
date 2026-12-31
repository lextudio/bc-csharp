namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// <c>theta_structure_t</c>: an abelian surface in theta coordinates as the doubling formula of
/// <c>HdTheta.dbl</c> needs it: the inverse of its dual theta null point, the inverse of the squared theta null point
/// once <c>HdTheta.precomputation</c> has run (<c>precomputation</c> says whether it has), and in
/// <c>dblData</c> the products a step of the chain keeps to rebuild the dual theta null point
/// (<c>HdTheta.extractDualNullPoint</c>).
/// </summary>
internal sealed partial class ThetaStructure {
	internal readonly ThetaPoint invDualNullPoint = new ThetaPoint();

	internal readonly ThetaPoint dblData = new ThetaPoint();

	internal readonly ThetaPoint invSqrNullPoint = new ThetaPoint();

	internal bool precomputation;
}

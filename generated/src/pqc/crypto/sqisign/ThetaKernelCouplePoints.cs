namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// <c>theta_kernel_couple_points_t</c>: the generators T1 and T2 of the kernel of a chain of (2, 2)-isogenies from
/// a product E1 x E2. A chain of length n wants them of order 2^(n + 2) and computes the isogeny of kernel
/// [4]&lt;T1, T2&gt;; the remaining factor of 4 is what the gluing and the steps after it interpolate from.
/// </summary>
internal sealed partial class ThetaKernelCouplePoints {
	internal readonly ThetaCouplePoint T1;

	internal readonly ThetaCouplePoint T2;

	/// <summary>All four points the point at infinity (1 : 0), over the field <c>gf</c>.</summary>
	internal ThetaKernelCouplePoints(Fp2Field gf) {
		this.T1 = new ThetaCouplePoint(gf);
		this.T2 = new ThetaCouplePoint(gf);
	}
}

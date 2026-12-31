namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// <c>theta_gluing_t</c>: the first step of a chain, the (2, 2)-isogeny from E1 x E2 to an abelian surface that is
/// not a product. It holds the 4 x 4 change of coordinates <c>M</c> (<c>gluing_change_coord_matrix_t</c>) from the
/// product theta structure to the one adapted to the kernel, the codomain theta null point and the inverse of its dual
/// (both with t = 0, which is what sets the gluing apart from the later steps), and the inverses of the images of the
/// two kernel points of order 8.
/// </summary>
internal sealed partial class ThetaGluing {
	internal readonly ThetaPoint invImageK1_8 = new ThetaPoint();

	internal readonly ThetaPoint invImageK2_8 = new ThetaPoint();

	internal readonly Fp2[][] M = Arrays.New<Fp2>(4, 4);

	internal readonly ThetaPoint invDualThetaNull = new ThetaPoint();

	internal readonly ThetaPoint codomain = new ThetaPoint();

	internal ThetaGluing() {
		for (int i = 0; i < 4; i++) {
			for (int j = 0; j < 4; j++) {
				M[i][j] = new Fp2();
			}
		}
	}
}

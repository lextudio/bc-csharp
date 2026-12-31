namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// <c>ec_change_coord_matrix_t</c>: the matrix [a, b; c, d] of an x-only change of coordinates
/// (X : Z) -&gt; (aX + bZ : cX + dZ), see <c>EcIsogeny.applyIsomorphism</c>.
/// </summary>
internal sealed partial class EcChangeMatrix {
	internal readonly Fp2 a = new Fp2();

	internal readonly Fp2 b = new Fp2();

	internal readonly Fp2 c = new Fp2();

	internal readonly Fp2 d = new Fp2();
}

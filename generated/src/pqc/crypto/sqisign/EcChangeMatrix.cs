namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * {@code ec_change_coord_matrix_t}: the matrix [a, b; c, d] of an x-only change of coordinates
 * (X : Z) -> (aX + bZ : cX + dZ), see {@link EcIsogeny#applyIsomorphism}.
 */
internal sealed partial class EcChangeMatrix {
	internal readonly Fp2 a = new Fp2();

	internal readonly Fp2 b = new Fp2();

	internal readonly Fp2 c = new Fp2();

	internal readonly Fp2 d = new Fp2();
}

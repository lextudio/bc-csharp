namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// <c>secret_key_t</c>: the public curve E_pk, the secret ideal, the change-of-basis matrix between the canonical
/// basis of E_pk[2^(lambda + 2)] and the image of the basis of E0 under the secret isogeny, and the canonical basis
/// itself (set by key generation, neither encoded nor decoded).
/// </summary>
internal sealed partial class SQIsignSecretKeyData {
	/// <summary><c>curve</c>: E_pk, as (A : 1).</summary>
	internal readonly EcCurve curve;

	/// <summary><c>secret_ideal</c>.</summary>
	internal readonly QuatIdeal secretIdeal = new QuatIdeal();

	/// <summary>
	/// <c>mat_BAcan_to_BA0_two</c>, entry [i][j] in row i and column j: a point with coordinates v on the canonical
	/// basis has coordinates mat v on the image of the basis of E0[2^f], modulo 2^lambda; normalised against its
	/// negative, entries in [0, 2^lambda] (2^lambda only where the normalisation negates a zero entry, as in C).
	/// </summary>
	internal readonly Ibz[][] matBAcanToBA0Two = Ibz.Mat(2, 2);

	/// <summary><c>canonical_basis</c>: the canonical basis of E_pk[2^(lambda + 2)].</summary>
	internal readonly EcBasis canonicalBasis;

	/// <summary>
	/// The curve and basis as <c>EcCurve.EcCurve(Fp2Field)</c> and <c>EcBasis.EcBasis(Fp2Field)</c> set them.
	/// </summary>
	internal SQIsignSecretKeyData(Fp2Field gf) {
		this.curve = new EcCurve(gf);
		this.canonicalBasis = new EcBasis(gf);
	}
}

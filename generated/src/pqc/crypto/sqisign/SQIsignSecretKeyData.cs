namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * {@code secret_key_t}: the public curve E_pk, the secret ideal, the change-of-basis matrix between the canonical
 * basis of E_pk[2^(lambda + 2)] and the image of the basis of E0 under the secret isogeny, and the canonical basis
 * itself (set by key generation, neither encoded nor decoded).
 */
internal sealed partial class SQIsignSecretKeyData {
	/* {@code curve}: E_pk, as (A : 1). */
	internal readonly EcCurve curve;

	/* {@code secret_ideal}. */
	internal readonly QuatIdeal secretIdeal = new QuatIdeal();

	/*
	 * {@code mat_BAcan_to_BA0_two}, entry [i][j] in row i and column j: a point with coordinates v on the canonical
	 * basis has coordinates mat v on the image of the basis of E0[2^f], modulo 2^lambda; normalised against its
	 * negative, entries in [0, 2^lambda] (2^lambda only where the normalisation negates a zero entry, as in C).
	 */
	internal readonly Ibz[][] matBAcanToBA0Two = Ibz.Mat(2, 2);

	/* {@code canonical_basis}: the canonical basis of E_pk[2^(lambda + 2)]. */
	internal readonly EcBasis canonicalBasis;

	/* The curve and basis as {@link EcCurve#EcCurve(Fp2Field)} and {@link EcBasis#EcBasis(Fp2Field)} set them. */
	internal SQIsignSecretKeyData(Fp2Field gf) {
		this.curve = new EcCurve(gf);
		this.canonicalBasis = new EcBasis(gf);
	}
}

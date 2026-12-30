namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * {@code public_key_t}: the public curve E_pk, as (A : 1) once decoded, and the hint of its canonical basis of the
 * 2^(lambda + 2)-torsion.
 */
internal sealed partial class SQIsignPublicKeyData {
	internal readonly EcCurve curve;

	/* {@code hint_pk}, a byte value. */
	internal int hintPk;

	/* The curve as {@link EcCurve#EcCurve(Fp2Field)} initialises it, and hint 0. */
	internal SQIsignPublicKeyData(Fp2Field gf) {
		this.curve = new EcCurve(gf);
	}
}

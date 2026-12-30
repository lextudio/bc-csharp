namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/*
 * {@code signature_t}: the Montgomery coefficient of the auxiliary curve E_aux, the matrix taking the canonical
 * basis of the 2^(RESPONSE_BITS + 2)-torsion of the challenge curve E_chl to the basis the response isogeny needs,
 * the challenge, and the hints of the canonical bases of E_aux and E_chl.
 */
internal sealed partial class SQIsignSignature {
	/* {@code E_aux_A}. */
	internal readonly Fp2 eAuxA = new Fp2();

	/*
	 * {@code mat_Bchall_can_to_B_chall}, entry [i][j] in row i and column j: the first new basis point is
	 * [m00]P + [m10]Q, the second [m01]P + [m11]Q. Non-negative; the verifier wants them below 2^(RESPONSE_BITS + 2).
	 */
	internal readonly BigInteger[][] matBchallCanToBChall = new BigInteger[][] { new BigInteger[] { BigIntegers.Zero, BigIntegers.Zero }, new BigInteger[] { BigIntegers.Zero, BigIntegers.Zero } };

	/* {@code chall_coeff}: the challenge, a non-negative integer of CHALLENGE_BYTES bytes. */
	internal BigInteger challCoeff = BigIntegers.Zero;

	/* {@code hint_aux}, a byte value. */
	internal int hintAux;

	/* {@code hint_chall}, a byte value. */
	internal int hintChall;
}

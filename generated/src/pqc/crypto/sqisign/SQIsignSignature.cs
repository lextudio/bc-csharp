namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/// <summary>
/// <c>signature_t</c>: the Montgomery coefficient of the auxiliary curve E_aux, the matrix taking the canonical
/// basis of the 2^(RESPONSE_BITS + 2)-torsion of the challenge curve E_chl to the basis the response isogeny needs,
/// the challenge, and the hints of the canonical bases of E_aux and E_chl.
/// </summary>
internal sealed partial class SQIsignSignature {
	/// <summary><c>E_aux_A</c>.</summary>
	internal readonly Fp2 eAuxA = new Fp2();

	/// <summary>
	/// <c>mat_Bchall_can_to_B_chall</c>, entry [i][j] in row i and column j: the first new basis point is
	/// [m00]P + [m10]Q, the second [m01]P + [m11]Q. Non-negative; the verifier wants them below 2^(RESPONSE_BITS + 2).
	/// </summary>
	internal readonly BigInteger[][] matBchallCanToBChall = new BigInteger[][] { new BigInteger[] { BigIntegers.Zero, BigIntegers.Zero }, new BigInteger[] { BigIntegers.Zero, BigIntegers.Zero } };

	/// <summary><c>chall_coeff</c>: the challenge, a non-negative integer of CHALLENGE_BYTES bytes.</summary>
	internal BigInteger challCoeff = BigIntegers.Zero;

	/// <summary><c>hint_aux</c>, a byte value.</summary>
	internal int hintAux;

	/// <summary><c>hint_chall</c>, a byte value.</summary>
	internal int hintChall;
}

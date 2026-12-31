namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// A cell holding an element of GF(p): a representative of the element in the Montgomery form of the parameter set's
/// <see cref="Fp2Field"/>, in int limbs of radix 2^28 or 2^29 (12, 18 or 24 of them; the field describes the form). The
/// array has room for the largest prime; the limbs above the parameter set's stay zero, so the all-zero cell is zero.
/// Every operation belongs to the field, including the conversions from and to <c>java.math.BigInteger</c>
/// (<c>Fp2Field.fpFromBigInteger</c>, <c>Fp2Field.fpToBigInteger</c>).
/// </summary>
internal sealed partial class Fp {
	/// <summary>Limbs for the largest prime, p664_17 = 17 * 2^664 - 1: 24 limbs of radix 2^28.</summary>
	internal const int LIMBS = 24;

	internal readonly int[] v = new int[LIMBS];

	/// <summary>Zero.</summary>
	internal Fp() {
	}

	/// <summary>Sets this element to zero, to clear a secret value.</summary>
	internal void Clear() {
		Arrays.Fill(v, 0);
	}
}

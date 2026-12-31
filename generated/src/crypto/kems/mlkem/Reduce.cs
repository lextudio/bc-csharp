namespace Org.BouncyCastle.Crypto.Kems.MLKem;

using Org.BouncyCastle.Sharpen;

internal partial class Reduce {
	internal static short BarrettReduce(short a) {
		short v = unchecked((short)(((1L << 26) + (MLKemEngine.Q / 2)) / MLKemEngine.Q));
		short t = (short)((v * a) >> 26);
		t = (short)(t * MLKemEngine.Q);
		return (short)(a - t);
	}

	// q^-1 mod 2^32, as a signed int
	private const int QINV_PLANTARD = 1806234369;

	/// <summary>
	/// Plantard multiplication with l = 16, alpha = 3 (Plantard 2021, with the signed variant of
	/// Huang et al., TCHES 2022): a * c mod q, for cPrime the constant c encoded as
	/// ((-2^32 * c) mod q) * q^-1 mod 2^32. Whatever a and cPrime, the result is ((h + 8) * q) &gt;&gt; 16
	/// for the 16-bit high half h of a * cPrime, so it lies in [-(q + 1) / 2, q / 2]. It is congruent
	/// to a * c whenever P = a * ((-2^32 * c) mod q) lies in [-458,753 * q, 2^32 - 2^19 * q - 1] =
	/// [-1,527,188,737, 2,549,612,543], and goes wrong for some P just outside either end.
	/// That range contains Huang et al.'s
	/// |P| &lt;= q^2 * 2^6, so every 16-bit a qualifies, and for |P| &lt; 2^31 the result is the centred
	/// remainder.
	/// </summary>
	internal static short PlantardMul(int a, int cPrime) {
		int t = a * cPrime;
		t = ((t >> 16) + 8) * MLKemEngine.Q;
		return (short)(t >> 16);
	}

	/// <summary>
	/// Plantard reduction: a * -2^-32 mod q, congruent for every a &gt;= -1,527,188,737 (P = a in
	/// <c>plantardMul</c>). Like every Plantard multiplication it lies in [-(q + 1) / 2, q / 2]
	/// for every int a, which is what the inverse NTT of <see cref="PlantardTransform"/> relies on.
	/// </summary>
	internal static short PlantardReduce(int a) {
		return PlantardMul(a, QINV_PLANTARD);
	}

	internal static short CondSubQ(short a) {
		a = unchecked((short)(a - (MLKemEngine.Q)));
		a = unchecked((short)(a + ((a >> 15) & MLKemEngine.Q)));
		return a;
	}

	// NB: We only care about the sign bit of the result: it will be 1 iff the argument was in range
	internal static int CheckModulus(short a) {
		return a - MLKemEngine.Q;
	}
}

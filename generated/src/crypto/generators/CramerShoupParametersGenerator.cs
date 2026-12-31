namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CramerShoupParameters = Org.BouncyCastle.Crypto.Parameters.CramerShoupParameters;
using DHParameters = Org.BouncyCastle.Crypto.Parameters.DHParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;

public partial class CramerShoupParametersGenerator {
	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private int size;

	private int certainty;

	private SecureRandom random;

	/// <summary>Initialise the parameters generator.</summary>
	/// <param name="size">bit length for the prime p</param>
	/// <param name="certainty">
	/// a measure of the uncertainty that the caller is willing to tolerate:
	///                  the probability that the generated modulus is prime exceeds (1 - 1/2^certainty).
	///                  The execution time of this method is proportional to the value of this parameter.
	/// </param>
	/// <param name="random">a source of randomness</param>
	public virtual void Init(int size, int certainty, SecureRandom random) {
		this.size = size;
		this.certainty = certainty;
		this.random = random;
	}

	/// <summary>
	/// which generates the p and g values from the given parameters, returning
	/// the CramerShoupParameters object.
	/// </summary>
	/// <returns>a generated CramerShoupParameters object.</returns>
	/// <remarks>Note: can take a while...</remarks>
	public virtual CramerShoupParameters GenerateParameters() {
		//
		// find a safe prime p where p = 2*q + 1, where p and q are prime.
		//
		BigInteger[] safePrimes = CramerShoupParametersGenerator.ParametersHelper.GenerateSafePrimes(size, certainty, random);
		//        BigInteger p = safePrimes[0];
		BigInteger q = safePrimes[1];
		BigInteger g1 = CramerShoupParametersGenerator.ParametersHelper.SelectGenerator(q, random);
		BigInteger g2 = CramerShoupParametersGenerator.ParametersHelper.SelectGenerator(q, random);
		while (g1.Equals(g2)) {
			g2 = CramerShoupParametersGenerator.ParametersHelper.SelectGenerator(q, random);
		}
		return new CramerShoupParameters(q, g1, g2, Sha256Digest.NewInstance());
	}

	public virtual CramerShoupParameters GenerateParameters(DHParameters dhParams) {
		BigInteger p = dhParams.P;
		BigInteger g1 = dhParams.G;
		// now we just need a second generator
		BigInteger g2 = CramerShoupParametersGenerator.ParametersHelper.SelectGenerator(p, random);
		while (g1.Equals(g2)) {
			g2 = CramerShoupParametersGenerator.ParametersHelper.SelectGenerator(p, random);
		}
		return new CramerShoupParameters(p, g1, g2, Sha256Digest.NewInstance());
	}

	internal partial class ParametersHelper {
		internal static readonly BigInteger TWO = BigInteger.ValueOf(2);

		/*
		 * Finds a pair of prime BigInteger's {p, q: p = 2q + 1}
		 *
		 * (see: Handbook of Applied Cryptography 4.86)
		 */
		internal static BigInteger[] GenerateSafePrimes(int size, int certainty, SecureRandom random) {
			return DHParametersHelper.GenerateSafePrimes(size, certainty, random, false);
		}

		internal static BigInteger SelectGenerator(BigInteger p, SecureRandom random) {
			BigInteger pMinusTwo = p.Subtract(TWO);
			BigInteger g;
			/*
			 * RFC 2631 2.2.1.2 (and see: Handbook of Applied Cryptography 4.81)
			 */
			do {
				BigInteger h = BigIntegers.CreateRandomInRange(TWO, pMinusTwo, random);
				g = h.ModPow(TWO, p);
			} while (g.Equals(ONE));
			return g;
		}
	}
}

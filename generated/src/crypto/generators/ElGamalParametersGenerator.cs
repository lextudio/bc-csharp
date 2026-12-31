namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ElGamalParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class ElGamalParametersGenerator {
	private int size;

	private int certainty;

	private SecureRandom random;

	public virtual void Init(int size, int certainty, SecureRandom random) {
		this.size = size;
		this.certainty = certainty;
		this.random = random;
	}

	/// <summary>
	/// which generates the p and g values from the given parameters,
	/// returning the ElGamalParameters object.
	/// </summary>
	/// <returns>a generated ElGamal parameters object.</returns>
	/// <remarks>Note: can take a while...</remarks>
	public virtual ElGamalParameters GenerateParameters() {
		//
		// find a safe prime p where p = 2*q + 1, where p and q are prime.
		//
		//        BigInteger[] safePrimes = DHParametersHelper.generateSafePrimes(size, certainty, random, false);
		//
		//        BigInteger p = safePrimes[0];
		//        BigInteger q = safePrimes[1];
		//        BigInteger g = DHParametersHelper.selectGenerator(p, q, random);
		// Generate a safe prime p (p == 2.q + 1) for which 2 has order q
		BigInteger[] safePrimes = DHParametersHelper.GenerateSafePrimes(size, certainty, random, true);
		BigInteger p = safePrimes[0];
		//        BigInteger q = safePrimes[1];
		//        assert (p.intValue() & 7) == 7;
		BigInteger g = BigIntegers.Two;
		return new ElGamalParameters(p, g);
	}
}

namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using RsaPrivateCrtKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaPrivateCrtKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Generate a random factor suitable for use with RSA blind signatures
/// as outlined in Chaum's blinding and unblinding as outlined in
/// "Handbook of Applied Cryptography", page 475.
/// </summary>
public partial class RsaBlindingFactorGenerator {
	private static BigInteger TWO = BigInteger.ValueOf(2);

	private RsaKeyParameters key;

	private SecureRandom random;

	/// <summary>Initialise the factor generator</summary>
	/// <param name="param">the necessary RSA key parameters.</param>
	public virtual void Init(ICipherParameters param) {
		if (param is ParametersWithRandom) {
			ParametersWithRandom rParam = (ParametersWithRandom)param;
			key = (RsaKeyParameters)rParam.Parameters;
			random = rParam.Random;
		}
		else {
			key = (RsaKeyParameters)param;
			random = CryptoServicesRegistrar.SecureRandom;
		}
		if (key is RsaPrivateCrtKeyParameters) {
			throw new System.ArgumentException("generator requires RSA public key");
		}
	}

	/// <summary>Generate a suitable blind factor for the public key the generator was initialised with.</summary>
	/// <returns>a random blind factor</returns>
	public virtual BigInteger GenerateBlindingFactor() {
		if (key == null) {
			throw new System.InvalidOperationException("generator not initialised");
		}
		BigInteger m = key.Modulus;
		int length = m.BitLength() - 1;
		// must be less than m.bitLength()
		BigInteger factor;
		do {
			factor = BigIntegers.CreateRandomBigInteger(length, random);
		} while (factor.CompareTo(TWO) < 0 || !BigIntegers.ModOddIsCoprime(m, factor));
		return factor;
	}
}

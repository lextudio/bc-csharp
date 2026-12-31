namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using DsaKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.DsaKeyGenerationParameters;
using DsaParameters = Org.BouncyCastle.Crypto.Parameters.DsaParameters;
using DsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPrivateKeyParameters;
using DsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPublicKeyParameters;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using WNafUtilities = Org.BouncyCastle.Math.EC.Multiplier.WNafUtilities;

/// <summary>
/// a DSA key pair generator.
///
/// This generates DSA keys in line with the method described
/// in FIPS 186-3 B.1 FFC Key Pair Generation.
/// </summary>
public partial class DsaKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private DsaKeyGenerationParameters param;

	public virtual void Init(KeyGenerationParameters param) {
		this.param = (DsaKeyGenerationParameters)param;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("DSAKeyGen", ConstraintUtils.BitsOfSecurityFor(this.param.Parameters.P), this.param.Parameters, CryptoServicePurpose.Keygen));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		DsaParameters dsaParams = param.Parameters;
		BigInteger x = GeneratePrivateKey(dsaParams.Q, param.Random);
		BigInteger y = CalculatePublicKey(dsaParams.P, dsaParams.G, x);
		return new AsymmetricCipherKeyPair(new DsaPublicKeyParameters(y, dsaParams), new DsaPrivateKeyParameters(x, dsaParams));
	}

	private static BigInteger GeneratePrivateKey(BigInteger q, SecureRandom random) {
		// B.1.2 Key Pair Generation by Testing Candidates
		int minWeight = q.BitLength() >>> 2;
		for (; ; ) {
			// TODO Prefer this method? (change test cases that used fixed random)
			// B.1.1 Key Pair Generation Using Extra Random Bits
			//            BigInteger x = new BigInteger(q.bitLength() + 64, random).mod(q.subtract(ONE)).add(ONE);
			BigInteger x = BigIntegers.CreateRandomInRange(ONE, q.Subtract(ONE), random);
			if (WNafUtilities.GetNafWeight(x) >= minWeight) {
				return x;
			}
		}
	}

	private static BigInteger CalculatePublicKey(BigInteger p, BigInteger g, BigInteger x) {
		return g.ModPow(x, p);
	}
}

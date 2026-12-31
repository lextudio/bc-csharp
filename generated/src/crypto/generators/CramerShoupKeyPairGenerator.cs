namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CramerShoupKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.CramerShoupKeyGenerationParameters;
using CramerShoupParameters = Org.BouncyCastle.Crypto.Parameters.CramerShoupParameters;
using CramerShoupPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.CramerShoupPrivateKeyParameters;
using CramerShoupPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.CramerShoupPublicKeyParameters;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>a Cramer Shoup key pair generator</summary>
public partial class CramerShoupKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private CramerShoupKeyGenerationParameters param;

	public virtual void Init(KeyGenerationParameters param) {
		this.param = (CramerShoupKeyGenerationParameters)param;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("CramerShoupKeyGen", ConstraintUtils.BitsOfSecurityFor(this.param.GetParameters().P), this.param.GetParameters(), CryptoServicePurpose.Keygen));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		CramerShoupParameters csParams = param.GetParameters();
		CramerShoupPrivateKeyParameters sk = GeneratePrivateKey(param.Random, csParams);
		CramerShoupPublicKeyParameters pk = CalculatePublicKey(csParams, sk);
		sk.Pk = pk;
		return new AsymmetricCipherKeyPair(pk, sk);
	}

	private BigInteger GenerateRandomElement(BigInteger p, SecureRandom random) {
		return BigIntegers.CreateRandomInRange(ONE, p.Subtract(ONE), random);
	}

	private CramerShoupPrivateKeyParameters GeneratePrivateKey(SecureRandom random, CramerShoupParameters csParams) {
		BigInteger p = csParams.P;
		CramerShoupPrivateKeyParameters key = new CramerShoupPrivateKeyParameters(csParams, GenerateRandomElement(p, random), GenerateRandomElement(p, random), GenerateRandomElement(p, random), GenerateRandomElement(p, random), GenerateRandomElement(p, random));
		return key;
	}

	private CramerShoupPublicKeyParameters CalculatePublicKey(CramerShoupParameters csParams, CramerShoupPrivateKeyParameters sk) {
		BigInteger g1 = csParams.G1;
		BigInteger g2 = csParams.G2;
		BigInteger p = csParams.P;
		BigInteger c = g1.ModPow(sk.X1, p).Multiply(g2.ModPow(sk.X2, p));
		BigInteger d = g1.ModPow(sk.Y1, p).Multiply(g2.ModPow(sk.Y2, p));
		BigInteger h = g1.ModPow(sk.Z, p);
		return new CramerShoupPublicKeyParameters(csParams, c, d, h);
	}
}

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

/*
 * a Cramer Shoup key pair generator
 */
public partial class CramerShoupKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private CramerShoupKeyGenerationParameters param;

	public virtual void Init(KeyGenerationParameters param) {
		this.param = (CramerShoupKeyGenerationParameters)param;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("CramerShoupKeyGen", ConstraintUtils.BitsOfSecurityFor(this.param.GetParameters().GetP()), this.param.GetParameters(), CryptoServicePurpose.KEYGEN));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		CramerShoupParameters csParams = param.GetParameters();
		CramerShoupPrivateKeyParameters sk = GeneratePrivateKey(param.Random, csParams);
		CramerShoupPublicKeyParameters pk = CalculatePublicKey(csParams, sk);
		sk.SetPk(pk);
		return new AsymmetricCipherKeyPair(pk, sk);
	}

	private BigInteger GenerateRandomElement(BigInteger p, SecureRandom random) {
		return BigIntegers.CreateRandomInRange(ONE, p.Subtract(ONE), random);
	}

	private CramerShoupPrivateKeyParameters GeneratePrivateKey(SecureRandom random, CramerShoupParameters csParams) {
		BigInteger p = csParams.GetP();
		CramerShoupPrivateKeyParameters key = new CramerShoupPrivateKeyParameters(csParams, GenerateRandomElement(p, random), GenerateRandomElement(p, random), GenerateRandomElement(p, random), GenerateRandomElement(p, random), GenerateRandomElement(p, random));
		return key;
	}

	private CramerShoupPublicKeyParameters CalculatePublicKey(CramerShoupParameters csParams, CramerShoupPrivateKeyParameters sk) {
		BigInteger g1 = csParams.GetG1();
		BigInteger g2 = csParams.GetG2();
		BigInteger p = csParams.GetP();
		BigInteger c = g1.ModPow(sk.GetX1(), p).Multiply(g2.ModPow(sk.GetX2(), p));
		BigInteger d = g1.ModPow(sk.GetY1(), p).Multiply(g2.ModPow(sk.GetY2(), p));
		BigInteger h = g1.ModPow(sk.GetZ(), p);
		return new CramerShoupPublicKeyParameters(csParams, c, d, h);
	}
}

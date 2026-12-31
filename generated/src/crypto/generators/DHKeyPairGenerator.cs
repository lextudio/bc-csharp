namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DHKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.DHKeyGenerationParameters;
using DHParameters = Org.BouncyCastle.Crypto.Parameters.DHParameters;
using DHPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPrivateKeyParameters;
using DHPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHPublicKeyParameters;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;

/// <summary>
/// a Diffie-Hellman key pair generator.
///
/// This generates keys consistent for use in the MTI/A0 key agreement protocol
/// as described in "Handbook of Applied Cryptography", Pages 516-519.
/// </summary>
public partial class DHKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private DHKeyGenerationParameters param;

	public virtual void Init(KeyGenerationParameters param) {
		this.param = (DHKeyGenerationParameters)param;
		DHKeyGeneratorHelper.CheckPrivateValueLength(this.param.Parameters.P, this.param.Parameters.L);
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("DHKeyGen", ConstraintUtils.BitsOfSecurityFor(this.param.Parameters.P), this.param.Parameters, CryptoServicePurpose.Keygen));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		DHKeyGeneratorHelper helper = DHKeyGeneratorHelper.INSTANCE;
		DHParameters dhp = param.Parameters;
		BigInteger[] xy = helper.CalculateKeyPair(dhp, param.Random);
		BigInteger x = xy[0];
		BigInteger y = xy[1];
		return new AsymmetricCipherKeyPair(new DHPublicKeyParameters(y, dhp), new DHPrivateKeyParameters(x, dhp));
	}
}

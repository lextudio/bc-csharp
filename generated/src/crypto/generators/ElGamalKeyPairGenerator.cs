namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DHParameters = Org.BouncyCastle.Crypto.Parameters.DHParameters;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ElGamalKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalKeyGenerationParameters;
using ElGamalParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalParameters;
using ElGamalPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalPrivateKeyParameters;
using ElGamalPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalPublicKeyParameters;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;

/// <summary>a ElGamal key pair generator.</summary>
/// <remarks>
/// This generates keys consistent for use with ElGamal as described in
/// page 164 of "Handbook of Applied Cryptography".
/// </remarks>
public partial class ElGamalKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private ElGamalKeyGenerationParameters param;

	public virtual void Init(KeyGenerationParameters param) {
		this.param = (ElGamalKeyGenerationParameters)param;
		DHKeyGeneratorHelper.CheckPrivateValueLength(this.param.Parameters.P, this.param.Parameters.L);
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("ElGamalKeyGen", ConstraintUtils.BitsOfSecurityFor(this.param.Parameters.P), this.param.Parameters, CryptoServicePurpose.Keygen));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		DHKeyGeneratorHelper helper = DHKeyGeneratorHelper.INSTANCE;
		ElGamalParameters egp = param.Parameters;
		DHParameters dhp = new DHParameters(egp.P, egp.G, null, egp.L);
		BigInteger[] xy = helper.CalculateKeyPair(dhp, param.Random);
		BigInteger x = xy[0];
		BigInteger y = xy[1];
		return new AsymmetricCipherKeyPair(new ElGamalPublicKeyParameters(y, egp), new ElGamalPrivateKeyParameters(x, egp));
	}
}

namespace Org.BouncyCastle.Crypto.Generators;

using Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using LMSigParameters = Org.BouncyCastle.Crypto.Parameters.LMSigParameters;
using LmsKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.LmsKeyGenerationParameters;
using LmsPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.LmsPrivateKeyParameters;

public partial class LmsKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	internal LmsKeyGenerationParameters param;

	public virtual void Init(KeyGenerationParameters param) {
		this.param = (LmsKeyGenerationParameters)param;
		LMSigParameters sigParams = this.param.GetParameters().GetLMSigParam();
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("LMSKeyGen", sigParams.GetClassicalSecurityStrength(), sigParams, CryptoServicePurpose.KEYGEN));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		LmsPrivateKeyParameters privKey = LmsPrivateKeyParameters.Generate(param.GetParameters(), param.Random);
		return new AsymmetricCipherKeyPair(privKey.GetPublicKey(), privKey);
	}
}

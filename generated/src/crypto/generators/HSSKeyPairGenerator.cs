namespace Org.BouncyCastle.Crypto.Generators;

using Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using HssKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.HssKeyGenerationParameters;
using HssPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.HssPrivateKeyParameters;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using LmsParameters = Org.BouncyCastle.Crypto.Parameters.LmsParameters;

public partial class HssKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	internal HssKeyGenerationParameters param;

	public virtual void Init(KeyGenerationParameters param) {
		this.param = (HssKeyGenerationParameters)param;
		// the strength of the hierarchy is that of its weakest level
		LmsParameters[] lmsParams = this.param.GetLmsParameters();
		int bitsOfSecurity = Integer.MAX_VALUE;
		for (int i = 0; i != lmsParams.Length; i++) {
			bitsOfSecurity = JavaMath.Min(bitsOfSecurity, lmsParams[i].GetLMSigParam().GetClassicalSecurityStrength());
		}
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("HSSKeyGen", bitsOfSecurity, lmsParams, CryptoServicePurpose.KEYGEN));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		HssPrivateKeyParameters privKey = HssPrivateKeyParameters.Generate(param);
		return new AsymmetricCipherKeyPair(privKey.GetPublicKey(), privKey);
	}
}

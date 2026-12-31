namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;

public partial class HssKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	internal HssKeyGenerationParameters param;

	public virtual void Init(KeyGenerationParameters param) {
		this.param = (HssKeyGenerationParameters)param;
		// the strength of the hierarchy is that of its weakest level
		LmsParameters[] lmsParams = this.param.LmsParameters;
		int bitsOfSecurity = Integer.MAX_VALUE;
		for (int i = 0; i != lmsParams.Length; i++) {
			bitsOfSecurity = JavaMath.Min(bitsOfSecurity, lmsParams[i].LMSigParam.ClassicalSecurityStrength);
		}
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("HSSKeyGen", bitsOfSecurity, lmsParams, CryptoServicePurpose.Keygen));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		HssPrivateKeyParameters privKey = HssPrivateKeyParameters.Generate(param);
		return new AsymmetricCipherKeyPair(privKey.GetPublicKey(), privKey);
	}
}

namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using MLDsaEngine = Org.BouncyCastle.Crypto.Signers.MLDsa.MLDsaEngine;
using MLDsaKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaKeyGenerationParameters;
using MLDsaParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaParameters;
using MLDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters;
using MLDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPublicKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class MLDsaKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private MLDsaParameters parameters;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		this.parameters = ((MLDsaKeyGenerationParameters)param).Parameters;
		this.random = param.Random;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("ML-DSAKeyGen", parameters.GetClassicalSecurityStrength(), parameters, CryptoServicePurpose.KEYGEN));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		MLDsaEngine engine = MLDsaEngine.GetInstance(parameters, random);
		byte[][] keyPair = engine.GenerateKeyPair();
		MLDsaPublicKeyParameters pubKey = new MLDsaPublicKeyParameters(parameters, keyPair[0], keyPair[6]);
		MLDsaPrivateKeyParameters privKey = new MLDsaPrivateKeyParameters(parameters, keyPair[0], keyPair[1], keyPair[2], keyPair[3], keyPair[4], keyPair[5], keyPair[6], keyPair[7]);
		return new AsymmetricCipherKeyPair(pubKey, privKey);
	}
}

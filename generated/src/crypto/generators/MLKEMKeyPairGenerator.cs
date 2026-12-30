namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using MLKemEngine = Org.BouncyCastle.Crypto.Kems.MLKem.MLKemEngine;
using MLKemKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.MLKemKeyGenerationParameters;
using MLKemParameters = Org.BouncyCastle.Crypto.Parameters.MLKemParameters;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class MLKemKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private MLKemParameters mlkemParams;

	private SecureRandom random;

	private void Initialize(KeyGenerationParameters param) {
		this.mlkemParams = ((MLKemKeyGenerationParameters)param).Parameters;
		this.random = param.Random;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("ML-KEMKeyGen", mlkemParams.GetClassicalSecurityStrength(), mlkemParams, CryptoServicePurpose.KEYGEN));
	}

	private AsymmetricCipherKeyPair GenKeyPair() {
		MLKemEngine engine = MLKemEngine.GetInstance(mlkemParams);
		byte[][] keyPair = engine.GenerateKemKeyPair(random);
		MLKemPublicKeyParameters pubKey = new MLKemPublicKeyParameters(mlkemParams, keyPair[0], keyPair[1]);
		MLKemPrivateKeyParameters privKey = new MLKemPrivateKeyParameters(mlkemParams, keyPair[2], keyPair[3], keyPair[4], keyPair[0], keyPair[1], keyPair[5]);
		return new AsymmetricCipherKeyPair(pubKey, privKey);
	}

	public virtual void Init(KeyGenerationParameters param) {
		this.Initialize(param);
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		return GenKeyPair();
	}
}

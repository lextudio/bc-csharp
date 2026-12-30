namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;
using MLKemEngine = Org.BouncyCastle.Crypto.Kems.MLKem.MLKemEngine;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;

public partial class MLKemExtractor : IEncapsulatedSecretExtractor {
	private readonly MLKemPrivateKeyParameters privateKey;

	private readonly MLKemEngine engine;

	public MLKemExtractor(MLKemPrivateKeyParameters privateKey) {
		if (privateKey == null) {
			throw new System.ArgumentNullException(null, "'privateKey' cannot be null");
		}
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("ML-KEM", privateKey.Parameters.GetClassicalSecurityStrength(), privateKey, CryptoServicePurpose.DECRYPTION));
		this.privateKey = privateKey;
		this.engine = MLKemEngine.GetInstance(privateKey.Parameters);
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		if (encapsulation.Length != this.EncapsulationLength) {
			throw new System.ArgumentException("encapsulation wrong length");
		}
		return engine.KemDecrypt(privateKey, encapsulation);
	}

	public virtual int EncapsulationLength {
		get {
			return engine.CipherTextBytes;
		}
	}
}

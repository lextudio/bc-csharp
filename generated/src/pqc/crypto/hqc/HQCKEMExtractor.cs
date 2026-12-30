namespace Org.BouncyCastle.Pqc.Crypto.Hqc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;

public partial class HqcKemExtractor : IEncapsulatedSecretExtractor {
	private readonly HqcPrivateKeyParameters privateKey;

	private readonly HqcEngine engine;

	public HqcKemExtractor(HqcPrivateKeyParameters privateKey) {
		if (privateKey == null) {
			throw new System.ArgumentNullException(null, "'privateKey' cannot be null");
		}
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("HQC", privateKey.Parameters.GetClassicalSecurityStrength(), privateKey, CryptoServicePurpose.DECRYPTION));
		this.privateKey = privateKey;
		this.engine = privateKey.Parameters.GetEngine();
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		if (encapsulation == null) {
			throw new System.ArgumentNullException(nameof(encapsulation));
		}
		if (encapsulation.Length != EncapsulationLength) {
			throw new System.ArgumentException("encapsulation wrong length");
		}
		byte[] session_key = new byte[64];
		engine.Decaps(session_key, encapsulation, privateKey.GetExpandedKey());
		return Arrays.CopyOfRange(session_key, 0, 32);
	}

	public virtual int EncapsulationLength {
		get {
			return engine.CipherTextBytes;
		}
	}
}

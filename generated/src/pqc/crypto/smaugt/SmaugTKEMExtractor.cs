namespace Org.BouncyCastle.Pqc.Crypto.Smaugt;

using Org.BouncyCastle.Sharpen;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;

public partial class SmaugTkemExtractor : IEncapsulatedSecretExtractor {
	private readonly SmaugTPrivateKeyParameters key;

	private readonly SmaugTEngine engine;

	public SmaugTkemExtractor(SmaugTPrivateKeyParameters privParams) {
		this.key = privParams;
		this.engine = key.GetParameters().GetEngine();
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		if (encapsulation.Length != EncapsulationLength) {
			throw new System.ArgumentException("encapsulation wrong length");
		}
		byte[] sessionKey = new byte[engine.GetSharedSecretBytes()];
		engine.CryptoKemDec(sessionKey, encapsulation, key.GetPrivateKey());
		return sessionKey;
	}

	public virtual int EncapsulationLength {
		get {
			return engine.GetCipherTextBytes();
		}
	}
}

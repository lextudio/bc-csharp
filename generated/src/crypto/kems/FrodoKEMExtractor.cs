namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using FrodoKemEngine = Org.BouncyCastle.Crypto.Kems.Frodo.FrodoKemEngine;
using FrodoKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemPrivateKeyParameters;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;

public partial class FrodoKemExtractor : IEncapsulatedSecretExtractor {
	private readonly FrodoKemPrivateKeyParameters key;

	private readonly FrodoKemEngine engine;

	public FrodoKemExtractor(FrodoKemPrivateKeyParameters privParams) {
		if (privParams == null) {
			throw new System.ArgumentNullException(null, "'privParams' cannot be null");
		}
		this.key = privParams;
		this.engine = FrodoKemEngine.GetInstance(privParams.GetParameters());
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		if (encapsulation.Length != EncapsulationLength) {
			throw new System.ArgumentException("encapsulation wrong length");
		}
		byte[] session_key = new byte[engine.GetSessionKeySize()];
		engine.Kem_dec(session_key, encapsulation, key.GetEncoded());
		return session_key;
	}

	public virtual int EncapsulationLength {
		get {
			return engine.GetCipherTextSize();
		}
	}
}

namespace Org.BouncyCastle.Pqc.Crypto.Saber;

using Org.BouncyCastle.Sharpen;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;

public partial class SaberKemExtractor : IEncapsulatedSecretExtractor {
	private SaberEngine engine;

	private SaberKeyParameters key;

	public SaberKemExtractor(SaberKeyParameters privParams) {
		this.key = privParams;
		InitCipher(key.Parameters);
	}

	private void InitCipher(SaberParameters param) {
		engine = param.Engine;
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		if (encapsulation.Length != EncapsulationLength) {
			throw new System.ArgumentException("encapsulation wrong length");
		}
		byte[] session_key = new byte[engine.SessionKeySize];
		engine.crypto_kem_dec(session_key, encapsulation, ((SaberPrivateKeyParameters)key).GetPrivateKey());
		return session_key;
	}

	public virtual int EncapsulationLength {
		get {
			return engine.CipherTextSize;
		}
	}
}

namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;

/// <remarks>
/// Deprecated. the standardised Classic McEliece KEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see org.bouncycastle.crypto.params.CMCEParameters and org.bouncycastle.jcajce.spec.CMCEParameterSpec). This is the legacy NIST round 3 (non-pc, incl. mceliece348864) implementation, retained for backwards compatibility.
/// </remarks>
public partial class CmceKemExtractor : IEncapsulatedSecretExtractor {
	private CmceEngine engine;

	private CmceKeyParameters key;

	public CmceKemExtractor(CmcePrivateKeyParameters privParams) {
		this.key = privParams;
		InitCipher(key.Parameters);
	}

	private void InitCipher(CmceParameters param) {
		engine = param.GetEngine();
		CmcePrivateKeyParameters privateParams = (CmcePrivateKeyParameters)key;
		if (privateParams.PrivateKey.Length < engine.GetPrivateKeySize()) {
			key = new CmcePrivateKeyParameters(privateParams.Parameters, engine.Decompress_private_key(privateParams.PrivateKey));
		}
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		return ExtractSecret(encapsulation, engine.GetDefaultSessionKeySize());
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation, int sessionKeySizeInBits) {
		if (encapsulation.Length != EncapsulationLength) {
			throw new System.ArgumentException("encapsulation wrong length");
		}
		byte[] session_key = new byte[sessionKeySizeInBits / 8];
		engine.Kem_dec(session_key, encapsulation, ((CmcePrivateKeyParameters)key).PrivateKey);
		return session_key;
	}

	public virtual int EncapsulationLength {
		get {
			return engine.GetCipherTextSize();
		}
	}
}

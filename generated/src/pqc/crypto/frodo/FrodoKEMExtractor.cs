namespace Org.BouncyCastle.Pqc.Crypto.Frodo;

using Org.BouncyCastle.Sharpen;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;

/// <remarks>
/// Deprecated. the standardised FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see FrodoKEMParameters / FrodoKEMParameterSpec). This is the legacy NIST round 3 (unsalted, eFrodoKEM) implementation, retained for backwards compatibility.
/// </remarks>
public partial class FrodoKEMExtractor : IEncapsulatedSecretExtractor {
	private FrodoEngine engine;

	private FrodoKeyParameters key;

	public FrodoKEMExtractor(FrodoKeyParameters privParams) {
		this.key = privParams;
		InitCipher(key.Parameters);
	}

	private void InitCipher(FrodoParameters param) {
		engine = param.Engine;
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		if (encapsulation.Length != EncapsulationLength) {
			throw new System.ArgumentException("encapsulation wrong length");
		}
		byte[] session_key = new byte[engine.SessionKeySize];
		engine.kem_dec(session_key, encapsulation, ((FrodoPrivateKeyParameters)key).GetPrivateKey());
		return session_key;
	}

	public virtual int EncapsulationLength {
		get {
			return engine.CipherTextSize;
		}
	}
}

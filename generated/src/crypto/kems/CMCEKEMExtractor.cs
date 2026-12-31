namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using CmceEngine = Org.BouncyCastle.Crypto.Kems.Cmce.CmceEngine;
using CmcePrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.CmcePrivateKeyParameters;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;

/// <remarks>Deprecated. Now believed unsafe to use - will be removed in a future release.</remarks>
public partial class CmceKemExtractor : IEncapsulatedSecretExtractor {
	private readonly CmcePrivateKeyParameters key;

	private readonly CmceEngine engine;

	public CmceKemExtractor(CmcePrivateKeyParameters privParams) {
		if (privParams == null) {
			throw new System.ArgumentNullException(null, "'privParams' cannot be null");
		}
		this.key = privParams;
		this.engine = CmceEngine.GetInstance(privParams.GetParameters());
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		if (encapsulation.Length != EncapsulationLength) {
			throw new System.ArgumentException("encapsulation wrong length");
		}
		byte[] session_key = new byte[engine.SessionKeySize];
		engine.Kem_dec(session_key, encapsulation, key.GetEncoded());
		return session_key;
	}

	public virtual int EncapsulationLength {
		get {
			return engine.CipherTextSize;
		}
	}
}

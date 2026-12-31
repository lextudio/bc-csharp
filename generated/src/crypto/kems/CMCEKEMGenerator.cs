namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CmceEngine = Org.BouncyCastle.Crypto.Kems.Cmce.CmceEngine;
using CmcePublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.CmcePublicKeyParameters;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <remarks>Deprecated. Now believed unsafe to use - will be removed in a future release.</remarks>
public partial class CmceKemGenerator : IEncapsulatedSecretGenerator {
	// the source of randomness
	private readonly SecureRandom sr;

	public CmceKemGenerator(SecureRandom random) {
		this.sr = CryptoServicesRegistrar.GetSecureRandom(random);
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		CmcePublicKeyParameters key = (CmcePublicKeyParameters)recipientKey;
		CmceEngine engine = CmceEngine.GetInstance(key.GetParameters());
		byte[] cipher_text = new byte[engine.CipherTextSize];
		byte[] sessionKey = new byte[engine.SessionKeySize];
		engine.Kem_enc(cipher_text, sessionKey, key.GetEncoded(), sr);
		return new global::Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl(sessionKey, cipher_text);
	}
}

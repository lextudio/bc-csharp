namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using FrodoKemEngine = Org.BouncyCastle.Crypto.Kems.Frodo.FrodoKemEngine;
using FrodoKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemPublicKeyParameters;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class FrodoKemGenerator : IEncapsulatedSecretGenerator {
	// the source of randomness
	private readonly SecureRandom sr;

	public FrodoKemGenerator(SecureRandom random) {
		this.sr = CryptoServicesRegistrar.GetSecureRandom(random);
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		FrodoKemPublicKeyParameters key = (FrodoKemPublicKeyParameters)recipientKey;
		FrodoKemEngine engine = FrodoKemEngine.GetInstance(key.GetParameters());
		byte[] cipher_text = new byte[engine.GetCipherTextSize()];
		byte[] sessionKey = new byte[engine.GetSessionKeySize()];
		engine.Kem_enc(cipher_text, sessionKey, key.GetEncoded(), sr);
		return new global::Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl(sessionKey, cipher_text);
	}
}

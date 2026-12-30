namespace Org.BouncyCastle.Pqc.Crypto.Saber;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using SecretWithEncapsulationImpl = Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SaberKemGenerator : IEncapsulatedSecretGenerator {
	// the source of randomness
	private readonly SecureRandom sr;

	public SaberKemGenerator(SecureRandom random) {
		this.sr = random;
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		SaberPublicKeyParameters key = (SaberPublicKeyParameters)recipientKey;
		SaberEngine engine = key.Parameters.GetEngine();
		byte[] cipher_text = new byte[engine.GetCipherTextSize()];
		byte[] sessionKey = new byte[engine.GetSessionKeySize()];
		engine.crypto_kem_enc(cipher_text, sessionKey, key.GetPublicKey(), sr);
		return new SecretWithEncapsulationImpl(sessionKey, cipher_text);
	}
}

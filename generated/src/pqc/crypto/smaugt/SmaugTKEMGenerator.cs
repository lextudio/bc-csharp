namespace Org.BouncyCastle.Pqc.Crypto.Smaugt;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using SecretWithEncapsulationImpl = Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SmaugTkemGenerator : IEncapsulatedSecretGenerator {
	private readonly SecureRandom sr;

	public SmaugTkemGenerator(SecureRandom random) {
		this.sr = CryptoServicesRegistrar.GetSecureRandom(random);
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		SmaugTPublicKeyParameters key = (SmaugTPublicKeyParameters)recipientKey;
		SmaugTEngine engine = key.GetParameters().GetEngine();
		byte[] cipherText = new byte[engine.GetCipherTextBytes()];
		byte[] sessionKey = new byte[engine.GetSharedSecretBytes()];
		engine.CryptoKemEnc(cipherText, sessionKey, key.GetPublicKey(), sr);
		return new SecretWithEncapsulationImpl(sessionKey, cipherText);
	}
}

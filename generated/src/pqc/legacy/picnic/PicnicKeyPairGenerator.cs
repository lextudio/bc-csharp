namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class PicnicKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SecureRandom random;

	private PicnicParameters parameters;

	public virtual void Init(KeyGenerationParameters param) {
		random = param.Random;
		parameters = ((PicnicKeyGenerationParameters)param).Parameters;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		PicnicEngine engine = parameters.GetEngine();
		byte[] sk = new byte[engine.GetSecretKeySize()];
		byte[] pk = new byte[engine.GetPublicKeySize()];
		engine.crypto_sign_keypair(pk, sk, random);
		PicnicPublicKeyParameters pubKey = new PicnicPublicKeyParameters(parameters, pk);
		PicnicPrivateKeyParameters privKey = new PicnicPrivateKeyParameters(parameters, sk);
		return new AsymmetricCipherKeyPair(pubKey, privKey);
	}
}

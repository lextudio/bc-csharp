namespace Org.BouncyCastle.Pqc.Crypto.Smaugt;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SmaugTKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SmaugTKeyGenerationParameters smaugTParams;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		this.smaugTParams = (SmaugTKeyGenerationParameters)param;
		this.random = param.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		SmaugTParameters parameters = smaugTParams.GetParameters();
		SmaugTEngine engine = parameters.GetEngine();
		byte[] pk = new byte[engine.GetPublicKeyBytes()];
		byte[] sk = new byte[engine.GetKemSecretKeyBytes()];
		engine.CryptoKemKeypair(pk, sk, random);
		SmaugTPublicKeyParameters pubKey = new SmaugTPublicKeyParameters(parameters, pk);
		SmaugTPrivateKeyParameters privKey = new SmaugTPrivateKeyParameters(parameters, sk);
		return new AsymmetricCipherKeyPair(pubKey, privKey);
	}
}

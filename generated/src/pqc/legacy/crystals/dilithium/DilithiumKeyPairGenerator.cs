namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class DilithiumKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private DilithiumParameters dilithiumParams;

	private SecureRandom random;

	private void Initialize(KeyGenerationParameters param) {
		this.dilithiumParams = ((DilithiumKeyGenerationParameters)param).Parameters;
		this.random = param.Random;
	}

	private AsymmetricCipherKeyPair GenKeyPair() {
		DilithiumEngine engine = dilithiumParams.GetEngine(random);
		byte[][] keyPair = engine.GenerateKeyPair();
		// System.out.println("pk gen = ");
		// Helper.printByteArray(keyPair[0]);
		DilithiumPublicKeyParameters pubKey = new DilithiumPublicKeyParameters(dilithiumParams, keyPair[0], keyPair[6]);
		DilithiumPrivateKeyParameters privKey = new DilithiumPrivateKeyParameters(dilithiumParams, keyPair[0], keyPair[1], keyPair[2], keyPair[3], keyPair[4], keyPair[5], keyPair[6]);
		return new AsymmetricCipherKeyPair(pubKey, privKey);
	}

	public virtual void Init(KeyGenerationParameters param) {
		this.Initialize(param);
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		return GenKeyPair();
	}

	public virtual AsymmetricCipherKeyPair InternalGenerateKeyPair(byte[] seed) {
		DilithiumEngine engine = dilithiumParams.GetEngine(random);
		byte[][] keyPair = engine.GenerateKeyPairInternal(seed);
		// System.out.println("pk gen = ");
		// Helper.printByteArray(keyPair[0]);
		DilithiumPublicKeyParameters pubKey = new DilithiumPublicKeyParameters(dilithiumParams, keyPair[0], keyPair[6]);
		DilithiumPrivateKeyParameters privKey = new DilithiumPrivateKeyParameters(dilithiumParams, keyPair[0], keyPair[1], keyPair[2], keyPair[3], keyPair[4], keyPair[5], keyPair[6]);
		return new AsymmetricCipherKeyPair(pubKey, privKey);
	}
}

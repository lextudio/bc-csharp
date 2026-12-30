namespace Org.BouncyCastle.Pqc.Crypto.Saber;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SaberKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SaberKeyGenerationParameters saberParams;

	private int l;

	private SecureRandom random;

	private void Initialize(KeyGenerationParameters param) {
		this.saberParams = (SaberKeyGenerationParameters)param;
		this.random = param.Random;
		this.l = this.saberParams.Parameters.L;
	}

	private AsymmetricCipherKeyPair GenKeyPair() {
		SaberEngine engine = saberParams.Parameters.GetEngine();
		byte[] sk = new byte[engine.GetPrivateKeySize()];
		byte[] pk = new byte[engine.GetPublicKeySize()];
		engine.crypto_kem_keypair(pk, sk, random);
		SaberPublicKeyParameters pubKey = new SaberPublicKeyParameters(saberParams.Parameters, pk);
		SaberPrivateKeyParameters privKey = new SaberPrivateKeyParameters(saberParams.Parameters, sk);
		return new AsymmetricCipherKeyPair(pubKey, privKey);
	}

	public virtual void Init(KeyGenerationParameters param) {
		this.Initialize(param);
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		return GenKeyPair();
	}
}

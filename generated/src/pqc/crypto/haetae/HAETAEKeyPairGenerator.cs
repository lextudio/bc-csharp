namespace Org.BouncyCastle.Pqc.Crypto.Haetae;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class HaetaeKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private HaetaeParameters p;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		this.p = ((HaetaeKeyGenerationParameters)param).GetParameters();
		this.random = param.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		HaetaeEngine engine = new HaetaeEngine(p);
		byte[] pk = new byte[p.GetPublicKeyBytes()];
		byte[] sk = new byte[p.GetSecretKeyBytes()];
		byte[] seed = new byte[32];
		random.NextBytes(seed);
		engine.CryptoSignKeypairInternal(pk, sk, seed);
		return new AsymmetricCipherKeyPair(new HaetaePublicKeyParameters(p, pk), new HaetaePrivateKeyParameters(p, sk));
	}
}

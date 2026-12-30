namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class MqomKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private MqomParameters parameters;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		this.parameters = ((MqomKeyGenerationParameters)param).GetParameters();
		this.random = param.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		MqomEngine engine = MqomEngine.GetInstance(parameters);
		byte[] seedKey = new byte[2 * parameters.GetSeedSize()];
		random.NextBytes(seedKey);
		byte[] pk = new byte[parameters.GetPublicKeySize()];
		byte[] sk = new byte[parameters.GetPrivateKeySize()];
		engine.KeyGen(seedKey, sk, pk);
		return new AsymmetricCipherKeyPair(new MqomPublicKeyParameters(parameters, pk), new MqomPrivateKeyParameters(parameters, sk));
	}
}

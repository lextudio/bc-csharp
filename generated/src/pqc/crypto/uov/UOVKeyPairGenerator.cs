namespace Org.BouncyCastle.Pqc.Crypto.Uov;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class UovKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private UovParameters @params;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		UovKeyGenerationParameters kgParams = (UovKeyGenerationParameters)param;
		this.@params = kgParams.GetParameters();
		this.random = kgParams.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		UovEngine engine = new UovEngine(@params);
		byte[][] pair = engine.GenerateKeyPair(random);
		UovPublicKeyParameters pub = new UovPublicKeyParameters(@params, pair[0]);
		UovPrivateKeyParameters priv = new UovPrivateKeyParameters(@params, pair[1]);
		return new AsymmetricCipherKeyPair(pub, priv);
	}
}

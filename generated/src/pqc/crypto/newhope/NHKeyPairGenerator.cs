namespace Org.BouncyCastle.Pqc.Crypto.Newhope;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class NHKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		this.random = param.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		byte[] pubData = new byte[NewHope.SENDA_BYTES];
		short[] secData = new short[NewHope.POLY_SIZE];
		NewHope.Keygen(random, pubData, secData);
		return new AsymmetricCipherKeyPair(new NHPublicKeyParameters(pubData), new NHPrivateKeyParameters(secData));
	}
}

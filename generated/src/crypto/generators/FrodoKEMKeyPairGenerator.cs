namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using FrodoKemEngine = Org.BouncyCastle.Crypto.Kems.Frodo.FrodoKemEngine;
using FrodoKemKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemKeyGenerationParameters;
using FrodoKemParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemParameters;
using FrodoKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemPrivateKeyParameters;
using FrodoKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemPublicKeyParameters;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class FrodoKemKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private FrodoKemParameters frodoParams;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		this.frodoParams = ((FrodoKemKeyGenerationParameters)param).GetParameters();
		this.random = param.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		FrodoKemEngine engine = FrodoKemEngine.GetInstance(frodoParams);
		byte[] sk = new byte[engine.GetPrivateKeySize()];
		byte[] pk = new byte[engine.GetPublicKeySize()];
		engine.Kem_keypair(pk, sk, random);
		FrodoKemPublicKeyParameters pubKey = new FrodoKemPublicKeyParameters(frodoParams, pk);
		FrodoKemPrivateKeyParameters privKey = new FrodoKemPrivateKeyParameters(frodoParams, sk);
		return new AsymmetricCipherKeyPair(pubKey, privKey);
	}
}

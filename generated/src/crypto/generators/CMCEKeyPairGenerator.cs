namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using CmceEngine = Org.BouncyCastle.Crypto.Kems.Cmce.CmceEngine;
using CmceKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.CmceKeyGenerationParameters;
using CmceParameters = Org.BouncyCastle.Crypto.Parameters.CmceParameters;
using CmcePrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.CmcePrivateKeyParameters;
using CmcePublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.CmcePublicKeyParameters;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <remarks>Deprecated. Now believed unsafe to use - will be removed in a future release.</remarks>
public partial class CmceKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private CmceParameters cmceParams;

	private SecureRandom random;

	private void Initialize(KeyGenerationParameters param) {
		this.cmceParams = ((CmceKeyGenerationParameters)param).GetParameters();
		this.random = param.Random;
	}

	private AsymmetricCipherKeyPair GenKeyPair() {
		CmceEngine engine = CmceEngine.GetInstance(cmceParams);
		byte[] sk = new byte[engine.PrivateKeySize];
		byte[] pk = new byte[engine.PublicKeySize];
		engine.Kem_keypair(pk, sk, random);
		CmcePublicKeyParameters pubKey = new CmcePublicKeyParameters(cmceParams, pk);
		CmcePrivateKeyParameters privKey = new CmcePrivateKeyParameters(cmceParams, sk);
		return new AsymmetricCipherKeyPair(pubKey, privKey);
	}

	public virtual void Init(KeyGenerationParameters param) {
		this.Initialize(param);
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		return GenKeyPair();
	}
}

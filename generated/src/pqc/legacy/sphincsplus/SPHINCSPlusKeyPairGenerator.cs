namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SphincsPlusKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SecureRandom random;

	private SphincsPlusParameters parameters;

	public virtual void Init(KeyGenerationParameters param) {
		random = param.Random;
		parameters = ((SphincsPlusKeyGenerationParameters)param).Parameters;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		SphincsPlusEngine engine = parameters.GetEngine();
		byte[] pkSeed;
		SK sk;
		if (engine is SphincsPlusEngine.HarakaSEngine) {
			// required to pass kat tests
			byte[] tmparray = Sec_rand(engine.N * 3);
			byte[] skseed = new byte[engine.N];
			byte[] skprf = new byte[engine.N];
			pkSeed = new byte[engine.N];
			JavaSystem.Arraycopy(tmparray, 0, skseed, 0, engine.N);
			JavaSystem.Arraycopy(tmparray, engine.N, skprf, 0, engine.N);
			JavaSystem.Arraycopy(tmparray, engine.N << 1, pkSeed, 0, engine.N);
			sk = new SK(skseed, skprf);
		}
		else {
			sk = new SK(Sec_rand(engine.N), Sec_rand(engine.N));
			pkSeed = Sec_rand(engine.N);
		}
		engine.Init(pkSeed);
		// TODO
		PK pk = new PK(pkSeed, (new HT(engine, sk.seed, pkSeed)).HTPubKey);
		return new AsymmetricCipherKeyPair(new SphincsPlusPublicKeyParameters(parameters, pk), new SphincsPlusPrivateKeyParameters(parameters, sk, pk));
	}

	private byte[] Sec_rand(int n) {
		byte[] rv = new byte[n];
		random.NextBytes(rv);
		return rv;
	}
}

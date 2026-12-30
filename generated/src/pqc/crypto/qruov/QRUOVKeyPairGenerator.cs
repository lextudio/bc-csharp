namespace Org.BouncyCastle.Pqc.Crypto.Qruov;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class QruovKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private QruovParameters @params;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		this.@params = ((QruovKeyGenerationParameters)param).GetParameters();
		this.random = param.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		int seedLen = @params.GetSeedLen();
		byte[] seedSk = new byte[seedLen];
		byte[] seedPk = new byte[seedLen];
		random.NextBytes(seedSk);
		random.NextBytes(seedPk);
		QruovEngine engine = new QruovEngine(@params);
		int m = @params.GetM();
		int M = @params.GetBigM();
		int L = @params.GetL();
		byte[][][][] P3 = Arrays.New<byte>(m, M, L, M);
		engine.KeyGen(seedSk, seedPk, P3);
		// sk = seed_sk || seed_pk
		byte[] sk = new byte[@params.GetPrivateKeyBytes()];
		long[] pb = new long[] { 0L };
		engine.StoreSeed(seedSk, sk, pb);
		engine.StoreSeed(seedPk, sk, pb);
		// pk = seed_pk || pack(P3)
		byte[] pk = new byte[@params.GetPublicKeyBytes()];
		pb[0] = 0L;
		engine.StoreSeed(seedPk, pk, pb);
		engine.StoreP3(P3, pk, pb);
		return new AsymmetricCipherKeyPair(new QruovPublicKeyParameters(@params, pk), new QruovPrivateKeyParameters(@params, sk));
	}
}

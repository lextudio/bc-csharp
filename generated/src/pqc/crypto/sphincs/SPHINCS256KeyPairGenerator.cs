namespace Org.BouncyCastle.Pqc.Crypto.Sphincs;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class Sphincs256KeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SecureRandom random;

	private IDigest treeDigest;

	public virtual void Init(KeyGenerationParameters param) {
		random = param.Random;
		treeDigest = ((Sphincs256KeyGenerationParameters)param).GetTreeDigest();
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		Tree.leafaddr a = new Tree.leafaddr();
		byte[] sk = new byte[Sphincs256Config.CRYPTO_SECRETKEYBYTES];
		random.NextBytes(sk);
		byte[] pk = new byte[Sphincs256Config.CRYPTO_PUBLICKEYBYTES];
		JavaSystem.Arraycopy(sk, Sphincs256Config.SEED_BYTES, pk, 0, Horst.N_MASKS * Sphincs256Config.HASH_BYTES);
		// Initialization of top-subtree address
		a.level = Sphincs256Config.N_LEVELS - 1;
		a.subtree = 0;
		a.subleaf = 0;
		HashFunctions hs = new HashFunctions(treeDigest);
		// Format pk: [|N_MASKS*params.HASH_BYTES| Bitmasks || root]
		// Construct top subtree
		Tree.Treehash(hs, pk, (Horst.N_MASKS * Sphincs256Config.HASH_BYTES), Sphincs256Config.SUBTREE_HEIGHT, sk, a, pk, 0);
		return new AsymmetricCipherKeyPair(new SphincsPublicKeyParameters(pk, treeDigest.AlgorithmName), new SphincsPrivateKeyParameters(sk, treeDigest.AlgorithmName));
	}
}

namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;

public partial class NtruLPRimeKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private NtruLPRimeKeyGenerationParameters @params;

	public virtual NtruLPRimeKeyGenerationParameters GetParams() {
		return @params;
	}

	/*
	 * intialise the key pair generator.
	 *
	 * @param param the parameters the key pair is to be initialised with.
	 */
	public virtual void Init(KeyGenerationParameters param) {
		this.@params = (NtruLPRimeKeyGenerationParameters)param;
	}

	/*
	 * return an AsymmetricCipherKeyPair containing the generated keys.
	 *
	 * @return an AsymmetricCipherKeyPair containing the generated keys.
	 */
	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		int p = @params.GetNtrulprParams().P;
		int q = @params.GetNtrulprParams().Q;
		int w = @params.GetNtrulprParams().GetW();
		/*
		 * Generate uniform Random seed
		 * Generate G = Generate(seeds) which is in R/q
		 */
		byte[] seed = new byte[32];
		@params.Random.NextBytes(seed);
		short[] G = new short[p];
		Utils.GeneratePolynomialInRQFromSeed(G, seed, p, q);
		/*
		 * Get Random Short Polynomial a in R/q
		 * Compute aG
		 * Compute A = Round(aG)
		 */
		byte[] a = new byte[p];
		Utils.GetRandomShortPolynomial(@params.Random, a, p, w);
		short[] aG = new short[p];
		Utils.MultiplicationInRQ(aG, G, a, p, q);
		short[] A = new short[p];
		Utils.RoundPolynomial(A, aG);
		/*
		 * Public Key = seed | Encode(A)
		 */
		byte[] roundEncA = new byte[@params.GetNtrulprParams().GetPublicKeyBytes() - 32];
		Utils.GetRoundedEncodedPolynomial(roundEncA, A, p, q);
		NtruLPRimePublicKeyParameters publicKey = new NtruLPRimePublicKeyParameters(@params.GetNtrulprParams(), seed, roundEncA);
		/*
		 * Private Key = Encode(a) | pk | Random rho | SHA-512(4|pk)
		 */
		byte[] enca = new byte[(p + 3) / 4];
		Utils.GetEncodedSmallPolynomial(enca, a, p);
		byte[] rho = new byte[32];
		@params.Random.NextBytes(rho);
		byte[] prefix = new byte[] { 4 };
		byte[] hash = Utils.GetHashWithPrefix(prefix, publicKey.GetEncoded());
		NtruLPRimePrivateKeyParameters privateKey = new NtruLPRimePrivateKeyParameters(@params.GetNtrulprParams(), enca, publicKey.GetEncoded(), rho, Arrays.CopyOfRange(hash, 0, hash.Length / 2));
		return new AsymmetricCipherKeyPair(publicKey, privateKey);
	}
}

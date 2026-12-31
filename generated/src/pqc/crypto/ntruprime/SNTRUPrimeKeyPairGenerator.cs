namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;

public partial class SNtruPrimeKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SNtruPrimeKeyGenerationParameters @params;

	public virtual SNtruPrimeKeyGenerationParameters GetParams() {
		return @params;
	}

	/// <summary>Initialize the Key Pair Generator.</summary>
	/// <param name="param">the parameters the key pair is to be initialised with.</param>
	public virtual void Init(KeyGenerationParameters param) {
		this.@params = (SNtruPrimeKeyGenerationParameters)param;
	}

	/// <summary>return an AsymmetricCipherKeyPair containing the generated keys.</summary>
	/// <returns>an AsymmetricCipherKeyPair containing the generated keys.</returns>
	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		int p = @params.SntrupParams.P;
		int q = @params.SntrupParams.Q;
		int w = @params.SntrupParams.GetW();
		/*
		 * Generate Random Small Polynomial g from R/3 until it is invertible in R/3
		 * Generate Inverse of Random Small Polynomial (1/g) in R/3
		 */
		byte[] g = new byte[p];
		byte[] ginv = new byte[p];
		do {
			Utils.GetRandomSmallPolynomial(@params.Random, g);
		} while (!Utils.IsInvertiblePolynomialInR3(g, ginv, p));
		/*
		 * Generate Random Short Polynomial from R/3 with weight w
		 * Generate Inverse of Random Short Polynomial (1/3f) in R/q
		 */
		byte[] f = new byte[p];
		Utils.GetRandomShortPolynomial(@params.Random, f, p, w);
		short[] finv3 = new short[p];
		Utils.GetOneThirdInverseInRQ(finv3, f, p, q);
		/*
		 * Compute h = g/3f in R/q
		 */
		short[] h = new short[p];
		Utils.MultiplicationInRQ(h, finv3, g, p, q);
		/*
		 * Public Key = Encode(h)
		 */
		byte[] pk = new byte[@params.SntrupParams.GetPublicKeyBytes()];
		Utils.GetEncodedPolynomial(pk, h, p, q);
		SNtruPrimePublicKeyParameters publicKey = new SNtruPrimePublicKeyParameters(@params.SntrupParams, pk);
		/*
		 * Private Key = Encode(f) | Encode(1/g) | pk | Random rho | SHA-512(4|pk)
		 */
		byte[] encF = new byte[(p + 3) / 4];
		Utils.GetEncodedSmallPolynomial(encF, f, p);
		byte[] encGinv = new byte[(p + 3) / 4];
		Utils.GetEncodedSmallPolynomial(encGinv, ginv, p);
		byte[] rho = new byte[(p + 3) / 4];
		@params.Random.NextBytes(rho);
		byte[] prefix = new byte[] { 4 };
		byte[] hash = Utils.GetHashWithPrefix(prefix, pk);
		SNtruPrimePrivateKeyParameters privateKey = new SNtruPrimePrivateKeyParameters(@params.SntrupParams, encF, encGinv, pk, rho, Arrays.CopyOfRange(hash, 0, hash.Length / 2));
		return new AsymmetricCipherKeyPair(publicKey, privateKey);
	}
}

namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using SecretWithEncapsulationImpl = Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SNtruPrimeKemGenerator : IEncapsulatedSecretGenerator {
	private readonly SecureRandom random;

	public SNtruPrimeKemGenerator(SecureRandom random) {
		this.random = CryptoServicesRegistrar.GetSecureRandom(random);
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		SNtruPrimePublicKeyParameters publicKey = (SNtruPrimePublicKeyParameters)recipientKey;
		SNtruPrimeParameters @params = publicKey.Parameters;
		int p = @params.P;
		int q = @params.Q;
		int w = @params.GetW();
		int roundedPolynomialBytes = @params.GetRoundedPolynomialBytes();
		/*
		 * cache = SHA-512(4|pk)
		 */
		byte[] cachePrefix = new byte[] { 4 };
		byte[] cache = Utils.GetHashWithPrefix(cachePrefix, publicKey.GetEncoded());
		/*
		 * Generate Random Short Polynomial r
		 * encR = Encode(r)
		 */
		byte[] r = new byte[p];
		Utils.GetRandomShortPolynomial(random, r, p, w);
		byte[] encR = new byte[(p + 3) / 4];
		Utils.GetEncodedSmallPolynomial(encR, r, p);
		/*
		 * h = Decode(pk)
		 */
		short[] h = new short[p];
		Utils.GetDecodedPolynomial(h, publicKey.GetEncH(), p, q);
		/*
		 * c = Round(hr)
		 */
		short[] hr = new short[p];
		Utils.MultiplicationInRQ(hr, h, r, p, q);
		short[] c = new short[p];
		Utils.RoundPolynomial(c, hr);
		/*
		 * C = Encode(c)
		 */
		byte[] C = new byte[roundedPolynomialBytes];
		Utils.GetRoundedEncodedPolynomial(C, c, p, q);
		/*
		 * hc = SHA-512(2 | SHA-512(3|encR)[0:32] | cache[0:32])
		 */
		byte[] innerHCPrefix = new byte[] { 3 };
		byte[] innerHCHash = Utils.GetHashWithPrefix(innerHCPrefix, encR);
		byte[] hcInput = new byte[(innerHCHash.Length / 2) + (cache.Length / 2)];
		JavaSystem.Arraycopy(innerHCHash, 0, hcInput, 0, innerHCHash.Length / 2);
		JavaSystem.Arraycopy(cache, 0, hcInput, innerHCHash.Length / 2, cache.Length / 2);
		byte[] hcPrefix = new byte[] { 2 };
		byte[] hc = Utils.GetHashWithPrefix(hcPrefix, hcInput);
		/*
		 * ct = C | hc[0:32]
		 */
		byte[] ct = new byte[C.Length + (hc.Length / 2)];
		JavaSystem.Arraycopy(C, 0, ct, 0, C.Length);
		JavaSystem.Arraycopy(hc, 0, ct, C.Length, hc.Length / 2);
		/*
		 * ss = SHA-512(1 | SHA-512(3|encR)[0:32] | ct)[0:32]
		 */
		byte[] innerSSPrefix = new byte[] { 3 };
		byte[] innerSSHash = Utils.GetHashWithPrefix(innerSSPrefix, encR);
		byte[] ssInput = new byte[(innerSSHash.Length / 2) + ct.Length];
		JavaSystem.Arraycopy(innerSSHash, 0, ssInput, 0, innerSSHash.Length / 2);
		JavaSystem.Arraycopy(ct, 0, ssInput, innerSSHash.Length / 2, ct.Length);
		byte[] ssPrefix = new byte[] { 1 };
		byte[] ssHash = Utils.GetHashWithPrefix(ssPrefix, ssInput);
		byte[] ss = Arrays.CopyOfRange(ssHash, 0, @params.DefaultKeySize / 8);
		return new SecretWithEncapsulationImpl(ss, ct);
	}
}

namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using SecretWithEncapsulationImpl = Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class NtruLPRimeKemGenerator : IEncapsulatedSecretGenerator {
	private readonly SecureRandom random;

	public NtruLPRimeKemGenerator(SecureRandom random) {
		this.random = CryptoServicesRegistrar.GetSecureRandom(random);
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		NtruLPRimePublicKeyParameters publicKey = (NtruLPRimePublicKeyParameters)recipientKey;
		NtruLPRimeParameters @params = publicKey.Parameters;
		int p = @params.P;
		int q = @params.Q;
		int w = @params.GetW();
		int roundedPolynomialBytes = @params.GetRoundedPolynomialBytes();
		int tau0 = @params.GetTau0();
		int tau1 = @params.GetTau1();
		/*
		 * cache = SHA-512(4|pk)
		 */
		byte[] cachePrefix = new byte[] { 4 };
		byte[] cache = Utils.GetHashWithPrefix(cachePrefix, publicKey.GetEncoded());
		/*
		 * Generate Random Inputs r
		 * encR = Encode(r)
		 */
		byte[] r = new byte[256];
		Utils.GetRandomInputs(random, r);
		byte[] encR = new byte[32];
		Utils.GetEncodedInputs(encR, r);
		/*
		 * A = Decode(encA)
		 */
		short[] A = new short[p];
		Utils.GetRoundedDecodedPolynomial(A, publicKey.GetRoundEncA(), p, q);
		/*
		 * Generate Polynomial G in R/Q
		 */
		short[] G = new short[p];
		Utils.GeneratePolynomialInRQFromSeed(G, publicKey.GetSeed(), p, q);
		/*
		 * hs = SHA-512(5|encR)[0:32]
		 */
		byte[] hsPrefix = new byte[] { 5 };
		byte[] hsHash = Utils.GetHashWithPrefix(hsPrefix, encR);
		byte[] hs = Arrays.CopyOfRange(hsHash, 0, hsHash.Length / 2);
		/*
		 * L = Expand(hs)
		 * Generate short polynomial b from L by sorting
		 */
		int[] L = new int[p];
		Utils.Expand(L, hs);
		byte[] b = new byte[p];
		Utils.SortGenerateShortPolynomial(b, L, p, w);
		/*
		 * B = Round(bG)
		 * encB = Encode(B)
		 */
		short[] bG = new short[p];
		Utils.MultiplicationInRQ(bG, G, b, p, q);
		short[] B = new short[p];
		Utils.RoundPolynomial(B, bG);
		byte[] encB = new byte[roundedPolynomialBytes];
		Utils.GetRoundedEncodedPolynomial(encB, B, p, q);
		/*
		 * T = Top(bA)
		 * encT = Encode(T)
		 */
		short[] bA = new short[p];
		Utils.MultiplicationInRQ(bA, A, b, p, q);
		byte[] T = new byte[256];
		Utils.Top(T, bA, r, q, tau0, tau1);
		byte[] encT = new byte[128];
		Utils.GetTopEncodedPolynomial(encT, T);
		/*
		 * hc = SHA-512(2 | encR | cache[0:32])
		 */
		byte[] hcInput = new byte[encR.Length + (cache.Length / 2)];
		JavaSystem.Arraycopy(encR, 0, hcInput, 0, encR.Length);
		JavaSystem.Arraycopy(cache, 0, hcInput, encR.Length, cache.Length / 2);
		byte[] hcPrefix = new byte[] { 2 };
		byte[] hc = Utils.GetHashWithPrefix(hcPrefix, hcInput);
		/*
		 * ct = encB | encT | hc[0:32]
		 */
		byte[] ct = new byte[encB.Length + encT.Length + (hc.Length / 2)];
		JavaSystem.Arraycopy(encB, 0, ct, 0, encB.Length);
		JavaSystem.Arraycopy(encT, 0, ct, encB.Length, encT.Length);
		JavaSystem.Arraycopy(hc, 0, ct, encB.Length + encT.Length, hc.Length / 2);
		/*
		 * ss = SHA-512(1 | encR | ct)[0:32]
		 */
		byte[] ssInput = new byte[encR.Length + ct.Length];
		JavaSystem.Arraycopy(encR, 0, ssInput, 0, encR.Length);
		JavaSystem.Arraycopy(ct, 0, ssInput, encR.Length, ct.Length);
		byte[] ssPrefix = new byte[] { 1 };
		byte[] ssHash = Utils.GetHashWithPrefix(ssPrefix, ssInput);
		byte[] ss = Arrays.CopyOfRange(ssHash, 0, @params.DefaultKeySize / 8);
		return new SecretWithEncapsulationImpl(ss, ct);
	}
}

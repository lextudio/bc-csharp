namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;

public partial class NtruLPRimeKemExtractor : IEncapsulatedSecretExtractor {
	private readonly NtruLPRimePrivateKeyParameters privateKey;

	public NtruLPRimeKemExtractor(NtruLPRimePrivateKeyParameters privateKey) {
		this.privateKey = privateKey;
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		if (encapsulation.Length != EncapsulationLength) {
			throw new System.ArgumentException("encapsulation wrong length");
		}
		NtruLPRimeParameters @params = privateKey.Parameters;
		int p = @params.P;
		int q = @params.Q;
		int w = @params.GetW();
		int roundedPolynomialBytes = @params.GetRoundedPolynomialBytes();
		int tau0 = @params.GetTau0();
		int tau1 = @params.GetTau1();
		int tau2 = @params.GetTau2();
		int tau3 = @params.GetTau3();
		/*
		 * a = Decode(pk)
		 */
		byte[] a = new byte[p];
		Utils.GetDecodedSmallPolynomial(a, privateKey.GetEncoded(), p);
		/*
		 * B = Decode(encB)
		 */
		byte[] encB = new byte[roundedPolynomialBytes];
		JavaSystem.Arraycopy(encapsulation, 0, encB, 0, roundedPolynomialBytes);
		short[] B = new short[p];
		Utils.GetRoundedDecodedPolynomial(B, encB, p, q);
		/*
		 * T = Decode(encT)
		 */
		byte[] encT = new byte[128];
		JavaSystem.Arraycopy(encapsulation, roundedPolynomialBytes, encT, 0, encT.Length);
		byte[] T = new byte[256];
		Utils.GetTopDecodedPolynomial(T, encT);
		/*
		 * r = Right(aB, T)
		 */
		short[] aB = new short[p];
		Utils.MultiplicationInRQ(aB, B, a, p, q);
		byte[] r = new byte[256];
		Utils.Right(r, aB, T, q, w, tau2, tau3);
		/*
		 * encR = Encode(r)
		 */
		byte[] encR = new byte[32];
		Utils.GetEncodedInputs(encR, r);
		/*
		 * A = Decode(encA)
		 */
		byte[] encA = new byte[@params.GetPublicKeyBytes() - 32];
		JavaSystem.Arraycopy(privateKey.GetPk(), 32, encA, 0, encA.Length);
		short[] A = new short[p];
		Utils.GetRoundedDecodedPolynomial(A, encA, p, q);
		/*
		 * Generate Polynomial G in R/Q
		 */
		byte[] seed = new byte[32];
		JavaSystem.Arraycopy(privateKey.GetPk(), 0, seed, 0, seed.Length);
		short[] G = new short[p];
		Utils.GeneratePolynomialInRQFromSeed(G, seed, p, q);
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
		 * Bnew = Round(bG)
		 * encBnew = Encode(Bnew)
		 */
		short[] bG = new short[p];
		Utils.MultiplicationInRQ(bG, G, b, p, q);
		short[] Bnew = new short[p];
		Utils.RoundPolynomial(Bnew, bG);
		byte[] encBnew = new byte[roundedPolynomialBytes];
		Utils.GetRoundedEncodedPolynomial(encBnew, Bnew, p, q);
		/*
		 * Tnew = Top(bA)
		 * encTnew = Encode(Tnew)
		 */
		short[] bA = new short[p];
		Utils.MultiplicationInRQ(bA, A, b, p, q);
		byte[] Tnew = new byte[256];
		Utils.Top(Tnew, bA, r, q, tau0, tau1);
		byte[] encTnew = new byte[128];
		Utils.GetTopEncodedPolynomial(encTnew, Tnew);
		/*
		 * hc = SHA-512(2 | encR | cache[0:32])
		 */
		byte[] hcInput = new byte[encR.Length + (privateKey.GetHash().Length)];
		JavaSystem.Arraycopy(encR, 0, hcInput, 0, encR.Length);
		JavaSystem.Arraycopy(privateKey.GetHash(), 0, hcInput, encR.Length, privateKey.GetHash().Length);
		byte[] hcPrefix = new byte[] { 2 };
		byte[] hc = Utils.GetHashWithPrefix(hcPrefix, hcInput);
		/*
		 * ct = encBnew | encTnew | hc[0:32]
		 *
		 * Build the candidate ciphertext from the RE-ENCRYPTED B and T (encBnew/encTnew), not from
		 * the input encB/encT, so the constant-time compare below actually validates that the
		 * recovered message re-encrypts to the supplied ciphertext (the Fujisaki-Okamoto check).
		 * Comparing the input against its own encB/encT made the B/T check vacuous, leaving only the
		 * hc confirmation hash and allowing rounding-induced ciphertext malleability (IND-CCA break).
		 */
		byte[] ct = new byte[encBnew.Length + encTnew.Length + (hc.Length / 2)];
		JavaSystem.Arraycopy(encBnew, 0, ct, 0, encBnew.Length);
		JavaSystem.Arraycopy(encTnew, 0, ct, encBnew.Length, encTnew.Length);
		JavaSystem.Arraycopy(hc, 0, ct, encBnew.Length + encTnew.Length, hc.Length / 2);
		/*
		 * Match Ciphertext ct with input encapsulation
		 * Update encR accordingly
		 */
		int mask = Utils.GetCiphertextDiffMask(encapsulation, ct);
		/*
		 * Update encR with Ciphertext diff mask
		 */
		Utils.UpdateDiffMask(encR, privateKey.GetRho(), mask);
		/*
		 * ss = SHA-512((mask + 1) | encR | encapsulation)[0:32]
		 *
		 * The received ciphertext, not the re-encrypted one: on rejection the secret must depend on the ciphertext
		 * alone, or two ciphertexts that decrypt to the same r would give the same secret.
		 */
		byte[] ssInput = new byte[encR.Length + encapsulation.Length];
		JavaSystem.Arraycopy(encR, 0, ssInput, 0, encR.Length);
		JavaSystem.Arraycopy(encapsulation, 0, ssInput, encR.Length, encapsulation.Length);
		byte[] ssPrefix = new byte[] { (byte)(mask + 1) };
		byte[] ssHash = Utils.GetHashWithPrefix(ssPrefix, ssInput);
		return Arrays.CopyOfRange(ssHash, 0, @params.DefaultKeySize / 8);
	}

	public virtual int EncapsulationLength {
		get {
			return privateKey.Parameters.GetEncapsulationLength();
		}
	}
}

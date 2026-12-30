namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;

public partial class SNtruPrimeKemExtractor : IEncapsulatedSecretExtractor {
	private readonly SNtruPrimePrivateKeyParameters privateKey;

	public SNtruPrimeKemExtractor(SNtruPrimePrivateKeyParameters privateKey) {
		if (privateKey == null) {
			throw new System.ArgumentNullException(null, "'privateKey' cannot be null");
		}
		this.privateKey = privateKey;
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		if (encapsulation.Length != EncapsulationLength) {
			throw new System.ArgumentException("encapsulation wrong length");
		}
		SNtruPrimeParameters @params = privateKey.Parameters;
		int p = @params.P;
		int q = @params.Q;
		int w = @params.GetW();
		int roundedPolynomialBytes = @params.GetRoundedPolynomialBytes();
		/*
		 * Decode(f)
		 */
		byte[] f = new byte[p];
		Utils.GetDecodedSmallPolynomial(f, privateKey.GetF(), p);
		/*
		 * Decode(ginv)
		 */
		byte[] ginv = new byte[p];
		Utils.GetDecodedSmallPolynomial(ginv, privateKey.GetGinv(), p);
		/*
		 * c = Decode(ct)
		 */
		short[] c = new short[p];
		Utils.GetRoundedDecodedPolynomial(c, encapsulation, p, q);
		/*
		 *  Generate 3cf
		 */
		short[] cf = new short[p];
		Utils.MultiplicationInRQ(cf, c, f, p, q);
		short[] cf3 = new short[p];
		Utils.ScalarMultiplicationInRQ(cf3, cf, 3, q);
		/*
		 * Transform 3cf from RQ to R3
		 */
		byte[] e = new byte[p];
		Utils.TransformRQToR3(e, cf3);
		/*
		 * ev = e.ginv in R3
		 */
		byte[] ev = new byte[p];
		Utils.MultiplicationInR3(ev, e, ginv, p);
		/*
		 * Check if ev in R3 can be lifted to small polynomial with weight w
		 */
		byte[] r = new byte[p];
		Utils.CheckForSmallPolynomial(r, ev, p, w);
		/*
		 * encR = Encode(r)
		 */
		byte[] encR = new byte[(p + 3) / 4];
		Utils.GetEncodedSmallPolynomial(encR, r, p);
		/*
		 * h = Decode(pk)
		 */
		short[] h = new short[p];
		Utils.GetDecodedPolynomial(h, privateKey.GetPk(), p, q);
		/*
		 * cnew = Round(hr)
		 */
		short[] hr = new short[p];
		Utils.MultiplicationInRQ(hr, h, r, p, q);
		short[] cnew = new short[p];
		Utils.RoundPolynomial(cnew, hr);
		/*
		 * C = Encode(cnew)
		 */
		byte[] C = new byte[roundedPolynomialBytes];
		Utils.GetRoundedEncodedPolynomial(C, cnew, p, q);
		/*
		 * hc = SHA-512(2 | SHA-512(3|encR)[0:32] | cache[0:32])
		 */
		byte[] innerHCPrefix = new byte[] { 3 };
		byte[] innerHCHash = Utils.GetHashWithPrefix(innerHCPrefix, encR);
		byte[] hcInput = new byte[(innerHCHash.Length / 2) + privateKey.GetHash().Length];
		JavaSystem.Arraycopy(innerHCHash, 0, hcInput, 0, innerHCHash.Length / 2);
		JavaSystem.Arraycopy(privateKey.GetHash(), 0, hcInput, innerHCHash.Length / 2, privateKey.GetHash().Length);
		byte[] hcPrefix = new byte[] { 2 };
		byte[] hc = Utils.GetHashWithPrefix(hcPrefix, hcInput);
		/*
		 * ct = C | hc[0:32]
		 */
		byte[] ct = new byte[C.Length + (hc.Length / 2)];
		JavaSystem.Arraycopy(C, 0, ct, 0, C.Length);
		JavaSystem.Arraycopy(hc, 0, ct, C.Length, hc.Length / 2);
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
		 * ss = SHA-512((mask + 1) | SHA-512(3|encR)[0:32] | encapsulation)[0:32]
		 *
		 * The received ciphertext, not the re-encrypted one: on rejection the secret must depend on the ciphertext
		 * alone, or two ciphertexts that decrypt to the same r would give the same secret.
		 */
		byte[] innerSSPrefix = new byte[] { 3 };
		byte[] innerSSHash = Utils.GetHashWithPrefix(innerSSPrefix, encR);
		byte[] ssInput = new byte[(innerSSHash.Length / 2) + encapsulation.Length];
		JavaSystem.Arraycopy(innerSSHash, 0, ssInput, 0, innerSSHash.Length / 2);
		JavaSystem.Arraycopy(encapsulation, 0, ssInput, innerSSHash.Length / 2, encapsulation.Length);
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

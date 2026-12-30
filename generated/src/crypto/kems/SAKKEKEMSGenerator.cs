namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using SakkePublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.SakkePublicKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * This class implements the SAKKE (Sakai-Kasahara Key Encryption) Key Encapsulation Mechanism
 * as defined in RFC 6508. It generates an encapsulated shared secret value (SSV) using
 * Identity-Based Encryption (IBE) for secure transmission from a Sender to a Receiver.
 * <p>
 * The algorithm follows these steps (as per RFC 6508, Section 6.2.1):
 * <ol>
 *   <li>Generate a random SSV in the range [0, 2^n - 1].</li>
 *   <li>Compute r = HashToIntegerRange(SSV || b, q).</li>
 *   <li>Compute R_(b,S) = [r]([b]P + Z_S) on the elliptic curve.</li>
 *   <li>Compute H = SSV XOR HashToIntegerRange(g^r, 2^n).</li>
 *   <li>Encode the encapsulated data (R_(b,S), H).</li>
 * </ol>
 * </p>
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc6508">RFC 6508: Sakai-Kasahara Key Encryption (SAKKE)</a>
 */
public partial class SakkekemsGenerator : IEncapsulatedSecretGenerator {
	private readonly SecureRandom random;

	/*
	 * Constructs a SAKKEKEMSGenerator with the specified source of randomness.
	 *
	 * @param random a {@link SecureRandom} instance for generating cryptographically secure random values.
	 *               Must not be {@code null}.
	 */
	public SakkekemsGenerator(SecureRandom random) {
		this.random = random;
	}

	/*
	 * Generates an encapsulated shared secret value (SSV) using the recipient's public key parameters
	 * as specified in RFC 6508, Section 6.2.1.
	 * <p>
	 * This method performs the following operations:
	 * <ul>
	 *   <li>Derives cryptographic parameters from the recipient's public key.</li>
	 *   <li>Generates a random SSV and computes the encapsulation components (R_(b,S), H).</li>
	 *   <li>Encodes the encapsulated data as specified in RFC 6508, Section 4.</li>
	 * </ul>
	 * </p>
	 *
	 * @param recipientKey the recipient's public key parameters. Must be an instance of
	 *                     {@link SAKKEPublicKeyParameters}. Must not be {@code null}.
	 * @return a {@link SecretWithEncapsulation} containing the SSV and the encapsulated data.
	 */
	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		// Extract public parameters from the recipient's key
		SakkePublicKeyParameters keyParameters = (SakkePublicKeyParameters)recipientKey;
		ECPoint Z = keyParameters.GetZ();
		BigInteger b = keyParameters.GetIdentifier();
		BigInteger p = keyParameters.GetPrime();
		BigInteger q = keyParameters.GetQ();
		BigInteger g = keyParameters.GetG();
		int n = keyParameters.GetN();
		ECCurve curve = keyParameters.GetCurve();
		ECPoint P = keyParameters.GetPoint();
		IDigest digest = keyParameters.GetDigest();
		// 1. Generate random SSV in range [0, 2^n - 1]
		BigInteger ssv = BigIntegers.CreateRandomBigInteger(n, random);
		// 2. Compute r = HashToIntegerRange(SSV || b, q)
		BigInteger r = HashToIntegerRange(Arrays.Concatenate(ssv.ToByteArray(), b.ToByteArray()), q, digest);
		// 3. Compute R_(b,S) = [r]([b]P + Z_S). Only r is secret (it derives from the SSV being
		// encapsulated), so [b]P runs on the default multiplier and the r multiplication is
		// constant-time; q is the order of the subgroup P and Z generate.
		ECPoint R_bS = ECAlgorithms.MultiplySecret(P.Multiply(b).Add(Z), r, q).Normalize();
		// 4. Compute H = SSV XOR HashToIntegerRange( g^r, 2^n )
		BigInteger pointX = BigInteger.ONE;
		BigInteger pointY = g;
		// Initialize result with the original point
		BigInteger v0 = BigInteger.ONE;
		BigInteger v1 = g;
		ECPoint current = curve.CreatePoint(v0, v1);
		// Process bits from MSB-1 down to 0
		for (int i = r.BitLength() - 2; i >= 0; i--) {
			// Square the current point
			BigInteger[] rlt = SakkekemExtractor.Fp2PointSquare(v0, v1, p);
			current = current.TimesPow2(2);
			v0 = rlt[0];
			v1 = rlt[1];
			// Multiply if bit is set
			if (r.TestBit(i)) {
				rlt = SakkekemExtractor.Fp2Multiply(v0, v1, pointX, pointY, p);
				v0 = rlt[0];
				v1 = rlt[1];
			}
		}
		BigInteger v0Inv = BigIntegers.ModOddInverse(p, v0);
		BigInteger g_r = v1.Multiply(v0Inv).Mod(p);
		BigInteger mask = HashToIntegerRange(g_r.ToByteArray(), BigInteger.ONE.ShiftLeft(n), digest);
		// 2^n
		BigInteger H = ssv.Xor(mask);
		// 5. Encode encapsulated data (R_bS, H)
		byte[] encapsulated = Arrays.Concatenate(R_bS.GetEncoded(false), BigIntegers.AsUnsignedByteArray(16, H));
		return new SecretWithEncapsulationImpl(BigIntegers.AsUnsignedByteArray(n / 8, ssv), encapsulated);
	}

	internal static BigInteger HashToIntegerRange(byte[] input, BigInteger q, IDigest digest) {
		// RFC 6508 Section 5.1: Hashing to an Integer Range
		byte[] A = new byte[digest.GetDigestSize()];
		// Step 1: Compute A = hashfn(s)
		digest.BlockUpdate(input, 0, input.Length);
		digest.DoFinal(A, 0);
		// Step 2: Initialize h_0 to all-zero bytes of hashlen size
		byte[] h = new byte[digest.GetDigestSize()];
		// Step 3: Compute l = Ceiling(lg(n)/hashlen)
		// FIXME Seems hardcoded to 256 bit digest?
		int l = q.BitLength() >> 8;
		BigInteger v = BigInteger.ZERO;
		byte[] v_i = new byte[digest.GetDigestSize()];
		// Step 4: Compute h_i and v_i
		for (int i = 0; i <= l; i++) {
			// h_i = hashfn(h_{i-1})
			digest.BlockUpdate(h, 0, h.Length);
			digest.DoFinal(h, 0);
			// v_i = hashfn(h_i || A)
			digest.BlockUpdate(h, 0, h.Length);
			digest.BlockUpdate(A, 0, A.Length);
			digest.DoFinal(v_i, 0);
			// Append v_i to v'
			v = v.ShiftLeft(v_i.Length * 8).Add(new BigInteger(1, v_i));
		}
		// Step 6: v = v' mod n
		return v.Mod(q);
	}
}

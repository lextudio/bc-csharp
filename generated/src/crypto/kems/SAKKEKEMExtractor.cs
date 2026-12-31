namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;
using SakkePrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.SakkePrivateKeyParameters;
using SakkePublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.SakkePublicKeyParameters;

/// <summary>
/// Implements the receiver side of the SAKKE (Sakai-Kasahara Key Encryption) protocol
/// as defined in RFC 6508. This class extracts the shared secret value (SSV) from
/// encapsulated data using the receiver's private key.
/// </summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc6508"/>
/// <remarks>
/// <para>
/// The extraction process follows these steps (RFC 6508, Section 6.2.2):
/// </para><list type="number">
///   <item><description>Parse encapsulated data into R_(b,S) and H</description></item>
///   <item><description>Compute pairing result w = &lt;R_(b,S), K_(b,S)&gt;</description></item>
///   <item><description>Recover SSV via SSV = H XOR HashToIntegerRange(w, 2^n)</description></item>
///   <item><description>Validate R_(b,S) by recomputing it with derived parameters</description></item>
/// </list>
/// </remarks>
public partial class SakkekemExtractor : IEncapsulatedSecretExtractor {
	private readonly ECCurve curve;

	private readonly BigInteger p;

	private readonly BigInteger q;

	private readonly ECPoint P;

	private readonly ECPoint Z_S;

	private readonly ECPoint K_bs;

	private readonly int n;

	// Security parameter
	private readonly BigInteger identifier;

	private readonly IDigest digest;

	/// <summary>Initializes the extractor with cryptographic parameters from the receiver's private key.</summary>
	/// <param name="privateKey">
	/// The receiver's private key containing public parameters
	///                   (curve, prime, generator, etc.) and the Receiver Secret Key (RSK).
	///                   Must not be <c>null</c>.
	/// </param>
	public SakkekemExtractor(SakkePrivateKeyParameters privateKey) {
		SakkePublicKeyParameters publicKey = privateKey.PublicParams;
		this.curve = publicKey.Curve;
		this.q = publicKey.Q;
		this.P = publicKey.Point;
		this.p = publicKey.Prime;
		this.Z_S = publicKey.GetZ();
		this.identifier = publicKey.Identifier;
		// the scalar derives from the master secret, so all three steps that touch it are constant
		// time: BigIntegers.modAdd rather than add(...).mod(q) to canonicalise the sum,
		// BigIntegers.modOddInverse rather than BigInteger.modInverse, which is variable time in the
		// value it inverts, and multiplySecret rather than the default wNAF multiplier. q is the
		// subgroup order and therefore odd. The pairing below already uses the same inverse.
		//
		// RFC 6508 sec. 2.2 puts the identifier and sec. 6.1 the master secret in [2, q-1], so the
		// sum can reach 2q-2 and only sometimes needs reducing. Leaving it unreduced would leak
		// which: a reduction short-circuits when its argument already fits the modulus, and the
		// identifier is public, so the timing of the inverse would answer whether the master secret
		// reaches the top of q's bit range less this identifier - once per identity served, and
		// those answers combine across identities into a search for the secret.
		//
		// The identifier is reduced on the way in because nothing enforces that range on it: RFC
		// 6509 sec. 3.2 builds it from a URI of any length, so a long one runs past q, and modAdd
		// rejects rather than reduces an operand out of range. Reducing it here costs nothing -
		// it is public, and (b + z)^-1 mod q does not depend on which representative of b we use,
		// so the RSK is the same value this computed before modAdd was introduced. Note b is still
		// used unreduced everywhere else, since the hash and the encoding are over its bytes.
		this.K_bs = ECAlgorithms.MultiplySecret(P, BigIntegers.ModOddInverse(q, BigIntegers.ModAdd(q, this.identifier.Mod(q), privateKey.MasterSecret)), q).Normalize();
		this.n = publicKey.GetN();
		this.digest = publicKey.Digest;
	}

	/// <summary>Extracts the shared secret value (SSV) from encapsulated data as per RFC 6508.</summary>
	/// <param name="encapsulation">
	/// The encapsulated data containing:
	///                      <list type="bullet">
	///                        <item><description>R_(b,S): Elliptic curve point (uncompressed format, 257 bytes)</description></item>
	///                        <item><description>H: Integer value (n/8 bytes)</description></item>
	///                      </list>
	/// </param>
	/// <returns>The extracted SSV as a byte array.</returns>
	/// <remarks>Throws <c>IllegalStateException</c> If: Validation of R_(b,S) fails</remarks>
	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		// Step 1: Parse Encapsulated Data (R_bS, H)
		ECPoint R_bS = curve.DecodePoint(Arrays.CopyOfRange(encapsulation, 0, 257));
		BigInteger H = BigIntegers.FromUnsignedByteArray(encapsulation, 257, 16);
		// Step 2: Compute w = <R_bS, K_bS> using pairing
		BigInteger w = ComputePairing(R_bS, K_bs, p, q);
		// Step 3: Compute SSV = H XOR HashToIntegerRange(w, 2^n)
		BigInteger twoToN = BigInteger.ONE.ShiftLeft(n);
		BigInteger mask = SakkekemsGenerator.HashToIntegerRange(w.ToByteArray(), twoToN, digest);
		BigInteger ssv = H.Xor(mask).Mod(p);
		// Step 4: Compute r = HashToIntegerRange(SSV || b)
		BigInteger b = identifier;
		BigInteger r = SakkekemsGenerator.HashToIntegerRange(Arrays.Concatenate(ssv.ToByteArray(), b.ToByteArray()), q, digest);
		// Step 5: Validate R_bS = [r]([b]P + Z_S). Only r is secret (it derives from the
		// decapsulated SSV), so [b]P runs on the default multiplier and the r multiplication
		// is constant-time; q is the order of the subgroup P and Z_S generate.
		ECPoint Test = ECAlgorithms.MultiplySecret(P.Multiply(b).Add(Z_S), r, q);
		Test = Test.Subtract(R_bS);
		if (!Test.IsInfinity) {
			throw new System.InvalidOperationException("Validation of R_bS failed");
		}
		return BigIntegers.AsUnsignedByteArray(n / 8, ssv);
	}

	public virtual int EncapsulationLength {
		get {
			return 273;
			//257 (length of ECPoint) + 16 (length of Hash)
		}
	}

	/// <summary>
	/// Computes the Tate-Lichtenbaum pairing &lt;R, Q&gt; for SAKKE validation.
	/// Follows the pairing algorithm described in RFC 6508, Section 3.2.
	/// </summary>
	/// <param name="R">First pairing input (elliptic curve point)</param>
	/// <param name="Q">Second pairing input (elliptic curve point)</param>
	/// <param name="p">Prime field characteristic</param>
	/// <param name="q">Subgroup order</param>
	/// <returns>Pairing result in PF_p[q], represented as a field element</returns>
	internal static BigInteger ComputePairing(ECPoint R, ECPoint Q, BigInteger p, BigInteger q) {
		// v = (1,0) in F_p^2
		BigInteger[] v = new BigInteger[] { BigInteger.ONE, BigInteger.ZERO };
		ECPoint C = R;
		BigInteger qMinusOne = q.Subtract(BigInteger.ONE);
		int numBits = qMinusOne.BitLength();
		BigInteger Qx = Q.AffineXCoord.ToBigInteger();
		BigInteger Qy = Q.AffineYCoord.ToBigInteger();
		BigInteger Rx = R.AffineXCoord.ToBigInteger();
		BigInteger Ry = R.AffineYCoord.ToBigInteger();
		BigInteger three = BigInteger.ValueOf(3);
		// Miller loop
		for (int i = numBits - 2; i >= 0; i--) {
			BigInteger Cx = C.AffineXCoord.ToBigInteger();
			BigInteger Cy = C.AffineYCoord.ToBigInteger();
			// Compute l = (3 * (Cx^2 - 1)) / (2 * Cy) mod p
			BigInteger l = Cx.Multiply(Cx).Mod(p).Subtract(BigInteger.ONE).Multiply(three).Multiply(BigIntegers.ModOddInverse(p, Cy.ShiftLeft(1))).Mod(p);
			// Compute v = v^2 * ( l*( Q_x + C_x ) + ( i*Q_y - C_y ) )
			v = Fp2PointSquare(v[0], v[1], p);
			v = Fp2Multiply(v[0], v[1], l.Multiply(Qx.Add(Cx)).Subtract(Cy).Mod(p), Qy, p);
			C = C.Twice().Normalize();
			// C = [2]C
			if (qMinusOne.TestBit(i)) {
				Cx = C.AffineXCoord.ToBigInteger();
				Cy = C.AffineYCoord.ToBigInteger();
				// Compute l = (Cy - Ry) / (Cx - Rx) mod p
				l = Cy.Subtract(Ry).Multiply(BigIntegers.ModOddInverse(p, Cx.Subtract(Rx))).Mod(p);
				// Compute v = v * ( l*( Q_x + C_x ) + ( i*Q_y - C_y ) )
				v = Fp2Multiply(v[0], v[1], l.Multiply(Qx.Add(Cx)).Subtract(Cy).Mod(p), Qy, p);
				if (i > 0) {
					C = C.Add(R).Normalize();
				}
			}
		}
		// Final exponentiation: t = v^c
		v = Fp2PointSquare(v[0], v[1], p);
		v = Fp2PointSquare(v[0], v[1], p);
		BigInteger v0Inv = BigIntegers.ModOddInverse(p, v[0]);
		return v[1].Multiply(v0Inv).Mod(p);
	}

	/// <summary>Performs multiplication in F_p^2 field.</summary>
	/// <param name="a0">Real component of first operand</param>
	/// <param name="b0">Imaginary component of first operand</param>
	/// <param name="a1">Real component of second operand</param>
	/// <param name="b1">Imaginary component of second operand</param>
	/// <param name="p">Prime field characteristic</param>
	/// <returns>Result of multiplication in F_p^2 as [real, imaginary] array</returns>
	internal static BigInteger[] Fp2Multiply(BigInteger a0, BigInteger b0, BigInteger a1, BigInteger b1, BigInteger p) {
		return new BigInteger[] { a0.Multiply(a1).Subtract(b0.Multiply(b1)).Mod(p), a0.Multiply(b1).Add(b0.Multiply(a1)).Mod(p) };
	}

	/// <summary>Computes squaring operation in F_p^2 field.</summary>
	/// <param name="a">Real component of input</param>
	/// <param name="b">Imaginary component of input</param>
	/// <param name="p">Prime field characteristic</param>
	/// <returns>Squared result in F_p^2 as [newX, newY] array</returns>
	internal static BigInteger[] Fp2PointSquare(BigInteger a, BigInteger b, BigInteger p) {
		return new BigInteger[] { a.Add(b).Multiply(a.Subtract(b)).Mod(p), a.Multiply(b).ShiftLeft(1).Mod(p) };
	}
}

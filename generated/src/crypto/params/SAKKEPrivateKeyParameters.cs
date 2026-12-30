namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * Represents a private key for the Sakai-Kasahara Key Encryption (SAKKE) scheme, as defined in RFC 6508.
 *
 * <p>SAKKE is an identity-based public key encryption scheme designed for one-pass key establishment.
 * It is used in MIKEY-SAKKE for secure communication key distribution.</p>
 *
 * <p>This class generates and manages a SAKKE private key, which consists of a randomly generated
 * scalar {@code z}. The corresponding public key is computed as {@code Z = [z]P}, where {@code P}
 * is a publicly known generator point on the elliptic curve.</p>
 *
 * <p>The private key is used to derive the master secret in the key exchange process.</p>
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc6508">RFC 6508: Sakai-Kasahara Key Encryption (SAKKE)</a>
 */
public partial class SakkePrivateKeyParameters : AsymmetricKeyParameter {
	private static readonly BigInteger qMinOne = SakkePublicKeyParameters.q.Subtract(BigInteger.ONE);

	/*
	 * The associated public key parameters.
	 */
	private readonly SakkePublicKeyParameters publicParams;

	/*
	 * The private key scalar (master secret).
	 */
	private readonly BigInteger z;

	// KMS Public Key: Z = [z]P
	/*
	 * Constructs a SAKKE private key with a given private value and associated public parameters.
	 *
	 * @param z            The private key scalar.
	 * @param publicParams The associated public key parameters.
	 */
	public SakkePrivateKeyParameters(BigInteger z, SakkePublicKeyParameters publicParams) : base(true) {
		if (z.Signum() <= 0 || z.CompareTo(SakkePublicKeyParameters.q) >= 0) {
			// RFC 6508 sec. 6.1 draws the master secret in [2, q-1], so a value outside [1, q-1]
			// is a malformed key. Checked here because SAKKEKEMExtractor adds it modulo q in a
			// form that requires it reduced, and unlike the public identifier it cannot simply be
			// reduced on the way in - that reduction is the variable-time step being avoided.
			// Note the [z]P == Z check below already rejects most out-of-range values; what this
			// adds is the one congruent to a valid z modulo q, which that check accepts.
			throw new System.ArgumentException("master secret must be in [1, q-1]");
		}
		this.z = z;
		this.publicParams = publicParams;
		// z is the master secret: constant-time, not the curve's default wNAF multiplier
		ECPoint computed_Z = ECAlgorithms.MultiplySecret(publicParams.GetPoint(), z, SakkePublicKeyParameters.q).Normalize();
		if (!computed_Z.Equals(publicParams.GetZ())) {
			throw new System.InvalidOperationException("public key and private key of SAKKE do not match");
		}
	}

	/*
	 * Generates a random SAKKE private key and its corresponding public key.
	 *
	 * <p>The private key scalar {@code z} is chosen randomly in the range [2, q-1],
	 * where {@code q} is the order of the subgroup. The public key is computed as
	 * {@code Z = [z]P}, where {@code P} is the public generator.</p>
	 *
	 * @param random A cryptographic random number generator.
	 */
	public SakkePrivateKeyParameters(SecureRandom random) : base(true) {
		this.z = BigIntegers.CreateRandomInRange(BigIntegers.TWO, qMinOne, random);
		BigInteger identifier = BigIntegers.CreateRandomInRange(BigIntegers.TWO, qMinOne, random);
		// z is the master secret: constant-time, not the curve's default wNAF multiplier
		this.publicParams = new SakkePublicKeyParameters(identifier, ECAlgorithms.MultiplySecret(SakkePublicKeyParameters.P, z, SakkePublicKeyParameters.q).Normalize());
	}

	/*
	 * Retrieves the public key parameters associated with this private key.
	 *
	 * @return The corresponding SAKKE public key parameters.
	 */
	public virtual SakkePublicKeyParameters GetPublicParams() {
		return publicParams;
	}

	/*
	 * Retrieves the private key scalar (master secret).
	 *
	 * @return The private key scalar {@code z}.
	 */
	public virtual BigInteger GetMasterSecret() {
		return z;
	}
}

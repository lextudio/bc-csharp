namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Represents a private key for the Sakai-Kasahara Key Encryption (SAKKE) scheme, as defined in RFC 6508.
/// </summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc6508"/>
/// <remarks>
/// <para>SAKKE is an identity-based public key encryption scheme designed for one-pass key establishment.
/// It is used in MIKEY-SAKKE for secure communication key distribution.</para>
///
/// <para>This class generates and manages a SAKKE private key, which consists of a randomly generated
/// scalar <c>z</c>. The corresponding public key is computed as <c>Z = [z]P</c>, where <c>P</c>
/// is a publicly known generator point on the elliptic curve.</para>
///
/// <para>The private key is used to derive the master secret in the key exchange process.</para>
/// </remarks>
public partial class SakkePrivateKeyParameters : AsymmetricKeyParameter {
	private static readonly BigInteger qMinOne = SakkePublicKeyParameters.q.Subtract(BigInteger.ONE);

	/// <summary>The associated public key parameters.</summary>
	private readonly SakkePublicKeyParameters publicParams;

	/// <summary>The private key scalar (master secret).</summary>
	private readonly BigInteger z;

	// KMS Public Key: Z = [z]P
	/// <summary>Constructs a SAKKE private key with a given private value and associated public parameters.</summary>
	/// <param name="z">The private key scalar.</param>
	/// <param name="publicParams">The associated public key parameters.</param>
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
		ECPoint computed_Z = ECAlgorithms.MultiplySecret(publicParams.Point, z, SakkePublicKeyParameters.q).Normalize();
		if (!computed_Z.Equals(publicParams.GetZ())) {
			throw new System.InvalidOperationException("public key and private key of SAKKE do not match");
		}
	}

	/// <summary>Generates a random SAKKE private key and its corresponding public key.</summary>
	/// <param name="random">A cryptographic random number generator.</param>
	/// <remarks>
	/// The private key scalar <c>z</c> is chosen randomly in the range [2, q-1],
	/// where <c>q</c> is the order of the subgroup. The public key is computed as
	/// <c>Z = [z]P</c>, where <c>P</c> is the public generator.
	/// </remarks>
	public SakkePrivateKeyParameters(SecureRandom random) : base(true) {
		this.z = BigIntegers.CreateRandomInRange(BigIntegers.Two, qMinOne, random);
		BigInteger identifier = BigIntegers.CreateRandomInRange(BigIntegers.Two, qMinOne, random);
		// z is the master secret: constant-time, not the curve's default wNAF multiplier
		this.publicParams = new SakkePublicKeyParameters(identifier, ECAlgorithms.MultiplySecret(SakkePublicKeyParameters.P, z, SakkePublicKeyParameters.q).Normalize());
	}

	/// <summary>Retrieves the public key parameters associated with this private key.</summary>
	/// <value>The corresponding SAKKE public key parameters.</value>
	public virtual SakkePublicKeyParameters PublicParams {
		get {
			return publicParams;
		}
	}

	/// <summary>Retrieves the private key scalar (master secret).</summary>
	/// <value>The private key scalar <c>z</c>.</value>
	public virtual BigInteger MasterSecret {
		get {
			return z;
		}
	}
}

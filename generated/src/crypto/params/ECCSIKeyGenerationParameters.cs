namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

/// <summary>Parameters for ECCSI key generation.</summary>
/// <remarks>
/// <para>
/// This class encapsulates the parameters required for ECCSI (Elliptic Curve
/// Certificateless Signatures for Identity-based encryption) key generation.
/// It holds the elliptic curve domain parameters and computes the key pair
/// components used in ECCSI.
/// </para>
///
/// <para>
/// The secret component <c>ksak</c> is generated randomly and reduced modulo
/// <c>q</c>, while <c>kpak</c> is derived from <c>ksak</c> by multiplying the
/// generator point.
/// </para>
/// </remarks>
public partial class EccsiKeyGenerationParameters : KeyGenerationParameters {
	/// <summary>The order of the elliptic curve.</summary>
	private readonly BigInteger q;

	/// <summary>The generator (base point) of the elliptic curve.</summary>
	private readonly ECPoint G;

	/// <summary>The digest algorithm used in key generation.</summary>
	private readonly IDigest digest;

	/// <summary>The identifier (e.g. user identity) used in key generation.</summary>
	private readonly byte[] id;

	/// <summary>The secret key component (ksak) used in ECCSI, generated randomly.</summary>
	private readonly BigInteger ksak;

	/// <summary>The public key component (kpak), computed as G * ksak.</summary>
	private readonly ECPoint kpak;

	/// <summary>The bit length used for key generation: the bit length of the curve order.</summary>
	private readonly int n;

	/// <summary>
	/// Constructs an instance of <c>ECCSIKeyGenerationParameters</c> with the specified
	/// source of randomness, elliptic curve parameters, digest algorithm, and identifier.
	/// </summary>
	/// <param name="random">the source of randomness.</param>
	/// <param name="params">the elliptic curve parameters (in X9.62 format) providing the curve, order, and generator.</param>
	/// <param name="digest">the digest algorithm to be used.</param>
	/// <param name="id">the identifier associated with the key generation (e.g. a user or device ID).</param>
	public EccsiKeyGenerationParameters(SecureRandom random, X9ECParameters @params, IDigest digest, byte[] id) : base(random, @params.Curve.Order.BitLength()) {
		// the KSAK is a random secret in [1, q-1] (RFC 6507 sec. 4.2), so the bit length is the
		// order's - the curve coefficient a's, used previously, is 0 on a Koblitz curve
		this.q = @params.Curve.Order;
		this.G = @params.G;
		this.digest = digest;
		this.id = Arrays.Clone(id);
		this.n = q.BitLength();
		this.ksak = BigIntegers.CreateRandomBigInteger(n, random).Mod(q);
		// the KSAK is the KMS master secret, so use the cache-safe fixed-point comb,
		// not the curve's default wNAF multiplier
		this.kpak = (new FixedPointCombMultiplier()).Multiply(G, ksak).Normalize();
	}

	/// <summary>Returns a copy of the identifier used in these parameters.</summary>
	/// <value>a byte array containing the identifier.</value>
	public virtual byte[] Id {
		get {
			return Arrays.Clone(id);
		}
	}

	/// <summary>Returns the public key component (kpak) corresponding to the secret key.</summary>
	/// <value>the public key point.</value>
	public virtual ECPoint KPAK {
		get {
			return kpak;
		}
	}

	/// <summary>
	/// Computes the session secret key (SSK) by adding the provided value to the secret key component
	/// and reducing modulo the curve order.
	/// </summary>
	/// <param name="hs_v">a BigInteger value (typically derived from a hash) to be added to the secret.</param>
	/// <returns>the computed session secret key.</returns>
	public virtual BigInteger ComputeSSK(BigInteger hs_v) {
		return ksak.Add(hs_v).Mod(q);
	}

	/// <summary>Returns the order of the elliptic curve.</summary>
	/// <value>the curve order.</value>
	public virtual BigInteger Q {
		get {
			return q;
		}
	}

	/// <summary>Returns the generator (base point) of the elliptic curve.</summary>
	/// <returns>the generator point.</returns>
	public virtual ECPoint GetG() {
		return G;
	}

	/// <summary>Returns the digest algorithm used for key generation.</summary>
	/// <value>the digest.</value>
	public virtual IDigest Digest {
		get {
			return digest;
		}
	}

	/// <summary>Returns the bit length used in key generation.</summary>
	/// <value>the bit length.</value>
	public virtual int N {
		get {
			return n;
		}
	}
}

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

/*
 * Parameters for ECCSI key generation.
 *
 * <p>
 * This class encapsulates the parameters required for ECCSI (Elliptic Curve
 * Certificateless Signatures for Identity-based encryption) key generation.
 * It holds the elliptic curve domain parameters and computes the key pair
 * components used in ECCSI.
 * </p>
 *
 * <p>
 * The secret component {@code ksak} is generated randomly and reduced modulo
 * {@code q}, while {@code kpak} is derived from {@code ksak} by multiplying the
 * generator point.
 * </p>
 */
public partial class EccsiKeyGenerationParameters : KeyGenerationParameters {
	/*
	 * The order of the elliptic curve.
	 */
	private readonly BigInteger q;

	/*
	 * The generator (base point) of the elliptic curve.
	 */
	private readonly ECPoint G;

	/*
	 * The digest algorithm used in key generation.
	 */
	private readonly IDigest digest;

	/*
	 * The identifier (e.g. user identity) used in key generation.
	 */
	private readonly byte[] id;

	/*
	 * The secret key component (ksak) used in ECCSI, generated randomly.
	 */
	private readonly BigInteger ksak;

	/*
	 * The public key component (kpak), computed as G * ksak.
	 */
	private readonly ECPoint kpak;

	/*
	 * The bit length used for key generation: the bit length of the curve order.
	 */
	private readonly int n;

	/*
	 * Constructs an instance of {@code ECCSIKeyGenerationParameters} with the specified
	 * source of randomness, elliptic curve parameters, digest algorithm, and identifier.
	 *
	 * @param random the source of randomness.
	 * @param params the elliptic curve parameters (in X9.62 format) providing the curve, order, and generator.
	 * @param digest the digest algorithm to be used.
	 * @param id     the identifier associated with the key generation (e.g. a user or device ID).
	 */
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

	/*
	 * Returns a copy of the identifier used in these parameters.
	 *
	 * @return a byte array containing the identifier.
	 */
	public virtual byte[] GetId() {
		return Arrays.Clone(id);
	}

	/*
	 * Returns the public key component (kpak) corresponding to the secret key.
	 *
	 * @return the public key point.
	 */
	public virtual ECPoint GetKPAK() {
		return kpak;
	}

	/*
	 * Computes the session secret key (SSK) by adding the provided value to the secret key component
	 * and reducing modulo the curve order.
	 *
	 * @param hs_v a BigInteger value (typically derived from a hash) to be added to the secret.
	 * @return the computed session secret key.
	 */
	public virtual BigInteger ComputeSSK(BigInteger hs_v) {
		return ksak.Add(hs_v).Mod(q);
	}

	/*
	 * Returns the order of the elliptic curve.
	 *
	 * @return the curve order.
	 */
	public virtual BigInteger GetQ() {
		return q;
	}

	/*
	 * Returns the generator (base point) of the elliptic curve.
	 *
	 * @return the generator point.
	 */
	public virtual ECPoint GetG() {
		return G;
	}

	/*
	 * Returns the digest algorithm used for key generation.
	 *
	 * @return the digest.
	 */
	public virtual IDigest GetDigest() {
		return digest;
	}

	/*
	 * Returns the bit length used in key generation.
	 *
	 * @return the bit length.
	 */
	public virtual int GetN() {
		return n;
	}
}

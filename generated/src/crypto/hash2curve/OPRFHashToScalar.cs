namespace Org.BouncyCastle.Crypto.Hash2curve;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using XmdMessageExpansion = Org.BouncyCastle.Crypto.Hash2curve.Impl.XmdMessageExpansion;

/// <summary>Generic implementation of HashToScalar as used in OPRF (RFC 9497).</summary>
/// <remarks>
/// <para>
/// This implementation intentionally provides a *single* unified HashToScalar construction for all
/// supported prime-order elliptic curve groups (P-256, P-384, P-521, Curve25519, Ristretto255, and
/// Decaf448). Although RFC 9497 appears to specify different procedures for NIST curves and
/// Edwards-family curves, these procedures are mathematically equivalent to one another and can be
/// implemented using one common algorithm.
/// </para>
///
/// Background
///
/// <para>
/// RFC 9497 defines HashToScalar as follows:
/// </para>
/// <list type="bullet">
/// <item><description>For NIST curves: use <c>hash_to_field</c> from RFC 9380 with modulus equal to the group
/// order.</description></item>
/// <item><description>For other curves (Curve25519, Ristretto255, Decaf448): expand the input using
/// <c>expand_message_xmd</c>, interpret the output as an integer, and reduce it modulo the group
/// order.</description></item>
/// </list>
///
/// <para>
/// At first glance these appear to be fundamentally different algorithms. However, the use of
/// hash_to_field for NIST curves is 100% equivalent to doing the same message_expansion_xmd
/// operation described for other curves. That is:
/// </para>
///
/// <code>
///   uniform_bytes = expand_message_xmd(msg, DST, L)
///   scalar        = OS2IP(uniform_bytes) mod q
/// </code>
///
/// <para>
/// where <c>L = ceil((log2(q) + k) / 8)</c> and <c>k</c> is the security parameter for the
/// ciphersuite. This is precisely the construction used for the Edwards-family curves. In other
/// words, *both branches of RFC 9497 ultimately specify the same mathematical operation*.
/// </para>
///
/// Rationale for a unified implementation
///
/// <para>
/// Using a single generic implementation has several advantages:
/// </para>
/// <list type="bullet">
/// <item><description>It avoids duplicating two code paths that differ only superficially.</description></item>
/// <item><description>It eliminates any ambiguity between curve field primes and group-order primes.</description></item>
/// <item><description>It has been verified through test vectors of OPRF to produce a 100% compliant result</description></item>
/// <item><description>It provides a consistent and auditable design across all curves.</description></item>
/// </list>
///
/// <para>
/// For these reasons, this class implements the general form:
/// </para>
///
/// <code>
///   uniform_bytes = expand_message_xmd(msg, DST, L)
///   scalar        = OS2IP(uniform_bytes) mod group_order
/// </code>
///
/// <para>
/// This behavior is fully compliant with RFC 9497 and RFC 9380 and is applicable to all prime-order
/// elliptic-curve groups.
/// </para>
/// </remarks>
public partial class OprfHashToScalar {
	private readonly ECCurve curve;

	private readonly IMessageExpansion messageExpansion;

	private readonly int L;

	/// <summary>
	/// Constructs an instance of the OPRFHashToScalar class, which handles the process of encoding a
	/// message into a scalar value based on the provided elliptic curve and digest algorithm.
	/// </summary>
	/// <param name="curve">the elliptic curve (ECCurve) used for the hashing process</param>
	/// <param name="digest">the digest algorithm (Digest) used for message hashing and expansion</param>
	/// <param name="k">the security parameter affecting the size of hashed output</param>
	/// <param name="s">the input block size parameter for the cryptographic digest algorithm</param>
	public OprfHashToScalar(ECCurve curve, IDigest digest, int k, int s) {
		this.curve = curve;
		this.L = (int)JavaMath.Ceil(((double)curve.Order.Subtract(BigInteger.ONE).BitLength() + k) / 8);
		this.messageExpansion = new XmdMessageExpansion(digest, k, s);
	}

	/// <summary>
	/// Constructs an instance of the OPRFHashToScalar class, which handles the process of encoding a
	/// message into a scalar value based on the provided elliptic curve and digest algorithm.
	/// </summary>
	/// <param name="curve">the elliptic curve (ECCurve) used for the hashing process</param>
	/// <param name="digest">the digest algorithm (Digest) used for message hashing and expansion</param>
	/// <param name="k">the security parameter affecting the size of hashed output</param>
	public OprfHashToScalar(ECCurve curve, IExtendedDigest digest, int k) {
		this.curve = curve;
		this.L = (int)JavaMath.Ceil(((double)curve.Order.Subtract(BigInteger.ONE).BitLength() + k) / 8);
		this.messageExpansion = new XmdMessageExpansion(digest, k);
	}

	/// <summary>Hash the input message to a uniformly distributed scalar value on the elliptic curve.</summary>
	/// <param name="input">the input message as a byte array</param>
	/// <param name="dst">the domain separation tag as a byte array</param>
	/// <returns>a scalar value (BigInteger) derived from the input message</returns>
	public virtual BigInteger Process(byte[] input, byte[] dst) {
		byte[] expandMessage = this.messageExpansion.ExpandMessage(input, dst, this.L);
		return (new BigInteger(1, expandMessage)).Mod(this.curve.Order);
	}
}

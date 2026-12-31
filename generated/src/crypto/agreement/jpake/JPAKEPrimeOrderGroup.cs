namespace Org.BouncyCastle.Crypto.Agreement.JPake;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>A pre-computed prime order group for use during a J-PAKE exchange.</summary>
/// <remarks>
/// <para>
/// Typically a Schnorr group is used.  In general, J-PAKE can use any prime order group
/// that is suitable for public key cryptography, including elliptic curve cryptography.
/// </para><para>
/// See <see cref="JPakePrimeOrderGroups"/> for convenient standard groups.
/// </para><para>
/// NIST <see href="https://csrc.nist.gov/groups/ST/toolkit/documents/Examples/DSA2_All.pdf">publishes</see>
/// many groups that can be used for the desired level of security.</para>
/// </remarks>
public partial class JPakePrimeOrderGroup {
	private readonly BigInteger p;

	private readonly BigInteger q;

	private readonly BigInteger g;

	/// <summary>Constructs a new <see cref="JPakePrimeOrderGroup"/>.</summary>
	/// <remarks>
	/// <para>
	/// In general, you should use one of the pre-approved groups from
	/// <see cref="JPakePrimeOrderGroups"/>, rather than manually constructing one.
	/// </para><para>
	/// The following basic checks are performed:
	/// </para><list type="bullet">
	/// <item><description>p-1 must be evenly divisible by q</description></item>
	/// <item><description>g must be in [2, p-1]</description></item>
	/// <item><description>g^q mod p must equal 1</description></item>
	/// <item><description>p must be prime (within reasonably certainty)</description></item>
	/// <item><description>q must be prime (within reasonably certainty)</description></item>
	/// </list>
	/// <para>
	/// The prime checks are performed using <c>BigInteger.isProbablePrime(int)</c>,
	/// and are therefore subject to the same probability guarantees.
	/// </para><para>
	/// These checks prevent trivial mistakes.
	/// However, due to the small uncertainties if p and q are not prime,
	/// advanced attacks are not prevented.
	/// Use it at your own risk.</para><para>Throws <c>NullPointerException</c> if any argument is null</para><para>Throws <c>IllegalArgumentException</c> if any of the above validations fail</para>
	/// </remarks>
	public JPakePrimeOrderGroup(BigInteger p, BigInteger q, BigInteger g) : this(p, q, g, false) {
		/*
		 * Don't skip the checks on user-specified groups.
		 */
	}

	/// <summary>
	/// Internal package-private constructor used by the pre-approved
	/// groups in <see cref="JPakePrimeOrderGroups"/>.
	/// These pre-approved groups can avoid the expensive checks.
	/// </summary>
	internal JPakePrimeOrderGroup(BigInteger p, BigInteger q, BigInteger g, bool skipChecks) {
		JPakeUtilities.ValidateNotNull(p, "p");
		JPakeUtilities.ValidateNotNull(q, "q");
		JPakeUtilities.ValidateNotNull(g, "g");
		if (!skipChecks) {
			if (!p.Subtract(JPakeUtilities.One).Mod(q).Equals(JPakeUtilities.Zero)) {
				throw new System.ArgumentException("p-1 must be evenly divisible by q");
			}
			if (g.CompareTo(BigInteger.ValueOf(2)) < 0 || g.CompareTo(p) >= 0) {
				throw new System.ArgumentException("g must be in [2, p-1]");
			}
			if (!g.ModPow(q, p).Equals(JPakeUtilities.One)) {
				throw new System.ArgumentException("g^q mod p must equal 1");
			}
			/*
			 * Note that these checks do not guarantee that p and q are prime.
			 * We just have reasonable certainty that they are prime.
			 */
			if (!p.IsProbablePrime(20)) {
				throw new System.ArgumentException("p must be prime");
			}
			if (!q.IsProbablePrime(20)) {
				throw new System.ArgumentException("q must be prime");
			}
		}
		this.p = p;
		this.q = q;
		this.g = g;
	}

	public virtual BigInteger P {
		get {
			return p;
		}
	}

	public virtual BigInteger Q {
		get {
			return q;
		}
	}

	public virtual BigInteger G {
		get {
			return g;
		}
	}
}

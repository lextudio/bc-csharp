namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using AbstractFpCurve = Org.BouncyCastle.Math.EC.AbstractFpCurve;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using FpCurve = Org.BouncyCastle.Math.EC.FpCurve;

/// <summary>
/// A pre-computed elliptic curve over a prime field, in short-Weierstrass form for use during an Owl exchange.
/// </summary>
/// <remarks>
/// <para>
/// In general, Owl can use any elliptic curve or prime order group
/// that is suitable for public key cryptography.
/// </para><para>
/// See <see cref="OwlCurves"/> for convenient standard curves.
/// </para><para>
/// NIST <see href="https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf">publishes</see>
/// many curves with different forms and levels of security.</para>
/// </remarks>
public partial class OwlCurve {
	private readonly AbstractFpCurve curve;

	private readonly ECPoint g;

	/// <summary>Constructs a new <see cref="OwlCurve"/>.</summary>
	/// <param name="q">The prime field modulus</param>
	/// <param name="a">The curve coefficient a</param>
	/// <param name="b">The curve coefficient b</param>
	/// <param name="n">The order of the base point G</param>
	/// <param name="h">The co-factor</param>
	/// <param name="g_x">The x coordinate of the base point G</param>
	/// <param name="g_y">The y coordinate of the base point G</param>
	/// <remarks>
	/// <para>
	/// In general, you should use one of the pre-approved curves from
	/// <see cref="OwlCurves"/>, rather than manually constructing one.
	/// </para><para>
	/// The following basic checks are performed:
	/// </para><list type="bullet">
	/// <item><description>q must be prime</description></item>
	/// <item><description>n must be prime</description></item>
	/// <item><description>The curve must not be singular i.e. the discriminant is equal to 0 mod q</description></item>
	/// <item><description>G must lie on the curve</description></item>
	/// <item><description>n*h must equal the order of the curve</description></item>
	/// <item><description>a must be in [0, q-1]</description></item>
	/// <item><description>b must be in [0, q-1]</description></item>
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
	public OwlCurve(BigInteger q, BigInteger a, BigInteger b, BigInteger n, BigInteger h, BigInteger g_x, BigInteger g_y) {
		OwlUtil.ValidateNotNull(a, "a");
		OwlUtil.ValidateNotNull(b, "b");
		OwlUtil.ValidateNotNull(q, "q");
		OwlUtil.ValidateNotNull(n, "n");
		OwlUtil.ValidateNotNull(h, "h");
		OwlUtil.ValidateNotNull(g_x, "g_x");
		OwlUtil.ValidateNotNull(g_y, "g_y");
		/*
		 * Don't skip the checks on user-specified groups.
		 */
		/*
		 * Note that these checks do not guarantee that n and q are prime.
		 * We just have reasonable certainty that they are prime.
		 */
		if (!q.IsProbablePrime(20)) {
			throw new System.ArgumentException("Field size q must be prime");
		}
		if (a.CompareTo(BigInteger.ZERO) < 0 || a.CompareTo(q) >= 0) {
			throw new System.ArgumentException("The parameter 'a' is not in the field [0, q-1]");
		}
		if (b.CompareTo(BigInteger.ZERO) < 0 || b.CompareTo(q) >= 0) {
			throw new System.ArgumentException("The parameter 'b' is not in the field [0, q-1]");
		}
		BigInteger d = CalculateDeterminant(q, a, b);
		if (d.Equals(BigInteger.ZERO)) {
			throw new System.ArgumentException("The curve is singular, i.e the discriminant is equal to 0 mod q.");
		}
		if (!n.IsProbablePrime(20)) {
			throw new System.ArgumentException("The order n must be prime");
		}
		FpCurve curve = new FpCurve(q, a, b, n, h);
		ECPoint g = curve.CreatePoint(g_x, g_y);
		if (!g.IsValid) {
			throw new System.ArgumentException("The base point G does not lie on the curve.");
		}
		this.curve = curve;
		this.g = g;
	}

	/// <summary>
	/// Internal package-private constructor used by the pre-approved
	/// groups in <see cref="OwlCurves"/>.
	/// These pre-approved curves can avoid the expensive checks.
	/// </summary>
	internal OwlCurve(AbstractFpCurve curve, ECPoint g) {
		OwlUtil.ValidateNotNull(curve, "curve");
		OwlUtil.ValidateNotNull(g, "g");
		OwlUtil.ValidateNotNull(curve.Order, "n");
		OwlUtil.ValidateNotNull(curve.Cofactor, "h");
		this.curve = curve;
		this.g = g;
	}

	/// <summary>Get the elliptic curve</summary>
	/// <value>The curve</value>
	public virtual AbstractFpCurve Curve {
		get {
			return curve;
		}
	}

	/// <summary>Get the base point G</summary>
	/// <value>G</value>
	public virtual ECPoint G {
		get {
			return g;
		}
	}

	/// <summary>Get the curve coefficient a</summary>
	/// <value>a</value>
	public virtual BigInteger A {
		get {
			return curve.A.ToBigInteger();
		}
	}

	/// <summary>Get the curve coefficient b</summary>
	/// <value>b</value>
	public virtual BigInteger B {
		get {
			return curve.B.ToBigInteger();
		}
	}

	/// <summary>Get n, the order of the base point</summary>
	/// <value>n</value>
	public virtual BigInteger N {
		get {
			return curve.Order;
		}
	}

	/// <summary>Get the co-factor h of the curve</summary>
	/// <value>h</value>
	public virtual BigInteger H {
		get {
			return curve.Cofactor;
		}
	}

	/// <summary>Get the prime field modulus q of the curve</summary>
	/// <value>q</value>
	public virtual BigInteger Q {
		get {
			return curve.Q;
		}
	}

	private static BigInteger CalculateDeterminant(BigInteger q, BigInteger a, BigInteger b) {
		BigInteger a3x4 = a.Multiply(a).Mod(q).Multiply(a).Mod(q).ShiftLeft(2);
		BigInteger b2x27 = b.Multiply(b).Mod(q).Multiply(BigInteger.ValueOf(27));
		return a3x4.Add(b2x27).Mod(q);
	}
}

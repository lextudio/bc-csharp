namespace Org.BouncyCastle.Crypto.Agreement.Ecjpake;

using Org.BouncyCastle.Sharpen;
using AbstractFpCurve = Org.BouncyCastle.Math.EC.AbstractFpCurve;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using FpCurve = Org.BouncyCastle.Math.EC.FpCurve;

/// <summary>
/// A pre-computed elliptic curve over a prime field, in short-Weierstrass form for use during an EC J-PAKE exchange.
/// </summary>
/// <remarks>
/// <para>
/// In general, J-PAKE can use any elliptic curve or prime order group
/// that is suitable for public key cryptography.
/// </para><para>
/// See <see cref="EcjpakeCurves"/> for convenient standard curves.
/// </para><para>
/// NIST <see href="https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf">publishes</see>
/// many curves with different forms and levels of security.</para>
/// </remarks>
public partial class EcjpakeCurve {
	private readonly AbstractFpCurve curve;

	private readonly ECPoint g;

	/// <summary>Constructs a new <see cref="EcjpakeCurve"/>.</summary>
	/// <remarks>
	/// <para>
	/// In general, you should use one of the pre-approved curves from
	/// <see cref="EcjpakeCurves"/>, rather than manually constructing one.
	/// </para><para>
	/// The following basic checks are performed:
	/// </para><list type="bullet">
	/// <item><description>q must be prime</description></item>
	/// <item><description>n must be prime</description></item>
	/// <item><description>The curve must not be singular i.e. the discriminant is equal to 0 mod q</description></item>
	/// <item><description>G must lie on the curve</description></item>
	/// <item><description>n*h, the implied order of the curve, must be within the Hasse bound of the field size</description></item>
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
	public EcjpakeCurve(BigInteger q, BigInteger a, BigInteger b, BigInteger n, BigInteger h, BigInteger g_x, BigInteger g_y) {
		EcjpakeUtil.ValidateNotNull(a, "a");
		EcjpakeUtil.ValidateNotNull(b, "b");
		EcjpakeUtil.ValidateNotNull(q, "q");
		EcjpakeUtil.ValidateNotNull(n, "n");
		EcjpakeUtil.ValidateNotNull(h, "h");
		EcjpakeUtil.ValidateNotNull(g_x, "g_x");
		EcjpakeUtil.ValidateNotNull(g_y, "g_y");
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
		/*
		 * Calculating the actual number of points is too expensive; instead check that n * h, the
		 * implied curve order, lies within the Hasse bound: |n * h - (q + 1)| <= 2 * sqrt(q),
		 * checked as (q + 1 - n * h)^2 <= 4 * q to avoid the square root.
		 */
		BigInteger hasseDelta = q.Add(BigInteger.ONE).Subtract(n.Multiply(h));
		if (hasseDelta.Multiply(hasseDelta).CompareTo(q.ShiftLeft(2)) > 0) {
			throw new System.ArgumentException("The implied curve order n * h is outside the Hasse bound for the field size q");
		}
		this.curve = new FpCurve(q, a, b, n, h);
		this.g = curve.ValidatePoint(g_x, g_y);
	}

	/// <summary>
	/// Internal package-private constructor used by the pre-approved
	/// groups in <see cref="EcjpakeCurves"/>.
	/// These pre-approved curves can avoid the expensive checks.
	/// </summary>
	internal EcjpakeCurve(AbstractFpCurve curve, ECPoint g) {
		EcjpakeUtil.ValidateNotNull(curve, "curve");
		EcjpakeUtil.ValidateNotNull(g, "g");
		EcjpakeUtil.ValidateNotNull(curve.Order, "n");
		EcjpakeUtil.ValidateNotNull(curve.Cofactor, "h");
		this.curve = curve;
		this.g = g;
	}

	public virtual AbstractFpCurve Curve {
		get {
			return curve;
		}
	}

	public virtual ECPoint G {
		get {
			return g;
		}
	}

	public virtual BigInteger A {
		get {
			return curve.A.ToBigInteger();
		}
	}

	public virtual BigInteger B {
		get {
			return curve.B.ToBigInteger();
		}
	}

	public virtual BigInteger N {
		get {
			return curve.Order;
		}
	}

	public virtual BigInteger H {
		get {
			return curve.Cofactor;
		}
	}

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

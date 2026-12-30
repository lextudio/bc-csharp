namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using AbstractFpCurve = Org.BouncyCastle.Math.EC.AbstractFpCurve;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using FpCurve = Org.BouncyCastle.Math.EC.FpCurve;

/*
 * A pre-computed elliptic curve over a prime field, in short-Weierstrass form for use during an Owl exchange.
 * <p>
 * In general, Owl can use any elliptic curve or prime order group
 * that is suitable for public key cryptography.
 * <p>
 * See {@link OwlCurves} for convenient standard curves.
 * <p>
 * NIST <a href="https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf">publishes</a>
 * many curves with different forms and levels of security.
 */
public partial class OwlCurve {
	private readonly AbstractFpCurve curve;

	private readonly ECPoint g;

	/*
	 * Constructs a new {@link OwlCurve}.
	 * <p>
	 * In general, you should use one of the pre-approved curves from
	 * {@link OwlCurves}, rather than manually constructing one.
	 * <p>
	 * The following basic checks are performed:
	 * <ul>
	 * <li>q must be prime</li>
	 * <li>n must be prime</li>
	 * <li>The curve must not be singular i.e. the discriminant is equal to 0 mod q</li>
	 * <li>G must lie on the curve</li>
	 * <li>n*h must equal the order of the curve</li>
	 * <li>a must be in [0, q-1]</li>
	 * <li>b must be in [0, q-1]</li>
	 * </ul>
	 * <p>
	 * The prime checks are performed using {@link BigInteger#isProbablePrime(int)},
	 * and are therefore subject to the same probability guarantees.
	 * <p>
	 * These checks prevent trivial mistakes.
	 * However, due to the small uncertainties if p and q are not prime,
	 * advanced attacks are not prevented.
	 * Use it at your own risk.
	 *
	 * @param q The prime field modulus
	 * @param a The curve coefficient a
	 * @param b The curve coefficient b
	 * @param n The order of the base point G
	 * @param h The co-factor
	 * @param g_x The x coordinate of the base point G
	 * @param g_y The y coordinate of the base point G
	 *
	 * @throws NullPointerException     if any argument is null
	 * @throws IllegalArgumentException if any of the above validations fail
	 */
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
		if (!g.IsValid()) {
			throw new System.ArgumentException("The base point G does not lie on the curve.");
		}
		this.curve = curve;
		this.g = g;
	}

	/*
	 * Internal package-private constructor used by the pre-approved
	 * groups in {@link OwlCurves}.
	 * These pre-approved curves can avoid the expensive checks.
	 */
	internal OwlCurve(AbstractFpCurve curve, ECPoint g) {
		OwlUtil.ValidateNotNull(curve, "curve");
		OwlUtil.ValidateNotNull(g, "g");
		OwlUtil.ValidateNotNull(curve.Order, "n");
		OwlUtil.ValidateNotNull(curve.Cofactor, "h");
		this.curve = curve;
		this.g = g;
	}

	/*
	 * Get the elliptic curve
	 * @return The curve
	 */
	public virtual AbstractFpCurve GetCurve() {
		return curve;
	}

	/*
	 * Get the base point G
	 * @return G
	 */
	public virtual ECPoint GetG() {
		return g;
	}

	/*
	 * Get the curve coefficient a
	 * @return a
	 */
	public virtual BigInteger GetA() {
		return curve.A.ToBigInteger();
	}

	/*
	 * Get the curve coefficient b
	 * @return b
	 */
	public virtual BigInteger GetB() {
		return curve.B.ToBigInteger();
	}

	/*
	 * Get n, the order of the base point
	 * @return n
	 */
	public virtual BigInteger GetN() {
		return curve.Order;
	}

	/*
	 * Get the co-factor h of the curve
	 * @return h
	 */
	public virtual BigInteger GetH() {
		return curve.Cofactor;
	}

	/*
	 * Get the prime field modulus q of the curve
	 * @return q
	 */
	public virtual BigInteger GetQ() {
		return curve.Q;
	}

	private static BigInteger CalculateDeterminant(BigInteger q, BigInteger a, BigInteger b) {
		BigInteger a3x4 = a.Multiply(a).Mod(q).Multiply(a).Mod(q).ShiftLeft(2);
		BigInteger b2x27 = b.Multiply(b).Mod(q).Multiply(BigInteger.ValueOf(27));
		return a3x4.Add(b2x27).Mod(q);
	}
}

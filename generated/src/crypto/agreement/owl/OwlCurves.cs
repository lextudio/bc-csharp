namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using AbstractFpCurve = Org.BouncyCastle.Math.EC.AbstractFpCurve;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

/*
 * Standard pre-computed elliptic curves for use by Owl.
 * (Owl can use pre-computed elliptic curves or prime order groups, same as DSA and Diffie-Hellman.)
 * <p>
 * This class contains some convenient constants for use as input for
 * constructing {@link OwlClient}s and {@link OwlServer}.
 * <p>
 * The prime order groups below are taken from NIST SP 800-186,
 * "Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters",
 * <a href="https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf">published by NIST</a>.
 */
public partial class OwlCurves {
	/*
	 * From NIST.
	 * 128-bit security.
	 */
	public static readonly OwlCurve NIST_P256;

	/*
	 * From NIST.
	 * 192-bit security.
	 */
	public static readonly OwlCurve NIST_P384;

	/*
	 * From NIST.
	 * 256-bit security.
	 */
	public static readonly OwlCurve NIST_P521;

	private static OwlCurve GetCurve(string curveName) {
		X9ECParameters x9 = CustomNamedCurves.GetByName(curveName);
		return new OwlCurve((AbstractFpCurve)x9.Curve, x9.G);
	}

	static OwlCurves() {
		{
			NIST_P256 = GetCurve("P-256");
			NIST_P384 = GetCurve("P-384");
			NIST_P521 = GetCurve("P-521");
		}
	}
}

namespace Org.BouncyCastle.Crypto.Agreement.Ecjpake;

using Org.BouncyCastle.Sharpen;
using AbstractFpCurve = Org.BouncyCastle.Math.EC.AbstractFpCurve;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

/// <summary>
/// Standard pre-computed elliptic curves for use by EC J-PAKE.
/// (J-PAKE can use pre-computed elliptic curves or prime order groups, same as DSA and Diffie-Hellman.)
/// </summary>
/// <remarks>
/// <para>
/// This class contains some convenient constants for use as input for
/// constructing <see cref="EcjpakeParticipant"/>s.
/// </para><para>
/// The prime order groups below are taken from NIST SP 800-186,
/// "Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters",
/// <see href="https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf">published by NIST</see>.</para>
/// </remarks>
public partial class EcjpakeCurves {
	/// <summary>
	/// From NIST.
	/// 128-bit security.
	/// </summary>
	public static readonly EcjpakeCurve NistP256;

	/// <summary>
	/// From NIST.
	/// 192-bit security.
	/// </summary>
	public static readonly EcjpakeCurve NistP384;

	/// <summary>
	/// From NIST.
	/// 256-bit security.
	/// </summary>
	public static readonly EcjpakeCurve NistP521;

	private static EcjpakeCurve GetCurve(string curveName) {
		X9ECParameters x9 = CustomNamedCurves.GetByName(curveName);
		return new EcjpakeCurve((AbstractFpCurve)x9.Curve, x9.G);
	}

	static EcjpakeCurves() {
		{
			NistP256 = GetCurve("P-256");
			NistP384 = GetCurve("P-384");
			NistP521 = GetCurve("P-521");
		}
	}
}

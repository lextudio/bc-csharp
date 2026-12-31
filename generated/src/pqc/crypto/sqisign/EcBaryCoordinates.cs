namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// <c>ec_bary_coordinates_t</c>: (u, v, w) with P + Q = (u - v : w) and P - Q = (u + v : w) for two points P and Q,
/// see <c>EcArith.pointsToBaryCoordinates</c>.
/// </summary>
internal sealed partial class EcBaryCoordinates {
	internal readonly Fp2 u = new Fp2();

	internal readonly Fp2 v = new Fp2();

	internal readonly Fp2 w = new Fp2();
}

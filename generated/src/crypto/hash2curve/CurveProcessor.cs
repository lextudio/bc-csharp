namespace Org.BouncyCastle.Crypto.Hash2curve;

using Org.BouncyCastle.Sharpen;
using AffineXY = Org.BouncyCastle.Crypto.Hash2curve.Data.AffineXY;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>Process curve specific functions</summary>
public partial interface ICurveProcessor {
	/// <summary>Add two points in the curve group. Semantics are curve-model specific.</summary>
	ECPoint Add(ECPoint p, ECPoint q);

	/// <summary>Clears the cofactor from the given elliptic curve point.</summary>
	/// <param name="ecPoint">the elliptic curve point to process</param>
	/// <returns>the elliptic curve point with the cofactor cleared</returns>
	ECPoint ClearCofactor(ECPoint ecPoint);

	/// <summary>
	/// Converts an elliptic-curve point into the affine (x, y) coordinate representation defined by the
	/// hash-to-curve suite.
	/// </summary>
	/// <param name="p">a valid elliptic-curve point</param>
	/// <returns>
	/// the affine (x, y) coordinates corresponding to the suite-specific representation of the
	/// given point
	/// </returns>
	/// <remarks>
	/// <para>
	/// The returned coordinates are intended for serialization, testing, and interoperability with the
	/// reference outputs defined in RFC 9380. For most Weierstrass curves, this is simply the affine (x,
	/// y) coordinates of the given point. For curves that use a different coordinate model in the
	/// specification (e.g. Montgomery curves such as curve25519), this method applies the appropriate
	/// coordinate transformation.
	/// </para>
	///
	/// <para>
	/// This method does not change the underlying group element represented by the point. It
	/// only changes how that point is expressed as field elements. The input point is expected to be a
	/// valid point on the curve used by the implementation.
	/// </para>
	/// </remarks>
	AffineXY MapToAffineXY(ECPoint p);
}

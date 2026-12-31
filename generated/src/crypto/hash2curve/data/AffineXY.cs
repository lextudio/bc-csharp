namespace Org.BouncyCastle.Crypto.Hash2curve.Data;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>Simple holder for affine field coordinates.</summary>
public sealed partial class AffineXY {
	private readonly BigInteger x;

	private readonly BigInteger y;

	/// <summary>
	/// Constructs an <c>AffineXY</c> object representing the affine coordinates of an elliptic curve
	/// point.
	/// </summary>
	/// <param name="x">the x-coordinate of the affine point</param>
	/// <param name="y">the y-coordinate of the affine point</param>
	public AffineXY(BigInteger x, BigInteger y) {
		this.x = x;
		this.y = y;
	}

	/// <summary>
	/// Constructs an <c>AffineXY</c> object representing the affine coordinates of the provided
	/// elliptic curve point.
	/// </summary>
	/// <param name="point">the elliptic curve point from which the affine coordinates will be extracted</param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the provided point is at infinity</remarks>
	public AffineXY(ECPoint point) : this(point, true) {
	}

	/// <summary>
	/// Constructs an <c>AffineXY</c> object representing the affine coordinates of the provided
	/// elliptic curve point.
	/// </summary>
	/// <param name="point">the elliptic curve point from which the affine coordinates will be extracted</param>
	/// <param name="normalize">
	/// <c>true</c> if the point should be normalized before extracting coordinates,
	/// <c>false</c> otherwise
	/// </param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the provided point is at infinity</remarks>
	public AffineXY(ECPoint point, bool normalize) {
		if (point.IsInfinity) {
			throw new System.ArgumentException("Cannot extract affine coordinates from point at infinity");
		}
		if (normalize) {
			point = point.Normalize();
		}
		this.x = point.AffineXCoord.ToBigInteger();
		this.y = point.AffineYCoord.ToBigInteger();
	}

	/// <summary>
	/// Converts the affine coordinates of this object into an elliptic curve point on the specified
	/// curve.
	/// </summary>
	/// <param name="curve">the elliptic curve to which the point belongs</param>
	/// <returns>
	/// an <c>ECPoint</c> object created using the affine coordinates of this object on the
	/// given curve
	/// </returns>
	public ECPoint ToPoint(ECCurve curve) {
		return curve.CreatePoint(X, Y).Normalize();
	}

	/// <summary>Retrieves the x-coordinate of the affine point.</summary>
	/// <value>the x-coordinate as a <c>BigInteger</c></value>
	public BigInteger X {
		get {
			return x;
		}
	}

	/// <summary>Retrieves the y-coordinate of the affine point.</summary>
	/// <value>the y-coordinate as a <c>BigInteger</c></value>
	public BigInteger Y {
		get {
			return y;
		}
	}
}

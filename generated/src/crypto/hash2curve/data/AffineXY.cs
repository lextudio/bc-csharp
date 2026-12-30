namespace Org.BouncyCastle.Crypto.Hash2curve.Data;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/* Simple holder for affine field coordinates. */
public sealed partial class AffineXY {
	private readonly BigInteger x;

	private readonly BigInteger y;

	/*
	 * Constructs an {@code AffineXY} object representing the affine coordinates of an elliptic curve
	 * point.
	 *
	 * @param x the x-coordinate of the affine point
	 * @param y the y-coordinate of the affine point
	 */
	public AffineXY(BigInteger x, BigInteger y) {
		this.x = x;
		this.y = y;
	}

	/*
	 * Constructs an {@code AffineXY} object representing the affine coordinates of the provided
	 * elliptic curve point.
	 *
	 * @param point the elliptic curve point from which the affine coordinates will be extracted
	 * @throws IllegalArgumentException if the provided point is at infinity
	 */
	public AffineXY(ECPoint point) : this(point, true) {
	}

	/*
	 * Constructs an {@code AffineXY} object representing the affine coordinates of the provided
	 * elliptic curve point.
	 *
	 * @param point the elliptic curve point from which the affine coordinates will be extracted
	 * @param normalize {@code true} if the point should be normalized before extracting coordinates,
	 * {@code false} otherwise
	 * @throws IllegalArgumentException if the provided point is at infinity
	 */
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

	/*
	 * Converts the affine coordinates of this object into an elliptic curve point on the specified
	 * curve.
	 *
	 * @param curve the elliptic curve to which the point belongs
	 * @return an {@code ECPoint} object created using the affine coordinates of this object on the
	 * given curve
	 */
	public ECPoint ToPoint(ECCurve curve) {
		return curve.CreatePoint(GetX(), GetY()).Normalize();
	}

	/*
	 * Retrieves the x-coordinate of the affine point.
	 *
	 * @return the x-coordinate as a {@code BigInteger}
	 */
	public BigInteger GetX() {
		return x;
	}

	/*
	 * Retrieves the y-coordinate of the affine point.
	 *
	 * @return the y-coordinate as a {@code BigInteger}
	 */
	public BigInteger GetY() {
		return y;
	}
}

namespace Org.BouncyCastle.Crypto.Hash2curve.Impl;

using Org.BouncyCastle.Sharpen;
using AffineXY = Org.BouncyCastle.Crypto.Hash2curve.Data.AffineXY;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ICurveProcessor = Org.BouncyCastle.Crypto.Hash2curve.ICurveProcessor;

/// <summary>Curve processor for NIST curves (P-256, P-384, P-521) where the cofactor is 1.</summary>
/// <remarks>
/// <para>
/// Although the cofactor is 1 for all NIST curves, RFC 9380 still requires the "clear_cofactor" step
/// for consistency. In Bouncy Castle, invoking <c>ECPoint.multiply(BigInteger.ONE)</c> is not a
/// trivial no-op: it forces normalization of the internal point representation and ensures that the
/// returned point is in canonical affine form.
/// </para><para>
/// This normalization step is required for correct alignment with the specification and for matching
/// the published test vectors. Returning the input point directly (without normalization) may leave
/// the point in a projective or mixed representation, which causes test vector comparisons to fail
/// even though the mathematical value of the point is the same.</para>
/// </remarks>
public partial class NistCurveProcessor : ICurveProcessor {
	/// <summary>
	/// Constructs a new instance of NistCurveProcessor. This class processes elliptic curve operations
	/// for NIST curves (P-256, P-384, P-521) with a cofactor of 1. It ensures compliance with RFC 9380
	/// by performing required normalization steps, such as the "clear_cofactor" operation, to align the
	/// elliptic curve points with their canonical affine form and match published test vectors.
	/// </summary>
	public NistCurveProcessor() {
	}

	/// <inheritdoc/>
	public virtual ECPoint Add(ECPoint p, ECPoint q) {
		return p.Add(q);
	}

	/// <inheritdoc/>
	public virtual ECPoint ClearCofactor(ECPoint ecPoint) {
		return ecPoint.Multiply(BigInteger.ONE);
	}

	public virtual AffineXY MapToAffineXY(ECPoint p) {
		return new AffineXY(p);
	}
}

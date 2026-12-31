namespace Org.BouncyCastle.Crypto.Hash2curve.Impl;

using Org.BouncyCastle.Sharpen;
using AffineXY = Org.BouncyCastle.Crypto.Hash2curve.Data.AffineXY;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ICurveProcessor = Org.BouncyCastle.Crypto.Hash2curve.ICurveProcessor;

/// <summary>
/// Curve processor for Montgomery curves of the form B * y^2 = x^3 + A * x^2 + x
///
/// Internally we treat this as a long Weierstrass curve y^2 = x^3 + a2 * x^2 + a4 * x + a6 with a2 =
/// A / B, a4 = 1 / B, a6 = 0. All arithmetic is done explicitly in F_p using these formulas, not via
/// the ECPoint group operations, because BouncyCastle's Montgomery implementation does not use this
/// model directly.
/// </summary>
public partial class MontgomeryCurveProcessor : ICurveProcessor {
	/// <summary>The elliptic curve for the instance</summary>
	private readonly ECCurve curve;

	/// <summary>The curve field characteristic</summary>
	private readonly BigInteger p;

	// Weierstrass-style coefficients derived from Montgomery (A, B)
	//    private final BigInteger a2; // = A / B mod p
	//    private final BigInteger a4; // = 1 / B mod p
	//    private final BigInteger a6; // = 0
	// Effective cofactor h_eff (e.g. 8 for curve25519_XMD:SHA-512_ELL2_RO_)
	private readonly BigInteger hEff;

	private readonly int J;

	private readonly int K;

	/// <summary>
	/// Constructs a MontgomeryCurveProcessor object for processing elliptic curves represented in the
	/// Montgomery model. Computes and initializes curve parameters for use in point operations and
	/// transformations.
	/// </summary>
	/// <param name="curve">the elliptic curve to be processed, represented using the ECCurve class</param>
	/// <param name="J">parameter J of the Montgomery curve equation, used for internal calculations</param>
	/// <param name="K">parameter K of the Montgomery curve equation, used for internal calculations</param>
	/// <param name="hEff">the effective cofactor value for the curve, utilized in certain operations</param>
	public MontgomeryCurveProcessor(ECCurve curve, int J, int K, int hEff) {
		this.J = J;
		this.K = K;
		this.curve = curve;
		this.p = curve.Field.Characteristic;
		//        BigInteger Binv = BigInteger.valueOf(K).modInverse(p);
		//        this.a2 = BigInteger.valueOf(J).multiply(Binv).mod(p); // A/B
		//        this.a4 = Binv;
		//        this.a6 = BigInteger.ZERO;
		this.hEff = BigInteger.ValueOf(hEff);
	}

	/// <summary>
	/// Adds two elliptic curve points on the Montgomery curve model and returns the resulting point. The
	/// method internally converts Montgomery coordinates to Weierstrass coordinates to perform the group
	/// law, then converts the result back to Montgomery coordinates.
	/// </summary>
	/// <param name="P">the first elliptic curve point on the Montgomery curve model</param>
	/// <param name="Q">the second elliptic curve point on the Montgomery curve model</param>
	/// <returns>the resulting elliptic curve point on the Montgomery curve model after addition</returns>
	public virtual ECPoint Add(ECPoint P, ECPoint Q) {
		// Convert Montgomery-coded inputs to real Weierstrass ECPoints
		ECPoint Pw = Fmtow(P).ToPoint(curve);
		ECPoint Qw = Fmtow(Q).ToPoint(curve);
		// Do group law using BC's Weierstrass implementation
		ECPoint Rw = Pw.Add(Qw).Normalize();
		// Convert back to Montgomery coordinates, then pack into an ECPoint carrier
		return Fwtom(Rw).ToPoint(curve);
	}

	/// <summary>
	/// Clears the cofactor of the given elliptic curve point using the efficient cofactor value. If the
	/// input point is at infinity, the same point is returned. Otherwise, it transforms the point into
	/// the short-Weierstrass model, multiplies by the effective cofactor, and normalizes the resulting
	/// point.
	/// </summary>
	/// <param name="P">the elliptic curve point on the Montgomery curve model</param>
	/// <returns>
	/// the resulting elliptic curve point in the short-Weierstrass model with the cofactor
	/// cleared
	/// </returns>
	public virtual ECPoint ClearCofactor(ECPoint P) {
		if (P.IsInfinity) {
			return P;
		}
		ECPoint Pw = Fmtow(P).ToPoint(curve);
		return Pw.Multiply(hEff).Normalize();
	}

	public virtual AffineXY MapToAffineXY(ECPoint p) {
		return Fwtom(p.Normalize());
	}

	/// <summary>
	/// Convert Montgomery-model coordinates (xM, yM) to the corresponding short-Weierstrass coordinates
	/// (xW, yW) using the standard change of variables:
	///
	/// xW = xM + A/3 yW = yM / K
	///
	/// where A = J/K (mod p) and B = 1/K^2 (so sqrt(B) = 1/K exists).
	///
	/// IMPORTANT: This returns coordinates only. It does NOT create a BC ECPoint.
	/// </summary>
	private AffineXY Fmtow(BigInteger xM, BigInteger yM) {
		BigInteger inv3 = BigInteger.ValueOf(3).ModInverse(p);
		// A = J/K
		BigInteger A = BigInteger.ValueOf(J).Mod(p).Multiply(BigInteger.ValueOf(K).Mod(p).ModInverse(p)).Mod(p);
		// xW = xM + A/3
		BigInteger xW = xM.Mod(p).Add(A.Multiply(inv3).Mod(p)).Mod(p);
		// yW = yM / K
		BigInteger invK = BigInteger.ValueOf(K).Mod(p).ModInverse(p);
		BigInteger yW = yM.Mod(p).Multiply(invK).Mod(p);
		return new AffineXY(xW, yW);
	}

	/// <summary>
	/// Convert short-Weierstrass coordinates (xW, yW) to Montgomery-model coordinates (xM, yM):
	///
	/// xM = xW - A/3 yM = yW * K
	///
	/// IMPORTANT: This returns coordinates only. It does NOT create a BC ECPoint.
	/// </summary>
	private AffineXY Fwtom(BigInteger xW, BigInteger yW) {
		BigInteger inv3 = BigInteger.ValueOf(3).ModInverse(p);
		// A = J/K
		BigInteger A = BigInteger.ValueOf(J).Mod(p).Multiply(BigInteger.ValueOf(K).Mod(p).ModInverse(p)).Mod(p);
		// xM = xW - A/3
		BigInteger xM = xW.Mod(p).Subtract(A.Multiply(inv3).Mod(p)).Mod(p);
		// yM = yW * K
		BigInteger yM = yW.Mod(p).Multiply(BigInteger.ValueOf(K).Mod(p)).Mod(p);
		return new AffineXY(xM, yM);
	}

	/// <summary>
	/// Converts the given elliptic curve point from its Montgomery-model representation to the
	/// corresponding short-Weierstrass affine coordinates. If the input point is at infinity, it returns
	/// coordinates (0, 0). Otherwise, the point is normalized before extracting and transforming its
	/// affine coordinates.
	/// </summary>
	/// <param name="Pm">the elliptic curve point on the Montgomery model to be converted</param>
	/// <returns>the affine coordinates in the short-Weierstrass representation</returns>
	private AffineXY Fmtow(ECPoint Pm) {
		if (Pm.IsInfinity) {
			return new AffineXY(BigInteger.ZERO, BigInteger.ZERO);
		}
		ECPoint Pn = Pm.Normalize();
		return Fmtow(Pn.AffineXCoord.ToBigInteger(), Pn.AffineYCoord.ToBigInteger());
	}

	/// <summary>
	/// Converts the given elliptic curve point from its short-Weierstrass affine coordinates to the
	/// corresponding Montgomery-model representation. If the point is at infinity, it returns
	/// coordinates (0, 0). Otherwise, the point is normalized before extracting and transforming its
	/// affine coordinates.
	/// </summary>
	/// <param name="Pw">the elliptic curve point in the short-Weierstrass representation to be converted</param>
	/// <returns>the affine coordinates in the Montgomery-model representation</returns>
	private AffineXY Fwtom(ECPoint Pw) {
		if (Pw.IsInfinity) {
			return new AffineXY(BigInteger.ZERO, BigInteger.ZERO);
		}
		ECPoint Pn = Pw.Normalize();
		return Fwtom(Pn.AffineXCoord.ToBigInteger(), Pn.AffineYCoord.ToBigInteger());
	}
}

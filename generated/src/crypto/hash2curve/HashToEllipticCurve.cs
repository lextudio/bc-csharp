namespace Org.BouncyCastle.Crypto.Hash2curve;

using Org.BouncyCastle.Sharpen;
using AffineXY = Org.BouncyCastle.Crypto.Hash2curve.Data.AffineXY;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Bls12_381G1 = Org.BouncyCastle.Crypto.Bls.Bls12_381G1;
using Bls12_381G1CurveProcessor = Org.BouncyCastle.Crypto.Hash2curve.Impl.Bls12_381G1CurveProcessor;
using Bls12_381G1MapToCurve = Org.BouncyCastle.Crypto.Hash2curve.Impl.Bls12_381G1MapToCurve;
using Curve25519 = Org.BouncyCastle.Math.EC.Custom.Djb.Curve25519;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Elligator2MapToCurve = Org.BouncyCastle.Crypto.Hash2curve.Impl.Elligator2MapToCurve;
using MontgomeryCurveProcessor = Org.BouncyCastle.Crypto.Hash2curve.Impl.MontgomeryCurveProcessor;
using NistCurveProcessor = Org.BouncyCastle.Crypto.Hash2curve.Impl.NistCurveProcessor;
using SecP256R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP256R1Curve;
using SecP384R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP384R1Curve;
using SecP521R1Curve = Org.BouncyCastle.Math.EC.Custom.Sec.SecP521R1Curve;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Sha384Digest = Org.BouncyCastle.Crypto.Digests.Sha384Digest;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using SimplifiedShallueVanDeWoestijneMapToCurve = Org.BouncyCastle.Crypto.Hash2curve.Impl.SimplifiedShallueVanDeWoestijneMapToCurve;
using Strings = Org.BouncyCastle.Utilities.Strings;
using XmdMessageExpansion = Org.BouncyCastle.Crypto.Hash2curve.Impl.XmdMessageExpansion;

/// <summary>Main class for implementing hash to elliptic curve according to RFC 9380</summary>
/// <remarks>
/// <c>
/// Steps: 1. u = hash_to_field(msg, 2) 2. Q0 = map_to_curve(u[0]) 3. Q1 = map_to_curve(u[1]) 4. R = Q0 + Q1
/// # Point addition 5. P = clear_cofactor(R) 6. return P
/// </c>
/// </remarks>
public partial class HashToEllipticCurve {
	protected readonly HashToField hashToField;

	protected readonly IMapToCurve mapToCurve;

	protected readonly ICurveProcessor curveProcessor;

	protected HashToEllipticCurve(HashToField hashToField, IMapToCurve mapToCurve, ICurveProcessor curveProcessor) {
		this.curveProcessor = curveProcessor;
		this.hashToField = hashToField;
		this.mapToCurve = mapToCurve;
	}

	public static HashToEllipticCurve GetInstance(HashToCurveProfile profile, string dst) {
		byte[] dstBytes = Strings.ToUtf8ByteArray(dst);
		ECCurve curve;
		switch (profile.Ordinal()) {
		case 0 /* P256_XMD_SHA_256 */:
			curve = new SecP256R1Curve();
			return new HashToEllipticCurve(new HashToField(dstBytes, curve, new XmdMessageExpansion(new Sha256Digest(), profile.K), profile.GetL()), new SimplifiedShallueVanDeWoestijneMapToCurve(curve, profile.GetZ()), new NistCurveProcessor());
		case 1 /* P384_XMD_SHA_384 */:
			curve = new SecP384R1Curve();
			return new HashToEllipticCurve(new HashToField(dstBytes, curve, new XmdMessageExpansion(new Sha384Digest(), profile.K), profile.GetL()), new SimplifiedShallueVanDeWoestijneMapToCurve(curve, profile.GetZ()), new NistCurveProcessor());
		case 2 /* P521_XMD_SHA_512 */:
			curve = new SecP521R1Curve();
			return new HashToEllipticCurve(new HashToField(dstBytes, curve, new XmdMessageExpansion(new Sha512Digest(), profile.K), profile.GetL()), new SimplifiedShallueVanDeWoestijneMapToCurve(curve, profile.GetZ()), new NistCurveProcessor());
		case 3 /* CURVE25519W_XMD_SHA_512_ELL2 */:
			curve = new Curve25519();
			return new HashToEllipticCurve(new HashToField(dstBytes, curve, new XmdMessageExpansion(new Sha512Digest(), profile.K), profile.GetL()), new Elligator2MapToCurve(curve, profile.GetZ(), BigInteger.ValueOf(profile.GetmJ().Value), BigInteger.ValueOf(profile.GetmK().Value)), new MontgomeryCurveProcessor(curve, profile.GetmJ().Value, profile.GetmK().Value, profile.H));
		case 4 /* BLS12_381_G1_XMD_SHA_256_SSWU_RO */:
			curve = Bls12_381G1.CreateCurve();
			return new HashToEllipticCurve(new HashToField(dstBytes, curve, new XmdMessageExpansion(new Sha256Digest(), profile.K), profile.GetL()), new Bls12_381G1MapToCurve(curve), new Bls12_381G1CurveProcessor());
		default:
			throw new System.ArgumentException("Unsupported profile: " + profile);
		}
	}

	/// <summary>
	/// Hashes a message to an elliptic curve point using the RFC 9380 hash_to_curve function. This
	/// function provides a uniform distribution of resulting points.
	/// </summary>
	/// <param name="message">the message to be hashed</param>
	/// <returns>the resulting elliptic curve point P</returns>
	public virtual ECPoint HashToCurve(byte[] message) {
		BigInteger[][] u = this.hashToField.Process(message, 2);
		ECPoint Q0 = this.mapToCurve.Process(u[0][0]);
		ECPoint Q1 = this.mapToCurve.Process(u[1][0]);
		ECPoint R = curveProcessor.Add(Q0, Q1);
		return this.curveProcessor.ClearCofactor(R);
	}

	/// <summary>
	/// Encode a message to an elliptic curve point using the RFC 9380 encode_to_curve function. This
	/// function does not provide a uniform distribution of resulting points. This function MUST NOT be
	/// used when uniform distribution is a security requirement.
	/// </summary>
	/// <param name="message">the message to be hashed</param>
	/// <returns>the resulting elliptic curve point P</returns>
	public virtual ECPoint EncodeToCurve(byte[] message) {
		BigInteger[][] u = this.hashToField.Process(message, 1);
		ECPoint Q0 = this.mapToCurve.Process(u[0][0]);
		return this.curveProcessor.ClearCofactor(Q0);
	}

	/// <summary>
	/// Converts an elliptic-curve point into the affine (x, y) coordinate representation defined by the
	/// hash-to-curve suite.
	/// </summary>
	/// <param name="point">point on the chosen ECCurve for the selected hash2Curve profile</param>
	/// <returns>
	/// AffineXY coordinates for the point on the curve defined in RFC 9380 for the selected
	/// profile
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
	public virtual AffineXY GetAffineXY(ECPoint point) {
		return curveProcessor.MapToAffineXY(point);
	}
}

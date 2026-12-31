namespace Org.BouncyCastle.Crypto.Hash2curve.Impl;

using Org.BouncyCastle.Sharpen;
using AffineXY = Org.BouncyCastle.Crypto.Hash2curve.Data.AffineXY;
using Bls12_381G1 = Org.BouncyCastle.Crypto.Bls.Bls12_381G1;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ICurveProcessor = Org.BouncyCastle.Crypto.Hash2curve.ICurveProcessor;

/// <summary>
/// CurveProcessor for the BLS12381G1_XMD:SHA-256_SSWU_RO_ hash-to-curve suite.
/// Cofactor clearing is done by scalar-multiplication by
/// <see cref="Bls12_381G1.HEff"/> (Bowe's fast cofactor clear), as mandated by
/// RFC 9380 sec. 8.8.1.
/// </summary>
public partial class Bls12_381G1CurveProcessor : ICurveProcessor {
	public Bls12_381G1CurveProcessor() {
	}

	public virtual ECPoint Add(ECPoint p, ECPoint q) {
		return p.Add(q);
	}

	public virtual ECPoint ClearCofactor(ECPoint ecPoint) {
		return ecPoint.Multiply(Bls12_381G1.HEff).Normalize();
	}

	public virtual AffineXY MapToAffineXY(ECPoint p) {
		return new AffineXY(p);
	}
}

namespace Org.BouncyCastle.Math.EC.Custom.GM;

using Org.BouncyCastle.Sharpen;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>
/// Jacobian-coordinate point of the SM9 G1 curve y^2 = x^3 + 5 (a = 0) over
/// <see cref="Sm9p256v1Field"/>.
/// </summary>
/// <remarks>
/// The group law is the standard a=0 Jacobian addition (add-2007-bl) and doubling
/// (dbl-2009-l), written in terms of the <see cref="ECFieldElement"/> operations so it is
/// correct over the Montgomery-form field. (It does not use the Solinas-specific
/// int[]-level fused reductions that <see cref="SM2P256V1Point"/> relies on, which are
/// not valid for a Montgomery representation.)
/// </remarks>
public partial class Sm9p256v1Point : global::Org.BouncyCastle.Math.EC.AbstractFpPoint {
	internal Sm9p256v1Point(ECCurve curve, ECFieldElement x, ECFieldElement y) : base(curve, x, y) {
	}

	internal Sm9p256v1Point(ECCurve curve, ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) : base(curve, x, y, zs) {
	}

	protected override ECPoint Detach() {
		return new Sm9p256v1Point(null, AffineXCoord, AffineYCoord);
	}

	/// <summary>
	/// The compressed length is refused, as <see cref="Sm9p256v1Point.EncodeTo"/> refuses the
	/// compressed encoding itself.
	/// </summary>
	public override int GetEncodedLength(bool compressed) {
		CheckEncoding(compressed);
		return base.GetEncodedLength(compressed);
	}

	/// <summary>
	/// Only the uncompressed encoding is written. The SM9 G1 curve cannot decompress a point - its
	/// field has no square root, see <see cref="Sm9p256v1FieldElement.Sqrt"/> - so a compressed
	/// encoding written here was one <see cref="ECCurve.DecodePoint"/> on the same curve then
	/// refused. The point at infinity keeps its one-octet encoding, which decodes.
	/// </summary>
	/// <remarks>Throws <c>UnsupportedOperationException</c> if compressed is true for a finite point.</remarks>
	public override void EncodeTo(bool compressed, byte[] buf, int off) {
		CheckEncoding(compressed);
		base.EncodeTo(compressed, buf, off);
	}

	private void CheckEncoding(bool compressed) {
		if (compressed && !IsInfinity) {
			throw new System.NotSupportedException("SM9 G1 points have no compressed encoding");
		}
	}

	public override ECPoint Add(ECPoint b) {
		if (this.IsInfinity) {
			return b;
		}
		if (b.IsInfinity) {
			return this;
		}
		if ((object)this == (object)b) {
			return Twice();
		}
		ECCurve curve = Curve;
		ECFieldElement X1 = this.m_x;
		ECFieldElement Y1 = this.m_y;
		ECFieldElement Z1 = this.m_zs[0];
		ECFieldElement X2 = b.XCoord;
		ECFieldElement Y2 = b.YCoord;
		ECFieldElement Z2 = b.GetZCoord(0);
		ECFieldElement Z1Z1 = Z1.Square();
		ECFieldElement Z2Z2 = Z2.Square();
		ECFieldElement U1 = X1.Multiply(Z2Z2);
		ECFieldElement U2 = X2.Multiply(Z1Z1);
		ECFieldElement S1 = Y1.Multiply(Z2).Multiply(Z2Z2);
		ECFieldElement S2 = Y2.Multiply(Z1).Multiply(Z1Z1);
		ECFieldElement H = U2.Subtract(U1);
		ECFieldElement rr = S2.Subtract(S1);
		if (H.IsZero) {
			if (rr.IsZero) {
				return Twice();
				// this == b
			}
			return curve.Infinity;
			// this == -b
		}
		ECFieldElement twoH = H.Add(H);
		ECFieldElement I = twoH.Square();
		ECFieldElement J = H.Multiply(I);
		ECFieldElement r = rr.Add(rr);
		ECFieldElement V = U1.Multiply(I);
		ECFieldElement X3 = r.Square().Subtract(J).Subtract(V.Add(V));
		ECFieldElement S1J = S1.Multiply(J);
		ECFieldElement Y3 = r.Multiply(V.Subtract(X3)).Subtract(S1J.Add(S1J));
		ECFieldElement Z3 = Z1.Add(Z2).Square().Subtract(Z1Z1).Subtract(Z2Z2).Multiply(H);
		return new Sm9p256v1Point(curve, X3, Y3, new ECFieldElement[] { Z3 });
	}

	public override ECPoint Twice() {
		if (this.IsInfinity) {
			return this;
		}
		ECCurve curve = Curve;
		ECFieldElement Y1 = this.m_y;
		if (Y1.IsZero) {
			return curve.Infinity;
		}
		ECFieldElement X1 = this.m_x;
		ECFieldElement Z1 = this.m_zs[0];
		ECFieldElement XX = X1.Square();
		ECFieldElement YY = Y1.Square();
		ECFieldElement YYYY = YY.Square();
		ECFieldElement ZZ = Z1.Square();
		ECFieldElement t = X1.Add(YY).Square().Subtract(XX).Subtract(YYYY);
		ECFieldElement S = t.Add(t);
		// 4 * X1 * YY
		ECFieldElement M = XX.Add(XX).Add(XX);
		// 3 * XX  (a = 0)
		ECFieldElement X3 = M.Square().Subtract(S).Subtract(S);
		ECFieldElement eightYYYY = YYYY.Add(YYYY);
		eightYYYY = eightYYYY.Add(eightYYYY);
		eightYYYY = eightYYYY.Add(eightYYYY);
		ECFieldElement Y3 = M.Multiply(S.Subtract(X3)).Subtract(eightYYYY);
		ECFieldElement Z3 = Y1.Add(Z1).Square().Subtract(YY).Subtract(ZZ);
		return new Sm9p256v1Point(curve, X3, Y3, new ECFieldElement[] { Z3 });
	}

	public override ECPoint TwicePlus(ECPoint b) {
		if ((object)this == (object)b) {
			return ThreeTimes();
		}
		if (this.IsInfinity) {
			return b;
		}
		if (b.IsInfinity) {
			return Twice();
		}
		if (this.m_y.IsZero) {
			return b;
		}
		return Twice().Add(b);
	}

	public override ECPoint ThreeTimes() {
		if (this.IsInfinity || this.m_y.IsZero) {
			return this;
		}
		return Twice().Add(this);
	}

	public override ECPoint Negate() {
		if (this.IsInfinity) {
			return this;
		}
		return new Sm9p256v1Point(m_curve, this.m_x, this.m_y.Negate(), this.m_zs);
	}
}

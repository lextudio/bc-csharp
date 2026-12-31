namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IPreCompCallback = Org.BouncyCastle.Math.EC.Multiplier.IPreCompCallback;
using IPreCompInfo = Org.BouncyCastle.Math.EC.Multiplier.IPreCompInfo;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>base class for points on elliptic curves.</summary>
public abstract partial class ECPoint {
	protected static readonly ECFieldElement[] EmptyZs = new ECFieldElement[0];

	protected static ECFieldElement[] GetInitialZCoords(ECCurve curve) {
		// Cope with null curve, most commonly used by implicitlyCa
		int coord = null == curve ? ECCurve.CoordAffine : curve.CoordinateSystem;
		switch (coord) {
		case ECCurve.CoordAffine:
		case ECCurve.CoordLambdaAffine:
			return EmptyZs;
		default:
			break;
		}
		ECFieldElement one = curve.FromBigInteger(IECConstants.One);
		switch (coord) {
		case ECCurve.CoordHomogeneous:
		case ECCurve.CoordJacobian:
		case ECCurve.CoordLambdaProjective:
			return new ECFieldElement[] { one };
		case ECCurve.CoordJacobianChudnovsky:
			return new ECFieldElement[] { one, one, one };
		case ECCurve.CoordJacobianModified:
			return new ECFieldElement[] { one, curve.A };
		default:
			throw new System.ArgumentException("unknown coordinate system");
		}
	}

	protected ECCurve m_curve;

	protected internal ECFieldElement m_x;

	protected internal ECFieldElement m_y;

	protected internal ECFieldElement[] m_zs;

	// Hashtable is (String -> PreCompInfo)
	protected internal Hashtable<object, object> m_preCompTable = null;

	protected ECPoint(ECCurve curve, ECFieldElement x, ECFieldElement y) : this(curve, x, y, GetInitialZCoords(curve)) {
	}

	protected ECPoint(ECCurve curve, ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) {
		this.m_curve = curve;
		this.m_x = x;
		this.m_y = y;
		this.m_zs = zs;
	}

	protected abstract bool SatisfiesCurveEquation();

	protected virtual bool SatisfiesOrder() {
		if (IECConstants.One.Equals(m_curve.Cofactor)) {
			return true;
		}
		BigInteger n = m_curve.Order;
		// TODO Require order to be available for all curves
		return n == null || ECAlgorithms.ReferenceMultiply(this, n).IsInfinity;
	}

	public ECPoint DetachedPoint {
		get {
			return Normalize().Detach();
		}
	}

	public virtual ECCurve Curve {
		get {
			return m_curve;
		}
	}

	protected abstract ECPoint Detach();

	protected virtual int CurveCoordinateSystem {
		get {
			// Cope with null curve, most commonly used by implicitlyCa
			return null == m_curve ? ECCurve.CoordAffine : m_curve.CoordinateSystem;
		}
	}

	/// <summary>Returns the affine x-coordinate after checking that this point is normalized.</summary>
	/// <returns>The affine x-coordinate of this point</returns>
	/// <remarks>Throws <c>IllegalStateException</c> if the point is not normalized</remarks>
	public virtual ECFieldElement AffineXCoord {
		get {
			CheckNormalized();
			return XCoord;
		}
	}

	/// <summary>Returns the affine y-coordinate after checking that this point is normalized</summary>
	/// <returns>The affine y-coordinate of this point</returns>
	/// <remarks>Throws <c>IllegalStateException</c> if the point is not normalized</remarks>
	public virtual ECFieldElement AffineYCoord {
		get {
			CheckNormalized();
			return YCoord;
		}
	}

	/// <summary>
	/// Returns the x-coordinate.
	///
	/// Caution: depending on the curve's coordinate system, this may not be the same value as in an
	/// affine coordinate system; use normalize() to get a point where the coordinates have their
	/// affine values, or use getAffineXCoord() if you expect the point to already have been
	/// normalized.
	/// </summary>
	/// <returns>the x-coordinate of this point</returns>
	public virtual ECFieldElement XCoord {
		get {
			return m_x;
		}
	}

	/// <summary>
	/// Returns the y-coordinate.
	///
	/// Caution: depending on the curve's coordinate system, this may not be the same value as in an
	/// affine coordinate system; use normalize() to get a point where the coordinates have their
	/// affine values, or use getAffineYCoord() if you expect the point to already have been
	/// normalized.
	/// </summary>
	/// <returns>the y-coordinate of this point</returns>
	public virtual ECFieldElement YCoord {
		get {
			return m_y;
		}
	}

	public virtual ECFieldElement GetZCoord(int index) {
		return (index < 0 || index >= m_zs.Length) ? null : m_zs[index];
	}

	public virtual ECFieldElement[] ZCoords {
		get {
			int zsLen = m_zs.Length;
			if (zsLen == 0) {
				return EmptyZs;
			}
			ECFieldElement[] copy = new ECFieldElement[zsLen];
			JavaSystem.Arraycopy(m_zs, 0, copy, 0, zsLen);
			return copy;
		}
	}

	public ECFieldElement RawXCoord {
		get {
			return m_x;
		}
	}

	public ECFieldElement RawYCoord {
		get {
			return m_y;
		}
	}

	protected ECFieldElement[] RawZCoords {
		get {
			return m_zs;
		}
	}

	protected virtual void CheckNormalized() {
		if (!this.IsNormalized) {
			throw new System.InvalidOperationException("point not in normal form");
		}
	}

	public virtual bool IsNormalized {
		get {
			int coord = this.CurveCoordinateSystem;
			return coord == ECCurve.CoordAffine || coord == ECCurve.CoordLambdaAffine || IsInfinity || m_zs[0].IsOne;
		}
	}

	/// <summary>
	/// Normalization ensures that any projective coordinate is 1, and therefore that the x, y
	/// coordinates reflect those of the equivalent point in an affine coordinate system.
	/// </summary>
	/// <returns>a new ECPoint instance representing the same point, but with normalized coordinates</returns>
	public virtual ECPoint Normalize() {
		if (this.IsInfinity) {
			return this;
		}
		switch (this.CurveCoordinateSystem) {
		case ECCurve.CoordAffine:
		case ECCurve.CoordLambdaAffine:
			{
				return this;
			}
		default:
			{
				ECFieldElement z = GetZCoord(0);
				if (z.IsOne) {
					return this;
				}
				if (null == m_curve) {
					throw new System.InvalidOperationException("Detached points must be in affine coordinates");
				}
				/*
				 * Use blinding to avoid the side-channel leak identified and analyzed in the paper
				 * "Yet another GCD based inversion side-channel affecting ECC implementations" by Nir
				 * Drucker and Shay Gueron.
				 *
				 * To blind the calculation of z^-1, choose a multiplicative (i.e. non-zero) field
				 * element 'b' uniformly at random, then calculate the result instead as (z * b)^-1 * b.
				 * Any side-channel in the implementation of 'inverse' now only leaks information about
				 * the value (z * b), and no longer reveals information about 'z' itself.
				 */
				SecureRandom r = CryptoServicesRegistrar.SecureRandom;
				ECFieldElement b = m_curve.RandomFieldElementMult(r);
				ECFieldElement zInv = z.Multiply(b).Invert().Multiply(b);
				return Normalize(zInv);
			}
		}
	}

	internal virtual ECPoint Normalize(ECFieldElement zInv) {
		switch (this.CurveCoordinateSystem) {
		case ECCurve.CoordHomogeneous:
		case ECCurve.CoordLambdaProjective:
			{
				return CreateScaledPoint(zInv, zInv);
			}
		case ECCurve.CoordJacobian:
		case ECCurve.CoordJacobianChudnovsky:
		case ECCurve.CoordJacobianModified:
			{
				ECFieldElement zInv2 = zInv.Square();
				ECFieldElement zInv3 = zInv2.Multiply(zInv);
				return CreateScaledPoint(zInv2, zInv3);
			}
		default:
			{
				throw new System.InvalidOperationException("not a projective coordinate system");
			}
		}
	}

	protected virtual ECPoint CreateScaledPoint(ECFieldElement sx, ECFieldElement sy) {
		return this.Curve.CreateRawPoint(RawXCoord.Multiply(sx), RawYCoord.Multiply(sy));
	}

	public virtual bool IsInfinity {
		get {
			return m_x == null || m_y == null || (m_zs.Length > 0 && m_zs[0].IsZero);
		}
	}

	public virtual bool IsValid {
		get {
			return ImplIsValid(false, true);
		}
	}

	internal virtual bool IsValidPartial() {
		return ImplIsValid(false, false);
	}

	internal sealed class IPreCompCallback_1 : IPreCompCallback {
		internal IPreCompCallback_1(ECPoint outer_, bool val_decompressed, bool val_checkOrder) {
			this.outer_ = outer_;
			this.val_decompressed = val_decompressed;
			this.val_checkOrder = val_checkOrder;
		}

		public IPreCompInfo Precompute(IPreCompInfo existing) {
			ValidityPrecompInfo info = (existing is ValidityPrecompInfo) ? (ValidityPrecompInfo)existing : null;
			if (info == null) {
				info = new ValidityPrecompInfo();
			}
			if (info.HasFailed()) {
				return info;
			}
			if (!info.HasCurveEquationPassed()) {
				if (!val_decompressed && !outer_.SatisfiesCurveEquation()) {
					info.ReportFailed();
					return info;
				}
				info.ReportCurveEquationPassed();
			}
			if (val_checkOrder && !info.HasOrderPassed()) {
				if (!outer_.SatisfiesOrder()) {
					info.ReportFailed();
					return info;
				}
				info.ReportOrderPassed();
			}
			return info;
		}

		internal readonly bool val_decompressed;

		internal readonly bool val_checkOrder;

		internal readonly ECPoint outer_;
	}

	internal virtual bool ImplIsValid(bool decompressed, bool checkOrder) {
		if (IsInfinity) {
			return true;
		}
		ValidityPrecompInfo validity = (ValidityPrecompInfo)Curve.Precompute(this, ValidityPrecompInfo.PRECOMP_NAME, new IPreCompCallback_1(this, decompressed, checkOrder));
		return !validity.HasFailed();
	}

	public virtual ECPoint ScaleX(ECFieldElement scale) {
		return IsInfinity ? this : Curve.CreateRawPoint(RawXCoord.Multiply(scale), RawYCoord, RawZCoords);
	}

	public virtual ECPoint ScaleXNegateY(ECFieldElement scale) {
		return IsInfinity ? this : Curve.CreateRawPoint(RawXCoord.Multiply(scale), RawYCoord.Negate(), RawZCoords);
	}

	public virtual ECPoint ScaleY(ECFieldElement scale) {
		return IsInfinity ? this : Curve.CreateRawPoint(RawXCoord, RawYCoord.Multiply(scale), RawZCoords);
	}

	public virtual ECPoint ScaleYNegateX(ECFieldElement scale) {
		return IsInfinity ? this : Curve.CreateRawPoint(RawXCoord.Negate(), RawYCoord.Multiply(scale), RawZCoords);
	}

	public virtual bool Equals(ECPoint other) {
		if (null == other) {
			return false;
		}
		ECCurve c1 = this.Curve;
		ECCurve c2 = other.Curve;
		bool n1 = (null == c1);
		bool n2 = (null == c2);
		bool i1 = IsInfinity;
		bool i2 = other.IsInfinity;
		if (i1 || i2) {
			return (i1 && i2) && (n1 || n2 || c1.Equals(c2));
		}
		ECPoint p1 = this;
		ECPoint p2 = other;
		if (n1 && n2) {
			// Points with null curve are in affine form, so already normalized
		}
		else if (n1) {
			p2 = p2.Normalize();
		}
		else if (n2) {
			p1 = p1.Normalize();
		}
		else if (!c1.Equals(c2)) {
			return false;
		}
		else {
			// TODO Consider just requiring already normalized, to avoid silent performance degradation
			ECPoint[] points = new ECPoint[] { this, c1.ImportPoint(p2) };
			// TODO This is a little strong, really only requires coZNormalizeAll to get Zs equal
			c1.NormalizeAll(points);
			p1 = points[0];
			p2 = points[1];
		}
		return p1.XCoord.Equals(p2.XCoord) && p1.YCoord.Equals(p2.YCoord);
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is ECPoint)) {
			return false;
		}
		return Equals((ECPoint)other);
	}

	public override int GetHashCode() {
		ECCurve c = this.Curve;
		int hc = (null == c) ? 0 : ~c.GetHashCode();
		if (!this.IsInfinity) {
			// TODO Consider just requiring already normalized, to avoid silent performance degradation
			ECPoint p = Normalize();
			// hash the values, not the field element representation, as equals() compares across curve implementations
			hc ^= p.XCoord.ToBigInteger().GetHashCode() * 17;
			hc ^= p.YCoord.ToBigInteger().GetHashCode() * 257;
		}
		return hc;
	}

	public override string ToString() {
		if (this.IsInfinity) {
			return "INF";
		}
		StringBuilder sb = new StringBuilder();
		sb.Append('(');
		sb.Append(RawXCoord);
		sb.Append(',');
		sb.Append(RawYCoord);
		for (int i = 0; i < m_zs.Length; ++i) {
			sb.Append(',');
			sb.Append(m_zs[i]);
		}
		sb.Append(')');
		return sb.ToString();
	}

	/// <summary>Get an encoding of the point value, optionally in compressed format.</summary>
	/// <param name="compressed">whether to generate a compressed point encoding.</param>
	/// <returns>the point encoding</returns>
	public virtual byte[] GetEncoded(bool compressed) {
		if (IsInfinity) {
			return new byte[1];
		}
		int encodedLength = GetEncodedLength(compressed);
		byte[] buf = new byte[encodedLength];
		EncodeTo(compressed, buf, 0);
		return buf;
	}

	public virtual int GetEncodedLength(bool compressed) {
		if (IsInfinity) {
			return 1;
		}
		if (compressed) {
			return 1 + XCoord.EncodedLength;
		}
		return 1 + XCoord.EncodedLength + YCoord.EncodedLength;
	}

	public virtual void EncodeTo(bool compressed, byte[] buf, int off) {
		if (IsInfinity) {
			buf[off] = 0x00;
			return;
		}
		ECPoint normed = Normalize();
		ECFieldElement X = normed.XCoord;
		ECFieldElement Y = normed.YCoord;
		if (compressed) {
			buf[off] = (byte)(normed.CompressionYTilde ? 0x03 : 0x02);
			X.EncodeTo(buf, off + 1);
			return;
		}
		buf[off] = 0x04;
		X.EncodeTo(buf, off + 1);
		Y.EncodeTo(buf, off + 1 + X.EncodedLength);
	}

	protected internal abstract bool CompressionYTilde { get; }

	public abstract ECPoint Add(ECPoint b);

	public abstract ECPoint Negate();

	public abstract ECPoint Subtract(ECPoint b);

	public virtual ECPoint TimesPow2(int e) {
		if (e < 0) {
			throw new System.ArgumentException("'e' cannot be negative");
		}
		ECPoint p = this;
		while (--e >= 0) {
			p = p.Twice();
		}
		return p;
	}

	public abstract ECPoint Twice();

	public virtual ECPoint TwicePlus(ECPoint b) {
		return Twice().Add(b);
	}

	public virtual ECPoint ThreeTimes() {
		return TwicePlus(this);
	}

	/// <summary>Multiplies this <c>ECPoint</c> by the given number.</summary>
	/// <param name="k">The multiplicator.</param>
	/// <returns><c>k * this</c>.</returns>
	public virtual ECPoint Multiply(BigInteger k) {
		return this.Curve.Multiplier.Multiply(this, k);
	}
}

public abstract partial class AbstractFpPoint : ECPoint {
	protected AbstractFpPoint(ECCurve curve, ECFieldElement x, ECFieldElement y) : base(curve, x, y) {
	}

	protected AbstractFpPoint(ECCurve curve, ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) : base(curve, x, y, zs) {
	}

	protected internal override bool CompressionYTilde {
		get {
			return this.AffineYCoord.TestBitZero();
		}
	}

	protected override bool SatisfiesCurveEquation() {
		ECFieldElement X = this.m_x;
		ECFieldElement Y = this.m_y;
		ECFieldElement A = m_curve.A;
		ECFieldElement B = m_curve.B;
		ECFieldElement lhs = Y.Square();
		switch (this.CurveCoordinateSystem) {
		case ECCurve.CoordAffine:
			break;
		case ECCurve.CoordHomogeneous:
			{
				ECFieldElement Z = this.m_zs[0];
				if (!Z.IsOne) {
					ECFieldElement Z2 = Z.Square();
					ECFieldElement Z3 = Z.Multiply(Z2);
					lhs = lhs.Multiply(Z);
					A = A.Multiply(Z2);
					B = B.Multiply(Z3);
				}
				break;
			}
		case ECCurve.CoordJacobian:
		case ECCurve.CoordJacobianChudnovsky:
		case ECCurve.CoordJacobianModified:
			{
				ECFieldElement Z = this.m_zs[0];
				if (!Z.IsOne) {
					ECFieldElement Z2 = Z.Square();
					ECFieldElement Z4 = Z2.Square();
					ECFieldElement Z6 = Z2.Multiply(Z4);
					A = A.Multiply(Z4);
					B = B.Multiply(Z6);
				}
				break;
			}
		default:
			throw new System.InvalidOperationException("unsupported coordinate system");
		}
		ECFieldElement rhs = X.Square().Add(A).Multiply(X).Add(B);
		return lhs.Equals(rhs);
	}

	public override ECPoint Subtract(ECPoint b) {
		if (b.IsInfinity) {
			return this;
		}
		// Add -b
		return this.Add(b.Negate());
	}
}

/// <summary>Elliptic curve points over Fp</summary>
public partial class FpPoint : global::Org.BouncyCastle.Math.EC.AbstractFpPoint {
	internal FpPoint(ECCurve curve, ECFieldElement x, ECFieldElement y) : base(curve, x, y) {
	}

	internal FpPoint(ECCurve curve, ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) : base(curve, x, y, zs) {
	}

	protected override ECPoint Detach() {
		return new global::Org.BouncyCastle.Math.EC.FpPoint(null, this.AffineXCoord, this.AffineYCoord);
	}

	public override ECFieldElement GetZCoord(int index) {
		if (index == 1 && ECCurve.CoordJacobianModified == this.CurveCoordinateSystem) {
			return GetJacobianModifiedW();
		}
		return base.GetZCoord(index);
	}

	// B.3 pg 62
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
		ECCurve curve = this.Curve;
		int coord = curve.CoordinateSystem;
		ECFieldElement X1 = this.m_x;
		ECFieldElement Y1 = this.m_y;
		ECFieldElement X2 = b.m_x;
		ECFieldElement Y2 = b.m_y;
		switch (coord) {
		case ECCurve.CoordAffine:
			{
				ECFieldElement dx = X2.Subtract(X1);
				ECFieldElement dy = Y2.Subtract(Y1);
				if (dx.IsZero) {
					if (dy.IsZero) {
						// this == b, i.e. this must be doubled
						return Twice();
					}
					// this == -b, i.e. the result is the point at infinity
					return curve.Infinity;
				}
				ECFieldElement gamma = dy.Divide(dx);
				ECFieldElement X3 = gamma.Square().Subtract(X1).Subtract(X2);
				ECFieldElement Y3 = gamma.Multiply(X1.Subtract(X3)).Subtract(Y1);
				return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, X3, Y3);
			}
		case ECCurve.CoordHomogeneous:
			{
				ECFieldElement Z1 = this.m_zs[0];
				ECFieldElement Z2 = b.m_zs[0];
				bool Z1IsOne = Z1.IsOne;
				bool Z2IsOne = Z2.IsOne;
				ECFieldElement u1 = Z1IsOne ? Y2 : Y2.Multiply(Z1);
				ECFieldElement u2 = Z2IsOne ? Y1 : Y1.Multiply(Z2);
				ECFieldElement u = u1.Subtract(u2);
				ECFieldElement v1 = Z1IsOne ? X2 : X2.Multiply(Z1);
				ECFieldElement v2 = Z2IsOne ? X1 : X1.Multiply(Z2);
				ECFieldElement v = v1.Subtract(v2);
				// Check if b == this or b == -this
				if (v.IsZero) {
					if (u.IsZero) {
						// this == b, i.e. this must be doubled
						return this.Twice();
					}
					// this == -b, i.e. the result is the point at infinity
					return curve.Infinity;
				}
				// TODO Optimize for when w == 1
				ECFieldElement w = Z1IsOne ? Z2 : Z2IsOne ? Z1 : Z1.Multiply(Z2);
				ECFieldElement vSquared = v.Square();
				ECFieldElement vCubed = vSquared.Multiply(v);
				ECFieldElement vSquaredV2 = vSquared.Multiply(v2);
				ECFieldElement A = u.Square().Multiply(w).Subtract(vCubed).Subtract(Two(vSquaredV2));
				ECFieldElement X3 = v.Multiply(A);
				ECFieldElement Y3 = vSquaredV2.Subtract(A).MultiplyMinusProduct(u, u2, vCubed);
				ECFieldElement Z3 = vCubed.Multiply(w);
				return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, X3, Y3, new ECFieldElement[] { Z3 });
			}
		case ECCurve.CoordJacobian:
		case ECCurve.CoordJacobianModified:
			{
				ECFieldElement Z1 = this.m_zs[0];
				ECFieldElement Z2 = b.m_zs[0];
				bool Z1IsOne = Z1.IsOne;
				ECFieldElement X3;
				ECFieldElement Y3;
				ECFieldElement Z3;
				ECFieldElement Z3Squared = null;
				if (!Z1IsOne && Z1.Equals(Z2)) {
					// TODO Make this available as public method coZAdd?
					ECFieldElement dx = X1.Subtract(X2);
					ECFieldElement dy = Y1.Subtract(Y2);
					if (dx.IsZero) {
						if (dy.IsZero) {
							return Twice();
						}
						return curve.Infinity;
					}
					ECFieldElement C = dx.Square();
					ECFieldElement W1 = X1.Multiply(C);
					ECFieldElement W2 = X2.Multiply(C);
					ECFieldElement A1 = W1.Subtract(W2).Multiply(Y1);
					X3 = dy.Square().Subtract(W1).Subtract(W2);
					Y3 = W1.Subtract(X3).Multiply(dy).Subtract(A1);
					Z3 = dx;
					Z3 = Z3.Multiply(Z1);
				}
				else {
					ECFieldElement Z1Squared;
					ECFieldElement U2;
					ECFieldElement S2;
					if (Z1IsOne) {
						Z1Squared = Z1;
						U2 = X2;
						S2 = Y2;
					}
					else {
						Z1Squared = Z1.Square();
						U2 = Z1Squared.Multiply(X2);
						ECFieldElement Z1Cubed = Z1Squared.Multiply(Z1);
						S2 = Z1Cubed.Multiply(Y2);
					}
					bool Z2IsOne = Z2.IsOne;
					ECFieldElement Z2Squared;
					ECFieldElement U1;
					ECFieldElement S1;
					if (Z2IsOne) {
						Z2Squared = Z2;
						U1 = X1;
						S1 = Y1;
					}
					else {
						Z2Squared = Z2.Square();
						U1 = Z2Squared.Multiply(X1);
						ECFieldElement Z2Cubed = Z2Squared.Multiply(Z2);
						S1 = Z2Cubed.Multiply(Y1);
					}
					ECFieldElement H = U1.Subtract(U2);
					ECFieldElement R = S1.Subtract(S2);
					// Check if b == this or b == -this
					if (H.IsZero) {
						if (R.IsZero) {
							// this == b, i.e. this must be doubled
							return this.Twice();
						}
						// this == -b, i.e. the result is the point at infinity
						return curve.Infinity;
					}
					ECFieldElement HSquared = H.Square();
					ECFieldElement G = HSquared.Multiply(H);
					ECFieldElement V = HSquared.Multiply(U1);
					X3 = R.Square().Add(G).Subtract(Two(V));
					Y3 = V.Subtract(X3).MultiplyMinusProduct(R, G, S1);
					Z3 = H;
					if (!Z1IsOne) {
						Z3 = Z3.Multiply(Z1);
					}
					if (!Z2IsOne) {
						Z3 = Z3.Multiply(Z2);
					}
					// Alternative calculation of Z3 using fast square
					//                X3 = four(X3);
					//                Y3 = eight(Y3);
					//                Z3 = doubleProductFromSquares(Z1, Z2, Z1Squared, Z2Squared).multiply(H);
					if (Z3 == H) {
						Z3Squared = HSquared;
					}
				}
				ECFieldElement[] zs;
				if (coord == ECCurve.CoordJacobianModified) {
					// TODO If the result will only be used in a subsequent addition, we don't need W3
					ECFieldElement W3 = CalculateJacobianModifiedW(Z3, Z3Squared);
					zs = new ECFieldElement[] { Z3, W3 };
				}
				else {
					zs = new ECFieldElement[] { Z3 };
				}
				return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, X3, Y3, zs);
			}
		default:
			{
				throw new System.InvalidOperationException("unsupported coordinate system");
			}
		}
	}

	// B.3 pg 62
	public override ECPoint Twice() {
		if (this.IsInfinity) {
			return this;
		}
		ECCurve curve = this.Curve;
		ECFieldElement Y1 = this.m_y;
		if (Y1.IsZero) {
			return curve.Infinity;
		}
		int coord = curve.CoordinateSystem;
		ECFieldElement X1 = this.m_x;
		switch (coord) {
		case ECCurve.CoordAffine:
			{
				ECFieldElement X1Squared = X1.Square();
				ECFieldElement gamma = Three(X1Squared).Add(this.Curve.A).Divide(Two(Y1));
				ECFieldElement X3 = gamma.Square().Subtract(Two(X1));
				ECFieldElement Y3 = gamma.Multiply(X1.Subtract(X3)).Subtract(Y1);
				return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, X3, Y3);
			}
		case ECCurve.CoordHomogeneous:
			{
				ECFieldElement Z1 = this.m_zs[0];
				bool Z1IsOne = Z1.IsOne;
				// TODO Optimize for small negative a4 and -3
				ECFieldElement w = curve.A;
				if (!w.IsZero && !Z1IsOne) {
					w = w.Multiply(Z1.Square());
				}
				w = w.Add(Three(X1.Square()));
				ECFieldElement s = Z1IsOne ? Y1 : Y1.Multiply(Z1);
				ECFieldElement t = Z1IsOne ? Y1.Square() : s.Multiply(Y1);
				ECFieldElement B = X1.Multiply(t);
				ECFieldElement _4B = Four(B);
				ECFieldElement h = w.Square().Subtract(Two(_4B));
				ECFieldElement _2s = Two(s);
				ECFieldElement X3 = h.Multiply(_2s);
				ECFieldElement _2t = Two(t);
				ECFieldElement Y3 = _4B.Subtract(h).Multiply(w).Subtract(Two(_2t.Square()));
				ECFieldElement _4sSquared = Z1IsOne ? Two(_2t) : _2s.Square();
				ECFieldElement Z3 = Two(_4sSquared).Multiply(s);
				return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, X3, Y3, new ECFieldElement[] { Z3 });
			}
		case ECCurve.CoordJacobian:
			{
				ECFieldElement Z1 = this.m_zs[0];
				bool Z1IsOne = Z1.IsOne;
				ECFieldElement Y1Squared = Y1.Square();
				ECFieldElement T = Y1Squared.Square();
				ECFieldElement a4 = curve.A;
				ECFieldElement a4Neg = a4.Negate();
				ECFieldElement M;
				ECFieldElement S;
				if (a4Neg.ToBigInteger().Equals(BigInteger.ValueOf(3))) {
					ECFieldElement Z1Squared = Z1IsOne ? Z1 : Z1.Square();
					M = Three(X1.Add(Z1Squared).Multiply(X1.Subtract(Z1Squared)));
					S = Four(Y1Squared.Multiply(X1));
				}
				else {
					ECFieldElement X1Squared = X1.Square();
					M = Three(X1Squared);
					if (Z1IsOne) {
						M = M.Add(a4);
					}
					else if (!a4.IsZero) {
						ECFieldElement Z1Squared = Z1.Square();
						ECFieldElement Z1Pow4 = Z1Squared.Square();
						if (a4Neg.BitLength < a4.BitLength) {
							M = M.Subtract(Z1Pow4.Multiply(a4Neg));
						}
						else {
							M = M.Add(Z1Pow4.Multiply(a4));
						}
					}
					//                  S = two(doubleProductFromSquares(X1, Y1Squared, X1Squared, T));
					S = Four(X1.Multiply(Y1Squared));
				}
				ECFieldElement X3 = M.Square().Subtract(Two(S));
				ECFieldElement Y3 = S.Subtract(X3).Multiply(M).Subtract(Eight(T));
				ECFieldElement Z3 = Two(Y1);
				if (!Z1IsOne) {
					Z3 = Z3.Multiply(Z1);
				}
				// Alternative calculation of Z3 using fast square
				//                ECFieldElement Z3 = doubleProductFromSquares(Y1, Z1, Y1Squared, Z1Squared);
				return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, X3, Y3, new ECFieldElement[] { Z3 });
			}
		case ECCurve.CoordJacobianModified:
			{
				return TwiceJacobianModified(true);
			}
		default:
			{
				throw new System.InvalidOperationException("unsupported coordinate system");
			}
		}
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
		ECFieldElement Y1 = this.m_y;
		if (Y1.IsZero) {
			return b;
		}
		ECCurve curve = this.Curve;
		int coord = curve.CoordinateSystem;
		switch (coord) {
		case ECCurve.CoordAffine:
			{
				ECFieldElement X1 = this.m_x;
				ECFieldElement X2 = b.m_x;
				ECFieldElement Y2 = b.m_y;
				ECFieldElement dx = X2.Subtract(X1);
				ECFieldElement dy = Y2.Subtract(Y1);
				if (dx.IsZero) {
					if (dy.IsZero) {
						// this == b i.e. the result is 3P
						return ThreeTimes();
					}
					// this == -b, i.e. the result is P
					return this;
				}
				/*
				 * Optimized calculation of 2P + Q, as described in "Trading Inversions for
				 * Multiplications in Elliptic Curve Cryptography", by Ciet, Joye, Lauter, Montgomery.
				 */
				ECFieldElement X = dx.Square();
				ECFieldElement Y = dy.Square();
				ECFieldElement d = X.Multiply(Two(X1).Add(X2)).Subtract(Y);
				if (d.IsZero) {
					return curve.Infinity;
				}
				ECFieldElement D = d.Multiply(dx);
				ECFieldElement I = D.Invert();
				ECFieldElement L1 = d.Multiply(I).Multiply(dy);
				ECFieldElement L2 = Two(Y1).Multiply(X).Multiply(dx).Multiply(I).Subtract(L1);
				ECFieldElement X4 = (L2.Subtract(L1)).Multiply(L1.Add(L2)).Add(X2);
				ECFieldElement Y4 = (X1.Subtract(X4)).Multiply(L2).Subtract(Y1);
				return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, X4, Y4);
			}
		case ECCurve.CoordJacobianModified:
			{
				return TwiceJacobianModified(false).Add(b);
			}
		default:
			{
				return Twice().Add(b);
			}
		}
	}

	public override ECPoint ThreeTimes() {
		if (this.IsInfinity) {
			return this;
		}
		ECFieldElement Y1 = this.m_y;
		if (Y1.IsZero) {
			return this;
		}
		ECCurve curve = this.Curve;
		int coord = curve.CoordinateSystem;
		switch (coord) {
		case ECCurve.CoordAffine:
			{
				ECFieldElement X1 = this.m_x;
				ECFieldElement _2Y1 = Two(Y1);
				ECFieldElement X = _2Y1.Square();
				ECFieldElement Z = Three(X1.Square()).Add(this.Curve.A);
				ECFieldElement Y = Z.Square();
				ECFieldElement d = Three(X1).Multiply(X).Subtract(Y);
				if (d.IsZero) {
					return this.Curve.Infinity;
				}
				ECFieldElement D = d.Multiply(_2Y1);
				ECFieldElement I = D.Invert();
				ECFieldElement L1 = d.Multiply(I).Multiply(Z);
				ECFieldElement L2 = X.Square().Multiply(I).Subtract(L1);
				ECFieldElement X4 = (L2.Subtract(L1)).Multiply(L1.Add(L2)).Add(X1);
				ECFieldElement Y4 = (X1.Subtract(X4)).Multiply(L2).Subtract(Y1);
				return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, X4, Y4);
			}
		case ECCurve.CoordJacobianModified:
			{
				return TwiceJacobianModified(false).Add(this);
			}
		default:
			{
				// NOTE: Be careful about recursions between twicePlus and threeTimes
				return Twice().Add(this);
			}
		}
	}

	public override ECPoint TimesPow2(int e) {
		if (e < 0) {
			throw new System.ArgumentException("'e' cannot be negative");
		}
		if (e == 0 || this.IsInfinity) {
			return this;
		}
		if (e == 1) {
			return Twice();
		}
		ECCurve curve = this.Curve;
		ECFieldElement Y1 = this.m_y;
		if (Y1.IsZero) {
			return curve.Infinity;
		}
		int coord = curve.CoordinateSystem;
		ECFieldElement W1 = curve.A;
		ECFieldElement X1 = this.m_x;
		ECFieldElement Z1 = this.m_zs.Length < 1 ? curve.FromBigInteger(IECConstants.One) : this.m_zs[0];
		if (!Z1.IsOne) {
			switch (coord) {
			case ECCurve.CoordAffine:
				break;
			case ECCurve.CoordHomogeneous:
				ECFieldElement Z1Sq = Z1.Square();
				X1 = X1.Multiply(Z1);
				Y1 = Y1.Multiply(Z1Sq);
				W1 = CalculateJacobianModifiedW(Z1, Z1Sq);
				break;
			case ECCurve.CoordJacobian:
				W1 = CalculateJacobianModifiedW(Z1, null);
				break;
			case ECCurve.CoordJacobianModified:
				W1 = GetJacobianModifiedW();
				break;
			default:
				throw new System.InvalidOperationException("unsupported coordinate system");
			}
		}
		for (int i = 0; i < e; ++i) {
			if (Y1.IsZero) {
				return curve.Infinity;
			}
			ECFieldElement X1Squared = X1.Square();
			ECFieldElement M = Three(X1Squared);
			ECFieldElement _2Y1 = Two(Y1);
			ECFieldElement _2Y1Squared = _2Y1.Multiply(Y1);
			ECFieldElement S = Two(X1.Multiply(_2Y1Squared));
			ECFieldElement _4T = _2Y1Squared.Square();
			ECFieldElement _8T = Two(_4T);
			if (!W1.IsZero) {
				M = M.Add(W1);
				W1 = Two(_8T.Multiply(W1));
			}
			X1 = M.Square().Subtract(Two(S));
			Y1 = M.Multiply(S.Subtract(X1)).Subtract(_8T);
			Z1 = Z1.IsOne ? _2Y1 : _2Y1.Multiply(Z1);
		}
		switch (coord) {
		case ECCurve.CoordAffine:
			ECFieldElement zInv = Z1.Invert();
			ECFieldElement zInv2 = zInv.Square();
			ECFieldElement zInv3 = zInv2.Multiply(zInv);
			return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, X1.Multiply(zInv2), Y1.Multiply(zInv3));
		case ECCurve.CoordHomogeneous:
			X1 = X1.Multiply(Z1);
			Z1 = Z1.Multiply(Z1.Square());
			return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, X1, Y1, new ECFieldElement[] { Z1 });
		case ECCurve.CoordJacobian:
			return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, X1, Y1, new ECFieldElement[] { Z1 });
		case ECCurve.CoordJacobianModified:
			return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, X1, Y1, new ECFieldElement[] { Z1, W1 });
		default:
			throw new System.InvalidOperationException("unsupported coordinate system");
		}
	}

	protected virtual ECFieldElement Two(ECFieldElement x) {
		return x.Add(x);
	}

	protected virtual ECFieldElement Three(ECFieldElement x) {
		return Two(x).Add(x);
	}

	protected virtual ECFieldElement Four(ECFieldElement x) {
		return Two(Two(x));
	}

	protected virtual ECFieldElement Eight(ECFieldElement x) {
		return Four(Two(x));
	}

	protected virtual ECFieldElement DoubleProductFromSquares(ECFieldElement a, ECFieldElement b, ECFieldElement aSquared, ECFieldElement bSquared) {
		/*
		 * NOTE: If squaring in the field is faster than multiplication, then this is a quicker
		 * way to calculate 2.A.B, if A^2 and B^2 are already known.
		 */
		return a.Add(b).Square().Subtract(aSquared).Subtract(bSquared);
	}

	public override ECPoint Negate() {
		if (this.IsInfinity) {
			return this;
		}
		ECCurve curve = this.Curve;
		int coord = curve.CoordinateSystem;
		if (ECCurve.CoordAffine != coord) {
			return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, this.m_x, this.m_y.Negate(), this.m_zs);
		}
		return new global::Org.BouncyCastle.Math.EC.FpPoint(curve, this.m_x, this.m_y.Negate());
	}

	protected virtual ECFieldElement CalculateJacobianModifiedW(ECFieldElement Z, ECFieldElement ZSquared) {
		ECFieldElement a4 = this.Curve.A;
		if (a4.IsZero || Z.IsOne) {
			return a4;
		}
		if (ZSquared == null) {
			ZSquared = Z.Square();
		}
		ECFieldElement W = ZSquared.Square();
		ECFieldElement a4Neg = a4.Negate();
		if (a4Neg.BitLength < a4.BitLength) {
			W = W.Multiply(a4Neg).Negate();
		}
		else {
			W = W.Multiply(a4);
		}
		return W;
	}

	protected virtual ECFieldElement GetJacobianModifiedW() {
		ECFieldElement W = this.m_zs[1];
		if (W == null) {
			// NOTE: Rarely, twicePlus will result in the need for a lazy W1 calculation here
			this.m_zs[1] = W = CalculateJacobianModifiedW(this.m_zs[0], null);
		}
		return W;
	}

	protected virtual global::Org.BouncyCastle.Math.EC.FpPoint TwiceJacobianModified(bool calculateW) {
		ECFieldElement X1 = this.m_x;
		ECFieldElement Y1 = this.m_y;
		ECFieldElement Z1 = this.m_zs[0];
		ECFieldElement W1 = GetJacobianModifiedW();
		ECFieldElement X1Squared = X1.Square();
		ECFieldElement M = Three(X1Squared).Add(W1);
		ECFieldElement _2Y1 = Two(Y1);
		ECFieldElement _2Y1Squared = _2Y1.Multiply(Y1);
		ECFieldElement S = Two(X1.Multiply(_2Y1Squared));
		ECFieldElement X3 = M.Square().Subtract(Two(S));
		ECFieldElement _4T = _2Y1Squared.Square();
		ECFieldElement _8T = Two(_4T);
		ECFieldElement Y3 = M.Multiply(S.Subtract(X3)).Subtract(_8T);
		ECFieldElement W3 = calculateW ? Two(_8T.Multiply(W1)) : null;
		ECFieldElement Z3 = Z1.IsOne ? _2Y1 : _2Y1.Multiply(Z1);
		return new global::Org.BouncyCastle.Math.EC.FpPoint(this.Curve, X3, Y3, new ECFieldElement[] { Z3, W3 });
	}
}

public abstract partial class AbstractF2mPoint : ECPoint {
	protected AbstractF2mPoint(ECCurve curve, ECFieldElement x, ECFieldElement y) : base(curve, x, y) {
	}

	protected AbstractF2mPoint(ECCurve curve, ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) : base(curve, x, y, zs) {
	}

	protected override bool SatisfiesCurveEquation() {
		ECCurve curve = this.Curve;
		ECFieldElement X = this.m_x;
		ECFieldElement A = curve.A;
		ECFieldElement B = curve.B;
		int coord = curve.CoordinateSystem;
		if (coord == ECCurve.CoordLambdaProjective) {
			ECFieldElement Z = this.m_zs[0];
			bool ZIsOne = Z.IsOne;
			if (X.IsZero) {
				// NOTE: For x == 0, we expect the affine-y instead of the lambda-y
				ECFieldElement Y = this.m_y;
				ECFieldElement lhs = Y.Square();
				ECFieldElement rhs = B;
				if (!ZIsOne) {
					rhs = rhs.Multiply(Z.Square());
				}
				return lhs.Equals(rhs);
			}
			ECFieldElement L = this.m_y;
			ECFieldElement X2 = X.Square();
			ECFieldElement lhs_1;
			ECFieldElement rhs_1;
			if (ZIsOne) {
				lhs_1 = L.Square().Add(L).Add(A);
				rhs_1 = X2.Square().Add(B);
			}
			else {
				ECFieldElement Z2 = Z.Square();
				ECFieldElement Z4 = Z2.Square();
				lhs_1 = L.Add(Z).MultiplyPlusProduct(L, A, Z2);
				// TODO If sqrt(b) is precomputed this can be simplified to a single square
				rhs_1 = X2.SquarePlusProduct(B, Z4);
			}
			lhs_1 = lhs_1.Multiply(X2);
			return lhs_1.Equals(rhs_1);
		}
		ECFieldElement Y_1 = this.m_y;
		ECFieldElement lhs_2 = Y_1.Add(X).Multiply(Y_1);
		switch (coord) {
		case ECCurve.CoordAffine:
			break;
		case ECCurve.CoordHomogeneous:
			{
				ECFieldElement Z = this.m_zs[0];
				if (!Z.IsOne) {
					ECFieldElement Z2 = Z.Square();
					ECFieldElement Z3 = Z.Multiply(Z2);
					lhs_2 = lhs_2.Multiply(Z);
					A = A.Multiply(Z);
					B = B.Multiply(Z3);
				}
				break;
			}
		default:
			throw new System.InvalidOperationException("unsupported coordinate system");
		}
		ECFieldElement rhs_2 = X.Add(A).Multiply(X.Square()).Add(B);
		return lhs_2.Equals(rhs_2);
	}

	protected override bool SatisfiesOrder() {
		BigInteger cofactor = m_curve.Cofactor;
		if (IECConstants.Two.Equals(cofactor)) {
			/*
			 * Check that 0 == Tr(X + A); then there exists a solution to L^2 + L = X + A, and
			 * so a halving is possible, so this point is the double of another.
			 *
			 * Note: Tr(A) == 1 for cofactor 2 curves.
			 */
			ECPoint N = this.Normalize();
			ECFieldElement X = N.AffineXCoord;
			return 0 != ((AbstractF2mFieldElement)X).Trace();
		}
		if (IECConstants.Four.Equals(cofactor)) {
			/*
			 * Solve L^2 + L = X + A to find the half of this point, if it exists (fail if not).
			 *
			 * Note: Tr(A) == 0 for cofactor 4 curves.
			 */
			ECPoint N = this.Normalize();
			ECFieldElement X = N.AffineXCoord;
			ECFieldElement L = ((AbstractF2mCurve)m_curve).SolveQuadraticEquation(X.Add(m_curve.A));
			if (null == L) {
				return false;
			}
			/*
			 * A solution exists, therefore 0 == Tr(X + A) == Tr(X).
			 */
			ECFieldElement Y = N.AffineYCoord;
			ECFieldElement T = X.Multiply(L).Add(Y);
			/*
			 * Either T or (T + X) is the square of a half-point's x coordinate (hx). In either
			 * case, the half-point can be halved again when 0 == Tr(hx + A).
			 *
			 * Note: Tr(hx + A) == Tr(hx) == Tr(hx^2) == Tr(T) == Tr(T + X)
			 *
			 * Check that 0 == Tr(T); then there exists a solution to L^2 + L = hx + A, and so a
			 * second halving is possible and this point is four times some other.
			 */
			return 0 == ((AbstractF2mFieldElement)T).Trace();
		}
		return base.SatisfiesOrder();
	}

	public override ECPoint ScaleX(ECFieldElement scale) {
		if (this.IsInfinity) {
			return this;
		}
		int coord = this.CurveCoordinateSystem;
		switch (coord) {
		case ECCurve.CoordLambdaAffine:
			{
				// Y is actually Lambda (X + Y/X) here
				ECFieldElement X = this.RawXCoord;
				ECFieldElement L = this.RawYCoord;
				// earlier JDK
				ECFieldElement X2 = X.Multiply(scale);
				ECFieldElement L2 = L.Add(X).Divide(scale).Add(X2);
				return this.Curve.CreateRawPoint(X, L2, this.RawZCoords);
				// earlier JDK
			}
		case ECCurve.CoordLambdaProjective:
			{
				// Y is actually Lambda (X + Y/X) here
				ECFieldElement X = this.RawXCoord;
				ECFieldElement L = this.RawYCoord;
				ECFieldElement Z = this.RawZCoords[0];
				// earlier JDK
				// We scale the Z coordinate also, to avoid an inversion
				ECFieldElement X2 = X.Multiply(scale.Square());
				ECFieldElement L2 = L.Add(X).Add(X2);
				ECFieldElement Z2 = Z.Multiply(scale);
				return this.Curve.CreateRawPoint(X2, L2, new ECFieldElement[] { Z2 });
				// earlier JDK
			}
		default:
			{
				return base.ScaleX(scale);
			}
		}
	}

	public override ECPoint ScaleXNegateY(ECFieldElement scale) {
		return ScaleX(scale);
	}

	public override ECPoint ScaleY(ECFieldElement scale) {
		if (this.IsInfinity) {
			return this;
		}
		int coord = this.CurveCoordinateSystem;
		switch (coord) {
		case ECCurve.CoordLambdaAffine:
		case ECCurve.CoordLambdaProjective:
			{
				ECFieldElement X = this.RawXCoord;
				ECFieldElement L = this.RawYCoord;
				// earlier JDK
				// Y is actually Lambda (X + Y/X) here
				ECFieldElement L2 = L.Add(X).Multiply(scale).Add(X);
				return this.Curve.CreateRawPoint(X, L2, this.RawZCoords);
				// earlier JDK
			}
		default:
			{
				return base.ScaleY(scale);
			}
		}
	}

	public override ECPoint ScaleYNegateX(ECFieldElement scale) {
		return ScaleY(scale);
	}

	public override ECPoint Subtract(ECPoint b) {
		if (b.IsInfinity) {
			return this;
		}
		// Add -b
		return this.Add(b.Negate());
	}

	public virtual global::Org.BouncyCastle.Math.EC.AbstractF2mPoint Tau() {
		if (this.IsInfinity) {
			return this;
		}
		ECCurve curve = this.Curve;
		int coord = curve.CoordinateSystem;
		ECFieldElement X1 = this.m_x;
		switch (coord) {
		case ECCurve.CoordAffine:
		case ECCurve.CoordLambdaAffine:
			{
				ECFieldElement Y1 = this.m_y;
				return (global::Org.BouncyCastle.Math.EC.AbstractF2mPoint)curve.CreateRawPoint(X1.Square(), Y1.Square());
			}
		case ECCurve.CoordHomogeneous:
		case ECCurve.CoordLambdaProjective:
			{
				ECFieldElement Y1 = this.m_y;
				ECFieldElement Z1 = this.m_zs[0];
				return (global::Org.BouncyCastle.Math.EC.AbstractF2mPoint)curve.CreateRawPoint(X1.Square(), Y1.Square(), new ECFieldElement[] { Z1.Square() });
			}
		default:
			{
				throw new System.InvalidOperationException("unsupported coordinate system");
			}
		}
	}

	public virtual global::Org.BouncyCastle.Math.EC.AbstractF2mPoint TauPow(int pow) {
		if (this.IsInfinity) {
			return this;
		}
		ECCurve curve = this.Curve;
		int coord = curve.CoordinateSystem;
		ECFieldElement X1 = this.m_x;
		switch (coord) {
		case ECCurve.CoordAffine:
		case ECCurve.CoordLambdaAffine:
			{
				ECFieldElement Y1 = this.m_y;
				return (global::Org.BouncyCastle.Math.EC.AbstractF2mPoint)curve.CreateRawPoint(X1.SquarePow(pow), Y1.SquarePow(pow));
			}
		case ECCurve.CoordHomogeneous:
		case ECCurve.CoordLambdaProjective:
			{
				ECFieldElement Y1 = this.m_y;
				ECFieldElement Z1 = this.m_zs[0];
				return (global::Org.BouncyCastle.Math.EC.AbstractF2mPoint)curve.CreateRawPoint(X1.SquarePow(pow), Y1.SquarePow(pow), new ECFieldElement[] { Z1.SquarePow(pow) });
			}
		default:
			{
				throw new System.InvalidOperationException("unsupported coordinate system");
			}
		}
	}
}

/// <summary>Elliptic curve points over F2m</summary>
public partial class F2mPoint : global::Org.BouncyCastle.Math.EC.AbstractF2mPoint {
	internal F2mPoint(ECCurve curve, ECFieldElement x, ECFieldElement y) : base(curve, x, y) {
		//            checkCurveEquation();
	}

	internal F2mPoint(ECCurve curve, ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) : base(curve, x, y, zs) {
		//            checkCurveEquation();
	}

	protected override ECPoint Detach() {
		return new global::Org.BouncyCastle.Math.EC.F2mPoint(null, this.AffineXCoord, this.AffineYCoord);
		// earlier JDK
	}

	public override ECFieldElement YCoord {
		get {
			int coord = this.CurveCoordinateSystem;
			switch (coord) {
			case ECCurve.CoordLambdaAffine:
			case ECCurve.CoordLambdaProjective:
				{
					ECFieldElement X = m_x;
					ECFieldElement L = m_y;
					if (this.IsInfinity || X.IsZero) {
						return L;
					}
					// Y is actually Lambda (X + Y/X) here; convert to affine value on the fly
					ECFieldElement Y = L.Add(X).Multiply(X);
					if (ECCurve.CoordLambdaProjective == coord) {
						ECFieldElement Z = m_zs[0];
						if (!Z.IsOne) {
							Y = Y.Divide(Z);
						}
					}
					return Y;
				}
			default:
				{
					return m_y;
				}
			}
		}
	}

	protected internal override bool CompressionYTilde {
		get {
			ECFieldElement X = this.RawXCoord;
			if (X.IsZero) {
				return false;
			}
			ECFieldElement Y = this.RawYCoord;
			switch (this.CurveCoordinateSystem) {
			case ECCurve.CoordLambdaAffine:
			case ECCurve.CoordLambdaProjective:
				{
					// Y is actually Lambda (X + Y/X) here
					return Y.TestBitZero() != X.TestBitZero();
				}
			default:
				{
					return Y.Divide(X).TestBitZero();
				}
			}
		}
	}

	public override ECPoint Add(ECPoint b) {
		if (this.IsInfinity) {
			return b;
		}
		if (b.IsInfinity) {
			return this;
		}
		ECCurve curve = this.Curve;
		int coord = curve.CoordinateSystem;
		ECFieldElement X1 = this.m_x;
		ECFieldElement X2 = b.m_x;
		switch (coord) {
		case ECCurve.CoordAffine:
			{
				ECFieldElement Y1 = this.m_y;
				ECFieldElement Y2 = b.m_y;
				ECFieldElement dx = X1.Add(X2);
				ECFieldElement dy = Y1.Add(Y2);
				if (dx.IsZero) {
					if (dy.IsZero) {
						return Twice();
					}
					return curve.Infinity;
				}
				ECFieldElement L = dy.Divide(dx);
				ECFieldElement X3 = L.Square().Add(L).Add(dx).Add(curve.A);
				ECFieldElement Y3 = L.Multiply(X1.Add(X3)).Add(X3).Add(Y1);
				return new global::Org.BouncyCastle.Math.EC.F2mPoint(curve, X3, Y3);
			}
		case ECCurve.CoordHomogeneous:
			{
				ECFieldElement Y1 = this.m_y;
				ECFieldElement Z1 = this.m_zs[0];
				ECFieldElement Y2 = b.m_y;
				ECFieldElement Z2 = b.m_zs[0];
				bool Z2IsOne = Z2.IsOne;
				ECFieldElement U1 = Z1.Multiply(Y2);
				ECFieldElement U2 = Z2IsOne ? Y1 : Y1.Multiply(Z2);
				ECFieldElement U = U1.Add(U2);
				ECFieldElement V1 = Z1.Multiply(X2);
				ECFieldElement V2 = Z2IsOne ? X1 : X1.Multiply(Z2);
				ECFieldElement V = V1.Add(V2);
				if (V.IsZero) {
					if (U.IsZero) {
						return Twice();
					}
					return curve.Infinity;
				}
				ECFieldElement VSq = V.Square();
				ECFieldElement VCu = VSq.Multiply(V);
				ECFieldElement W = Z2IsOne ? Z1 : Z1.Multiply(Z2);
				ECFieldElement uv = U.Add(V);
				ECFieldElement A = uv.MultiplyPlusProduct(U, VSq, curve.A).Multiply(W).Add(VCu);
				ECFieldElement X3 = V.Multiply(A);
				ECFieldElement VSqZ2 = Z2IsOne ? VSq : VSq.Multiply(Z2);
				ECFieldElement Y3 = U.MultiplyPlusProduct(X1, V, Y1).MultiplyPlusProduct(VSqZ2, uv, A);
				ECFieldElement Z3 = VCu.Multiply(W);
				return new global::Org.BouncyCastle.Math.EC.F2mPoint(curve, X3, Y3, new ECFieldElement[] { Z3 });
			}
		case ECCurve.CoordLambdaProjective:
			{
				if (X1.IsZero) {
					if (X2.IsZero) {
						return curve.Infinity;
					}
					return b.Add(this);
				}
				ECFieldElement L1 = this.m_y;
				ECFieldElement Z1 = this.m_zs[0];
				ECFieldElement L2 = b.m_y;
				ECFieldElement Z2 = b.m_zs[0];
				bool Z1IsOne = Z1.IsOne;
				ECFieldElement U2 = X2;
				ECFieldElement S2 = L2;
				if (!Z1IsOne) {
					U2 = U2.Multiply(Z1);
					S2 = S2.Multiply(Z1);
				}
				bool Z2IsOne = Z2.IsOne;
				ECFieldElement U1 = X1;
				ECFieldElement S1 = L1;
				if (!Z2IsOne) {
					U1 = U1.Multiply(Z2);
					S1 = S1.Multiply(Z2);
				}
				ECFieldElement A = S1.Add(S2);
				ECFieldElement B = U1.Add(U2);
				if (B.IsZero) {
					if (A.IsZero) {
						return Twice();
					}
					return curve.Infinity;
				}
				ECFieldElement X3;
				ECFieldElement L3;
				ECFieldElement Z3;
				if (X2.IsZero) {
					// TODO This can probably be optimized quite a bit
					ECPoint p = this.Normalize();
					X1 = p.XCoord;
					ECFieldElement Y1 = p.YCoord;
					ECFieldElement Y2 = L2;
					ECFieldElement L = Y1.Add(Y2).Divide(X1);
					X3 = L.Square().Add(L).Add(X1).Add(curve.A);
					if (X3.IsZero) {
						return new global::Org.BouncyCastle.Math.EC.F2mPoint(curve, X3, curve.B.Sqrt());
					}
					ECFieldElement Y3 = L.Multiply(X1.Add(X3)).Add(X3).Add(Y1);
					L3 = Y3.Divide(X3).Add(X3);
					Z3 = curve.FromBigInteger(IECConstants.One);
				}
				else {
					B = B.Square();
					ECFieldElement AU1 = A.Multiply(U1);
					ECFieldElement AU2 = A.Multiply(U2);
					X3 = AU1.Multiply(AU2);
					if (X3.IsZero) {
						return new global::Org.BouncyCastle.Math.EC.F2mPoint(curve, X3, curve.B.Sqrt());
					}
					ECFieldElement ABZ2 = A.Multiply(B);
					if (!Z2IsOne) {
						ABZ2 = ABZ2.Multiply(Z2);
					}
					L3 = AU2.Add(B).SquarePlusProduct(ABZ2, L1.Add(Z1));
					Z3 = ABZ2;
					if (!Z1IsOne) {
						Z3 = Z3.Multiply(Z1);
					}
				}
				return new global::Org.BouncyCastle.Math.EC.F2mPoint(curve, X3, L3, new ECFieldElement[] { Z3 });
			}
		default:
			{
				throw new System.InvalidOperationException("unsupported coordinate system");
			}
		}
	}

	public override ECPoint Twice() {
		if (this.IsInfinity) {
			return this;
		}
		ECCurve curve = this.Curve;
		ECFieldElement X1 = this.m_x;
		if (X1.IsZero) {
			// A point with X == 0 is its own additive inverse
			return curve.Infinity;
		}
		int coord = curve.CoordinateSystem;
		switch (coord) {
		case ECCurve.CoordAffine:
			{
				ECFieldElement Y1 = this.m_y;
				ECFieldElement L1 = Y1.Divide(X1).Add(X1);
				ECFieldElement X3 = L1.Square().Add(L1).Add(curve.A);
				ECFieldElement Y3 = X1.SquarePlusProduct(X3, L1.AddOne());
				return new global::Org.BouncyCastle.Math.EC.F2mPoint(curve, X3, Y3);
			}
		case ECCurve.CoordHomogeneous:
			{
				ECFieldElement Y1 = this.m_y;
				ECFieldElement Z1 = this.m_zs[0];
				bool Z1IsOne = Z1.IsOne;
				ECFieldElement X1Z1 = Z1IsOne ? X1 : X1.Multiply(Z1);
				ECFieldElement Y1Z1 = Z1IsOne ? Y1 : Y1.Multiply(Z1);
				ECFieldElement X1Sq = X1.Square();
				ECFieldElement S = X1Sq.Add(Y1Z1);
				ECFieldElement V = X1Z1;
				ECFieldElement vSquared = V.Square();
				ECFieldElement sv = S.Add(V);
				ECFieldElement h = sv.MultiplyPlusProduct(S, vSquared, curve.A);
				ECFieldElement X3 = V.Multiply(h);
				ECFieldElement Y3 = X1Sq.Square().MultiplyPlusProduct(V, h, sv);
				ECFieldElement Z3 = V.Multiply(vSquared);
				return new global::Org.BouncyCastle.Math.EC.F2mPoint(curve, X3, Y3, new ECFieldElement[] { Z3 });
			}
		case ECCurve.CoordLambdaProjective:
			{
				ECFieldElement L1 = this.m_y;
				ECFieldElement Z1 = this.m_zs[0];
				bool Z1IsOne = Z1.IsOne;
				ECFieldElement L1Z1 = Z1IsOne ? L1 : L1.Multiply(Z1);
				ECFieldElement Z1Sq = Z1IsOne ? Z1 : Z1.Square();
				ECFieldElement a = curve.A;
				ECFieldElement aZ1Sq = Z1IsOne ? a : a.Multiply(Z1Sq);
				ECFieldElement T = L1.Square().Add(L1Z1).Add(aZ1Sq);
				if (T.IsZero) {
					return new global::Org.BouncyCastle.Math.EC.F2mPoint(curve, T, curve.B.Sqrt());
				}
				ECFieldElement X3 = T.Square();
				ECFieldElement Z3 = Z1IsOne ? T : T.Multiply(Z1Sq);
				ECFieldElement b = curve.B;
				ECFieldElement L3;
				if (b.BitLength < (curve.FieldSize >> 1)) {
					ECFieldElement t1 = L1.Add(X1).Square();
					ECFieldElement t2;
					if (b.IsOne) {
						t2 = aZ1Sq.Add(Z1Sq).Square();
					}
					else {
						// TODO Can be calculated with one square if we pre-compute sqrt(b)
						t2 = aZ1Sq.SquarePlusProduct(b, Z1Sq.Square());
					}
					L3 = t1.Add(T).Add(Z1Sq).Multiply(t1).Add(t2).Add(X3);
					if (a.IsZero) {
						L3 = L3.Add(Z3);
					}
					else if (!a.IsOne) {
						L3 = L3.Add(a.AddOne().Multiply(Z3));
					}
				}
				else {
					ECFieldElement X1Z1 = Z1IsOne ? X1 : X1.Multiply(Z1);
					L3 = X1Z1.SquarePlusProduct(T, L1Z1).Add(X3).Add(Z3);
				}
				return new global::Org.BouncyCastle.Math.EC.F2mPoint(curve, X3, L3, new ECFieldElement[] { Z3 });
			}
		default:
			{
				throw new System.InvalidOperationException("unsupported coordinate system");
			}
		}
	}

	public override ECPoint TwicePlus(ECPoint b) {
		if (this.IsInfinity) {
			return b;
		}
		if (b.IsInfinity) {
			return Twice();
		}
		ECCurve curve = this.Curve;
		ECFieldElement X1 = this.m_x;
		if (X1.IsZero) {
			// A point with X == 0 is its own additive inverse
			return b;
		}
		int coord = curve.CoordinateSystem;
		switch (coord) {
		case ECCurve.CoordLambdaProjective:
			{
				// NOTE: twicePlus() only optimized for lambda-affine argument
				ECFieldElement X2 = b.m_x;
				ECFieldElement Z2 = b.m_zs[0];
				if (X2.IsZero || !Z2.IsOne) {
					return Twice().Add(b);
				}
				ECFieldElement L1 = this.m_y;
				ECFieldElement Z1 = this.m_zs[0];
				ECFieldElement L2 = b.m_y;
				ECFieldElement X1Sq = X1.Square();
				ECFieldElement L1Sq = L1.Square();
				ECFieldElement Z1Sq = Z1.Square();
				ECFieldElement L1Z1 = L1.Multiply(Z1);
				ECFieldElement T = curve.A.Multiply(Z1Sq).Add(L1Sq).Add(L1Z1);
				ECFieldElement L2plus1 = L2.AddOne();
				ECFieldElement A = curve.A.Add(L2plus1).Multiply(Z1Sq).Add(L1Sq).MultiplyPlusProduct(T, X1Sq, Z1Sq);
				ECFieldElement X2Z1Sq = X2.Multiply(Z1Sq);
				ECFieldElement B = X2Z1Sq.Add(T).Square();
				if (B.IsZero) {
					if (A.IsZero) {
						return b.Twice();
					}
					return curve.Infinity;
				}
				if (A.IsZero) {
					return new global::Org.BouncyCastle.Math.EC.F2mPoint(curve, A, curve.B.Sqrt());
				}
				ECFieldElement X3 = A.Square().Multiply(X2Z1Sq);
				ECFieldElement Z3 = A.Multiply(B).Multiply(Z1Sq);
				ECFieldElement L3 = A.Add(B).Square().MultiplyPlusProduct(T, L2plus1, Z3);
				return new global::Org.BouncyCastle.Math.EC.F2mPoint(curve, X3, L3, new ECFieldElement[] { Z3 });
			}
		default:
			{
				return Twice().Add(b);
			}
		}
	}

	public override ECPoint Negate() {
		if (this.IsInfinity) {
			return this;
		}
		ECFieldElement X = this.m_x;
		if (X.IsZero) {
			return this;
		}
		switch (this.CurveCoordinateSystem) {
		case ECCurve.CoordAffine:
			{
				ECFieldElement Y = this.m_y;
				return new global::Org.BouncyCastle.Math.EC.F2mPoint(m_curve, X, Y.Add(X));
			}
		case ECCurve.CoordHomogeneous:
			{
				ECFieldElement Y = this.m_y;
				ECFieldElement Z = this.m_zs[0];
				return new global::Org.BouncyCastle.Math.EC.F2mPoint(m_curve, X, Y.Add(X), new ECFieldElement[] { Z });
			}
		case ECCurve.CoordLambdaAffine:
			{
				ECFieldElement L = this.m_y;
				return new global::Org.BouncyCastle.Math.EC.F2mPoint(m_curve, X, L.AddOne());
			}
		case ECCurve.CoordLambdaProjective:
			{
				// L is actually Lambda (X + Y/X) here
				ECFieldElement L = this.m_y;
				ECFieldElement Z = this.m_zs[0];
				return new global::Org.BouncyCastle.Math.EC.F2mPoint(m_curve, X, L.Add(Z), new ECFieldElement[] { Z });
			}
		default:
			{
				throw new System.InvalidOperationException("unsupported coordinate system");
			}
		}
	}
}

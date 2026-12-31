namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat576 = Org.BouncyCastle.Math.Raw.Nat576;

public partial class SecT571R1Point : global::Org.BouncyCastle.Math.EC.AbstractF2mPoint {
	internal SecT571R1Point(ECCurve curve, ECFieldElement x, ECFieldElement y) : base(curve, x, y) {
	}

	internal SecT571R1Point(ECCurve curve, ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) : base(curve, x, y, zs) {
	}

	protected override ECPoint Detach() {
		return new SecT571R1Point(null, AffineXCoord, AffineYCoord);
	}

	public override ECFieldElement YCoord {
		get {
			ECFieldElement X = m_x;
			ECFieldElement L = m_y;
			if (this.IsInfinity || X.IsZero) {
				return L;
			}
			// Y is actually Lambda (X + Y/X) here; convert to affine value on the fly
			ECFieldElement Y = L.Add(X).Multiply(X);
			ECFieldElement Z = m_zs[0];
			if (!Z.IsOne) {
				Y = Y.Divide(Z);
			}
			return Y;
		}
	}

	protected internal override bool CompressionYTilde {
		get {
			ECFieldElement X = this.RawXCoord;
			if (X.IsZero) {
				return false;
			}
			ECFieldElement Y = this.RawYCoord;
			// Y is actually Lambda (X + Y/X) here
			return Y.TestBitZero() != X.TestBitZero();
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
		SecT571FieldElement X1 = (SecT571FieldElement)this.m_x;
		SecT571FieldElement X2 = (SecT571FieldElement)b.RawXCoord;
		if (X1.IsZero) {
			if (X2.IsZero) {
				return curve.Infinity;
			}
			return b.Add(this);
		}
		SecT571FieldElement L1 = (SecT571FieldElement)this.m_y;
		SecT571FieldElement Z1 = (SecT571FieldElement)this.m_zs[0];
		SecT571FieldElement L2 = (SecT571FieldElement)b.RawYCoord;
		SecT571FieldElement Z2 = (SecT571FieldElement)b.GetZCoord(0);
		long[] t1 = ((long[])(object)Nat576.Create64());
		long[] t2 = ((long[])(object)Nat576.Create64());
		long[] t3 = ((long[])(object)Nat576.Create64());
		long[] t4 = ((long[])(object)Nat576.Create64());
		long[] Z1Precomp = Z1.IsOne ? null : SecT571Field.PrecompMultiplicand(Z1.x);
		long[] U2;
		long[] S2;
		if (Z1Precomp == null) {
			U2 = X2.x;
			S2 = L2.x;
		}
		else {
			SecT571Field.MultiplyPrecomp(X2.x, Z1Precomp, U2 = t2);
			SecT571Field.MultiplyPrecomp(L2.x, Z1Precomp, S2 = t4);
		}
		long[] Z2Precomp = Z2.IsOne ? null : SecT571Field.PrecompMultiplicand(Z2.x);
		long[] U1;
		long[] S1;
		if (Z2Precomp == null) {
			U1 = X1.x;
			S1 = L1.x;
		}
		else {
			SecT571Field.MultiplyPrecomp(X1.x, Z2Precomp, U1 = t1);
			SecT571Field.MultiplyPrecomp(L1.x, Z2Precomp, S1 = t3);
		}
		long[] A = t3;
		SecT571Field.Add(S1, S2, A);
		long[] B = t4;
		SecT571Field.Add(U1, U2, B);
		if (Nat576.IsZero64(B)) {
			if (Nat576.IsZero64(A)) {
				return Twice();
			}
			return curve.Infinity;
		}
		SecT571FieldElement X3;
		SecT571FieldElement L3;
		SecT571FieldElement Z3;
		if (X2.IsZero) {
			// TODO This can probably be optimized quite a bit
			ECPoint p = this.Normalize();
			X1 = (SecT571FieldElement)p.XCoord;
			ECFieldElement Y1 = p.YCoord;
			ECFieldElement Y2 = L2;
			ECFieldElement L = Y1.Add(Y2).Divide(X1);
			X3 = (SecT571FieldElement)L.Square().Add(L).Add(X1).AddOne();
			if (X3.IsZero) {
				return new SecT571R1Point(curve, X3, SecT571R1Curve.SecT571R1_B_SQRT);
			}
			ECFieldElement Y3 = L.Multiply(X1.Add(X3)).Add(X3).Add(Y1);
			L3 = (SecT571FieldElement)Y3.Divide(X3).Add(X3);
			Z3 = (SecT571FieldElement)curve.FromBigInteger(IECConstants.One);
		}
		else {
			SecT571Field.Square(B, B);
			long[] APrecomp = SecT571Field.PrecompMultiplicand(A);
			long[] AU1 = t1;
			long[] AU2 = t2;
			SecT571Field.MultiplyPrecomp(U1, APrecomp, AU1);
			SecT571Field.MultiplyPrecomp(U2, APrecomp, AU2);
			X3 = new SecT571FieldElement((ulong[])(object)(t1));
			SecT571Field.Multiply(AU1, AU2, X3.x);
			if (X3.IsZero) {
				return new SecT571R1Point(curve, X3, SecT571R1Curve.SecT571R1_B_SQRT);
			}
			Z3 = new SecT571FieldElement((ulong[])(object)(t3));
			SecT571Field.MultiplyPrecomp(B, APrecomp, Z3.x);
			if (Z2Precomp != null) {
				SecT571Field.MultiplyPrecomp(Z3.x, Z2Precomp, Z3.x);
			}
			long[] tt = ((long[])(object)Nat576.CreateExt64());
			SecT571Field.Add(AU2, B, t4);
			SecT571Field.SquareAddToExt(t4, tt);
			SecT571Field.Add(L1.x, Z1.x, t4);
			SecT571Field.MultiplyAddToExt(t4, Z3.x, tt);
			L3 = new SecT571FieldElement((ulong[])(object)(t4));
			SecT571Field.Reduce(tt, L3.x);
			if (Z1Precomp != null) {
				SecT571Field.MultiplyPrecomp(Z3.x, Z1Precomp, Z3.x);
			}
		}
		return new SecT571R1Point(curve, X3, L3, new ECFieldElement[] { Z3 });
	}

	public override ECPoint Twice() {
		if (this.IsInfinity) {
			return this;
		}
		ECCurve curve = this.Curve;
		SecT571FieldElement X1 = (SecT571FieldElement)this.m_x;
		if (X1.IsZero) {
			// A point with X == 0 is its own additive inverse
			return curve.Infinity;
		}
		SecT571FieldElement L1 = (SecT571FieldElement)this.m_y;
		SecT571FieldElement Z1 = (SecT571FieldElement)this.m_zs[0];
		long[] t1 = ((long[])(object)Nat576.Create64());
		long[] t2 = ((long[])(object)Nat576.Create64());
		long[] Z1Precomp = Z1.IsOne ? null : SecT571Field.PrecompMultiplicand(Z1.x);
		long[] L1Z1;
		long[] Z1Sq;
		if (Z1Precomp == null) {
			L1Z1 = L1.x;
			Z1Sq = Z1.x;
		}
		else {
			SecT571Field.MultiplyPrecomp(L1.x, Z1Precomp, L1Z1 = t1);
			SecT571Field.Square(Z1.x, Z1Sq = t2);
		}
		long[] T = ((long[])(object)Nat576.Create64());
		SecT571Field.Square(L1.x, T);
		SecT571Field.AddBothTo(L1Z1, Z1Sq, T);
		if (Nat576.IsZero64(T)) {
			return new SecT571R1Point(curve, new SecT571FieldElement((ulong[])(object)(T)), SecT571R1Curve.SecT571R1_B_SQRT);
		}
		long[] tt = ((long[])(object)Nat576.CreateExt64());
		SecT571Field.MultiplyAddToExt(T, L1Z1, tt);
		SecT571FieldElement X3 = new SecT571FieldElement((ulong[])(object)(t1));
		SecT571Field.Square(T, X3.x);
		SecT571FieldElement Z3 = new SecT571FieldElement((ulong[])(object)(T));
		if (Z1Precomp != null) {
			SecT571Field.Multiply(Z3.x, Z1Sq, Z3.x);
		}
		long[] X1Z1;
		if (Z1Precomp == null) {
			X1Z1 = X1.x;
		}
		else {
			SecT571Field.MultiplyPrecomp(X1.x, Z1Precomp, X1Z1 = t2);
		}
		SecT571Field.SquareAddToExt(X1Z1, tt);
		SecT571Field.Reduce(tt, t2);
		SecT571Field.AddBothTo(X3.x, Z3.x, t2);
		SecT571FieldElement L3 = new SecT571FieldElement((ulong[])(object)(t2));
		return new SecT571R1Point(curve, X3, L3, new ECFieldElement[] { Z3 });
	}

	public override ECPoint TwicePlus(ECPoint b) {
		if (this.IsInfinity) {
			return b;
		}
		if (b.IsInfinity) {
			return Twice();
		}
		ECCurve curve = this.Curve;
		SecT571FieldElement X1 = (SecT571FieldElement)this.m_x;
		if (X1.IsZero) {
			// A point with X == 0 is its own additive inverse
			return b;
		}
		SecT571FieldElement X2 = (SecT571FieldElement)b.RawXCoord;
		SecT571FieldElement Z2 = (SecT571FieldElement)b.GetZCoord(0);
		if (X2.IsZero || !Z2.IsOne) {
			return Twice().Add(b);
		}
		SecT571FieldElement L1 = (SecT571FieldElement)this.m_y;
		SecT571FieldElement Z1 = (SecT571FieldElement)this.m_zs[0];
		SecT571FieldElement L2 = (SecT571FieldElement)b.RawYCoord;
		long[] t1 = ((long[])(object)Nat576.Create64());
		long[] t2 = ((long[])(object)Nat576.Create64());
		long[] t3 = ((long[])(object)Nat576.Create64());
		long[] t4 = ((long[])(object)Nat576.Create64());
		long[] X1Sq = t1;
		SecT571Field.Square(X1.x, X1Sq);
		long[] L1Sq = t2;
		SecT571Field.Square(L1.x, L1Sq);
		long[] Z1Sq = t3;
		SecT571Field.Square(Z1.x, Z1Sq);
		long[] L1Z1 = t4;
		SecT571Field.Multiply(L1.x, Z1.x, L1Z1);
		long[] T = L1Z1;
		SecT571Field.AddBothTo(Z1Sq, L1Sq, T);
		long[] Z1SqPrecomp = SecT571Field.PrecompMultiplicand(Z1Sq);
		long[] A = t3;
		SecT571Field.MultiplyPrecomp(L2.x, Z1SqPrecomp, A);
		SecT571Field.Add(A, L1Sq, A);
		long[] tt = ((long[])(object)Nat576.CreateExt64());
		SecT571Field.MultiplyAddToExt(A, T, tt);
		SecT571Field.MultiplyPrecompAddToExt(X1Sq, Z1SqPrecomp, tt);
		SecT571Field.Reduce(tt, A);
		long[] X2Z1Sq = t1;
		SecT571Field.MultiplyPrecomp(X2.x, Z1SqPrecomp, X2Z1Sq);
		long[] B = t2;
		SecT571Field.Add(X2Z1Sq, T, B);
		SecT571Field.Square(B, B);
		if (Nat576.IsZero64(B)) {
			if (Nat576.IsZero64(A)) {
				return b.Twice();
			}
			return curve.Infinity;
		}
		if (Nat576.IsZero64(A)) {
			return new SecT571R1Point(curve, new SecT571FieldElement((ulong[])(object)(A)), SecT571R1Curve.SecT571R1_B_SQRT);
		}
		SecT571FieldElement X3 = new SecT571FieldElement();
		SecT571Field.Square(A, X3.x);
		SecT571Field.Multiply(X3.x, X2Z1Sq, X3.x);
		SecT571FieldElement Z3 = new SecT571FieldElement((ulong[])(object)(t1));
		SecT571Field.Multiply(A, B, Z3.x);
		SecT571Field.MultiplyPrecomp(Z3.x, Z1SqPrecomp, Z3.x);
		SecT571FieldElement L3 = new SecT571FieldElement((ulong[])(object)(t2));
		SecT571Field.Add(A, B, L3.x);
		SecT571Field.Square(L3.x, L3.x);
		Nat.Zero64(18, (ulong[])(object)(tt));
		SecT571Field.MultiplyAddToExt(L3.x, T, tt);
		SecT571Field.AddOne(L2.x, t4);
		SecT571Field.MultiplyAddToExt(t4, Z3.x, tt);
		SecT571Field.Reduce(tt, L3.x);
		return new SecT571R1Point(curve, X3, L3, new ECFieldElement[] { Z3 });
	}

	public override ECPoint Negate() {
		if (this.IsInfinity) {
			return this;
		}
		ECFieldElement X = this.m_x;
		if (X.IsZero) {
			return this;
		}
		// L is actually Lambda (X + Y/X) here
		ECFieldElement L = this.m_y;
		ECFieldElement Z = this.m_zs[0];
		return new SecT571R1Point(m_curve, X, L.Add(Z), new ECFieldElement[] { Z });
	}
}

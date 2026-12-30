namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Nat160 = Org.BouncyCastle.Math.Raw.Nat160;

public partial class SecP160R1Point : global::Org.BouncyCastle.Math.EC.AbstractFpPoint {
	internal SecP160R1Point(ECCurve curve, ECFieldElement x, ECFieldElement y) : base(curve, x, y) {
	}

	internal SecP160R1Point(ECCurve curve, ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) : base(curve, x, y, zs) {
	}

	protected override ECPoint Detach() {
		return new SecP160R1Point(null, AffineXCoord, AffineYCoord);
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
		ECCurve curve = this.Curve;
		SecP160R1FieldElement X1 = (SecP160R1FieldElement)this.m_x;
		SecP160R1FieldElement Y1 = (SecP160R1FieldElement)this.m_y;
		SecP160R1FieldElement X2 = (SecP160R1FieldElement)b.XCoord;
		SecP160R1FieldElement Y2 = (SecP160R1FieldElement)b.YCoord;
		SecP160R1FieldElement Z1 = (SecP160R1FieldElement)this.m_zs[0];
		SecP160R1FieldElement Z2 = (SecP160R1FieldElement)b.GetZCoord(0);
		int c;
		int[] tt1 = ((int[])(object)Nat160.CreateExt());
		int[] t2 = ((int[])(object)Nat160.Create());
		int[] t3 = ((int[])(object)Nat160.Create());
		int[] t4 = ((int[])(object)Nat160.Create());
		bool Z1IsOne = Z1.IsOne;
		int[] U2;
		int[] S2;
		if (Z1IsOne) {
			U2 = X2.x;
			S2 = Y2.x;
		}
		else {
			S2 = t3;
			SecP160R1Field.Square((uint[])(object)(Z1.x), (uint[])(object)(S2));
			U2 = t2;
			SecP160R1Field.Multiply((uint[])(object)(S2), (uint[])(object)(X2.x), (uint[])(object)(U2));
			SecP160R1Field.Multiply((uint[])(object)(S2), (uint[])(object)(Z1.x), (uint[])(object)(S2));
			SecP160R1Field.Multiply((uint[])(object)(S2), (uint[])(object)(Y2.x), (uint[])(object)(S2));
		}
		bool Z2IsOne = Z2.IsOne;
		int[] U1;
		int[] S1;
		if (Z2IsOne) {
			U1 = X1.x;
			S1 = Y1.x;
		}
		else {
			S1 = t4;
			SecP160R1Field.Square((uint[])(object)(Z2.x), (uint[])(object)(S1));
			U1 = tt1;
			SecP160R1Field.Multiply((uint[])(object)(S1), (uint[])(object)(X1.x), (uint[])(object)(U1));
			SecP160R1Field.Multiply((uint[])(object)(S1), (uint[])(object)(Z2.x), (uint[])(object)(S1));
			SecP160R1Field.Multiply((uint[])(object)(S1), (uint[])(object)(Y1.x), (uint[])(object)(S1));
		}
		int[] H = ((int[])(object)Nat160.Create());
		SecP160R1Field.Subtract((uint[])(object)(U1), (uint[])(object)(U2), (uint[])(object)(H));
		int[] R = t2;
		SecP160R1Field.Subtract((uint[])(object)(S1), (uint[])(object)(S2), (uint[])(object)(R));
		// Check if b == this or b == -this
		if (Nat160.IsZero((uint[])(object)(H))) {
			if (Nat160.IsZero((uint[])(object)(R))) {
				// this == b, i.e. this must be doubled
				return this.Twice();
			}
			// this == -b, i.e. the result is the point at infinity
			return curve.Infinity;
		}
		int[] HSquared = t3;
		SecP160R1Field.Square((uint[])(object)(H), (uint[])(object)(HSquared));
		int[] G = ((int[])(object)Nat160.Create());
		SecP160R1Field.Multiply((uint[])(object)(HSquared), (uint[])(object)(H), (uint[])(object)(G));
		int[] V = t3;
		SecP160R1Field.Multiply((uint[])(object)(HSquared), (uint[])(object)(U1), (uint[])(object)(V));
		SecP160R1Field.Negate((uint[])(object)(G), (uint[])(object)(G));
		Nat160.Mul((uint[])(object)(S1), (uint[])(object)(G), (uint[])(object)(tt1));
		c = unchecked((int)(Nat160.AddBothTo((uint[])(object)(V), (uint[])(object)(V), (uint[])(object)(G))));
		SecP160R1Field.Reduce32(unchecked((uint)(c)), (uint[])(object)(G));
		SecP160R1FieldElement X3 = new SecP160R1FieldElement((uint[])(object)(t4));
		SecP160R1Field.Square((uint[])(object)(R), (uint[])(object)(X3.x));
		SecP160R1Field.Subtract((uint[])(object)(X3.x), (uint[])(object)(G), (uint[])(object)(X3.x));
		SecP160R1FieldElement Y3 = new SecP160R1FieldElement((uint[])(object)(G));
		SecP160R1Field.Subtract((uint[])(object)(V), (uint[])(object)(X3.x), (uint[])(object)(Y3.x));
		SecP160R1Field.MultiplyAddToExt((uint[])(object)(Y3.x), (uint[])(object)(R), (uint[])(object)(tt1));
		SecP160R1Field.Reduce((uint[])(object)(tt1), (uint[])(object)(Y3.x));
		SecP160R1FieldElement Z3 = new SecP160R1FieldElement((uint[])(object)(H));
		if (!Z1IsOne) {
			SecP160R1Field.Multiply((uint[])(object)(Z3.x), (uint[])(object)(Z1.x), (uint[])(object)(Z3.x));
		}
		if (!Z2IsOne) {
			SecP160R1Field.Multiply((uint[])(object)(Z3.x), (uint[])(object)(Z2.x), (uint[])(object)(Z3.x));
		}
		ECFieldElement[] zs = new ECFieldElement[] { Z3 };
		return new SecP160R1Point(curve, X3, Y3, zs);
	}

	public override ECPoint Twice() {
		if (this.IsInfinity) {
			return this;
		}
		ECCurve curve = this.Curve;
		SecP160R1FieldElement Y1 = (SecP160R1FieldElement)this.m_y;
		if (Y1.IsZero) {
			return curve.Infinity;
		}
		SecP160R1FieldElement X1 = (SecP160R1FieldElement)this.m_x;
		SecP160R1FieldElement Z1 = (SecP160R1FieldElement)this.m_zs[0];
		int c;
		int[] t1 = ((int[])(object)Nat160.Create());
		int[] t2 = ((int[])(object)Nat160.Create());
		int[] Y1Squared = ((int[])(object)Nat160.Create());
		SecP160R1Field.Square((uint[])(object)(Y1.x), (uint[])(object)(Y1Squared));
		int[] T = ((int[])(object)Nat160.Create());
		SecP160R1Field.Square((uint[])(object)(Y1Squared), (uint[])(object)(T));
		bool Z1IsOne = Z1.IsOne;
		int[] Z1Squared = Z1.x;
		if (!Z1IsOne) {
			Z1Squared = t2;
			SecP160R1Field.Square((uint[])(object)(Z1.x), (uint[])(object)(Z1Squared));
		}
		SecP160R1Field.Subtract((uint[])(object)(X1.x), (uint[])(object)(Z1Squared), (uint[])(object)(t1));
		int[] M = t2;
		SecP160R1Field.Add((uint[])(object)(X1.x), (uint[])(object)(Z1Squared), (uint[])(object)(M));
		SecP160R1Field.Multiply((uint[])(object)(M), (uint[])(object)(t1), (uint[])(object)(M));
		c = unchecked((int)(Nat160.AddBothTo((uint[])(object)(M), (uint[])(object)(M), (uint[])(object)(M))));
		SecP160R1Field.Reduce32(unchecked((uint)(c)), (uint[])(object)(M));
		int[] S = Y1Squared;
		SecP160R1Field.Multiply((uint[])(object)(Y1Squared), (uint[])(object)(X1.x), (uint[])(object)(S));
		c = unchecked((int)(Nat.ShiftUpBits(5, (uint[])(object)(S), 2, unchecked((uint)(0)))));
		SecP160R1Field.Reduce32(unchecked((uint)(c)), (uint[])(object)(S));
		c = unchecked((int)(Nat.ShiftUpBits(5, (uint[])(object)(T), 3, unchecked((uint)(0)), (uint[])(object)(t1))));
		SecP160R1Field.Reduce32(unchecked((uint)(c)), (uint[])(object)(t1));
		SecP160R1FieldElement X3 = new SecP160R1FieldElement((uint[])(object)(T));
		SecP160R1Field.Square((uint[])(object)(M), (uint[])(object)(X3.x));
		SecP160R1Field.Subtract((uint[])(object)(X3.x), (uint[])(object)(S), (uint[])(object)(X3.x));
		SecP160R1Field.Subtract((uint[])(object)(X3.x), (uint[])(object)(S), (uint[])(object)(X3.x));
		SecP160R1FieldElement Y3 = new SecP160R1FieldElement((uint[])(object)(S));
		SecP160R1Field.Subtract((uint[])(object)(S), (uint[])(object)(X3.x), (uint[])(object)(Y3.x));
		SecP160R1Field.Multiply((uint[])(object)(Y3.x), (uint[])(object)(M), (uint[])(object)(Y3.x));
		SecP160R1Field.Subtract((uint[])(object)(Y3.x), (uint[])(object)(t1), (uint[])(object)(Y3.x));
		SecP160R1FieldElement Z3 = new SecP160R1FieldElement((uint[])(object)(M));
		SecP160R1Field.Twice((uint[])(object)(Y1.x), (uint[])(object)(Z3.x));
		if (!Z1IsOne) {
			SecP160R1Field.Multiply((uint[])(object)(Z3.x), (uint[])(object)(Z1.x), (uint[])(object)(Z3.x));
		}
		return new SecP160R1Point(curve, X3, Y3, new ECFieldElement[] { Z3 });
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
		return Twice().Add(b);
	}

	public override ECPoint ThreeTimes() {
		if (this.IsInfinity || this.m_y.IsZero) {
			return this;
		}
		// NOTE: Be careful about recursions between twicePlus and threeTimes
		return Twice().Add(this);
	}

	public override ECPoint Negate() {
		if (this.IsInfinity) {
			return this;
		}
		return new SecP160R1Point(m_curve, this.m_x, this.m_y.Negate(), this.m_zs);
	}
}

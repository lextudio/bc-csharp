namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Nat = Org.BouncyCastle.Math.Raw.Nat;

public partial class SecP521R1Point : global::Org.BouncyCastle.Math.EC.AbstractFpPoint {
	internal SecP521R1Point(ECCurve curve, ECFieldElement x, ECFieldElement y) : base(curve, x, y) {
	}

	internal SecP521R1Point(ECCurve curve, ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) : base(curve, x, y, zs) {
	}

	protected override ECPoint Detach() {
		return new SecP521R1Point(null, AffineXCoord, AffineYCoord);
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
		SecP521R1FieldElement X1 = (SecP521R1FieldElement)this.m_x;
		SecP521R1FieldElement Y1 = (SecP521R1FieldElement)this.m_y;
		SecP521R1FieldElement X2 = (SecP521R1FieldElement)b.XCoord;
		SecP521R1FieldElement Y2 = (SecP521R1FieldElement)b.YCoord;
		SecP521R1FieldElement Z1 = (SecP521R1FieldElement)this.m_zs[0];
		SecP521R1FieldElement Z2 = (SecP521R1FieldElement)b.GetZCoord(0);
		int[] tt0 = ((int[])(object)Nat.Create(33));
		int[] t1 = ((int[])(object)Nat.Create(17));
		int[] t2 = ((int[])(object)Nat.Create(17));
		int[] t3 = ((int[])(object)Nat.Create(17));
		int[] t4 = ((int[])(object)Nat.Create(17));
		bool Z1IsOne = Z1.IsOne;
		int[] U2;
		int[] S2;
		if (Z1IsOne) {
			U2 = X2.x;
			S2 = Y2.x;
		}
		else {
			S2 = t3;
			SecP521R1Field.Square((uint[])(object)(Z1.x), (uint[])(object)(S2), (uint[])(object)(tt0));
			U2 = t2;
			SecP521R1Field.Multiply((uint[])(object)(S2), (uint[])(object)(X2.x), (uint[])(object)(U2), (uint[])(object)(tt0));
			SecP521R1Field.Multiply((uint[])(object)(S2), (uint[])(object)(Z1.x), (uint[])(object)(S2), (uint[])(object)(tt0));
			SecP521R1Field.Multiply((uint[])(object)(S2), (uint[])(object)(Y2.x), (uint[])(object)(S2), (uint[])(object)(tt0));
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
			SecP521R1Field.Square((uint[])(object)(Z2.x), (uint[])(object)(S1), (uint[])(object)(tt0));
			U1 = t1;
			SecP521R1Field.Multiply((uint[])(object)(S1), (uint[])(object)(X1.x), (uint[])(object)(U1), (uint[])(object)(tt0));
			SecP521R1Field.Multiply((uint[])(object)(S1), (uint[])(object)(Z2.x), (uint[])(object)(S1), (uint[])(object)(tt0));
			SecP521R1Field.Multiply((uint[])(object)(S1), (uint[])(object)(Y1.x), (uint[])(object)(S1), (uint[])(object)(tt0));
		}
		int[] H = ((int[])(object)Nat.Create(17));
		SecP521R1Field.Subtract((uint[])(object)(U1), (uint[])(object)(U2), (uint[])(object)(H));
		int[] R = t2;
		SecP521R1Field.Subtract((uint[])(object)(S1), (uint[])(object)(S2), (uint[])(object)(R));
		// Check if b == this or b == -this
		if (Nat.IsZero(17, (uint[])(object)(H))) {
			if (Nat.IsZero(17, (uint[])(object)(R))) {
				// this == b, i.e. this must be doubled
				return this.Twice();
			}
			// this == -b, i.e. the result is the point at infinity
			return curve.Infinity;
		}
		int[] HSquared = t3;
		SecP521R1Field.Square((uint[])(object)(H), (uint[])(object)(HSquared), (uint[])(object)(tt0));
		int[] G = ((int[])(object)Nat.Create(17));
		SecP521R1Field.Multiply((uint[])(object)(HSquared), (uint[])(object)(H), (uint[])(object)(G), (uint[])(object)(tt0));
		int[] V = t3;
		SecP521R1Field.Multiply((uint[])(object)(HSquared), (uint[])(object)(U1), (uint[])(object)(V), (uint[])(object)(tt0));
		SecP521R1Field.Multiply((uint[])(object)(S1), (uint[])(object)(G), (uint[])(object)(t1), (uint[])(object)(tt0));
		SecP521R1FieldElement X3 = new SecP521R1FieldElement((uint[])(object)(t4));
		SecP521R1Field.Square((uint[])(object)(R), (uint[])(object)(X3.x), (uint[])(object)(tt0));
		SecP521R1Field.Add((uint[])(object)(X3.x), (uint[])(object)(G), (uint[])(object)(X3.x));
		SecP521R1Field.Subtract((uint[])(object)(X3.x), (uint[])(object)(V), (uint[])(object)(X3.x));
		SecP521R1Field.Subtract((uint[])(object)(X3.x), (uint[])(object)(V), (uint[])(object)(X3.x));
		SecP521R1FieldElement Y3 = new SecP521R1FieldElement((uint[])(object)(G));
		SecP521R1Field.Subtract((uint[])(object)(V), (uint[])(object)(X3.x), (uint[])(object)(Y3.x));
		SecP521R1Field.Multiply((uint[])(object)(Y3.x), (uint[])(object)(R), (uint[])(object)(t2), (uint[])(object)(tt0));
		SecP521R1Field.Subtract((uint[])(object)(t2), (uint[])(object)(t1), (uint[])(object)(Y3.x));
		SecP521R1FieldElement Z3 = new SecP521R1FieldElement((uint[])(object)(H));
		if (!Z1IsOne) {
			SecP521R1Field.Multiply((uint[])(object)(Z3.x), (uint[])(object)(Z1.x), (uint[])(object)(Z3.x), (uint[])(object)(tt0));
		}
		if (!Z2IsOne) {
			SecP521R1Field.Multiply((uint[])(object)(Z3.x), (uint[])(object)(Z2.x), (uint[])(object)(Z3.x), (uint[])(object)(tt0));
		}
		ECFieldElement[] zs = new ECFieldElement[] { Z3 };
		return new SecP521R1Point(curve, X3, Y3, zs);
	}

	public override ECPoint Twice() {
		if (this.IsInfinity) {
			return this;
		}
		ECCurve curve = this.Curve;
		SecP521R1FieldElement Y1 = (SecP521R1FieldElement)this.m_y;
		if (Y1.IsZero) {
			return curve.Infinity;
		}
		SecP521R1FieldElement X1 = (SecP521R1FieldElement)this.m_x;
		SecP521R1FieldElement Z1 = (SecP521R1FieldElement)this.m_zs[0];
		int[] tt0 = ((int[])(object)Nat.Create(33));
		int[] t1 = ((int[])(object)Nat.Create(17));
		int[] t2 = ((int[])(object)Nat.Create(17));
		int[] Y1Squared = ((int[])(object)Nat.Create(17));
		SecP521R1Field.Square((uint[])(object)(Y1.x), (uint[])(object)(Y1Squared), (uint[])(object)(tt0));
		int[] T = ((int[])(object)Nat.Create(17));
		SecP521R1Field.Square((uint[])(object)(Y1Squared), (uint[])(object)(T), (uint[])(object)(tt0));
		bool Z1IsOne = Z1.IsOne;
		int[] Z1Squared = Z1.x;
		if (!Z1IsOne) {
			Z1Squared = t2;
			SecP521R1Field.Square((uint[])(object)(Z1.x), (uint[])(object)(Z1Squared), (uint[])(object)(tt0));
		}
		SecP521R1Field.Subtract((uint[])(object)(X1.x), (uint[])(object)(Z1Squared), (uint[])(object)(t1));
		int[] M = t2;
		SecP521R1Field.Add((uint[])(object)(X1.x), (uint[])(object)(Z1Squared), (uint[])(object)(M));
		SecP521R1Field.Multiply((uint[])(object)(M), (uint[])(object)(t1), (uint[])(object)(M), (uint[])(object)(tt0));
		Nat.AddBothTo(17, (uint[])(object)(M), (uint[])(object)(M), (uint[])(object)(M));
		SecP521R1Field.Reduce23((uint[])(object)(M));
		int[] S = Y1Squared;
		SecP521R1Field.Multiply((uint[])(object)(Y1Squared), (uint[])(object)(X1.x), (uint[])(object)(S), (uint[])(object)(tt0));
		Nat.ShiftUpBits(17, (uint[])(object)(S), 2, unchecked((uint)(0)));
		SecP521R1Field.Reduce23((uint[])(object)(S));
		Nat.ShiftUpBits(17, (uint[])(object)(T), 3, unchecked((uint)(0)), (uint[])(object)(t1));
		SecP521R1Field.Reduce23((uint[])(object)(t1));
		SecP521R1FieldElement X3 = new SecP521R1FieldElement((uint[])(object)(T));
		SecP521R1Field.Square((uint[])(object)(M), (uint[])(object)(X3.x), (uint[])(object)(tt0));
		SecP521R1Field.Subtract((uint[])(object)(X3.x), (uint[])(object)(S), (uint[])(object)(X3.x));
		SecP521R1Field.Subtract((uint[])(object)(X3.x), (uint[])(object)(S), (uint[])(object)(X3.x));
		SecP521R1FieldElement Y3 = new SecP521R1FieldElement((uint[])(object)(S));
		SecP521R1Field.Subtract((uint[])(object)(S), (uint[])(object)(X3.x), (uint[])(object)(Y3.x));
		SecP521R1Field.Multiply((uint[])(object)(Y3.x), (uint[])(object)(M), (uint[])(object)(Y3.x), (uint[])(object)(tt0));
		SecP521R1Field.Subtract((uint[])(object)(Y3.x), (uint[])(object)(t1), (uint[])(object)(Y3.x));
		SecP521R1FieldElement Z3 = new SecP521R1FieldElement((uint[])(object)(M));
		SecP521R1Field.Twice((uint[])(object)(Y1.x), (uint[])(object)(Z3.x));
		if (!Z1IsOne) {
			SecP521R1Field.Multiply((uint[])(object)(Z3.x), (uint[])(object)(Z1.x), (uint[])(object)(Z3.x), (uint[])(object)(tt0));
		}
		return new SecP521R1Point(curve, X3, Y3, new ECFieldElement[] { Z3 });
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
		return new SecP521R1Point(m_curve, this.m_x, this.m_y.Negate(), this.m_zs);
	}
}

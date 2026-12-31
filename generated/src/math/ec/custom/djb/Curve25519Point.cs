namespace Org.BouncyCastle.Math.EC.Custom.Djb;

using Org.BouncyCastle.Sharpen;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;

public partial class Curve25519Point : global::Org.BouncyCastle.Math.EC.AbstractFpPoint {
	internal Curve25519Point(ECCurve curve, ECFieldElement x, ECFieldElement y) : base(curve, x, y) {
	}

	internal Curve25519Point(ECCurve curve, ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) : base(curve, x, y, zs) {
	}

	protected override ECPoint Detach() {
		return new Curve25519Point(null, AffineXCoord, AffineYCoord);
	}

	public override ECFieldElement GetZCoord(int index) {
		if (index == 1) {
			return JacobianModifiedW;
		}
		return base.GetZCoord(index);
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
		Curve25519FieldElement X1 = (Curve25519FieldElement)this.m_x;
		Curve25519FieldElement Y1 = (Curve25519FieldElement)this.m_y;
		Curve25519FieldElement Z1 = (Curve25519FieldElement)this.m_zs[0];
		Curve25519FieldElement X2 = (Curve25519FieldElement)b.XCoord;
		Curve25519FieldElement Y2 = (Curve25519FieldElement)b.YCoord;
		Curve25519FieldElement Z2 = (Curve25519FieldElement)b.GetZCoord(0);
		int c;
		int[] tt1 = ((int[])(object)Nat256.CreateExt());
		int[] t2 = ((int[])(object)Nat256.Create());
		int[] t3 = ((int[])(object)Nat256.Create());
		int[] t4 = ((int[])(object)Nat256.Create());
		bool Z1IsOne = Z1.IsOne;
		int[] U2;
		int[] S2;
		if (Z1IsOne) {
			U2 = X2.x;
			S2 = Y2.x;
		}
		else {
			S2 = t3;
			Curve25519Field.Square(Z1.x, S2);
			U2 = t2;
			Curve25519Field.Multiply(S2, X2.x, U2);
			Curve25519Field.Multiply(S2, Z1.x, S2);
			Curve25519Field.Multiply(S2, Y2.x, S2);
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
			Curve25519Field.Square(Z2.x, S1);
			U1 = tt1;
			Curve25519Field.Multiply(S1, X1.x, U1);
			Curve25519Field.Multiply(S1, Z2.x, S1);
			Curve25519Field.Multiply(S1, Y1.x, S1);
		}
		int[] H = ((int[])(object)Nat256.Create());
		Curve25519Field.Subtract(U1, U2, H);
		int[] R = t2;
		Curve25519Field.Subtract(S1, S2, R);
		// Check if b == this or b == -this
		if (Nat256.IsZero(H)) {
			if (Nat256.IsZero(R)) {
				// this == b, i.e. this must be doubled
				return this.Twice();
			}
			// this == -b, i.e. the result is the point at infinity
			return curve.Infinity;
		}
		int[] HSquared = ((int[])(object)Nat256.Create());
		Curve25519Field.Square(H, HSquared);
		int[] G = ((int[])(object)Nat256.Create());
		Curve25519Field.Multiply(HSquared, H, G);
		int[] V = t3;
		Curve25519Field.Multiply(HSquared, U1, V);
		Curve25519Field.Negate(G, G);
		Nat256.Mul((uint[])(object)(S1), (uint[])(object)(G), (uint[])(object)(tt1));
		c = unchecked((int)(Nat256.AddBothTo((uint[])(object)(V), (uint[])(object)(V), (uint[])(object)(G))));
		Curve25519Field.Reduce27(c, G);
		Curve25519FieldElement X3 = new Curve25519FieldElement(t4);
		Curve25519Field.Square(R, X3.x);
		Curve25519Field.Subtract(X3.x, G, X3.x);
		Curve25519FieldElement Y3 = new Curve25519FieldElement(G);
		Curve25519Field.Subtract(V, X3.x, Y3.x);
		Curve25519Field.MultiplyAddToExt(Y3.x, R, tt1);
		Curve25519Field.Reduce(tt1, Y3.x);
		Curve25519FieldElement Z3 = new Curve25519FieldElement(H);
		if (!Z1IsOne) {
			Curve25519Field.Multiply(Z3.x, Z1.x, Z3.x);
		}
		if (!Z2IsOne) {
			Curve25519Field.Multiply(Z3.x, Z2.x, Z3.x);
		}
		int[] Z3Squared = (Z1IsOne && Z2IsOne) ? HSquared : null;
		// TODO If the result will only be used in a subsequent addition, we don't need W3
		Curve25519FieldElement W3 = CalculateJacobianModifiedW((Curve25519FieldElement)Z3, Z3Squared);
		ECFieldElement[] zs = new ECFieldElement[] { Z3, W3 };
		return new Curve25519Point(curve, X3, Y3, zs);
	}

	public override ECPoint Twice() {
		if (this.IsInfinity) {
			return this;
		}
		ECCurve curve = this.Curve;
		ECFieldElement Y1 = this.m_y;
		if (Y1.IsZero) {
			return curve.Infinity;
		}
		return TwiceJacobianModified(true);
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
		return TwiceJacobianModified(false).Add(b);
	}

	public override ECPoint ThreeTimes() {
		if (this.IsInfinity) {
			return this;
		}
		ECFieldElement Y1 = this.m_y;
		if (Y1.IsZero) {
			return this;
		}
		return TwiceJacobianModified(false).Add(this);
	}

	public override ECPoint Negate() {
		if (this.IsInfinity) {
			return this;
		}
		return new Curve25519Point(this.Curve, this.m_x, this.m_y.Negate(), this.m_zs);
	}

	protected virtual Curve25519FieldElement CalculateJacobianModifiedW(Curve25519FieldElement Z, int[] ZSquared) {
		Curve25519FieldElement a4 = (Curve25519FieldElement)this.Curve.A;
		if (Z.IsOne) {
			return a4;
		}
		Curve25519FieldElement W = new Curve25519FieldElement();
		if (ZSquared == null) {
			ZSquared = W.x;
			Curve25519Field.Square(Z.x, ZSquared);
		}
		Curve25519Field.Square(ZSquared, W.x);
		Curve25519Field.Multiply(W.x, a4.x, W.x);
		return W;
	}

	protected virtual Curve25519FieldElement JacobianModifiedW {
		get {
			Curve25519FieldElement W = (Curve25519FieldElement)this.m_zs[1];
			if (W == null) {
				// NOTE: Rarely, twicePlus will result in the need for a lazy W1 calculation here
				this.m_zs[1] = W = CalculateJacobianModifiedW((Curve25519FieldElement)this.m_zs[0], null);
			}
			return W;
		}
	}

	protected virtual Curve25519Point TwiceJacobianModified(bool calculateW) {
		Curve25519FieldElement X1 = (Curve25519FieldElement)this.m_x;
		Curve25519FieldElement Y1 = (Curve25519FieldElement)this.m_y;
		Curve25519FieldElement Z1 = (Curve25519FieldElement)this.m_zs[0];
		Curve25519FieldElement W1 = JacobianModifiedW;
		int c;
		int[] M = ((int[])(object)Nat256.Create());
		Curve25519Field.Square(X1.x, M);
		c = unchecked((int)(Nat256.AddBothTo((uint[])(object)(M), (uint[])(object)(M), (uint[])(object)(M))));
		c += Nat256.AddTo(W1.x, M);
		Curve25519Field.Reduce27(c, M);
		int[] _2Y1 = ((int[])(object)Nat256.Create());
		Curve25519Field.Twice(Y1.x, _2Y1);
		int[] _2Y1Squared = ((int[])(object)Nat256.Create());
		Curve25519Field.Multiply(_2Y1, Y1.x, _2Y1Squared);
		int[] S = ((int[])(object)Nat256.Create());
		Curve25519Field.Multiply(_2Y1Squared, X1.x, S);
		Curve25519Field.Twice(S, S);
		int[] _8T = ((int[])(object)Nat256.Create());
		Curve25519Field.Square(_2Y1Squared, _8T);
		Curve25519Field.Twice(_8T, _8T);
		Curve25519FieldElement X3 = new Curve25519FieldElement(_2Y1Squared);
		Curve25519Field.Square(M, X3.x);
		Curve25519Field.Subtract(X3.x, S, X3.x);
		Curve25519Field.Subtract(X3.x, S, X3.x);
		Curve25519FieldElement Y3 = new Curve25519FieldElement(S);
		Curve25519Field.Subtract(S, X3.x, Y3.x);
		Curve25519Field.Multiply(Y3.x, M, Y3.x);
		Curve25519Field.Subtract(Y3.x, _8T, Y3.x);
		Curve25519FieldElement Z3 = new Curve25519FieldElement(_2Y1);
		if (!Nat256.IsOne((uint[])(object)(Z1.x))) {
			Curve25519Field.Multiply(Z3.x, Z1.x, Z3.x);
		}
		Curve25519FieldElement W3 = null;
		if (calculateW) {
			W3 = new Curve25519FieldElement(_8T);
			Curve25519Field.Multiply(W3.x, W1.x, W3.x);
			Curve25519Field.Twice(W3.x, W3.x);
		}
		return new Curve25519Point(this.Curve, X3, Y3, new ECFieldElement[] { Z3, W3 });
	}
}

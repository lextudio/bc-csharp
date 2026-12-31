namespace Org.BouncyCastle.Math.EC.Custom.GM;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;

/// <summary>
/// Element of the SM9 G1 base field F_q, held in Montgomery form (see
/// <see cref="Sm9p256v1Field"/>).
/// </summary>
public partial class Sm9p256v1FieldElement : global::Org.BouncyCastle.Math.EC.AbstractFpFieldElement {
	public static readonly BigInteger Q = new BigInteger(1, Hex.DecodeStrict("B640000002A3A6F1D603AB4FF58EC74521F2934B1A7AEEDBE56F9B27E351457D"));

	protected internal int[] x;

	// Montgomery representation
	public Sm9p256v1FieldElement(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(Q) >= 0) {
			throw new System.ArgumentException("x value invalid for SM9P256V1FieldElement");
		}
		this.x = Sm9p256v1Field.FromBigInteger(x);
	}

	public Sm9p256v1FieldElement() {
		this.x = ((int[])(object)Nat256.Create());
	}

	protected internal Sm9p256v1FieldElement(int[] x) {
		this.x = x;
	}

	public override bool IsZero {
		get {
			return Nat256.IsZero(x);
			// a*R == 0 iff a == 0
		}
	}

	public override bool IsOne {
		get {
			return Nat256.Eq((uint[])(object)(x), (uint[])(object)(Sm9p256v1Field.ONE));
			// Montgomery one is R mod q, not 1
		}
	}

	public override bool TestBitZero() {
		return ToBigInteger().TestBit(0);
		// parity of the value, not of its Montgomery form
	}

	public override BigInteger ToBigInteger() {
		return Sm9p256v1Field.ToBigInteger(x);
	}

	public override string FieldName {
		get {
			return "SM9P256V1Field";
		}
	}

	public override int FieldSize {
		get {
			return Q.BitLength();
		}
	}

	public override ECFieldElement Add(ECFieldElement b) {
		int[] z = ((int[])(object)Nat256.Create());
		Sm9p256v1Field.Add(x, ((Sm9p256v1FieldElement)b).x, z);
		return new Sm9p256v1FieldElement(z);
	}

	public override ECFieldElement AddOne() {
		int[] z = ((int[])(object)Nat256.Create());
		Sm9p256v1Field.Add(x, Sm9p256v1Field.ONE, z);
		return new Sm9p256v1FieldElement(z);
	}

	public override ECFieldElement Subtract(ECFieldElement b) {
		int[] z = ((int[])(object)Nat256.Create());
		Sm9p256v1Field.Subtract(x, ((Sm9p256v1FieldElement)b).x, z);
		return new Sm9p256v1FieldElement(z);
	}

	public override ECFieldElement Multiply(ECFieldElement b) {
		int[] z = ((int[])(object)Nat256.Create());
		Sm9p256v1Field.Multiply(x, ((Sm9p256v1FieldElement)b).x, z);
		return new Sm9p256v1FieldElement(z);
	}

	public override ECFieldElement Divide(ECFieldElement b) {
		int[] z = ((int[])(object)Nat256.Create());
		Sm9p256v1Field.Inv(((Sm9p256v1FieldElement)b).x, z);
		Sm9p256v1Field.Multiply(z, x, z);
		return new Sm9p256v1FieldElement(z);
	}

	public override ECFieldElement Negate() {
		int[] z = ((int[])(object)Nat256.Create());
		Sm9p256v1Field.Negate(x, z);
		return new Sm9p256v1FieldElement(z);
	}

	public override ECFieldElement Square() {
		int[] z = ((int[])(object)Nat256.Create());
		Sm9p256v1Field.Square(x, z);
		return new Sm9p256v1FieldElement(z);
	}

	public override ECFieldElement Invert() {
		int[] z = ((int[])(object)Nat256.Create());
		Sm9p256v1Field.Inv(x, z);
		return new Sm9p256v1FieldElement(z);
	}

	/// <summary>
	/// SM9 G1 uses only the uncompressed point encoding (0x04 || x || y), so square
	/// roots (needed only for compressed-point decoding) are not implemented for this
	/// internal curve, and <see cref="Sm9p256v1Point"/> refuses to write the compressed form the
	/// curve could not read back. The SM9 prime is q = 5 mod 8, so a root would take a single
	/// exponentiation by Atkin's method rather than the simple exponent SM2 uses for its
	/// q = 3 mod 4 prime. Returns null (no root available).
	/// </summary>
	public override ECFieldElement Sqrt() {
		return null;
	}

	public override bool Equals(object other) {
		if ((object)other == (object)this) {
			return true;
		}
		if (!(other is Sm9p256v1FieldElement)) {
			return false;
		}
		Sm9p256v1FieldElement o = (Sm9p256v1FieldElement)other;
		return Nat256.Eq((uint[])(object)(x), (uint[])(object)(o.x));
	}

	public override int GetHashCode() {
		return Q.GetHashCode() ^ Arrays.HashCode(x, 0, 8);
	}
}

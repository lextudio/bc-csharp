namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using AbstractECLookupTable = Org.BouncyCastle.Math.EC.AbstractECLookupTable;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using IECLookupTable = Org.BouncyCastle.Math.EC.IECLookupTable;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SecP521R1Curve : global::Org.BouncyCastle.Math.EC.AbstractFpCurve {
	public static readonly BigInteger q = SecP521R1FieldElement.Q;

	private const int SECP521R1_DEFAULT_COORDS = ECCurve.CoordJacobian;

	private static readonly ECFieldElement[] SECP521R1_AFFINE_ZS = new ECFieldElement[] { new SecP521R1FieldElement(IECConstants.One) };

	protected SecP521R1Point m_infinity;

	public SecP521R1Curve() : base(q) {
		this.m_infinity = new SecP521R1Point(this, null, null);
		this.m_a = FromBigInteger(new BigInteger(1, Hex.DecodeStrict("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC")));
		this.m_b = FromBigInteger(new BigInteger(1, Hex.DecodeStrict("0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00")));
		this.m_order = new BigInteger(1, Hex.DecodeStrict("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409"));
		this.m_cofactor = BigInteger.ValueOf(1);
		this.m_coord = SECP521R1_DEFAULT_COORDS;
	}

	protected override ECCurve CloneCurve() {
		return new SecP521R1Curve();
	}

	public override bool SupportsCoordinateSystem(int coord) {
		switch (coord) {
		case ECCurve.CoordJacobian:
			return true;
		default:
			return false;
		}
	}

	public override BigInteger Q {
		get {
			return q;
		}
	}

	public override int FieldElementEncodingLength {
		get {
			return 66;
		}
	}

	public override int FieldSize {
		get {
			return 521;
		}
	}

	public override ECFieldElement FromBigInteger(BigInteger x) {
		return new SecP521R1FieldElement(x);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y) {
		return new SecP521R1Point(this, x, y, SECP521R1_AFFINE_ZS);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) {
		return new SecP521R1Point(this, x, y, zs);
	}

	public override ECPoint Infinity {
		get {
			return m_infinity;
		}
	}

	internal sealed class AbstractECLookupTable_1 : AbstractECLookupTable {
		internal AbstractECLookupTable_1(SecP521R1Curve outer_, int val_len, int val_FE_INTS, int[] val_table) {
			this.outer_ = outer_;
			this.val_len = val_len;
			this.val_FE_INTS = val_FE_INTS;
			this.val_table = val_table;
		}

		public override int Size {
			get {
				return val_len;
			}
		}

		public override ECPoint Lookup(int index) {
			int[] x = ((int[])(object)Nat.Create(val_FE_INTS));
			int[] y = ((int[])(object)Nat.Create(val_FE_INTS));
			int pos = 0;
			for (int i = 0; i < val_len; ++i) {
				int MASK = ((i ^ index) - 1) >> 31;
				for (int j = 0; j < val_FE_INTS; ++j) {
					x[j] ^= val_table[pos + j] & MASK;
					y[j] ^= val_table[pos + val_FE_INTS + j] & MASK;
				}
				pos += (val_FE_INTS * 2);
			}
			return CreatePoint(x, y);
		}

		public override ECPoint LookupVar(int index) {
			int[] x = ((int[])(object)Nat.Create(val_FE_INTS));
			int[] y = ((int[])(object)Nat.Create(val_FE_INTS));
			int pos = index * val_FE_INTS * 2;
			for (int j = 0; j < val_FE_INTS; ++j) {
				x[j] ^= val_table[pos + j];
				y[j] ^= val_table[pos + val_FE_INTS + j];
			}
			return CreatePoint(x, y);
		}

		internal ECPoint CreatePoint(int[] x, int[] y) {
			return outer_.CreateRawPoint(new SecP521R1FieldElement((uint[])(object)(x)), new SecP521R1FieldElement((uint[])(object)(y)));
		}

		internal readonly int val_len;

		internal readonly int val_FE_INTS;

		internal readonly int[] val_table;

		internal readonly SecP521R1Curve outer_;
	}

	public override IECLookupTable CreateCacheSafeLookupTable(ECPoint[] points, int off, int len) {
		int FE_INTS = 17;
		int[] table = new int[len * FE_INTS * 2];
		{
			int pos = 0;
			for (int i = 0; i < len; ++i) {
				ECPoint p = points[off + i];
				Nat.Copy(FE_INTS, (uint[])(object)(((SecP521R1FieldElement)p.RawXCoord).x), 0, (uint[])(object)(table), pos);
				pos += FE_INTS;
				Nat.Copy(FE_INTS, (uint[])(object)(((SecP521R1FieldElement)p.RawYCoord).x), 0, (uint[])(object)(table), pos);
				pos += FE_INTS;
			}
		}
		return new AbstractECLookupTable_1(this, len, FE_INTS, table);
	}

	public override ECFieldElement RandomFieldElement(SecureRandom r) {
		int[] x = ((int[])(object)Nat.Create(17));
		SecP521R1Field.Random(r, (uint[])(object)(x));
		return new SecP521R1FieldElement((uint[])(object)(x));
	}

	public override ECFieldElement RandomFieldElementMult(SecureRandom r) {
		int[] x = ((int[])(object)Nat.Create(17));
		SecP521R1Field.RandomMult(r, (uint[])(object)(x));
		return new SecP521R1FieldElement((uint[])(object)(x));
	}
}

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
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SecP256R1Curve : global::Org.BouncyCastle.Math.EC.AbstractFpCurve {
	public static readonly BigInteger q = SecP256R1FieldElement.Q;

	private const int SECP256R1_DEFAULT_COORDS = ECCurve.CoordJacobian;

	private static readonly ECFieldElement[] SECP256R1_AFFINE_ZS = new ECFieldElement[] { new SecP256R1FieldElement(IECConstants.One) };

	protected SecP256R1Point m_infinity;

	public SecP256R1Curve() : base(q) {
		this.m_infinity = new SecP256R1Point(this, null, null);
		this.m_a = FromBigInteger(new BigInteger(1, Hex.DecodeStrict("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC")));
		this.m_b = FromBigInteger(new BigInteger(1, Hex.DecodeStrict("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B")));
		this.m_order = new BigInteger(1, Hex.DecodeStrict("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"));
		this.m_cofactor = BigInteger.ValueOf(1);
		this.m_coord = SECP256R1_DEFAULT_COORDS;
	}

	protected override ECCurve CloneCurve() {
		return new SecP256R1Curve();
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
			return 32;
		}
	}

	public override int FieldSize {
		get {
			return 256;
		}
	}

	public override ECFieldElement FromBigInteger(BigInteger x) {
		return new SecP256R1FieldElement(x);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y) {
		return new SecP256R1Point(this, x, y, SECP256R1_AFFINE_ZS);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) {
		return new SecP256R1Point(this, x, y, zs);
	}

	public override ECPoint Infinity {
		get {
			return m_infinity;
		}
	}

	internal sealed class AbstractECLookupTable_1 : AbstractECLookupTable {
		internal AbstractECLookupTable_1(SecP256R1Curve outer_, int val_len, int val_FE_INTS, int[] val_table) {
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
			int[] x = ((int[])(object)Nat256.Create());
			int[] y = ((int[])(object)Nat256.Create());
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
			int[] x = ((int[])(object)Nat256.Create());
			int[] y = ((int[])(object)Nat256.Create());
			int pos = index * val_FE_INTS * 2;
			for (int j = 0; j < val_FE_INTS; ++j) {
				x[j] = val_table[pos + j];
				y[j] = val_table[pos + val_FE_INTS + j];
			}
			return CreatePoint(x, y);
		}

		internal ECPoint CreatePoint(int[] x, int[] y) {
			return outer_.CreateRawPoint(new SecP256R1FieldElement((uint[])(object)(x)), new SecP256R1FieldElement((uint[])(object)(y)));
		}

		internal readonly int val_len;

		internal readonly int val_FE_INTS;

		internal readonly int[] val_table;

		internal readonly SecP256R1Curve outer_;
	}

	public override IECLookupTable CreateCacheSafeLookupTable(ECPoint[] points, int off, int len) {
		int FE_INTS = 8;
		int[] table = new int[len * FE_INTS * 2];
		{
			int pos = 0;
			for (int i = 0; i < len; ++i) {
				ECPoint p = points[off + i];
				Nat256.Copy((uint[])(object)(((SecP256R1FieldElement)p.RawXCoord).x), 0, (uint[])(object)(table), pos);
				pos += FE_INTS;
				Nat256.Copy((uint[])(object)(((SecP256R1FieldElement)p.RawYCoord).x), 0, (uint[])(object)(table), pos);
				pos += FE_INTS;
			}
		}
		return new AbstractECLookupTable_1(this, len, FE_INTS, table);
	}

	public override ECFieldElement RandomFieldElement(SecureRandom r) {
		int[] x = ((int[])(object)Nat256.Create());
		SecP256R1Field.Random(r, (uint[])(object)(x));
		return new SecP256R1FieldElement((uint[])(object)(x));
	}

	public override ECFieldElement RandomFieldElementMult(SecureRandom r) {
		int[] x = ((int[])(object)Nat256.Create());
		SecP256R1Field.RandomMult(r, (uint[])(object)(x));
		return new SecP256R1FieldElement((uint[])(object)(x));
	}
}

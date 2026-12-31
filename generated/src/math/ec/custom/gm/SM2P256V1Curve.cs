namespace Org.BouncyCastle.Math.EC.Custom.GM;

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

public partial class SM2P256V1Curve : global::Org.BouncyCastle.Math.EC.AbstractFpCurve {
	public static readonly BigInteger q = SM2P256V1FieldElement.Q;

	private const int SM2P256V1_DEFAULT_COORDS = ECCurve.CoordJacobian;

	private static readonly ECFieldElement[] SM2P256V1_AFFINE_ZS = new ECFieldElement[] { new SM2P256V1FieldElement(IECConstants.One) };

	protected SM2P256V1Point m_infinity;

	public SM2P256V1Curve() : base(q) {
		this.m_infinity = new SM2P256V1Point(this, null, null);
		this.m_a = FromBigInteger(new BigInteger(1, Hex.DecodeStrict("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC")));
		this.m_b = FromBigInteger(new BigInteger(1, Hex.DecodeStrict("28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93")));
		this.m_order = new BigInteger(1, Hex.DecodeStrict("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123"));
		this.m_cofactor = BigInteger.ValueOf(1);
		this.m_coord = SM2P256V1_DEFAULT_COORDS;
	}

	protected override ECCurve CloneCurve() {
		return new SM2P256V1Curve();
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

	public override int FieldSize {
		get {
			return q.BitLength();
		}
	}

	public override ECFieldElement FromBigInteger(BigInteger x) {
		return new SM2P256V1FieldElement(x);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y) {
		return new SM2P256V1Point(this, x, y);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) {
		return new SM2P256V1Point(this, x, y, zs);
	}

	public override ECPoint Infinity {
		get {
			return m_infinity;
		}
	}

	internal sealed class AbstractECLookupTable_1 : AbstractECLookupTable {
		internal AbstractECLookupTable_1(SM2P256V1Curve outer_, int val_len, int val_FE_INTS, int[] val_table) {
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
			return outer_.CreateRawPoint(new SM2P256V1FieldElement((uint[])(object)(x)), new SM2P256V1FieldElement((uint[])(object)(y)), SM2P256V1_AFFINE_ZS);
		}

		internal readonly int val_len;

		internal readonly int val_FE_INTS;

		internal readonly int[] val_table;

		internal readonly SM2P256V1Curve outer_;
	}

	public override IECLookupTable CreateCacheSafeLookupTable(ECPoint[] points, int off, int len) {
		int FE_INTS = 8;
		int[] table = new int[len * FE_INTS * 2];
		{
			int pos = 0;
			for (int i = 0; i < len; ++i) {
				ECPoint p = points[off + i];
				Nat256.Copy((uint[])(object)(((SM2P256V1FieldElement)p.RawXCoord).x), 0, (uint[])(object)(table), pos);
				pos += FE_INTS;
				Nat256.Copy((uint[])(object)(((SM2P256V1FieldElement)p.RawYCoord).x), 0, (uint[])(object)(table), pos);
				pos += FE_INTS;
			}
		}
		return new AbstractECLookupTable_1(this, len, FE_INTS, table);
	}

	public override ECFieldElement RandomFieldElement(SecureRandom r) {
		int[] x = ((int[])(object)Nat256.Create());
		SM2P256V1Field.Random(r, (uint[])(object)(x));
		return new SM2P256V1FieldElement((uint[])(object)(x));
	}

	public override ECFieldElement RandomFieldElementMult(SecureRandom r) {
		int[] x = ((int[])(object)Nat256.Create());
		SM2P256V1Field.RandomMult(r, (uint[])(object)(x));
		return new SM2P256V1FieldElement((uint[])(object)(x));
	}
}

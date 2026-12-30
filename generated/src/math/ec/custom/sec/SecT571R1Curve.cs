namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using AbstractECLookupTable = Org.BouncyCastle.Math.EC.AbstractECLookupTable;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECLookupTable = Org.BouncyCastle.Math.EC.ECLookupTable;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using Nat576 = Org.BouncyCastle.Math.Raw.Nat576;

public partial class SecT571R1Curve : global::Org.BouncyCastle.Math.EC.AbstractF2mCurve {
	private const int SECT571R1_DEFAULT_COORDS = ECCurve.COORD_LAMBDA_PROJECTIVE;

	private static readonly ECFieldElement[] SECT571R1_AFFINE_ZS = new ECFieldElement[] { new SecT571FieldElement(IECConstants.ONE) };

	protected SecT571R1Point m_infinity;

	internal static readonly SecT571FieldElement SecT571R1_B = new SecT571FieldElement(new BigInteger(1, Hex.DecodeStrict("02F40E7E2221F295DE297117B7F3D62F5C6A97FFCB8CEFF1CD6BA8CE4A9A18AD84FFABBD8EFA59332BE7AD6756A66E294AFD185A78FF12AA520E4DE739BACA0C7FFEFF7F2955727A")));

	internal static readonly SecT571FieldElement SecT571R1_B_SQRT = (SecT571FieldElement)SecT571R1_B.Sqrt();

	public SecT571R1Curve() : base(571, 2, 5, 10) {
		this.m_infinity = new SecT571R1Point(this, null, null);
		this.m_a = FromBigInteger(BigInteger.ValueOf(1));
		this.m_b = SecT571R1_B;
		this.m_order = new BigInteger(1, Hex.DecodeStrict("03FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE661CE18FF55987308059B186823851EC7DD9CA1161DE93D5174D66E8382E9BB2FE84E47"));
		this.m_cofactor = BigInteger.ValueOf(2);
		this.m_coord = SECT571R1_DEFAULT_COORDS;
	}

	protected override ECCurve CloneCurve() {
		return new SecT571R1Curve();
	}

	public override bool SupportsCoordinateSystem(int coord) {
		switch (coord) {
		case ECCurve.COORD_LAMBDA_PROJECTIVE:
			return true;
		default:
			return false;
		}
	}

	public override int FieldSize {
		get {
			return 571;
		}
	}

	public override ECFieldElement FromBigInteger(BigInteger x) {
		return new SecT571FieldElement(x);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y) {
		return new SecT571R1Point(this, x, y);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) {
		return new SecT571R1Point(this, x, y, zs);
	}

	public override ECPoint Infinity {
		get {
			return m_infinity;
		}
	}

	public override bool IsKoblitz {
		get {
			return false;
		}
	}

	public virtual int M {
		get {
			return 571;
		}
	}

	public virtual bool IsTrinomial {
		get {
			return false;
		}
	}

	public virtual int K1 {
		get {
			return 2;
		}
	}

	public virtual int K2 {
		get {
			return 5;
		}
	}

	public virtual int K3 {
		get {
			return 10;
		}
	}

	internal sealed class AbstractECLookupTable_1 : AbstractECLookupTable {
		internal AbstractECLookupTable_1(SecT571R1Curve outer_, int val_len, int val_FE_LONGS, long[] val_table) {
			this.outer_ = outer_;
			this.val_len = val_len;
			this.val_FE_LONGS = val_FE_LONGS;
			this.val_table = val_table;
		}

		public override int Size {
			get {
				return val_len;
			}
		}

		public override ECPoint Lookup(int index) {
			long[] x = ((long[])(object)Nat576.Create64());
			long[] y = ((long[])(object)Nat576.Create64());
			int pos = 0;
			for (int i = 0; i < val_len; ++i) {
				long MASK = ((i ^ index) - 1) >> 31;
				for (int j = 0; j < val_FE_LONGS; ++j) {
					x[j] ^= val_table[pos + j] & MASK;
					y[j] ^= val_table[pos + val_FE_LONGS + j] & MASK;
				}
				pos += (val_FE_LONGS * 2);
			}
			return CreatePoint(x, y);
		}

		public override ECPoint LookupVar(int index) {
			long[] x = ((long[])(object)Nat576.Create64());
			long[] y = ((long[])(object)Nat576.Create64());
			int pos = index * val_FE_LONGS * 2;
			for (int j = 0; j < val_FE_LONGS; ++j) {
				x[j] = val_table[pos + j];
				y[j] = val_table[pos + val_FE_LONGS + j];
			}
			return CreatePoint(x, y);
		}

		internal ECPoint CreatePoint(long[] x, long[] y) {
			return outer_.CreateRawPoint(new SecT571FieldElement((ulong[])(object)(x)), new SecT571FieldElement((ulong[])(object)(y)), SECT571R1_AFFINE_ZS);
		}

		internal readonly int val_len;

		internal readonly int val_FE_LONGS;

		internal readonly long[] val_table;

		internal readonly SecT571R1Curve outer_;
	}

	public override ECLookupTable CreateCacheSafeLookupTable(ECPoint[] points, int off, int len) {
		int FE_LONGS = 9;
		long[] table = new long[len * FE_LONGS * 2];
		{
			int pos = 0;
			for (int i = 0; i < len; ++i) {
				ECPoint p = points[off + i];
				Nat576.Copy64((ulong[])(object)(((SecT571FieldElement)p.RawXCoord).x), 0, (ulong[])(object)(table), pos);
				pos += FE_LONGS;
				Nat576.Copy64((ulong[])(object)(((SecT571FieldElement)p.RawYCoord).x), 0, (ulong[])(object)(table), pos);
				pos += FE_LONGS;
			}
		}
		return new AbstractECLookupTable_1(this, len, FE_LONGS, table);
	}
}

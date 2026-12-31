namespace Org.BouncyCastle.Math.EC.Custom.Sec;

using Org.BouncyCastle.Sharpen;
using AbstractECLookupTable = Org.BouncyCastle.Math.EC.AbstractECLookupTable;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using IECLookupTable = Org.BouncyCastle.Math.EC.IECLookupTable;
using IECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.IECMultiplier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using Nat448 = Org.BouncyCastle.Math.Raw.Nat448;
using WTauNafMultiplier = Org.BouncyCastle.Math.EC.Multiplier.WTauNafMultiplier;

public partial class SecT409K1Curve : global::Org.BouncyCastle.Math.EC.AbstractF2mCurve {
	private const int SECT409K1_DEFAULT_COORDS = ECCurve.CoordLambdaProjective;

	private static readonly ECFieldElement[] SECT409K1_AFFINE_ZS = new ECFieldElement[] { new SecT409FieldElement(IECConstants.One) };

	protected SecT409K1Point m_infinity;

	public SecT409K1Curve() : base(409, 87, 0, 0) {
		this.m_infinity = new SecT409K1Point(this, null, null);
		this.m_a = FromBigInteger(BigInteger.ValueOf(0));
		this.m_b = FromBigInteger(BigInteger.ValueOf(1));
		this.m_order = new BigInteger(1, Hex.DecodeStrict("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE5F83B2D4EA20400EC4557D5ED3E3E7CA5B4B5C83B8E01E5FCF"));
		this.m_cofactor = BigInteger.ValueOf(4);
		this.m_coord = SECT409K1_DEFAULT_COORDS;
	}

	protected override ECCurve CloneCurve() {
		return new SecT409K1Curve();
	}

	public override bool SupportsCoordinateSystem(int coord) {
		switch (coord) {
		case ECCurve.CoordLambdaProjective:
			return true;
		default:
			return false;
		}
	}

	protected override IECMultiplier CreateDefaultMultiplier() {
		return new WTauNafMultiplier();
	}

	public override int FieldSize {
		get {
			return 409;
		}
	}

	public override ECFieldElement FromBigInteger(BigInteger x) {
		return new SecT409FieldElement(x);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y) {
		return new SecT409K1Point(this, x, y);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) {
		return new SecT409K1Point(this, x, y, zs);
	}

	public override ECPoint Infinity {
		get {
			return m_infinity;
		}
	}

	public override bool IsKoblitz {
		get {
			return true;
		}
	}

	public virtual int M {
		get {
			return 409;
		}
	}

	public virtual bool IsTrinomial {
		get {
			return true;
		}
	}

	public virtual int K1 {
		get {
			return 87;
		}
	}

	public virtual int K2 {
		get {
			return 0;
		}
	}

	public virtual int K3 {
		get {
			return 0;
		}
	}

	internal sealed class AbstractECLookupTable_1 : AbstractECLookupTable {
		internal AbstractECLookupTable_1(SecT409K1Curve outer_, int val_len, int val_FE_LONGS, long[] val_table) {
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
			long[] x = ((long[])(object)Nat448.Create64());
			long[] y = ((long[])(object)Nat448.Create64());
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
			long[] x = ((long[])(object)Nat448.Create64());
			long[] y = ((long[])(object)Nat448.Create64());
			int pos = index * val_FE_LONGS * 2;
			for (int j = 0; j < val_FE_LONGS; ++j) {
				x[j] = val_table[pos + j];
				y[j] = val_table[pos + val_FE_LONGS + j];
			}
			return CreatePoint(x, y);
		}

		internal ECPoint CreatePoint(long[] x, long[] y) {
			return outer_.CreateRawPoint(new SecT409FieldElement((ulong[])(object)(x)), new SecT409FieldElement((ulong[])(object)(y)), SECT409K1_AFFINE_ZS);
		}

		internal readonly int val_len;

		internal readonly int val_FE_LONGS;

		internal readonly long[] val_table;

		internal readonly SecT409K1Curve outer_;
	}

	public override IECLookupTable CreateCacheSafeLookupTable(ECPoint[] points, int off, int len) {
		int FE_LONGS = 7;
		long[] table = new long[len * FE_LONGS * 2];
		{
			int pos = 0;
			for (int i = 0; i < len; ++i) {
				ECPoint p = points[off + i];
				Nat448.Copy64((ulong[])(object)(((SecT409FieldElement)p.RawXCoord).x), 0, (ulong[])(object)(table), pos);
				pos += FE_LONGS;
				Nat448.Copy64((ulong[])(object)(((SecT409FieldElement)p.RawYCoord).x), 0, (ulong[])(object)(table), pos);
				pos += FE_LONGS;
			}
		}
		return new AbstractECLookupTable_1(this, len, FE_LONGS, table);
	}
}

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
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;
using WTauNafMultiplier = Org.BouncyCastle.Math.EC.Multiplier.WTauNafMultiplier;

public partial class SecT233K1Curve : global::Org.BouncyCastle.Math.EC.AbstractF2mCurve {
	private const int SECT233K1_DEFAULT_COORDS = ECCurve.CoordLambdaProjective;

	private static readonly ECFieldElement[] SECT233K1_AFFINE_ZS = new ECFieldElement[] { new SecT233FieldElement(IECConstants.One) };

	protected SecT233K1Point m_infinity;

	public SecT233K1Curve() : base(233, 74, 0, 0) {
		this.m_infinity = new SecT233K1Point(this, null, null);
		this.m_a = FromBigInteger(BigInteger.ValueOf(0));
		this.m_b = FromBigInteger(BigInteger.ValueOf(1));
		this.m_order = new BigInteger(1, Hex.DecodeStrict("8000000000000000000000000000069D5BB915BCD46EFB1AD5F173ABDF"));
		this.m_cofactor = BigInteger.ValueOf(4);
		this.m_coord = SECT233K1_DEFAULT_COORDS;
	}

	protected override ECCurve CloneCurve() {
		return new SecT233K1Curve();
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
			return 233;
		}
	}

	public override ECFieldElement FromBigInteger(BigInteger x) {
		return new SecT233FieldElement(x);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y) {
		return new SecT233K1Point(this, x, y);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) {
		return new SecT233K1Point(this, x, y, zs);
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
			return 233;
		}
	}

	public virtual bool IsTrinomial {
		get {
			return true;
		}
	}

	public virtual int K1 {
		get {
			return 74;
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
		internal AbstractECLookupTable_1(SecT233K1Curve outer_, int val_len, int val_FE_LONGS, long[] val_table) {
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
			long[] x = ((long[])(object)Nat256.Create64());
			long[] y = ((long[])(object)Nat256.Create64());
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
			long[] x = ((long[])(object)Nat256.Create64());
			long[] y = ((long[])(object)Nat256.Create64());
			int pos = index * val_FE_LONGS * 2;
			for (int j = 0; j < val_FE_LONGS; ++j) {
				x[j] = val_table[pos + j];
				y[j] = val_table[pos + val_FE_LONGS + j];
			}
			return CreatePoint(x, y);
		}

		internal ECPoint CreatePoint(long[] x, long[] y) {
			return outer_.CreateRawPoint(new SecT233FieldElement((ulong[])(object)(x)), new SecT233FieldElement((ulong[])(object)(y)), SECT233K1_AFFINE_ZS);
		}

		internal readonly int val_len;

		internal readonly int val_FE_LONGS;

		internal readonly long[] val_table;

		internal readonly SecT233K1Curve outer_;
	}

	public override IECLookupTable CreateCacheSafeLookupTable(ECPoint[] points, int off, int len) {
		int FE_LONGS = 4;
		long[] table = new long[len * FE_LONGS * 2];
		{
			int pos = 0;
			for (int i = 0; i < len; ++i) {
				ECPoint p = points[off + i];
				Nat256.Copy64((ulong[])(object)(((SecT233FieldElement)p.RawXCoord).x), 0, (ulong[])(object)(table), pos);
				pos += FE_LONGS;
				Nat256.Copy64((ulong[])(object)(((SecT233FieldElement)p.RawYCoord).x), 0, (ulong[])(object)(table), pos);
				pos += FE_LONGS;
			}
		}
		return new AbstractECLookupTable_1(this, len, FE_LONGS, table);
	}
}

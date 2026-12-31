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
using Nat576 = Org.BouncyCastle.Math.Raw.Nat576;
using WTauNafMultiplier = Org.BouncyCastle.Math.EC.Multiplier.WTauNafMultiplier;

public partial class SecT571K1Curve : global::Org.BouncyCastle.Math.EC.AbstractF2mCurve {
	private const int SECT571K1_DEFAULT_COORDS = ECCurve.CoordLambdaProjective;

	private static readonly ECFieldElement[] SECT571K1_AFFINE_ZS = new ECFieldElement[] { new SecT571FieldElement(IECConstants.One) };

	protected SecT571K1Point m_infinity;

	public SecT571K1Curve() : base(571, 2, 5, 10) {
		this.m_infinity = new SecT571K1Point(this, null, null);
		this.m_a = FromBigInteger(BigInteger.ValueOf(0));
		this.m_b = FromBigInteger(BigInteger.ValueOf(1));
		this.m_order = new BigInteger(1, Hex.DecodeStrict("020000000000000000000000000000000000000000000000000000000000000000000000131850E1F19A63E4B391A8DB917F4138B630D84BE5D639381E91DEB45CFE778F637C1001"));
		this.m_cofactor = BigInteger.ValueOf(4);
		this.m_coord = SECT571K1_DEFAULT_COORDS;
	}

	protected override ECCurve CloneCurve() {
		return new SecT571K1Curve();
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
			return 571;
		}
	}

	public override ECFieldElement FromBigInteger(BigInteger x) {
		return new SecT571FieldElement(x);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y) {
		return new SecT571K1Point(this, x, y);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) {
		return new SecT571K1Point(this, x, y, zs);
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
		internal AbstractECLookupTable_1(SecT571K1Curve outer_, int val_len, int val_FE_LONGS, long[] val_table) {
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
			return outer_.CreateRawPoint(new SecT571FieldElement((ulong[])(object)(x)), new SecT571FieldElement((ulong[])(object)(y)), SECT571K1_AFFINE_ZS);
		}

		internal readonly int val_len;

		internal readonly int val_FE_LONGS;

		internal readonly long[] val_table;

		internal readonly SecT571K1Curve outer_;
	}

	public override IECLookupTable CreateCacheSafeLookupTable(ECPoint[] points, int off, int len) {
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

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
using Nat320 = Org.BouncyCastle.Math.Raw.Nat320;

public partial class SecT283R1Curve : global::Org.BouncyCastle.Math.EC.AbstractF2mCurve {
	private const int SECT283R1_DEFAULT_COORDS = ECCurve.COORD_LAMBDA_PROJECTIVE;

	private static readonly ECFieldElement[] SECT283R1_AFFINE_ZS = new ECFieldElement[] { new SecT283FieldElement(IECConstants.ONE) };

	protected SecT283R1Point m_infinity;

	public SecT283R1Curve() : base(283, 5, 7, 12) {
		this.m_infinity = new SecT283R1Point(this, null, null);
		this.m_a = FromBigInteger(BigInteger.ValueOf(1));
		this.m_b = FromBigInteger(new BigInteger(1, Hex.DecodeStrict("027B680AC8B8596DA5A4AF8A19A0303FCA97FD7645309FA2A581485AF6263E313B79A2F5")));
		this.m_order = new BigInteger(1, Hex.DecodeStrict("03FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEF90399660FC938A90165B042A7CEFADB307"));
		this.m_cofactor = BigInteger.ValueOf(2);
		this.m_coord = SECT283R1_DEFAULT_COORDS;
	}

	protected override ECCurve CloneCurve() {
		return new SecT283R1Curve();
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
			return 283;
		}
	}

	public override ECFieldElement FromBigInteger(BigInteger x) {
		return new SecT283FieldElement(x);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y) {
		return new SecT283R1Point(this, x, y);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) {
		return new SecT283R1Point(this, x, y, zs);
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
			return 283;
		}
	}

	public virtual bool IsTrinomial {
		get {
			return false;
		}
	}

	public virtual int K1 {
		get {
			return 5;
		}
	}

	public virtual int K2 {
		get {
			return 7;
		}
	}

	public virtual int K3 {
		get {
			return 12;
		}
	}

	internal sealed class AbstractECLookupTable_1 : AbstractECLookupTable {
		internal AbstractECLookupTable_1(SecT283R1Curve outer_, int val_len, int val_FE_LONGS, long[] val_table) {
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
			long[] x = ((long[])(object)Nat320.Create64());
			long[] y = ((long[])(object)Nat320.Create64());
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
			long[] x = ((long[])(object)Nat320.Create64());
			long[] y = ((long[])(object)Nat320.Create64());
			int pos = index * val_FE_LONGS * 2;
			for (int j = 0; j < val_FE_LONGS; ++j) {
				x[j] = val_table[pos + j];
				y[j] = val_table[pos + val_FE_LONGS + j];
			}
			return CreatePoint(x, y);
		}

		internal ECPoint CreatePoint(long[] x, long[] y) {
			return outer_.CreateRawPoint(new SecT283FieldElement((ulong[])(object)(x)), new SecT283FieldElement((ulong[])(object)(y)), SECT283R1_AFFINE_ZS);
		}

		internal readonly int val_len;

		internal readonly int val_FE_LONGS;

		internal readonly long[] val_table;

		internal readonly SecT283R1Curve outer_;
	}

	public override ECLookupTable CreateCacheSafeLookupTable(ECPoint[] points, int off, int len) {
		int FE_LONGS = 5;
		long[] table = new long[len * FE_LONGS * 2];
		{
			int pos = 0;
			for (int i = 0; i < len; ++i) {
				ECPoint p = points[off + i];
				Nat320.Copy64((ulong[])(object)(((SecT283FieldElement)p.RawXCoord).x), 0, (ulong[])(object)(table), pos);
				pos += FE_LONGS;
				Nat320.Copy64((ulong[])(object)(((SecT283FieldElement)p.RawYCoord).x), 0, (ulong[])(object)(table), pos);
				pos += FE_LONGS;
			}
		}
		return new AbstractECLookupTable_1(this, len, FE_LONGS, table);
	}
}

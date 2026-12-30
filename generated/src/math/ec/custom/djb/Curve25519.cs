namespace Org.BouncyCastle.Math.EC.Custom.Djb;

using Org.BouncyCastle.Sharpen;
using AbstractECLookupTable = Org.BouncyCastle.Math.EC.AbstractECLookupTable;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECFieldElement = Org.BouncyCastle.Math.EC.ECFieldElement;
using ECLookupTable = Org.BouncyCastle.Math.EC.ECLookupTable;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using Nat256 = Org.BouncyCastle.Math.Raw.Nat256;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class Curve25519 : global::Org.BouncyCastle.Math.EC.AbstractFpCurve {
	public static readonly BigInteger q = Curve25519FieldElement.Q;

	private static readonly BigInteger C_a = new BigInteger(1, Hex.DecodeStrict("2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA984914A144"));

	private static readonly BigInteger C_b = new BigInteger(1, Hex.DecodeStrict("7B425ED097B425ED097B425ED097B425ED097B425ED097B4260B5E9C7710C864"));

	private const int CURVE25519_DEFAULT_COORDS = ECCurve.COORD_JACOBIAN_MODIFIED;

	private static readonly ECFieldElement[] CURVE25519_AFFINE_ZS = new ECFieldElement[] { new Curve25519FieldElement(IECConstants.ONE), new Curve25519FieldElement(C_a) };

	protected Curve25519Point infinity;

	public Curve25519() : base(q) {
		this.infinity = new Curve25519Point(this, null, null);
		this.m_a = FromBigInteger(C_a);
		this.m_b = FromBigInteger(C_b);
		this.m_order = new BigInteger(1, Hex.DecodeStrict("1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED"));
		this.m_cofactor = BigInteger.ValueOf(8);
		this.m_coord = CURVE25519_DEFAULT_COORDS;
	}

	protected override ECCurve CloneCurve() {
		return new Curve25519();
	}

	public override bool SupportsCoordinateSystem(int coord) {
		switch (coord) {
		case ECCurve.COORD_JACOBIAN_MODIFIED:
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
		return new Curve25519FieldElement(x);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y) {
		return new Curve25519Point(this, x, y);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) {
		return new Curve25519Point(this, x, y, zs);
	}

	public override ECPoint Infinity {
		get {
			return infinity;
		}
	}

	internal sealed class AbstractECLookupTable_1 : AbstractECLookupTable {
		internal AbstractECLookupTable_1(Curve25519 outer_, int val_len, int val_FE_INTS, int[] val_table) {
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
			return outer_.CreateRawPoint(new Curve25519FieldElement(x), new Curve25519FieldElement(y), CURVE25519_AFFINE_ZS);
		}

		internal readonly int val_len;

		internal readonly int val_FE_INTS;

		internal readonly int[] val_table;

		internal readonly Curve25519 outer_;
	}

	public override ECLookupTable CreateCacheSafeLookupTable(ECPoint[] points, int off, int len) {
		int FE_INTS = 8;
		int[] table = new int[len * FE_INTS * 2];
		{
			int pos = 0;
			for (int i = 0; i < len; ++i) {
				ECPoint p = points[off + i];
				Nat256.Copy((uint[])(object)(((Curve25519FieldElement)p.RawXCoord).x), 0, (uint[])(object)(table), pos);
				pos += FE_INTS;
				Nat256.Copy((uint[])(object)(((Curve25519FieldElement)p.RawYCoord).x), 0, (uint[])(object)(table), pos);
				pos += FE_INTS;
			}
		}
		return new AbstractECLookupTable_1(this, len, FE_INTS, table);
	}

	public override ECFieldElement RandomFieldElement(SecureRandom r) {
		int[] x = ((int[])(object)Nat256.Create());
		Curve25519Field.Random(r, x);
		return new Curve25519FieldElement(x);
	}

	public override ECFieldElement RandomFieldElementMult(SecureRandom r) {
		int[] x = ((int[])(object)Nat256.Create());
		Curve25519Field.RandomMult(r, x);
		return new Curve25519FieldElement(x);
	}
}

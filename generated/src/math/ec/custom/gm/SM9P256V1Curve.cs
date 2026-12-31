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

/// <summary>
/// The SM9 G1 curve E: y^2 = x^3 + 5 (a = 0) over the 256-bit Barreto-Naehrig base
/// field F_q (GM/T 0044.5-2016), backed by the constant-time Montgomery field
/// <see cref="Sm9p256v1Field"/>. This is the same custom-curve pattern as
/// <see cref="SM2P256V1Curve"/> but for a general (non-Solinas) prime; it is used only as
/// the G1 of the SM9 identity-based schemes and supports uncompressed points only.
/// </summary>
public partial class Sm9p256v1Curve : global::Org.BouncyCastle.Math.EC.AbstractFpCurve {
	public static readonly BigInteger q = Sm9p256v1FieldElement.Q;

	private const int SM9P256V1_DEFAULT_COORDS = ECCurve.CoordJacobian;

	private static readonly ECFieldElement[] SM9P256V1_AFFINE_ZS = new ECFieldElement[] { new Sm9p256v1FieldElement(IECConstants.One) };

	protected Sm9p256v1Point infinity;

	public Sm9p256v1Curve() : base(q) {
		this.infinity = new Sm9p256v1Point(this, null, null);
		this.m_a = FromBigInteger(IECConstants.Zero);
		this.m_b = FromBigInteger(BigInteger.ValueOf(5));
		this.m_order = new BigInteger(1, Hex.DecodeStrict("B640000002A3A6F1D603AB4FF58EC74449F2934B18EA8BEEE56EE19CD69ECF25"));
		this.m_cofactor = BigInteger.ValueOf(1);
		this.m_coord = SM9P256V1_DEFAULT_COORDS;
	}

	protected override ECCurve CloneCurve() {
		return new Sm9p256v1Curve();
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
		return new Sm9p256v1FieldElement(x);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y) {
		return new Sm9p256v1Point(this, x, y);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) {
		return new Sm9p256v1Point(this, x, y, zs);
	}

	public override ECPoint Infinity {
		get {
			return infinity;
		}
	}

	internal sealed class AbstractECLookupTable_1 : AbstractECLookupTable {
		internal AbstractECLookupTable_1(Sm9p256v1Curve outer_, int val_len, int val_FE_INTS, int[] val_table) {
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
			return outer_.CreateRawPoint(new Sm9p256v1FieldElement(x), new Sm9p256v1FieldElement(y), SM9P256V1_AFFINE_ZS);
		}

		internal readonly int val_len;

		internal readonly int val_FE_INTS;

		internal readonly int[] val_table;

		internal readonly Sm9p256v1Curve outer_;
	}

	public override IECLookupTable CreateCacheSafeLookupTable(ECPoint[] points, int off, int len) {
		int FE_INTS = 8;
		int[] table = new int[len * FE_INTS * 2];
		{
			int pos = 0;
			for (int i = 0; i < len; ++i) {
				ECPoint p = points[off + i];
				Nat256.Copy((uint[])(object)(((Sm9p256v1FieldElement)p.RawXCoord).x), 0, (uint[])(object)(table), pos);
				pos += FE_INTS;
				Nat256.Copy((uint[])(object)(((Sm9p256v1FieldElement)p.RawYCoord).x), 0, (uint[])(object)(table), pos);
				pos += FE_INTS;
			}
		}
		return new AbstractECLookupTable_1(this, len, FE_INTS, table);
	}

	// drawn on the fixed limbs, as SM2P256V1Curve does, rather than through the generic
	// ECCurve.AbstractFp route of two BigInteger draws, two conversions into Montgomery form and a
	// multiplication - ECPoint.normalize() takes one of these to blind every inversion
	public override ECFieldElement RandomFieldElement(SecureRandom r) {
		int[] x = ((int[])(object)Nat256.Create());
		Sm9p256v1Field.Random(r, x);
		return new Sm9p256v1FieldElement(x);
	}

	public override ECFieldElement RandomFieldElementMult(SecureRandom r) {
		int[] x = ((int[])(object)Nat256.Create());
		Sm9p256v1Field.RandomMult(r, x);
		return new Sm9p256v1FieldElement(x);
	}
}

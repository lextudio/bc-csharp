namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECEndomorphism = Org.BouncyCastle.Math.EC.Endo.ECEndomorphism;
using ECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.ECMultiplier;
using FiniteFields = Org.BouncyCastle.Math.Field.FiniteFields;
using GlvEndomorphism = Org.BouncyCastle.Math.EC.Endo.GlvEndomorphism;
using GlvMultiplier = Org.BouncyCastle.Math.EC.Multiplier.GlvMultiplier;
using IFiniteField = Org.BouncyCastle.Math.Field.IFiniteField;
using IPreCompCallback = Org.BouncyCastle.Math.EC.Multiplier.IPreCompCallback;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using PreCompInfo = Org.BouncyCastle.Math.EC.Multiplier.PreCompInfo;
using Primes = Org.BouncyCastle.Math.Primes;
using Properties = Org.BouncyCastle.Utilities.Properties;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using WNafL2RMultiplier = Org.BouncyCastle.Math.EC.Multiplier.WNafL2RMultiplier;
using WTauNafMultiplier = Org.BouncyCastle.Math.EC.Multiplier.WTauNafMultiplier;

/*
 * base class for an elliptic curve
 */
public abstract partial class ECCurve {
	public const int COORD_AFFINE = 0;

	public const int COORD_HOMOGENEOUS = 1;

	public const int COORD_JACOBIAN = 2;

	public const int COORD_JACOBIAN_CHUDNOVSKY = 3;

	public const int COORD_JACOBIAN_MODIFIED = 4;

	public const int COORD_LAMBDA_AFFINE = 5;

	public const int COORD_LAMBDA_PROJECTIVE = 6;

	public const int COORD_SKEWED = 7;

	public static int[] GetAllCoordinateSystems() {
		return new int[] { COORD_AFFINE, COORD_HOMOGENEOUS, COORD_JACOBIAN, COORD_JACOBIAN_CHUDNOVSKY, COORD_JACOBIAN_MODIFIED, COORD_LAMBDA_AFFINE, COORD_LAMBDA_PROJECTIVE, COORD_SKEWED };
	}

	public partial class Config {
		protected int coord;

		protected ECEndomorphism endomorphism;

		protected ECMultiplier multiplier;

		internal Config(ECCurve outer_, int coord, ECEndomorphism endomorphism, ECMultiplier multiplier) {
			this.outer_ = outer_;
			this.coord = coord;
			this.endomorphism = endomorphism;
			this.multiplier = multiplier;
		}

		public virtual ECCurve.Config SetCoordinateSystem(int coord) {
			this.coord = coord;
			return this;
		}

		public virtual ECCurve.Config SetEndomorphism(ECEndomorphism endomorphism) {
			this.endomorphism = endomorphism;
			return this;
		}

		public virtual ECCurve.Config SetMultiplier(ECMultiplier multiplier) {
			this.multiplier = multiplier;
			return this;
		}

		public virtual ECCurve Create() {
			if (!outer_.SupportsCoordinateSystem(coord)) {
				throw new System.InvalidOperationException("unsupported coordinate system");
			}
			ECCurve c = outer_.CloneCurve();
			if (c == this.outer_) {
				throw new System.InvalidOperationException("implementation returned current curve");
			}
			// NOTE: Synchronization added to keep FindBugs™ happy
			lock (c) {
				c.m_coord = coord;
				c.m_endomorphism = endomorphism;
				c.m_multiplier = multiplier;
			}
			return c;
		}

		internal readonly ECCurve outer_;
	}

	protected IFiniteField m_field;

	protected ECFieldElement m_a;

	protected ECFieldElement m_b;

	protected BigInteger m_order;

	protected BigInteger m_cofactor;

	protected int m_coord = COORD_AFFINE;

	protected ECEndomorphism m_endomorphism = null;

	protected ECMultiplier m_multiplier = null;

	protected ECCurve(IFiniteField @field) {
		this.m_field = @field;
	}

	public abstract int FieldSize { get; }

	/*
	 * Bound a declared subgroup order and cofactor by the field size. By Hasse's theorem the group has at most
	 * q + 1 + 2 * sqrt(q) points, so neither value can exceed the bit length of q plus one, which is fieldSize + 2
	 * bits for F2m (q = 2^m); larger values are rejected before any point arithmetic uses them.
	 */
	internal static void CheckOrderAndCofactor(int fieldSize, BigInteger order, BigInteger cofactor) {
		int maxBitLength = fieldSize + 2;
		if (order != null && order.BitLength() > maxBitLength) {
			throw new System.ArgumentException("EC curve order out of range");
		}
		if (cofactor != null && cofactor.BitLength() > maxBitLength) {
			throw new System.ArgumentException("EC curve cofactor out of range");
		}
	}

	public abstract ECFieldElement FromBigInteger(BigInteger x);

	public abstract bool IsValidFieldElement(BigInteger x);

	public abstract ECFieldElement RandomFieldElement(SecureRandom r);

	public abstract ECFieldElement RandomFieldElementMult(SecureRandom r);

	public virtual ECCurve.Config Configure() {
		lock (this) {
			return new ECCurve.Config(this, this.m_coord, this.m_endomorphism, this.m_multiplier);
		}
	}

	public virtual int FieldElementEncodingLength {
		get {
			return (FieldSize + 7) / 8;
		}
	}

	public virtual int GetAffinePointEncodingLength(bool compressed) {
		int fieldLength = FieldElementEncodingLength;
		return compressed ? 1 + fieldLength : 1 + fieldLength * 2;
	}

	public virtual ECPoint ValidatePoint(BigInteger x, BigInteger y) {
		ECPoint p = CreatePoint(x, y);
		if (!p.IsValid()) {
			throw new System.ArgumentException("Invalid point coordinates");
		}
		return p;
	}

	public virtual ECPoint CreatePoint(BigInteger x, BigInteger y) {
		return CreateRawPoint(FromBigInteger(x), FromBigInteger(y));
	}

	protected abstract ECCurve CloneCurve();

	protected internal abstract ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y);

	protected internal abstract ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y, ECFieldElement[] zs);

	protected virtual ECMultiplier CreateDefaultMultiplier() {
		if (m_endomorphism is GlvEndomorphism) {
			return new GlvMultiplier(this, (GlvEndomorphism)m_endomorphism);
		}
		return new WNafL2RMultiplier();
	}

	public virtual bool SupportsCoordinateSystem(int coord) {
		return coord == COORD_AFFINE;
	}

	public virtual PreCompInfo GetPreCompInfo(ECPoint point, string name) {
		CheckPoint(point);
		Hashtable<object, object> table;
		lock (point) {
			table = point.m_preCompTable;
		}
		if (null == table) {
			return null;
		}
		lock (table) {
			return (PreCompInfo)table.Get(name);
		}
	}

	/*
	 * Compute a <code>PreCompInfo</code> for a point on this curve, under a given name. Used by
	 * <code>ECMultiplier</code>s to save the precomputation for this <code>ECPoint</code> for use
	 * by subsequent multiplication.
	 *
	 * @param point
	 *            The <code>ECPoint</code> to store precomputations for.
	 * @param name
	 *            A <code>String</code> used to index precomputations of different types.
	 * @param callback
	 *            Called to calculate the <code>PreCompInfo</code>.
	 */
	public virtual PreCompInfo Precompute(ECPoint point, string name, IPreCompCallback callback) {
		CheckPoint(point);
		Hashtable<object, object> table;
		lock (point) {
			table = point.m_preCompTable;
			if (null == table) {
				point.m_preCompTable = table = new Hashtable<object, object>(4);
			}
		}
		lock (table) {
			PreCompInfo existing = (PreCompInfo)table.Get(name);
			PreCompInfo result = callback.Precompute(existing);
			if (result != existing) {
				table.Put(name, result);
			}
			return result;
		}
	}

	public virtual ECPoint ImportPoint(ECPoint p) {
		if (this == p.Curve) {
			return p;
		}
		if (p.IsInfinity) {
			return Infinity;
		}
		// TODO Default behaviour could be improved if the two curves have the same coordinate system by copying any Z coordinates.
		p = p.Normalize();
		return CreatePoint(p.XCoord.ToBigInteger(), p.YCoord.ToBigInteger());
	}

	/*
	 * Normalization ensures that any projective coordinate is 1, and therefore that the x, y
	 * coordinates reflect those of the equivalent point in an affine coordinate system. Where more
	 * than one point is to be normalized, this method will generally be more efficient than
	 * normalizing each point separately.
	 *
	 * @param points
	 *            An array of points that will be updated in place with their normalized versions,
	 *            where necessary
	 */
	public virtual void NormalizeAll(ECPoint[] points) {
		NormalizeAll(points, 0, points.Length, null);
	}

	/*
	 * Normalization ensures that any projective coordinate is 1, and therefore that the x, y
	 * coordinates reflect those of the equivalent point in an affine coordinate system. Where more
	 * than one point is to be normalized, this method will generally be more efficient than
	 * normalizing each point separately. An (optional) z-scaling factor can be applied; effectively
	 * each z coordinate is scaled by this value prior to normalization (but only one
	 * actual multiplication is needed).
	 *
	 * @param points
	 *            An array of points that will be updated in place with their normalized versions,
	 *            where necessary
	 * @param off
	 *            The start of the range of points to normalize
	 * @param len
	 *            The length of the range of points to normalize
	 * @param iso
	 *            The (optional) z-scaling factor - can be null
	 */
	public virtual void NormalizeAll(ECPoint[] points, int off, int len, ECFieldElement iso) {
		CheckPoints(points, off, len);
		switch (this.CoordinateSystem) {
		case COORD_AFFINE:
		case COORD_LAMBDA_AFFINE:
			{
				if (iso != null) {
					throw new System.ArgumentException("'iso' not valid for affine coordinates");
				}
				return;
			}
		}
		/*
		 * Figure out which of the points actually need to be normalized
		 */
		ECFieldElement[] zs = new ECFieldElement[len];
		int[] indices = new int[len];
		int count = 0;
		for (int i = 0; i < len; ++i) {
			ECPoint p = points[off + i];
			// Infinity has no Z coordinate to invert; with an iso it would otherwise be included.
			if (null != p && !p.IsInfinity && (iso != null || !p.IsNormalized())) {
				zs[count] = p.GetZCoord(0);
				indices[count++] = off + i;
			}
		}
		if (count == 0) {
			return;
		}
		ECAlgorithms.MontgomeryTrick(zs, 0, count, iso);
		for (int j = 0; j < count; ++j) {
			int index = indices[j];
			points[index] = points[index].Normalize(zs[j]);
		}
	}

	public abstract ECPoint Infinity { get; }

	public virtual IFiniteField Field {
		get {
			return m_field;
		}
	}

	public virtual ECFieldElement A {
		get {
			return m_a;
		}
	}

	public virtual ECFieldElement B {
		get {
			return m_b;
		}
	}

	public virtual BigInteger Order {
		get {
			return m_order;
		}
	}

	public virtual BigInteger Cofactor {
		get {
			return m_cofactor;
		}
	}

	public virtual int CoordinateSystem {
		get {
			return m_coord;
		}
	}

	protected abstract ECPoint DecompressPoint(int yTilde, BigInteger X1);

	public virtual ECEndomorphism GetEndomorphism() {
		return m_endomorphism;
	}

	/*
	 * Sets the default <code>ECMultiplier</code>, unless already set.
	 *
	 * We avoid synchronizing for performance reasons, so there is no uniqueness guarantee.
	 */
	public virtual ECMultiplier GetMultiplier() {
		if (this.m_multiplier == null) {
			this.m_multiplier = CreateDefaultMultiplier();
		}
		return this.m_multiplier;
	}

	/*
	 * Decode a point on this curve from its ASN.1 encoding. The different
	 * encodings are taken account of, including point compression for
	 * <code>F<sub>p</sub></code> (X9.62 s 4.2.1 pg 17).
	 * @return The decoded point.
	 */
	public virtual ECPoint DecodePoint(byte[] encoded) {
		ECPoint p = null;
		int expectedLength = FieldElementEncodingLength;
		if (encoded == null || encoded.Length < 1) {
			// An empty (or null) encoding must be reported as a malformed encoding, not leak an
			// ArrayIndexOutOfBoundsException out of the point decoder to every caller that decodes
			// an untrusted point (EC key parse, ECDH/ECIES/TLS ephemeral points).
			throw new System.ArgumentException("Invalid point encoding: empty");
		}
		byte type = encoded[0];
		switch (type) {
		case 0x00:
			// infinity
			{
				if (encoded.Length != 1) {
					throw new System.ArgumentException("Incorrect length for infinity encoding");
				}
				p = Infinity;
				break;
			}
		case 0x02:
		// compressed
		case 0x03:
			// compressed
			{
				if (encoded.Length != (expectedLength + 1)) {
					throw new System.ArgumentException("Incorrect length for compressed encoding");
				}
				int yTilde = type & 1;
				BigInteger X = BigIntegers.FromUnsignedByteArray(encoded, 1, expectedLength);
				p = DecompressPoint(yTilde, X);
				if (!p.ImplIsValid(true, true)) {
					throw new System.ArgumentException("Invalid point");
				}
				break;
			}
		case 0x04:
			// uncompressed
			{
				if (encoded.Length != (2 * expectedLength + 1)) {
					throw new System.ArgumentException("Incorrect length for uncompressed encoding");
				}
				BigInteger X = BigIntegers.FromUnsignedByteArray(encoded, 1, expectedLength);
				BigInteger Y = BigIntegers.FromUnsignedByteArray(encoded, 1 + expectedLength, expectedLength);
				p = ValidatePoint(X, Y);
				break;
			}
		case 0x06:
		// hybrid
		case 0x07:
			// hybrid
			{
				if (encoded.Length != (2 * expectedLength + 1)) {
					throw new System.ArgumentException("Incorrect length for hybrid encoding");
				}
				BigInteger X = BigIntegers.FromUnsignedByteArray(encoded, 1, expectedLength);
				BigInteger Y = BigIntegers.FromUnsignedByteArray(encoded, 1 + expectedLength, expectedLength);
				if (Y.TestBit(0) != (type == 0x07)) {
					throw new System.ArgumentException("Inconsistent Y coordinate in hybrid encoding");
				}
				p = ValidatePoint(X, Y);
				break;
			}
		default:
			throw new System.ArgumentException("Invalid point encoding type: 0x" + global::Org.BouncyCastle.Utilities.Strings.ToUpperCase(Integer.ToHexString(0x100 | (type & 0xFF)).Substring(1)));
		}
		if (type != 0x00 && p.IsInfinity) {
			throw new System.ArgumentException("Invalid infinity encoding");
		}
		return p;
	}

	internal sealed class AbstractECLookupTable_1 : AbstractECLookupTable {
		internal AbstractECLookupTable_1(ECCurve outer_, int val_len, int val_FE_BYTES, byte[] val_table) {
			this.outer_ = outer_;
			this.val_len = val_len;
			this.val_FE_BYTES = val_FE_BYTES;
			this.val_table = val_table;
		}

		public override int Size {
			get {
				return val_len;
			}
		}

		public override ECPoint Lookup(int index) {
			byte[] x = new byte[val_FE_BYTES];
			byte[] y = new byte[val_FE_BYTES];
			int pos = 0;
			for (int i = 0; i < val_len; ++i) {
				int MASK = ((i ^ index) - 1) >> 31;
				for (int j = 0; j < val_FE_BYTES; ++j) {
					x[j] = unchecked((byte)(x[j] ^ ((sbyte)val_table[pos + j] & MASK)));
					y[j] = unchecked((byte)(y[j] ^ ((sbyte)val_table[pos + val_FE_BYTES + j] & MASK)));
				}
				pos += (val_FE_BYTES * 2);
			}
			return CreatePoint(x, y);
		}

		public override ECPoint LookupVar(int index) {
			byte[] x = new byte[val_FE_BYTES];
			byte[] y = new byte[val_FE_BYTES];
			int pos = index * val_FE_BYTES * 2;
			for (int j = 0; j < val_FE_BYTES; ++j) {
				x[j] = val_table[pos + j];
				y[j] = val_table[pos + val_FE_BYTES + j];
			}
			return CreatePoint(x, y);
		}

		internal ECPoint CreatePoint(byte[] x, byte[] y) {
			return outer_.CreateRawPoint(outer_.FromBigInteger(new BigInteger(1, x)), outer_.FromBigInteger(new BigInteger(1, y)));
		}

		internal readonly int val_len;

		internal readonly int val_FE_BYTES;

		internal readonly byte[] val_table;

		internal readonly ECCurve outer_;
	}

	/*
	 * Create a cache-safe lookup table for the specified sequence of points. All the points MUST
	 * belong to this {@link ECCurve} instance, and MUST already be normalized.
	 */
	public virtual ECLookupTable CreateCacheSafeLookupTable(ECPoint[] points, int off, int len) {
		int FE_BYTES = FieldElementEncodingLength;
		byte[] table = new byte[len * FE_BYTES * 2];
		int pos = 0;
		for (int i = 0; i < len; ++i) {
			ECPoint p = points[off + i];
			p.RawXCoord.EncodeTo(table, pos);
			pos += FE_BYTES;
			p.RawYCoord.EncodeTo(table, pos);
			pos += FE_BYTES;
		}
		return new AbstractECLookupTable_1(this, len, FE_BYTES, table);
	}

	protected virtual void CheckPoint(ECPoint point) {
		if (null == point || (this != point.Curve)) {
			throw new System.ArgumentException("'point' must be non-null and on this curve");
		}
	}

	protected virtual void CheckPoints(ECPoint[] points) {
		CheckPoints(points, 0, points.Length);
	}

	protected virtual void CheckPoints(ECPoint[] points, int off, int len) {
		if (points == null) {
			throw new System.ArgumentException("'points' cannot be null");
		}
		if (off < 0 || len < 0 || (off > (points.Length - len))) {
			throw new System.ArgumentException("invalid range specified for 'points'");
		}
		for (int i = 0; i < len; ++i) {
			ECPoint point = points[off + i];
			if (null != point && this != point.Curve) {
				throw new System.ArgumentException("'points' entries must be null or on this curve");
			}
		}
	}

	public virtual bool Equals(ECCurve other) {
		return this == other || (null != other && Field.Equals(other.Field) && A.ToBigInteger().Equals(other.A.ToBigInteger()) && B.ToBigInteger().Equals(other.B.ToBigInteger()));
	}

	public override bool Equals(object obj) {
		return (object)this == (object)obj || (obj is ECCurve && Equals((ECCurve)obj));
	}

	public override int GetHashCode() {
		return Field.GetHashCode() ^ Integers.RotateLeft(A.ToBigInteger().GetHashCode(), 8) ^ Integers.RotateLeft(B.ToBigInteger().GetHashCode(), 16);
	}

	internal static int GetNumberOfIterations(int bits, int certainty) {
		/*
		 * NOTE: We enforce a minimum 'certainty' of 100 for bits >= 1024 (else 80). Where the
		 * certainty is higher than the FIPS 186-4 tables (C.2/C.3) cater to, extra iterations
		 * are added at the "worst case rate" for the excess.
		 */
		if (bits >= 1536) {
			return certainty <= 100 ? 3 : certainty <= 128 ? 4 : 4 + (certainty - 128 + 1) / 2;
		}
		else if (bits >= 1024) {
			return certainty <= 100 ? 4 : certainty <= 112 ? 5 : 5 + (certainty - 112 + 1) / 2;
		}
		else if (bits >= 512) {
			return certainty <= 80 ? 5 : certainty <= 100 ? 7 : 7 + (certainty - 100 + 1) / 2;
		}
		else {
			return certainty <= 80 ? 40 : 40 + (certainty - 80 + 1) / 2;
		}
	}
}

public abstract partial class AbstractFpCurve : ECCurve {
	protected AbstractFpCurve(BigInteger q) : base(FiniteFields.GetPrimeField(q)) {
	}

	public virtual BigInteger Q {
		get {
			return Field.Characteristic;
		}
	}

	public override bool IsValidFieldElement(BigInteger x) {
		return x != null && x.Signum() >= 0 && x.CompareTo(Q) < 0;
	}

	public override ECFieldElement RandomFieldElement(SecureRandom r) {
		/*
		 * NOTE: BigInteger comparisons in the rejection sampling are not constant-time, so we
		 * use the product of two independent elements to mitigate side-channels.
		 */
		BigInteger p = Q;
		ECFieldElement fe1 = FromBigInteger(ImplRandomFieldElement(r, p));
		ECFieldElement fe2 = FromBigInteger(ImplRandomFieldElement(r, p));
		return fe1.Multiply(fe2);
	}

	public override ECFieldElement RandomFieldElementMult(SecureRandom r) {
		/*
		 * NOTE: BigInteger comparisons in the rejection sampling are not constant-time, so we
		 * use the product of two independent elements to mitigate side-channels.
		 */
		BigInteger p = Q;
		ECFieldElement fe1 = FromBigInteger(ImplRandomFieldElementMult(r, p));
		ECFieldElement fe2 = FromBigInteger(ImplRandomFieldElementMult(r, p));
		return fe1.Multiply(fe2);
	}

	protected override ECPoint DecompressPoint(int yTilde, BigInteger X1) {
		ECFieldElement x = this.FromBigInteger(X1);
		ECFieldElement rhs = x.Square().Add(this.m_a).Multiply(x).Add(this.m_b);
		ECFieldElement y = rhs.Sqrt();
		/*
		 * If y is not a square, then we haven't got a point on the curve
		 */
		if (y == null) {
			throw new System.ArgumentException("Invalid point compression");
		}
		if (y.TestBitZero() != (yTilde == 1)) {
			// Use the other root
			y = y.Negate();
		}
		return this.CreateRawPoint(x, y);
	}

	internal static BigInteger ImplRandomFieldElement(SecureRandom r, BigInteger p) {
		BigInteger x;
		do {
			x = BigIntegers.CreateRandomBigInteger(p.BitLength(), r);
		} while (x.CompareTo(p) >= 0);
		return x;
	}

	internal static BigInteger ImplRandomFieldElementMult(SecureRandom r, BigInteger p) {
		BigInteger x;
		do {
			x = BigIntegers.CreateRandomBigInteger(p.BitLength(), r);
		} while (x.Signum() <= 0 || x.CompareTo(p) >= 0);
		return x;
	}
}

/*
 * Elliptic curve over Fp
 */
public partial class FpCurve : global::Org.BouncyCastle.Math.EC.AbstractFpCurve {
	internal const int FP_DEFAULT_COORDS = COORD_JACOBIAN_MODIFIED;

	internal static readonly Set<BigInteger> knownQs = Collections.SynchronizedSet<BigInteger>(new HashSet<BigInteger>());

	internal static readonly BigIntegers.Cache validatedQs = new BigIntegers.Cache();

	internal BigInteger m_q;

	internal BigInteger m_r;

	internal FpPoint m_infinity;

	/*
	 * @deprecated use constructor taking order/cofactor
	 */
	public FpCurve(BigInteger q, BigInteger a, BigInteger b) : this(q, a, b, null, null) {
	}

	public FpCurve(BigInteger q, BigInteger a, BigInteger b, BigInteger order, BigInteger cofactor) : this(q, a, b, order, cofactor, false) {
	}

	public FpCurve(BigInteger q, BigInteger a, BigInteger b, BigInteger order, BigInteger cofactor, bool isInternal) : base(q) {
		if (isInternal) {
			knownQs.Add(q);
		}
		else if (knownQs.Contains(q) || validatedQs.Contains(q)) {
			// No need to validate
		}
		else {
			int maxBitLength = Properties.AsInteger("org.bouncycastle.ec.fp_max_size", 1042);
			// 2 * 521
			int certainty = Properties.AsInteger("org.bouncycastle.ec.fp_certainty", 100);
			int qBitLength = q.BitLength();
			if (maxBitLength < qBitLength) {
				throw new System.ArgumentException("Fp q value out of range");
			}
			if (Primes.HasAnySmallFactors(q) || !Primes.IsMRProbablePrime(q, CryptoServicesRegistrar.GetSecureRandom(), ECCurve.GetNumberOfIterations(qBitLength, certainty))) {
				throw new System.ArgumentException("Fp q value not prime");
			}
			validatedQs.Add(q);
		}
		this.m_q = q;
		this.m_r = FpFieldElement.CalculateResidue(q);
		this.m_infinity = new FpPoint(this, null, null);
		ECCurve.CheckOrderAndCofactor(q.BitLength(), order, cofactor);
		this.m_a = FromBigInteger(a);
		this.m_b = FromBigInteger(b);
		this.m_order = order;
		this.m_cofactor = cofactor;
		this.m_coord = FP_DEFAULT_COORDS;
	}

	protected FpCurve(BigInteger q, BigInteger r, ECFieldElement a, ECFieldElement b, BigInteger order, BigInteger cofactor) : base(q) {
		this.m_q = q;
		this.m_r = r;
		this.m_infinity = new FpPoint(this, null, null);
		this.m_a = a;
		this.m_b = b;
		this.m_order = order;
		this.m_cofactor = cofactor;
		this.m_coord = FP_DEFAULT_COORDS;
	}

	protected override ECCurve CloneCurve() {
		return new global::Org.BouncyCastle.Math.EC.FpCurve(this.m_q, this.m_r, this.m_a, this.m_b, this.m_order, this.m_cofactor);
	}

	public override bool SupportsCoordinateSystem(int coord) {
		switch (coord) {
		case COORD_AFFINE:
		case COORD_HOMOGENEOUS:
		case COORD_JACOBIAN:
		case COORD_JACOBIAN_MODIFIED:
			return true;
		default:
			return false;
		}
	}

	public override BigInteger Q {
		get {
			return m_q;
		}
	}

	public override int FieldSize {
		get {
			return m_q.BitLength();
		}
	}

	public override ECFieldElement FromBigInteger(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.CompareTo(m_q) >= 0) {
			throw new System.ArgumentException("x value invalid for Fp field element");
		}
		return new FpFieldElement(this.m_q, this.m_r, x);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y) {
		return new FpPoint(this, x, y);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) {
		return new FpPoint(this, x, y, zs);
	}

	public override ECPoint ImportPoint(ECPoint p) {
		if ((object)this != (object)p.Curve && this.CoordinateSystem == COORD_JACOBIAN && !p.IsInfinity) {
			switch (p.Curve.CoordinateSystem) {
			case COORD_JACOBIAN:
			case COORD_JACOBIAN_CHUDNOVSKY:
			case COORD_JACOBIAN_MODIFIED:
				return new FpPoint(this, FromBigInteger(p.m_x.ToBigInteger()), FromBigInteger(p.m_y.ToBigInteger()), new ECFieldElement[] { FromBigInteger(p.m_zs[0].ToBigInteger()) });
			default:
				break;
			}
		}
		return base.ImportPoint(p);
	}

	public override ECPoint Infinity {
		get {
			return m_infinity;
		}
	}
}

public abstract partial class AbstractF2mCurve : ECCurve {
	public static BigInteger Inverse(int m, int[] ks, BigInteger x) {
		return (new LongArray(x)).ModInverse(m, ks).ToBigInteger();
	}

	/*
	 * The auxiliary values <code>s<sub>0</sub></code> and
	 * <code>s<sub>1</sub></code> used for partial modular reduction for
	 * Koblitz curves.
	 */
	internal BigInteger[] si = null;

	internal static IFiniteField BuildField(int m, int k1, int k2, int k3) {
		if (m > Properties.AsInteger(Properties.EC_MAX_F2M_FIELD_SIZE, 1142)) {
			throw new System.ArgumentException("F2m m value out of range: " + m);
		}
		int[] exponents = (k2 | k3) == 0 ? new int[] { 0, k1, m } : new int[] { 0, k1, k2, k3, m };
		return FiniteFields.GetBinaryExtensionField(exponents);
	}

	protected AbstractF2mCurve(int m, int k1, int k2, int k3) : base(BuildField(m, k1, k2, k3)) {
		if (Properties.IsOverrideSet("org.bouncycastle.ec.disable")) {
			throw new System.NotSupportedException("F2M disabled by \"org.bouncycastle.ec.disable\"");
		}
		if (Properties.IsOverrideSet("org.bouncycastle.ec.disable_f2m")) {
			throw new System.NotSupportedException("F2M disabled by \"org.bouncycastle.ec.disable_f2m\"");
		}
	}

	public override ECPoint CreatePoint(BigInteger x, BigInteger y) {
		ECFieldElement X = this.FromBigInteger(x);
		ECFieldElement Y = this.FromBigInteger(y);
		int coord = this.CoordinateSystem;
		switch (coord) {
		case COORD_LAMBDA_AFFINE:
		case COORD_LAMBDA_PROJECTIVE:
			{
				if (X.IsZero) {
					if (!Y.Square().Equals(this.B)) {
						throw new System.ArgumentException();
					}
				}
				else {
					// Y becomes Lambda (X + Y/X) here
					Y = Y.Divide(X).Add(X);
				}
				break;
			}
		default:
			{
				break;
			}
		}
		return this.CreateRawPoint(X, Y);
	}

	public override bool IsValidFieldElement(BigInteger x) {
		return x != null && x.Signum() >= 0 && x.BitLength() <= this.FieldSize;
	}

	public override ECFieldElement RandomFieldElement(SecureRandom r) {
		int m = FieldSize;
		return FromBigInteger(BigIntegers.CreateRandomBigInteger(m, r));
	}

	public override ECFieldElement RandomFieldElementMult(SecureRandom r) {
		/*
		 * NOTE: BigInteger comparisons in the rejection sampling are not constant-time, so we
		 * use the product of two independent elements to mitigate side-channels.
		 */
		int m = FieldSize;
		ECFieldElement fe1 = FromBigInteger(ImplRandomFieldElementMult(r, m));
		ECFieldElement fe2 = FromBigInteger(ImplRandomFieldElementMult(r, m));
		return fe1.Multiply(fe2);
	}

	/*
	 * Decompresses a compressed point P = (xp, yp) (X9.62 s 4.2.2).
	 *
	 * @param yTilde
	 *            ~yp, an indication bit for the decompression of yp.
	 * @param X1
	 *            The field element xp.
	 * @return the decompressed point.
	 */
	protected override ECPoint DecompressPoint(int yTilde, BigInteger X1) {
		ECFieldElement x = this.FromBigInteger(X1);
		ECFieldElement y = null;
		if (x.IsZero) {
			y = this.B.Sqrt();
		}
		else {
			ECFieldElement beta = x.Square().Invert().Multiply(this.B).Add(this.A).Add(x);
			ECFieldElement z = SolveQuadraticEquation(beta);
			if (z != null) {
				if (z.TestBitZero() != (yTilde == 1)) {
					z = z.AddOne();
				}
				switch (this.CoordinateSystem) {
				case COORD_LAMBDA_AFFINE:
				case COORD_LAMBDA_PROJECTIVE:
					{
						y = z.Add(x);
						break;
					}
				default:
					{
						y = z.Multiply(x);
						break;
					}
				}
			}
		}
		if (y == null) {
			throw new System.ArgumentException("Invalid point compression");
		}
		return this.CreateRawPoint(x, y);
	}

	/*
	 * Solves a quadratic equation <code>z<sup>2</sup> + z = beta</code>(X9.62
	 * D.1.6) The other solution is <code>z + 1</code>.
	 *
	 * @param beta
	 *            The value to solve the quadratic equation for.
	 * @return the solution for <code>z<sup>2</sup> + z = beta</code> or
	 *         <code>null</code> if no solution exists.
	 */
	protected internal virtual ECFieldElement SolveQuadraticEquation(ECFieldElement beta) {
		AbstractF2mFieldElement betaF2m = (AbstractF2mFieldElement)beta;
		bool fastTrace = betaF2m.HasFastTrace;
		if (fastTrace && 0 != betaF2m.Trace()) {
			return null;
		}
		int m = this.FieldSize;
		// For odd m, use the half-trace
		if (0 != (m & 1)) {
			ECFieldElement r = betaF2m.HalfTrace();
			if (fastTrace || r.Square().Add(r).Add(beta).IsZero) {
				return r;
			}
			return null;
		}
		if (beta.IsZero) {
			return beta;
		}
		ECFieldElement gamma;
		ECFieldElement z;
		ECFieldElement zeroElement = this.FromBigInteger(IECConstants.ZERO);
		System.Random rand = new System.Random();
		do {
			ECFieldElement t = this.FromBigInteger(new BigInteger(m, rand));
			z = zeroElement;
			ECFieldElement w = beta;
			for (int i = 1; i < m; i++) {
				ECFieldElement w2 = w.Square();
				z = z.Square().Add(w2.Multiply(t));
				w = w2.Add(beta);
			}
			if (!w.IsZero) {
				return null;
			}
			gamma = z.Square().Add(z);
		} while (gamma.IsZero);
		return z;
	}

	/*
	 * @return the auxiliary values <code>s<sub>0</sub></code> and
	 * <code>s<sub>1</sub></code> used for partial modular reduction for
	 * Koblitz curves.
	 */
	internal virtual BigInteger[] GetSi() {
		lock (this) {
			if (si == null) {
				si = Tnaf.GetSi(this);
			}
			return si;
		}
	}

	/*
	 * Returns true if this is a Koblitz curve (ABC curve).
	 * @return true if this is a Koblitz curve (ABC curve), false otherwise
	 */
	public virtual bool IsKoblitz {
		get {
			return this.m_order != null && this.m_cofactor != null && this.m_b.IsOne && (this.m_a.IsZero || this.m_a.IsOne);
		}
	}

	internal static BigInteger ImplRandomFieldElementMult(SecureRandom r, int m) {
		BigInteger x;
		do {
			x = BigIntegers.CreateRandomBigInteger(m, r);
		} while (x.Signum() <= 0);
		return x;
	}
}

/*
 * Elliptic curves over F2m. The Weierstrass equation is given by
 * <code>y<sup>2</sup> + xy = x<sup>3</sup> + ax<sup>2</sup> + b</code>.
 */
public partial class F2mCurve : global::Org.BouncyCastle.Math.EC.AbstractF2mCurve {
	internal const int F2M_DEFAULT_COORDS = COORD_LAMBDA_PROJECTIVE;

	/*
	 * The exponent <code>m</code> of <code>F<sub>2<sup>m</sup></sub></code>.
	 */
	internal int m;

	// can't be final - JDK 1.1
	/*
	 * TPB: The integer <code>k</code> where <code>x<sup>m</sup> +
	 * x<sup>k</sup> + 1</code> represents the reduction polynomial
	 * <code>f(z)</code>.<br>
	 * PPB: The integer <code>k1</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.<br>
	 */
	internal int k1;

	// can't be final - JDK 1.1
	/*
	 * TPB: Always set to <code>0</code><br>
	 * PPB: The integer <code>k2</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.<br>
	 */
	internal int k2;

	// can't be final - JDK 1.1
	/*
	 * TPB: Always set to <code>0</code><br>
	 * PPB: The integer <code>k3</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.<br>
	 */
	internal int k3;

	// can't be final - JDK 1.1
	/*
	 * The point at infinity on this curve.
	 */
	internal F2mPoint m_infinity;

	// can't be final - JDK 1.1
	/*
	 * Constructor for Trinomial Polynomial Basis (TPB).
	 * @param m  The exponent <code>m</code> of
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param k The integer <code>k</code> where <code>x<sup>m</sup> +
	 * x<sup>k</sup> + 1</code> represents the reduction
	 * polynomial <code>f(z)</code>.
	 * @param a The coefficient <code>a</code> in the Weierstrass equation
	 * for non-supersingular elliptic curves over
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param b The coefficient <code>b</code> in the Weierstrass equation
	 * for non-supersingular elliptic curves over
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @deprecated use constructor taking order/cofactor
	 */
	public F2mCurve(int m, int k, BigInteger a, BigInteger b) : this(m, k, 0, 0, a, b, null, null) {
	}

	/*
	 * Constructor for Trinomial Polynomial Basis (TPB).
	 * @param m  The exponent <code>m</code> of
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param k The integer <code>k</code> where <code>x<sup>m</sup> +
	 * x<sup>k</sup> + 1</code> represents the reduction
	 * polynomial <code>f(z)</code>.
	 * @param a The coefficient <code>a</code> in the Weierstrass equation
	 * for non-supersingular elliptic curves over
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param b The coefficient <code>b</code> in the Weierstrass equation
	 * for non-supersingular elliptic curves over
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param order The order of the main subgroup of the elliptic curve.
	 * @param cofactor The cofactor of the elliptic curve, i.e.
	 * <code>#E<sub>a</sub>(F<sub>2<sup>m</sup></sub>) = h * n</code>.
	 */
	public F2mCurve(int m, int k, BigInteger a, BigInteger b, BigInteger order, BigInteger cofactor) : this(m, k, 0, 0, a, b, order, cofactor) {
	}

	/*
	 * Constructor for Pentanomial Polynomial Basis (PPB).
	 * @param m  The exponent <code>m</code> of
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param k1 The integer <code>k1</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.
	 * @param k2 The integer <code>k2</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.
	 * @param k3 The integer <code>k3</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.
	 * @param a The coefficient <code>a</code> in the Weierstrass equation
	 * for non-supersingular elliptic curves over
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param b The coefficient <code>b</code> in the Weierstrass equation
	 * for non-supersingular elliptic curves over
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @deprecated use constructor taking order/cofactor
	 */
	public F2mCurve(int m, int k1, int k2, int k3, BigInteger a, BigInteger b) : this(m, k1, k2, k3, a, b, null, null) {
	}

	/*
	 * Constructor for Pentanomial Polynomial Basis (PPB).
	 * @param m  The exponent <code>m</code> of
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param k1 The integer <code>k1</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.
	 * @param k2 The integer <code>k2</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.
	 * @param k3 The integer <code>k3</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.
	 * @param a The coefficient <code>a</code> in the Weierstrass equation
	 * for non-supersingular elliptic curves over
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param b The coefficient <code>b</code> in the Weierstrass equation
	 * for non-supersingular elliptic curves over
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param order The order of the main subgroup of the elliptic curve.
	 * @param cofactor The cofactor of the elliptic curve, i.e.
	 * <code>#E<sub>a</sub>(F<sub>2<sup>m</sup></sub>) = h * n</code>.
	 */
	public F2mCurve(int m, int k1, int k2, int k3, BigInteger a, BigInteger b, BigInteger order, BigInteger cofactor) : base(m, k1, k2, k3) {
		ECCurve.CheckOrderAndCofactor(m, order, cofactor);
		this.m = m;
		this.k1 = k1;
		this.k2 = k2;
		this.k3 = k3;
		this.m_order = order;
		this.m_cofactor = cofactor;
		this.m_infinity = new F2mPoint(this, null, null);
		this.m_a = FromBigInteger(a);
		this.m_b = FromBigInteger(b);
		this.m_coord = F2M_DEFAULT_COORDS;
	}

	protected F2mCurve(int m, int k1, int k2, int k3, ECFieldElement a, ECFieldElement b, BigInteger order, BigInteger cofactor) : base(m, k1, k2, k3) {
		this.m = m;
		this.k1 = k1;
		this.k2 = k2;
		this.k3 = k3;
		this.m_order = order;
		this.m_cofactor = cofactor;
		this.m_infinity = new F2mPoint(this, null, null);
		this.m_a = a;
		this.m_b = b;
		this.m_coord = F2M_DEFAULT_COORDS;
	}

	protected override ECCurve CloneCurve() {
		return new global::Org.BouncyCastle.Math.EC.F2mCurve(this.m, this.k1, this.k2, this.k3, this.m_a, this.m_b, this.m_order, this.m_cofactor);
	}

	public override bool SupportsCoordinateSystem(int coord) {
		switch (coord) {
		case COORD_AFFINE:
		case COORD_HOMOGENEOUS:
		case COORD_LAMBDA_PROJECTIVE:
			return true;
		default:
			return false;
		}
	}

	protected override ECMultiplier CreateDefaultMultiplier() {
		if (IsKoblitz) {
			return new WTauNafMultiplier();
		}
		return base.CreateDefaultMultiplier();
	}

	public override int FieldSize {
		get {
			return m;
		}
	}

	public override ECFieldElement FromBigInteger(BigInteger x) {
		if (x == null || x.Signum() < 0 || x.BitLength() > m) {
			throw new System.ArgumentException("x value invalid in F2m field element");
		}
		int[] ks = (k2 | k3) == 0 ? new int[] { k1 } : new int[] { k1, k2, k3 };
		return new F2mFieldElement(m, ks, new LongArray(x));
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y) {
		return new F2mPoint(this, x, y);
	}

	protected internal override ECPoint CreateRawPoint(ECFieldElement x, ECFieldElement y, ECFieldElement[] zs) {
		return new F2mPoint(this, x, y, zs);
	}

	public override ECPoint Infinity {
		get {
			return m_infinity;
		}
	}

	public virtual int M {
		get {
			return m;
		}
	}

	/*
	 * Return true if curve uses a Trinomial basis.
	 *
	 * @return true if curve Trinomial, false otherwise.
	 */
	public virtual bool IsTrinomial() {
		return k2 == 0 && k3 == 0;
	}

	public virtual int K1 {
		get {
			return k1;
		}
	}

	public virtual int K2 {
		get {
			return k2;
		}
	}

	public virtual int K3 {
		get {
			return k3;
		}
	}

	internal sealed class AbstractECLookupTable_2 : AbstractECLookupTable {
		internal AbstractECLookupTable_2(global::Org.BouncyCastle.Math.EC.F2mCurve outer_, int val_len, int val_FE_LONGS, long[] val_table, int[] val_ks) {
			this.outer_ = outer_;
			this.val_len = val_len;
			this.val_FE_LONGS = val_FE_LONGS;
			this.val_table = val_table;
			this.val_ks = val_ks;
		}

		public override int Size {
			get {
				return val_len;
			}
		}

		public override ECPoint Lookup(int index) {
			long[] x = ((long[])(object)Nat.Create64(val_FE_LONGS));
			long[] y = ((long[])(object)Nat.Create64(val_FE_LONGS));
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
			long[] x = ((long[])(object)Nat.Create64(val_FE_LONGS));
			long[] y = ((long[])(object)Nat.Create64(val_FE_LONGS));
			int pos = index * val_FE_LONGS * 2;
			for (int j = 0; j < val_FE_LONGS; ++j) {
				x[j] = val_table[pos + j];
				y[j] = val_table[pos + val_FE_LONGS + j];
			}
			return CreatePoint(x, y);
		}

		internal ECPoint CreatePoint(long[] x, long[] y) {
			F2mFieldElement X = new F2mFieldElement(outer_.m, val_ks, new LongArray(x));
			F2mFieldElement Y = new F2mFieldElement(outer_.m, val_ks, new LongArray(y));
			return outer_.CreateRawPoint(X, Y);
		}

		internal readonly int val_len;

		internal readonly int val_FE_LONGS;

		internal readonly long[] val_table;

		internal readonly int[] val_ks;

		internal readonly global::Org.BouncyCastle.Math.EC.F2mCurve outer_;
	}

	public override ECLookupTable CreateCacheSafeLookupTable(ECPoint[] points, int off, int len) {
		int FE_LONGS = (m + 63) >>> 6;
		int[] ks = IsTrinomial() ? new int[] { k1 } : new int[] { k1, k2, k3 };
		long[] table = new long[len * FE_LONGS * 2];
		{
			int pos = 0;
			for (int i = 0; i < len; ++i) {
				ECPoint p = points[off + i];
				((F2mFieldElement)p.RawXCoord).x.CopyTo(table, pos);
				pos += FE_LONGS;
				((F2mFieldElement)p.RawYCoord).x.CopyTo(table, pos);
				pos += FE_LONGS;
			}
		}
		return new AbstractECLookupTable_2(this, len, FE_LONGS, table, ks);
	}
}

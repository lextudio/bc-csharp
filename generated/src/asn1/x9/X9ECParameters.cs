namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using IFiniteField = Org.BouncyCastle.Math.Field.IFiniteField;
using IPolynomialExtensionField = Org.BouncyCastle.Math.Field.IPolynomialExtensionField;

/// <summary>
/// ASN.1 def for Elliptic-Curve ECParameters structure. See
/// X9.62, for further details.
/// </summary>
public partial class X9ECParameters : Asn1Encodable, IX9ObjectIdentifiers {
	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private X9FieldID fieldID;

	private X9Curve curve;

	private X9ECPoint g;

	private BigInteger n;

	private BigInteger h;

	private X9ECParameters(Asn1Sequence seq) {
		if (!(seq.GetObjectAt(0) is DerInteger) || !((DerInteger)seq.GetObjectAt(0)).HasValue(1)) {
			throw new System.ArgumentException("bad version in X9ECParameters");
		}
		this.n = ((DerInteger)seq.GetObjectAt(4)).Value;
		if (seq.Count == 6) {
			this.h = ((DerInteger)seq.GetObjectAt(5)).Value;
		}
		this.fieldID = X9FieldID.GetInstance(seq.GetObjectAt(1));
		this.curve = new X9Curve(fieldID, n, h, Asn1Sequence.GetInstance(seq.GetObjectAt(2)));
		object p = seq.GetObjectAt(3);
		if (p is X9ECPoint) {
			this.g = (X9ECPoint)p;
		}
		else {
			this.g = new X9ECPoint(curve.Curve, (Asn1OctetString)p);
		}
	}

	public X9ECParameters(ECCurve curve, X9ECPoint g, BigInteger n) : this(curve, g, n, null, null) {
	}

	public X9ECParameters(ECCurve curve, X9ECPoint g, BigInteger n, BigInteger h) : this(curve, g, n, h, null) {
	}

	public X9ECParameters(ECCurve curve, X9ECPoint g, BigInteger n, BigInteger h, byte[] seed) {
		this.curve = new X9Curve(curve, seed);
		this.g = g;
		this.n = n;
		this.h = h;
		IFiniteField @field = curve.Field;
		if (ECAlgorithms.IsFpField(@field)) {
			this.fieldID = new X9FieldID(@field.Characteristic);
		}
		else if (ECAlgorithms.IsF2mField(@field)) {
			IPolynomialExtensionField f2mField = (IPolynomialExtensionField)@field;
			int[] exponents = f2mField.MinimalPolynomial.ExponentsPresent;
			if (exponents.Length == 3) {
				this.fieldID = new X9FieldID(exponents[2], exponents[1]);
			}
			else if (exponents.Length == 5) {
				this.fieldID = new X9FieldID(exponents[4], exponents[1], exponents[2], exponents[3]);
			}
			else {
				throw new System.ArgumentException("Only trinomial and pentomial curves are supported");
			}
		}
		else {
			throw new System.ArgumentException("'curve' is of an unsupported type");
		}
	}

	public static X9ECParameters GetInstance(object obj) {
		if (obj is X9ECParameters) {
			return (X9ECParameters)obj;
		}
		if (obj != null) {
			return new X9ECParameters(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual ECCurve Curve {
		get {
			return curve.Curve;
		}
	}

	public virtual ECPoint G {
		get {
			return g.Point;
		}
	}

	public virtual BigInteger N {
		get {
			return n;
		}
	}

	public virtual BigInteger H {
		get {
			return h;
		}
	}

	public virtual byte[] Seed {
		get {
			return curve.Seed;
		}
	}

	public virtual bool HasSeed() {
		return curve.HasSeed();
	}

	/// <summary>Return the ASN.1 entry representing the Curve.</summary>
	/// <returns>the X9Curve for the curve in these parameters.</returns>
	public virtual X9Curve CurveEntry {
		get {
			return curve;
		}
	}

	/// <summary>Return the ASN.1 entry representing the FieldID.</summary>
	/// <returns>the X9FieldID for the FieldID in these parameters.</returns>
	public virtual X9FieldID FieldIDEntry {
		get {
			return fieldID;
		}
	}

	/// <summary>Return the ASN.1 entry representing the base point G.</summary>
	/// <returns>the X9ECPoint for the base point in these parameters.</returns>
	public virtual X9ECPoint BaseEntry {
		get {
			return g;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	///  ECParameters ::= SEQUENCE {
	///      version         INTEGER { ecpVer1(1) } (ecpVer1),
	///      fieldID         FieldID {{FieldTypes}},
	///      curve           X9Curve,
	///      base            X9ECPoint,
	///      order           INTEGER,
	///      cofactor        INTEGER OPTIONAL
	///  }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(6);
		v.Add(new DerInteger(ONE));
		v.Add(fieldID);
		v.Add(curve);
		v.Add(g);
		v.Add(new DerInteger(n));
		if (h != null) {
			v.Add(new DerInteger(h));
		}
		return new DerSequence(v);
	}
}

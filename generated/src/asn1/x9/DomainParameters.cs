namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * X9.44 Diffie-Hellman domain parameters.
 * <pre>
 *    DomainParameters ::= SEQUENCE {
 *       p                INTEGER,           -- odd prime, p=jq +1
 *       g                INTEGER,           -- generator, g
 *       q                INTEGER,           -- factor of p-1
 *       j                INTEGER OPTIONAL,  -- subgroup factor, j &gt;= 2
 *       validationParams  ValidationParams OPTIONAL
 *    }
 * </pre>
 */
public partial class DomainParameters : Asn1Encodable {
	private readonly DerInteger p;

	private readonly DerInteger g;

	private readonly DerInteger q;

	private readonly DerInteger j;

	private readonly global::Org.BouncyCastle.Asn1.X9.ValidationParams validationParams;

	/*
	 * Return a DomainParameters object from the passed in tagged object.
	 *
	 * @param obj a tagged object.
	 * @param explicit true if the contents of the object is explictly tagged, false otherwise.
	 * @return a DomainParameters
	 */
	public static DomainParameters GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/*
	 * Return a DomainParameters object from the passed in object.
	 *
	 * @param obj an object for conversion or a byte[].
	 * @return a DomainParameters
	 */
	public static DomainParameters GetInstance(object obj) {
		if (obj is DomainParameters) {
			return (DomainParameters)obj;
		}
		else if (obj != null) {
			return new DomainParameters(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/*
	 * Base constructor - the full domain parameter set.
	 *
	 * @param p the prime p defining the Galois field.
	 * @param g the generator of the multiplicative subgroup of order g.
	 * @param q specifies the prime factor of p - 1
	 * @param j optionally specifies the value that satisfies the equation p = jq+1
	 * @param validationParams parameters for validating these domain parameters.
	 */
	public DomainParameters(global::Org.BouncyCastle.Asn1.DerInteger p, global::Org.BouncyCastle.Asn1.DerInteger g, global::Org.BouncyCastle.Asn1.DerInteger q, global::Org.BouncyCastle.Asn1.DerInteger j, global::Org.BouncyCastle.Asn1.X9.ValidationParams validationParams) {
		BigInteger p_ = Org.BouncyCastle.Sharpen.NetTypes.ToBigInteger(p);
		BigInteger g_ = Org.BouncyCastle.Sharpen.NetTypes.ToBigInteger(g);
		BigInteger q_ = Org.BouncyCastle.Sharpen.NetTypes.ToBigInteger(q);
		BigInteger j_ = Org.BouncyCastle.Sharpen.NetTypes.ToBigInteger(j);
		if (p_ == null) {
			throw new System.ArgumentException("'p' cannot be null");
		}
		if (g_ == null) {
			throw new System.ArgumentException("'g' cannot be null");
		}
		if (q_ == null) {
			throw new System.ArgumentException("'q' cannot be null");
		}
		this.p = new DerInteger(p_);
		this.g = new DerInteger(g_);
		this.q = new DerInteger(q_);
		if (j_ != null) {
			this.j = new DerInteger(j_);
		}
		else {
			this.j = null;
		}
		this.validationParams = validationParams;
	}

	private DomainParameters(Asn1Sequence seq) {
		if (seq.Count < 3 || seq.Count > 5) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.GetObjects();
		this.p = DerInteger.GetInstance(e.NextElement());
		this.g = DerInteger.GetInstance(e.NextElement());
		this.q = DerInteger.GetInstance(e.NextElement());
		Asn1Encodable next = GetNext(e);
		if (next != null && next is DerInteger) {
			this.j = DerInteger.GetInstance(next);
			next = GetNext(e);
		}
		else {
			this.j = null;
		}
		if (next != null) {
			this.validationParams = global::Org.BouncyCastle.Asn1.X9.ValidationParams.GetInstance(next.ToAsn1Object());
		}
		else {
			this.validationParams = null;
		}
		if (e.HasMoreElements()) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
	}

	private static Asn1Encodable GetNext(Enumeration<object> e) {
		return e.HasMoreElements() ? (Asn1Encodable)e.NextElement() : null;
	}

	/*
	 * Return the prime p defining the Galois field.
	 *
	 * @return the prime p.
	 */
	public virtual global::Org.BouncyCastle.Asn1.DerInteger P {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(this.p.PositiveValue);
		}
	}

	/*
	 * Return the generator of the multiplicative subgroup of order g.
	 *
	 * @return the generator g.
	 */
	public virtual global::Org.BouncyCastle.Asn1.DerInteger G {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(this.g.PositiveValue);
		}
	}

	/*
	 * Return q, the prime factor of p - 1
	 *
	 * @return q value
	 */
	public virtual global::Org.BouncyCastle.Asn1.DerInteger Q {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(this.q.PositiveValue);
		}
	}

	/*
	 * Return the value that satisfies the equation p = jq+1 (if present).
	 *
	 * @return j value or null.
	 */
	public virtual global::Org.BouncyCastle.Asn1.DerInteger J {
		get {
			if (this.j == null) {
				return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(null);
			}
			return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(this.j.PositiveValue);
		}
	}

	/*
	 * Return the validation parameters for this set (if present).
	 *
	 * @return validation parameters, or null if absent.
	 */
	public virtual global::Org.BouncyCastle.Asn1.X9.ValidationParams ValidationParams {
		get {
			return this.validationParams;
		}
	}

	/*
	 * Return an ASN.1 primitive representation of this object.
	 *
	 * @return a DERSequence containing the parameter values.
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(5);
		v.Add(this.p);
		v.Add(this.g);
		v.Add(this.q);
		if (this.j != null) {
			v.Add(this.j);
		}
		if (this.validationParams != null) {
			v.Add(this.validationParams);
		}
		return new DerSequence(v);
	}
}

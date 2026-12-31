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

/// <summary>X9.44 Diffie-Hellman domain parameters.</summary>
/// <remarks>
/// <code>
///    DomainParameters ::= SEQUENCE {
///       p                INTEGER,           -- odd prime, p=jq +1
///       g                INTEGER,           -- generator, g
///       q                INTEGER,           -- factor of p-1
///       j                INTEGER OPTIONAL,  -- subgroup factor, j &gt;= 2
///       validationParams  ValidationParams OPTIONAL
///    }
/// </code>
/// </remarks>
public partial class DomainParameters : Asn1Encodable {
	private readonly DerInteger p;

	private readonly DerInteger g;

	private readonly DerInteger q;

	private readonly DerInteger j;

	private readonly global::Org.BouncyCastle.Asn1.X9.ValidationParams validationParams;

	/// <summary>Return a DomainParameters object from the passed in tagged object.</summary>
	/// <param name="obj">a tagged object.</param>
	/// <param name="explicit">true if the contents of the object is explictly tagged, false otherwise.</param>
	/// <returns>a DomainParameters</returns>
	public static DomainParameters GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Return a DomainParameters object from the passed in object.</summary>
	/// <param name="obj">an object for conversion or a byte[].</param>
	/// <returns>a DomainParameters</returns>
	public static DomainParameters GetInstance(object obj) {
		if (obj is DomainParameters) {
			return (DomainParameters)obj;
		}
		else if (obj != null) {
			return new DomainParameters(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>Base constructor - the full domain parameter set.</summary>
	/// <param name="p">the prime p defining the Galois field.</param>
	/// <param name="g">the generator of the multiplicative subgroup of order g.</param>
	/// <param name="q">specifies the prime factor of p - 1</param>
	/// <param name="j">optionally specifies the value that satisfies the equation p = jq+1</param>
	/// <param name="validationParams">parameters for validating these domain parameters.</param>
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
		Enumeration<object> e = seq.Objects;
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

	/// <summary>Return the prime p defining the Galois field.</summary>
	/// <returns>the prime p.</returns>
	public virtual global::Org.BouncyCastle.Asn1.DerInteger P {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(this.p.PositiveValue);
		}
	}

	/// <summary>Return the generator of the multiplicative subgroup of order g.</summary>
	/// <returns>the generator g.</returns>
	public virtual global::Org.BouncyCastle.Asn1.DerInteger G {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(this.g.PositiveValue);
		}
	}

	/// <summary>Return q, the prime factor of p - 1</summary>
	/// <returns>q value</returns>
	public virtual global::Org.BouncyCastle.Asn1.DerInteger Q {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(this.q.PositiveValue);
		}
	}

	/// <summary>Return the value that satisfies the equation p = jq+1 (if present).</summary>
	/// <returns>j value or null.</returns>
	public virtual global::Org.BouncyCastle.Asn1.DerInteger J {
		get {
			if (this.j == null) {
				return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(null);
			}
			return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(this.j.PositiveValue);
		}
	}

	/// <summary>Return the validation parameters for this set (if present).</summary>
	/// <returns>validation parameters, or null if absent.</returns>
	public virtual global::Org.BouncyCastle.Asn1.X9.ValidationParams ValidationParams {
		get {
			return this.validationParams;
		}
	}

	/// <summary>Return an ASN.1 primitive representation of this object.</summary>
	/// <returns>a DERSequence containing the parameter values.</returns>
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

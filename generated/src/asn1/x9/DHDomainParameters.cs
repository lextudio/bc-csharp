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

/// <remarks>Deprecated. use DomainParameters</remarks>
public partial class DHDomainParameters : Asn1Encodable {
	private DerInteger p;

	private DerInteger g;

	private DerInteger q;

	private DerInteger j;

	private DHValidationParms validationParms;

	public static DHDomainParameters GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static DHDomainParameters GetInstance(object obj) {
		if (obj == null || obj is DHDomainParameters) {
			return (DHDomainParameters)obj;
		}
		if (obj is Asn1Sequence) {
			return new DHDomainParameters((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("Invalid DHDomainParameters: " + obj.GetType().GetName());
	}

	public DHDomainParameters(BigInteger p, BigInteger g, BigInteger q, BigInteger j, DHValidationParms validationParms) {
		if (p == null) {
			throw new System.ArgumentException("'p' cannot be null");
		}
		if (g == null) {
			throw new System.ArgumentException("'g' cannot be null");
		}
		if (q == null) {
			throw new System.ArgumentException("'q' cannot be null");
		}
		this.p = new DerInteger(p);
		this.g = new DerInteger(g);
		this.q = new DerInteger(q);
		this.j = new DerInteger(j);
		this.validationParms = validationParms;
	}

	public DHDomainParameters(DerInteger p, DerInteger g, DerInteger q, DerInteger j, DHValidationParms validationParms) {
		if (p == null) {
			throw new System.ArgumentException("'p' cannot be null");
		}
		if (g == null) {
			throw new System.ArgumentException("'g' cannot be null");
		}
		if (q == null) {
			throw new System.ArgumentException("'q' cannot be null");
		}
		this.p = p;
		this.g = g;
		this.q = q;
		this.j = j;
		this.validationParms = validationParms;
	}

	private DHDomainParameters(Asn1Sequence seq) {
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
		if (next != null) {
			this.validationParms = DHValidationParms.GetInstance(next.ToAsn1Object());
		}
		if (e.HasMoreElements()) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
	}

	private static Asn1Encodable GetNext(Enumeration<object> e) {
		return e.HasMoreElements() ? (Asn1Encodable)e.NextElement() : null;
	}

	public virtual DerInteger P {
		get {
			return this.p;
		}
	}

	public virtual DerInteger G {
		get {
			return this.g;
		}
	}

	public virtual DerInteger Q {
		get {
			return this.q;
		}
	}

	public virtual DerInteger J {
		get {
			return this.j;
		}
	}

	public virtual DHValidationParms ValidationParms {
		get {
			return this.validationParms;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(5);
		v.Add(this.p);
		v.Add(this.g);
		v.Add(this.q);
		if (this.j != null) {
			v.Add(this.j);
		}
		if (this.validationParms != null) {
			v.Add(this.validationParms);
		}
		return new DerSequence(v);
	}
}

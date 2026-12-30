namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class DsaParameter : Asn1Encodable {
	internal DerInteger p;

	internal DerInteger q;

	internal DerInteger g;

	public static DsaParameter GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static DsaParameter GetInstance(object obj) {
		if (obj is DsaParameter) {
			return (DsaParameter)obj;
		}
		if (obj != null) {
			return new DsaParameter(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public DsaParameter(BigInteger p, BigInteger q, BigInteger g) {
		this.p = new DerInteger(p);
		this.q = new DerInteger(q);
		this.g = new DerInteger(g);
	}

	private DsaParameter(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.GetObjects();
		p = DerInteger.GetInstance(e.NextElement());
		q = DerInteger.GetInstance(e.NextElement());
		g = DerInteger.GetInstance(e.NextElement());
	}

	public virtual BigInteger P {
		get {
			return p.PositiveValue;
		}
	}

	public virtual BigInteger Q {
		get {
			return q.PositiveValue;
		}
	}

	public virtual BigInteger G {
		get {
			return g.PositiveValue;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(p);
		v.Add(q);
		v.Add(g);
		return new DerSequence(v);
	}
}

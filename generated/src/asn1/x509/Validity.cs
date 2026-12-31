namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class Validity : Asn1Encodable {
	public static Validity GetInstance(object obj) {
		if (obj is Validity) {
			return (Validity)obj;
		}
		else if (obj != null) {
			return new Validity(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static Validity GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new Validity(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
	}

	private readonly Time notBefore;

	private readonly Time notAfter;

	private Validity(Asn1Sequence seq) {
		int count = seq.Count;
		if (count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		this.notBefore = Time.GetInstance(seq.GetObjectAt(0));
		this.notAfter = Time.GetInstance(seq.GetObjectAt(1));
	}

	public Validity(Time notBefore, Time notAfter) {
		if (notBefore == null) {
			throw new System.ArgumentNullException(null, "'notBefore' cannot be null");
		}
		if (notAfter == null) {
			throw new System.ArgumentNullException(null, "'notAfter' cannot be null");
		}
		this.notBefore = notBefore;
		this.notAfter = notAfter;
	}

	public virtual Time NotBefore {
		get {
			return notBefore;
		}
	}

	public virtual Time NotAfter {
		get {
			return notAfter;
		}
	}

	/// <summary>
	/// <code>
	/// Validity ::= SEQUENCE {
	///   notBefore      Time,
	///   notAfter       Time  }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(notBefore, notAfter);
	}
}

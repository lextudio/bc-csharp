namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using Time = Org.BouncyCastle.Asn1.X509.Time;

public partial class OptionalValidity : Asn1Encodable {
	public static OptionalValidity GetInstance(object o) {
		if (o is OptionalValidity) {
			return (OptionalValidity)o;
		}
		if (o != null) {
			return new OptionalValidity(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public static OptionalValidity GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new OptionalValidity(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
	}

	public static OptionalValidity GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new OptionalValidity(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
	}

	private Time notBefore;

	private Time notAfter;

	private OptionalValidity(Asn1Sequence seq) {
		Enumeration<object> en = seq.Objects;
		int lastTagNo = -1;
		while (en.HasMoreElements()) {
			Asn1TaggedObject tObj = Asn1TaggedObject.GetInstance(en.NextElement(), IBerTags.ContextSpecific);
			if (tObj.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tObj.TagNo + "] repeated or out of order");
			}
			lastTagNo = tObj.TagNo;
			if (tObj.TagNo == 0) {
				notBefore = Time.GetInstance(tObj, true);
				// CHOICE
			}
			else if (tObj.TagNo == 1) {
				notAfter = Time.GetInstance(tObj, true);
				// CHOICE
			}
			else {
				throw new System.ArgumentException("unknown tag: " + tObj.TagNo);
			}
		}
		if (notBefore == null && notAfter == null) {
			throw new System.ArgumentException("at least one of notBefore/notAfter MUST be present.");
		}
	}

	public OptionalValidity(Time notBefore, Time notAfter) {
		if (notBefore == null && notAfter == null) {
			throw new System.ArgumentException("at least one of notBefore/notAfter MUST be present.");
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
	/// OptionalValidity ::= SEQUENCE {
	///     notBefore    [0] Time OPTIONAL,
	///     notAfter     [1] Time OPTIONAL } --at least one MUST be present
	///
	/// Time ::= CHOICE { ... }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (notBefore != null) {
			v.Add(new DerTaggedObject(true, 0, notBefore));
			// CHOICE
		}
		if (notAfter != null) {
			v.Add(new DerTaggedObject(true, 1, notAfter));
			// CHOICE
		}
		return new DerSequence(v);
	}
}

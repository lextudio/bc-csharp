namespace Org.BouncyCastle.Asn1.Ocsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

public partial class CrlID : Asn1Encodable {
	private Asn1ia5String crlUrl;

	private DerInteger crlNum;

	private Asn1GeneralizedTime crlTime;

	private CrlID(Asn1Sequence seq) {
		Enumeration<object> e = seq.Objects;
		int lastTagNo = -1;
		while (e.HasMoreElements()) {
			Asn1TaggedObject o = Asn1TaggedObject.GetInstance(e.NextElement(), IBerTags.ContextSpecific);
			if (o.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + o.TagNo + "] repeated or out of order");
			}
			lastTagNo = o.TagNo;
			switch (o.TagNo) {
			case 0:
				crlUrl = Asn1ia5String.GetInstance(o, true);
				break;
			case 1:
				crlNum = DerInteger.GetInstance(o, true);
				break;
			case 2:
				crlTime = Asn1GeneralizedTime.GetInstance(o, true);
				break;
			default:
				throw new System.ArgumentException("unknown tag number: " + o.TagNo);
			}
		}
	}

	public static CrlID GetInstance(object obj) {
		if (obj is CrlID) {
			return (CrlID)obj;
		}
		else if (obj != null) {
			return new CrlID(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <remarks>Deprecated. Use <see cref="CrlID.CrlUrlIA5"/> instead.</remarks>
	public virtual DerIA5String CrlUrl {
		get {
			return null == crlUrl || crlUrl is DerIA5String ? (DerIA5String)crlUrl : new DerIA5String(crlUrl.String, false);
		}
	}

	public virtual Asn1ia5String CrlUrlIA5 {
		get {
			return crlUrl;
		}
	}

	public virtual DerInteger CrlNum {
		get {
			return crlNum;
		}
	}

	public virtual Asn1GeneralizedTime CrlTime {
		get {
			return crlTime;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// CrlID ::= SEQUENCE {
	///     crlUrl               [0]     EXPLICIT IA5String OPTIONAL,
	///     crlNum               [1]     EXPLICIT INTEGER OPTIONAL,
	///     crlTime              [2]     EXPLICIT GeneralizedTime OPTIONAL }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		if (crlUrl != null) {
			v.Add(new DerTaggedObject(true, 0, crlUrl));
		}
		if (crlNum != null) {
			v.Add(new DerTaggedObject(true, 1, crlNum));
		}
		if (crlTime != null) {
			v.Add(new DerTaggedObject(true, 2, crlTime));
		}
		return new DerSequence(v);
	}
}

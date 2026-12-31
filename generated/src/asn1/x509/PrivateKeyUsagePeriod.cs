namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// <code>
///    PrivateKeyUsagePeriod ::= SEQUENCE {
///      notBefore       [0]     GeneralizedTime OPTIONAL,
///      notAfter        [1]     GeneralizedTime OPTIONAL }
/// </code>
/// </summary>
public partial class PrivateKeyUsagePeriod : Asn1Encodable {
	public static PrivateKeyUsagePeriod GetInstance(object obj) {
		if (obj is PrivateKeyUsagePeriod) {
			return (PrivateKeyUsagePeriod)obj;
		}
		if (obj != null) {
			return new PrivateKeyUsagePeriod(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private Asn1GeneralizedTime _notBefore;

	private Asn1GeneralizedTime _notAfter;

	private PrivateKeyUsagePeriod(Asn1Sequence seq) {
		Enumeration<object> en = seq.Objects;
		int lastTagNo = -1;
		while (en.HasMoreElements()) {
			Asn1TaggedObject tObj = Asn1TaggedObject.GetInstance(en.NextElement(), IBerTags.ContextSpecific);
			if (tObj.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tObj.TagNo + "] repeated or out of order");
			}
			lastTagNo = tObj.TagNo;
			if (tObj.TagNo == 0) {
				_notBefore = Asn1GeneralizedTime.GetInstance(tObj, false);
			}
			else if (tObj.TagNo == 1) {
				_notAfter = Asn1GeneralizedTime.GetInstance(tObj, false);
			}
			else {
				throw new System.ArgumentException("unknown tag: " + tObj.TagNo);
			}
		}
	}

	public virtual Asn1GeneralizedTime NotBefore {
		get {
			return _notBefore;
		}
	}

	public virtual Asn1GeneralizedTime NotAfter {
		get {
			return _notAfter;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (_notBefore != null) {
			v.Add(new DerTaggedObject(false, 0, _notBefore));
		}
		if (_notAfter != null) {
			v.Add(new DerTaggedObject(false, 1, _notAfter));
		}
		return new DerSequence(v);
	}
}

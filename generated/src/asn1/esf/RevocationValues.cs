namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BasicOcspResponse = Org.BouncyCastle.Asn1.Ocsp.BasicOcspResponse;
using CertificateList = Org.BouncyCastle.Asn1.X509.CertificateList;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/// <summary>
/// <code>
/// RevocationValues ::= SEQUENCE {
///    crlVals [0] SEQUENCE OF CertificateList OPTIONAL,
///    ocspVals [1] SEQUENCE OF BasicOCSPResponse OPTIONAL,
///    otherRevVals [2] OtherRevVals OPTIONAL}
/// </code>
/// </summary>
public partial class RevocationValues : Asn1Encodable {
	private Asn1Sequence crlVals;

	private Asn1Sequence ocspVals;

	private global::Org.BouncyCastle.Asn1.Esf.OtherRevVals otherRevVals;

	public static RevocationValues GetInstance(object obj) {
		if (obj is RevocationValues) {
			return (RevocationValues)obj;
		}
		else if (obj != null) {
			return new RevocationValues(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private RevocationValues(Asn1Sequence seq) {
		if (seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.Objects;
		int lastTagNo = -1;
		while (e.HasMoreElements()) {
			Asn1TaggedObject o = Asn1TaggedObject.GetContextInstance(e.NextElement());
			if (o.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + o.TagNo + "] repeated or out of order");
			}
			lastTagNo = o.TagNo;
			switch (o.TagNo) {
			case 0:
				Asn1Sequence crlValsSeq = (Asn1Sequence)o.ExplicitBaseObject;
				Enumeration<object> crlValsEnum = crlValsSeq.Objects;
				while (crlValsEnum.HasMoreElements()) {
					CertificateList.GetInstance(crlValsEnum.NextElement());
				}
				this.crlVals = crlValsSeq;
				break;
			case 1:
				Asn1Sequence ocspValsSeq = (Asn1Sequence)o.ExplicitBaseObject;
				Enumeration<object> ocspValsEnum = ocspValsSeq.Objects;
				while (ocspValsEnum.HasMoreElements()) {
					BasicOcspResponse.GetInstance(ocspValsEnum.NextElement());
				}
				this.ocspVals = ocspValsSeq;
				break;
			case 2:
				this.otherRevVals = global::Org.BouncyCastle.Asn1.Esf.OtherRevVals.GetInstance(o.ExplicitBaseObject);
				break;
			default:
				throw new System.ArgumentException("invalid tag: " + o.TagNo);
			}
		}
	}

	public RevocationValues(CertificateList[] crlVals, BasicOcspResponse[] ocspVals, global::Org.BouncyCastle.Asn1.Esf.OtherRevVals otherRevVals) {
		if (null != crlVals) {
			this.crlVals = new DerSequence(crlVals);
		}
		if (null != ocspVals) {
			this.ocspVals = new DerSequence(ocspVals);
		}
		this.otherRevVals = otherRevVals;
	}

	public virtual CertificateList[] CrlVals {
		get {
			if (null == this.crlVals) {
				return new CertificateList[0];
			}
			CertificateList[] result = new CertificateList[this.crlVals.Count];
			for (int idx = 0; idx < result.Length; idx++) {
				result[idx] = CertificateList.GetInstance(this.crlVals.GetObjectAt(idx));
			}
			return result;
		}
	}

	public virtual BasicOcspResponse[] OcspVals {
		get {
			if (null == this.ocspVals) {
				return new BasicOcspResponse[0];
			}
			BasicOcspResponse[] result = new BasicOcspResponse[this.ocspVals.Count];
			for (int idx = 0; idx < result.Length; idx++) {
				result[idx] = BasicOcspResponse.GetInstance(this.ocspVals.GetObjectAt(idx));
			}
			return result;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Esf.OtherRevVals OtherRevVals {
		get {
			return this.otherRevVals;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		if (null != this.crlVals) {
			v.Add(new DerTaggedObject(true, 0, this.crlVals));
		}
		if (null != this.ocspVals) {
			v.Add(new DerTaggedObject(true, 1, this.ocspVals));
		}
		if (null != this.otherRevVals) {
			v.Add(new DerTaggedObject(true, 2, this.otherRevVals.ToAsn1Object()));
		}
		return new DerSequence(v);
	}
}

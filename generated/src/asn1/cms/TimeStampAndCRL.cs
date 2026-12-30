namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using CertificateList = Org.BouncyCastle.Asn1.X509.CertificateList;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * <a href="https://tools.ietf.org/html/rfc5544">RFC 5544</a>
 * Binding Documents with Time-Stamps; TimeStampAndCRL object.
 * <pre>
 * TimeStampAndCRL ::= SEQUENCE {
 *     timeStamp   TimeStampToken,          -- according to RFC 3161
 *     crl         CertificateList OPTIONAL -- according to RFC 5280
 *  }
 * </pre>
 */
public partial class TimeStampAndCrl : Asn1Encodable {
	private ContentInfo timeStamp;

	private CertificateList crl;

	public TimeStampAndCrl(ContentInfo timeStamp) : this(timeStamp, null) {
	}

	public TimeStampAndCrl(ContentInfo timeStamp, CertificateList crl) {
		this.timeStamp = timeStamp;
		this.crl = crl;
	}

	private TimeStampAndCrl(Asn1Sequence seq) {
		this.timeStamp = ContentInfo.GetInstance(seq.GetObjectAt(0));
		if (seq.Count == 2) {
			this.crl = CertificateList.GetInstance(seq.GetObjectAt(1));
		}
	}

	/*
	 * Return a TimeStampAndCRL object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link TimeStampAndCRL} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with TimeStampAndCRL structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static TimeStampAndCrl GetInstance(object obj) {
		if (obj is TimeStampAndCrl) {
			return (TimeStampAndCrl)obj;
		}
		else if (obj != null) {
			return new TimeStampAndCrl(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual ContentInfo TimeStampToken {
		get {
			return this.timeStamp;
		}
	}

	/* @deprecated use getCRL() */
	public virtual CertificateList GetCertificateList() {
		return this.crl;
	}

	public virtual CertificateList Crl {
		get {
			return this.crl;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(timeStamp);
		if (crl != null) {
			v.Add(crl);
		}
		return new DerSequence(v);
	}
}

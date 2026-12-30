namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class AttCertValidityPeriod : Asn1Encodable {
	internal Asn1GeneralizedTime notBeforeTime;

	internal Asn1GeneralizedTime notAfterTime;

	public static AttCertValidityPeriod GetInstance(object obj) {
		if (obj is AttCertValidityPeriod) {
			return (AttCertValidityPeriod)obj;
		}
		else if (obj != null) {
			return new AttCertValidityPeriod(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private AttCertValidityPeriod(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		notBeforeTime = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(0));
		notAfterTime = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(1));
	}

	/*
	 * @param notBeforeTime
	 * @param notAfterTime
	 */
	public AttCertValidityPeriod(Asn1GeneralizedTime notBeforeTime, Asn1GeneralizedTime notAfterTime) {
		this.notBeforeTime = notBeforeTime;
		this.notAfterTime = notAfterTime;
	}

	public virtual Asn1GeneralizedTime NotBeforeTime {
		get {
			return notBeforeTime;
		}
	}

	public virtual Asn1GeneralizedTime NotAfterTime {
		get {
			return notAfterTime;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 * <pre>
	 *  AttCertValidityPeriod  ::= SEQUENCE {
	 *       notBeforeTime  GeneralizedTime,
	 *       notAfterTime   GeneralizedTime
	 *  }
	 * </pre>
	 */
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(notBeforeTime, notAfterTime);
	}
}

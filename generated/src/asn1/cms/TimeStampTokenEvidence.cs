namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * <a href="https://tools.ietf.org/html/rfc5544">RFC 5544</a>
 * Binding Documents with Time-Stamps; TimeStampTokenEvidence object.
 * <pre>
 * TimeStampTokenEvidence ::=
 *    SEQUENCE SIZE(1..MAX) OF TimeStampAndCRL
 * </pre>
 */
public partial class TimeStampTokenEvidence : Asn1Encodable {
	private TimeStampAndCrl[] timeStampAndCRLs;

	public TimeStampTokenEvidence(TimeStampAndCrl[] timeStampAndCRLs) {
		this.timeStampAndCRLs = Copy(timeStampAndCRLs);
	}

	public TimeStampTokenEvidence(TimeStampAndCrl timeStampAndCRL) {
		this.timeStampAndCRLs = new TimeStampAndCrl[1];
		timeStampAndCRLs[0] = timeStampAndCRL;
	}

	private TimeStampTokenEvidence(Asn1Sequence seq) {
		this.timeStampAndCRLs = new TimeStampAndCrl[seq.Count];
		int count = 0;
		for (Enumeration<object> en = seq.GetObjects(); en.HasMoreElements(); ) {
			timeStampAndCRLs[count++] = TimeStampAndCrl.GetInstance(en.NextElement());
		}
	}

	public static TimeStampTokenEvidence GetInstance(Asn1TaggedObject tagged, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(tagged, @explicit));
	}

	/*
	 * Return a TimeStampTokenEvidence object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link TimeStampTokenEvidence} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with TimeStampTokenEvidence structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static TimeStampTokenEvidence GetInstance(object obj) {
		if (obj is TimeStampTokenEvidence) {
			return (TimeStampTokenEvidence)obj;
		}
		else if (obj != null) {
			return new TimeStampTokenEvidence(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual TimeStampAndCrl[] ToTimeStampAndCrlArray() {
		return Copy(timeStampAndCRLs);
	}

	private TimeStampAndCrl[] Copy(TimeStampAndCrl[] tsAndCrls) {
		TimeStampAndCrl[] tmp = new TimeStampAndCrl[tsAndCrls.Length];
		JavaSystem.Arraycopy(tsAndCrls, 0, tmp, 0, tmp.Length);
		return tmp;
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(timeStampAndCRLs.Length);
		for (int i = 0; i != timeStampAndCRLs.Length; i++) {
			v.Add(timeStampAndCRLs[i]);
		}
		return new DerSequence(v);
	}
}

namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5544">RFC 5544</see>
/// Binding Documents with Time-Stamps; TimeStampTokenEvidence object.
/// </summary>
/// <remarks>
/// <code>
/// TimeStampTokenEvidence ::=
///    SEQUENCE SIZE(1..MAX) OF TimeStampAndCRL
/// </code>
/// </remarks>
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
		for (Enumeration<object> en = seq.Objects; en.HasMoreElements(); ) {
			timeStampAndCRLs[count++] = TimeStampAndCrl.GetInstance(en.NextElement());
		}
	}

	public static TimeStampTokenEvidence GetInstance(Asn1TaggedObject tagged, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(tagged, @explicit));
	}

	/// <summary>Return a TimeStampTokenEvidence object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="TimeStampTokenEvidence"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with TimeStampTokenEvidence structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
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

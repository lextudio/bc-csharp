namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using EvidenceRecord = Org.BouncyCastle.Asn1.Tsp.EvidenceRecord;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5544">RFC 5544</see>:
/// Binding Documents with Time-Stamps; Evidence object.
/// </summary>
/// <remarks>
/// <code>
/// Evidence ::= CHOICE {
///     tstEvidence    [0] TimeStampTokenEvidence,   -- see RFC 3161
///     ersEvidence    [1] EvidenceRecord,           -- see RFC 4998
///     otherEvidence  [2] OtherEvidence
/// }
/// </code>
/// </remarks>
public partial class Evidence : Asn1Encodable, IAsn1Choice {
	private TimeStampTokenEvidence tstEvidence;

	private EvidenceRecord ersEvidence;

	private Asn1Sequence otherEvidence;

	public Evidence(TimeStampTokenEvidence tstEvidence) {
		this.tstEvidence = tstEvidence;
	}

	public Evidence(EvidenceRecord ersEvidence) {
		this.ersEvidence = ersEvidence;
	}

	private Evidence(Asn1TaggedObject tagged) {
		if (tagged.TagNo == 0) {
			this.tstEvidence = TimeStampTokenEvidence.GetInstance(tagged, false);
		}
		else if (tagged.TagNo == 1) {
			this.ersEvidence = EvidenceRecord.GetInstance(tagged, false);
		}
		else if (tagged.TagNo == 2) {
			this.otherEvidence = Asn1Sequence.GetInstance(tagged, false);
		}
		else {
			throw new System.ArgumentException("unknown tag in Evidence");
		}
	}

	/// <summary>Return an Evidence object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> <see cref="Evidence"/> object
	/// </description></item><item><description> <see cref="Asn1TaggedObject.GetInstance">ASN1TaggedObject</see> input formats with Evidence data inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static Evidence GetInstance(object obj) {
		if (obj == null || obj is Evidence) {
			return (Evidence)obj;
		}
		else if (obj is Asn1TaggedObject) {
			return new Evidence(Asn1TaggedObject.GetContextInstance(obj));
		}
		throw new System.ArgumentException("unknown object in getInstance");
	}

	public static Evidence GetInstance(Asn1TaggedObject obj, bool @explicit) {
		if (!@explicit) {
			throw new System.ArgumentException("choice item must be explicitly tagged");
		}
		return GetInstance(obj.ExplicitBaseObject);
	}

	public virtual TimeStampTokenEvidence TstEvidence {
		get {
			return tstEvidence;
		}
	}

	public virtual EvidenceRecord ErsEvidence {
		get {
			return ersEvidence;
		}
	}

	public override Asn1Object ToAsn1Object() {
		if (tstEvidence != null) {
			return new DerTaggedObject(false, 0, tstEvidence);
		}
		if (ersEvidence != null) {
			return new DerTaggedObject(false, 1, ersEvidence);
		}
		return new DerTaggedObject(false, 2, otherEvidence);
	}
}

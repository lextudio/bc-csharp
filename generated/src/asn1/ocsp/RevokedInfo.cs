namespace Org.BouncyCastle.Asn1.Ocsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using CrlReason = Org.BouncyCastle.Asn1.X509.CrlReason;
using DerEnumerated = Org.BouncyCastle.Asn1.DerEnumerated;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

public partial class RevokedInfo : Asn1Encodable {
	private Asn1GeneralizedTime revocationTime;

	private CrlReason revocationReason;

	public RevokedInfo(Asn1GeneralizedTime revocationTime) : this(revocationTime, null) {
	}

	public RevokedInfo(Asn1GeneralizedTime revocationTime, CrlReason revocationReason) {
		this.revocationTime = revocationTime;
		this.revocationReason = revocationReason;
	}

	private RevokedInfo(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.revocationTime = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			this.revocationReason = CrlReason.GetInstance(DerEnumerated.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.ContextSpecific, 0), true));
		}
	}

	public static RevokedInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static RevokedInfo GetInstance(object obj) {
		if (obj is RevokedInfo) {
			return (RevokedInfo)obj;
		}
		else if (obj != null) {
			return new RevokedInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual Asn1GeneralizedTime RevocationTime {
		get {
			return revocationTime;
		}
	}

	public virtual CrlReason RevocationReason {
		get {
			return revocationReason;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// RevokedInfo ::= SEQUENCE {
	///      revocationTime              GeneralizedTime,
	///      revocationReason    [0]     EXPLICIT CRLReason OPTIONAL }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(revocationTime);
		if (revocationReason != null) {
			v.Add(new DerTaggedObject(true, 0, revocationReason));
		}
		return new DerSequence(v);
	}
}

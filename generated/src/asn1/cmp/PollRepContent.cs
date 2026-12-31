namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// PollRepContent ::= SEQUENCE OF SEQUENCE {
/// certReqId    INTEGER,
/// checkAfter   INTEGER,  -- time in seconds
/// reason       PKIFreeText OPTIONAL }
/// </summary>
public partial class PollRepContent : Asn1Encodable {
	private readonly DerInteger[] certReqId;

	private readonly DerInteger[] checkAfter;

	private readonly PkiFreeText[] reason;

	private PollRepContent(Asn1Sequence seq) {
		certReqId = new DerInteger[seq.Count];
		checkAfter = new DerInteger[seq.Count];
		reason = new PkiFreeText[seq.Count];
		for (int i = 0; i != seq.Count; i++) {
			Asn1Sequence s = Asn1Sequence.GetInstance(seq.GetObjectAt(i));
			if (s.Count < 2 || s.Count > 3) {
				throw new System.ArgumentException("Bad sequence size: " + s.Count);
			}
			certReqId[i] = DerInteger.GetInstance(s.GetObjectAt(0));
			checkAfter[i] = DerInteger.GetInstance(s.GetObjectAt(1));
			if (s.Count > 2) {
				reason[i] = PkiFreeText.GetInstance(s.GetObjectAt(2));
			}
		}
	}

	public PollRepContent(DerInteger certReqId, DerInteger checkAfter) : this(certReqId, checkAfter, null) {
	}

	public PollRepContent(DerInteger certReqId, DerInteger checkAfter, PkiFreeText reason) {
		this.certReqId = new DerInteger[1];
		this.checkAfter = new DerInteger[1];
		this.reason = new PkiFreeText[1];
		this.certReqId[0] = certReqId;
		this.checkAfter[0] = checkAfter;
		this.reason[0] = reason;
	}

	public static PollRepContent GetInstance(object o) {
		if (o is PollRepContent) {
			return (PollRepContent)o;
		}
		if (o != null) {
			return new PollRepContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual int Count {
		get {
			return certReqId.Length;
		}
	}

	public virtual DerInteger GetCertReqID(int index) {
		return certReqId[index];
	}

	public virtual DerInteger GetCheckAfter(int index) {
		return checkAfter[index];
	}

	public virtual PkiFreeText GetReason(int index) {
		return reason[index];
	}

	/// <summary>
	/// <code>
	/// PollRepContent ::= SEQUENCE OF SEQUENCE {
	///         certReqId              INTEGER,
	///         checkAfter             INTEGER,  -- time in seconds
	///         reason                 PKIFreeText OPTIONAL
	///     }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector outer = new Asn1EncodableVector(certReqId.Length);
		for (int i = 0; i != certReqId.Length; i++) {
			Asn1EncodableVector v = new Asn1EncodableVector(3);
			v.Add(certReqId[i]);
			v.Add(checkAfter[i]);
			if (reason[i] != null) {
				v.Add(reason[i]);
			}
			outer.Add(new DerSequence(v));
		}
		return new DerSequence(outer);
	}
}

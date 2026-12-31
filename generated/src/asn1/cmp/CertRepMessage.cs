namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// CertRepMessage ::= SEQUENCE {
/// caPubs          [1] SEQUENCE SIZE (1..MAX) OF CMPCertificate
/// OPTIONAL,
/// response            SEQUENCE OF CertResponse
/// }
/// </summary>
public partial class CertRepMessage : Asn1Encodable {
	private readonly Asn1Sequence caPubs;

	private readonly Asn1Sequence response;

	private CertRepMessage(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		int index = 0;
		if (seq.Count > 1) {
			caPubs = Asn1Sequence.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(index++), IBerTags.ContextSpecific, 1), true);
		}
		else {
			caPubs = null;
		}
		response = Asn1Sequence.GetInstance(seq.GetObjectAt(index));
	}

	public CertRepMessage(CmpCertificate[] caPubs, CertResponse[] response) {
		if (response == null) {
			throw new System.ArgumentException("'response' cannot be null");
		}
		if (caPubs != null && caPubs.Length != 0) {
			this.caPubs = new DerSequence(caPubs);
		}
		else {
			this.caPubs = null;
		}
		this.response = new DerSequence(response);
	}

	public static CertRepMessage GetInstance(object o) {
		if (o is CertRepMessage) {
			return (CertRepMessage)o;
		}
		if (o != null) {
			return new CertRepMessage(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual CmpCertificate[] CAPubs {
		get {
			if (caPubs == null) {
				return null;
			}
			CmpCertificate[] results = new CmpCertificate[caPubs.Count];
			for (int i = 0; i != results.Length; i++) {
				results[i] = CmpCertificate.GetInstance(caPubs.GetObjectAt(i));
			}
			return results;
		}
	}

	public virtual CertResponse[] Response {
		get {
			CertResponse[] results = new CertResponse[response.Count];
			for (int i = 0; i != results.Length; i++) {
				results[i] = CertResponse.GetInstance(response.GetObjectAt(i));
			}
			return results;
		}
	}

	/// <summary>
	/// <code>
	/// CertRepMessage ::= SEQUENCE {
	///                          caPubs       [1] SEQUENCE SIZE (1..MAX) OF CMPCertificate
	///                                                                             OPTIONAL,
	///                          response         SEQUENCE OF CertResponse
	/// }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (caPubs != null) {
			v.Add(new DerTaggedObject(true, 1, caPubs));
		}
		v.Add(response);
		return new DerSequence(v);
	}
}

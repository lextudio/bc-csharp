namespace Org.BouncyCastle.Asn1.Ocsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

public partial class OcspRequest : Asn1Encodable {
	internal global::Org.BouncyCastle.Asn1.Ocsp.TbsRequest tbsRequest;

	internal Signature optionalSignature;

	public OcspRequest(global::Org.BouncyCastle.Asn1.Ocsp.TbsRequest tbsRequest, Signature optionalSignature) {
		this.tbsRequest = tbsRequest;
		this.optionalSignature = optionalSignature;
	}

	private OcspRequest(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		tbsRequest = global::Org.BouncyCastle.Asn1.Ocsp.TbsRequest.GetInstance(seq.GetObjectAt(0));
		if (seq.Count == 2) {
			optionalSignature = Signature.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.ContextSpecific, 0), true);
		}
	}

	public static OcspRequest GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static OcspRequest GetInstance(object obj) {
		if (obj is OcspRequest) {
			return (OcspRequest)obj;
		}
		else if (obj != null) {
			return new OcspRequest(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual global::Org.BouncyCastle.Asn1.Ocsp.TbsRequest TbsRequest {
		get {
			return tbsRequest;
		}
	}

	public virtual Signature OptionalSignature {
		get {
			return optionalSignature;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// OCSPRequest     ::=     SEQUENCE {
	///     tbsRequest                  TBSRequest,
	///     optionalSignature   [0]     EXPLICIT Signature OPTIONAL }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(tbsRequest);
		if (optionalSignature != null) {
			v.Add(new DerTaggedObject(true, 0, optionalSignature));
		}
		return new DerSequence(v);
	}
}

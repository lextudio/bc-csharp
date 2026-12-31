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

/// <summary>OCSP RFC 2560, RFC 6960</summary>
/// <seealso cref="OcspResponseStatus"/>
/// <seealso cref="ResponseBytes"/>
/// <remarks>
/// <code>
/// OCSPResponse ::= SEQUENCE {
///     responseStatus         OCSPResponseStatus,
///     responseBytes          [0] EXPLICIT ResponseBytes OPTIONAL }
/// </code>
/// </remarks>
public partial class OcspResponse : Asn1Encodable {
	internal OcspResponseStatus responseStatus;

	internal global::Org.BouncyCastle.Asn1.Ocsp.ResponseBytes responseBytes;

	public OcspResponse(OcspResponseStatus responseStatus, global::Org.BouncyCastle.Asn1.Ocsp.ResponseBytes responseBytes) {
		this.responseStatus = responseStatus;
		this.responseBytes = responseBytes;
	}

	private OcspResponse(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		responseStatus = OcspResponseStatus.GetInstance(seq.GetObjectAt(0));
		if (seq.Count == 2) {
			responseBytes = global::Org.BouncyCastle.Asn1.Ocsp.ResponseBytes.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.ContextSpecific, 0), true);
		}
	}

	public static OcspResponse GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static OcspResponse GetInstance(object obj) {
		if (obj is OcspResponse) {
			return (OcspResponse)obj;
		}
		else if (obj != null) {
			return new OcspResponse(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual OcspResponseStatus ResponseStatus {
		get {
			return responseStatus;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Ocsp.ResponseBytes ResponseBytes {
		get {
			return responseBytes;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// OCSPResponse ::= SEQUENCE {
	///     responseStatus         OCSPResponseStatus,
	///     responseBytes          [0] EXPLICIT ResponseBytes OPTIONAL }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(responseStatus);
		if (responseBytes != null) {
			v.Add(new DerTaggedObject(true, 0, responseBytes));
		}
		return new DerSequence(v);
	}
}

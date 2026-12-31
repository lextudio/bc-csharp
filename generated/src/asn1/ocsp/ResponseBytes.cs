namespace Org.BouncyCastle.Asn1.Ocsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>OCSP RFC 2560, RFC 6960</summary>
/// <remarks>
/// <code>
/// ResponseBytes ::=       SEQUENCE {
///     responseType   OBJECT IDENTIFIER,
///     response       OCTET STRING }
/// </code>
/// </remarks>
public partial class ResponseBytes : Asn1Encodable {
	internal DerObjectIdentifier responseType;

	internal Asn1OctetString response;

	public ResponseBytes(DerObjectIdentifier responseType, Asn1OctetString response) {
		this.responseType = responseType;
		this.response = response;
	}

	private ResponseBytes(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		responseType = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		response = Asn1OctetString.GetInstance(seq.GetObjectAt(1));
	}

	public static ResponseBytes GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static ResponseBytes GetInstance(object obj) {
		if (obj is ResponseBytes) {
			return (ResponseBytes)obj;
		}
		else if (obj != null) {
			return new ResponseBytes(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerObjectIdentifier ResponseType {
		get {
			return responseType;
		}
	}

	public virtual Asn1OctetString Response {
		get {
			return response;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// ResponseBytes ::=       SEQUENCE {
	///     responseType   OBJECT IDENTIFIER,
	///     response       OCTET STRING }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(responseType, response);
	}
}

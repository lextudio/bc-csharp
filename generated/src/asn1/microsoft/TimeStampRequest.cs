namespace Org.BouncyCastle.Asn1.Microsoft;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using ContentInfo = Org.BouncyCastle.Asn1.Cms.ContentInfo;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// The Microsoft Authenticode time stamp request, as sent to a legacy
/// (pre-RFC 3161) Authenticode time stamping service (the protocol behind
/// <c>signtool /t</c>; the RFC 3161 protocol is <c>signtool /tr</c>).
/// </summary>
/// <remarks>
/// <code>
/// TimeStampRequest ::= SEQUENCE {
///    countersignatureType OBJECT IDENTIFIER,
///    attributes Attributes OPTIONAL,
///    content  ContentInfo
/// }
/// </code>
/// The countersignatureType identifying a time stamp countersignature is the exact
/// OID 1.3.6.1.4.1.311.3.2.1 (<see cref="IMicrosoftObjectIdentifiers.MicrosoftTimeStampRequest"/>).
/// No attributes are currently included in requests. The content is a PKCS#7 ContentInfo
/// of type data whose content is the encryptedDigest (signature) from the SignerInfo of
/// the PKCS#7 SignedData to be time stamped.
/// <para>
/// On the wire the request travels as the body of an HTTP 1.1 POST, base64 encoded,
/// with Content-Type application/octet-stream. The response is a base64 encoded PKCS#7
/// SignedData whose SignerInfo the requester copies into the original SignedData as a
/// PKCS#9 countersignature (an unsigned attribute of the original SignerInfo), merging
/// the time stamper's certificates into the original SignedData's certificate set.
/// </para><para>
/// See <see href="https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures">
/// Time Stamping Authenticode Signatures</see>.</para>
/// </remarks>
public partial class TimeStampRequest : Asn1Encodable {
	private readonly DerObjectIdentifier countersignatureType;

	private readonly global::Org.BouncyCastle.Asn1.Cms.Attributes attributes;

	private readonly ContentInfo content;

	public static TimeStampRequest GetInstance(object obj) {
		if (obj is TimeStampRequest) {
			return (TimeStampRequest)obj;
		}
		else if (obj != null) {
			return new TimeStampRequest(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private TimeStampRequest(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.countersignatureType = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		if (seq.Count == 3) {
			this.attributes = global::Org.BouncyCastle.Asn1.Cms.Attributes.GetInstance(seq.GetObjectAt(1));
		}
		else {
			this.attributes = null;
		}
		this.content = ContentInfo.GetInstance(seq.GetObjectAt(seq.Count - 1));
	}

	/// <summary>
	/// Construct a time stamp request for the given content using the standard
	/// Authenticode countersignature type OID, 1.3.6.1.4.1.311.3.2.1, and no attributes.
	/// </summary>
	/// <param name="content">a ContentInfo of type data carrying the signature to be time stamped.</param>
	public TimeStampRequest(ContentInfo content) : this(IMicrosoftObjectIdentifiers.MicrosoftTimeStampRequest, null, content) {
	}

	public TimeStampRequest(DerObjectIdentifier countersignatureType, global::Org.BouncyCastle.Asn1.Cms.Attributes attributes, ContentInfo content) {
		this.countersignatureType = countersignatureType;
		this.attributes = attributes;
		this.content = content;
	}

	public virtual DerObjectIdentifier CountersignatureType {
		get {
			return countersignatureType;
		}
	}

	/// <summary>Return the attributes included in the request, or null if there are none.</summary>
	public virtual global::Org.BouncyCastle.Asn1.Cms.Attributes Attributes {
		get {
			return attributes;
		}
	}

	public virtual ContentInfo Content {
		get {
			return content;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(countersignatureType);
		if (attributes != null) {
			v.Add(attributes);
		}
		v.Add(content);
		return new DerSequence(v);
	}
}

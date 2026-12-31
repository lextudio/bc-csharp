namespace Org.BouncyCastle.Asn1.Ocsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using X509Extensions = Org.BouncyCastle.Asn1.X509.X509Extensions;

/// <summary>OCSP RFC 2560, RFC 6960</summary>
/// <remarks>
/// <code>
/// ResponseData ::= SEQUENCE {
///     version              [0] EXPLICIT Version DEFAULT v1,
///     responderID              ResponderID,
///     producedAt               GeneralizedTime,
///     responses                SEQUENCE OF SingleResponse,
///     responseExtensions   [1] EXPLICIT Extensions OPTIONAL }
/// </code>
/// </remarks>
public partial class ResponseData : Asn1Encodable {
	private static readonly DerInteger V1 = DerInteger.Zero;

	private bool versionPresent;

	private DerInteger version;

	private global::Org.BouncyCastle.Asn1.Ocsp.ResponderID responderID;

	private Asn1GeneralizedTime producedAt;

	private Asn1Sequence responses;

	private Extensions responseExtensions;

	public ResponseData(DerInteger version, global::Org.BouncyCastle.Asn1.Ocsp.ResponderID responderID, Asn1GeneralizedTime producedAt, Asn1Sequence responses, global::Org.BouncyCastle.Asn1.X509.X509Extensions responseExtensions) {
		Extensions responseExtensions_ = Extensions.GetInstance(responseExtensions);
		this.version = version;
		this.responderID = responderID;
		this.producedAt = producedAt;
		this.responses = responses;
		this.responseExtensions = responseExtensions_;
	}

	/// <remarks>Deprecated. use method taking Extensions</remarks>
	public ResponseData(global::Org.BouncyCastle.Asn1.Ocsp.ResponderID responderID, Asn1GeneralizedTime producedAt, Asn1Sequence responses, X509Extensions responseExtensions) : this(V1, responderID, Asn1GeneralizedTime.GetInstance(producedAt), responses, global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(Extensions.GetInstance(responseExtensions))) {
	}

	public ResponseData(global::Org.BouncyCastle.Asn1.Ocsp.ResponderID responderID, Asn1GeneralizedTime producedAt, Asn1Sequence responses, Extensions responseExtensions) : this(V1, responderID, producedAt, responses, global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(responseExtensions)) {
	}

	private ResponseData(Asn1Sequence seq) {
		int index = 0;
		if (seq.Count < 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		if (seq.GetObjectAt(0) is Asn1TaggedObject) {
			Asn1TaggedObject o = (Asn1TaggedObject)seq.GetObjectAt(0);
			if (o.TagNo == 0) {
				this.versionPresent = true;
				this.version = DerInteger.GetInstance((Asn1TaggedObject)seq.GetObjectAt(0), true);
				index++;
			}
			else {
				this.version = V1;
			}
		}
		else {
			this.version = V1;
		}
		if (seq.Count < index + 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.responderID = global::Org.BouncyCastle.Asn1.Ocsp.ResponderID.GetInstance(seq.GetObjectAt(index++));
		this.producedAt = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(index++));
		this.responses = Asn1Sequence.GetInstance(seq.GetObjectAt(index++));
		if (seq.Count > index) {
			this.responseExtensions = Extensions.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(index++), IBerTags.ContextSpecific, 1), true);
		}
		if (seq.Count != index) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
	}

	public static ResponseData GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static ResponseData GetInstance(object obj) {
		if (obj is ResponseData) {
			return (ResponseData)obj;
		}
		else if (obj != null) {
			return new ResponseData(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Ocsp.ResponderID ResponderID {
		get {
			return responderID;
		}
	}

	public virtual Asn1GeneralizedTime ProducedAt {
		get {
			return producedAt;
		}
	}

	public virtual Asn1Sequence Responses {
		get {
			return responses;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Extensions ResponseExtensions {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(responseExtensions);
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// ResponseData ::= SEQUENCE {
	///     version              [0] EXPLICIT Version DEFAULT v1,
	///     responderID              ResponderID,
	///     producedAt               GeneralizedTime,
	///     responses                SEQUENCE OF SingleResponse,
	///     responseExtensions   [1] EXPLICIT Extensions OPTIONAL }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(5);
		if (versionPresent || !version.Equals(V1)) {
			v.Add(new DerTaggedObject(true, 0, version));
		}
		v.Add(responderID);
		v.Add(producedAt);
		v.Add(responses);
		if (responseExtensions != null) {
			v.Add(new DerTaggedObject(true, 1, responseExtensions));
		}
		return new DerSequence(v);
	}
}

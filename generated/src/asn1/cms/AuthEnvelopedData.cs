namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BerSequence = Org.BouncyCastle.Asn1.BerSequence;
using BerSet = Org.BouncyCastle.Asn1.BerSet;
using DLSequence = Org.BouncyCastle.Asn1.DLSequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5083">RFC 5083</see>:
///
/// CMS AuthEnveloped Data object.
/// </summary>
/// <remarks>
/// ASN.1:
/// <code>
/// id-ct-authEnvelopedData OBJECT IDENTIFIER ::= { iso(1)
///       member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs-9(9)
///       smime(16) ct(1) 23 }
///
/// AuthEnvelopedData ::= SEQUENCE {
///       version CMSVersion,
///       originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
///       recipientInfos RecipientInfos,
///       authEncryptedContentInfo EncryptedContentInfo,
///       authAttrs [1] IMPLICIT AuthAttributes OPTIONAL,
///       mac MessageAuthenticationCode,
///       unauthAttrs [2] IMPLICIT UnauthAttributes OPTIONAL }
/// </code>
/// </remarks>
public partial class AuthEnvelopedData : Asn1Encodable {
	private DerInteger version;

	private global::Org.BouncyCastle.Asn1.Cms.OriginatorInfo originatorInfo;

	private Asn1Set recipientInfos;

	private EncryptedContentInfo authEncryptedContentInfo;

	private Asn1Set authAttrs;

	private Asn1OctetString mac;

	private Asn1Set unauthAttrs;

	public AuthEnvelopedData(global::Org.BouncyCastle.Asn1.Cms.OriginatorInfo originatorInfo, Asn1Set recipientInfos, EncryptedContentInfo authEncryptedContentInfo, Asn1Set authAttrs, Asn1OctetString mac, Asn1Set unauthAttrs) {
		// "It MUST be set to 0."
		this.version = DerInteger.Zero;
		this.originatorInfo = originatorInfo;
		// "There MUST be at least one element in the collection."
		this.recipientInfos = recipientInfos;
		if (this.recipientInfos.Count == 0) {
			throw new System.ArgumentException("AuthEnvelopedData requires at least 1 RecipientInfo");
		}
		this.authEncryptedContentInfo = authEncryptedContentInfo;
		// "The authAttrs MUST be present if the content type carried in
		// EncryptedContentInfo is not id-data."
		this.authAttrs = authAttrs;
		if (!authEncryptedContentInfo.ContentType.Equals(ICmsObjectIdentifiers.Data)) {
			if (authAttrs == null || authAttrs.Count == 0) {
				throw new System.ArgumentException("authAttrs must be present with non-data content");
			}
		}
		this.mac = mac;
		this.unauthAttrs = unauthAttrs;
	}

	/// <summary>Constructs AuthEnvelopedData by parsing supplied ASN1Sequence</summary>
	/// <param name="seq">An ASN1Sequence with AuthEnvelopedData</param>
	private AuthEnvelopedData(Asn1Sequence seq) {
		if (seq.Count < 4) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		int index = 0;
		// "It MUST be set to 0."
		Asn1Object tmp = seq.GetObjectAt(index++).ToAsn1Object();
		version = DerInteger.GetInstance(tmp);
		if (!version.HasValue(0)) {
			throw new System.ArgumentException("AuthEnvelopedData version number must be 0");
		}
		tmp = seq.GetObjectAt(index++).ToAsn1Object();
		if (tmp is Asn1TaggedObject) {
			originatorInfo = global::Org.BouncyCastle.Asn1.Cms.OriginatorInfo.GetInstance(Asn1TaggedObject.GetInstance(tmp, IBerTags.ContextSpecific, 0), false);
			tmp = seq.GetObjectAt(index++).ToAsn1Object();
		}
		// "There MUST be at least one element in the collection."
		recipientInfos = Asn1Set.GetInstance(tmp);
		if (this.recipientInfos.Count == 0) {
			throw new System.ArgumentException("AuthEnvelopedData requires at least 1 RecipientInfo");
		}
		tmp = seq.GetObjectAt(index++).ToAsn1Object();
		authEncryptedContentInfo = EncryptedContentInfo.GetInstance(tmp);
		if (seq.Count <= index) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		tmp = seq.GetObjectAt(index++).ToAsn1Object();
		if (tmp is Asn1TaggedObject) {
			authAttrs = Asn1Set.GetInstance(Asn1TaggedObject.GetInstance(tmp, IBerTags.ContextSpecific, 1), false);
			if (seq.Count <= index) {
				throw new System.ArgumentException("Bad sequence size: " + seq.Count);
			}
			tmp = seq.GetObjectAt(index++).ToAsn1Object();
		}
		else {
			// "The authAttrs MUST be present if the content type carried in
			// EncryptedContentInfo is not id-data."
			if (!authEncryptedContentInfo.ContentType.Equals(ICmsObjectIdentifiers.Data)) {
				if (authAttrs == null || authAttrs.Count == 0) {
					throw new System.ArgumentException("authAttrs must be present with non-data content");
				}
			}
		}
		mac = Asn1OctetString.GetInstance(tmp);
		if (seq.Count > index) {
			tmp = seq.GetObjectAt(index++).ToAsn1Object();
			unauthAttrs = Asn1Set.GetInstance(Asn1TaggedObject.GetInstance(tmp, IBerTags.ContextSpecific, 2), false);
		}
		if (index != seq.Count) {
			throw new System.ArgumentException("unexpected element at position " + index);
		}
	}

	/// <summary>Return an AuthEnvelopedData object from a tagged object.</summary>
	/// <param name="obj">the tagged object holding the object we want.</param>
	/// <param name="explicit">
	/// true if the object is meant to be explicitly
	///                 tagged false otherwise.
	/// </param>
	/// <returns>a reference that can be assigned to AuthEnvelopedData (may be null)</returns>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object held by the
	///                                  tagged object cannot be converted.</para>
	/// </remarks>
	public static AuthEnvelopedData GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Return an AuthEnvelopedData object from the given object.</summary>
	/// <param name="obj">The object we want converted.</param>
	/// <returns>a reference that can be assigned to AuthEnvelopedData (may be null)</returns>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="AuthEnvelopedData"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence">org.bouncycastle.asn1.ASN1Sequence</see> input formats with AuthEnvelopedData structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted, or was null.</para>
	/// </remarks>
	public static AuthEnvelopedData GetInstance(object obj) {
		if (obj is AuthEnvelopedData) {
			return (AuthEnvelopedData)obj;
		}
		if (obj != null) {
			return new AuthEnvelopedData(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Cms.OriginatorInfo OriginatorInfo {
		get {
			return originatorInfo;
		}
	}

	public virtual Asn1Set RecipientInfos {
		get {
			return recipientInfos;
		}
	}

	public virtual EncryptedContentInfo AuthEncryptedContentInfo {
		get {
			return authEncryptedContentInfo;
		}
	}

	public virtual Asn1Set AuthAttrs {
		get {
			return authAttrs;
		}
	}

	public virtual Asn1OctetString Mac {
		get {
			return mac;
		}
	}

	public virtual Asn1Set UnauthAttrs {
		get {
			return unauthAttrs;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// The encoding follows the components, as for <see cref="SignedData"/>: if the
	/// encrypted content info or any of the sets carries the indefinite-length
	/// (BER) form the sequence is BER, otherwise it is definite-length.
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(7);
		v.Add(version);
		if (originatorInfo != null) {
			v.Add(new DerTaggedObject(false, 0, originatorInfo));
		}
		v.Add(recipientInfos);
		v.Add(authEncryptedContentInfo);
		// "authAttrs optionally contains the authenticated attributes."
		if (authAttrs != null) {
			// "AuthAttributes MUST be DER encoded, even if the rest of the
			// AuthEnvelopedData structure is BER encoded."
			v.Add(new DerTaggedObject(false, 1, authAttrs));
		}
		v.Add(mac);
		// "unauthAttrs optionally contains the unauthenticated attributes."
		if (unauthAttrs != null) {
			v.Add(new DerTaggedObject(false, 2, unauthAttrs));
		}
		if (authEncryptedContentInfo.ToAsn1Object() is BerSequence || recipientInfos is BerSet || unauthAttrs is BerSet) {
			return new BerSequence(v);
		}
		else {
			return new DLSequence(v);
		}
	}
}

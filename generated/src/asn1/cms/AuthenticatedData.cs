namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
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
/// <see href="https://tools.ietf.org/html/rfc5652#section-9.1">RFC 5652</see> section 9.1:
/// The AuthenticatedData carries AuthAttributes and other data
/// which define what really is being signed.
/// </summary>
/// <remarks>
/// <code>
/// AuthenticatedData ::= SEQUENCE {
///       version CMSVersion,
///       originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
///       recipientInfos RecipientInfos,
///       macAlgorithm MessageAuthenticationCodeAlgorithm,
///       digestAlgorithm [1] DigestAlgorithmIdentifier OPTIONAL,
///       encapContentInfo EncapsulatedContentInfo,
///       authAttrs [2] IMPLICIT AuthAttributes OPTIONAL,
///       mac MessageAuthenticationCode,
///       unauthAttrs [3] IMPLICIT UnauthAttributes OPTIONAL }
///
/// AuthAttributes ::= SET SIZE (1..MAX) OF Attribute
///
/// UnauthAttributes ::= SET SIZE (1..MAX) OF Attribute
///
/// MessageAuthenticationCode ::= OCTET STRING
/// </code>
/// </remarks>
public partial class AuthenticatedData : Asn1Encodable {
	private DerInteger version;

	private global::Org.BouncyCastle.Asn1.Cms.OriginatorInfo originatorInfo;

	private Asn1Set recipientInfos;

	private AlgorithmIdentifier macAlgorithm;

	private AlgorithmIdentifier digestAlgorithm;

	private ContentInfo encapsulatedContentInfo;

	private Asn1Set authAttrs;

	private Asn1OctetString mac;

	private Asn1Set unauthAttrs;

	public AuthenticatedData(global::Org.BouncyCastle.Asn1.Cms.OriginatorInfo originatorInfo, Asn1Set recipientInfos, AlgorithmIdentifier macAlgorithm, AlgorithmIdentifier digestAlgorithm, ContentInfo encapsulatedContent, Asn1Set authAttrs, Asn1OctetString mac, Asn1Set unauthAttrs) {
		if (digestAlgorithm != null || authAttrs != null) {
			if (digestAlgorithm == null || authAttrs == null) {
				throw new System.ArgumentException("digestAlgorithm and authAttrs must be set together");
			}
		}
		version = DerInteger.ValueOf(CalculateVersion(originatorInfo));
		this.originatorInfo = originatorInfo;
		this.macAlgorithm = macAlgorithm;
		this.digestAlgorithm = digestAlgorithm;
		this.recipientInfos = recipientInfos;
		this.encapsulatedContentInfo = encapsulatedContent;
		this.authAttrs = authAttrs;
		this.mac = mac;
		this.unauthAttrs = unauthAttrs;
	}

	private AuthenticatedData(Asn1Sequence seq) {
		if (seq.Count < 5) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		int index = 0;
		version = DerInteger.GetInstance(seq.GetObjectAt(index++));
		object tmp = seq.GetObjectAt(index++);
		if (tmp is Asn1TaggedObject) {
			originatorInfo = global::Org.BouncyCastle.Asn1.Cms.OriginatorInfo.GetInstance(Asn1TaggedObject.GetInstance(tmp, IBerTags.ContextSpecific, 0), false);
			tmp = seq.GetObjectAt(index++);
		}
		recipientInfos = Asn1Set.GetInstance(tmp);
		macAlgorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(index++));
		tmp = seq.GetObjectAt(index++);
		if (tmp is Asn1TaggedObject) {
			digestAlgorithm = AlgorithmIdentifier.GetInstance(Asn1TaggedObject.GetInstance(tmp, IBerTags.ContextSpecific, 1), false);
			if (seq.Count <= index) {
				throw new System.ArgumentException("Bad sequence size: " + seq.Count);
			}
			tmp = seq.GetObjectAt(index++);
		}
		encapsulatedContentInfo = ContentInfo.GetInstance(tmp);
		if (seq.Count <= index) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		tmp = seq.GetObjectAt(index++);
		if (tmp is Asn1TaggedObject) {
			authAttrs = Asn1Set.GetInstance(Asn1TaggedObject.GetInstance(tmp, IBerTags.ContextSpecific, 2), false);
			if (seq.Count <= index) {
				throw new System.ArgumentException("Bad sequence size: " + seq.Count);
			}
			tmp = seq.GetObjectAt(index++);
		}
		mac = Asn1OctetString.GetInstance(tmp);
		if (seq.Count > index) {
			unauthAttrs = Asn1Set.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(index++), IBerTags.ContextSpecific, 3), false);
		}
		if (index != seq.Count) {
			throw new System.ArgumentException("unexpected element at position " + index);
		}
		if ((digestAlgorithm != null) != (authAttrs != null)) {
			throw new System.ArgumentException("digestAlgorithm and authAttrs must be set together");
		}
	}

	/// <summary>Return an AuthenticatedData object from a tagged object.</summary>
	/// <param name="obj">the tagged object holding the object we want.</param>
	/// <param name="explicit">
	/// true if the object is meant to be explicitly
	///                 tagged false otherwise.
	/// </param>
	/// <returns>a reference that can be assigned to AuthenticatedData (may be null)</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///                                  tagged object cannot be converted.
	/// </remarks>
	public static AuthenticatedData GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Return an AuthenticatedData object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <returns>a reference that can be assigned to AuthenticatedData (may be null)</returns>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="AuthenticatedData"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with AuthenticatedData structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static AuthenticatedData GetInstance(object obj) {
		if (obj is AuthenticatedData) {
			return (AuthenticatedData)obj;
		}
		else if (obj != null) {
			return new AuthenticatedData(Asn1Sequence.GetInstance(obj));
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

	public virtual AlgorithmIdentifier MacAlgorithm {
		get {
			return macAlgorithm;
		}
	}

	public virtual AlgorithmIdentifier DigestAlgorithm {
		get {
			return digestAlgorithm;
		}
	}

	public virtual ContentInfo EncapsulatedContentInfo {
		get {
			return encapsulatedContentInfo;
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
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(9);
		v.Add(version);
		if (originatorInfo != null) {
			v.Add(new DerTaggedObject(false, 0, originatorInfo));
		}
		v.Add(recipientInfos);
		v.Add(macAlgorithm);
		if (digestAlgorithm != null) {
			v.Add(new DerTaggedObject(false, 1, digestAlgorithm));
		}
		v.Add(encapsulatedContentInfo);
		if (authAttrs != null) {
			v.Add(new DerTaggedObject(false, 2, authAttrs));
		}
		v.Add(mac);
		if (unauthAttrs != null) {
			v.Add(new DerTaggedObject(false, 3, unauthAttrs));
		}
		if (!encapsulatedContentInfo.IsDefiniteLength || recipientInfos is BerSet || unauthAttrs is BerSet) {
			return new BerSequence(v);
		}
		else {
			return new DLSequence(v);
		}
	}

	public static int CalculateVersion(global::Org.BouncyCastle.Asn1.Cms.OriginatorInfo origInfo) {
		/*
		 * IF (originatorInfo is present) AND
		 *    ((any certificates with a type of other are present) OR
		 *    (any crls with a type of other are present))
		 * THEN version is 3
		 * ELSE
		 *    IF ((originatorInfo is present) AND
		 *       (any version 2 attribute certificates are present))
		 *    THEN version is 1
		 *    ELSE version is 0
		 */
		if (origInfo != null) {
			Asn1Set crls = origInfo.Crls;
			if (crls != null) {
				for (int i = 0, count = crls.Count; i < count; ++i) {
					Asn1Encodable element = crls.GetObjectAt(i);
					if (element is Asn1TaggedObject) {
						Asn1TaggedObject tagged = (Asn1TaggedObject)element;
						// RevocationInfoChoice.other
						if (tagged.HasContextTag(1)) {
							return 3;
						}
					}
				}
			}
			Asn1Set certs = origInfo.Certificates;
			if (certs != null) {
				bool anyV2AttrCerts = false;
				for (int i = 0, count = certs.Count; i < count; ++i) {
					Asn1Encodable element = certs.GetObjectAt(i);
					if (element is Asn1TaggedObject) {
						Asn1TaggedObject tagged = (Asn1TaggedObject)element;
						// CertificateChoices.other
						if (tagged.HasContextTag(3)) {
							return 3;
						}
						// CertificateChoices.v2AttrCert
						anyV2AttrCerts = anyV2AttrCerts || tagged.HasContextTag(2);
					}
				}
				if (anyV2AttrCerts) {
					return 1;
				}
			}
		}
		return 0;
	}
}

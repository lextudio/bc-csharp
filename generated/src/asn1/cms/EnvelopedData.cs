namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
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
/// <see href="https://tools.ietf.org/html/rfc5652#section-6.1">RFC 5652</see> EnvelopedData object.
/// </summary>
/// <remarks>
/// <code>
/// EnvelopedData ::= SEQUENCE {
///     version CMSVersion,
///     originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
///     recipientInfos RecipientInfos,
///     encryptedContentInfo EncryptedContentInfo,
///     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL
/// }
/// </code>
/// </remarks>
public partial class EnvelopedData : Asn1Encodable {
	private DerInteger version;

	private global::Org.BouncyCastle.Asn1.Cms.OriginatorInfo originatorInfo;

	private Asn1Set recipientInfos;

	private global::Org.BouncyCastle.Asn1.Cms.EncryptedContentInfo encryptedContentInfo;

	private Asn1Set unprotectedAttrs;

	public EnvelopedData(global::Org.BouncyCastle.Asn1.Cms.OriginatorInfo originatorInfo, Asn1Set recipientInfos, global::Org.BouncyCastle.Asn1.Cms.EncryptedContentInfo encryptedContentInfo, Asn1Set unprotectedAttrs) {
		version = DerInteger.ValueOf(CalculateVersion(originatorInfo, recipientInfos, unprotectedAttrs));
		this.originatorInfo = originatorInfo;
		this.recipientInfos = recipientInfos;
		this.encryptedContentInfo = encryptedContentInfo;
		this.unprotectedAttrs = unprotectedAttrs;
	}

	public EnvelopedData(global::Org.BouncyCastle.Asn1.Cms.OriginatorInfo originatorInfo, Asn1Set recipientInfos, global::Org.BouncyCastle.Asn1.Cms.EncryptedContentInfo encryptedContentInfo, Attributes unprotectedAttrs) {
		version = DerInteger.ValueOf(CalculateVersion(originatorInfo, recipientInfos, Asn1Set.GetInstance(unprotectedAttrs)));
		this.originatorInfo = originatorInfo;
		this.recipientInfos = recipientInfos;
		this.encryptedContentInfo = encryptedContentInfo;
		this.unprotectedAttrs = Asn1Set.GetInstance(unprotectedAttrs);
	}

	private EnvelopedData(Asn1Sequence seq) {
		if (seq.Count < 3) {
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
		if (seq.Count <= index) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		encryptedContentInfo = global::Org.BouncyCastle.Asn1.Cms.EncryptedContentInfo.GetInstance(seq.GetObjectAt(index++));
		if (seq.Count > index) {
			unprotectedAttrs = Asn1Set.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(index++), IBerTags.ContextSpecific, 1), false);
		}
		if (index != seq.Count) {
			throw new System.ArgumentException("unexpected element at position " + index);
		}
	}

	/// <summary>Return an EnvelopedData object from a tagged object.</summary>
	/// <param name="obj">the tagged object holding the object we want.</param>
	/// <param name="explicit">
	/// true if the object is meant to be explicitly
	///                 tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///                                  tagged object cannot be converted.
	/// </remarks>
	public static EnvelopedData GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Return an EnvelopedData object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="EnvelopedData"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with EnvelopedData structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static EnvelopedData GetInstance(object obj) {
		if (obj is EnvelopedData) {
			return (EnvelopedData)obj;
		}
		if (obj != null) {
			return new EnvelopedData(Asn1Sequence.GetInstance(obj));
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

	public virtual global::Org.BouncyCastle.Asn1.Cms.EncryptedContentInfo EncryptedContentInfo {
		get {
			return encryptedContentInfo;
		}
	}

	public virtual Asn1Set UnprotectedAttrs {
		get {
			return unprotectedAttrs;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// The encoding follows the components, as for <see cref="SignedData"/>: if the
	/// encrypted content info or any of the sets carries the indefinite-length
	/// (BER) form the sequence is BER, otherwise it is definite-length.
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(5);
		v.Add(version);
		if (originatorInfo != null) {
			v.Add(new DerTaggedObject(false, 0, originatorInfo));
		}
		v.Add(recipientInfos);
		v.Add(encryptedContentInfo);
		if (unprotectedAttrs != null) {
			v.Add(new DerTaggedObject(false, 1, unprotectedAttrs));
		}
		if (encryptedContentInfo.ToAsn1Object() is BerSequence || recipientInfos is BerSet || unprotectedAttrs is BerSet) {
			return new BerSequence(v);
		}
		else {
			return new DLSequence(v);
		}
	}

	public static int CalculateVersion(global::Org.BouncyCastle.Asn1.Cms.OriginatorInfo originatorInfo, Asn1Set recipientInfos, Asn1Set unprotectedAttrs) {
		/*
		 * IF (originatorInfo is present) AND
		 *    ((any certificates with a type of other are present) OR
		 *    (any crls with a type of other are present))
		 * THEN version is 4
		 * ELSE
		 *    IF ((originatorInfo is present) AND
		 *       (any version 2 attribute certificates are present)) OR
		 *       (any RecipientInfo structures include pwri) OR
		 *       (any RecipientInfo structures include ori)
		 *    THEN version is 3
		 *    ELSE
		 *       IF (originatorInfo is absent) AND
		 *          (unprotectedAttrs is absent) AND
		 *          (all RecipientInfo structures are version 0)
		 *       THEN version is 0
		 *       ELSE version is 2
		 */
		if (originatorInfo != null) {
			Asn1Set crls = originatorInfo.Crls;
			if (crls != null) {
				for (int i = 0, count = crls.Count; i < count; ++i) {
					Asn1Encodable element = crls.GetObjectAt(i);
					if (element is Asn1TaggedObject) {
						Asn1TaggedObject tagged = (Asn1TaggedObject)element;
						// RevocationInfoChoice.other
						if (tagged.HasContextTag(1)) {
							return 4;
						}
					}
				}
			}
			Asn1Set certs = originatorInfo.Certificates;
			if (certs != null) {
				bool anyV2AttrCerts = false;
				for (int i = 0, count = certs.Count; i < count; ++i) {
					Asn1Encodable element = certs.GetObjectAt(i);
					if (element is Asn1TaggedObject) {
						Asn1TaggedObject tagged = (Asn1TaggedObject)element;
						// CertificateChoices.other
						if (tagged.HasContextTag(3)) {
							return 4;
						}
						// CertificateChoices.v2AttrCert
						anyV2AttrCerts = anyV2AttrCerts || tagged.HasContextTag(2);
					}
				}
				if (anyV2AttrCerts) {
					return 3;
				}
			}
		}
		bool allV0Recipients = true;
		for (int i = 0, count = recipientInfos.Count; i < count; ++i) {
			RecipientInfo recipientInfo = RecipientInfo.GetInstance(recipientInfos.GetObjectAt(i));
			// (any RecipientInfo structures include pwri) OR
			// (any RecipientInfo structures include ori)
			if (recipientInfo.IsPasswordOrOther()) {
				return 3;
			}
			// (all RecipientInfo structures are version 0)
			// -- 'kari.version' is always 3
			// -- 'kekri.version' is always 4
			// -- 'pwri' and 'ori' have already been excluded
			allV0Recipients = allV0Recipients && recipientInfo.IsKeyTransV0();
		}
		if (originatorInfo == null && unprotectedAttrs == null && allV0Recipients) {
			return 0;
		}
		return 2;
	}
}

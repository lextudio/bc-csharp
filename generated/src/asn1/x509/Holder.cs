namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>The Holder object.</summary>
/// <remarks>
/// <para>
/// For an v2 attribute certificate this is:
///
/// <code>
///            Holder ::= SEQUENCE {
///                  baseCertificateID   [0] IssuerSerial OPTIONAL,
///                           -- the issuer and serial number of
///                           -- the holder's Public Key Certificate
///                  entityName          [1] GeneralNames OPTIONAL,
///                           -- the name of the claimant or role
///                  objectDigestInfo    [2] ObjectDigestInfo OPTIONAL
///                           -- used to directly authenticate the holder,
///                           -- for example, an executable
///            }
/// </code>
///
/// </para><para>
/// For an v1 attribute certificate this is:
///
/// <code>
///         subject CHOICE {
///          baseCertificateID [0] EXPLICIT IssuerSerial,
///          -- associated with a Public Key Certificate
///          subjectName [1] EXPLICIT GeneralNames },
///          -- associated with a name
/// </code></para>
/// </remarks>
public partial class Holder : Asn1Encodable {
	public const int V1CertificateHolder = 0;

	public const int V2CertificateHolder = 1;

	internal IssuerSerial baseCertificateID;

	internal GeneralNames entityName;

	internal global::Org.BouncyCastle.Asn1.X509.ObjectDigestInfo objectDigestInfo;

	private int version = V2CertificateHolder;

	public static Holder GetInstance(object obj) {
		if (obj is Holder) {
			return (Holder)obj;
		}
		else if (obj is Asn1TaggedObject) {
			return new Holder(Asn1TaggedObject.GetInstance(obj));
		}
		else if (obj != null) {
			return new Holder(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>Constructor for a holder for an V1 attribute certificate.</summary>
	/// <param name="tagObj">The ASN.1 tagged holder object.</param>
	private Holder(Asn1TaggedObject tagObj) {
		switch (tagObj.TagNo) {
		case 0:
			baseCertificateID = IssuerSerial.GetInstance(tagObj, true);
			break;
		case 1:
			entityName = GeneralNames.GetInstance(tagObj, true);
			break;
		default:
			throw new System.ArgumentException("unknown tag");
		}
		version = V1CertificateHolder;
	}

	/// <summary>Constructor for a holder for an V2 attribute certificate.</summary>
	/// <param name="seq">The ASN.1 sequence.</param>
	private Holder(Asn1Sequence seq) {
		if (seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		int lastTagNo = -1;
		for (int i = 0; i != seq.Count; i++) {
			Asn1TaggedObject tObj = Asn1TaggedObject.GetInstance(seq.GetObjectAt(i), IBerTags.ContextSpecific);
			if (tObj.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tObj.TagNo + "] repeated or out of order");
			}
			lastTagNo = tObj.TagNo;
			switch (tObj.TagNo) {
			case 0:
				baseCertificateID = IssuerSerial.GetInstance(tObj, false);
				break;
			case 1:
				entityName = GeneralNames.GetInstance(tObj, false);
				break;
			case 2:
				objectDigestInfo = global::Org.BouncyCastle.Asn1.X509.ObjectDigestInfo.GetInstance(tObj, false);
				break;
			default:
				throw new System.ArgumentException("unknown tag");
			}
		}
		version = V2CertificateHolder;
	}

	public Holder(IssuerSerial baseCertificateID) : this(baseCertificateID, V2CertificateHolder) {
	}

	/// <summary>
	/// Constructs a holder from a IssuerSerial for a V1 or V2 certificate.
	/// .
	/// </summary>
	/// <param name="baseCertificateID">The IssuerSerial.</param>
	/// <param name="version">The version of the attribute certificate.</param>
	public Holder(IssuerSerial baseCertificateID, int version) {
		this.baseCertificateID = baseCertificateID;
		this.version = version;
	}

	/// <summary>Constructs a holder with an entityName for V2 attribute certificates.</summary>
	/// <param name="entityName">The entity or subject name.</param>
	public Holder(GeneralNames entityName) : this(entityName, V2CertificateHolder) {
	}

	/// <summary>
	/// Constructs a holder with an entityName for V2 attribute certificates or
	/// with a subjectName for V1 attribute certificates.
	/// </summary>
	/// <param name="entityName">The entity or subject name.</param>
	/// <param name="version">The version of the attribute certificate.</param>
	public Holder(GeneralNames entityName, int version) {
		this.entityName = entityName;
		this.version = version;
	}

	/// <summary>Constructs a holder from an object digest info.</summary>
	/// <param name="objectDigestInfo">The object digest info object.</param>
	public Holder(global::Org.BouncyCastle.Asn1.X509.ObjectDigestInfo objectDigestInfo) {
		this.objectDigestInfo = objectDigestInfo;
	}

	/// <summary>
	/// Returns 1 for V2 attribute certificates or 0 for V1 attribute
	/// certificates.
	/// </summary>
	/// <returns>The version of the attribute certificate.</returns>
	public virtual int Version {
		get {
			return version;
		}
	}

	public virtual IssuerSerial BaseCertificateID {
		get {
			return baseCertificateID;
		}
	}

	/// <summary>
	/// Returns the entityName for an V2 attribute certificate or the subjectName
	/// for an V1 attribute certificate.
	/// </summary>
	/// <returns>The entityname or subjectname.</returns>
	public virtual GeneralNames EntityName {
		get {
			return entityName;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.ObjectDigestInfo ObjectDigestInfo {
		get {
			return objectDigestInfo;
		}
	}

	public override Asn1Object ToAsn1Object() {
		if (version == V2CertificateHolder) {
			Asn1EncodableVector v = new Asn1EncodableVector(3);
			if (baseCertificateID != null) {
				v.Add(new DerTaggedObject(false, 0, baseCertificateID));
			}
			if (entityName != null) {
				v.Add(new DerTaggedObject(false, 1, entityName));
			}
			if (objectDigestInfo != null) {
				v.Add(new DerTaggedObject(false, 2, objectDigestInfo));
			}
			return new DerSequence(v);
		}
		else {
			if (entityName != null) {
				return new DerTaggedObject(true, 1, entityName);
			}
			else {
				return new DerTaggedObject(true, 0, baseCertificateID);
			}
		}
	}
}

namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using EncryptedKey = Org.BouncyCastle.Asn1.Crmf.EncryptedKey;
using EncryptedValue = Org.BouncyCastle.Asn1.Crmf.EncryptedValue;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using PkiPublicationInfo = Org.BouncyCastle.Asn1.Crmf.PkiPublicationInfo;

/// <summary>
/// <code>
/// CertifiedKeyPair ::= SEQUENCE {
///                                  certOrEncCert       CertOrEncCert,
///                                  privateKey      [0] EncryptedKey      OPTIONAL,
///                                  -- see [CRMF] for comment on encoding
///                                  publicationInfo [1] PKIPublicationInfo  OPTIONAL
///       }
/// </code>
/// </summary>
public partial class CertifiedKeyPair : Asn1Encodable {
	private readonly global::Org.BouncyCastle.Asn1.Cmp.CertOrEncCert certOrEncCert;

	private EncryptedKey privateKey;

	private PkiPublicationInfo publicationInfo;

	private CertifiedKeyPair(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		certOrEncCert = global::Org.BouncyCastle.Asn1.Cmp.CertOrEncCert.GetInstance(seq.GetObjectAt(0));
		// privateKey [0] and publicationInfo [1], each optional, in that order
		int lastTagNo = -1;
		for (int i = 1; i < seq.Count; i++) {
			Asn1TaggedObject tagged = Asn1TaggedObject.GetInstance(seq.GetObjectAt(i), IBerTags.ContextSpecific);
			if (tagged.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tagged.TagNo + "] repeated or out of order");
			}
			lastTagNo = tagged.TagNo;
			if (tagged.TagNo == 0) {
				privateKey = EncryptedKey.GetInstance(tagged.ExplicitBaseObject);
			}
			else if (tagged.TagNo == 1) {
				publicationInfo = PkiPublicationInfo.GetInstance(tagged.ExplicitBaseObject);
			}
			else {
				throw new System.ArgumentException("unknown tag: " + tagged.TagNo);
			}
		}
	}

	public CertifiedKeyPair(global::Org.BouncyCastle.Asn1.Cmp.CertOrEncCert certOrEncCert) : this(certOrEncCert, (EncryptedKey)(null), null) {
	}

	public CertifiedKeyPair(global::Org.BouncyCastle.Asn1.Cmp.CertOrEncCert certOrEncCert, EncryptedKey privateKey, PkiPublicationInfo publicationInfo) {
		if (certOrEncCert == null) {
			throw new System.ArgumentException("'certOrEncCert' cannot be null");
		}
		this.certOrEncCert = certOrEncCert;
		this.privateKey = privateKey;
		this.publicationInfo = publicationInfo;
	}

	public CertifiedKeyPair(global::Org.BouncyCastle.Asn1.Cmp.CertOrEncCert certOrEncCert, EncryptedValue privateKey, PkiPublicationInfo publicationInfo) {
		if (certOrEncCert == null) {
			throw new System.ArgumentException("'certOrEncCert' cannot be null");
		}
		this.certOrEncCert = certOrEncCert;
		this.privateKey = (privateKey != null) ? new EncryptedKey(privateKey) : null;
		this.publicationInfo = publicationInfo;
	}

	public static CertifiedKeyPair GetInstance(object o) {
		if (o is CertifiedKeyPair) {
			return (CertifiedKeyPair)o;
		}
		if (o != null) {
			return new CertifiedKeyPair(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual global::Org.BouncyCastle.Asn1.Cmp.CertOrEncCert CertOrEncCert {
		get {
			return certOrEncCert;
		}
	}

	public virtual EncryptedKey PrivateKey {
		get {
			return privateKey;
		}
	}

	public virtual PkiPublicationInfo PublicationInfo {
		get {
			return publicationInfo;
		}
	}

	/// <summary>Return the primitive representation of PKIPublicationInfo.</summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(certOrEncCert);
		if (privateKey != null) {
			v.Add(new DerTaggedObject(true, 0, privateKey));
		}
		if (publicationInfo != null) {
			v.Add(new DerTaggedObject(true, 1, publicationInfo));
		}
		return new DerSequence(v);
	}
}

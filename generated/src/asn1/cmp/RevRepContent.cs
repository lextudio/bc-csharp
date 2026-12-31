namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using CertId = Org.BouncyCastle.Asn1.Crmf.CertId;
using CertificateList = Org.BouncyCastle.Asn1.X509.CertificateList;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// <code>
/// RevRepContent ::= SEQUENCE {
///          status       SEQUENCE SIZE (1..MAX) OF PKIStatusInfo,
///          -- in same order as was sent in RevReqContent
///          revCerts [0] SEQUENCE SIZE (1..MAX) OF CertId
///                                              OPTIONAL,
///          -- IDs for which revocation was requested
///          -- (same order as status)
///          crls     [1] SEQUENCE SIZE (1..MAX) OF CertificateList OPTIONAL
///          -- the resulting CRLs (there may be more than one)
///      }
/// </code>
/// </summary>
public partial class RevRepContent : Asn1Encodable {
	private readonly Asn1Sequence status;

	private Asn1Sequence revCerts;

	private Asn1Sequence crls;

	private RevRepContent(Asn1Sequence seq) {
		Enumeration<object> en = seq.Objects;
		status = Asn1Sequence.GetInstance(en.NextElement());
		int lastTagNo = -1;
		while (en.HasMoreElements()) {
			Asn1TaggedObject tObj = Asn1TaggedObject.GetInstance(en.NextElement(), IBerTags.ContextSpecific);
			if (tObj.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tObj.TagNo + "] repeated or out of order");
			}
			lastTagNo = tObj.TagNo;
			if (tObj.HasContextTag(0)) {
				revCerts = Asn1Sequence.GetInstance(tObj, true);
			}
			else if (tObj.HasContextTag(1)) {
				crls = Asn1Sequence.GetInstance(tObj, true);
			}
			else {
				throw new System.ArgumentException("unknown tag: " + tObj.TagNo);
			}
		}
	}

	public static RevRepContent GetInstance(object o) {
		if (o is RevRepContent) {
			return (RevRepContent)o;
		}
		if (o != null) {
			return new RevRepContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual PkiStatusInfo[] Status {
		get {
			PkiStatusInfo[] results = new PkiStatusInfo[status.Count];
			for (int i = 0; i != results.Length; i++) {
				results[i] = PkiStatusInfo.GetInstance(status.GetObjectAt(i));
			}
			return results;
		}
	}

	public virtual CertId[] RevCerts {
		get {
			if (revCerts == null) {
				return null;
			}
			CertId[] results = new CertId[revCerts.Count];
			for (int i = 0; i != results.Length; i++) {
				results[i] = CertId.GetInstance(revCerts.GetObjectAt(i));
			}
			return results;
		}
	}

	public virtual CertificateList[] Crls {
		get {
			if (crls == null) {
				return null;
			}
			CertificateList[] results = new CertificateList[crls.Count];
			for (int i = 0; i != results.Length; i++) {
				results[i] = CertificateList.GetInstance(crls.GetObjectAt(i));
			}
			return results;
		}
	}

	/// <summary>
	/// <code>
	/// RevRepContent ::= SEQUENCE {
	///        status       SEQUENCE SIZE (1..MAX) OF PKIStatusInfo,
	///        -- in same order as was sent in RevReqContent
	///        revCerts [0] SEQUENCE SIZE (1..MAX) OF CertId OPTIONAL,
	///        -- IDs for which revocation was requested
	///        -- (same order as status)
	///        crls     [1] SEQUENCE SIZE (1..MAX) OF CertificateList OPTIONAL
	///        -- the resulting CRLs (there may be more than one)
	///   }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(status);
		AddOptional(v, 0, revCerts);
		AddOptional(v, 1, crls);
		return new DerSequence(v);
	}

	private void AddOptional(Asn1EncodableVector v, int tagNo, Asn1Encodable obj) {
		if (obj != null) {
			v.Add(new DerTaggedObject(true, tagNo, obj));
		}
	}
}

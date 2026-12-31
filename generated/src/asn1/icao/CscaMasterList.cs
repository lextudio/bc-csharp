namespace Org.BouncyCastle.Asn1.Icao;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerSet = Org.BouncyCastle.Asn1.DerSet;
using X509CertificateStructure = Org.BouncyCastle.Asn1.X509.X509CertificateStructure;

/// <summary>
/// The CscaMasterList object. This object can be wrapped in a
/// CMSSignedData to be published in LDAP.
/// </summary>
/// <remarks>
/// <code>
/// CscaMasterList ::= SEQUENCE {
///   version                CscaMasterListVersion,
///   certList               SET OF Certificate }
///
/// CscaMasterListVersion :: INTEGER {v0(0)}
/// </code>
/// </remarks>
public partial class CscaMasterList : Asn1Encodable {
	private DerInteger version = DerInteger.Zero;

	private X509CertificateStructure[] certList;

	public static CscaMasterList GetInstance(object obj) {
		if (obj is CscaMasterList) {
			return (CscaMasterList)obj;
		}
		else if (obj != null) {
			return new CscaMasterList(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private CscaMasterList(Asn1Sequence seq) {
		if (seq == null || seq.Count == 0) {
			throw new System.ArgumentException("null or empty sequence passed.");
		}
		if (seq.Count != 2) {
			throw new System.ArgumentException("Incorrect sequence size: " + seq.Count);
		}
		version = DerInteger.GetInstance(seq.GetObjectAt(0));
		Asn1Set certSet = Asn1Set.GetInstance(seq.GetObjectAt(1));
		certList = new X509CertificateStructure[certSet.Count];
		for (int i = 0; i < certList.Length; i++) {
			certList[i] = X509CertificateStructure.GetInstance(certSet.GetObjectAt(i));
		}
	}

	public CscaMasterList(X509CertificateStructure[] certStructs) {
		certList = CopyCertList(certStructs);
	}

	public virtual int Version {
		get {
			return version.IntValueExact;
		}
	}

	public virtual X509CertificateStructure[] CertStructs {
		get {
			return CopyCertList(certList);
		}
	}

	private X509CertificateStructure[] CopyCertList(X509CertificateStructure[] orig) {
		X509CertificateStructure[] certs = new X509CertificateStructure[orig.Length];
		for (int i = 0; i != certs.Length; i++) {
			certs[i] = orig[i];
		}
		return certs;
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(version, new DerSet(certList));
	}
}

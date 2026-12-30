namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using CertID = Org.BouncyCastle.Asn1.Ocsp.CertID;
using CertStatus = Org.BouncyCastle.Asn1.Ocsp.CertStatus;
using CertificateList = Org.BouncyCastle.Asn1.X509.CertificateList;
using ContentInfo = Org.BouncyCastle.Asn1.Cms.ContentInfo;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using EssCertID = Org.BouncyCastle.Asn1.Ess.EssCertID;
using Extension = Org.BouncyCastle.Asn1.X509.Extension;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;
using OcspResponse = Org.BouncyCastle.Asn1.Ocsp.OcspResponse;
using PkiStatusInfo = Org.BouncyCastle.Asn1.Cmp.PkiStatusInfo;
using SmimeCapabilities = Org.BouncyCastle.Asn1.Smime.SmimeCapabilities;
using X509CertificateStructure = Org.BouncyCastle.Asn1.X509.X509CertificateStructure;

/*
 * <pre>
 * CertEtcToken ::= CHOICE {
 *         certificate                  [0] IMPLICIT Certificate ,
 *         esscertid                    [1] ESSCertId ,
 *         pkistatus                    [2] IMPLICIT PKIStatusInfo ,
 *         assertion                    [3] ContentInfo ,
 *         crl                          [4] IMPLICIT CertificateList,
 *         ocspcertstatus               [5] CertStatus,
 *         oscpcertid                   [6] IMPLICIT CertId ,
 *         oscpresponse                 [7] IMPLICIT OCSPResponse,
 *         capabilities                 [8] SMIMECapabilities,
 *         extension                    Extension
 * }
 * </pre>
 */
public partial class CertEtcToken : Asn1Encodable, IAsn1Choice {
	public const int TAG_CERTIFICATE = 0;

	public const int TAG_ESSCERTID = 1;

	public const int TAG_PKISTATUS = 2;

	public const int TAG_ASSERTION = 3;

	public const int TAG_CRL = 4;

	public const int TAG_OCSPCERTSTATUS = 5;

	public const int TAG_OCSPCERTID = 6;

	public const int TAG_OCSPRESPONSE = 7;

	public const int TAG_CAPABILITIES = 8;

	private static readonly bool[] @explicit = new bool[] { false, true, false, true, false, true, false, false, true };

	private int tagNo;

	private Asn1Encodable value;

	private Extension extension;

	public CertEtcToken(int tagNo, Asn1Encodable value) {
		this.tagNo = tagNo;
		this.value = value;
	}

	public CertEtcToken(Extension extension) {
		this.tagNo = -1;
		this.extension = extension;
	}

	private CertEtcToken(Asn1TaggedObject choice) {
		this.tagNo = choice.TagNo;
		switch (tagNo) {
		case TAG_CERTIFICATE:
			value = X509CertificateStructure.GetInstance(choice, false);
			break;
		case TAG_ESSCERTID:
			value = EssCertID.GetInstance(choice.GetExplicitBaseObject());
			break;
		case TAG_PKISTATUS:
			value = PkiStatusInfo.GetInstance(choice, false);
			break;
		case TAG_ASSERTION:
			value = ContentInfo.GetInstance(choice.GetExplicitBaseObject());
			break;
		case TAG_CRL:
			value = CertificateList.GetInstance(choice, false);
			break;
		case TAG_OCSPCERTSTATUS:
			value = CertStatus.GetInstance(choice.GetExplicitBaseObject());
			break;
		case TAG_OCSPCERTID:
			value = CertID.GetInstance(choice, false);
			break;
		case TAG_OCSPRESPONSE:
			value = OcspResponse.GetInstance(choice, false);
			break;
		case TAG_CAPABILITIES:
			value = SmimeCapabilities.GetInstance(choice.GetExplicitBaseObject());
			break;
		default:
			throw new System.ArgumentException("Unknown tag: " + tagNo);
		}
	}

	public static CertEtcToken GetInstance(object obj) {
		if (obj is CertEtcToken) {
			return (CertEtcToken)obj;
		}
		else if (obj is Asn1TaggedObject) {
			return new CertEtcToken(Asn1TaggedObject.GetContextInstance(obj));
		}
		else if (obj != null) {
			return new CertEtcToken(Extension.GetInstance(obj));
		}
		return null;
	}

	public override Asn1Object ToAsn1Object() {
		if (extension == null) {
			return new DerTaggedObject(@explicit[tagNo], tagNo, value);
		}
		else {
			return extension.ToAsn1Object();
		}
	}

	public virtual int GetTagNo() {
		return tagNo;
	}

	public virtual Asn1Encodable GetValue() {
		return value;
	}

	public virtual Extension GetExtension() {
		return extension;
	}

	public override string ToString() {
		return "CertEtcToken {\n" + value + "}\n";
	}

	public static CertEtcToken[] ArrayFromSequence(Asn1Sequence seq) {
		CertEtcToken[] tmp = new CertEtcToken[seq.Count];
		for (int i = 0; i != tmp.Length; i++) {
			tmp[i] = GetInstance(seq.GetObjectAt(i));
		}
		return tmp;
	}
}

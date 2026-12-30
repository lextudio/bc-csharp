namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/*
 * KeyRecRepContent ::= SEQUENCE {
 *          status                  PKIStatusInfo,
 *          newSigCert          [0] CMPCertificate OPTIONAL,
 *          caCerts             [1] SEQUENCE SIZE (1..MAX) OF
 *                                              CMPCertificate OPTIONAL,
 *          keyPairHist         [2] SEQUENCE SIZE (1..MAX) OF
 *                                              CertifiedKeyPair OPTIONAL
 *      }
 */
public partial class KeyRecRepContent : Asn1Encodable {
	private readonly PkiStatusInfo status;

	private CmpCertificate newSigCert;

	private Asn1Sequence caCerts;

	private Asn1Sequence keyPairHist;

	private KeyRecRepContent(Asn1Sequence seq) {
		Enumeration<object> en = seq.GetObjects();
		status = PkiStatusInfo.GetInstance(en.NextElement());
		int lastTagNo = -1;
		while (en.HasMoreElements()) {
			Asn1TaggedObject tObj = Asn1TaggedObject.GetContextInstance(en.NextElement());
			if (tObj.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tObj.TagNo + "] repeated or out of order");
			}
			lastTagNo = tObj.TagNo;
			switch (tObj.TagNo) {
			case 0:
				newSigCert = CmpCertificate.GetInstance(tObj.GetExplicitBaseObject());
				break;
			case 1:
				caCerts = Asn1Sequence.GetInstance(tObj.GetExplicitBaseObject());
				break;
			case 2:
				keyPairHist = Asn1Sequence.GetInstance(tObj.GetExplicitBaseObject());
				break;
			default:
				throw new System.ArgumentException("unknown tag number: " + tObj.TagNo);
			}
		}
	}

	public static KeyRecRepContent GetInstance(object o) {
		if (o is KeyRecRepContent) {
			return (KeyRecRepContent)o;
		}
		if (o != null) {
			return new KeyRecRepContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual PkiStatusInfo Status {
		get {
			return status;
		}
	}

	public virtual CmpCertificate NewSigCert {
		get {
			return newSigCert;
		}
	}

	public virtual CmpCertificate[] GetCACerts() {
		if (caCerts == null) {
			return null;
		}
		CmpCertificate[] results = new CmpCertificate[caCerts.Count];
		for (int i = 0; i != results.Length; i++) {
			results[i] = CmpCertificate.GetInstance(caCerts.GetObjectAt(i));
		}
		return results;
	}

	public virtual CertifiedKeyPair[] GetKeyPairHist() {
		if (keyPairHist == null) {
			return null;
		}
		CertifiedKeyPair[] results = new CertifiedKeyPair[keyPairHist.Count];
		for (int i = 0; i != results.Length; i++) {
			results[i] = CertifiedKeyPair.GetInstance(keyPairHist.GetObjectAt(i));
		}
		return results;
	}

	/*
	 * <pre>
	 * KeyRecRepContent ::= SEQUENCE {
	 *                         status                  PKIStatusInfo,
	 *                         newSigCert          [0] CMPCertificate OPTIONAL,
	 *                         caCerts             [1] SEQUENCE SIZE (1..MAX) OF
	 *                                                           CMPCertificate OPTIONAL,
	 *                         keyPairHist         [2] SEQUENCE SIZE (1..MAX) OF
	 *                                                           CertifiedKeyPair OPTIONAL
	 *              }
	 * </pre>
	 *
	 * @return a basic ASN.1 object representation.
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(status);
		AddOptional(v, 0, newSigCert);
		AddOptional(v, 1, caCerts);
		AddOptional(v, 2, keyPairHist);
		return new DerSequence(v);
	}

	private void AddOptional(Asn1EncodableVector v, int tagNo, Asn1Encodable obj) {
		if (obj != null) {
			v.Add(new DerTaggedObject(true, tagNo, obj));
		}
	}
}

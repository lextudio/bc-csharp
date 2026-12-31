namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// CertResponse ::= SEQUENCE {
/// certReqId           INTEGER,
/// status              PKIStatusInfo,
/// certifiedKeyPair    CertifiedKeyPair    OPTIONAL,
/// rspInfo             OCTET STRING        OPTIONAL
/// -- analogous to the id-regInfo-utf8Pairs string defined
/// -- for regInfo in CertReqMsg [CRMF]
/// }
/// </summary>
public partial class CertResponse : Asn1Encodable {
	private readonly DerInteger certReqId;

	private readonly PkiStatusInfo status;

	private global::Org.BouncyCastle.Asn1.Cmp.CertifiedKeyPair certifiedKeyPair;

	private Asn1OctetString rspInfo;

	private CertResponse(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 4) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		certReqId = DerInteger.GetInstance(seq.GetObjectAt(0));
		status = PkiStatusInfo.GetInstance(seq.GetObjectAt(1));
		if (seq.Count >= 3) {
			if (seq.Count == 3) {
				Asn1Encodable o = seq.GetObjectAt(2);
				if (o is Asn1OctetString) {
					rspInfo = Asn1OctetString.GetInstance(o);
				}
				else {
					certifiedKeyPair = global::Org.BouncyCastle.Asn1.Cmp.CertifiedKeyPair.GetInstance(o);
				}
			}
			else {
				certifiedKeyPair = global::Org.BouncyCastle.Asn1.Cmp.CertifiedKeyPair.GetInstance(seq.GetObjectAt(2));
				rspInfo = Asn1OctetString.GetInstance(seq.GetObjectAt(3));
			}
		}
	}

	public CertResponse(DerInteger certReqId, PkiStatusInfo status) : this(certReqId, status, null, null) {
	}

	public CertResponse(DerInteger certReqId, PkiStatusInfo status, global::Org.BouncyCastle.Asn1.Cmp.CertifiedKeyPair certifiedKeyPair, Asn1OctetString rspInfo) {
		if (certReqId == null) {
			throw new System.ArgumentException("'certReqId' cannot be null");
		}
		if (status == null) {
			throw new System.ArgumentException("'status' cannot be null");
		}
		this.certReqId = certReqId;
		this.status = status;
		this.certifiedKeyPair = certifiedKeyPair;
		this.rspInfo = rspInfo;
	}

	public static CertResponse GetInstance(object o) {
		if (o is CertResponse) {
			return (CertResponse)o;
		}
		if (o != null) {
			return new CertResponse(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual DerInteger CertReqID {
		get {
			return certReqId;
		}
	}

	public virtual PkiStatusInfo Status {
		get {
			return status;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Cmp.CertifiedKeyPair CertifiedKeyPair {
		get {
			return certifiedKeyPair;
		}
	}

	public virtual Asn1OctetString RspInfo {
		get {
			return rspInfo;
		}
	}

	/// <summary>
	/// <code>
	/// CertResponse ::= SEQUENCE {
	///                            certReqId           INTEGER,
	///                            -- to match this response with corresponding request (a value
	///                            -- of -1 is to be used if certReqId is not specified in the
	///                            -- corresponding request)
	///                            status              PKIStatusInfo,
	///                            certifiedKeyPair    CertifiedKeyPair    OPTIONAL,
	///                            rspInfo             OCTET STRING        OPTIONAL
	///                            -- analogous to the id-regInfo-utf8Pairs string defined
	///                            -- for regInfo in CertReqMsg [CRMF]
	///             }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(certReqId);
		v.Add(status);
		if (certifiedKeyPair != null) {
			v.Add(certifiedKeyPair);
		}
		if (rspInfo != null) {
			v.Add(rspInfo);
		}
		return new DerSequence(v);
	}
}

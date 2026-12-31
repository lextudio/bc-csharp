namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class CertReqMsg : Asn1Encodable {
	private CertRequest certReq;

	private ProofOfPossession pop;

	private Asn1Sequence regInfo;

	private CertReqMsg(Asn1Sequence seq) {
		int count = seq.Count;
		int pos = 0;
		if (count < 1 || count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		certReq = CertRequest.GetInstance(seq.GetObjectAt(pos++));
		// popo ProofOfPossession OPTIONAL (a CHOICE of tagged alternatives), then regInfo OPTIONAL
		if (pos < count && seq.GetObjectAt(pos).ToAsn1Object() is Asn1TaggedObject) {
			pop = ProofOfPossession.GetInstance(seq.GetObjectAt(pos++));
		}
		if (pos < count) {
			regInfo = Asn1Sequence.GetInstance(seq.GetObjectAt(pos++));
		}
		if (pos != count) {
			throw new System.ArgumentException("unexpected element at position " + pos);
		}
	}

	/// <summary>Creates a new CertReqMsg.</summary>
	/// <param name="certReq">CertRequest</param>
	/// <param name="pop">may be null</param>
	/// <param name="regInfo">may be null</param>
	public CertReqMsg(CertRequest certReq, ProofOfPossession pop, AttributeTypeAndValue[] regInfo) {
		if (certReq == null) {
			throw new System.ArgumentException("'certReq' cannot be null");
		}
		this.certReq = certReq;
		this.pop = pop;
		if (regInfo != null) {
			this.regInfo = new DerSequence(regInfo);
		}
	}

	public static CertReqMsg GetInstance(object o) {
		if (o is CertReqMsg) {
			return (CertReqMsg)o;
		}
		else if (o != null) {
			return new CertReqMsg(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public static CertReqMsg GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public virtual CertRequest CertReq {
		get {
			return certReq;
		}
	}

	public virtual ProofOfPossession Pop {
		get {
			return pop;
		}
	}

	/// <remarks>Deprecated. use getPop</remarks>
	public virtual ProofOfPossession Popo {
		get {
			return pop;
		}
	}

	public virtual AttributeTypeAndValue[] RegInfo {
		get {
			if (regInfo == null) {
				return null;
			}
			AttributeTypeAndValue[] results = new AttributeTypeAndValue[regInfo.Count];
			for (int i = 0; i != results.Length; i++) {
				results[i] = AttributeTypeAndValue.GetInstance(regInfo.GetObjectAt(i));
			}
			return results;
		}
	}

	/// <summary>
	/// <code>
	/// CertReqMsg ::= SEQUENCE {
	///                    certReq   CertRequest,
	///                    popo       ProofOfPossession  OPTIONAL,
	///                    -- content depends upon key type
	///                    regInfo   SEQUENCE SIZE(1..MAX) OF AttributeTypeAndValue OPTIONAL }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(certReq);
		AddOptional(v, pop);
		AddOptional(v, regInfo);
		return new DerSequence(v);
	}

	private void AddOptional(Asn1EncodableVector v, Asn1Encodable obj) {
		if (obj != null) {
			v.Add(obj);
		}
	}
}

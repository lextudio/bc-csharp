namespace Org.BouncyCastle.Asn1.Ocsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using X509Extensions = Org.BouncyCastle.Asn1.X509.X509Extensions;

public partial class SingleResponse : Asn1Encodable {
	private CertID certID;

	private global::Org.BouncyCastle.Asn1.Ocsp.CertStatus certStatus;

	private Asn1GeneralizedTime thisUpdate;

	private Asn1GeneralizedTime nextUpdate;

	private Extensions singleExtensions;

	/*
	 * @deprecated use method taking ASN1GeneralizedTime and Extensions
	 * @param certID
	 * @param certStatus
	 * @param thisUpdate
	 * @param nextUpdate
	 * @param singleExtensions
	 */
	public SingleResponse(CertID certID, global::Org.BouncyCastle.Asn1.Ocsp.CertStatus certStatus, Asn1GeneralizedTime thisUpdate, Asn1GeneralizedTime nextUpdate, X509Extensions singleExtensions) : this(certID, certStatus, thisUpdate, nextUpdate, Extensions.GetInstance(singleExtensions)) {
	}

	public SingleResponse(CertID certID, global::Org.BouncyCastle.Asn1.Ocsp.CertStatus certStatus, Asn1GeneralizedTime thisUpdate, Asn1GeneralizedTime nextUpdate, Extensions singleExtensions) {
		this.certID = certID;
		this.certStatus = certStatus;
		this.thisUpdate = thisUpdate;
		this.nextUpdate = nextUpdate;
		this.singleExtensions = singleExtensions;
	}

	private SingleResponse(Asn1Sequence seq) {
		if (seq.Count < 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.certID = CertID.GetInstance(seq.GetObjectAt(0));
		this.certStatus = global::Org.BouncyCastle.Asn1.Ocsp.CertStatus.GetInstance(seq.GetObjectAt(1));
		this.thisUpdate = Asn1GeneralizedTime.GetInstance(seq.GetObjectAt(2));
		// nextUpdate [0] and singleExtensions [1], each optional, in that order
		int index = 3;
		if (index < seq.Count) {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(index), 0);
			if (tag0 != null) {
				index++;
				this.nextUpdate = Asn1GeneralizedTime.GetInstance(tag0, true);
			}
		}
		if (index < seq.Count) {
			Asn1TaggedObject tag1 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(index), 1);
			if (tag1 != null) {
				index++;
				this.singleExtensions = Extensions.GetInstance(tag1, true);
			}
		}
		if (index != seq.Count) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
	}

	public static SingleResponse GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static SingleResponse GetInstance(object obj) {
		if (obj is SingleResponse) {
			return (SingleResponse)obj;
		}
		else if (obj != null) {
			return new SingleResponse(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual CertID CertId {
		get {
			return certID;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Ocsp.CertStatus CertStatus {
		get {
			return certStatus;
		}
	}

	public virtual Asn1GeneralizedTime ThisUpdate {
		get {
			return thisUpdate;
		}
	}

	public virtual Asn1GeneralizedTime NextUpdate {
		get {
			return nextUpdate;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Extensions SingleExtensions {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(singleExtensions);
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 * <pre>
	 *  SingleResponse ::= SEQUENCE {
	 *          certID                       CertID,
	 *          certStatus                   CertStatus,
	 *          thisUpdate                   GeneralizedTime,
	 *          nextUpdate         [0]       EXPLICIT GeneralizedTime OPTIONAL,
	 *          singleExtensions   [1]       EXPLICIT Extensions OPTIONAL }
	 * </pre>
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(5);
		v.Add(certID);
		v.Add(certStatus);
		v.Add(thisUpdate);
		if (nextUpdate != null) {
			v.Add(new DerTaggedObject(true, 0, nextUpdate));
		}
		if (singleExtensions != null) {
			v.Add(new DerTaggedObject(true, 1, singleExtensions));
		}
		return new DerSequence(v);
	}
}

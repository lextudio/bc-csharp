namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 *  PKIStatusInfo ::= SEQUENCE {
 *          status        PKIStatus,
 *          statusString  PKIFreeText     OPTIONAL,
 *          failInfo      PKIFailureInfo  OPTIONAL
 *      }
 */
public partial class PkiStatusInfo : Asn1Encodable {
	internal DerInteger status;

	internal PkiFreeText statusString;

	internal DerBitString failInfo;

	private PkiStatusInfo(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.status = DerInteger.GetInstance(seq.GetObjectAt(0));
		this.statusString = null;
		this.failInfo = null;
		if (seq.Count > 2) {
			this.statusString = PkiFreeText.GetInstance(seq.GetObjectAt(1));
			this.failInfo = DerBitString.GetInstance(seq.GetObjectAt(2));
		}
		else if (seq.Count > 1) {
			object obj = seq.GetObjectAt(1);
			if (obj is DerBitString) {
				this.failInfo = DerBitString.GetInstance(obj);
			}
			else {
				this.statusString = PkiFreeText.GetInstance(obj);
			}
		}
	}

	/*
	 * @param status
	 */
	public PkiStatusInfo(PkiStatusEncodable status) {
		this.status = DerInteger.GetInstance(status.ToAsn1Object());
	}

	/*
	 * @param status
	 * @param statusString
	 */
	public PkiStatusInfo(PkiStatusEncodable status, PkiFreeText statusString) {
		this.status = DerInteger.GetInstance(status.ToAsn1Object());
		this.statusString = statusString;
	}

	public PkiStatusInfo(PkiStatusEncodable status, PkiFreeText statusString, PkiFailureInfo failInfo) {
		this.status = DerInteger.GetInstance(status.ToAsn1Object());
		this.statusString = statusString;
		this.failInfo = failInfo;
	}

	public static PkiStatusInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static PkiStatusInfo GetInstance(object obj) {
		if (obj is PkiStatusInfo) {
			return (PkiStatusInfo)obj;
		}
		else if (obj != null) {
			return new PkiStatusInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual BigInteger Status {
		get {
			return status.Value;
		}
	}

	public virtual DerInteger StatusObject {
		get {
			return status;
		}
	}

	public virtual PkiFreeText StatusString {
		get {
			return statusString;
		}
	}

	public virtual DerBitString FailInfo {
		get {
			return failInfo;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(status);
		if (statusString != null) {
			v.Add(statusString);
		}
		if (failInfo != null) {
			v.Add(failInfo);
		}
		return new DerSequence(v);
	}
}

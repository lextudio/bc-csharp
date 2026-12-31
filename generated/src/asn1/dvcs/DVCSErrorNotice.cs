namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;
using PkiStatusInfo = Org.BouncyCastle.Asn1.Cmp.PkiStatusInfo;

/// <summary>
/// <code>
///     DVCSErrorNotice ::= SEQUENCE {
///         transactionStatus           PKIStatusInfo ,
///         transactionIdentifier       GeneralName OPTIONAL
///     }
/// </code>
/// </summary>
public partial class DvcsErrorNotice : Asn1Encodable {
	private PkiStatusInfo transactionStatus;

	private GeneralName transactionIdentifier;

	public DvcsErrorNotice(PkiStatusInfo status) : this(status, null) {
	}

	public DvcsErrorNotice(PkiStatusInfo status, GeneralName transactionIdentifier) {
		this.transactionStatus = status;
		this.transactionIdentifier = transactionIdentifier;
	}

	private DvcsErrorNotice(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.transactionStatus = PkiStatusInfo.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			this.transactionIdentifier = GeneralName.GetInstance(seq.GetObjectAt(1));
		}
	}

	public static DvcsErrorNotice GetInstance(object obj) {
		if (obj is DvcsErrorNotice) {
			return (DvcsErrorNotice)obj;
		}
		else if (obj != null) {
			return new DvcsErrorNotice(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static DvcsErrorNotice GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(transactionStatus);
		if (transactionIdentifier != null) {
			v.Add(transactionIdentifier);
		}
		return new DerSequence(v);
	}

	public override string ToString() {
		return "DVCSErrorNotice {\n" + "transactionStatus: " + transactionStatus + "\n" + (transactionIdentifier != null ? "transactionIdentifier: " + transactionIdentifier + "\n" : "") + "}\n";
	}

	public virtual PkiStatusInfo TransactionStatus {
		get {
			return transactionStatus;
		}
	}

	public virtual GeneralName TransactionIdentifier {
		get {
			return transactionIdentifier;
		}
	}
}

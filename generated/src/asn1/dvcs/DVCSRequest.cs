namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;

/// <summary>
/// <code>
///     DVCSRequest ::= SEQUENCE  {
///         requestInformation         DVCSRequestInformation,
///         data                       Data,
///         transactionIdentifier      GeneralName OPTIONAL
///     }
/// </code>
/// </summary>
public partial class DvcsRequest : Asn1Encodable {
	private DvcsRequestInformation requestInformation;

	private Data data;

	private GeneralName transactionIdentifier;

	public DvcsRequest(DvcsRequestInformation requestInformation, Data data) : this(requestInformation, data, null) {
	}

	public DvcsRequest(DvcsRequestInformation requestInformation, Data data, GeneralName transactionIdentifier) {
		this.requestInformation = requestInformation;
		this.data = data;
		this.transactionIdentifier = transactionIdentifier;
	}

	private DvcsRequest(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		requestInformation = DvcsRequestInformation.GetInstance(seq.GetObjectAt(0));
		data = Data.GetInstance(seq.GetObjectAt(1));
		if (seq.Count > 2) {
			transactionIdentifier = GeneralName.GetInstance(seq.GetObjectAt(2));
		}
	}

	public static DvcsRequest GetInstance(object obj) {
		if (obj is DvcsRequest) {
			return (DvcsRequest)obj;
		}
		else if (obj != null) {
			return new DvcsRequest(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static DvcsRequest GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(requestInformation);
		v.Add(data);
		if (transactionIdentifier != null) {
			v.Add(transactionIdentifier);
		}
		return new DerSequence(v);
	}

	public override string ToString() {
		return "DVCSRequest {\n" + "requestInformation: " + requestInformation + "\n" + "data: " + data + "\n" + (transactionIdentifier != null ? "transactionIdentifier: " + transactionIdentifier + "\n" : "") + "}\n";
	}

	public virtual Data Data {
		get {
			return data;
		}
	}

	public virtual DvcsRequestInformation RequestInformation {
		get {
			return requestInformation;
		}
	}

	public virtual GeneralName TransactionIdentifier {
		get {
			return transactionIdentifier;
		}
	}
}

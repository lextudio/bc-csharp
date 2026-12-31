namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

public partial class KemOtherInfo : Asn1Encodable {
	private static readonly PkiFreeText DEFAULT_staticString = new PkiFreeText("CMP-KEM");

	private readonly PkiFreeText staticString;

	private readonly Asn1OctetString transactionID;

	private readonly Asn1OctetString senderNonce;

	private readonly Asn1OctetString recipNonce;

	private readonly DerInteger len;

	private readonly AlgorithmIdentifier mac;

	private readonly Asn1OctetString ct;

	public KemOtherInfo(Asn1OctetString transactionID, Asn1OctetString senderNonce, Asn1OctetString recipNonce, DerInteger len, AlgorithmIdentifier mac, Asn1OctetString ct) {
		this.staticString = DEFAULT_staticString;
		this.transactionID = transactionID;
		this.senderNonce = senderNonce;
		this.recipNonce = recipNonce;
		this.len = len;
		this.mac = mac;
		this.ct = ct;
	}

	public KemOtherInfo(Asn1OctetString transactionID, Asn1OctetString senderNonce, Asn1OctetString recipNonce, long len, AlgorithmIdentifier mac, Asn1OctetString ct) : this(transactionID, senderNonce, recipNonce, DerInteger.ValueOf(len), mac, ct) {
	}

	private KemOtherInfo(Asn1Sequence seq) {
		if (seq.Count < 4 || seq.Count > 7) {
			throw new System.ArgumentException("sequence size should be between 4 and 7 inclusive");
		}
		int seqPos = 0;
		this.staticString = PkiFreeText.GetInstance(seq.GetObjectAt(seqPos));
		if (!DEFAULT_staticString.Equals(staticString)) {
			throw new System.ArgumentException("staticString field should be " + DEFAULT_staticString);
		}
		Asn1OctetString transactionID = null;
		Asn1OctetString senderNonce = null;
		Asn1OctetString recipNonce = null;
		Asn1TaggedObject tagged = TryGetTagged(seq, ++seqPos);
		if (tagged != null) {
			Asn1Object _transactionID = Asn1Utilities.TryGetContextBaseUniversal(tagged, 0, true, IBerTags.OctetString);
			if (_transactionID != null) {
				transactionID = (Asn1OctetString)_transactionID;
				tagged = TryGetTagged(seq, ++seqPos);
			}
		}
		if (tagged != null) {
			Asn1Object _senderNonce = Asn1Utilities.TryGetContextBaseUniversal(tagged, 1, true, IBerTags.OctetString);
			if (_senderNonce != null) {
				senderNonce = (Asn1OctetString)_senderNonce;
				tagged = TryGetTagged(seq, ++seqPos);
			}
		}
		if (tagged != null) {
			Asn1Object _recipNonce = Asn1Utilities.TryGetContextBaseUniversal(tagged, 2, true, IBerTags.OctetString);
			if (_recipNonce != null) {
				recipNonce = (Asn1OctetString)_recipNonce;
				tagged = TryGetTagged(seq, ++seqPos);
			}
		}
		if (tagged != null) {
			throw new System.ArgumentException("unknown tag: " + Asn1Utilities.GetTagText(tagged));
		}
		this.transactionID = transactionID;
		this.senderNonce = senderNonce;
		this.recipNonce = recipNonce;
		this.len = DerInteger.GetInstance(seq.GetObjectAt(seqPos));
		this.mac = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(++seqPos));
		this.ct = Asn1OctetString.GetInstance(seq.GetObjectAt(++seqPos));
		if (++seqPos != seq.Count) {
			throw new System.ArgumentException("unexpected data at end of sequence");
		}
	}

	public static KemOtherInfo GetInstance(object o) {
		if (o is KemOtherInfo) {
			return (KemOtherInfo)o;
		}
		if (o != null) {
			return new KemOtherInfo(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual Asn1OctetString TransactionID {
		get {
			return transactionID;
		}
	}

	public virtual Asn1OctetString SenderNonce {
		get {
			return senderNonce;
		}
	}

	public virtual Asn1OctetString RecipNonce {
		get {
			return recipNonce;
		}
	}

	public virtual DerInteger Len {
		get {
			return len;
		}
	}

	public virtual AlgorithmIdentifier Mac {
		get {
			return mac;
		}
	}

	public virtual Asn1OctetString Ct {
		get {
			return ct;
		}
	}

	/// <summary>
	/// <code>
	/// KemOtherInfo ::= SEQUENCE {
	///   staticString      PKIFreeText,   -- MUST be "CMP-KEM"
	///   transactionID [0] OCTET STRING     OPTIONAL,
	///   senderNonce   [1] OCTET STRING     OPTIONAL,
	///   recipNonce    [2] OCTET STRING     OPTIONAL,
	///   len               INTEGER (1..MAX),
	///   mac               AlgorithmIdentifier{MAC-ALGORITHM, {...}}
	///   ct                OCTET STRING
	/// }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(7);
		v.Add(staticString);
		AddOptional(v, 0, transactionID);
		AddOptional(v, 1, senderNonce);
		AddOptional(v, 2, recipNonce);
		v.Add(len);
		v.Add(mac);
		v.Add(ct);
		return new DerSequence(v);
	}

	private static void AddOptional(Asn1EncodableVector v, int tagNo, Asn1Encodable obj) {
		if (obj != null) {
			v.Add(new DerTaggedObject(true, tagNo, obj));
		}
	}

	private static Asn1TaggedObject TryGetTagged(Asn1Sequence seq, int seqPos) {
		Asn1Encodable element = seq.GetObjectAt(seqPos);
		return element is Asn1TaggedObject ? (Asn1TaggedObject)element : null;
	}
}

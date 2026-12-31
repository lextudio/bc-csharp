namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>
/// PKIHeader ::= SEQUENCE {
///          pvno                INTEGER     { cmp1999(1), cmp2000(2) },
///          sender              GeneralName,
///          -- identifies the sender
///          recipient           GeneralName,
///          -- identifies the intended recipient
///          messageTime     [0] GeneralizedTime         OPTIONAL,
///          -- time of production of this message (used when sender
///          -- believes that the transport will be "suitable"; i.e.,
///          -- that the time will still be meaningful upon receipt)
///          protectionAlg   [1] AlgorithmIdentifier     OPTIONAL,
///          -- algorithm used for calculation of protection bits
///          senderKID       [2] KeyIdentifier           OPTIONAL,
///          recipKID        [3] KeyIdentifier           OPTIONAL,
///          -- to identify specific keys used for protection
///          transactionID   [4] OCTET STRING            OPTIONAL,
///          -- identifies the transaction; i.e., this will be the same in
///          -- corresponding request, response, certConf, and PKIConf
///          -- messages
///          senderNonce     [5] OCTET STRING            OPTIONAL,
///          recipNonce      [6] OCTET STRING            OPTIONAL,
///          -- nonces used to provide replay protection, senderNonce
///          -- is inserted by the creator of this message; recipNonce
///          -- is a nonce previously inserted in a related message by
///          -- the intended recipient of this message
///          freeText        [7] PKIFreeText             OPTIONAL,
///          -- this may be used to indicate context-specific instructions
///          -- (this field is intended for human consumption)
///          generalInfo     [8] SEQUENCE SIZE (1..MAX) OF
///                                 InfoTypeAndValue     OPTIONAL
///          -- this may be used to convey context-specific information
///          -- (this field not primarily intended for human consumption)
///      }
/// </summary>
public partial class PkiHeader : Asn1Encodable {
	/// <summary>Value for a "null" recipient or sender.</summary>
	public static readonly GeneralName NullName = new GeneralName(X500Name.GetInstance(new DerSequence()));

	public static readonly int Cmp1999 = 1;

	public static readonly int Cmp2000 = 2;

	public const int Cmp2021 = 3;

	private readonly DerInteger pvno;

	private readonly GeneralName sender;

	private readonly GeneralName recipient;

	private Asn1GeneralizedTime messageTime;

	private AlgorithmIdentifier protectionAlg;

	private Asn1OctetString senderKID;

	// KeyIdentifier
	private Asn1OctetString recipKID;

	// KeyIdentifier
	private Asn1OctetString transactionID;

	private Asn1OctetString senderNonce;

	private Asn1OctetString recipNonce;

	private PkiFreeText freeText;

	private Asn1Sequence generalInfo;

	private PkiHeader(Asn1Sequence seq) {
		// pvno, sender and recipient are required
		if (seq.Count < 3) {
			throw new System.ArgumentException("bad sequence size: " + seq.Count);
		}
		Enumeration<object> en = seq.Objects;
		pvno = DerInteger.GetInstance(en.NextElement());
		sender = GeneralName.GetInstance(en.NextElement());
		recipient = GeneralName.GetInstance(en.NextElement());
		int lastTagNo = -1;
		while (en.HasMoreElements()) {
			Asn1TaggedObject tObj = Asn1TaggedObject.GetInstance(en.NextElement(), IBerTags.ContextSpecific);
			if (tObj.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tObj.TagNo + "] repeated or out of order");
			}
			lastTagNo = tObj.TagNo;
			switch (tObj.TagNo) {
			case 0:
				messageTime = Asn1GeneralizedTime.GetInstance(tObj, true);
				break;
			case 1:
				protectionAlg = AlgorithmIdentifier.GetInstance(tObj, true);
				break;
			case 2:
				senderKID = Asn1OctetString.GetInstance(tObj, true);
				break;
			case 3:
				recipKID = Asn1OctetString.GetInstance(tObj, true);
				break;
			case 4:
				transactionID = Asn1OctetString.GetInstance(tObj, true);
				break;
			case 5:
				senderNonce = Asn1OctetString.GetInstance(tObj, true);
				break;
			case 6:
				recipNonce = Asn1OctetString.GetInstance(tObj, true);
				break;
			case 7:
				freeText = PkiFreeText.GetInstance(tObj, true);
				break;
			case 8:
				generalInfo = Asn1Sequence.GetInstance(tObj, true);
				break;
			default:
				throw new System.ArgumentException("unknown tag number: " + tObj.TagNo);
			}
		}
	}

	public PkiHeader(int pvno, GeneralName sender, GeneralName recipient) : this(DerInteger.ValueOf(pvno), sender, recipient) {
	}

	private PkiHeader(DerInteger pvno, GeneralName sender, GeneralName recipient) {
		this.pvno = pvno;
		this.sender = sender;
		this.recipient = recipient;
	}

	public static PkiHeader GetInstance(object o) {
		if (o is PkiHeader) {
			return (PkiHeader)o;
		}
		if (o != null) {
			return new PkiHeader(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual DerInteger Pvno {
		get {
			return pvno;
		}
	}

	public virtual GeneralName Sender {
		get {
			return sender;
		}
	}

	public virtual GeneralName Recipient {
		get {
			return recipient;
		}
	}

	public virtual Asn1GeneralizedTime MessageTime {
		get {
			return messageTime;
		}
	}

	public virtual AlgorithmIdentifier ProtectionAlg {
		get {
			return protectionAlg;
		}
	}

	public virtual Asn1OctetString SenderKID {
		get {
			return senderKID;
		}
	}

	public virtual Asn1OctetString RecipKID {
		get {
			return recipKID;
		}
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

	public virtual PkiFreeText FreeText {
		get {
			return freeText;
		}
	}

	public virtual InfoTypeAndValue[] GeneralInfo {
		get {
			if (generalInfo == null) {
				return null;
			}
			InfoTypeAndValue[] results = new InfoTypeAndValue[generalInfo.Count];
			for (int i = 0; i < results.Length; i++) {
				results[i] = InfoTypeAndValue.GetInstance(generalInfo.GetObjectAt(i));
			}
			return results;
		}
	}

	/// <summary>
	/// <code>
	///  PKIHeader ::= SEQUENCE {
	///            pvno                INTEGER     { cmp1999(1), cmp2000(2) },
	///            sender              GeneralName,
	///            -- identifies the sender
	///            recipient           GeneralName,
	///            -- identifies the intended recipient
	///            messageTime     [0] GeneralizedTime         OPTIONAL,
	///            -- time of production of this message (used when sender
	///            -- believes that the transport will be "suitable"; i.e.,
	///            -- that the time will still be meaningful upon receipt)
	///            protectionAlg   [1] AlgorithmIdentifier     OPTIONAL,
	///            -- algorithm used for calculation of protection bits
	///            senderKID       [2] KeyIdentifier           OPTIONAL,
	///            recipKID        [3] KeyIdentifier           OPTIONAL,
	///            -- to identify specific keys used for protection
	///            transactionID   [4] OCTET STRING            OPTIONAL,
	///            -- identifies the transaction; i.e., this will be the same in
	///            -- corresponding request, response, certConf, and PKIConf
	///            -- messages
	///            senderNonce     [5] OCTET STRING            OPTIONAL,
	///            recipNonce      [6] OCTET STRING            OPTIONAL,
	///            -- nonces used to provide replay protection, senderNonce
	///            -- is inserted by the creator of this message; recipNonce
	///            -- is a nonce previously inserted in a related message by
	///            -- the intended recipient of this message
	///            freeText        [7] PKIFreeText             OPTIONAL,
	///            -- this may be used to indicate context-specific instructions
	///            -- (this field is intended for human consumption)
	///            generalInfo     [8] SEQUENCE SIZE (1..MAX) OF
	///                                 InfoTypeAndValue     OPTIONAL
	///            -- this may be used to convey context-specific information
	///            -- (this field not primarily intended for human consumption)
	/// }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(12);
		v.Add(pvno);
		v.Add(sender);
		v.Add(recipient);
		AddOptional(v, 0, messageTime);
		AddOptional(v, 1, protectionAlg);
		AddOptional(v, 2, senderKID);
		AddOptional(v, 3, recipKID);
		AddOptional(v, 4, transactionID);
		AddOptional(v, 5, senderNonce);
		AddOptional(v, 6, recipNonce);
		AddOptional(v, 7, freeText);
		AddOptional(v, 8, generalInfo);
		return new DerSequence(v);
	}

	private void AddOptional(Asn1EncodableVector v, int tagNo, Asn1Encodable obj) {
		if (obj != null) {
			v.Add(new DerTaggedObject(true, tagNo, obj));
		}
	}
}

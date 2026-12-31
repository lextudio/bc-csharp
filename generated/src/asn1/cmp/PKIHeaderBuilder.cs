namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;

public partial class PkiHeaderBuilder {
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

	public PkiHeaderBuilder(int pvno, GeneralName sender, GeneralName recipient) : this(DerInteger.ValueOf(pvno), sender, recipient) {
	}

	private PkiHeaderBuilder(DerInteger pvno, GeneralName sender, GeneralName recipient) {
		this.pvno = pvno;
		this.sender = sender;
		this.recipient = recipient;
	}

	private static Asn1Sequence MakeGeneralInfoSeq(InfoTypeAndValue generalInfo) {
		return new DerSequence(generalInfo);
	}

	private static Asn1Sequence MakeGeneralInfoSeq(InfoTypeAndValue[] generalInfos) {
		Asn1Sequence genInfoSeq = null;
		if (generalInfos != null) {
			genInfoSeq = new DerSequence(generalInfos);
		}
		return genInfoSeq;
	}

	public virtual PkiHeaderBuilder SetMessageTime(Asn1GeneralizedTime time) {
		messageTime = time;
		return this;
	}

	public virtual PkiHeaderBuilder SetProtectionAlg(AlgorithmIdentifier aid) {
		protectionAlg = aid;
		return this;
	}

	public virtual PkiHeaderBuilder SetSenderKID(byte[] kid) {
		return SetSenderKID(kid == null ? null : CreateClonedOctetString(kid));
	}

	public virtual PkiHeaderBuilder SetSenderKID(Asn1OctetString kid) {
		senderKID = kid;
		return this;
	}

	public virtual PkiHeaderBuilder SetRecipKID(byte[] kid) {
		return SetRecipKID(kid == null ? null : CreateClonedOctetString(kid));
	}

	public virtual PkiHeaderBuilder SetRecipKID(Asn1OctetString kid) {
		recipKID = kid;
		return this;
	}

	public virtual PkiHeaderBuilder SetTransactionID(byte[] tid) {
		return SetTransactionID(tid == null ? null : CreateClonedOctetString(tid));
	}

	public virtual PkiHeaderBuilder SetTransactionID(Asn1OctetString tid) {
		transactionID = tid;
		return this;
	}

	public virtual PkiHeaderBuilder SetSenderNonce(byte[] nonce) {
		return SetSenderNonce(nonce == null ? null : CreateClonedOctetString(nonce));
	}

	public virtual PkiHeaderBuilder SetSenderNonce(Asn1OctetString nonce) {
		senderNonce = nonce;
		return this;
	}

	public virtual PkiHeaderBuilder SetRecipNonce(byte[] nonce) {
		return SetRecipNonce(nonce == null ? null : CreateClonedOctetString(nonce));
	}

	public virtual PkiHeaderBuilder SetRecipNonce(Asn1OctetString nonce) {
		recipNonce = nonce;
		return this;
	}

	public virtual PkiHeaderBuilder SetFreeText(PkiFreeText text) {
		freeText = text;
		return this;
	}

	public virtual PkiHeaderBuilder SetGeneralInfo(InfoTypeAndValue genInfo) {
		return SetGeneralInfo(MakeGeneralInfoSeq(genInfo));
	}

	public virtual PkiHeaderBuilder SetGeneralInfo(InfoTypeAndValue[] genInfos) {
		return SetGeneralInfo(MakeGeneralInfoSeq(genInfos));
	}

	public virtual PkiHeaderBuilder SetGeneralInfo(Asn1Sequence seqOfInfoTypeAndValue) {
		generalInfo = seqOfInfoTypeAndValue;
		return this;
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
	public virtual PkiHeader Build() {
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
		messageTime = null;
		protectionAlg = null;
		senderKID = null;
		recipKID = null;
		transactionID = null;
		senderNonce = null;
		recipNonce = null;
		freeText = null;
		generalInfo = null;
		return PkiHeader.GetInstance(new DerSequence(v));
	}

	private void AddOptional(Asn1EncodableVector v, int tagNo, Asn1Encodable obj) {
		if (obj != null) {
			v.Add(new DerTaggedObject(true, tagNo, obj));
		}
	}

	private DerOctetString CreateClonedOctetString(byte[] value) {
		return new DerOctetString(Arrays.Clone(value));
	}
}

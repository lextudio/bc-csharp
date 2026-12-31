namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using CertReqMessages = Org.BouncyCastle.Asn1.Crmf.CertReqMessages;
using CertificationRequest = Org.BouncyCastle.Asn1.Pkcs.CertificationRequest;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>
/// PKIBody ::= CHOICE {       -- message-specific body elements
///          ir       [0]  CertReqMessages,        --Initialization Request
///          ip       [1]  CertRepMessage,         --Initialization Response
///          cr       [2]  CertReqMessages,        --Certification Request
///          cp       [3]  CertRepMessage,         --Certification Response
///          p10cr    [4]  CertificationRequest,   --imported from [PKCS10]
///          popdecc  [5]  POPODecKeyChallContent, --pop Challenge
///          popdecr  [6]  POPODecKeyRespContent,  --pop Response
///          kur      [7]  CertReqMessages,        --Key Update Request
///          kup      [8]  CertRepMessage,         --Key Update Response
///          krr      [9]  CertReqMessages,        --Key Recovery Request
///          krp      [10] KeyRecRepContent,       --Key Recovery Response
///          rr       [11] RevReqContent,          --Revocation Request
///          rp       [12] RevRepContent,          --Revocation Response
///          ccr      [13] CertReqMessages,        --Cross-Cert. Request
///          ccp      [14] CertRepMessage,         --Cross-Cert. Response
///          ckuann   [15] CAKeyUpdAnnContent,     --CA Key Update Ann.
///          cann     [16] CertAnnContent,         --Certificate Ann.
///          rann     [17] RevAnnContent,          --Revocation Ann.
///          crlann   [18] CRLAnnContent,          --CRL Announcement
///          pkiconf  [19] PKIConfirmContent,      --Confirmation
///          nested   [20] NestedMessageContent,   --Nested Message
///          genm     [21] GenMsgContent,          --General Message
///          genp     [22] GenRepContent,          --General Response
///          error    [23] ErrorMsgContent,        --Error Message
///          certConf [24] CertConfirmContent,     --Certificate confirm
///          pollReq  [25] PollReqContent,         --Polling request
///          pollRep  [26] PollRepContent          --Polling response
///      }
/// </summary>
public partial class PkiBody : Asn1Encodable, IAsn1Choice {
	public const int TypeInitReq = 0;

	public const int TypeInitRep = 1;

	public const int TypeCertReq = 2;

	public const int TypeCertRep = 3;

	public const int TypeP10CertReq = 4;

	public const int TypePopoChall = 5;

	public const int TypePopoRep = 6;

	public const int TypeKeyUpdateReq = 7;

	public const int TypeKeyUpdateRep = 8;

	public const int TypeKeyRecoveryReq = 9;

	public const int TypeKeyRecoveryRep = 10;

	public const int TypeRevocationReq = 11;

	public const int TypeRevocationRep = 12;

	public const int TypeCrossCertReq = 13;

	public const int TypeCrossCertRep = 14;

	public const int TypeCaKeyUpdateAnn = 15;

	public const int TypeCertAnn = 16;

	public const int TypeRevocationAnn = 17;

	public const int TypeCrlAnn = 18;

	public const int TypeConfirm = 19;

	public const int TypeNested = 20;

	public const int TypeGenMsg = 21;

	public const int TypeGenRep = 22;

	public const int TypeError = 23;

	public const int TypeCertConfirm = 24;

	public const int TypePollReq = 25;

	public const int TypePollRep = 26;

	private readonly int tagNo;

	private readonly Asn1Encodable body;

	private PkiBody(Asn1TaggedObject tagged) {
		tagNo = tagged.TagNo;
		try {
			body = GetBodyForType(tagNo, tagged.ExplicitBaseObject);
		}
		catch (System.InvalidCastException e) {
			throw Exceptions.IllegalArgumentException("malformed body found: " + e.Message, e);
		}
		catch (System.ArgumentException e) {
			throw Exceptions.IllegalArgumentException("malformed body found: " + e.Message, e);
		}
	}

	/// <summary>Creates a new PKIBody.</summary>
	/// <param name="type">one of the TYPE_* constants</param>
	/// <param name="content">message content</param>
	public PkiBody(int type, Asn1Encodable content) {
		tagNo = type;
		body = GetBodyForType(type, content);
	}

	public static PkiBody GetInstance(object o) {
		if (o == null || o is PkiBody) {
			return (PkiBody)o;
		}
		if (o is Asn1TaggedObject) {
			return new PkiBody((Asn1TaggedObject)o);
		}
		throw new System.ArgumentException("Invalid object: " + o.GetType().GetName());
	}

	private static Asn1Encodable GetBodyForType(int type, Asn1Encodable o) {
		try {
			switch (type) {
			case TypeInitReq:
				return CertReqMessages.GetInstance(o);
			case TypeInitRep:
				return CertRepMessage.GetInstance(o);
			case TypeCertReq:
				return CertReqMessages.GetInstance(o);
			case TypeCertRep:
				return CertRepMessage.GetInstance(o);
			case TypeP10CertReq:
				return CertificationRequest.GetInstance(o);
			case TypePopoChall:
				return PopoDecKeyChallContent.GetInstance(o);
			case TypePopoRep:
				return PopoDecKeyRespContent.GetInstance(o);
			case TypeKeyUpdateReq:
				return CertReqMessages.GetInstance(o);
			case TypeKeyUpdateRep:
				return CertRepMessage.GetInstance(o);
			case TypeKeyRecoveryReq:
				return CertReqMessages.GetInstance(o);
			case TypeKeyRecoveryRep:
				return KeyRecRepContent.GetInstance(o);
			case TypeRevocationReq:
				return RevReqContent.GetInstance(o);
			case TypeRevocationRep:
				return RevRepContent.GetInstance(o);
			case TypeCrossCertReq:
				return CertReqMessages.GetInstance(o);
			case TypeCrossCertRep:
				return CertRepMessage.GetInstance(o);
			case TypeCaKeyUpdateAnn:
				return CAKeyUpdAnnContent.GetInstance(o);
			case TypeCertAnn:
				return CmpCertificate.GetInstance(o);
			case TypeRevocationAnn:
				return RevAnnContent.GetInstance(o);
			case TypeCrlAnn:
				return CrlAnnContent.GetInstance(o);
			case TypeConfirm:
				return PkiConfirmContent.GetInstance(o);
			case TypeNested:
				return PkiMessages.GetInstance(o);
			case TypeGenMsg:
				return GenMsgContent.GetInstance(o);
			case TypeGenRep:
				return GenRepContent.GetInstance(o);
			case TypeError:
				return ErrorMsgContent.GetInstance(o);
			case TypeCertConfirm:
				return CertConfirmContent.GetInstance(o);
			case TypePollReq:
				return PollReqContent.GetInstance(o);
			case TypePollRep:
				return PollRepContent.GetInstance(o);
			default:
				throw new System.ArgumentException("unknown tag number: " + type);
			}
		}
		catch (System.InvalidCastException e) {
			throw new System.ArgumentException("body type of " + type + " has incorrect type got: " + o.GetType());
		}
		catch (System.ArgumentException e) {
			throw new System.ArgumentException("body type of " + type + " has incorrect type got: " + o.GetType());
		}
	}

	public virtual int Type {
		get {
			return tagNo;
		}
	}

	public virtual Asn1Encodable Content {
		get {
			return body;
		}
	}

	/// <summary>
	/// <code>
	/// PKIBody ::= CHOICE {       -- message-specific body elements
	///        ir       [0]  CertReqMessages,        --Initialization Request
	///        ip       [1]  CertRepMessage,         --Initialization Response
	///        cr       [2]  CertReqMessages,        --Certification Request
	///        cp       [3]  CertRepMessage,         --Certification Response
	///        p10cr    [4]  CertificationRequest,   --imported from [PKCS10]
	///        popdecc  [5]  POPODecKeyChallContent, --pop Challenge
	///        popdecr  [6]  POPODecKeyRespContent,  --pop Response
	///        kur      [7]  CertReqMessages,        --Key Update Request
	///        kup      [8]  CertRepMessage,         --Key Update Response
	///        krr      [9]  CertReqMessages,        --Key Recovery Request
	///        krp      [10] KeyRecRepContent,       --Key Recovery Response
	///        rr       [11] RevReqContent,          --Revocation Request
	///        rp       [12] RevRepContent,          --Revocation Response
	///        ccr      [13] CertReqMessages,        --Cross-Cert. Request
	///        ccp      [14] CertRepMessage,         --Cross-Cert. Response
	///        ckuann   [15] CAKeyUpdAnnContent,     --CA Key Update Ann.
	///        cann     [16] CertAnnContent,         --Certificate Ann.
	///        rann     [17] RevAnnContent,          --Revocation Ann.
	///        crlann   [18] CRLAnnContent,          --CRL Announcement
	///        pkiconf  [19] PKIConfirmContent,      --Confirmation
	///        nested   [20] NestedMessageContent,   --Nested Message
	///        genm     [21] GenMsgContent,          --General Message
	///        genp     [22] GenRepContent,          --General Response
	///        error    [23] ErrorMsgContent,        --Error Message
	///        certConf [24] CertConfirmContent,     --Certificate confirm
	///        pollReq  [25] PollReqContent,         --Polling request
	///        pollRep  [26] PollRepContent          --Polling response
	/// }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return new DerTaggedObject(true, tagNo, body);
	}
}

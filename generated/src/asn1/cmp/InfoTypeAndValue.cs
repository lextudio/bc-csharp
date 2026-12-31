namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// Example InfoTypeAndValue contents include, but are not limited
/// to, the following (un-comment in this ASN.1 module and use as
/// appropriate for a given environment):
/// </summary>
/// <remarks>
/// <code>
///   id-it-caProtEncCert    OBJECT IDENTIFIER ::= {id-it 1}
///      CAProtEncCertValue      ::= CMPCertificate
///   id-it-signKeyPairTypes OBJECT IDENTIFIER ::= {id-it 2}
///     SignKeyPairTypesValue   ::= SEQUENCE OF AlgorithmIdentifier
///   id-it-encKeyPairTypes  OBJECT IDENTIFIER ::= {id-it 3}
///     EncKeyPairTypesValue    ::= SEQUENCE OF AlgorithmIdentifier
///   id-it-preferredSymmAlg OBJECT IDENTIFIER ::= {id-it 4}
///      PreferredSymmAlgValue   ::= AlgorithmIdentifier
///   id-it-caKeyUpdateInfo  OBJECT IDENTIFIER ::= {id-it 5}
///      CAKeyUpdateInfoValue    ::= CAKeyUpdAnnContent
///   id-it-currentCRL       OBJECT IDENTIFIER ::= {id-it 6}
///      CurrentCRLValue         ::= CertificateList
///   id-it-unsupportedOIDs  OBJECT IDENTIFIER ::= {id-it 7}
///      UnsupportedOIDsValue    ::= SEQUENCE OF OBJECT IDENTIFIER
///   id-it-keyPairParamReq  OBJECT IDENTIFIER ::= {id-it 10}
///      KeyPairParamReqValue    ::= OBJECT IDENTIFIER
///   id-it-keyPairParamRep  OBJECT IDENTIFIER ::= {id-it 11}
///      KeyPairParamRepValue    ::= AlgorithmIdentifer
///   id-it-revPassphrase    OBJECT IDENTIFIER ::= {id-it 12}
///      RevPassphraseValue      ::= EncryptedValue
///   id-it-implicitConfirm  OBJECT IDENTIFIER ::= {id-it 13}
///      ImplicitConfirmValue    ::= NULL
///   id-it-confirmWaitTime  OBJECT IDENTIFIER ::= {id-it 14}
///      ConfirmWaitTimeValue    ::= GeneralizedTime
///   id-it-origPKIMessage   OBJECT IDENTIFIER ::= {id-it 15}
///      OrigPKIMessageValue     ::= PKIMessages
///   id-it-suppLangTags     OBJECT IDENTIFIER ::= {id-it 16}
///      SuppLangTagsValue       ::= SEQUENCE OF UTF8String
///
/// where
///
///   id-pkix OBJECT IDENTIFIER ::= {
///      iso(1) identified-organization(3)
///      dod(6) internet(1) security(5) mechanisms(5) pkix(7)}
/// and
///      id-it   OBJECT IDENTIFIER ::= {id-pkix 4}
/// </code>
/// </remarks>
public partial class InfoTypeAndValue : Asn1Encodable {
	private readonly DerObjectIdentifier infoType;

	private readonly Asn1Encodable infoValue;

	private InfoTypeAndValue(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		infoType = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			infoValue = seq.GetObjectAt(1);
		}
		else {
			infoValue = null;
		}
	}

	public InfoTypeAndValue(DerObjectIdentifier infoType) : this(infoType, null) {
	}

	public InfoTypeAndValue(DerObjectIdentifier infoType, Asn1Encodable infoValue) {
		if (infoType == null) {
			throw new System.ArgumentNullException(null, "'infoType' cannot be null");
		}
		this.infoType = infoType;
		this.infoValue = infoValue;
	}

	public static InfoTypeAndValue GetInstance(object o) {
		if (o is InfoTypeAndValue) {
			return (InfoTypeAndValue)o;
		}
		if (o != null) {
			return new InfoTypeAndValue(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual DerObjectIdentifier InfoType {
		get {
			return infoType;
		}
	}

	public virtual Asn1Encodable InfoValue {
		get {
			return infoValue;
		}
	}

	/// <summary>
	/// <code>
	/// InfoTypeAndValue ::= SEQUENCE {
	///                         infoType               OBJECT IDENTIFIER,
	///                         infoValue              ANY DEFINED BY infoType  OPTIONAL
	/// }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(infoType);
		if (infoValue != null) {
			v.Add(infoValue);
		}
		return new DerSequence(v);
	}
}

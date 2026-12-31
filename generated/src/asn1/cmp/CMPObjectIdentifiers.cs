namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using ICrmfObjectIdentifiers = Org.BouncyCastle.Asn1.Crmf.ICrmfObjectIdentifiers;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using MiscObjectIdentifiers = Org.BouncyCastle.Asn1.Misc.MiscObjectIdentifiers;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;

public partial interface ICmpObjectIdentifiers {
	// RFC 4210
	/// <summary>id-PasswordBasedMac OBJECT IDENTIFIER ::= {1 2 840 113533 7 66 13}</summary>
	public static readonly DerObjectIdentifier passwordBasedMac = ICrmfObjectIdentifiers.passwordBasedMac;

	/*
	 * id-KemBasedMac OBJECT IDENTIFIER ::= {1 2 840 113533 7 66 16}
	 */
	public static readonly DerObjectIdentifier kemBasedMac = MiscObjectIdentifiers.Entrust.Branch("66.16");

	/// <summary>id-DHBasedMac OBJECT IDENTIFIER ::= {1 2 840 113533 7 66 30}</summary>
	public static readonly DerObjectIdentifier dhBasedMac = MiscObjectIdentifiers.Entrust.Branch("66.30");

	// Example InfoTypeAndValue contents include, but are not limited
	// to, the following (un-comment in this ASN.1 module and use as
	// appropriate for a given environment):
	//
	//   id-it-caProtEncCert    OBJECT IDENTIFIER ::= {id-it 1}
	//      CAProtEncCertValue      ::= CMPCertificate
	//   id-it-signKeyPairTypes OBJECT IDENTIFIER ::= {id-it 2}
	//      SignKeyPairTypesValue   ::= SEQUENCE OF AlgorithmIdentifier
	//   id-it-encKeyPairTypes  OBJECT IDENTIFIER ::= {id-it 3}
	//      EncKeyPairTypesValue    ::= SEQUENCE OF AlgorithmIdentifier
	//   id-it-preferredSymmAlg OBJECT IDENTIFIER ::= {id-it 4}
	//      PreferredSymmAlgValue   ::= AlgorithmIdentifier
	//   id-it-caKeyUpdateInfo  OBJECT IDENTIFIER ::= {id-it 5}
	//      CAKeyUpdateInfoValue    ::= CAKeyUpdAnnContent
	//   id-it-currentCRL       OBJECT IDENTIFIER ::= {id-it 6}
	//      CurrentCRLValue         ::= CertificateList
	//   id-it-unsupportedOIDs  OBJECT IDENTIFIER ::= {id-it 7}
	//      UnsupportedOIDsValue    ::= SEQUENCE OF OBJECT IDENTIFIER
	//   id-it-keyPairParamReq  OBJECT IDENTIFIER ::= {id-it 10}
	//      KeyPairParamReqValue    ::= OBJECT IDENTIFIER
	//   id-it-keyPairParamRep  OBJECT IDENTIFIER ::= {id-it 11}
	//      KeyPairParamRepValue    ::= AlgorithmIdentifer
	//   id-it-revPassphrase    OBJECT IDENTIFIER ::= {id-it 12}
	//      RevPassphraseValue      ::= EncryptedValue
	//   id-it-implicitConfirm  OBJECT IDENTIFIER ::= {id-it 13}
	//      ImplicitConfirmValue    ::= NULL
	//   id-it-confirmWaitTime  OBJECT IDENTIFIER ::= {id-it 14}
	//      ConfirmWaitTimeValue    ::= GeneralizedTime
	//   id-it-origPKIMessage   OBJECT IDENTIFIER ::= {id-it 15}
	//      OrigPKIMessageValue     ::= PKIMessages
	//   id-it-suppLangTags     OBJECT IDENTIFIER ::= {id-it 16}
	//      SuppLangTagsValue       ::= SEQUENCE OF UTF8String
	//   id-it-certProfile  OBJECT IDENTIFIER ::= {id-it 21}
	//      CertProfileValue ::= SEQUENCE SIZE (1..MAX) OF UTF8String
	// where
	//
	//   id-pkix OBJECT IDENTIFIER ::= {
	//      iso(1) identified-organization(3)
	//      dod(6) internet(1) security(5) mechanisms(5) pkix(7)}
	// and
	//   id-it   OBJECT IDENTIFIER ::= {id-pkix 4}
	/// <summary>RFC 4120: id-it: PKIX.4 = 1.3.6.1.5.5.7.4</summary>
	public static readonly DerObjectIdentifier id_it = IX509ObjectIdentifiers.IdPkix.Branch("4");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.1</summary>
	public static readonly DerObjectIdentifier it_caProtEncCert = ICmpObjectIdentifiers.id_it.Branch("1");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.2</summary>
	public static readonly DerObjectIdentifier it_signKeyPairTypes = ICmpObjectIdentifiers.id_it.Branch("2");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.3</summary>
	public static readonly DerObjectIdentifier it_encKeyPairTypes = ICmpObjectIdentifiers.id_it.Branch("3");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.4</summary>
	public static readonly DerObjectIdentifier it_preferredSymAlg = ICmpObjectIdentifiers.id_it.Branch("4");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.5</summary>
	public static readonly DerObjectIdentifier it_caKeyUpdateInfo = ICmpObjectIdentifiers.id_it.Branch("5");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.6</summary>
	public static readonly DerObjectIdentifier it_currentCRL = ICmpObjectIdentifiers.id_it.Branch("6");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.7</summary>
	public static readonly DerObjectIdentifier it_unsupportedOIDs = ICmpObjectIdentifiers.id_it.Branch("7");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.10</summary>
	public static readonly DerObjectIdentifier it_keyPairParamReq = ICmpObjectIdentifiers.id_it.Branch("10");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.11</summary>
	public static readonly DerObjectIdentifier it_keyPairParamRep = ICmpObjectIdentifiers.id_it.Branch("11");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.12</summary>
	public static readonly DerObjectIdentifier it_revPassphrase = ICmpObjectIdentifiers.id_it.Branch("12");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.13</summary>
	public static readonly DerObjectIdentifier it_implicitConfirm = ICmpObjectIdentifiers.id_it.Branch("13");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.14</summary>
	public static readonly DerObjectIdentifier it_confirmWaitTime = ICmpObjectIdentifiers.id_it.Branch("14");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.15</summary>
	public static readonly DerObjectIdentifier it_origPKIMessage = ICmpObjectIdentifiers.id_it.Branch("15");

	/// <summary>RFC 4120: 1.3.6.1.5.5.7.4.16</summary>
	public static readonly DerObjectIdentifier it_suppLangTags = ICmpObjectIdentifiers.id_it.Branch("16");

	/// <summary>
	/// Update 16, RFC 4210
	/// {id-it 17}
	/// </summary>
	public static readonly DerObjectIdentifier id_it_caCerts = ICmpObjectIdentifiers.id_it.Branch("17");

	/// <summary>
	/// Update 16, RFC 4210
	/// GenRep:    {id-it 18}, RootCaKeyUpdateContent
	/// </summary>
	public static readonly DerObjectIdentifier id_it_rootCaKeyUpdate = ICmpObjectIdentifiers.id_it.Branch("18");

	/// <summary>
	/// Update 16, RFC 4210
	/// {id-it 19}
	/// </summary>
	public static readonly DerObjectIdentifier id_it_certReqTemplate = ICmpObjectIdentifiers.id_it.Branch("19");

	/// <summary>
	/// Update 16, RFC 4210
	/// GenMsg:    {id-it 20}, RootCaCertValue
	/// </summary>
	public static readonly DerObjectIdentifier id_it_rootCaCert = ICmpObjectIdentifiers.id_it.Branch("20");

	/// <summary>
	/// Update-16 to RFC 4210
	/// id-it-certProfile  OBJECT IDENTIFIER ::= {id-it 21}
	/// </summary>
	public static readonly DerObjectIdentifier id_it_certProfile = ICmpObjectIdentifiers.id_it.Branch("21");

	public static readonly DerObjectIdentifier id_it_crlStatusList = ICmpObjectIdentifiers.id_it.Branch("22");

	public static readonly DerObjectIdentifier id_it_crls = ICmpObjectIdentifiers.id_it.Branch("23");

	/// <summary>RFC 9810 5.1.1.5: id-it-KemCiphertextInfo OBJECT IDENTIFIER ::= { id-it 24 }</summary>
	public static readonly DerObjectIdentifier id_it_KemCiphertextInfo = ICmpObjectIdentifiers.id_it.Branch("24");

	// RFC 4211
	// id-pkix  OBJECT IDENTIFIER  ::= { iso(1) identified-organization(3)
	//     dod(6) internet(1) security(5) mechanisms(5) pkix(7) }
	//
	// arc for Internet X.509 PKI protocols and their components
	// id-pkip  OBJECT IDENTIFIER :: { id-pkix pkip(5) }
	//
	// arc for Registration Controls in CRMF
	// id-regCtrl  OBJECT IDENTIFIER ::= { id-pkip regCtrl(1) }
	//
	// arc for Registration Info in CRMF
	// id-regInfo       OBJECT IDENTIFIER ::= { id-pkip id-regInfo(2) }
	/// <summary>RFC 4211: it-pkip: PKIX.5 = 1.3.6.1.5.5.7.5</summary>
	public static readonly DerObjectIdentifier id_pkip = ICrmfObjectIdentifiers.id_pkip;

	/// <summary>RFC 4211: it-regCtrl: 1.3.6.1.5.5.7.5.1</summary>
	public static readonly DerObjectIdentifier id_regCtrl = ICrmfObjectIdentifiers.id_regCtrl;

	/// <summary>RFC 4211: it-regInfo: 1.3.6.1.5.5.7.5.2</summary>
	public static readonly DerObjectIdentifier id_regInfo = ICrmfObjectIdentifiers.id_regInfo;

	/// <summary>1.3.6.1.5.5.7.5.1.1</summary>
	public static readonly DerObjectIdentifier regCtrl_regToken = ICrmfObjectIdentifiers.id_regCtrl_regToken;

	/// <summary>1.3.6.1.5.5.7.5.1.2</summary>
	public static readonly DerObjectIdentifier regCtrl_authenticator = ICrmfObjectIdentifiers.id_regCtrl_authenticator;

	/// <summary>1.3.6.1.5.5.7.5.1.3</summary>
	public static readonly DerObjectIdentifier regCtrl_pkiPublicationInfo = ICrmfObjectIdentifiers.id_regCtrl_pkiPublicationInfo;

	/// <summary>1.3.6.1.5.5.7.5.1.4</summary>
	public static readonly DerObjectIdentifier regCtrl_pkiArchiveOptions = ICrmfObjectIdentifiers.id_regCtrl_pkiArchiveOptions;

	/// <summary>1.3.6.1.5.5.7.5.1.5</summary>
	public static readonly DerObjectIdentifier regCtrl_oldCertID = ICrmfObjectIdentifiers.id_regCtrl_oldCertID;

	/// <summary>1.3.6.1.5.5.7.5.1.6</summary>
	public static readonly DerObjectIdentifier regCtrl_protocolEncrKey = ICrmfObjectIdentifiers.id_regCtrl_protocolEncrKey;

	/// <summary>
	/// From RFC4210:
	/// id-regCtrl-altCertTemplate OBJECT IDENTIFIER ::= {id-regCtrl 7}; 1.3.6.1.5.5.7.1.7
	/// </summary>
	public static readonly DerObjectIdentifier regCtrl_altCertTemplate = ICmpObjectIdentifiers.id_regCtrl.Branch("7");

	/// <summary>
	/// id-regCtrl-algId OBJECT IDENTIFIER ::= { iso(1)
	/// identified-organization(3) dod(6) internet(1) security(5)
	/// mechanisms(5) pkix(7) pkip(5) regCtrl(1) 11 }
	/// </summary>
	public static readonly DerObjectIdentifier id_regCtrl_algId = ICmpObjectIdentifiers.id_regCtrl.Branch("11");

	/// <summary>
	/// id-regCtrl-rsaKeyLen OBJECT IDENTIFIER ::= { iso(1)
	/// identified-organization(3) dod(6) internet(1) security(5)
	/// mechanisms(5) pkix(7) pkip(5) regCtrl(1) 12 }
	/// </summary>
	public static readonly DerObjectIdentifier id_regCtrl_rsaKeyLen = ICmpObjectIdentifiers.id_regCtrl.Branch("12");

	/// <summary>RFC 4211: it-regInfo-utf8Pairs: 1.3.6.1.5.5.7.5.2.1</summary>
	public static readonly DerObjectIdentifier regInfo_utf8Pairs = ICrmfObjectIdentifiers.id_regInfo_utf8Pairs;

	/// <summary>RFC 4211: it-regInfo-certReq: 1.3.6.1.5.5.7.5.2.1</summary>
	public static readonly DerObjectIdentifier regInfo_certReq = ICrmfObjectIdentifiers.id_regInfo_certReq;

	/// <summary>1.2.840.113549.1.9.16.1.21</summary>
	/// <remarks>
	/// <para>
	/// id-ct   OBJECT IDENTIFIER ::= { id-smime  1 }  -- content types
	/// </para><para>
	/// id-ct-encKeyWithID OBJECT IDENTIFIER ::= {id-ct 21}</para>
	/// </remarks>
	public static readonly DerObjectIdentifier ct_encKeyWithID = ICrmfObjectIdentifiers.id_ct_encKeyWithID;
}

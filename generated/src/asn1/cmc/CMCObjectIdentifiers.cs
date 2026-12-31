namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>Object Identifiers from RFC 5272</summary>
public partial interface ICmcObjectIdentifiers {
	//   id_pkix OBJECT IDENTIFIER  ::= { iso(1) identified_organization(3)
	//       dod(6) internet(1) security(5) mechanisms(5) pkix(7) }
	public static readonly DerObjectIdentifier id_pkix = new DerObjectIdentifier("1.3.6.1.5.5.7");

	public static readonly DerObjectIdentifier id_cmc = ICmcObjectIdentifiers.id_pkix.Branch("7");

	// CMC controls
	public static readonly DerObjectIdentifier id_cct = ICmcObjectIdentifiers.id_pkix.Branch("12");

	// CMC content types
	public static readonly DerObjectIdentifier id_kp = ICmcObjectIdentifiers.id_pkix.Branch("3");

	// KP
	// The following controls have the type OCTET STRING
	public static readonly DerObjectIdentifier id_cmc_identityProof = ICmcObjectIdentifiers.id_cmc.Branch("3");

	public static readonly DerObjectIdentifier id_cmc_dataReturn = ICmcObjectIdentifiers.id_cmc.Branch("4");

	public static readonly DerObjectIdentifier id_cmc_regInfo = ICmcObjectIdentifiers.id_cmc.Branch("18");

	public static readonly DerObjectIdentifier id_cmc_responseInfo = ICmcObjectIdentifiers.id_cmc.Branch("19");

	public static readonly DerObjectIdentifier id_cmc_queryPending = ICmcObjectIdentifiers.id_cmc.Branch("21");

	public static readonly DerObjectIdentifier id_cmc_popLinkRandom = ICmcObjectIdentifiers.id_cmc.Branch("22");

	public static readonly DerObjectIdentifier id_cmc_popLinkWitness = ICmcObjectIdentifiers.id_cmc.Branch("23");

	// The following controls have the type UTF8String
	public static readonly DerObjectIdentifier id_cmc_identification = ICmcObjectIdentifiers.id_cmc.Branch("2");

	// The following controls have the type INTEGER
	public static readonly DerObjectIdentifier id_cmc_transactionId = ICmcObjectIdentifiers.id_cmc.Branch("5");

	// The following controls have the type OCTET STRING
	public static readonly DerObjectIdentifier id_cmc_senderNonce = ICmcObjectIdentifiers.id_cmc.Branch("6");

	public static readonly DerObjectIdentifier id_cmc_recipientNonce = ICmcObjectIdentifiers.id_cmc.Branch("7");

	// This is the content type used for a request message in the protocol
	public static readonly DerObjectIdentifier id_cct_PKIData = ICmcObjectIdentifiers.id_cct.Branch("2");

	//  This defines the response message in the protocol
	public static readonly DerObjectIdentifier id_cct_PKIResponse = ICmcObjectIdentifiers.id_cct.Branch("3");

	// Used to return status state in a response
	public static readonly DerObjectIdentifier id_cmc_statusInfo = ICmcObjectIdentifiers.id_cmc.Branch("1");

	// Used for RAs to add extensions to certification requests
	public static readonly DerObjectIdentifier id_cmc_addExtensions = ICmcObjectIdentifiers.id_cmc.Branch("8");

	public static readonly DerObjectIdentifier id_cmc_encryptedPOP = ICmcObjectIdentifiers.id_cmc.Branch("9");

	public static readonly DerObjectIdentifier id_cmc_decryptedPOP = ICmcObjectIdentifiers.id_cmc.Branch("10");

	public static readonly DerObjectIdentifier id_cmc_lraPOPWitness = ICmcObjectIdentifiers.id_cmc.Branch("11");

	public static readonly DerObjectIdentifier id_cmc_getCert = ICmcObjectIdentifiers.id_cmc.Branch("15");

	public static readonly DerObjectIdentifier id_cmc_getCRL = ICmcObjectIdentifiers.id_cmc.Branch("16");

	public static readonly DerObjectIdentifier id_cmc_revokeRequest = ICmcObjectIdentifiers.id_cmc.Branch("17");

	public static readonly DerObjectIdentifier id_cmc_confirmCertAcceptance = ICmcObjectIdentifiers.id_cmc.Branch("24");

	//  Replaces CMC Status Info
	//
	public static readonly DerObjectIdentifier id_cmc_statusInfoV2 = ICmcObjectIdentifiers.id_cmc.Branch("25");

	//  Allow for distribution of trust anchors
	//
	public static readonly DerObjectIdentifier id_cmc_trustedAnchors = ICmcObjectIdentifiers.id_cmc.Branch("26");

	public static readonly DerObjectIdentifier id_cmc_authData = ICmcObjectIdentifiers.id_cmc.Branch("27");

	//   These two items use BodyPartList
	public static readonly DerObjectIdentifier id_cmc_batchRequests = ICmcObjectIdentifiers.id_cmc.Branch("28");

	public static readonly DerObjectIdentifier id_cmc_batchResponses = ICmcObjectIdentifiers.id_cmc.Branch("29");

	public static readonly DerObjectIdentifier id_cmc_publishCert = ICmcObjectIdentifiers.id_cmc.Branch("30");

	public static readonly DerObjectIdentifier id_cmc_modCertTemplate = ICmcObjectIdentifiers.id_cmc.Branch("31");

	// Inform follow on servers that one or more controls have already been
	// processed
	public static readonly DerObjectIdentifier id_cmc_controlProcessed = ICmcObjectIdentifiers.id_cmc.Branch("32");

	//  Identity Proof control w/ algorithm agility
	public static readonly DerObjectIdentifier id_cmc_identityProofV2 = ICmcObjectIdentifiers.id_cmc.Branch("34");

	public static readonly DerObjectIdentifier id_cmc_popLinkWitnessV2 = ICmcObjectIdentifiers.id_cmc.Branch("33");

	// Extended key usage
	/// <summary>
	/// id-kp-cmcCA OBJECT IDENTIFIER ::= {
	///          iso(1) identified-organization(3) dod(6) internet(1)
	///          security(5) mechanisms(5) pkix(7) kp(3) 27 }
	/// </summary>
	public static readonly DerObjectIdentifier id_kp_cmcCA = ICmcObjectIdentifiers.id_kp.Branch("27");

	/// <summary>
	/// id-kp-cmcRA OBJECT IDENTIFIER ::= {
	///          iso(1) identified-organization(3) dod(6) internet(1)
	///          security(5) mechanisms(5) pkix(7) kp(3) 28 }
	/// </summary>
	public static readonly DerObjectIdentifier id_kp_cmcRA = ICmcObjectIdentifiers.id_kp.Branch("28");

	/// <summary>
	/// id-kp-cmKGA OBJECT IDENTIFIER ::= {
	///          iso(1) identified-organization(3) dod(6) internet(1)
	///          security(5) mechanisms(5) pkix(7) kp(3) 32 }
	/// </summary>
	public static readonly DerObjectIdentifier id_kp_cmKGA = ICmcObjectIdentifiers.id_kp.Branch("32");
}

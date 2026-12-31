namespace Org.BouncyCastle.Internal.Asn1.Misc;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

public partial interface IMiscObjectIdentifiers {
	//
	// Netscape
	//       iso/itu(2) joint-assign(16) us(840) uscompany(1) netscape(113730) cert-extensions(1) }
	//
	/// <summary>Netscape cert extensions OID base: 2.16.840.1.113730.1</summary>
	public static readonly DerObjectIdentifier netscape = new DerObjectIdentifier("2.16.840.1.113730.1");

	/// <summary>Netscape cert CertType OID: 2.16.840.1.113730.1.1</summary>
	public static readonly DerObjectIdentifier netscapeCertType = IMiscObjectIdentifiers.netscape.Branch("1");

	/// <summary>Netscape cert BaseURL OID: 2.16.840.1.113730.1.2</summary>
	public static readonly DerObjectIdentifier netscapeBaseURL = IMiscObjectIdentifiers.netscape.Branch("2");

	/// <summary>Netscape cert RevocationURL OID: 2.16.840.1.113730.1.3</summary>
	public static readonly DerObjectIdentifier netscapeRevocationURL = IMiscObjectIdentifiers.netscape.Branch("3");

	/// <summary>Netscape cert CARevocationURL OID: 2.16.840.1.113730.1.4</summary>
	public static readonly DerObjectIdentifier netscapeCARevocationURL = IMiscObjectIdentifiers.netscape.Branch("4");

	/// <summary>Netscape cert RenewalURL OID: 2.16.840.1.113730.1.7</summary>
	public static readonly DerObjectIdentifier netscapeRenewalURL = IMiscObjectIdentifiers.netscape.Branch("7");

	/// <summary>Netscape cert CApolicyURL OID: 2.16.840.1.113730.1.8</summary>
	public static readonly DerObjectIdentifier netscapeCApolicyURL = IMiscObjectIdentifiers.netscape.Branch("8");

	/// <summary>Netscape cert SSLServerName OID: 2.16.840.1.113730.1.12</summary>
	public static readonly DerObjectIdentifier netscapeSSLServerName = IMiscObjectIdentifiers.netscape.Branch("12");

	/// <summary>Netscape cert CertComment OID: 2.16.840.1.113730.1.13</summary>
	public static readonly DerObjectIdentifier netscapeCertComment = IMiscObjectIdentifiers.netscape.Branch("13");

	//
	// Verisign
	//       iso/itu(2) joint-assign(16) us(840) uscompany(1) verisign(113733) cert-extensions(1) }
	//
	/// <summary>Verisign OID base: 2.16.840.1.113733.1</summary>
	public static readonly DerObjectIdentifier verisign = new DerObjectIdentifier("2.16.840.1.113733.1");

	/// <summary>Verisign CZAG (Country,Zip,Age,Gender) Extension OID: 2.16.840.1.113733.1.6.3</summary>
	public static readonly DerObjectIdentifier verisignCzagExtension = IMiscObjectIdentifiers.verisign.Branch("6.3");

	public static readonly DerObjectIdentifier verisignPrivate_6_9 = IMiscObjectIdentifiers.verisign.Branch("6.9");

	public static readonly DerObjectIdentifier verisignOnSiteJurisdictionHash = IMiscObjectIdentifiers.verisign.Branch("6.11");

	public static readonly DerObjectIdentifier verisignBitString_6_13 = IMiscObjectIdentifiers.verisign.Branch("6.13");

	/// <summary>Verisign D&amp;B D-U-N-S number Extension OID: 2.16.840.1.113733.1.6.15</summary>
	public static readonly DerObjectIdentifier verisignDnbDunsNumber = IMiscObjectIdentifiers.verisign.Branch("6.15");

	public static readonly DerObjectIdentifier verisignIssStrongCrypto = IMiscObjectIdentifiers.verisign.Branch("8.1");

	//
	// Novell
	//       iso/itu(2) country(16) us(840) organization(1) novell(113719)
	//
	/// <summary>Novell OID base: 2.16.840.1.113719</summary>
	public static readonly DerObjectIdentifier novell = new DerObjectIdentifier("2.16.840.1.113719");

	/// <summary>Novell SecurityAttribs OID: 2.16.840.1.113719.1.9.4.1</summary>
	public static readonly DerObjectIdentifier novellSecurityAttribs = IMiscObjectIdentifiers.novell.Branch("1.9.4.1");

	//
	// Entrust
	//       iso(1) member-body(16) us(840) nortelnetworks(113533) entrust(7)
	//
	/// <summary>NortelNetworks Entrust OID base: 1.2.840.113533.7</summary>
	public static readonly DerObjectIdentifier entrust = new DerObjectIdentifier("1.2.840.113533.7");

	/// <summary>NortelNetworks Entrust VersionExtension OID: 1.2.840.113533.7.65.0</summary>
	public static readonly DerObjectIdentifier entrustVersionExtension = IMiscObjectIdentifiers.entrust.Branch("65.0");

	/// <summary>
	/// cast5CBC OBJECT IDENTIFIER ::= {iso(1) member-body(2) us(840) nt(113533) nsn(7) algorithms(66) 10} SEE RFC 2984
	/// </summary>
	public static readonly DerObjectIdentifier cast5CBC = IMiscObjectIdentifiers.entrust.Branch("66.10");

	//
	// HMAC-SHA1       hMAC-SHA1 OBJECT IDENTIFIER ::= { iso(1) identified-organization(3)
	//       dod(6) internet(1) security(5) mechanisms(5) 8 1 2 }
	//
	public static readonly DerObjectIdentifier hMAC_SHA1 = new DerObjectIdentifier("1.3.6.1.5.5.8.1.2");

	//
	// Ascom
	//
	public static readonly DerObjectIdentifier as_sys_sec_alg_ideaCBC = new DerObjectIdentifier("1.3.6.1.4.1.188.7.1.1.2");

	//
	// Peter Gutmann's Cryptlib
	//
	public static readonly DerObjectIdentifier cryptlib = new DerObjectIdentifier("1.3.6.1.4.1.3029");

	public static readonly DerObjectIdentifier cryptlib_algorithm = IMiscObjectIdentifiers.cryptlib.Branch("1");

	public static readonly DerObjectIdentifier cryptlib_algorithm_blowfish_ECB = IMiscObjectIdentifiers.cryptlib_algorithm.Branch("1.1");

	public static readonly DerObjectIdentifier cryptlib_algorithm_blowfish_CBC = IMiscObjectIdentifiers.cryptlib_algorithm.Branch("1.2");

	public static readonly DerObjectIdentifier cryptlib_algorithm_blowfish_CFB = IMiscObjectIdentifiers.cryptlib_algorithm.Branch("1.3");

	public static readonly DerObjectIdentifier cryptlib_algorithm_blowfish_OFB = IMiscObjectIdentifiers.cryptlib_algorithm.Branch("1.4");

	//
	// Blake2b/Blake2s
	//
	public static readonly DerObjectIdentifier blake2 = new DerObjectIdentifier("1.3.6.1.4.1.1722.12.2");

	public static readonly DerObjectIdentifier id_blake2b160 = IMiscObjectIdentifiers.blake2.Branch("1.5");

	public static readonly DerObjectIdentifier id_blake2b256 = IMiscObjectIdentifiers.blake2.Branch("1.8");

	public static readonly DerObjectIdentifier id_blake2b384 = IMiscObjectIdentifiers.blake2.Branch("1.12");

	public static readonly DerObjectIdentifier id_blake2b512 = IMiscObjectIdentifiers.blake2.Branch("1.16");

	public static readonly DerObjectIdentifier id_blake2s128 = IMiscObjectIdentifiers.blake2.Branch("2.4");

	public static readonly DerObjectIdentifier id_blake2s160 = IMiscObjectIdentifiers.blake2.Branch("2.5");

	public static readonly DerObjectIdentifier id_blake2s224 = IMiscObjectIdentifiers.blake2.Branch("2.7");

	public static readonly DerObjectIdentifier id_blake2s256 = IMiscObjectIdentifiers.blake2.Branch("2.8");

	public static readonly DerObjectIdentifier blake3 = IMiscObjectIdentifiers.blake2.Branch("3");

	public static readonly DerObjectIdentifier blake3_256 = IMiscObjectIdentifiers.blake3.Branch("8");

	//
	// Scrypt
	public static readonly DerObjectIdentifier id_scrypt = new DerObjectIdentifier("1.3.6.1.4.1.11591.4.11");

	// Composite key/signature oid - prototyping
	//
	//    id-alg-composite OBJECT IDENTIFIER ::= {
	//        iso(1)  identified-organization(3) dod(6) internet(1) private(4)
	//        enterprise(1) OpenCA(18227) Algorithms(2) id-alg-composite(1) }
	public static readonly DerObjectIdentifier id_alg_composite = new DerObjectIdentifier("1.3.6.1.4.1.18227.2.1");

	// -- To be replaced by IANA
	//
	//id-composite-key OBJECT IDENTIFIER ::= {
	//
	//    joint-iso-itu-t(2) country(16) us(840) organization(1) entrust(114027)
	//
	//    Algorithm(80) Composite(4) CompositeKey(1)
	public static readonly DerObjectIdentifier id_composite_key = new DerObjectIdentifier("2.16.840.1.114027.80.4.1");

	public static readonly DerObjectIdentifier id_oracle_pkcs12_trusted_key_usage = new DerObjectIdentifier("2.16.840.1.113894.746875.1.1");

	// COMPOSITE SIGNATURES START
	// -- To be replaced by IANA
	// Composite signature related OIDs. Based https://www.ietf.org/archive/id/draft-ounsworth-pq-composite-sigs-13.html
	// The current OIDs are EXPERIMENTAL and are going to change.
	public static readonly DerObjectIdentifier id_composite_signatures = new DerObjectIdentifier("2.16.840.1.114027.80.8.1");

	public static readonly DerObjectIdentifier id_MLDSA65_RSA3072_PSS_SHA256 = IMiscObjectIdentifiers.id_composite_signatures.Branch("26");

	public static readonly DerObjectIdentifier id_MLDSA65_RSA3072_PKCS15_SHA256 = IMiscObjectIdentifiers.id_composite_signatures.Branch("27");

	public static readonly DerObjectIdentifier id_MLDSA65_RSA4096_PSS_SHA384 = IMiscObjectIdentifiers.id_composite_signatures.Branch("34");

	public static readonly DerObjectIdentifier id_MLDSA65_RSA4096_PKCS15_SHA384 = IMiscObjectIdentifiers.id_composite_signatures.Branch("35");

	public static readonly DerObjectIdentifier id_MLDSA65_ECDSA_P384_SHA384 = IMiscObjectIdentifiers.id_composite_signatures.Branch("28");

	public static readonly DerObjectIdentifier id_MLDSA65_ECDSA_brainpoolP256r1_SHA256 = IMiscObjectIdentifiers.id_composite_signatures.Branch("29");

	public static readonly DerObjectIdentifier id_MLDSA87_ECDSA_P384_SHA384 = IMiscObjectIdentifiers.id_composite_signatures.Branch("31");

	public static readonly DerObjectIdentifier id_MLDSA87_ECDSA_brainpoolP384r1_SHA384 = IMiscObjectIdentifiers.id_composite_signatures.Branch("32");

	public static readonly DerObjectIdentifier id_MLDSA87_Ed448_SHA512 = IMiscObjectIdentifiers.id_composite_signatures.Branch("33");

	public static readonly DerObjectIdentifier id_HashMLDSA44_RSA2048_PSS_SHA256 = IMiscObjectIdentifiers.id_composite_signatures.Branch("40");

	public static readonly DerObjectIdentifier id_HashMLDSA44_RSA2048_PKCS15_SHA256 = IMiscObjectIdentifiers.id_composite_signatures.Branch("41");

	public static readonly DerObjectIdentifier id_HashMLDSA44_Ed25519_SHA512 = IMiscObjectIdentifiers.id_composite_signatures.Branch("42");

	public static readonly DerObjectIdentifier id_HashMLDSA44_ECDSA_P256_SHA256 = IMiscObjectIdentifiers.id_composite_signatures.Branch("43");

	public static readonly DerObjectIdentifier id_HashMLDSA65_RSA3072_PSS_SHA512 = IMiscObjectIdentifiers.id_composite_signatures.Branch("44");

	public static readonly DerObjectIdentifier id_HashMLDSA65_RSA3072_PKCS15_SHA512 = IMiscObjectIdentifiers.id_composite_signatures.Branch("45");

	public static readonly DerObjectIdentifier id_HashMLDSA65_RSA4096_PSS_SHA512 = IMiscObjectIdentifiers.id_composite_signatures.Branch("46");

	public static readonly DerObjectIdentifier id_HashMLDSA65_RSA4096_PKCS15_SHA512 = IMiscObjectIdentifiers.id_composite_signatures.Branch("47");

	public static readonly DerObjectIdentifier id_HashMLDSA65_ECDSA_P384_SHA512 = IMiscObjectIdentifiers.id_composite_signatures.Branch("48");

	public static readonly DerObjectIdentifier id_HashMLDSA65_ECDSA_brainpoolP256r1_SHA512 = IMiscObjectIdentifiers.id_composite_signatures.Branch("49");

	public static readonly DerObjectIdentifier id_HashMLDSA65_Ed25519_SHA512 = IMiscObjectIdentifiers.id_composite_signatures.Branch("50");

	public static readonly DerObjectIdentifier id_HashMLDSA87_ECDSA_P384_SHA512 = IMiscObjectIdentifiers.id_composite_signatures.Branch("51");

	public static readonly DerObjectIdentifier id_HashMLDSA87_ECDSA_brainpoolP384r1_SHA512 = IMiscObjectIdentifiers.id_composite_signatures.Branch("52");

	public static readonly DerObjectIdentifier id_HashMLDSA87_Ed448_SHA512 = IMiscObjectIdentifiers.id_composite_signatures.Branch("53");

	public static readonly DerObjectIdentifier id_MLDSA_COMPSIG = new DerObjectIdentifier("2.16.840.1.114027.80.9.1");

	/// <summary>2.16.840.1.114027.80.9.1.0 id-MLDSA44-RSA2048-PSS-SHA256</summary>
	public static readonly DerObjectIdentifier id_MLDSA44_RSA2048_PSS_SHA256 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.0");

	/// <summary>2.16.840.1.114027.80.9.1.1 id-MLDSA44-RSA2048-PKCS15-SHA256</summary>
	public static readonly DerObjectIdentifier id_MLDSA44_RSA2048_PKCS15_SHA256 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.1");

	/// <summary>2.16.840.1.114027.80.9.1.2 id-MLDSA44-Ed25519-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA44_Ed25519_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.2");

	/// <summary>2.16.840.1.114027.80.9.1.3 id-MLDSA44-ECDSA-P256-SHA256</summary>
	public static readonly DerObjectIdentifier id_MLDSA44_ECDSA_P256_SHA256 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.3");

	/// <summary>2.16.840.1.114027.80.9.1.4 id-MLDSA65-RSA3072-PSS-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_RSA3072_PSS_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.4");

	/// <summary>2.16.840.1.114027.80.9.1.5 id-MLDSA65-RSA3072-PKCS15-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_RSA3072_PKCS15_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.5");

	/// <summary>2.16.840.1.114027.80.9.1.6 id-MLDSA65-RSA4096-PSS-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_RSA4096_PSS_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.6");

	/// <summary>2.16.840.1.114027.80.9.1.7 id-MLDSA65-RSA4096-PKCS15-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_RSA4096_PKCS15_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.7");

	/// <summary>2.16.840.1.114027.80.9.1.8 id-MLDSA65-ECDSA-P256-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_ECDSA_P256_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.8");

	/// <summary>2.16.840.1.114027.80.9.1.9 id-MLDSA65-ECDSA-P384-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_ECDSA_P384_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.9");

	/// <summary>2.16.840.1.114027.80.9.1.10 id-MLDSA65-ECDSA-brainpoolP256r1-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_ECDSA_brainpoolP256r1_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.10");

	/// <summary>2.16.840.1.114027.80.9.1.11 id-MLDSA65-Ed25519-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_Ed25519_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.11");

	/// <summary>2.16.840.1.114027.80.9.1.12 id-MLDSA87-ECDSA-P384-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA87_ECDSA_P384_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.12");

	/// <summary>2.16.840.1.114027.80.9.1.13 id-MLDSA87-ECDSA-brainpoolP384r1-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA87_ECDSA_brainpoolP384r1_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.13");

	/// <summary>2.16.840.1.114027.80.9.1.14 id-MLDSA87-Ed448-SHAKE256</summary>
	public static readonly DerObjectIdentifier id_MLDSA87_Ed448_SHAKE256 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.14");

	/// <summary>2.16.840.1.114027.80.9.1.15 id-MLDSA87-RSA3072-PSS-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA87_RSA3072_PSS_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.15");

	/// <summary>2.16.840.1.114027.80.9.1.16 id-MLDSA87-RSA4096-PSS-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA87_RSA4096_PSS_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.16");

	/// <summary>2.16.840.1.114027.80.9.1.17 id-MLDSA87-ECDSA-P521-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA87_ECDSA_P521_SHA512 = new DerObjectIdentifier("2.16.840.1.114027.80.9.1.17");
}

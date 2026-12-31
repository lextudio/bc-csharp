namespace Org.BouncyCastle.Asn1.Iana;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>
/// IANA:
///  { iso(1) identifier-organization(3) dod(6) internet(1) } == IETF defined things
/// </summary>
public partial interface IIanaObjectIdentifiers {
	/// <summary>{ iso(1) identifier-organization(3) dod(6) internet(1) } == IETF defined things</summary>
	public static readonly DerObjectIdentifier internet = new DerObjectIdentifier("1.3.6.1");

	/// <summary>1.3.6.1.1: Internet directory: X.500</summary>
	public static readonly DerObjectIdentifier directory = IIanaObjectIdentifiers.internet.Branch("1");

	/// <summary>1.3.6.1.2: Internet management</summary>
	public static readonly DerObjectIdentifier mgmt = IIanaObjectIdentifiers.internet.Branch("2");

	/// <summary>1.3.6.1.3:</summary>
	public static readonly DerObjectIdentifier experimental = IIanaObjectIdentifiers.internet.Branch("3");

	/// <summary>1.3.6.1.4:</summary>
	public static readonly DerObjectIdentifier _private = IIanaObjectIdentifiers.internet.Branch("4");

	/// <summary>1.3.6.1.5: Security services</summary>
	public static readonly DerObjectIdentifier security = IIanaObjectIdentifiers.internet.Branch("5");

	/// <summary>1.3.6.1.6: SNMPv2 -- never really used</summary>
	public static readonly DerObjectIdentifier SNMPv2 = IIanaObjectIdentifiers.internet.Branch("6");

	/// <summary>1.3.6.1.7: mail -- never really used</summary>
	public static readonly DerObjectIdentifier mail = IIanaObjectIdentifiers.internet.Branch("7");

	// id-SHA1 OBJECT IDENTIFIER ::=
	// {iso(1) identified-organization(3) dod(6) internet(1) security(5) mechanisms(5) ipsec(8) isakmpOakley(1)}
	//
	/// <summary>Kerberos V5; 1.3.6.1.5.2</summary>
	public static readonly DerObjectIdentifier kerberosv5 = IIanaObjectIdentifiers.security.Branch("2");

	/// <summary>PKINIT, RFC 4556 sec. 3.2.2; 1.3.6.1.5.2.3</summary>
	public static readonly DerObjectIdentifier id_pkinit = IIanaObjectIdentifiers.kerberosv5.Branch("3");

	/// <summary>IANA security mechanisms; 1.3.6.1.5.5</summary>
	public static readonly DerObjectIdentifier security_mechanisms = IIanaObjectIdentifiers.security.Branch("5");

	/// <summary>IANA security nametypes;  1.3.6.1.5.6</summary>
	public static readonly DerObjectIdentifier security_nametypes = IIanaObjectIdentifiers.security.Branch("6");

	/// <summary>PKIX base OID:            1.3.6.1.5.5.7</summary>
	public static readonly DerObjectIdentifier pkix = IIanaObjectIdentifiers.security_mechanisms.Branch("7");

	/// <summary>IPSEC base OID:                        1.3.6.1.5.5.8</summary>
	public static readonly DerObjectIdentifier ipsec = IIanaObjectIdentifiers.security_mechanisms.Branch("8");

	/// <summary>IPSEC ISAKMP-Oakley OID:               1.3.6.1.5.5.8.1</summary>
	public static readonly DerObjectIdentifier IsakmpOakley = IIanaObjectIdentifiers.ipsec.Branch("1");

	/// <summary>IPSEC ISAKMP-Oakley hmacMD5 OID:       1.3.6.1.5.5.8.1.1</summary>
	public static readonly DerObjectIdentifier HmacMD5 = IIanaObjectIdentifiers.IsakmpOakley.Branch("1");

	/// <summary>IPSEC ISAKMP-Oakley hmacSHA1 OID:      1.3.6.1.5.5.8.1.2</summary>
	public static readonly DerObjectIdentifier HmacSha1 = IIanaObjectIdentifiers.IsakmpOakley.Branch("2");

	/// <summary>IPSEC ISAKMP-Oakley hmacTIGER OID:     1.3.6.1.5.5.8.1.3</summary>
	public static readonly DerObjectIdentifier HmacTiger = IIanaObjectIdentifiers.IsakmpOakley.Branch("3");

	/// <summary>IPSEC ISAKMP-Oakley hmacRIPEMD160 OID: 1.3.6.1.5.5.8.1.4</summary>
	public static readonly DerObjectIdentifier HmacRipeMD160 = IIanaObjectIdentifiers.IsakmpOakley.Branch("4");

	/// <summary>1.3.6.1.5.5.7.6</summary>
	public static readonly DerObjectIdentifier id_alg = IIanaObjectIdentifiers.internet.Branch("5.5.7.6");

	public static readonly DerObjectIdentifier id_RSASSA_PSS_SHAKE128 = IIanaObjectIdentifiers.id_alg.Branch("30");

	public static readonly DerObjectIdentifier id_RSASSA_PSS_SHAKE256 = IIanaObjectIdentifiers.id_alg.Branch("31");

	public static readonly DerObjectIdentifier id_ecdsa_with_shake128 = IIanaObjectIdentifiers.id_alg.Branch("32");

	public static readonly DerObjectIdentifier id_ecdsa_with_shake256 = IIanaObjectIdentifiers.id_alg.Branch("33");

	/// <summary>1.3.6.1.5.5.7.6.34 id-alg-xmss-hashsig (RFC 9802)</summary>
	public static readonly DerObjectIdentifier id_alg_xmss_hashsig = IIanaObjectIdentifiers.id_alg.Branch("34");

	/// <summary>1.3.6.1.5.5.7.6.35 id-alg-xmssmt-hashsig (RFC 9802)</summary>
	public static readonly DerObjectIdentifier id_alg_xmssmt_hashsig = IIanaObjectIdentifiers.id_alg.Branch("35");

	public static readonly DerObjectIdentifier id_alg_unsigned = IIanaObjectIdentifiers.id_alg.Branch("36");

	/// <summary>1.3.6.1.5.5.7.6.37 id-MLDSA44-RSA2048-PSS-SHA256</summary>
	public static readonly DerObjectIdentifier id_MLDSA44_RSA2048_PSS_SHA256 = IIanaObjectIdentifiers.id_alg.Branch("37");

	/// <summary>1.3.6.1.5.5.7.6.38 id-MLDSA44-RSA2048-PKCS15-SHA256</summary>
	public static readonly DerObjectIdentifier id_MLDSA44_RSA2048_PKCS15_SHA256 = IIanaObjectIdentifiers.id_alg.Branch("38");

	/// <summary>1.3.6.1.5.5.7.6.39 id-MLDSA44-Ed25519-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA44_Ed25519_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("39");

	/// <summary>1.3.6.1.5.5.7.6.40 id-MLDSA44-ECDSA-P256-SHA256</summary>
	public static readonly DerObjectIdentifier id_MLDSA44_ECDSA_P256_SHA256 = IIanaObjectIdentifiers.id_alg.Branch("40");

	/// <summary>1.3.6.1.5.5.7.6.41 id-MLDSA65-RSA3072-PSS-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_RSA3072_PSS_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("41");

	/// <summary>1.3.6.1.5.5.7.6.42 id-MLDSA65-RSA3072-PKCS15-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_RSA3072_PKCS15_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("42");

	/// <summary>1.3.6.1.5.5.7.6.43 id-MLDSA65-RSA4096-PSS-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_RSA4096_PSS_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("43");

	/// <summary>1.3.6.1.5.5.7.6.44 id-MLDSA65-RSA4096-PKCS15-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_RSA4096_PKCS15_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("44");

	/// <summary>1.3.6.1.5.5.7.6.45 id-MLDSA65-ECDSA-P256-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_ECDSA_P256_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("45");

	/// <summary>1.3.6.1.5.5.7.6.46 id-MLDSA65-ECDSA-P384-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_ECDSA_P384_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("46");

	/// <summary>1.3.6.1.5.5.7.6.47 id-MLDSA65-ECDSA-brainpoolP256r1-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_ECDSA_brainpoolP256r1_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("47");

	/// <summary>1.3.6.1.5.5.7.6.48 id-MLDSA65-Ed25519-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA65_Ed25519_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("48");

	/// <summary>1.3.6.1.5.5.7.6.49 id-MLDSA87-ECDSA-P384-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA87_ECDSA_P384_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("49");

	/// <summary>1.3.6.1.5.5.7.6.50 id-MLDSA87-ECDSA-brainpoolP384r1-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA87_ECDSA_brainpoolP384r1_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("50");

	/// <summary>1.3.6.1.5.5.7.6.51 id-MLDSA87-Ed448-SHAKE256</summary>
	public static readonly DerObjectIdentifier id_MLDSA87_Ed448_SHAKE256 = IIanaObjectIdentifiers.id_alg.Branch("51");

	/// <summary>1.3.6.1.5.5.7.6.52 id-MLDSA87-RSA3072-PSS-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA87_RSA3072_PSS_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("52");

	/// <summary>1.3.6.1.5.5.7.6.53 id-MLDSA87-RSA4096-PSS-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA87_RSA4096_PSS_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("53");

	/// <summary>1.3.6.1.5.5.7.6.54 id-MLDSA87-ECDSA-P521-SHA512</summary>
	public static readonly DerObjectIdentifier id_MLDSA87_ECDSA_P521_SHA512 = IIanaObjectIdentifiers.id_alg.Branch("54");

	/// <summary>1.3.6.1.5.5.7.6.55 id-MLKEM768-RSA2048-SHA3-256</summary>
	public static readonly DerObjectIdentifier id_MLKEM768_RSA2048_SHA3_256 = IIanaObjectIdentifiers.id_alg.Branch("55");

	/// <summary>1.3.6.1.5.5.7.6.56 id-MLKEM768-RSA3072-SHA3-256</summary>
	public static readonly DerObjectIdentifier id_MLKEM768_RSA3072_SHA3_256 = IIanaObjectIdentifiers.id_alg.Branch("56");

	/// <summary>1.3.6.1.5.5.7.6.57 id-MLKEM768-RSA4096-SHA3-256</summary>
	public static readonly DerObjectIdentifier id_MLKEM768_RSA4096_SHA3_256 = IIanaObjectIdentifiers.id_alg.Branch("57");

	/// <summary>1.3.6.1.5.5.7.6.58 id-MLKEM768-X25519-SHA3-256</summary>
	public static readonly DerObjectIdentifier id_MLKEM768_X25519_SHA3_256 = IIanaObjectIdentifiers.id_alg.Branch("58");

	/// <summary>1.3.6.1.5.5.7.6.59  id-MLKEM768-ECDH-P256-SHA3-256</summary>
	public static readonly DerObjectIdentifier id_MLKEM768_ECDH_P256_SHA3_256 = IIanaObjectIdentifiers.id_alg.Branch("59");

	/// <summary>1.3.6.1.5.5.7.6.60 id-MLKEM768-ECDH-P384-SHA3-256</summary>
	public static readonly DerObjectIdentifier id_MLKEM768_ECDH_P384_SHA3_256 = IIanaObjectIdentifiers.id_alg.Branch("60");

	/// <summary>1.3.6.1.5.5.7.6.61 id-MLKEM768-ECDH-brainpoolP256r1-SHA3-256</summary>
	public static readonly DerObjectIdentifier id_MLKEM768_ECDH_brainpoolP256r1_SHA3_256 = IIanaObjectIdentifiers.id_alg.Branch("61");

	/// <remarks>Deprecated. use id_MLKEM768_ECDH_brainpoolP256r1_SHA3_256 instead</remarks>
	public static readonly DerObjectIdentifier id_MLKEM768_ECDH_BP256_SHA3_256 = IIanaObjectIdentifiers.id_MLKEM768_ECDH_brainpoolP256r1_SHA3_256;

	/// <summary>1.3.6.1.5.5.7.6.62 id-MLKEM1024-RSA3072-SHA3-256</summary>
	public static readonly DerObjectIdentifier id_MLKEM1024_RSA3072_SHA3_256 = IIanaObjectIdentifiers.id_alg.Branch("62");

	/// <summary>1.3.6.1.5.5.7.6.63 id-MLKEM1024-ECDH-P384-SHA3-256</summary>
	public static readonly DerObjectIdentifier id_MLKEM1024_ECDH_P384_SHA3_256 = IIanaObjectIdentifiers.id_alg.Branch("63");

	/// <summary>1.3.6.1.5.5.7.6.64 id-MLKEM1024-ECDH-brainpoolP384r1-SHA3-256</summary>
	public static readonly DerObjectIdentifier id_MLKEM1024_ECDH_brainpoolP384r1_SHA3_256 = IIanaObjectIdentifiers.id_alg.Branch("64");

	/// <remarks>Deprecated. use id_MLKEM1024_ECDH_brainpoolP384r1_SHA3_256 instead</remarks>
	public static readonly DerObjectIdentifier id_MLKEM1024_ECDH_BP384_SHA3_256 = IIanaObjectIdentifiers.id_MLKEM1024_ECDH_brainpoolP384r1_SHA3_256;

	/// <summary>1.3.6.1.5.5.7.6.65 id-MLKEM1024-X448-SHA3-256</summary>
	public static readonly DerObjectIdentifier id_MLKEM1024_X448_SHA3_256 = IIanaObjectIdentifiers.id_alg.Branch("65");

	/// <summary>1.3.6.1.5.5.7.6.66 id-MLKEM1024-ECDH-P521-SHA3-256</summary>
	public static readonly DerObjectIdentifier id_MLKEM1024_ECDH_P521_SHA3_256 = IIanaObjectIdentifiers.id_alg.Branch("66");
}

namespace Org.BouncyCastle.Asn1.GM;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

public partial interface IGMObjectIdentifiers {
	//1.2.156.10197: Chinese Cryptography Standardization Technology Committee (CCSTC)
	//1.2.156.11235: China Broadband Wireless IP Standard Group
	public static readonly DerObjectIdentifier sm_scheme = new DerObjectIdentifier("1.2.156.10197.1");

	public static readonly DerObjectIdentifier sm6_ecb = IGMObjectIdentifiers.sm_scheme.Branch("101.1");

	public static readonly DerObjectIdentifier sm6_cbc = IGMObjectIdentifiers.sm_scheme.Branch("101.2");

	public static readonly DerObjectIdentifier sm6_ofb128 = IGMObjectIdentifiers.sm_scheme.Branch("101.3");

	public static readonly DerObjectIdentifier sm6_cfb128 = IGMObjectIdentifiers.sm_scheme.Branch("101.4");

	public static readonly DerObjectIdentifier sm1_ecb = IGMObjectIdentifiers.sm_scheme.Branch("102.1");

	public static readonly DerObjectIdentifier sm1_cbc = IGMObjectIdentifiers.sm_scheme.Branch("102.2");

	public static readonly DerObjectIdentifier sm1_ofb128 = IGMObjectIdentifiers.sm_scheme.Branch("102.3");

	public static readonly DerObjectIdentifier sm1_cfb128 = IGMObjectIdentifiers.sm_scheme.Branch("102.4");

	public static readonly DerObjectIdentifier sm1_cfb1 = IGMObjectIdentifiers.sm_scheme.Branch("102.5");

	public static readonly DerObjectIdentifier sm1_cfb8 = IGMObjectIdentifiers.sm_scheme.Branch("102.6");

	public static readonly DerObjectIdentifier ssf33_ecb = IGMObjectIdentifiers.sm_scheme.Branch("103.1");

	public static readonly DerObjectIdentifier ssf33_cbc = IGMObjectIdentifiers.sm_scheme.Branch("103.2");

	public static readonly DerObjectIdentifier ssf33_ofb128 = IGMObjectIdentifiers.sm_scheme.Branch("103.3");

	public static readonly DerObjectIdentifier ssf33_cfb128 = IGMObjectIdentifiers.sm_scheme.Branch("103.4");

	public static readonly DerObjectIdentifier ssf33_cfb1 = IGMObjectIdentifiers.sm_scheme.Branch("103.5");

	public static readonly DerObjectIdentifier ssf33_cfb8 = IGMObjectIdentifiers.sm_scheme.Branch("103.6");

	public static readonly DerObjectIdentifier sms4_ecb = IGMObjectIdentifiers.sm_scheme.Branch("104.1");

	public static readonly DerObjectIdentifier sms4_cbc = IGMObjectIdentifiers.sm_scheme.Branch("104.2");

	public static readonly DerObjectIdentifier sms4_ofb128 = IGMObjectIdentifiers.sm_scheme.Branch("104.3");

	public static readonly DerObjectIdentifier sms4_cfb128 = IGMObjectIdentifiers.sm_scheme.Branch("104.4");

	public static readonly DerObjectIdentifier sms4_cfb1 = IGMObjectIdentifiers.sm_scheme.Branch("104.5");

	public static readonly DerObjectIdentifier sms4_cfb8 = IGMObjectIdentifiers.sm_scheme.Branch("104.6");

	public static readonly DerObjectIdentifier sms4_ctr = IGMObjectIdentifiers.sm_scheme.Branch("104.7");

	public static readonly DerObjectIdentifier sms4_gcm = IGMObjectIdentifiers.sm_scheme.Branch("104.8");

	public static readonly DerObjectIdentifier sms4_ccm = IGMObjectIdentifiers.sm_scheme.Branch("104.9");

	public static readonly DerObjectIdentifier sms4_xts = IGMObjectIdentifiers.sm_scheme.Branch("104.10");

	public static readonly DerObjectIdentifier sms4_wrap = IGMObjectIdentifiers.sm_scheme.Branch("104.11");

	public static readonly DerObjectIdentifier sms4_wrap_pad = IGMObjectIdentifiers.sm_scheme.Branch("104.12");

	public static readonly DerObjectIdentifier sms4_ocb = IGMObjectIdentifiers.sm_scheme.Branch("104.100");

	public static readonly DerObjectIdentifier sm5 = IGMObjectIdentifiers.sm_scheme.Branch("201");

	public static readonly DerObjectIdentifier sm2p256v1 = IGMObjectIdentifiers.sm_scheme.Branch("301");

	public static readonly DerObjectIdentifier sm2sign = IGMObjectIdentifiers.sm_scheme.Branch("301.1");

	public static readonly DerObjectIdentifier sm2exchange = IGMObjectIdentifiers.sm_scheme.Branch("301.2");

	public static readonly DerObjectIdentifier sm2encrypt = IGMObjectIdentifiers.sm_scheme.Branch("301.3");

	/// <summary>
	/// &lt;Information security technology — Cryptographic application identifier criterion specification&gt;
	/// &lt;url&gt;http&#058;//c.gb688.cn/bzgk/gb/showGb&#63;type=online&#38;hcno=252CF0F72A7BE339A56DEA7D774E8994&lt;/url&gt;,
	/// Page 21 only cover from 301.1 to 301.3
	/// </summary>
	public static readonly DerObjectIdentifier wapip192v1 = IGMObjectIdentifiers.sm_scheme.Branch("301.101");

	/// <summary>
	/// &lt;WAPI certificate management—Part 5: Example of certificate format (draft)&gt;
	/// &lt;url&gt;http&#058;//www.chinabwips.org.cn/zqyjgs1.htm&lt;/url&gt; and
	/// &lt;url&gt;http&#058;//www.chinabwips.org.cn/doc/101.pdf&lt;/url&gt;,
	/// Page 9 and page 10 states the OID of ECDSA-192 algorithm based on SHA-256 is 1.2.156.11235.1.1.1
	/// </summary>
	public static readonly DerObjectIdentifier wapi192v1 = new DerObjectIdentifier("1.2.156.11235.1.1.1");

	public static readonly DerObjectIdentifier wapi192v1_parameters = new DerObjectIdentifier("1.2.156.11235.1.1.2.1");

	public static readonly DerObjectIdentifier sm2encrypt_recommendedParameters = IGMObjectIdentifiers.sm2encrypt.Branch("1");

	public static readonly DerObjectIdentifier sm2encrypt_specifiedParameters = IGMObjectIdentifiers.sm2encrypt.Branch("2");

	public static readonly DerObjectIdentifier sm2encrypt_with_sm3 = IGMObjectIdentifiers.sm2encrypt.Branch("2.1");

	public static readonly DerObjectIdentifier sm2encrypt_with_sha1 = IGMObjectIdentifiers.sm2encrypt.Branch("2.2");

	public static readonly DerObjectIdentifier sm2encrypt_with_sha224 = IGMObjectIdentifiers.sm2encrypt.Branch("2.3");

	public static readonly DerObjectIdentifier sm2encrypt_with_sha256 = IGMObjectIdentifiers.sm2encrypt.Branch("2.4");

	public static readonly DerObjectIdentifier sm2encrypt_with_sha384 = IGMObjectIdentifiers.sm2encrypt.Branch("2.5");

	public static readonly DerObjectIdentifier sm2encrypt_with_sha512 = IGMObjectIdentifiers.sm2encrypt.Branch("2.6");

	public static readonly DerObjectIdentifier sm2encrypt_with_rmd160 = IGMObjectIdentifiers.sm2encrypt.Branch("2.7");

	public static readonly DerObjectIdentifier sm2encrypt_with_whirlpool = IGMObjectIdentifiers.sm2encrypt.Branch("2.8");

	public static readonly DerObjectIdentifier sm2encrypt_with_blake2b512 = IGMObjectIdentifiers.sm2encrypt.Branch("2.9");

	public static readonly DerObjectIdentifier sm2encrypt_with_blake2s256 = IGMObjectIdentifiers.sm2encrypt.Branch("2.10");

	public static readonly DerObjectIdentifier sm2encrypt_with_md5 = IGMObjectIdentifiers.sm2encrypt.Branch("2.11");

	public static readonly DerObjectIdentifier id_sm9PublicKey = IGMObjectIdentifiers.sm_scheme.Branch("302");

	public static readonly DerObjectIdentifier sm9sign = IGMObjectIdentifiers.sm_scheme.Branch("302.1");

	public static readonly DerObjectIdentifier sm9keyagreement = IGMObjectIdentifiers.sm_scheme.Branch("302.2");

	public static readonly DerObjectIdentifier sm9encrypt = IGMObjectIdentifiers.sm_scheme.Branch("302.3");

	public static readonly DerObjectIdentifier sm3 = IGMObjectIdentifiers.sm_scheme.Branch("401");

	public static readonly DerObjectIdentifier hmac_sm3 = IGMObjectIdentifiers.sm3.Branch("2");

	public static readonly DerObjectIdentifier sm2sign_with_sm3 = IGMObjectIdentifiers.sm_scheme.Branch("501");

	public static readonly DerObjectIdentifier sm2sign_with_sha1 = IGMObjectIdentifiers.sm_scheme.Branch("502");

	public static readonly DerObjectIdentifier sm2sign_with_sha256 = IGMObjectIdentifiers.sm_scheme.Branch("503");

	public static readonly DerObjectIdentifier sm2sign_with_sha512 = IGMObjectIdentifiers.sm_scheme.Branch("504");

	public static readonly DerObjectIdentifier sm2sign_with_sha224 = IGMObjectIdentifiers.sm_scheme.Branch("505");

	public static readonly DerObjectIdentifier sm2sign_with_sha384 = IGMObjectIdentifiers.sm_scheme.Branch("506");

	public static readonly DerObjectIdentifier sm2sign_with_rmd160 = IGMObjectIdentifiers.sm_scheme.Branch("507");

	public static readonly DerObjectIdentifier sm2sign_with_whirlpool = IGMObjectIdentifiers.sm_scheme.Branch("520");

	public static readonly DerObjectIdentifier sm2sign_with_blake2b512 = IGMObjectIdentifiers.sm_scheme.Branch("521");

	public static readonly DerObjectIdentifier sm2sign_with_blake2s256 = IGMObjectIdentifiers.sm_scheme.Branch("522");

	// GM/T 0010-2012 SM2 cryptography application content types (mirrors PKCS#7 / CMS).
	// Base arc 1.2.156.10197.6.1.4.2.
	public static readonly DerObjectIdentifier sm2_pkcs7 = new DerObjectIdentifier("1.2.156.10197.6.1.4.2");

	public static readonly DerObjectIdentifier sm2_pkcs7_data = IGMObjectIdentifiers.sm2_pkcs7.Branch("1");

	public static readonly DerObjectIdentifier sm2_pkcs7_signedData = IGMObjectIdentifiers.sm2_pkcs7.Branch("2");

	public static readonly DerObjectIdentifier sm2_pkcs7_envelopedData = IGMObjectIdentifiers.sm2_pkcs7.Branch("3");

	public static readonly DerObjectIdentifier sm2_pkcs7_signedAndEnvelopedData = IGMObjectIdentifiers.sm2_pkcs7.Branch("4");

	public static readonly DerObjectIdentifier sm2_pkcs7_encryptedData = IGMObjectIdentifiers.sm2_pkcs7.Branch("5");

	public static readonly DerObjectIdentifier sm2_pkcs7_keyAgreementInfoData = IGMObjectIdentifiers.sm2_pkcs7.Branch("6");

	// GM/T 0081-2020 SM9 encryption and signature message syntax content types, clause 5 table 1.
	// Base arc 1.2.156.10197.6.1.4.4 - the SM9 sibling of the GM/T 0010-2012 SM2 arc above, with
	// the same six content types in the same order. The structures they identify are modelled on
	// PKCS#7 but are not interchangeable with it: GM/T 0081 SignedData keeps the PKCS#7 field
	// order and tags while replacing certificates [0] / crls [1] with ibcSysParamsPublishInfos [0]
	// / irls [1], so org.bouncycastle.asn1.pkcs.SignedData parses it and silently mislabels those
	// two sets. The mismatch only bites one level down, in SignerInfo, which identifies the signer
	// by an identity-based Identifier rather than an IssuerAndSerialNumber and carries an
	// SM9Signature SEQUENCE where PKCS#7 has an EncryptedDigest OCTET STRING.
	public static readonly DerObjectIdentifier sm9_pkcs7 = new DerObjectIdentifier("1.2.156.10197.6.1.4.4");

	public static readonly DerObjectIdentifier sm9_pkcs7_data = IGMObjectIdentifiers.sm9_pkcs7.Branch("1");

	public static readonly DerObjectIdentifier sm9_pkcs7_signedData = IGMObjectIdentifiers.sm9_pkcs7.Branch("2");

	public static readonly DerObjectIdentifier sm9_pkcs7_envelopedData = IGMObjectIdentifiers.sm9_pkcs7.Branch("3");

	public static readonly DerObjectIdentifier sm9_pkcs7_signedAndEnvelopedData = IGMObjectIdentifiers.sm9_pkcs7.Branch("4");

	public static readonly DerObjectIdentifier sm9_pkcs7_encryptedData = IGMObjectIdentifiers.sm9_pkcs7.Branch("5");

	// GM/T 0081 names this object keyAgreementInfo; the SM2 constant above carries a Data suffix.
	public static readonly DerObjectIdentifier sm9_pkcs7_keyAgreementInfo = IGMObjectIdentifiers.sm9_pkcs7.Branch("6");
}

namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * pkcs-1 OBJECT IDENTIFIER ::=<p>
 *   { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 1 }
 *
 */
public partial interface PkcsObjectIdentifiers {
	/* PKCS#1: 1.2.840.113549.1.1 */
	public static readonly DerObjectIdentifier Pkcs1 = new DerObjectIdentifier("1.2.840.113549.1.1");

	/* PKCS#1: 1.2.840.113549.1.1.1 */
	public static readonly DerObjectIdentifier RsaEncryption = PkcsObjectIdentifiers.Pkcs1.Branch("1");

	/* PKCS#1: 1.2.840.113549.1.1.2 */
	public static readonly DerObjectIdentifier MD2WithRsaEncryption = PkcsObjectIdentifiers.Pkcs1.Branch("2");

	/* PKCS#1: 1.2.840.113549.1.1.3 */
	public static readonly DerObjectIdentifier MD4WithRsaEncryption = PkcsObjectIdentifiers.Pkcs1.Branch("3");

	/* PKCS#1: 1.2.840.113549.1.1.4 */
	public static readonly DerObjectIdentifier MD5WithRsaEncryption = PkcsObjectIdentifiers.Pkcs1.Branch("4");

	/* PKCS#1: 1.2.840.113549.1.1.5 */
	public static readonly DerObjectIdentifier Sha1WithRsaEncryption = PkcsObjectIdentifiers.Pkcs1.Branch("5");

	/* PKCS#1: 1.2.840.113549.1.1.6 */
	public static readonly DerObjectIdentifier SrsaOaepEncryptionSet = PkcsObjectIdentifiers.Pkcs1.Branch("6");

	/* PKCS#1: 1.2.840.113549.1.1.7 */
	public static readonly DerObjectIdentifier IdRsaesOaep = PkcsObjectIdentifiers.Pkcs1.Branch("7");

	/* PKCS#1: 1.2.840.113549.1.1.8 */
	public static readonly DerObjectIdentifier IdMgf1 = PkcsObjectIdentifiers.Pkcs1.Branch("8");

	/* PKCS#1: 1.2.840.113549.1.1.9 */
	public static readonly DerObjectIdentifier IdPSpecified = PkcsObjectIdentifiers.Pkcs1.Branch("9");

	/* PKCS#1: 1.2.840.113549.1.1.10 */
	public static readonly DerObjectIdentifier IdRsassaPss = PkcsObjectIdentifiers.Pkcs1.Branch("10");

	/* PKCS#1: 1.2.840.113549.1.1.11 */
	public static readonly DerObjectIdentifier Sha256WithRsaEncryption = PkcsObjectIdentifiers.Pkcs1.Branch("11");

	/* PKCS#1: 1.2.840.113549.1.1.12 */
	public static readonly DerObjectIdentifier Sha384WithRsaEncryption = PkcsObjectIdentifiers.Pkcs1.Branch("12");

	/* PKCS#1: 1.2.840.113549.1.1.13 */
	public static readonly DerObjectIdentifier Sha512WithRsaEncryption = PkcsObjectIdentifiers.Pkcs1.Branch("13");

	/* PKCS#1: 1.2.840.113549.1.1.14 */
	public static readonly DerObjectIdentifier Sha224WithRsaEncryption = PkcsObjectIdentifiers.Pkcs1.Branch("14");

	/* PKCS#1: 1.2.840.113549.1.1.15 */
	public static readonly DerObjectIdentifier Sha512_224WithRSAEncryption = PkcsObjectIdentifiers.Pkcs1.Branch("15");

	/* PKCS#1: 1.2.840.113549.1.1.16 */
	public static readonly DerObjectIdentifier Sha512_256WithRSAEncryption = PkcsObjectIdentifiers.Pkcs1.Branch("16");

	//
	// pkcs-3 OBJECT IDENTIFIER ::= {
	//       iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 3 }
	//
	/* PKCS#3: 1.2.840.113549.1.3 */
	public static readonly DerObjectIdentifier Pkcs3 = new DerObjectIdentifier("1.2.840.113549.1.3");

	/* PKCS#3: 1.2.840.113549.1.3.1 */
	public static readonly DerObjectIdentifier DhKeyAgreement = PkcsObjectIdentifiers.Pkcs3.Branch("1");

	//
	// pkcs-5 OBJECT IDENTIFIER ::= {
	//       iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 5 }
	//
	/* PKCS#5: 1.2.840.113549.1.5 */
	public static readonly DerObjectIdentifier Pkcs5 = new DerObjectIdentifier("1.2.840.113549.1.5");

	/* PKCS#5: 1.2.840.113549.1.5.1 */
	public static readonly DerObjectIdentifier PbeWithMD2AndDesCbc = PkcsObjectIdentifiers.Pkcs5.Branch("1");

	/* PKCS#5: 1.2.840.113549.1.5.4 */
	public static readonly DerObjectIdentifier PbeWithMD2AndRC2Cbc = PkcsObjectIdentifiers.Pkcs5.Branch("4");

	/* PKCS#5: 1.2.840.113549.1.5.3 */
	public static readonly DerObjectIdentifier PbeWithMD5AndDesCbc = PkcsObjectIdentifiers.Pkcs5.Branch("3");

	/* PKCS#5: 1.2.840.113549.1.5.6 */
	public static readonly DerObjectIdentifier PbeWithMD5AndRC2Cbc = PkcsObjectIdentifiers.Pkcs5.Branch("6");

	/* PKCS#5: 1.2.840.113549.1.5.10 */
	public static readonly DerObjectIdentifier PbeWithSha1AndDesCbc = PkcsObjectIdentifiers.Pkcs5.Branch("10");

	/* PKCS#5: 1.2.840.113549.1.5.11 */
	public static readonly DerObjectIdentifier PbeWithSha1AndRC2Cbc = PkcsObjectIdentifiers.Pkcs5.Branch("11");

	/* PKCS#5: 1.2.840.113549.1.5.12 */
	public static readonly DerObjectIdentifier IdPbkdf2 = PkcsObjectIdentifiers.Pkcs5.Branch("12");

	/* PKCS#5: 1.2.840.113549.1.5.13 */
	public static readonly DerObjectIdentifier IdPbeS2 = PkcsObjectIdentifiers.Pkcs5.Branch("13");

	/* PKCS#5: 1.2.840.113549.1.5.14 */
	public static readonly DerObjectIdentifier IdPbmac1 = PkcsObjectIdentifiers.Pkcs5.Branch("14");

	//
	// encryptionAlgorithm OBJECT IDENTIFIER ::= {
	//       iso(1) member-body(2) us(840) rsadsi(113549) 3 }
	//
	/*  1.2.840.113549.3 */
	public static readonly DerObjectIdentifier EncryptionAlgorithm = new DerObjectIdentifier("1.2.840.113549.3");

	/*  1.2.840.113549.3.7 */
	public static readonly DerObjectIdentifier DesEde3Cbc = PkcsObjectIdentifiers.EncryptionAlgorithm.Branch("7");

	/*  1.2.840.113549.3.2 */
	public static readonly DerObjectIdentifier RC2Cbc = PkcsObjectIdentifiers.EncryptionAlgorithm.Branch("2");

	/*  1.2.840.113549.3.4 */
	public static readonly DerObjectIdentifier rc4 = PkcsObjectIdentifiers.EncryptionAlgorithm.Branch("4");

	//
	// object identifiers for digests
	//
	/*  1.2.840.113549.2 */
	public static readonly DerObjectIdentifier DigestAlgorithm = new DerObjectIdentifier("1.2.840.113549.2");

	//
	// md2 OBJECT IDENTIFIER ::=
	//      {iso(1) member-body(2) US(840) rsadsi(113549) digestAlgorithm(2) 2}
	//
	/*  1.2.840.113549.2.2 */
	public static readonly DerObjectIdentifier MD2 = PkcsObjectIdentifiers.DigestAlgorithm.Branch("2");

	//
	// md4 OBJECT IDENTIFIER ::=
	//      {iso(1) member-body(2) US(840) rsadsi(113549) digestAlgorithm(2) 4}
	//
	/*  1.2.840.113549.2.4 */
	public static readonly DerObjectIdentifier MD4 = PkcsObjectIdentifiers.DigestAlgorithm.Branch("4");

	//
	// md5 OBJECT IDENTIFIER ::=
	//      {iso(1) member-body(2) US(840) rsadsi(113549) digestAlgorithm(2) 5}
	//
	/*  1.2.840.113549.2.5 */
	public static readonly DerObjectIdentifier MD5 = PkcsObjectIdentifiers.DigestAlgorithm.Branch("5");

	/*  1.2.840.113549.2.7 */
	public static readonly DerObjectIdentifier IdHmacWithSha1 = PkcsObjectIdentifiers.DigestAlgorithm.Branch("7").Intern();

	/*  1.2.840.113549.2.8 */
	public static readonly DerObjectIdentifier IdHmacWithSha224 = PkcsObjectIdentifiers.DigestAlgorithm.Branch("8").Intern();

	/*  1.2.840.113549.2.9 */
	public static readonly DerObjectIdentifier IdHmacWithSha256 = PkcsObjectIdentifiers.DigestAlgorithm.Branch("9").Intern();

	/*  1.2.840.113549.2.10 */
	public static readonly DerObjectIdentifier IdHmacWithSha384 = PkcsObjectIdentifiers.DigestAlgorithm.Branch("10").Intern();

	/*  1.2.840.113549.2.11 */
	public static readonly DerObjectIdentifier IdHmacWithSha512 = PkcsObjectIdentifiers.DigestAlgorithm.Branch("11").Intern();

	/*  1.2.840.113549.2.12 */
	public static readonly DerObjectIdentifier IdHmacWithSha512_224 = PkcsObjectIdentifiers.DigestAlgorithm.Branch("12").Intern();

	/*  1.2.840.113549.2.13 */
	public static readonly DerObjectIdentifier IdHmacWithSha512_256 = PkcsObjectIdentifiers.DigestAlgorithm.Branch("13").Intern();

	//
	// pkcs-7 OBJECT IDENTIFIER ::= {
	//       iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 7 }
	//
	/* pkcs#7: 1.2.840.113549.1.7 */
	public static readonly DerObjectIdentifier Pkcs7 = (new DerObjectIdentifier("1.2.840.113549.1.7")).Intern();

	/* PKCS#7: 1.2.840.113549.1.7.1 */
	public static readonly DerObjectIdentifier Data = (new DerObjectIdentifier("1.2.840.113549.1.7.1")).Intern();

	/* PKCS#7: 1.2.840.113549.1.7.2 */
	public static readonly DerObjectIdentifier SignedData = (new DerObjectIdentifier("1.2.840.113549.1.7.2")).Intern();

	/* PKCS#7: 1.2.840.113549.1.7.3 */
	public static readonly DerObjectIdentifier EnvelopedData = (new DerObjectIdentifier("1.2.840.113549.1.7.3")).Intern();

	/* PKCS#7: 1.2.840.113549.1.7.4 */
	public static readonly DerObjectIdentifier SignedAndEnvelopedData = (new DerObjectIdentifier("1.2.840.113549.1.7.4")).Intern();

	/* PKCS#7: 1.2.840.113549.1.7.5 */
	public static readonly DerObjectIdentifier DigestedData = (new DerObjectIdentifier("1.2.840.113549.1.7.5")).Intern();

	/* PKCS#7: 1.2.840.113549.1.7.76 */
	public static readonly DerObjectIdentifier EncryptedData = (new DerObjectIdentifier("1.2.840.113549.1.7.6")).Intern();

	//
	// pkcs-9 OBJECT IDENTIFIER ::= {
	//       iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 9 }
	//
	/* PKCS#9: 1.2.840.113549.1.9 */
	public static readonly DerObjectIdentifier Pkcs9 = new DerObjectIdentifier("1.2.840.113549.1.9");

	/* PKCS#9: 1.2.840.113549.1.9.1 */
	public static readonly DerObjectIdentifier Pkcs9AtEmailAddress = PkcsObjectIdentifiers.Pkcs9.Branch("1").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.2 */
	public static readonly DerObjectIdentifier Pkcs9AtUnstructuredName = PkcsObjectIdentifiers.Pkcs9.Branch("2").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.3 */
	public static readonly DerObjectIdentifier Pkcs9AtContentType = PkcsObjectIdentifiers.Pkcs9.Branch("3").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.4 */
	public static readonly DerObjectIdentifier Pkcs9AtMessageDigest = PkcsObjectIdentifiers.Pkcs9.Branch("4").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.5 */
	public static readonly DerObjectIdentifier Pkcs9AtSigningTime = PkcsObjectIdentifiers.Pkcs9.Branch("5").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.6 */
	public static readonly DerObjectIdentifier Pkcs9AtCounterSignature = PkcsObjectIdentifiers.Pkcs9.Branch("6").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.7 */
	public static readonly DerObjectIdentifier Pkcs9AtChallengePassword = PkcsObjectIdentifiers.Pkcs9.Branch("7").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.8 */
	public static readonly DerObjectIdentifier Pkcs9AtUnstructuredAddress = PkcsObjectIdentifiers.Pkcs9.Branch("8").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.9 */
	public static readonly DerObjectIdentifier Pkcs9AtExtendedCertificateAttributes = PkcsObjectIdentifiers.Pkcs9.Branch("9").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.13 */
	public static readonly DerObjectIdentifier Pkcs9AtSigningDescription = PkcsObjectIdentifiers.Pkcs9.Branch("13").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.14 */
	public static readonly DerObjectIdentifier Pkcs9AtExtensionRequest = PkcsObjectIdentifiers.Pkcs9.Branch("14").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.15 */
	public static readonly DerObjectIdentifier Pkcs9AtSmimeCapabilities = PkcsObjectIdentifiers.Pkcs9.Branch("15").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.16 */
	public static readonly DerObjectIdentifier IdSmime = PkcsObjectIdentifiers.Pkcs9.Branch("16").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.20 */
	public static readonly DerObjectIdentifier Pkcs9AtFriendlyName = PkcsObjectIdentifiers.Pkcs9.Branch("20").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.21 */
	public static readonly DerObjectIdentifier Pkcs9AtLocalKeyID = PkcsObjectIdentifiers.Pkcs9.Branch("21").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.22.1
	 * @deprecated use x509Certificate instead */
	public static readonly DerObjectIdentifier x509certType = PkcsObjectIdentifiers.Pkcs9.Branch("22.1");

	/* PKCS#9: 1.2.840.113549.1.9.22 */
	public static readonly DerObjectIdentifier CertTypes = PkcsObjectIdentifiers.Pkcs9.Branch("22");

	/* PKCS#9: 1.2.840.113549.1.9.22.1 */
	public static readonly DerObjectIdentifier X509Certificate = PkcsObjectIdentifiers.CertTypes.Branch("1").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.22.2 */
	public static readonly DerObjectIdentifier SdsiCertificate = PkcsObjectIdentifiers.CertTypes.Branch("2").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.23 */
	public static readonly DerObjectIdentifier CrlTypes = PkcsObjectIdentifiers.Pkcs9.Branch("23");

	/* PKCS#9: 1.2.840.113549.1.9.23.1 */
	public static readonly DerObjectIdentifier X509Crl = PkcsObjectIdentifiers.CrlTypes.Branch("1").Intern();

	/*
	 * RFC 6211 -  id-aa-cmsAlgorithmProtect OBJECT IDENTIFIER ::= {
	 *      iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
	 *      pkcs9(9) 52 }
	 * <p>
	 * This is the value in the RFC 6211 ASN.1 module, and the one most deployed implementations use. The IANA
	 * registry assigns 1.2.840.113549.1.9.16.2.52 instead, see {@link #id_aa_cmsAlgorithmProtect_iana}.
	 */
	public static readonly DerObjectIdentifier id_aa_cmsAlgorithmProtect = PkcsObjectIdentifiers.Pkcs9.Branch("52").Intern();

	//
	// SMIME capability sub oids.
	//
	/* PKCS#9: 1.2.840.113549.1.9.15.1 -- smime capability */
	public static readonly DerObjectIdentifier PreferSignedData = PkcsObjectIdentifiers.Pkcs9.Branch("15.1");

	/* PKCS#9: 1.2.840.113549.1.9.15.2 -- smime capability  */
	public static readonly DerObjectIdentifier CannotDecryptAny = PkcsObjectIdentifiers.Pkcs9.Branch("15.2");

	/* PKCS#9: 1.2.840.113549.1.9.15.3 -- smime capability  */
	public static readonly DerObjectIdentifier SmimeCapabilitiesVersions = PkcsObjectIdentifiers.Pkcs9.Branch("15.3");

	//
	// id-mod OBJECT IDENTIFIER ::= {iso(1) member-body(2) usa(840)
	// rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) mod(0)}
	//
	/* RFC 4010: SeedEncryptionAlgorithmInCMS; OID 1.2.840.113549.1.9.16.0.24 */
	public static readonly DerObjectIdentifier id_mod_cms_seed = new DerObjectIdentifier("1.2.840.113549.1.9.16.0.24");

	/* RFC 9708 MTS-HashSig-2013; OID 1.2.840.113549.1.9.16.0.64 */
	public static readonly DerObjectIdentifier id_mod_mts_hashsig_2013 = new DerObjectIdentifier("1.2.840.113549.1.9.16.0.64");

	/* RFC 8103 id-mod-CMS-AEADChaCha20Poly1305; OID 1.2.840.113549.1.9.16.0.66 */
	public static readonly DerObjectIdentifier id_mod_CMS_AEADChaCha20Poly1305 = new DerObjectIdentifier("1.2.840.113549.1.9.16.0.66");

	//
	// id-ct OBJECT IDENTIFIER ::= {iso(1) member-body(2) usa(840)
	// rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) ct(1)}
	//
	/* PKCS#9: 1.2.840.113549.1.9.16.1 -- smime ct */
	public static readonly DerObjectIdentifier IdCT = PkcsObjectIdentifiers.IdSmime.Branch("1");

	/* PKCS#9: 1.2.840.113549.1.9.16.1.2 -- smime ct authData */
	public static readonly DerObjectIdentifier IdCTAuthData = PkcsObjectIdentifiers.IdCT.Branch("2");

	/* PKCS#9: 1.2.840.113549.1.9.16.1.4 -- smime ct TSTInfo*/
	public static readonly DerObjectIdentifier IdCTTstInfo = PkcsObjectIdentifiers.IdCT.Branch("4");

	/* PKCS#9: 1.2.840.113549.1.9.16.1.9 -- smime ct compressedData */
	public static readonly DerObjectIdentifier IdCTCompressedData = PkcsObjectIdentifiers.IdCT.Branch("9");

	/* PKCS#9: 1.2.840.113549.1.9.16.1.23 -- smime ct authEnvelopedData */
	public static readonly DerObjectIdentifier IdCTAuthEnvelopedData = PkcsObjectIdentifiers.IdCT.Branch("23");

	/* PKCS#9: 1.2.840.113549.1.9.16.1.31 -- smime ct timestampedData*/
	public static readonly DerObjectIdentifier IdCTTimestampedData = PkcsObjectIdentifiers.IdCT.Branch("31");

	/* S/MIME: Algorithm Identifiers ; 1.2.840.113549.1.9.16.3 */
	public static readonly DerObjectIdentifier smime_alg = PkcsObjectIdentifiers.IdSmime.Branch("3");

	/* @deprecated use smime_alg instead */
	public static readonly DerObjectIdentifier IdAlg = PkcsObjectIdentifiers.IdSmime.Branch("3");

	/* PKCS#9: 1.2.840.113549.1.9.16.3.5 */
	public static readonly DerObjectIdentifier IdAlgEsdh = PkcsObjectIdentifiers.smime_alg.Branch("5");

	/* PKCS#9: 1.2.840.113549.1.9.16.3.6 */
	public static readonly DerObjectIdentifier IdAlgCms3DesWrap = PkcsObjectIdentifiers.smime_alg.Branch("6");

	/* PKCS#9: 1.2.840.113549.1.9.16.3.7 */
	public static readonly DerObjectIdentifier IdAlgCmsRC2Wrap = PkcsObjectIdentifiers.smime_alg.Branch("7");

	/* PKCS#9: 1.2.840.113549.1.9.16.3.8 */
	public static readonly DerObjectIdentifier IdAlgZlibCompress = PkcsObjectIdentifiers.smime_alg.Branch("8");

	/* PKCS#9: 1.2.840.113549.1.9.16.3.9 */
	public static readonly DerObjectIdentifier IdAlgPwriKek = PkcsObjectIdentifiers.smime_alg.Branch("9");

	/* PKCS#9: 1.2.840.113549.1.9.16.3.10 */
	public static readonly DerObjectIdentifier IdAlgSsdh = PkcsObjectIdentifiers.smime_alg.Branch("10");

	/*
	 * <pre>
	 * -- RSA-KEM Key Transport Algorithm  RFC 5990
	 *
	 * id-rsa-kem OID ::= {
	 *      iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
	 *      pkcs-9(9) smime(16) alg(3) 14
	 *   }
	 * </pre>
	 */
	public static readonly DerObjectIdentifier IdRsaKem = PkcsObjectIdentifiers.smime_alg.Branch("14");

	/*
	 * id-alg-hss-lms-hashsig OBJECT IDENTIFIER ::= { iso(1)
	 *     member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9)
	 *    smime(16) alg(3) 17 }
	 *    1.2.840.113549.1.9.16.3.17
	 */
	public static readonly DerObjectIdentifier IdAlgHssLmsHashsig = PkcsObjectIdentifiers.smime_alg.Branch("17");

	/*
	 * <pre>
	 * id-alg-AEADChaCha20Poly1305 OBJECT IDENTIFIER ::=
	 * { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
	 *    pkcs9(9) smime(16) alg(3) 18 }
	 *
	 * AEADChaCha20Poly1305Nonce ::= OCTET STRING (SIZE(12))
	 * </pre>
	 */
	public static readonly DerObjectIdentifier IdAlgAeadChaCha20Poly1305 = PkcsObjectIdentifiers.smime_alg.Branch("18");

	/*
	 * RFC 8418: dhSinglePass-stdDH-hkdf-sha256-scheme OBJECT IDENTIFIER ::= { smime-alg 19 }
	 * <p>
	 * 1.2.840.113549.1.9.16.3.19
	 */
	public static readonly DerObjectIdentifier dhSinglePass_stdDH_hkdf_sha256_scheme = PkcsObjectIdentifiers.smime_alg.Branch("19");

	/*
	 * RFC 8418: dhSinglePass-stdDH-hkdf-sha384-scheme OBJECT IDENTIFIER ::= { smime-alg 20 }
	 * <p>
	 * 1.2.840.113549.1.9.16.3.20
	 */
	public static readonly DerObjectIdentifier dhSinglePass_stdDH_hkdf_sha384_scheme = PkcsObjectIdentifiers.smime_alg.Branch("20");

	/*
	 * RFC 8418: dhSinglePass-stdDH-hkdf-sha512-scheme OBJECT IDENTIFIER ::= { smime-alg 21 }
	 * <p>
	 * 1.2.840.113549.1.9.16.3.21
	 */
	public static readonly DerObjectIdentifier dhSinglePass_stdDH_hkdf_sha512_scheme = PkcsObjectIdentifiers.smime_alg.Branch("21");

	/*
	 * <pre>
	 *    id-alg-hkdf-with-sha256 OBJECT IDENTIFIER ::= { iso(1) member-body(2)
	 *        us(840) rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) alg(3) 28 }
	 * </pre>
	 */
	public static readonly DerObjectIdentifier IdAlgHkdfWithSha256 = PkcsObjectIdentifiers.smime_alg.Branch("28");

	/*
	 * <pre>
	 *    id-alg-hkdf-with-sha384 OBJECT IDENTIFIER ::= { iso(1) member-body(2)
	 *        us(840) rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) alg(3) 29 }
	 * </pre>
	 */
	public static readonly DerObjectIdentifier IdAlgHkdfWithSha384 = PkcsObjectIdentifiers.smime_alg.Branch("29");

	/*
	 * <pre>
	 *    id-alg-hkdf-with-sha512 OBJECT IDENTIFIER ::= { iso(1) member-body(2)
	 *        us(840) rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) alg(3) 30 }
	 * </pre>
	 */
	public static readonly DerObjectIdentifier IdAlgHkdfWithSha512 = PkcsObjectIdentifiers.smime_alg.Branch("30");

	//
	// id-cti OBJECT IDENTIFIER ::= {iso(1) member-body(2) usa(840)
	// rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) cti(6)}
	//
	/* PKCS#9: 1.2.840.113549.1.9.16.6 -- smime cti */
	public static readonly DerObjectIdentifier IdCti = PkcsObjectIdentifiers.IdSmime.Branch("6");

	/* PKCS#9: 1.2.840.113549.1.9.16.6.1 -- smime cti proofOfOrigin */
	public static readonly DerObjectIdentifier IdCtiEtsProofOfOrigin = PkcsObjectIdentifiers.IdCti.Branch("1");

	/* PKCS#9: 1.2.840.113549.1.9.16.6.2 -- smime cti proofOfReceipt*/
	public static readonly DerObjectIdentifier IdCtiEtsProofOfReceipt = PkcsObjectIdentifiers.IdCti.Branch("2");

	/* PKCS#9: 1.2.840.113549.1.9.16.6.3 -- smime cti proofOfDelivery */
	public static readonly DerObjectIdentifier IdCtiEtsProofOfDelivery = PkcsObjectIdentifiers.IdCti.Branch("3");

	/* PKCS#9: 1.2.840.113549.1.9.16.6.4 -- smime cti proofOfSender */
	public static readonly DerObjectIdentifier IdCtiEtsProofOfSender = PkcsObjectIdentifiers.IdCti.Branch("4");

	/* PKCS#9: 1.2.840.113549.1.9.16.6.5 -- smime cti proofOfApproval */
	public static readonly DerObjectIdentifier IdCtiEtsProofOfApproval = PkcsObjectIdentifiers.IdCti.Branch("5");

	/* PKCS#9: 1.2.840.113549.1.9.16.6.6 -- smime cti proofOfCreation */
	public static readonly DerObjectIdentifier IdCtiEtsProofOfCreation = PkcsObjectIdentifiers.IdCti.Branch("6");

	//
	// id-aa OBJECT IDENTIFIER ::= {iso(1) member-body(2) usa(840)
	// rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) attributes(2)}
	//
	/* PKCS#9: 1.2.840.113549.1.9.16.2 - smime attributes */
	public static readonly DerObjectIdentifier IdAA = PkcsObjectIdentifiers.IdSmime.Branch("2");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.46 */
	public static readonly DerObjectIdentifier Pkcs9AtBinarySigningTime = PkcsObjectIdentifiers.IdAA.Branch("46").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.16.2.1 -- smime attribute receiptRequest */
	public static readonly DerObjectIdentifier IdAAReceiptRequest = PkcsObjectIdentifiers.IdAA.Branch("1");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.4 - See <a href="https://tools.ietf.org/html/rfc2634">RFC 2634</a> */
	public static readonly DerObjectIdentifier IdAAContentHint = PkcsObjectIdentifiers.IdAA.Branch("4");

	// See RFC 2634
	/* PKCS#9: 1.2.840.113549.1.9.16.2.5 */
	public static readonly DerObjectIdentifier IdAAMsgSigDigest = PkcsObjectIdentifiers.IdAA.Branch("5");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.10 */
	public static readonly DerObjectIdentifier IdAAContentReference = PkcsObjectIdentifiers.IdAA.Branch("10");

	/*
	 * id-aa-encrypKeyPref OBJECT IDENTIFIER ::= {id-aa 11}
	 *
	 */
	/* PKCS#9: 1.2.840.113549.1.9.16.2.11 */
	public static readonly DerObjectIdentifier IdAAEncrypKeyPref = PkcsObjectIdentifiers.IdAA.Branch("11");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.12 */
	public static readonly DerObjectIdentifier IdAASigningCertificate = PkcsObjectIdentifiers.IdAA.Branch("12");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.47 */
	public static readonly DerObjectIdentifier IdAASigningCertificateV2 = PkcsObjectIdentifiers.IdAA.Branch("47");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.7 - See <a href="https://tools.ietf.org/html/rfc2634">RFC 2634</a> */
	public static readonly DerObjectIdentifier IdAAContentIdentifier = PkcsObjectIdentifiers.IdAA.Branch("7");

	// See RFC 2634
	/*
	 * RFC 3126
	 */
	/* PKCS#9: 1.2.840.113549.1.9.16.2.14 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAASignatureTimeStampToken = PkcsObjectIdentifiers.IdAA.Branch("14");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.15 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAAEtsSigPolicyID = PkcsObjectIdentifiers.IdAA.Branch("15");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.16 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAAEtsCommitmentType = PkcsObjectIdentifiers.IdAA.Branch("16");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.17 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAAEtsSignerLocation = PkcsObjectIdentifiers.IdAA.Branch("17");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.18 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAAEtsSignerAttr = PkcsObjectIdentifiers.IdAA.Branch("18");

	/* PKCS#9: 1.2.840.113549.1.9.16.6.2.19 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAAEtsOtherSigCert = PkcsObjectIdentifiers.IdAA.Branch("19");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.20 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAAEtsContentTimestamp = PkcsObjectIdentifiers.IdAA.Branch("20");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.21 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAAEtsCertificateRefs = PkcsObjectIdentifiers.IdAA.Branch("21");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.22 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAAEtsRevocationRefs = PkcsObjectIdentifiers.IdAA.Branch("22");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.23 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAAEtsCertValues = PkcsObjectIdentifiers.IdAA.Branch("23");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.24 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAAEtsRevocationValues = PkcsObjectIdentifiers.IdAA.Branch("24");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.25 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAAEtsEscTimeStamp = PkcsObjectIdentifiers.IdAA.Branch("25");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.26 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAAEtsCertCrlTimestamp = PkcsObjectIdentifiers.IdAA.Branch("26");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.27 - <a href="https://tools.ietf.org/html/rfc3126">RFC 3126</a> */
	public static readonly DerObjectIdentifier IdAAEtsArchiveTimestamp = PkcsObjectIdentifiers.IdAA.Branch("27");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.37 - <a href="https://tools.ietf.org/html/rfc4108#section-2.2.5">RFC 4108</a> */
	public static readonly DerObjectIdentifier IdAADecryptKeyID = PkcsObjectIdentifiers.IdAA.Branch("37");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.38 - <a href="https://tools.ietf.org/html/rfc4108#section-2.2.6">RFC 4108</a> */
	public static readonly DerObjectIdentifier IdAAImplCryptoAlgs = PkcsObjectIdentifiers.IdAA.Branch("38");

	/*
	 * PKCS#9: 1.2.840.113549.1.9.16.2.52 - the IANA registry value for the RFC 6211 CMS algorithm protection
	 * attribute, which draft-ietf-lamps-rfc6211-update makes the RFC value. RFC 6211 itself gives
	 * 1.2.840.113549.1.9.52, see {@link #id_aa_cmsAlgorithmProtect}.
	 */
	public static readonly DerObjectIdentifier id_aa_cmsAlgorithmProtect_iana = PkcsObjectIdentifiers.IdAA.Branch("52").Intern();

	/* PKCS#9: 1.2.840.113549.1.9.16.2.54 <a href="https://tools.ietf.org/html/rfc7030">RFC7030</a>*/
	public static readonly DerObjectIdentifier IdAAAsymmDecryptKeyID = PkcsObjectIdentifiers.IdAA.Branch("54");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.43   <a href="https://tools.ietf.org/html/rfc7030">RFC7030</a>*/
	public static readonly DerObjectIdentifier IdAAImplCompressAlgs = PkcsObjectIdentifiers.IdAA.Branch("43");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.40   <a href="https://tools.ietf.org/html/rfc7030">RFC7030</a>*/
	public static readonly DerObjectIdentifier IdAACommunityIdentifiers = PkcsObjectIdentifiers.IdAA.Branch("40");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.56 - <a href="https://tools.ietf.org/html/rfc7894#section-3.1">RFC 7894 §3.1</a>: EST otpChallenge attribute, conveys a one-time password as part of a CSR. DirectoryString, length 1..255. */
	public static readonly DerObjectIdentifier id_aa_otpChallenge = PkcsObjectIdentifiers.IdAA.Branch("56");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.57 - <a href="https://tools.ietf.org/html/rfc7894#section-3.2">RFC 7894 §3.2</a>: EST revocationChallenge attribute, unambiguous replacement for the overloaded PKCS#9 challengePassword used for certificate revocation. DirectoryString, length 1..255. */
	public static readonly DerObjectIdentifier id_aa_revocationChallenge = PkcsObjectIdentifiers.IdAA.Branch("57");

	/* PKCS#9: 1.2.840.113549.1.9.16.2.58 - <a href="https://tools.ietf.org/html/rfc7894#section-3.3">RFC 7894 §3.3</a>: EST estIdentityLinking attribute, unambiguous replacement for the overloaded PKCS#9 challengePassword used for transport-identity linking per <a href="https://tools.ietf.org/html/rfc7030#section-3.5">RFC 7030 §3.5</a>. DirectoryString, length 1..255. */
	public static readonly DerObjectIdentifier id_aa_estIdentityLinking = PkcsObjectIdentifiers.IdAA.Branch("58");

	/*
	 * PKCS#9: 1.2.840.113549.1.9.16.2.60 - RFC 9763 sec. 4:
	 * {@code id-aa-relatedCertRequest} attribute identifying a previously issued certificate
	 * that should be bound to the CSR being processed (hybrid PQ migration). The attribute
	 * value is a {@code RequesterCertificate} SEQUENCE carrying the
	 * IssuerAndSerialNumber of the related certificate, a BinaryTime freshness
	 * stamp, one or more URIs from which the related certificate can be fetched,
	 * and a signature over the concatenation of the DER-encoded certID and
	 * requestTime computed with the related certificate's private key.
	 */
	public static readonly DerObjectIdentifier IdAARelatedCertRequest = PkcsObjectIdentifiers.IdAA.Branch("60");

	/* @deprecated use id_aa_ets_sigPolicyId instead */
	public static readonly DerObjectIdentifier id_aa_sigPolicyId = PkcsObjectIdentifiers.IdAAEtsSigPolicyID;

	/* @deprecated use id_aa_ets_commitmentType instead */
	public static readonly DerObjectIdentifier id_aa_commitmentType = PkcsObjectIdentifiers.IdAAEtsCommitmentType;

	/* @deprecated use id_aa_ets_signerLocation instead */
	public static readonly DerObjectIdentifier id_aa_signerLocation = PkcsObjectIdentifiers.IdAAEtsSignerLocation;

	/* @deprecated use id_aa_ets_otherSigCert instead */
	public static readonly DerObjectIdentifier id_aa_otherSigCert = PkcsObjectIdentifiers.IdAAEtsOtherSigCert;

	/*
	 * id-spq OBJECT IDENTIFIER ::= {iso(1) member-body(2) usa(840)
	 * rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) id-spq(5)}; <p>
	 * 1.2.840.113549.1.9.16.5
	 * @deprecated use id_spq_oid instead
	 */
	public const string IdSpq = "1.2.840.113549.1.9.16.5";

	public static readonly DerObjectIdentifier id_spq_oid = PkcsObjectIdentifiers.IdSmime.Branch("5");

	/* SMIME SPQ URI:     1.2.840.113549.1.9.16.5.1 */
	public static readonly DerObjectIdentifier IdSpqEtsUri = PkcsObjectIdentifiers.id_spq_oid.Branch("1");

	/* SMIME SPQ UNOTICE: 1.2.840.113549.1.9.16.5.2 */
	public static readonly DerObjectIdentifier IdSpqEtsUNotice = PkcsObjectIdentifiers.id_spq_oid.Branch("2");

	//
	// pkcs-12 OBJECT IDENTIFIER ::= {
	//       iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 12 }
	//
	/* PKCS#12: 1.2.840.113549.1.12 */
	public static readonly DerObjectIdentifier Pkcs12 = new DerObjectIdentifier("1.2.840.113549.1.12");

	/* PKCS#12: 1.2.840.113549.1.12.10.1 */
	public static readonly DerObjectIdentifier BagTypes = PkcsObjectIdentifiers.Pkcs12.Branch("10.1");

	/* PKCS#12: 1.2.840.113549.1.12.10.1.1 */
	public static readonly DerObjectIdentifier KeyBag = PkcsObjectIdentifiers.BagTypes.Branch("1");

	/* PKCS#12: 1.2.840.113549.1.12.10.1.2 */
	public static readonly DerObjectIdentifier Pkcs8ShroudedKeyBag = PkcsObjectIdentifiers.BagTypes.Branch("2");

	/* PKCS#12: 1.2.840.113549.1.12.10.1.3 */
	public static readonly DerObjectIdentifier CertBag = PkcsObjectIdentifiers.BagTypes.Branch("3");

	/* PKCS#12: 1.2.840.113549.1.12.10.1.4 */
	public static readonly DerObjectIdentifier CrlBag = PkcsObjectIdentifiers.BagTypes.Branch("4");

	/* PKCS#12: 1.2.840.113549.1.12.10.1.5 */
	public static readonly DerObjectIdentifier SecretBag = PkcsObjectIdentifiers.BagTypes.Branch("5");

	/* PKCS#12: 1.2.840.113549.1.12.10.1.6 */
	public static readonly DerObjectIdentifier SafeContentsBag = PkcsObjectIdentifiers.BagTypes.Branch("6");

	/* PKCS#12: 1.2.840.113549.1.12.1 */
	public static readonly DerObjectIdentifier Pkcs12PbeIds = PkcsObjectIdentifiers.Pkcs12.Branch("1");

	/* PKCS#12: 1.2.840.113549.1.12.1.1 */
	public static readonly DerObjectIdentifier PbeWithShaAnd128BitRC4 = PkcsObjectIdentifiers.Pkcs12PbeIds.Branch("1");

	/* PKCS#12: 1.2.840.113549.1.12.1.2 */
	public static readonly DerObjectIdentifier PbeWithShaAnd40BitRC4 = PkcsObjectIdentifiers.Pkcs12PbeIds.Branch("2");

	/* PKCS#12: 1.2.840.113549.1.12.1.3 */
	public static readonly DerObjectIdentifier PbeWithShaAnd3KeyTripleDesCbc = PkcsObjectIdentifiers.Pkcs12PbeIds.Branch("3");

	/* PKCS#12: 1.2.840.113549.1.12.1.4 */
	public static readonly DerObjectIdentifier PbeWithShaAnd2KeyTripleDesCbc = PkcsObjectIdentifiers.Pkcs12PbeIds.Branch("4");

	/* PKCS#12: 1.2.840.113549.1.12.1.5 */
	public static readonly DerObjectIdentifier PbeWithShaAnd128BitRC2Cbc = PkcsObjectIdentifiers.Pkcs12PbeIds.Branch("5");

	/* PKCS#12: 1.2.840.113549.1.12.1.6 */
	public static readonly DerObjectIdentifier pbeWithSHAAnd40BitRC2_CBC = PkcsObjectIdentifiers.Pkcs12PbeIds.Branch("6");

	/*
	 * PKCS#12: 1.2.840.113549.1.12.1.6
	 * @deprecated use pbeWithSHAAnd40BitRC2_CBC
	 */
	public static readonly DerObjectIdentifier PbewithShaAnd40BitRC2Cbc = PkcsObjectIdentifiers.Pkcs12PbeIds.Branch("6");
}

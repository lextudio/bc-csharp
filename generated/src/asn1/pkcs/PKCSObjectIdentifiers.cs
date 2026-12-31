namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>pkcs-1 OBJECT IDENTIFIER ::=</summary>
/// <remarks>{ iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 1 }</remarks>
public partial interface IPkcsObjectIdentifiers {
	/// <summary>PKCS#1: 1.2.840.113549.1.1</summary>
	public static readonly DerObjectIdentifier Pkcs1 = new DerObjectIdentifier("1.2.840.113549.1.1");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.1</summary>
	public static readonly DerObjectIdentifier RsaEncryption = IPkcsObjectIdentifiers.Pkcs1.Branch("1");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.2</summary>
	public static readonly DerObjectIdentifier MD2WithRsaEncryption = IPkcsObjectIdentifiers.Pkcs1.Branch("2");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.3</summary>
	public static readonly DerObjectIdentifier MD4WithRsaEncryption = IPkcsObjectIdentifiers.Pkcs1.Branch("3");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.4</summary>
	public static readonly DerObjectIdentifier MD5WithRsaEncryption = IPkcsObjectIdentifiers.Pkcs1.Branch("4");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.5</summary>
	public static readonly DerObjectIdentifier Sha1WithRsaEncryption = IPkcsObjectIdentifiers.Pkcs1.Branch("5");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.6</summary>
	public static readonly DerObjectIdentifier SrsaOaepEncryptionSet = IPkcsObjectIdentifiers.Pkcs1.Branch("6");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.7</summary>
	public static readonly DerObjectIdentifier IdRsaesOaep = IPkcsObjectIdentifiers.Pkcs1.Branch("7");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.8</summary>
	public static readonly DerObjectIdentifier IdMgf1 = IPkcsObjectIdentifiers.Pkcs1.Branch("8");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.9</summary>
	public static readonly DerObjectIdentifier IdPSpecified = IPkcsObjectIdentifiers.Pkcs1.Branch("9");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.10</summary>
	public static readonly DerObjectIdentifier IdRsassaPss = IPkcsObjectIdentifiers.Pkcs1.Branch("10");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.11</summary>
	public static readonly DerObjectIdentifier Sha256WithRsaEncryption = IPkcsObjectIdentifiers.Pkcs1.Branch("11");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.12</summary>
	public static readonly DerObjectIdentifier Sha384WithRsaEncryption = IPkcsObjectIdentifiers.Pkcs1.Branch("12");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.13</summary>
	public static readonly DerObjectIdentifier Sha512WithRsaEncryption = IPkcsObjectIdentifiers.Pkcs1.Branch("13");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.14</summary>
	public static readonly DerObjectIdentifier Sha224WithRsaEncryption = IPkcsObjectIdentifiers.Pkcs1.Branch("14");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.15</summary>
	public static readonly DerObjectIdentifier Sha512_224WithRSAEncryption = IPkcsObjectIdentifiers.Pkcs1.Branch("15");

	/// <summary>PKCS#1: 1.2.840.113549.1.1.16</summary>
	public static readonly DerObjectIdentifier Sha512_256WithRSAEncryption = IPkcsObjectIdentifiers.Pkcs1.Branch("16");

	//
	// pkcs-3 OBJECT IDENTIFIER ::= {
	//       iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 3 }
	//
	/// <summary>PKCS#3: 1.2.840.113549.1.3</summary>
	public static readonly DerObjectIdentifier Pkcs3 = new DerObjectIdentifier("1.2.840.113549.1.3");

	/// <summary>PKCS#3: 1.2.840.113549.1.3.1</summary>
	public static readonly DerObjectIdentifier DhKeyAgreement = IPkcsObjectIdentifiers.Pkcs3.Branch("1");

	//
	// pkcs-5 OBJECT IDENTIFIER ::= {
	//       iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 5 }
	//
	/// <summary>PKCS#5: 1.2.840.113549.1.5</summary>
	public static readonly DerObjectIdentifier Pkcs5 = new DerObjectIdentifier("1.2.840.113549.1.5");

	/// <summary>PKCS#5: 1.2.840.113549.1.5.1</summary>
	public static readonly DerObjectIdentifier PbeWithMD2AndDesCbc = IPkcsObjectIdentifiers.Pkcs5.Branch("1");

	/// <summary>PKCS#5: 1.2.840.113549.1.5.4</summary>
	public static readonly DerObjectIdentifier PbeWithMD2AndRC2Cbc = IPkcsObjectIdentifiers.Pkcs5.Branch("4");

	/// <summary>PKCS#5: 1.2.840.113549.1.5.3</summary>
	public static readonly DerObjectIdentifier PbeWithMD5AndDesCbc = IPkcsObjectIdentifiers.Pkcs5.Branch("3");

	/// <summary>PKCS#5: 1.2.840.113549.1.5.6</summary>
	public static readonly DerObjectIdentifier PbeWithMD5AndRC2Cbc = IPkcsObjectIdentifiers.Pkcs5.Branch("6");

	/// <summary>PKCS#5: 1.2.840.113549.1.5.10</summary>
	public static readonly DerObjectIdentifier PbeWithSha1AndDesCbc = IPkcsObjectIdentifiers.Pkcs5.Branch("10");

	/// <summary>PKCS#5: 1.2.840.113549.1.5.11</summary>
	public static readonly DerObjectIdentifier PbeWithSha1AndRC2Cbc = IPkcsObjectIdentifiers.Pkcs5.Branch("11");

	/// <summary>PKCS#5: 1.2.840.113549.1.5.12</summary>
	public static readonly DerObjectIdentifier IdPbkdf2 = IPkcsObjectIdentifiers.Pkcs5.Branch("12");

	/// <summary>PKCS#5: 1.2.840.113549.1.5.13</summary>
	public static readonly DerObjectIdentifier IdPbeS2 = IPkcsObjectIdentifiers.Pkcs5.Branch("13");

	/// <summary>PKCS#5: 1.2.840.113549.1.5.14</summary>
	public static readonly DerObjectIdentifier IdPbmac1 = IPkcsObjectIdentifiers.Pkcs5.Branch("14");

	//
	// encryptionAlgorithm OBJECT IDENTIFIER ::= {
	//       iso(1) member-body(2) us(840) rsadsi(113549) 3 }
	//
	/// <summary>1.2.840.113549.3</summary>
	public static readonly DerObjectIdentifier EncryptionAlgorithm = new DerObjectIdentifier("1.2.840.113549.3");

	/// <summary>1.2.840.113549.3.7</summary>
	public static readonly DerObjectIdentifier DesEde3Cbc = IPkcsObjectIdentifiers.EncryptionAlgorithm.Branch("7");

	/// <summary>1.2.840.113549.3.2</summary>
	public static readonly DerObjectIdentifier RC2Cbc = IPkcsObjectIdentifiers.EncryptionAlgorithm.Branch("2");

	/// <summary>1.2.840.113549.3.4</summary>
	public static readonly DerObjectIdentifier rc4 = IPkcsObjectIdentifiers.EncryptionAlgorithm.Branch("4");

	//
	// object identifiers for digests
	//
	/// <summary>1.2.840.113549.2</summary>
	public static readonly DerObjectIdentifier DigestAlgorithm = new DerObjectIdentifier("1.2.840.113549.2");

	//
	// md2 OBJECT IDENTIFIER ::=
	//      {iso(1) member-body(2) US(840) rsadsi(113549) digestAlgorithm(2) 2}
	//
	/// <summary>1.2.840.113549.2.2</summary>
	public static readonly DerObjectIdentifier Md2 = IPkcsObjectIdentifiers.DigestAlgorithm.Branch("2");

	//
	// md4 OBJECT IDENTIFIER ::=
	//      {iso(1) member-body(2) US(840) rsadsi(113549) digestAlgorithm(2) 4}
	//
	/// <summary>1.2.840.113549.2.4</summary>
	public static readonly DerObjectIdentifier Md4 = IPkcsObjectIdentifiers.DigestAlgorithm.Branch("4");

	//
	// md5 OBJECT IDENTIFIER ::=
	//      {iso(1) member-body(2) US(840) rsadsi(113549) digestAlgorithm(2) 5}
	//
	/// <summary>1.2.840.113549.2.5</summary>
	public static readonly DerObjectIdentifier Md5 = IPkcsObjectIdentifiers.DigestAlgorithm.Branch("5");

	/// <summary>1.2.840.113549.2.7</summary>
	public static readonly DerObjectIdentifier IdHmacWithSha1 = IPkcsObjectIdentifiers.DigestAlgorithm.Branch("7").Intern();

	/// <summary>1.2.840.113549.2.8</summary>
	public static readonly DerObjectIdentifier IdHmacWithSha224 = IPkcsObjectIdentifiers.DigestAlgorithm.Branch("8").Intern();

	/// <summary>1.2.840.113549.2.9</summary>
	public static readonly DerObjectIdentifier IdHmacWithSha256 = IPkcsObjectIdentifiers.DigestAlgorithm.Branch("9").Intern();

	/// <summary>1.2.840.113549.2.10</summary>
	public static readonly DerObjectIdentifier IdHmacWithSha384 = IPkcsObjectIdentifiers.DigestAlgorithm.Branch("10").Intern();

	/// <summary>1.2.840.113549.2.11</summary>
	public static readonly DerObjectIdentifier IdHmacWithSha512 = IPkcsObjectIdentifiers.DigestAlgorithm.Branch("11").Intern();

	/// <summary>1.2.840.113549.2.12</summary>
	public static readonly DerObjectIdentifier IdHmacWithSha512_224 = IPkcsObjectIdentifiers.DigestAlgorithm.Branch("12").Intern();

	/// <summary>1.2.840.113549.2.13</summary>
	public static readonly DerObjectIdentifier IdHmacWithSha512_256 = IPkcsObjectIdentifiers.DigestAlgorithm.Branch("13").Intern();

	//
	// pkcs-7 OBJECT IDENTIFIER ::= {
	//       iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 7 }
	//
	/// <summary>pkcs#7: 1.2.840.113549.1.7</summary>
	public static readonly DerObjectIdentifier Pkcs7 = (new DerObjectIdentifier("1.2.840.113549.1.7")).Intern();

	/// <summary>PKCS#7: 1.2.840.113549.1.7.1</summary>
	public static readonly DerObjectIdentifier Data = (new DerObjectIdentifier("1.2.840.113549.1.7.1")).Intern();

	/// <summary>PKCS#7: 1.2.840.113549.1.7.2</summary>
	public static readonly DerObjectIdentifier SignedData = (new DerObjectIdentifier("1.2.840.113549.1.7.2")).Intern();

	/// <summary>PKCS#7: 1.2.840.113549.1.7.3</summary>
	public static readonly DerObjectIdentifier EnvelopedData = (new DerObjectIdentifier("1.2.840.113549.1.7.3")).Intern();

	/// <summary>PKCS#7: 1.2.840.113549.1.7.4</summary>
	public static readonly DerObjectIdentifier SignedAndEnvelopedData = (new DerObjectIdentifier("1.2.840.113549.1.7.4")).Intern();

	/// <summary>PKCS#7: 1.2.840.113549.1.7.5</summary>
	public static readonly DerObjectIdentifier DigestedData = (new DerObjectIdentifier("1.2.840.113549.1.7.5")).Intern();

	/// <summary>PKCS#7: 1.2.840.113549.1.7.76</summary>
	public static readonly DerObjectIdentifier EncryptedData = (new DerObjectIdentifier("1.2.840.113549.1.7.6")).Intern();

	//
	// pkcs-9 OBJECT IDENTIFIER ::= {
	//       iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 9 }
	//
	/// <summary>PKCS#9: 1.2.840.113549.1.9</summary>
	public static readonly DerObjectIdentifier Pkcs9 = new DerObjectIdentifier("1.2.840.113549.1.9");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.1</summary>
	public static readonly DerObjectIdentifier Pkcs9AtEmailAddress = IPkcsObjectIdentifiers.Pkcs9.Branch("1").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.2</summary>
	public static readonly DerObjectIdentifier Pkcs9AtUnstructuredName = IPkcsObjectIdentifiers.Pkcs9.Branch("2").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.3</summary>
	public static readonly DerObjectIdentifier Pkcs9AtContentType = IPkcsObjectIdentifiers.Pkcs9.Branch("3").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.4</summary>
	public static readonly DerObjectIdentifier Pkcs9AtMessageDigest = IPkcsObjectIdentifiers.Pkcs9.Branch("4").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.5</summary>
	public static readonly DerObjectIdentifier Pkcs9AtSigningTime = IPkcsObjectIdentifiers.Pkcs9.Branch("5").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.6</summary>
	public static readonly DerObjectIdentifier Pkcs9AtCounterSignature = IPkcsObjectIdentifiers.Pkcs9.Branch("6").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.7</summary>
	public static readonly DerObjectIdentifier Pkcs9AtChallengePassword = IPkcsObjectIdentifiers.Pkcs9.Branch("7").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.8</summary>
	public static readonly DerObjectIdentifier Pkcs9AtUnstructuredAddress = IPkcsObjectIdentifiers.Pkcs9.Branch("8").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.9</summary>
	public static readonly DerObjectIdentifier Pkcs9AtExtendedCertificateAttributes = IPkcsObjectIdentifiers.Pkcs9.Branch("9").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.13</summary>
	public static readonly DerObjectIdentifier Pkcs9AtSigningDescription = IPkcsObjectIdentifiers.Pkcs9.Branch("13").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.14</summary>
	public static readonly DerObjectIdentifier Pkcs9AtExtensionRequest = IPkcsObjectIdentifiers.Pkcs9.Branch("14").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.15</summary>
	public static readonly DerObjectIdentifier Pkcs9AtSmimeCapabilities = IPkcsObjectIdentifiers.Pkcs9.Branch("15").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16</summary>
	public static readonly DerObjectIdentifier IdSmime = IPkcsObjectIdentifiers.Pkcs9.Branch("16").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.20</summary>
	public static readonly DerObjectIdentifier Pkcs9AtFriendlyName = IPkcsObjectIdentifiers.Pkcs9.Branch("20").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.21</summary>
	public static readonly DerObjectIdentifier Pkcs9AtLocalKeyID = IPkcsObjectIdentifiers.Pkcs9.Branch("21").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.22.1</summary>
	/// <remarks>Deprecated. use x509Certificate instead</remarks>
	public static readonly DerObjectIdentifier x509certType = IPkcsObjectIdentifiers.Pkcs9.Branch("22.1");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.22</summary>
	public static readonly DerObjectIdentifier CertTypes = IPkcsObjectIdentifiers.Pkcs9.Branch("22");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.22.1</summary>
	public static readonly DerObjectIdentifier X509Certificate = IPkcsObjectIdentifiers.CertTypes.Branch("1").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.22.2</summary>
	public static readonly DerObjectIdentifier SdsiCertificate = IPkcsObjectIdentifiers.CertTypes.Branch("2").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.23</summary>
	public static readonly DerObjectIdentifier CrlTypes = IPkcsObjectIdentifiers.Pkcs9.Branch("23");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.23.1</summary>
	public static readonly DerObjectIdentifier X509Crl = IPkcsObjectIdentifiers.CrlTypes.Branch("1").Intern();

	/// <summary>
	/// RFC 6211 -  id-aa-cmsAlgorithmProtect OBJECT IDENTIFIER ::= {
	///      iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
	///      pkcs9(9) 52 }
	/// </summary>
	/// <remarks>
	/// This is the value in the RFC 6211 ASN.1 module, and the one most deployed implementations use. The IANA
	/// registry assigns 1.2.840.113549.1.9.16.2.52 instead, see <see cref="IPkcsObjectIdentifiers.id_aa_cmsAlgorithmProtect_iana"/>.
	/// </remarks>
	public static readonly DerObjectIdentifier id_aa_cmsAlgorithmProtect = IPkcsObjectIdentifiers.Pkcs9.Branch("52").Intern();

	//
	// SMIME capability sub oids.
	//
	/// <summary>PKCS#9: 1.2.840.113549.1.9.15.1 -- smime capability</summary>
	public static readonly DerObjectIdentifier PreferSignedData = IPkcsObjectIdentifiers.Pkcs9.Branch("15.1");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.15.2 -- smime capability</summary>
	public static readonly DerObjectIdentifier CannotDecryptAny = IPkcsObjectIdentifiers.Pkcs9.Branch("15.2");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.15.3 -- smime capability</summary>
	public static readonly DerObjectIdentifier SmimeCapabilitiesVersions = IPkcsObjectIdentifiers.Pkcs9.Branch("15.3");

	//
	// id-mod OBJECT IDENTIFIER ::= {iso(1) member-body(2) usa(840)
	// rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) mod(0)}
	//
	/// <summary>RFC 4010: SeedEncryptionAlgorithmInCMS; OID 1.2.840.113549.1.9.16.0.24</summary>
	public static readonly DerObjectIdentifier id_mod_cms_seed = new DerObjectIdentifier("1.2.840.113549.1.9.16.0.24");

	/// <summary>RFC 9708 MTS-HashSig-2013; OID 1.2.840.113549.1.9.16.0.64</summary>
	public static readonly DerObjectIdentifier id_mod_mts_hashsig_2013 = new DerObjectIdentifier("1.2.840.113549.1.9.16.0.64");

	/// <summary>RFC 8103 id-mod-CMS-AEADChaCha20Poly1305; OID 1.2.840.113549.1.9.16.0.66</summary>
	public static readonly DerObjectIdentifier id_mod_CMS_AEADChaCha20Poly1305 = new DerObjectIdentifier("1.2.840.113549.1.9.16.0.66");

	//
	// id-ct OBJECT IDENTIFIER ::= {iso(1) member-body(2) usa(840)
	// rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) ct(1)}
	//
	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.1 -- smime ct</summary>
	public static readonly DerObjectIdentifier IdCT = IPkcsObjectIdentifiers.IdSmime.Branch("1");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.1.2 -- smime ct authData</summary>
	public static readonly DerObjectIdentifier IdCTAuthData = IPkcsObjectIdentifiers.IdCT.Branch("2");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.1.4 -- smime ct TSTInfo</summary>
	public static readonly DerObjectIdentifier IdCTTstInfo = IPkcsObjectIdentifiers.IdCT.Branch("4");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.1.9 -- smime ct compressedData</summary>
	public static readonly DerObjectIdentifier IdCTCompressedData = IPkcsObjectIdentifiers.IdCT.Branch("9");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.1.23 -- smime ct authEnvelopedData</summary>
	public static readonly DerObjectIdentifier IdCTAuthEnvelopedData = IPkcsObjectIdentifiers.IdCT.Branch("23");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.1.31 -- smime ct timestampedData</summary>
	public static readonly DerObjectIdentifier IdCTTimestampedData = IPkcsObjectIdentifiers.IdCT.Branch("31");

	/// <summary>S/MIME: Algorithm Identifiers ; 1.2.840.113549.1.9.16.3</summary>
	public static readonly DerObjectIdentifier smime_alg = IPkcsObjectIdentifiers.IdSmime.Branch("3");

	/// <remarks>Deprecated. use smime_alg instead</remarks>
	public static readonly DerObjectIdentifier IdAlg = IPkcsObjectIdentifiers.IdSmime.Branch("3");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.3.5</summary>
	public static readonly DerObjectIdentifier IdAlgEsdh = IPkcsObjectIdentifiers.smime_alg.Branch("5");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.3.6</summary>
	public static readonly DerObjectIdentifier IdAlgCms3DesWrap = IPkcsObjectIdentifiers.smime_alg.Branch("6");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.3.7</summary>
	public static readonly DerObjectIdentifier IdAlgCmsRC2Wrap = IPkcsObjectIdentifiers.smime_alg.Branch("7");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.3.8</summary>
	public static readonly DerObjectIdentifier IdAlgZlibCompress = IPkcsObjectIdentifiers.smime_alg.Branch("8");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.3.9</summary>
	public static readonly DerObjectIdentifier IdAlgPwriKek = IPkcsObjectIdentifiers.smime_alg.Branch("9");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.3.10</summary>
	public static readonly DerObjectIdentifier IdAlgSsdh = IPkcsObjectIdentifiers.smime_alg.Branch("10");

	/// <summary>
	/// <code>
	/// -- RSA-KEM Key Transport Algorithm  RFC 5990
	///
	/// id-rsa-kem OID ::= {
	///      iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
	///      pkcs-9(9) smime(16) alg(3) 14
	///   }
	/// </code>
	/// </summary>
	public static readonly DerObjectIdentifier IdRsaKem = IPkcsObjectIdentifiers.smime_alg.Branch("14");

	/// <summary>
	/// id-alg-hss-lms-hashsig OBJECT IDENTIFIER ::= { iso(1)
	///     member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9)
	///    smime(16) alg(3) 17 }
	///    1.2.840.113549.1.9.16.3.17
	/// </summary>
	public static readonly DerObjectIdentifier IdAlgHssLmsHashsig = IPkcsObjectIdentifiers.smime_alg.Branch("17");

	/// <summary>
	/// <code>
	/// id-alg-AEADChaCha20Poly1305 OBJECT IDENTIFIER ::=
	/// { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
	///    pkcs9(9) smime(16) alg(3) 18 }
	///
	/// AEADChaCha20Poly1305Nonce ::= OCTET STRING (SIZE(12))
	/// </code>
	/// </summary>
	public static readonly DerObjectIdentifier IdAlgAeadChaCha20Poly1305 = IPkcsObjectIdentifiers.smime_alg.Branch("18");

	/// <summary>RFC 8418: dhSinglePass-stdDH-hkdf-sha256-scheme OBJECT IDENTIFIER ::= { smime-alg 19 }</summary>
	/// <remarks>1.2.840.113549.1.9.16.3.19</remarks>
	public static readonly DerObjectIdentifier dhSinglePass_stdDH_hkdf_sha256_scheme = IPkcsObjectIdentifiers.smime_alg.Branch("19");

	/// <summary>RFC 8418: dhSinglePass-stdDH-hkdf-sha384-scheme OBJECT IDENTIFIER ::= { smime-alg 20 }</summary>
	/// <remarks>1.2.840.113549.1.9.16.3.20</remarks>
	public static readonly DerObjectIdentifier dhSinglePass_stdDH_hkdf_sha384_scheme = IPkcsObjectIdentifiers.smime_alg.Branch("20");

	/// <summary>RFC 8418: dhSinglePass-stdDH-hkdf-sha512-scheme OBJECT IDENTIFIER ::= { smime-alg 21 }</summary>
	/// <remarks>1.2.840.113549.1.9.16.3.21</remarks>
	public static readonly DerObjectIdentifier dhSinglePass_stdDH_hkdf_sha512_scheme = IPkcsObjectIdentifiers.smime_alg.Branch("21");

	/// <summary>
	/// <code>
	///    id-alg-hkdf-with-sha256 OBJECT IDENTIFIER ::= { iso(1) member-body(2)
	///        us(840) rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) alg(3) 28 }
	/// </code>
	/// </summary>
	public static readonly DerObjectIdentifier IdAlgHkdfWithSha256 = IPkcsObjectIdentifiers.smime_alg.Branch("28");

	/// <summary>
	/// <code>
	///    id-alg-hkdf-with-sha384 OBJECT IDENTIFIER ::= { iso(1) member-body(2)
	///        us(840) rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) alg(3) 29 }
	/// </code>
	/// </summary>
	public static readonly DerObjectIdentifier IdAlgHkdfWithSha384 = IPkcsObjectIdentifiers.smime_alg.Branch("29");

	/// <summary>
	/// <code>
	///    id-alg-hkdf-with-sha512 OBJECT IDENTIFIER ::= { iso(1) member-body(2)
	///        us(840) rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) alg(3) 30 }
	/// </code>
	/// </summary>
	public static readonly DerObjectIdentifier IdAlgHkdfWithSha512 = IPkcsObjectIdentifiers.smime_alg.Branch("30");

	//
	// id-cti OBJECT IDENTIFIER ::= {iso(1) member-body(2) usa(840)
	// rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) cti(6)}
	//
	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.6 -- smime cti</summary>
	public static readonly DerObjectIdentifier IdCti = IPkcsObjectIdentifiers.IdSmime.Branch("6");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.6.1 -- smime cti proofOfOrigin</summary>
	public static readonly DerObjectIdentifier IdCtiEtsProofOfOrigin = IPkcsObjectIdentifiers.IdCti.Branch("1");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.6.2 -- smime cti proofOfReceipt</summary>
	public static readonly DerObjectIdentifier IdCtiEtsProofOfReceipt = IPkcsObjectIdentifiers.IdCti.Branch("2");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.6.3 -- smime cti proofOfDelivery</summary>
	public static readonly DerObjectIdentifier IdCtiEtsProofOfDelivery = IPkcsObjectIdentifiers.IdCti.Branch("3");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.6.4 -- smime cti proofOfSender</summary>
	public static readonly DerObjectIdentifier IdCtiEtsProofOfSender = IPkcsObjectIdentifiers.IdCti.Branch("4");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.6.5 -- smime cti proofOfApproval</summary>
	public static readonly DerObjectIdentifier IdCtiEtsProofOfApproval = IPkcsObjectIdentifiers.IdCti.Branch("5");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.6.6 -- smime cti proofOfCreation</summary>
	public static readonly DerObjectIdentifier IdCtiEtsProofOfCreation = IPkcsObjectIdentifiers.IdCti.Branch("6");

	//
	// id-aa OBJECT IDENTIFIER ::= {iso(1) member-body(2) usa(840)
	// rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) attributes(2)}
	//
	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.2 - smime attributes</summary>
	public static readonly DerObjectIdentifier IdAA = IPkcsObjectIdentifiers.IdSmime.Branch("2");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.2.46</summary>
	public static readonly DerObjectIdentifier Pkcs9AtBinarySigningTime = IPkcsObjectIdentifiers.IdAA.Branch("46").Intern();

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.2.1 -- smime attribute receiptRequest</summary>
	public static readonly DerObjectIdentifier IdAAReceiptRequest = IPkcsObjectIdentifiers.IdAA.Branch("1");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.4 - See <see href="https://tools.ietf.org/html/rfc2634">RFC 2634</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAContentHint = IPkcsObjectIdentifiers.IdAA.Branch("4");

	// See RFC 2634
	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.2.5</summary>
	public static readonly DerObjectIdentifier IdAAMsgSigDigest = IPkcsObjectIdentifiers.IdAA.Branch("5");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.2.10</summary>
	public static readonly DerObjectIdentifier IdAAContentReference = IPkcsObjectIdentifiers.IdAA.Branch("10");

	/*
	 * id-aa-encrypKeyPref OBJECT IDENTIFIER ::= {id-aa 11}
	 *
	 */
	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.2.11</summary>
	public static readonly DerObjectIdentifier IdAAEncrypKeyPref = IPkcsObjectIdentifiers.IdAA.Branch("11");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.2.12</summary>
	public static readonly DerObjectIdentifier IdAASigningCertificate = IPkcsObjectIdentifiers.IdAA.Branch("12");

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.2.47</summary>
	public static readonly DerObjectIdentifier IdAASigningCertificateV2 = IPkcsObjectIdentifiers.IdAA.Branch("47");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.7 - See <see href="https://tools.ietf.org/html/rfc2634">RFC 2634</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAContentIdentifier = IPkcsObjectIdentifiers.IdAA.Branch("7");

	// See RFC 2634
	/*
	 * RFC 3126
	 */
	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.14 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAASignatureTimeStampToken = IPkcsObjectIdentifiers.IdAA.Branch("14");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.15 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAEtsSigPolicyID = IPkcsObjectIdentifiers.IdAA.Branch("15");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.16 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAEtsCommitmentType = IPkcsObjectIdentifiers.IdAA.Branch("16");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.17 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAEtsSignerLocation = IPkcsObjectIdentifiers.IdAA.Branch("17");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.18 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAEtsSignerAttr = IPkcsObjectIdentifiers.IdAA.Branch("18");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.6.2.19 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAEtsOtherSigCert = IPkcsObjectIdentifiers.IdAA.Branch("19");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.20 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAEtsContentTimestamp = IPkcsObjectIdentifiers.IdAA.Branch("20");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.21 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAEtsCertificateRefs = IPkcsObjectIdentifiers.IdAA.Branch("21");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.22 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAEtsRevocationRefs = IPkcsObjectIdentifiers.IdAA.Branch("22");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.23 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAEtsCertValues = IPkcsObjectIdentifiers.IdAA.Branch("23");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.24 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAEtsRevocationValues = IPkcsObjectIdentifiers.IdAA.Branch("24");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.25 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAEtsEscTimeStamp = IPkcsObjectIdentifiers.IdAA.Branch("25");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.26 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAEtsCertCrlTimestamp = IPkcsObjectIdentifiers.IdAA.Branch("26");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.27 - <see href="https://tools.ietf.org/html/rfc3126">RFC 3126</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAEtsArchiveTimestamp = IPkcsObjectIdentifiers.IdAA.Branch("27");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.37 - <see href="https://tools.ietf.org/html/rfc4108#section-2.2.5">RFC 4108</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAADecryptKeyID = IPkcsObjectIdentifiers.IdAA.Branch("37");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.38 - <see href="https://tools.ietf.org/html/rfc4108#section-2.2.6">RFC 4108</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAImplCryptoAlgs = IPkcsObjectIdentifiers.IdAA.Branch("38");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.52 - the IANA registry value for the RFC 6211 CMS algorithm protection
	/// attribute, which draft-ietf-lamps-rfc6211-update makes the RFC value. RFC 6211 itself gives
	/// 1.2.840.113549.1.9.52, see <see cref="IPkcsObjectIdentifiers.id_aa_cmsAlgorithmProtect"/>.
	/// </summary>
	public static readonly DerObjectIdentifier id_aa_cmsAlgorithmProtect_iana = IPkcsObjectIdentifiers.IdAA.Branch("52").Intern();

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.54 <see href="https://tools.ietf.org/html/rfc7030">RFC7030</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAAsymmDecryptKeyID = IPkcsObjectIdentifiers.IdAA.Branch("54");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.43   <see href="https://tools.ietf.org/html/rfc7030">RFC7030</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAAImplCompressAlgs = IPkcsObjectIdentifiers.IdAA.Branch("43");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.40   <see href="https://tools.ietf.org/html/rfc7030">RFC7030</see>
	/// </summary>
	public static readonly DerObjectIdentifier IdAACommunityIdentifiers = IPkcsObjectIdentifiers.IdAA.Branch("40");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.56 - <see href="https://tools.ietf.org/html/rfc7894#section-3.1">RFC 7894 §3.1</see>: EST otpChallenge attribute, conveys a one-time password as part of a CSR. DirectoryString, length 1..255.
	/// </summary>
	public static readonly DerObjectIdentifier id_aa_otpChallenge = IPkcsObjectIdentifiers.IdAA.Branch("56");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.57 - <see href="https://tools.ietf.org/html/rfc7894#section-3.2">RFC 7894 §3.2</see>: EST revocationChallenge attribute, unambiguous replacement for the overloaded PKCS#9 challengePassword used for certificate revocation. DirectoryString, length 1..255.
	/// </summary>
	public static readonly DerObjectIdentifier id_aa_revocationChallenge = IPkcsObjectIdentifiers.IdAA.Branch("57");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.58 - <see href="https://tools.ietf.org/html/rfc7894#section-3.3">RFC 7894 §3.3</see>: EST estIdentityLinking attribute, unambiguous replacement for the overloaded PKCS#9 challengePassword used for transport-identity linking per <see href="https://tools.ietf.org/html/rfc7030#section-3.5">RFC 7030 §3.5</see>. DirectoryString, length 1..255.
	/// </summary>
	public static readonly DerObjectIdentifier id_aa_estIdentityLinking = IPkcsObjectIdentifiers.IdAA.Branch("58");

	/// <summary>
	/// PKCS#9: 1.2.840.113549.1.9.16.2.60 - RFC 9763 sec. 4:
	/// <c>id-aa-relatedCertRequest</c> attribute identifying a previously issued certificate
	/// that should be bound to the CSR being processed (hybrid PQ migration). The attribute
	/// value is a <c>RequesterCertificate</c> SEQUENCE carrying the
	/// IssuerAndSerialNumber of the related certificate, a BinaryTime freshness
	/// stamp, one or more URIs from which the related certificate can be fetched,
	/// and a signature over the concatenation of the DER-encoded certID and
	/// requestTime computed with the related certificate's private key.
	/// </summary>
	public static readonly DerObjectIdentifier IdAARelatedCertRequest = IPkcsObjectIdentifiers.IdAA.Branch("60");

	/// <remarks>Deprecated. use id_aa_ets_sigPolicyId instead</remarks>
	public static readonly DerObjectIdentifier id_aa_sigPolicyId = IPkcsObjectIdentifiers.IdAAEtsSigPolicyID;

	/// <remarks>Deprecated. use id_aa_ets_commitmentType instead</remarks>
	public static readonly DerObjectIdentifier id_aa_commitmentType = IPkcsObjectIdentifiers.IdAAEtsCommitmentType;

	/// <remarks>Deprecated. use id_aa_ets_signerLocation instead</remarks>
	public static readonly DerObjectIdentifier id_aa_signerLocation = IPkcsObjectIdentifiers.IdAAEtsSignerLocation;

	/// <remarks>Deprecated. use id_aa_ets_otherSigCert instead</remarks>
	public static readonly DerObjectIdentifier id_aa_otherSigCert = IPkcsObjectIdentifiers.IdAAEtsOtherSigCert;

	/// <summary>
	/// id-spq OBJECT IDENTIFIER ::= {iso(1) member-body(2) usa(840)
	/// rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) id-spq(5)};
	/// </summary>
	/// <remarks>
	/// <para>
	/// 1.2.840.113549.1.9.16.5</para><para>Deprecated. use id_spq_oid instead</para>
	/// </remarks>
	public const string IdSpq = "1.2.840.113549.1.9.16.5";

	public static readonly DerObjectIdentifier id_spq_oid = IPkcsObjectIdentifiers.IdSmime.Branch("5");

	/// <summary>SMIME SPQ URI:     1.2.840.113549.1.9.16.5.1</summary>
	public static readonly DerObjectIdentifier IdSpqEtsUri = IPkcsObjectIdentifiers.id_spq_oid.Branch("1");

	/// <summary>SMIME SPQ UNOTICE: 1.2.840.113549.1.9.16.5.2</summary>
	public static readonly DerObjectIdentifier IdSpqEtsUNotice = IPkcsObjectIdentifiers.id_spq_oid.Branch("2");

	//
	// pkcs-12 OBJECT IDENTIFIER ::= {
	//       iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 12 }
	//
	/// <summary>PKCS#12: 1.2.840.113549.1.12</summary>
	public static readonly DerObjectIdentifier Pkcs12 = new DerObjectIdentifier("1.2.840.113549.1.12");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.10.1</summary>
	public static readonly DerObjectIdentifier BagTypes = IPkcsObjectIdentifiers.Pkcs12.Branch("10.1");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.10.1.1</summary>
	public static readonly DerObjectIdentifier KeyBag = IPkcsObjectIdentifiers.BagTypes.Branch("1");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.10.1.2</summary>
	public static readonly DerObjectIdentifier Pkcs8ShroudedKeyBag = IPkcsObjectIdentifiers.BagTypes.Branch("2");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.10.1.3</summary>
	public static readonly DerObjectIdentifier CertBag = IPkcsObjectIdentifiers.BagTypes.Branch("3");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.10.1.4</summary>
	public static readonly DerObjectIdentifier CrlBag = IPkcsObjectIdentifiers.BagTypes.Branch("4");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.10.1.5</summary>
	public static readonly DerObjectIdentifier SecretBag = IPkcsObjectIdentifiers.BagTypes.Branch("5");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.10.1.6</summary>
	public static readonly DerObjectIdentifier SafeContentsBag = IPkcsObjectIdentifiers.BagTypes.Branch("6");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.1</summary>
	public static readonly DerObjectIdentifier Pkcs12PbeIds = IPkcsObjectIdentifiers.Pkcs12.Branch("1");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.1.1</summary>
	public static readonly DerObjectIdentifier PbeWithShaAnd128BitRC4 = IPkcsObjectIdentifiers.Pkcs12PbeIds.Branch("1");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.1.2</summary>
	public static readonly DerObjectIdentifier PbeWithShaAnd40BitRC4 = IPkcsObjectIdentifiers.Pkcs12PbeIds.Branch("2");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.1.3</summary>
	public static readonly DerObjectIdentifier PbeWithShaAnd3KeyTripleDesCbc = IPkcsObjectIdentifiers.Pkcs12PbeIds.Branch("3");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.1.4</summary>
	public static readonly DerObjectIdentifier PbeWithShaAnd2KeyTripleDesCbc = IPkcsObjectIdentifiers.Pkcs12PbeIds.Branch("4");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.1.5</summary>
	public static readonly DerObjectIdentifier PbeWithShaAnd128BitRC2Cbc = IPkcsObjectIdentifiers.Pkcs12PbeIds.Branch("5");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.1.6</summary>
	public static readonly DerObjectIdentifier pbeWithSHAAnd40BitRC2_CBC = IPkcsObjectIdentifiers.Pkcs12PbeIds.Branch("6");

	/// <summary>PKCS#12: 1.2.840.113549.1.12.1.6</summary>
	/// <remarks>Deprecated. use pbeWithSHAAnd40BitRC2_CBC</remarks>
	public static readonly DerObjectIdentifier PbewithShaAnd40BitRC2Cbc = IPkcsObjectIdentifiers.Pkcs12PbeIds.Branch("6");
}

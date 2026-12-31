namespace Org.BouncyCastle.Internal.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;

public partial interface ICmsObjectIdentifiers {
	/// <summary>PKCS#7: 1.2.840.113549.1.7.1</summary>
	public static readonly DerObjectIdentifier data = IPkcsObjectIdentifiers.Data;

	/// <summary>PKCS#7: 1.2.840.113549.1.7.2</summary>
	public static readonly DerObjectIdentifier signedData = IPkcsObjectIdentifiers.SignedData;

	/// <summary>PKCS#7: 1.2.840.113549.1.7.3</summary>
	public static readonly DerObjectIdentifier envelopedData = IPkcsObjectIdentifiers.EnvelopedData;

	/// <summary>PKCS#7: 1.2.840.113549.1.7.4</summary>
	public static readonly DerObjectIdentifier signedAndEnvelopedData = IPkcsObjectIdentifiers.SignedAndEnvelopedData;

	/// <summary>PKCS#7: 1.2.840.113549.1.7.5</summary>
	public static readonly DerObjectIdentifier digestedData = IPkcsObjectIdentifiers.DigestedData;

	/// <summary>PKCS#7: 1.2.840.113549.1.7.6</summary>
	public static readonly DerObjectIdentifier encryptedData = IPkcsObjectIdentifiers.EncryptedData;

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.1.2 -- smime ct authData</summary>
	public static readonly DerObjectIdentifier authenticatedData = IPkcsObjectIdentifiers.IdCTAuthData;

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.1.9 -- smime ct compressedData</summary>
	public static readonly DerObjectIdentifier compressedData = IPkcsObjectIdentifiers.IdCTCompressedData;

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.1.23 -- smime ct authEnvelopedData</summary>
	public static readonly DerObjectIdentifier authEnvelopedData = IPkcsObjectIdentifiers.IdCTAuthEnvelopedData;

	/// <summary>PKCS#9: 1.2.840.113549.1.9.16.1.31 -- smime ct timestampedData</summary>
	public static readonly DerObjectIdentifier timestampedData = IPkcsObjectIdentifiers.IdCTTimestampedData;

	public static readonly DerObjectIdentifier zlibCompress = IPkcsObjectIdentifiers.IdAlgZlibCompress;

	/// <summary>The other Revocation Info arc</summary>
	/// <remarks>
	/// <code>
	/// id-ri OBJECT IDENTIFIER ::= { iso(1) identified-organization(3)
	///        dod(6) internet(1) security(5) mechanisms(5) pkix(7) ri(16) }
	/// </code>
	/// </remarks>
	public static readonly DerObjectIdentifier id_ri = IX509ObjectIdentifiers.IdPkix.Branch("16");

	/// <summary>1.3.6.1.5.5.7.16.2</summary>
	public static readonly DerObjectIdentifier id_ri_ocsp_response = ICmsObjectIdentifiers.id_ri.Branch("2");

	/// <summary>1.3.6.1.5.5.7.16.4</summary>
	public static readonly DerObjectIdentifier id_ri_scvp = ICmsObjectIdentifiers.id_ri.Branch("4");

	/// <summary>1.3.6.1.5.5.7.6</summary>
	public static readonly DerObjectIdentifier id_alg = IX509ObjectIdentifiers.pkix_algorithms;

	public static readonly DerObjectIdentifier id_RSASSA_PSS_SHAKE128 = IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE128;

	public static readonly DerObjectIdentifier id_RSASSA_PSS_SHAKE256 = IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE256;

	public static readonly DerObjectIdentifier id_ecdsa_with_shake128 = IX509ObjectIdentifiers.id_ecdsa_with_shake128;

	public static readonly DerObjectIdentifier id_ecdsa_with_shake256 = IX509ObjectIdentifiers.id_ecdsa_with_shake256;

	/// <summary>OtherRecipientInfo types</summary>
	public static readonly DerObjectIdentifier id_ori = IPkcsObjectIdentifiers.IdSmime.Branch("13");

	public static readonly DerObjectIdentifier id_ori_kem = ICmsObjectIdentifiers.id_ori.Branch("3");

	/// <summary>
	/// id-alg-cek-hkdf-sha256 OBJECT IDENTIFIER ::= { iso(1) member-body(2)
	///        us(840) rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) alg(3) 31 }
	/// </summary>
	public static readonly DerObjectIdentifier id_alg_cek_hkdf_sha256 = IPkcsObjectIdentifiers.smime_alg.Branch("31");
}

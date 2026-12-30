namespace Org.BouncyCastle.Internal.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;
using X509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.X509ObjectIdentifiers;

public partial interface ICmsObjectIdentifiers {
	/* PKCS#7: 1.2.840.113549.1.7.1 */
	public static readonly DerObjectIdentifier data = PkcsObjectIdentifiers.Data;

	/* PKCS#7: 1.2.840.113549.1.7.2 */
	public static readonly DerObjectIdentifier signedData = PkcsObjectIdentifiers.SignedData;

	/* PKCS#7: 1.2.840.113549.1.7.3 */
	public static readonly DerObjectIdentifier envelopedData = PkcsObjectIdentifiers.EnvelopedData;

	/* PKCS#7: 1.2.840.113549.1.7.4 */
	public static readonly DerObjectIdentifier signedAndEnvelopedData = PkcsObjectIdentifiers.SignedAndEnvelopedData;

	/* PKCS#7: 1.2.840.113549.1.7.5 */
	public static readonly DerObjectIdentifier digestedData = PkcsObjectIdentifiers.DigestedData;

	/* PKCS#7: 1.2.840.113549.1.7.6 */
	public static readonly DerObjectIdentifier encryptedData = PkcsObjectIdentifiers.EncryptedData;

	/* PKCS#9: 1.2.840.113549.1.9.16.1.2 -- smime ct authData */
	public static readonly DerObjectIdentifier authenticatedData = PkcsObjectIdentifiers.IdCTAuthData;

	/* PKCS#9: 1.2.840.113549.1.9.16.1.9 -- smime ct compressedData */
	public static readonly DerObjectIdentifier compressedData = PkcsObjectIdentifiers.IdCTCompressedData;

	/* PKCS#9: 1.2.840.113549.1.9.16.1.23 -- smime ct authEnvelopedData */
	public static readonly DerObjectIdentifier authEnvelopedData = PkcsObjectIdentifiers.IdCTAuthEnvelopedData;

	/* PKCS#9: 1.2.840.113549.1.9.16.1.31 -- smime ct timestampedData*/
	public static readonly DerObjectIdentifier timestampedData = PkcsObjectIdentifiers.IdCTTimestampedData;

	public static readonly DerObjectIdentifier zlibCompress = PkcsObjectIdentifiers.IdAlgZlibCompress;

	/*
	 * The other Revocation Info arc
	 * <p>
	 * <pre>
	 * id-ri OBJECT IDENTIFIER ::= { iso(1) identified-organization(3)
	 *        dod(6) internet(1) security(5) mechanisms(5) pkix(7) ri(16) }
	 * </pre>
	 */
	public static readonly DerObjectIdentifier id_ri = X509ObjectIdentifiers.IdPkix.Branch("16");

	/* 1.3.6.1.5.5.7.16.2 */
	public static readonly DerObjectIdentifier id_ri_ocsp_response = ICmsObjectIdentifiers.id_ri.Branch("2");

	/* 1.3.6.1.5.5.7.16.4 */
	public static readonly DerObjectIdentifier id_ri_scvp = ICmsObjectIdentifiers.id_ri.Branch("4");

	/* 1.3.6.1.5.5.7.6 */
	public static readonly DerObjectIdentifier id_alg = X509ObjectIdentifiers.pkix_algorithms;

	public static readonly DerObjectIdentifier id_RSASSA_PSS_SHAKE128 = X509ObjectIdentifiers.id_RSASSA_PSS_SHAKE128;

	public static readonly DerObjectIdentifier id_RSASSA_PSS_SHAKE256 = X509ObjectIdentifiers.id_RSASSA_PSS_SHAKE256;

	public static readonly DerObjectIdentifier id_ecdsa_with_shake128 = X509ObjectIdentifiers.id_ecdsa_with_shake128;

	public static readonly DerObjectIdentifier id_ecdsa_with_shake256 = X509ObjectIdentifiers.id_ecdsa_with_shake256;

	/*
	 * OtherRecipientInfo types
	 */
	public static readonly DerObjectIdentifier id_ori = PkcsObjectIdentifiers.IdSmime.Branch("13");

	public static readonly DerObjectIdentifier id_ori_kem = ICmsObjectIdentifiers.id_ori.Branch("3");

	/*
	 *    id-alg-cek-hkdf-sha256 OBJECT IDENTIFIER ::= { iso(1) member-body(2)
	 *        us(840) rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) alg(3) 31 }
	 */
	public static readonly DerObjectIdentifier id_alg_cek_hkdf_sha256 = PkcsObjectIdentifiers.smime_alg.Branch("31");
}

namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * OIDs for <a href="https://tools.ietf.org/html/rfc3029">RFC 3029</a>
 * Data Validation and Certification Server Protocols
 */
public partial interface IDvcsObjectIdentifiers {
	/* Base OID id-pkix: 1.3.6.1.5.5.7 */
	public static readonly DerObjectIdentifier id_pkix = new DerObjectIdentifier("1.3.6.1.5.5.7");

	/* Base OID id-smime: 1.2.840.113549.1.9.16 */
	public static readonly DerObjectIdentifier id_smime = new DerObjectIdentifier("1.2.840.113549.1.9.16");

	/* Authority Information Access for DVCS; id-ad-dcvs;  OID: 1.3.6.1.5.5.7.48.4 */
	public static readonly DerObjectIdentifier id_ad_dvcs = IDvcsObjectIdentifiers.id_pkix.Branch("48.4");

	/* Key Purpose for DVCS; id-kp-dvcs; OID: 1.3.6.1.5.5.7.3.10 */
	public static readonly DerObjectIdentifier id_kp_dvcs = IDvcsObjectIdentifiers.id_pkix.Branch("3.10");

	/* SMIME eContentType id-ct-DVCSRequestData;   OID: 1.2.840.113549.1.9.16.1.7 */
	public static readonly DerObjectIdentifier id_ct_DVCSRequestData = IDvcsObjectIdentifiers.id_smime.Branch("1.7");

	/* SMIME eContentType id-ct-DVCSResponseData;  OID: 1.2.840.113549.1.9.16.1.8 */
	public static readonly DerObjectIdentifier id_ct_DVCSResponseData = IDvcsObjectIdentifiers.id_smime.Branch("1.8");

	/* SMIME DataValidation certificate attribute id-aa-dvcs-dvc;  OID: 1.2.840.113549.1.9.16.2,29 */
	public static readonly DerObjectIdentifier id_aa_dvcs_dvc = IDvcsObjectIdentifiers.id_smime.Branch("2.29");
}

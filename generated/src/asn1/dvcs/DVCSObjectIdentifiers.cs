namespace Org.BouncyCastle.Asn1.Dvcs;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>
/// OIDs for <see href="https://tools.ietf.org/html/rfc3029">RFC 3029</see>
/// Data Validation and Certification Server Protocols
/// </summary>
public partial interface IDvcsObjectIdentifiers {
	/// <summary>Base OID id-pkix: 1.3.6.1.5.5.7</summary>
	public static readonly DerObjectIdentifier id_pkix = new DerObjectIdentifier("1.3.6.1.5.5.7");

	/// <summary>Base OID id-smime: 1.2.840.113549.1.9.16</summary>
	public static readonly DerObjectIdentifier id_smime = new DerObjectIdentifier("1.2.840.113549.1.9.16");

	/// <summary>Authority Information Access for DVCS; id-ad-dcvs;  OID: 1.3.6.1.5.5.7.48.4</summary>
	public static readonly DerObjectIdentifier id_ad_dvcs = IDvcsObjectIdentifiers.id_pkix.Branch("48.4");

	/// <summary>Key Purpose for DVCS; id-kp-dvcs; OID: 1.3.6.1.5.5.7.3.10</summary>
	public static readonly DerObjectIdentifier id_kp_dvcs = IDvcsObjectIdentifiers.id_pkix.Branch("3.10");

	/// <summary>SMIME eContentType id-ct-DVCSRequestData;   OID: 1.2.840.113549.1.9.16.1.7</summary>
	public static readonly DerObjectIdentifier id_ct_DVCSRequestData = IDvcsObjectIdentifiers.id_smime.Branch("1.7");

	/// <summary>SMIME eContentType id-ct-DVCSResponseData;  OID: 1.2.840.113549.1.9.16.1.8</summary>
	public static readonly DerObjectIdentifier id_ct_DVCSResponseData = IDvcsObjectIdentifiers.id_smime.Branch("1.8");

	/// <summary>SMIME DataValidation certificate attribute id-aa-dvcs-dvc;  OID: 1.2.840.113549.1.9.16.2,29</summary>
	public static readonly DerObjectIdentifier id_aa_dvcs_dvc = IDvcsObjectIdentifiers.id_smime.Branch("2.29");
}

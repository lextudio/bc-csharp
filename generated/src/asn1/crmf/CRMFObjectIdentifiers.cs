namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using MiscObjectIdentifiers = Org.BouncyCastle.Asn1.Misc.MiscObjectIdentifiers;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;
using X509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.X509ObjectIdentifiers;

public partial interface CrmfObjectIdentifiers {
	public static readonly DerObjectIdentifier passwordBasedMac = MiscObjectIdentifiers.Entrust.Branch("66.13");

	/* 1.3.6.1.5.5.7 */
	public static readonly DerObjectIdentifier id_pkix = X509ObjectIdentifiers.IdPkix;

	// arc for Internet X.509 PKI protocols and their components
	/* 1.3.6.1.5.5.7.5 */
	public static readonly DerObjectIdentifier id_pkip = CrmfObjectIdentifiers.id_pkix.Branch("5");

	/* 1.3.6.1.5.5.7.1 */
	public static readonly DerObjectIdentifier id_regCtrl = CrmfObjectIdentifiers.id_pkip.Branch("1");

	/* 1.3.6.1.5.5.7.1.1 */
	public static readonly DerObjectIdentifier id_regCtrl_regToken = CrmfObjectIdentifiers.id_regCtrl.Branch("1");

	/* 1.3.6.1.5.5.7.1.2 */
	public static readonly DerObjectIdentifier id_regCtrl_authenticator = CrmfObjectIdentifiers.id_regCtrl.Branch("2");

	/* 1.3.6.1.5.5.7.1.3 */
	public static readonly DerObjectIdentifier id_regCtrl_pkiPublicationInfo = CrmfObjectIdentifiers.id_regCtrl.Branch("3");

	/* 1.3.6.1.5.5.7.1.4 */
	public static readonly DerObjectIdentifier id_regCtrl_pkiArchiveOptions = CrmfObjectIdentifiers.id_regCtrl.Branch("4");

	/* 1.3.6.1.5.5.7.1.5 */
	public static readonly DerObjectIdentifier id_regCtrl_oldCertID = CrmfObjectIdentifiers.id_regCtrl.Branch("5");

	/* 1.3.6.1.5.5.7.1.6 */
	public static readonly DerObjectIdentifier id_regCtrl_protocolEncrKey = CrmfObjectIdentifiers.id_regCtrl.Branch("6");

	/* 1.3.6.1.5.5.7.2 */
	public static readonly DerObjectIdentifier id_regInfo = CrmfObjectIdentifiers.id_pkip.Branch("2");

	/* 1.3.6.1.5.5.7.2.1 */
	public static readonly DerObjectIdentifier id_regInfo_utf8Pairs = CrmfObjectIdentifiers.id_regInfo.Branch("1");

	/* 1.3.6.1.5.5.7.2.2 */
	public static readonly DerObjectIdentifier id_regInfo_certReq = CrmfObjectIdentifiers.id_regInfo.Branch("2");

	/* 1.2.840.113549.1.9.16.1,21 */
	public static readonly DerObjectIdentifier id_ct_encKeyWithID = PkcsObjectIdentifiers.IdCT.Branch("21");

	/* 1.3.6.1.5.5.7.6 */
	public static readonly DerObjectIdentifier id_alg = X509ObjectIdentifiers.pkix_algorithms;

	public static readonly DerObjectIdentifier id_dh_sig_hmac_sha1 = CrmfObjectIdentifiers.id_alg.Branch("3");

	public static readonly DerObjectIdentifier id_alg_dh_pop = CrmfObjectIdentifiers.id_alg.Branch("4");
}

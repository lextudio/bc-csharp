namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using MiscObjectIdentifiers = Org.BouncyCastle.Asn1.Misc.MiscObjectIdentifiers;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;

public partial interface ICrmfObjectIdentifiers {
	public static readonly DerObjectIdentifier passwordBasedMac = MiscObjectIdentifiers.Entrust.Branch("66.13");

	/// <summary>1.3.6.1.5.5.7</summary>
	public static readonly DerObjectIdentifier id_pkix = IX509ObjectIdentifiers.IdPkix;

	// arc for Internet X.509 PKI protocols and their components
	/// <summary>1.3.6.1.5.5.7.5</summary>
	public static readonly DerObjectIdentifier id_pkip = ICrmfObjectIdentifiers.id_pkix.Branch("5");

	/// <summary>1.3.6.1.5.5.7.1</summary>
	public static readonly DerObjectIdentifier id_regCtrl = ICrmfObjectIdentifiers.id_pkip.Branch("1");

	/// <summary>1.3.6.1.5.5.7.1.1</summary>
	public static readonly DerObjectIdentifier id_regCtrl_regToken = ICrmfObjectIdentifiers.id_regCtrl.Branch("1");

	/// <summary>1.3.6.1.5.5.7.1.2</summary>
	public static readonly DerObjectIdentifier id_regCtrl_authenticator = ICrmfObjectIdentifiers.id_regCtrl.Branch("2");

	/// <summary>1.3.6.1.5.5.7.1.3</summary>
	public static readonly DerObjectIdentifier id_regCtrl_pkiPublicationInfo = ICrmfObjectIdentifiers.id_regCtrl.Branch("3");

	/// <summary>1.3.6.1.5.5.7.1.4</summary>
	public static readonly DerObjectIdentifier id_regCtrl_pkiArchiveOptions = ICrmfObjectIdentifiers.id_regCtrl.Branch("4");

	/// <summary>1.3.6.1.5.5.7.1.5</summary>
	public static readonly DerObjectIdentifier id_regCtrl_oldCertID = ICrmfObjectIdentifiers.id_regCtrl.Branch("5");

	/// <summary>1.3.6.1.5.5.7.1.6</summary>
	public static readonly DerObjectIdentifier id_regCtrl_protocolEncrKey = ICrmfObjectIdentifiers.id_regCtrl.Branch("6");

	/// <summary>1.3.6.1.5.5.7.2</summary>
	public static readonly DerObjectIdentifier id_regInfo = ICrmfObjectIdentifiers.id_pkip.Branch("2");

	/// <summary>1.3.6.1.5.5.7.2.1</summary>
	public static readonly DerObjectIdentifier id_regInfo_utf8Pairs = ICrmfObjectIdentifiers.id_regInfo.Branch("1");

	/// <summary>1.3.6.1.5.5.7.2.2</summary>
	public static readonly DerObjectIdentifier id_regInfo_certReq = ICrmfObjectIdentifiers.id_regInfo.Branch("2");

	/// <summary>1.2.840.113549.1.9.16.1,21</summary>
	public static readonly DerObjectIdentifier id_ct_encKeyWithID = IPkcsObjectIdentifiers.IdCT.Branch("21");

	/// <summary>1.3.6.1.5.5.7.6</summary>
	public static readonly DerObjectIdentifier id_alg = IX509ObjectIdentifiers.pkix_algorithms;

	public static readonly DerObjectIdentifier id_dh_sig_hmac_sha1 = ICrmfObjectIdentifiers.id_alg.Branch("3");

	public static readonly DerObjectIdentifier id_alg_dh_pop = ICrmfObjectIdentifiers.id_alg.Branch("4");
}

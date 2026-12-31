namespace Org.BouncyCastle.Asn1.X509.Qualified;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

public partial interface IEtsiQCObjectIdentifiers {
	public static readonly DerObjectIdentifier IdEtsiQcsQcCompliance = new DerObjectIdentifier("0.4.0.1862.1.1");

	public static readonly DerObjectIdentifier id_etsi_qcs_LimiteValue = new DerObjectIdentifier("0.4.0.1862.1.2");

	public static readonly DerObjectIdentifier IdEtsiQcsRetentionPeriod = new DerObjectIdentifier("0.4.0.1862.1.3");

	public static readonly DerObjectIdentifier IdEtsiQcsQcSscd = new DerObjectIdentifier("0.4.0.1862.1.4");

	public static readonly DerObjectIdentifier id_etsi_qcs_QcPds = new DerObjectIdentifier("0.4.0.1862.1.5");

	public static readonly DerObjectIdentifier id_etsi_qcs_QcType = new DerObjectIdentifier("0.4.0.1862.1.6");

	public static readonly DerObjectIdentifier id_etsi_qct_esign = IEtsiQCObjectIdentifiers.id_etsi_qcs_QcType.Branch("1");

	public static readonly DerObjectIdentifier id_etsi_qct_eseal = IEtsiQCObjectIdentifiers.id_etsi_qcs_QcType.Branch("2");

	public static readonly DerObjectIdentifier id_etsi_qct_web = IEtsiQCObjectIdentifiers.id_etsi_qcs_QcType.Branch("3");

	public static readonly DerObjectIdentifier IdEtsiQcsQcCClegislation = new DerObjectIdentifier("0.4.0.1862.1.7");
}

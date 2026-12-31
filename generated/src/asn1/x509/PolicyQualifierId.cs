namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>
/// PolicyQualifierId, used in the CertificatePolicies
/// X509V3 extension.
/// </summary>
/// <remarks>
/// <code>
///    id-qt          OBJECT IDENTIFIER ::=  { id-pkix 2 }
///    id-qt-cps      OBJECT IDENTIFIER ::=  { id-qt 1 }
///    id-qt-unotice  OBJECT IDENTIFIER ::=  { id-qt 2 }
///  PolicyQualifierId ::=
///       OBJECT IDENTIFIER (id-qt-cps | id-qt-unotice)
/// </code>
/// </remarks>
public partial class PolicyQualifierID : DerObjectIdentifier {
	private const string id_qt = "1.3.6.1.5.5.7.2";

	private PolicyQualifierID(string id) : base(id) {
	}

	public static readonly PolicyQualifierID IdQtCps = new PolicyQualifierID(id_qt + ".1");

	public static readonly PolicyQualifierID IdQtUnotice = new PolicyQualifierID(id_qt + ".2");
}

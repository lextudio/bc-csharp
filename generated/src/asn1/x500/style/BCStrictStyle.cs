namespace Org.BouncyCastle.Asn1.X500.Style;

using Org.BouncyCastle.Sharpen;
using IX500NameStyle = Org.BouncyCastle.Asn1.X500.IX500NameStyle;
using Rdn = Org.BouncyCastle.Asn1.X500.Rdn;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>
/// Variation of BCStyle that insists on strict ordering for equality
/// and hashCode comparisons
/// </summary>
public partial class BCStrictStyle : BCStyle {
	public static readonly IX500NameStyle Instance = new BCStrictStyle();

	public override bool AreEqual(X500Name name1, X500Name name2) {
		if (name1.Size() != name2.Size()) {
			return false;
		}
		Rdn[] rdns1 = name1.RDNs;
		Rdn[] rdns2 = name2.RDNs;
		for (int i = 0; i != rdns1.Length; i++) {
			if (!RdnAreEqual(rdns1[i], rdns2[i])) {
				return false;
			}
		}
		return true;
	}
}

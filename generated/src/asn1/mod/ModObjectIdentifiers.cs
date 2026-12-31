namespace Org.BouncyCastle.Asn1.Mod;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

public partial interface IModObjectIdentifiers {
	//TODO: add more from RFC 6268, RFC 5911
	//   id_mod OBJECT IDENTIFIER  ::= { iso(1) identified_organization(3)
	//       dod(6) internet(1) security(5) mechanisms(5) pkix(7) mod(0) }
	public static readonly DerObjectIdentifier id_mod = new DerObjectIdentifier("1.3.6.1.5.5.7.0");

	/// <summary>
	/// PUBLIC-KEY, SIGNATURE-ALGORITHM, SMIME-CAPS
	///      FROM AlgorithmInformation-2009  -- RFC 5911 [CMSASN1]
	///      { iso(1) identified-organization(3) dod(6) internet(1)
	///      security(5) mechanisms(5) pkix(7) id-mod(0)
	///      id-mod-algorithmInformation-02(58) } ;
	///      1.3.6.1.5.5.7.0.58
	/// </summary>
	public static readonly DerObjectIdentifier id_mod_algorithmInformation_02 = IModObjectIdentifiers.id_mod.Branch("58");
}

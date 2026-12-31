namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

public partial interface IX509AttributeIdentifiers {
	/// <remarks>Deprecated. use id_at_role</remarks>
	public static readonly DerObjectIdentifier RoleSyntax = new DerObjectIdentifier("2.5.4.72");

	public static readonly DerObjectIdentifier id_pe_ac_auditIdentity = IX509ObjectIdentifiers.IdPE.Branch("4");

	public static readonly DerObjectIdentifier id_pe_aaControls = IX509ObjectIdentifiers.IdPE.Branch("6");

	public static readonly DerObjectIdentifier id_pe_ac_proxying = IX509ObjectIdentifiers.IdPE.Branch("10");

	public static readonly DerObjectIdentifier id_ce_targetInformation = IX509ObjectIdentifiers.id_ce.Branch("55");

	public static readonly DerObjectIdentifier id_aca = IX509ObjectIdentifiers.IdPkix.Branch("10");

	public static readonly DerObjectIdentifier id_aca_authenticationInfo = IX509AttributeIdentifiers.id_aca.Branch("1");

	public static readonly DerObjectIdentifier id_aca_accessIdentity = IX509AttributeIdentifiers.id_aca.Branch("2");

	public static readonly DerObjectIdentifier id_aca_chargingIdentity = IX509AttributeIdentifiers.id_aca.Branch("3");

	public static readonly DerObjectIdentifier id_aca_group = IX509AttributeIdentifiers.id_aca.Branch("4");

	// { id-aca 5 } is reserved
	public static readonly DerObjectIdentifier id_aca_encAttrs = IX509AttributeIdentifiers.id_aca.Branch("6");

	public static readonly DerObjectIdentifier id_at_role = new DerObjectIdentifier("2.5.4.72");

	public static readonly DerObjectIdentifier id_at_clearance = new DerObjectIdentifier("2.5.1.5.55");

	/// <remarks>Deprecated. use statementOfPossession</remarks>
	public static readonly DerObjectIdentifier id_at_privateKeyStatement = new DerObjectIdentifier("1.3.6.1.4.1.22112.2.1");

	public static readonly DerObjectIdentifier id_at_statementOfPossession = new DerObjectIdentifier("1.3.6.1.4.1.22112.2.1");
}

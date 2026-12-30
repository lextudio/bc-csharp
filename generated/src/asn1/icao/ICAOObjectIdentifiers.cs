namespace Org.BouncyCastle.Asn1.Icao;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 *
 * { ISOITU(2) intorgs(23) icao(136) }
 */
public partial interface IcaoObjectIdentifiers {
	//
	// base id
	//
	/*  2.23.136  */
	public static readonly DerObjectIdentifier IdIcao = new DerObjectIdentifier("2.23.136");

	/*  2.23.136.1  */
	public static readonly DerObjectIdentifier IdIcaoMrtd = IcaoObjectIdentifiers.IdIcao.Branch("1");

	/*  2.23.136.1.1  */
	public static readonly DerObjectIdentifier IdIcaoMrtdSecurity = IcaoObjectIdentifiers.IdIcaoMrtd.Branch("1");

	/* LDS security object, see ICAO Doc 9303-Volume 2-Section IV-A3.2<p>
	 *  2.23.136.1.1.1  */
	public static readonly DerObjectIdentifier IdIcaoLdsSecurityObject = IcaoObjectIdentifiers.IdIcaoMrtdSecurity.Branch("1");

	/* CSCA master list, see TR CSCA Countersigning and Master List issuance<p>
	 * 2.23.136.1.1.2
	 */
	public static readonly DerObjectIdentifier IdIcaoCscaMasterList = IcaoObjectIdentifiers.IdIcaoMrtdSecurity.Branch("2");

	/* 2.23.136.1.1.3 */
	public static readonly DerObjectIdentifier IdIcaoCscaMasterListSigningKey = IcaoObjectIdentifiers.IdIcaoMrtdSecurity.Branch("3");

	/* document type list, see draft TR LDS and PKI Maintenance, par. 3.2.1 <p>
	 * 2.23.136.1.1.4
	 */
	public static readonly DerObjectIdentifier IdIcaoDocumentTypeList = IcaoObjectIdentifiers.IdIcaoMrtdSecurity.Branch("4");

	/* Active Authentication protocol, see draft TR LDS and PKI Maintenance, par. 5.2.2<p>
	 * 2.23.136.1.1.5
	 */
	public static readonly DerObjectIdentifier IdIcaoAAProtocolObject = IcaoObjectIdentifiers.IdIcaoMrtdSecurity.Branch("5");

	/* CSCA name change and key reoll-over, see draft TR LDS and PKI Maintenance, par. 3.2.1<p>
	 * 2.23.136.1.1.6
	 */
	public static readonly DerObjectIdentifier IdIcaoExtensions = IcaoObjectIdentifiers.IdIcaoMrtdSecurity.Branch("6");

	/* 2.23.136.1.1.6.1 */
	public static readonly DerObjectIdentifier IdIcaoExtensionsNamechangekeyrollover = IcaoObjectIdentifiers.IdIcaoExtensions.Branch("1");
}

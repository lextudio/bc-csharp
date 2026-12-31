namespace Org.BouncyCastle.Asn1.Icao;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>{ ISOITU(2) intorgs(23) icao(136) }</summary>
public partial interface IIcaoObjectIdentifiers {
	//
	// base id
	//
	/// <summary>2.23.136</summary>
	public static readonly DerObjectIdentifier IdIcao = new DerObjectIdentifier("2.23.136");

	/// <summary>2.23.136.1</summary>
	public static readonly DerObjectIdentifier IdIcaoMrtd = IIcaoObjectIdentifiers.IdIcao.Branch("1");

	/// <summary>2.23.136.1.1</summary>
	public static readonly DerObjectIdentifier IdIcaoMrtdSecurity = IIcaoObjectIdentifiers.IdIcaoMrtd.Branch("1");

	/// <summary>LDS security object, see ICAO Doc 9303-Volume 2-Section IV-A3.2</summary>
	/// <remarks>2.23.136.1.1.1</remarks>
	public static readonly DerObjectIdentifier IdIcaoLdsSecurityObject = IIcaoObjectIdentifiers.IdIcaoMrtdSecurity.Branch("1");

	/// <summary>CSCA master list, see TR CSCA Countersigning and Master List issuance</summary>
	/// <remarks>2.23.136.1.1.2</remarks>
	public static readonly DerObjectIdentifier IdIcaoCscaMasterList = IIcaoObjectIdentifiers.IdIcaoMrtdSecurity.Branch("2");

	/// <summary>2.23.136.1.1.3</summary>
	public static readonly DerObjectIdentifier IdIcaoCscaMasterListSigningKey = IIcaoObjectIdentifiers.IdIcaoMrtdSecurity.Branch("3");

	/// <summary>document type list, see draft TR LDS and PKI Maintenance, par. 3.2.1</summary>
	/// <remarks>2.23.136.1.1.4</remarks>
	public static readonly DerObjectIdentifier IdIcaoDocumentTypeList = IIcaoObjectIdentifiers.IdIcaoMrtdSecurity.Branch("4");

	/// <summary>Active Authentication protocol, see draft TR LDS and PKI Maintenance, par. 5.2.2</summary>
	/// <remarks>2.23.136.1.1.5</remarks>
	public static readonly DerObjectIdentifier IdIcaoAAProtocolObject = IIcaoObjectIdentifiers.IdIcaoMrtdSecurity.Branch("5");

	/// <summary>CSCA name change and key reoll-over, see draft TR LDS and PKI Maintenance, par. 3.2.1</summary>
	/// <remarks>2.23.136.1.1.6</remarks>
	public static readonly DerObjectIdentifier IdIcaoExtensions = IIcaoObjectIdentifiers.IdIcaoMrtdSecurity.Branch("6");

	/// <summary>2.23.136.1.1.6.1</summary>
	public static readonly DerObjectIdentifier IdIcaoExtensionsNamechangekeyrollover = IIcaoObjectIdentifiers.IdIcaoExtensions.Branch("1");
}

namespace Org.BouncyCastle.Asn1.CryptoPro;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>
/// <code>
/// GOST Algorithms OBJECT IDENTIFIERS :
///    { iso(1) member-body(2) ru(643) rans(2) cryptopro(2)}
/// </code>
/// </summary>
public partial interface ICryptoProObjectIdentifiers {
	/// <summary>Base OID: 1.2.643.2.2</summary>
	public static readonly DerObjectIdentifier GostID = new DerObjectIdentifier("1.2.643.2.2");

	/// <summary>Gost R3411 OID: 1.2.643.2.2.9</summary>
	public static readonly DerObjectIdentifier GostR3411 = ICryptoProObjectIdentifiers.GostID.Branch("9");

	/// <summary>Gost R3411 HMAC OID: 1.2.643.2.2.10</summary>
	public static readonly DerObjectIdentifier GostR3411Hmac = ICryptoProObjectIdentifiers.GostID.Branch("10");

	public static readonly DerObjectIdentifier id_Gost28147_89_None_KeyWrap = ICryptoProObjectIdentifiers.GostID.Branch("13.0");

	public static readonly DerObjectIdentifier id_Gost28147_89_CryptoPro_KeyWrap = ICryptoProObjectIdentifiers.GostID.Branch("13.1");

	/// <summary>Gost R28147 OID: 1.2.643.2.2.21</summary>
	public static readonly DerObjectIdentifier GostR28147Gcfb = ICryptoProObjectIdentifiers.GostID.Branch("21");

	/// <summary>Gost R28147-89-CryotoPro-A-ParamSet OID: 1.2.643.2.2.31.0</summary>
	public static readonly DerObjectIdentifier ID_Gost28147_89_CryptoPro_TestParamSet = ICryptoProObjectIdentifiers.GostID.Branch("31.0");

	/// <summary>Gost R28147-89-CryotoPro-A-ParamSet OID: 1.2.643.2.2.31.1</summary>
	public static readonly DerObjectIdentifier ID_Gost28147_89_CryptoPro_A_ParamSet = ICryptoProObjectIdentifiers.GostID.Branch("31.1");

	/// <summary>Gost R28147-89-CryotoPro-B-ParamSet OID: 1.2.643.2.2.31.2</summary>
	public static readonly DerObjectIdentifier ID_Gost28147_89_CryptoPro_B_ParamSet = ICryptoProObjectIdentifiers.GostID.Branch("31.2");

	/// <summary>Gost R28147-89-CryotoPro-C-ParamSet OID: 1.2.643.2.2.31.3</summary>
	public static readonly DerObjectIdentifier ID_Gost28147_89_CryptoPro_C_ParamSet = ICryptoProObjectIdentifiers.GostID.Branch("31.3");

	/// <summary>Gost R28147-89-CryotoPro-D-ParamSet OID: 1.2.643.2.2.31.4</summary>
	public static readonly DerObjectIdentifier ID_Gost28147_89_CryptoPro_D_ParamSet = ICryptoProObjectIdentifiers.GostID.Branch("31.4");

	/// <summary>Gost R3410-94 OID: 1.2.643.2.2.20</summary>
	public static readonly DerObjectIdentifier GostR3410x94 = ICryptoProObjectIdentifiers.GostID.Branch("20");

	/// <summary>Gost R3410-2001 OID: 1.2.643.2.2.19</summary>
	public static readonly DerObjectIdentifier GostR3410x2001 = ICryptoProObjectIdentifiers.GostID.Branch("19");

	/// <summary>Gost R3411-94-with-R3410-94 OID: 1.2.643.2.2.4</summary>
	public static readonly DerObjectIdentifier GostR3411x94WithGostR3410x94 = ICryptoProObjectIdentifiers.GostID.Branch("4");

	/// <summary>Gost R3411-94-with-R3410-2001 OID: 1.2.643.2.2.3</summary>
	public static readonly DerObjectIdentifier GostR3411x94WithGostR3410x2001 = ICryptoProObjectIdentifiers.GostID.Branch("3");

	/// <summary>{ iso(1) member-body(2) ru(643) rans(2) cryptopro(2) hashes(30) }</summary>
	/// <remarks>Gost R3411-94-TestParamSet OID: 1.2.643.2.2.30.0 (RFC 4357, Section 8.1)</remarks>
	public static readonly DerObjectIdentifier GostR3411x94TestParamSet = ICryptoProObjectIdentifiers.GostID.Branch("30.0");

	/// <summary>{ iso(1) member-body(2) ru(643) rans(2) cryptopro(2) hashes(30) }</summary>
	/// <remarks>Gost R3411-94-CryptoProParamSet OID: 1.2.643.2.2.30.1</remarks>
	public static readonly DerObjectIdentifier GostR3411x94CryptoProParamSet = ICryptoProObjectIdentifiers.GostID.Branch("30.1");

	/// <summary>{ iso(1) member-body(2) ru(643) rans(2) cryptopro(2) signs(32) }</summary>
	/// <remarks>Gost R3410-94-CryptoPro-A OID: 1.2.643.2.2.32.2</remarks>
	public static readonly DerObjectIdentifier GostR3410x94CryptoProA = ICryptoProObjectIdentifiers.GostID.Branch("32.2");

	/// <summary>Gost R3410-94-CryptoPro-B OID: 1.2.643.2.2.32.3</summary>
	public static readonly DerObjectIdentifier GostR3410x94CryptoProB = ICryptoProObjectIdentifiers.GostID.Branch("32.3");

	/// <summary>Gost R3410-94-CryptoPro-C OID: 1.2.643.2.2.32.4</summary>
	public static readonly DerObjectIdentifier GostR3410x94CryptoProC = ICryptoProObjectIdentifiers.GostID.Branch("32.4");

	/// <summary>Gost R3410-94-CryptoPro-D OID: 1.2.643.2.2.32.5</summary>
	public static readonly DerObjectIdentifier GostR3410x94CryptoProD = ICryptoProObjectIdentifiers.GostID.Branch("32.5");

	/// <summary>{ iso(1) member-body(2) ru(643) rans(2) cryptopro(2) exchanges(33) }</summary>
	/// <remarks>Gost R3410-94-CryptoPro-XchA OID: 1.2.643.2.2.33.1</remarks>
	public static readonly DerObjectIdentifier GostR3410x94CryptoProXchA = ICryptoProObjectIdentifiers.GostID.Branch("33.1");

	/// <summary>Gost R3410-94-CryptoPro-XchB OID: 1.2.643.2.2.33.2</summary>
	public static readonly DerObjectIdentifier GostR3410x94CryptoProXchB = ICryptoProObjectIdentifiers.GostID.Branch("33.2");

	/// <summary>Gost R3410-94-CryptoPro-XchC OID: 1.2.643.2.2.33.3</summary>
	public static readonly DerObjectIdentifier GostR3410x94CryptoProXchC = ICryptoProObjectIdentifiers.GostID.Branch("33.3");

	/// <summary>{ iso(1) member-body(2)ru(643) rans(2) cryptopro(2) ecc-signs(35) }</summary>
	/// <remarks>Gost R3410-2001-CryptoPro-A OID: 1.2.643.2.2.35.1</remarks>
	public static readonly DerObjectIdentifier GostR3410x2001CryptoProA = ICryptoProObjectIdentifiers.GostID.Branch("35.1");

	/// <summary>Gost R3410-2001-CryptoPro-B OID: 1.2.643.2.2.35.2</summary>
	public static readonly DerObjectIdentifier GostR3410x2001CryptoProB = ICryptoProObjectIdentifiers.GostID.Branch("35.2");

	/// <summary>Gost R3410-2001-CryptoPro-C OID: 1.2.643.2.2.35.3</summary>
	public static readonly DerObjectIdentifier GostR3410x2001CryptoProC = ICryptoProObjectIdentifiers.GostID.Branch("35.3");

	/// <summary>{ iso(1) member-body(2) ru(643) rans(2) cryptopro(2) ecc-exchanges(36) }</summary>
	/// <remarks>Gost R3410-2001-CryptoPro-XchA OID: 1.2.643.2.2.36.0</remarks>
	public static readonly DerObjectIdentifier GostR3410x2001CryptoProXchA = ICryptoProObjectIdentifiers.GostID.Branch("36.0");

	/// <summary>Gost R3410-2001-CryptoPro-XchA OID: 1.2.643.2.2.36.1</summary>
	public static readonly DerObjectIdentifier GostR3410x2001CryptoProXchB = ICryptoProObjectIdentifiers.GostID.Branch("36.1");

	public static readonly DerObjectIdentifier GostR3410x2001CryptoProESDH = ICryptoProObjectIdentifiers.GostID.Branch("96");

	public static readonly DerObjectIdentifier GostR3410x2001DH = ICryptoProObjectIdentifiers.GostID.Branch("98");
}

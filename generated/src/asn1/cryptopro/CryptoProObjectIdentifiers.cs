namespace Org.BouncyCastle.Asn1.CryptoPro;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * <pre>
 * GOST Algorithms OBJECT IDENTIFIERS :
 *    { iso(1) member-body(2) ru(643) rans(2) cryptopro(2)}
 * </pre>
 */
public partial interface CryptoProObjectIdentifiers {
	/* Base OID: 1.2.643.2.2 */
	public static readonly DerObjectIdentifier GostID = new DerObjectIdentifier("1.2.643.2.2");

	/* Gost R3411 OID: 1.2.643.2.2.9 */
	public static readonly DerObjectIdentifier GostR3411 = CryptoProObjectIdentifiers.GostID.Branch("9");

	/* Gost R3411 HMAC OID: 1.2.643.2.2.10 */
	public static readonly DerObjectIdentifier GostR3411Hmac = CryptoProObjectIdentifiers.GostID.Branch("10");

	public static readonly DerObjectIdentifier id_Gost28147_89_None_KeyWrap = CryptoProObjectIdentifiers.GostID.Branch("13.0");

	public static readonly DerObjectIdentifier id_Gost28147_89_CryptoPro_KeyWrap = CryptoProObjectIdentifiers.GostID.Branch("13.1");

	/* Gost R28147 OID: 1.2.643.2.2.21 */
	public static readonly DerObjectIdentifier GostR28147Gcfb = CryptoProObjectIdentifiers.GostID.Branch("21");

	/* Gost R28147-89-CryotoPro-A-ParamSet OID: 1.2.643.2.2.31.0 */
	public static readonly DerObjectIdentifier ID_Gost28147_89_CryptoPro_TestParamSet = CryptoProObjectIdentifiers.GostID.Branch("31.0");

	/* Gost R28147-89-CryotoPro-A-ParamSet OID: 1.2.643.2.2.31.1 */
	public static readonly DerObjectIdentifier ID_Gost28147_89_CryptoPro_A_ParamSet = CryptoProObjectIdentifiers.GostID.Branch("31.1");

	/* Gost R28147-89-CryotoPro-B-ParamSet OID: 1.2.643.2.2.31.2 */
	public static readonly DerObjectIdentifier ID_Gost28147_89_CryptoPro_B_ParamSet = CryptoProObjectIdentifiers.GostID.Branch("31.2");

	/* Gost R28147-89-CryotoPro-C-ParamSet OID: 1.2.643.2.2.31.3 */
	public static readonly DerObjectIdentifier ID_Gost28147_89_CryptoPro_C_ParamSet = CryptoProObjectIdentifiers.GostID.Branch("31.3");

	/* Gost R28147-89-CryotoPro-D-ParamSet OID: 1.2.643.2.2.31.4 */
	public static readonly DerObjectIdentifier ID_Gost28147_89_CryptoPro_D_ParamSet = CryptoProObjectIdentifiers.GostID.Branch("31.4");

	/* Gost R3410-94 OID: 1.2.643.2.2.20 */
	public static readonly DerObjectIdentifier GostR3410x94 = CryptoProObjectIdentifiers.GostID.Branch("20");

	/* Gost R3410-2001 OID: 1.2.643.2.2.19 */
	public static readonly DerObjectIdentifier GostR3410x2001 = CryptoProObjectIdentifiers.GostID.Branch("19");

	/* Gost R3411-94-with-R3410-94 OID: 1.2.643.2.2.4 */
	public static readonly DerObjectIdentifier GostR3411x94WithGostR3410x94 = CryptoProObjectIdentifiers.GostID.Branch("4");

	/* Gost R3411-94-with-R3410-2001 OID: 1.2.643.2.2.3 */
	public static readonly DerObjectIdentifier GostR3411x94WithGostR3410x2001 = CryptoProObjectIdentifiers.GostID.Branch("3");

	/*
	 * { iso(1) member-body(2) ru(643) rans(2) cryptopro(2) hashes(30) }
	 * <p>
	 * Gost R3411-94-TestParamSet OID: 1.2.643.2.2.30.0 (RFC 4357, Section 8.1)
	 */
	public static readonly DerObjectIdentifier GostR3411x94TestParamSet = CryptoProObjectIdentifiers.GostID.Branch("30.0");

	/*
	 * { iso(1) member-body(2) ru(643) rans(2) cryptopro(2) hashes(30) }
	 * <p>
	 * Gost R3411-94-CryptoProParamSet OID: 1.2.643.2.2.30.1
	 */
	public static readonly DerObjectIdentifier GostR3411x94CryptoProParamSet = CryptoProObjectIdentifiers.GostID.Branch("30.1");

	/*
	 * { iso(1) member-body(2) ru(643) rans(2) cryptopro(2) signs(32) }
	 * <p>
	 * Gost R3410-94-CryptoPro-A OID: 1.2.643.2.2.32.2
	 */
	public static readonly DerObjectIdentifier GostR3410x94CryptoProA = CryptoProObjectIdentifiers.GostID.Branch("32.2");

	/* Gost R3410-94-CryptoPro-B OID: 1.2.643.2.2.32.3 */
	public static readonly DerObjectIdentifier GostR3410x94CryptoProB = CryptoProObjectIdentifiers.GostID.Branch("32.3");

	/* Gost R3410-94-CryptoPro-C OID: 1.2.643.2.2.32.4 */
	public static readonly DerObjectIdentifier GostR3410x94CryptoProC = CryptoProObjectIdentifiers.GostID.Branch("32.4");

	/* Gost R3410-94-CryptoPro-D OID: 1.2.643.2.2.32.5 */
	public static readonly DerObjectIdentifier GostR3410x94CryptoProD = CryptoProObjectIdentifiers.GostID.Branch("32.5");

	/*
	 * { iso(1) member-body(2) ru(643) rans(2) cryptopro(2) exchanges(33) }
	 * <p>
	 * Gost R3410-94-CryptoPro-XchA OID: 1.2.643.2.2.33.1
	 */
	public static readonly DerObjectIdentifier GostR3410x94CryptoProXchA = CryptoProObjectIdentifiers.GostID.Branch("33.1");

	/* Gost R3410-94-CryptoPro-XchB OID: 1.2.643.2.2.33.2 */
	public static readonly DerObjectIdentifier GostR3410x94CryptoProXchB = CryptoProObjectIdentifiers.GostID.Branch("33.2");

	/* Gost R3410-94-CryptoPro-XchC OID: 1.2.643.2.2.33.3 */
	public static readonly DerObjectIdentifier GostR3410x94CryptoProXchC = CryptoProObjectIdentifiers.GostID.Branch("33.3");

	/*
	 * { iso(1) member-body(2)ru(643) rans(2) cryptopro(2) ecc-signs(35) }
	 * <p>
	 * Gost R3410-2001-CryptoPro-A OID: 1.2.643.2.2.35.1
	 */
	public static readonly DerObjectIdentifier GostR3410x2001CryptoProA = CryptoProObjectIdentifiers.GostID.Branch("35.1");

	/* Gost R3410-2001-CryptoPro-B OID: 1.2.643.2.2.35.2 */
	public static readonly DerObjectIdentifier GostR3410x2001CryptoProB = CryptoProObjectIdentifiers.GostID.Branch("35.2");

	/* Gost R3410-2001-CryptoPro-C OID: 1.2.643.2.2.35.3 */
	public static readonly DerObjectIdentifier GostR3410x2001CryptoProC = CryptoProObjectIdentifiers.GostID.Branch("35.3");

	/*
	 * { iso(1) member-body(2) ru(643) rans(2) cryptopro(2) ecc-exchanges(36) }
	 * <p>
	 * Gost R3410-2001-CryptoPro-XchA OID: 1.2.643.2.2.36.0
	 */
	public static readonly DerObjectIdentifier GostR3410x2001CryptoProXchA = CryptoProObjectIdentifiers.GostID.Branch("36.0");

	/* Gost R3410-2001-CryptoPro-XchA OID: 1.2.643.2.2.36.1 */
	public static readonly DerObjectIdentifier GostR3410x2001CryptoProXchB = CryptoProObjectIdentifiers.GostID.Branch("36.1");

	public static readonly DerObjectIdentifier GostR3410x2001CryptoProESDH = CryptoProObjectIdentifiers.GostID.Branch("96");

	public static readonly DerObjectIdentifier GostR3410x2001DH = CryptoProObjectIdentifiers.GostID.Branch("98");
}

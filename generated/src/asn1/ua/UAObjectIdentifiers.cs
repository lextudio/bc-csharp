namespace Org.BouncyCastle.Asn1.UA;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>Ukrainian object identifiers</summary>
/// <remarks>
/// <para>
/// {iso(1) member-body(2) Ukraine(804) root(2) security(1) cryptography(1) pki(1)}
/// </para><para>
/// { ...  pki-alg(1) pki-alg-sym(3) Dstu4145WithGost34311(1) PB(1)}
/// </para><para>
/// DSTU4145 in polynomial basis has 2 oids, one for little-endian representation and one for big-endian</para>
/// </remarks>
public partial interface IUAObjectIdentifiers {
	/// <summary>Base OID: 1.2.804.2.1.1.1</summary>
	public static readonly DerObjectIdentifier UaOid = new DerObjectIdentifier("1.2.804.2.1.1.1");

	/// <summary>DSTU4145 Little Endian presentation.  OID: 1.2.804.2.1.1.1.1.3.1.1</summary>
	public static readonly DerObjectIdentifier dstu4145le = IUAObjectIdentifiers.UaOid.Branch("1.3.1.1");

	/// <summary>DSTU4145 Big Endian presentation.  OID: 1.2.804.2.1.1.1.1.3.1.1.1</summary>
	public static readonly DerObjectIdentifier dstu4145be = IUAObjectIdentifiers.UaOid.Branch("1.3.1.1.1.1");

	/// <summary>DSTU7564 256-bit digest presentation.</summary>
	public static readonly DerObjectIdentifier dstu7564digest_256 = IUAObjectIdentifiers.UaOid.Branch("1.2.2.1");

	/// <summary>DSTU7564 384-bit digest presentation.</summary>
	public static readonly DerObjectIdentifier dstu7564digest_384 = IUAObjectIdentifiers.UaOid.Branch("1.2.2.2");

	/// <summary>DSTU7564 512-bit digest presentation.</summary>
	public static readonly DerObjectIdentifier dstu7564digest_512 = IUAObjectIdentifiers.UaOid.Branch("1.2.2.3");

	/// <summary>DSTU7564 256-bit mac presentation.</summary>
	public static readonly DerObjectIdentifier dstu7564mac_256 = IUAObjectIdentifiers.UaOid.Branch("1.2.2.4");

	/// <summary>DSTU7564 384-bit mac presentation.</summary>
	public static readonly DerObjectIdentifier dstu7564mac_384 = IUAObjectIdentifiers.UaOid.Branch("1.2.2.5");

	/// <summary>DSTU7564 512-bit mac presentation.</summary>
	public static readonly DerObjectIdentifier dstu7564mac_512 = IUAObjectIdentifiers.UaOid.Branch("1.2.2.6");

	/// <summary>DSTU7624 in ECB mode with 128 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624ecb_128 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.1.1");

	/// <summary>DSTU7624 in ECB mode with 256 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624ecb_256 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.1.2");

	/// <summary>DSTU7624 in ECB mode with 512 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624ecb_512 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.1.3");

	/// <summary>DSTU7624 in CTR mode with 128 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624ctr_128 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.2.1");

	/// <summary>DSTU7624 in CTR mode with 256 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624ctr_256 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.2.2");

	/// <summary>DSTU7624 in CTR mode with 512 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624ctr_512 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.2.3");

	/// <summary>DSTU7624 in CFB mode with 128 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624cfb_128 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.3.1");

	/// <summary>DSTU7624 in CFB mode with 256 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624cfb_256 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.3.2");

	/// <summary>DSTU7624 in CFB mode with 512 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624cfb_512 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.3.3");

	/// <summary>DSTU7624 in MAC mode with 128 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624cmac_128 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.4.1");

	/// <summary>DSTU7624 in MAC mode with 256 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624cmac_256 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.4.2");

	/// <summary>DSTU7624 in MAC mode with 512 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624cmac_512 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.4.3");

	/// <summary>DSTU7624 in CBC mode with 128 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624cbc_128 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.5.1");

	/// <summary>DSTU7624 in CBC mode with 256 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624cbc_256 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.5.2");

	/// <summary>DSTU7624 in CBC mode with 512 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624cbc_512 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.5.3");

	/// <summary>DSTU7624 in OFB mode with 128 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624ofb_128 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.6.1");

	/// <summary>DSTU7624 in OFB mode with 256 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624ofb_256 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.6.2");

	/// <summary>DSTU7624 in OFB mode with 512 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624ofb_512 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.6.3");

	/// <summary>DSTU7624 in GMAC (GCM witout encryption) mode with 128 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624gmac_128 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.7.1");

	/// <summary>DSTU7624 in GMAC (GCM witout encryption) mode with 256 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624gmac_256 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.7.2");

	/// <summary>DSTU7624 in GMAC (GCM witout encryption) mode with 512 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624gmac_512 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.7.3");

	/// <summary>DSTU7624 in CCM mode with 128 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624ccm_128 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.8.1");

	/// <summary>DSTU7624 in CCM mode with 256 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624ccm_256 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.8.2");

	/// <summary>DSTU7624 in CCM mode with 512 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624ccm_512 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.8.3");

	/// <summary>DSTU7624 in XTS mode with 128 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624xts_128 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.9.1");

	/// <summary>DSTU7624 in XTS mode with 256 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624xts_256 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.9.2");

	/// <summary>DSTU7624 in XTS mode with 512 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624xts_512 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.9.3");

	/// <summary>DSTU7624 in key wrap (KW) mode with 128 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624kw_128 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.10.1");

	/// <summary>DSTU7624 in key wrap (KW) mode with 256 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624kw_256 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.10.2");

	/// <summary>DSTU7624 in key wrap (KW) mode with 512 bit block/key presentation</summary>
	public static readonly DerObjectIdentifier dstu7624kw_512 = IUAObjectIdentifiers.UaOid.Branch("1.1.3.10.3");

	public static readonly DerObjectIdentifier alg_id = IUAObjectIdentifiers.UaOid.Branch("1");

	/* 1.2.804.2.1.1.1.1 */
	public static readonly DerObjectIdentifier sym_id = IUAObjectIdentifiers.alg_id.Branch("1");

	/* 1.2.804.2.1.1.1.1.1 */
	public static readonly DerObjectIdentifier hmac_gost3411_id = IUAObjectIdentifiers.sym_id.Branch("2");

	/* 1.2.804.2.1.1.1.1.1.2 */
	public static readonly DerObjectIdentifier hash_id = IUAObjectIdentifiers.alg_id.Branch("2");

	/* 1.2.804.2.1.1.1.1.2 */
	public static readonly DerObjectIdentifier gost3411_id = IUAObjectIdentifiers.hash_id.Branch("1");
}

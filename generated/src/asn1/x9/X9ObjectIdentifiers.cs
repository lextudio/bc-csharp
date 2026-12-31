namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>Object identifiers for the various X9 standards.</summary>
/// <remarks>
/// <code>
/// ansi-X9-62 OBJECT IDENTIFIER ::= { iso(1) member-body(2)
///                                    us(840) ansi-x962(10045) }
/// </code>
/// </remarks>
public partial interface IX9ObjectIdentifiers {
	/// <summary>Base OID: 1.2.840.10045</summary>
	public static readonly DerObjectIdentifier ansi_X9_62 = new DerObjectIdentifier("1.2.840.10045");

	/// <summary>OID: 1.2.840.10045.1</summary>
	public static readonly DerObjectIdentifier IdFieldType = IX9ObjectIdentifiers.ansi_X9_62.Branch("1");

	/// <summary>OID: 1.2.840.10045.1.1</summary>
	public static readonly DerObjectIdentifier PrimeField = IX9ObjectIdentifiers.IdFieldType.Branch("1");

	/// <summary>OID: 1.2.840.10045.1.2</summary>
	public static readonly DerObjectIdentifier CharacteristicTwoField = IX9ObjectIdentifiers.IdFieldType.Branch("2");

	/// <summary>OID: 1.2.840.10045.1.2.3.1</summary>
	public static readonly DerObjectIdentifier GNBasis = IX9ObjectIdentifiers.CharacteristicTwoField.Branch("3.1");

	/// <summary>OID: 1.2.840.10045.1.2.3.2</summary>
	public static readonly DerObjectIdentifier TPBasis = IX9ObjectIdentifiers.CharacteristicTwoField.Branch("3.2");

	/// <summary>OID: 1.2.840.10045.1.2.3.3</summary>
	public static readonly DerObjectIdentifier PPBasis = IX9ObjectIdentifiers.CharacteristicTwoField.Branch("3.3");

	/// <summary>OID: 1.2.840.10045.4</summary>
	public static readonly DerObjectIdentifier id_ecSigType = IX9ObjectIdentifiers.ansi_X9_62.Branch("4");

	/// <summary>OID: 1.2.840.10045.4.1</summary>
	public static readonly DerObjectIdentifier ECDsaWithSha1 = IX9ObjectIdentifiers.id_ecSigType.Branch("1");

	/// <summary>OID: 1.2.840.10045.2</summary>
	public static readonly DerObjectIdentifier id_publicKeyType = IX9ObjectIdentifiers.ansi_X9_62.Branch("2");

	/// <summary>OID: 1.2.840.10045.2.1</summary>
	public static readonly DerObjectIdentifier IdECPublicKey = IX9ObjectIdentifiers.id_publicKeyType.Branch("1");

	/// <summary>OID: 1.2.840.10045.4.3</summary>
	public static readonly DerObjectIdentifier ECDsaWithSha2 = IX9ObjectIdentifiers.id_ecSigType.Branch("3");

	/// <summary>OID: 1.2.840.10045.4.3.1</summary>
	public static readonly DerObjectIdentifier ECDsaWithSha224 = IX9ObjectIdentifiers.ECDsaWithSha2.Branch("1");

	/// <summary>OID: 1.2.840.10045.4.3.2</summary>
	public static readonly DerObjectIdentifier ECDsaWithSha256 = IX9ObjectIdentifiers.ECDsaWithSha2.Branch("2");

	/// <summary>OID: 1.2.840.10045.4.3.3</summary>
	public static readonly DerObjectIdentifier ECDsaWithSha384 = IX9ObjectIdentifiers.ECDsaWithSha2.Branch("3");

	/// <summary>OID: 1.2.840.10045.4.3.4</summary>
	public static readonly DerObjectIdentifier ECDsaWithSha512 = IX9ObjectIdentifiers.ECDsaWithSha2.Branch("4");

	/// <summary>Named curves base</summary>
	/// <remarks>OID: 1.2.840.10045.3</remarks>
	public static readonly DerObjectIdentifier EllipticCurve = IX9ObjectIdentifiers.ansi_X9_62.Branch("3");

	/// <summary>Two Curves</summary>
	/// <remarks>OID: 1.2.840.10045.3.0</remarks>
	public static readonly DerObjectIdentifier CTwoCurve = IX9ObjectIdentifiers.EllipticCurve.Branch("0");

	/// <summary>Two Curve c2pnb163v1, OID: 1.2.840.10045.3.0.1</summary>
	public static readonly DerObjectIdentifier C2Pnb163v1 = IX9ObjectIdentifiers.CTwoCurve.Branch("1");

	/// <summary>Two Curve c2pnb163v2, OID: 1.2.840.10045.3.0.2</summary>
	public static readonly DerObjectIdentifier C2Pnb163v2 = IX9ObjectIdentifiers.CTwoCurve.Branch("2");

	/// <summary>Two Curve c2pnb163v3, OID: 1.2.840.10045.3.0.3</summary>
	public static readonly DerObjectIdentifier C2Pnb163v3 = IX9ObjectIdentifiers.CTwoCurve.Branch("3");

	/// <summary>Two Curve c2pnb176w1, OID: 1.2.840.10045.3.0.4</summary>
	public static readonly DerObjectIdentifier C2Pnb176w1 = IX9ObjectIdentifiers.CTwoCurve.Branch("4");

	/// <summary>Two Curve c2tnb191v1, OID: 1.2.840.10045.3.0.5</summary>
	public static readonly DerObjectIdentifier C2Tnb191v1 = IX9ObjectIdentifiers.CTwoCurve.Branch("5");

	/// <summary>Two Curve c2tnb191v2, OID: 1.2.840.10045.3.0.6</summary>
	public static readonly DerObjectIdentifier C2Tnb191v2 = IX9ObjectIdentifiers.CTwoCurve.Branch("6");

	/// <summary>Two Curve c2tnb191v3, OID: 1.2.840.10045.3.0.7</summary>
	public static readonly DerObjectIdentifier C2Tnb191v3 = IX9ObjectIdentifiers.CTwoCurve.Branch("7");

	/// <summary>Two Curve c2onb191v4, OID: 1.2.840.10045.3.0.8</summary>
	public static readonly DerObjectIdentifier C2Onb191v4 = IX9ObjectIdentifiers.CTwoCurve.Branch("8");

	/// <summary>Two Curve c2onb191v5, OID: 1.2.840.10045.3.0.9</summary>
	public static readonly DerObjectIdentifier C2Onb191v5 = IX9ObjectIdentifiers.CTwoCurve.Branch("9");

	/// <summary>Two Curve c2pnb208w1, OID: 1.2.840.10045.3.0.10</summary>
	public static readonly DerObjectIdentifier C2Pnb208w1 = IX9ObjectIdentifiers.CTwoCurve.Branch("10");

	/// <summary>Two Curve c2tnb239v1, OID: 1.2.840.10045.3.0.11</summary>
	public static readonly DerObjectIdentifier C2Tnb239v1 = IX9ObjectIdentifiers.CTwoCurve.Branch("11");

	/// <summary>Two Curve c2tnb239v2, OID: 1.2.840.10045.3.0.12</summary>
	public static readonly DerObjectIdentifier C2Tnb239v2 = IX9ObjectIdentifiers.CTwoCurve.Branch("12");

	/// <summary>Two Curve c2tnb239v3, OID: 1.2.840.10045.3.0.13</summary>
	public static readonly DerObjectIdentifier C2Tnb239v3 = IX9ObjectIdentifiers.CTwoCurve.Branch("13");

	/// <summary>Two Curve c2onb239v4, OID: 1.2.840.10045.3.0.14</summary>
	public static readonly DerObjectIdentifier C2Onb239v4 = IX9ObjectIdentifiers.CTwoCurve.Branch("14");

	/// <summary>Two Curve c2onb239v5, OID: 1.2.840.10045.3.0.15</summary>
	public static readonly DerObjectIdentifier C2Onb239v5 = IX9ObjectIdentifiers.CTwoCurve.Branch("15");

	/// <summary>Two Curve c2pnb272w1, OID: 1.2.840.10045.3.0.16</summary>
	public static readonly DerObjectIdentifier C2Pnb272w1 = IX9ObjectIdentifiers.CTwoCurve.Branch("16");

	/// <summary>Two Curve c2pnb304w1, OID: 1.2.840.10045.3.0.17</summary>
	public static readonly DerObjectIdentifier C2Pnb304w1 = IX9ObjectIdentifiers.CTwoCurve.Branch("17");

	/// <summary>Two Curve c2tnb359v1, OID: 1.2.840.10045.3.0.18</summary>
	public static readonly DerObjectIdentifier C2Tnb359v1 = IX9ObjectIdentifiers.CTwoCurve.Branch("18");

	/// <summary>Two Curve c2pnb368w1, OID: 1.2.840.10045.3.0.19</summary>
	public static readonly DerObjectIdentifier C2Pnb368w1 = IX9ObjectIdentifiers.CTwoCurve.Branch("19");

	/// <summary>Two Curve c2tnb431r1, OID: 1.2.840.10045.3.0.20</summary>
	public static readonly DerObjectIdentifier C2Tnb431r1 = IX9ObjectIdentifiers.CTwoCurve.Branch("20");

	/// <summary>Prime Curves</summary>
	/// <remarks>OID: 1.2.840.10045.3.1</remarks>
	public static readonly DerObjectIdentifier PrimeCurve = IX9ObjectIdentifiers.EllipticCurve.Branch("1");

	/// <summary>Prime Curve prime192v1, OID: 1.2.840.10045.3.1.1</summary>
	public static readonly DerObjectIdentifier Prime192v1 = IX9ObjectIdentifiers.PrimeCurve.Branch("1");

	/// <summary>Prime Curve prime192v2, OID: 1.2.840.10045.3.1.2</summary>
	public static readonly DerObjectIdentifier Prime192v2 = IX9ObjectIdentifiers.PrimeCurve.Branch("2");

	/// <summary>Prime Curve prime192v3, OID: 1.2.840.10045.3.1.3</summary>
	public static readonly DerObjectIdentifier Prime192v3 = IX9ObjectIdentifiers.PrimeCurve.Branch("3");

	/// <summary>Prime Curve prime239v1, OID: 1.2.840.10045.3.1.4</summary>
	public static readonly DerObjectIdentifier Prime239v1 = IX9ObjectIdentifiers.PrimeCurve.Branch("4");

	/// <summary>Prime Curve prime239v2, OID: 1.2.840.10045.3.1.5</summary>
	public static readonly DerObjectIdentifier Prime239v2 = IX9ObjectIdentifiers.PrimeCurve.Branch("5");

	/// <summary>Prime Curve prime239v3, OID: 1.2.840.10045.3.1.6</summary>
	public static readonly DerObjectIdentifier Prime239v3 = IX9ObjectIdentifiers.PrimeCurve.Branch("6");

	/// <summary>Prime Curve prime256v1, OID: 1.2.840.10045.3.1.7</summary>
	public static readonly DerObjectIdentifier Prime256v1 = IX9ObjectIdentifiers.PrimeCurve.Branch("7");

	/// <summary>DSA</summary>
	/// <remarks>
	/// <code>
	/// dsapublicnumber OBJECT IDENTIFIER ::= { iso(1) member-body(2)
	///                                         us(840) ansi-x957(10040) number-type(4) 1 }
	/// </code>
	/// Base OID: 1.2.840.10040.4.1
	/// </remarks>
	public static readonly DerObjectIdentifier IdDsa = new DerObjectIdentifier("1.2.840.10040.4.1");

	/// <summary>
	/// <code>
	/// id-dsa-with-sha1 OBJECT IDENTIFIER ::= {
	///     iso(1) member-body(2) us(840) x9-57(10040) x9cm(4) 3 }
	/// </code>
	/// OID: 1.2.840.10040.4.3
	/// </summary>
	public static readonly DerObjectIdentifier IdDsaWithSha1 = new DerObjectIdentifier("1.2.840.10040.4.3");

	/// <summary>X9.63 - Signature Specification</summary>
	/// <remarks>Base OID: 1.3.133.16.840.63.0</remarks>
	// TODO Seems this ought to be be 1.3.133.16.840.9.63.0, but may be in common use
	public static readonly DerObjectIdentifier X9x63Scheme = new DerObjectIdentifier("1.3.133.16.840.63.0");

	/// <summary>OID: 1.3.133.16.840.63.0.2</summary>
	public static readonly DerObjectIdentifier DHSinglePassStdDHSha1KdfScheme = IX9ObjectIdentifiers.X9x63Scheme.Branch("2");

	/// <summary>OID: 1.3.133.16.840.63.0.3</summary>
	public static readonly DerObjectIdentifier DHSinglePassCofactorDHSha1KdfScheme = IX9ObjectIdentifiers.X9x63Scheme.Branch("3");

	/// <summary>OID: 1.3.133.16.840.63.0.16</summary>
	public static readonly DerObjectIdentifier MqvSinglePassSha1KdfScheme = IX9ObjectIdentifiers.X9x63Scheme.Branch("16");

	/// <summary>X9.42</summary>
	public static readonly DerObjectIdentifier ansi_x9_42 = new DerObjectIdentifier("1.2.840.10046");

	/// <summary>Diffie-Hellman</summary>
	/// <remarks>
	/// <code>
	/// dhpublicnumber OBJECT IDENTIFIER ::= {
	///    iso(1) member-body(2)  us(840) ansi-x942(10046) number-type(2) 1
	/// }
	/// </code>
	/// OID: 1.2.840.10046.2.1
	/// </remarks>
	public static readonly DerObjectIdentifier DHPublicNumber = IX9ObjectIdentifiers.ansi_x9_42.Branch("2.1");

	/// <summary>X9.42 schemas base OID: 1.2.840.10046.3</summary>
	public static readonly DerObjectIdentifier X9x42Schemes = IX9ObjectIdentifiers.ansi_x9_42.Branch("3");

	/// <summary>X9.42 dhStatic OID: 1.2.840.10046.3.1</summary>
	public static readonly DerObjectIdentifier DHStatic = IX9ObjectIdentifiers.X9x42Schemes.Branch("1");

	/// <summary>X9.42 dhEphem OID: 1.2.840.10046.3.2</summary>
	public static readonly DerObjectIdentifier DHEphem = IX9ObjectIdentifiers.X9x42Schemes.Branch("2");

	/// <summary>X9.42 dhOneFlow OID: 1.2.840.10046.3.3</summary>
	public static readonly DerObjectIdentifier DHOneFlow = IX9ObjectIdentifiers.X9x42Schemes.Branch("3");

	/// <summary>X9.42 dhHybrid1 OID: 1.2.840.10046.3.4</summary>
	public static readonly DerObjectIdentifier DHHybrid1 = IX9ObjectIdentifiers.X9x42Schemes.Branch("4");

	/// <summary>X9.42 dhHybrid2 OID: 1.2.840.10046.3.5</summary>
	public static readonly DerObjectIdentifier DHHybrid2 = IX9ObjectIdentifiers.X9x42Schemes.Branch("5");

	/// <summary>X9.42 dhHybridOneFlow OID: 1.2.840.10046.3.6</summary>
	public static readonly DerObjectIdentifier DHHybridOneFlow = IX9ObjectIdentifiers.X9x42Schemes.Branch("6");

	/// <summary>X9.42 MQV2 OID: 1.2.840.10046.3.7</summary>
	public static readonly DerObjectIdentifier Mqv2 = IX9ObjectIdentifiers.X9x42Schemes.Branch("7");

	/// <summary>X9.42 MQV1 OID: 1.2.840.10046.3.8</summary>
	public static readonly DerObjectIdentifier Mqv1 = IX9ObjectIdentifiers.X9x42Schemes.Branch("8");

	/// <summary>X9.44</summary>
	/// <remarks>
	/// <code>
	///    x9-44 OID ::= {
	///      iso(1) identified-organization(3) tc68(133) country(16) x9(840)
	///      x9Standards(9) x9-44(44)
	///   }
	/// </code>
	/// </remarks>
	public static readonly DerObjectIdentifier x9_44 = new DerObjectIdentifier("1.3.133.16.840.9.44");

	public static readonly DerObjectIdentifier x9_44_components = IX9ObjectIdentifiers.x9_44.Branch("1");

	public static readonly DerObjectIdentifier id_kdf_kdf2 = IX9ObjectIdentifiers.x9_44_components.Branch("1");

	public static readonly DerObjectIdentifier id_kdf_kdf3 = IX9ObjectIdentifiers.x9_44_components.Branch("2");
}

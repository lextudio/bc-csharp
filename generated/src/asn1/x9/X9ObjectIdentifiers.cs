namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 *
 * Object identifiers for the various X9 standards.
 * <pre>
 * ansi-X9-62 OBJECT IDENTIFIER ::= { iso(1) member-body(2)
 *                                    us(840) ansi-x962(10045) }
 * </pre>
 */
public partial interface X9ObjectIdentifiers {
	/* Base OID: 1.2.840.10045 */
	public static readonly DerObjectIdentifier ansi_X9_62 = new DerObjectIdentifier("1.2.840.10045");

	/* OID: 1.2.840.10045.1 */
	public static readonly DerObjectIdentifier IdFieldType = X9ObjectIdentifiers.ansi_X9_62.Branch("1");

	/* OID: 1.2.840.10045.1.1 */
	public static readonly DerObjectIdentifier PrimeField = X9ObjectIdentifiers.IdFieldType.Branch("1");

	/* OID: 1.2.840.10045.1.2 */
	public static readonly DerObjectIdentifier CharacteristicTwoField = X9ObjectIdentifiers.IdFieldType.Branch("2");

	/* OID: 1.2.840.10045.1.2.3.1 */
	public static readonly DerObjectIdentifier GNBasis = X9ObjectIdentifiers.CharacteristicTwoField.Branch("3.1");

	/* OID: 1.2.840.10045.1.2.3.2 */
	public static readonly DerObjectIdentifier TPBasis = X9ObjectIdentifiers.CharacteristicTwoField.Branch("3.2");

	/* OID: 1.2.840.10045.1.2.3.3 */
	public static readonly DerObjectIdentifier PPBasis = X9ObjectIdentifiers.CharacteristicTwoField.Branch("3.3");

	/* OID: 1.2.840.10045.4 */
	public static readonly DerObjectIdentifier id_ecSigType = X9ObjectIdentifiers.ansi_X9_62.Branch("4");

	/* OID: 1.2.840.10045.4.1 */
	public static readonly DerObjectIdentifier ECDsaWithSha1 = X9ObjectIdentifiers.id_ecSigType.Branch("1");

	/* OID: 1.2.840.10045.2 */
	public static readonly DerObjectIdentifier id_publicKeyType = X9ObjectIdentifiers.ansi_X9_62.Branch("2");

	/* OID: 1.2.840.10045.2.1 */
	public static readonly DerObjectIdentifier IdECPublicKey = X9ObjectIdentifiers.id_publicKeyType.Branch("1");

	/* OID: 1.2.840.10045.4.3 */
	public static readonly DerObjectIdentifier ECDsaWithSha2 = X9ObjectIdentifiers.id_ecSigType.Branch("3");

	/* OID: 1.2.840.10045.4.3.1 */
	public static readonly DerObjectIdentifier ECDsaWithSha224 = X9ObjectIdentifiers.ECDsaWithSha2.Branch("1");

	/* OID: 1.2.840.10045.4.3.2 */
	public static readonly DerObjectIdentifier ECDsaWithSha256 = X9ObjectIdentifiers.ECDsaWithSha2.Branch("2");

	/* OID: 1.2.840.10045.4.3.3 */
	public static readonly DerObjectIdentifier ECDsaWithSha384 = X9ObjectIdentifiers.ECDsaWithSha2.Branch("3");

	/* OID: 1.2.840.10045.4.3.4 */
	public static readonly DerObjectIdentifier ECDsaWithSha512 = X9ObjectIdentifiers.ECDsaWithSha2.Branch("4");

	/*
	 * Named curves base
	 * <p>
	 * OID: 1.2.840.10045.3
	 */
	public static readonly DerObjectIdentifier EllipticCurve = X9ObjectIdentifiers.ansi_X9_62.Branch("3");

	/*
	 * Two Curves
	 * <p>
	 * OID: 1.2.840.10045.3.0
	 */
	public static readonly DerObjectIdentifier CTwoCurve = X9ObjectIdentifiers.EllipticCurve.Branch("0");

	/* Two Curve c2pnb163v1, OID: 1.2.840.10045.3.0.1 */
	public static readonly DerObjectIdentifier C2Pnb163v1 = X9ObjectIdentifiers.CTwoCurve.Branch("1");

	/* Two Curve c2pnb163v2, OID: 1.2.840.10045.3.0.2 */
	public static readonly DerObjectIdentifier C2Pnb163v2 = X9ObjectIdentifiers.CTwoCurve.Branch("2");

	/* Two Curve c2pnb163v3, OID: 1.2.840.10045.3.0.3 */
	public static readonly DerObjectIdentifier C2Pnb163v3 = X9ObjectIdentifiers.CTwoCurve.Branch("3");

	/* Two Curve c2pnb176w1, OID: 1.2.840.10045.3.0.4 */
	public static readonly DerObjectIdentifier C2Pnb176w1 = X9ObjectIdentifiers.CTwoCurve.Branch("4");

	/* Two Curve c2tnb191v1, OID: 1.2.840.10045.3.0.5 */
	public static readonly DerObjectIdentifier C2Tnb191v1 = X9ObjectIdentifiers.CTwoCurve.Branch("5");

	/* Two Curve c2tnb191v2, OID: 1.2.840.10045.3.0.6 */
	public static readonly DerObjectIdentifier C2Tnb191v2 = X9ObjectIdentifiers.CTwoCurve.Branch("6");

	/* Two Curve c2tnb191v3, OID: 1.2.840.10045.3.0.7 */
	public static readonly DerObjectIdentifier C2Tnb191v3 = X9ObjectIdentifiers.CTwoCurve.Branch("7");

	/* Two Curve c2onb191v4, OID: 1.2.840.10045.3.0.8 */
	public static readonly DerObjectIdentifier C2Onb191v4 = X9ObjectIdentifiers.CTwoCurve.Branch("8");

	/* Two Curve c2onb191v5, OID: 1.2.840.10045.3.0.9 */
	public static readonly DerObjectIdentifier C2Onb191v5 = X9ObjectIdentifiers.CTwoCurve.Branch("9");

	/* Two Curve c2pnb208w1, OID: 1.2.840.10045.3.0.10 */
	public static readonly DerObjectIdentifier C2Pnb208w1 = X9ObjectIdentifiers.CTwoCurve.Branch("10");

	/* Two Curve c2tnb239v1, OID: 1.2.840.10045.3.0.11 */
	public static readonly DerObjectIdentifier C2Tnb239v1 = X9ObjectIdentifiers.CTwoCurve.Branch("11");

	/* Two Curve c2tnb239v2, OID: 1.2.840.10045.3.0.12 */
	public static readonly DerObjectIdentifier C2Tnb239v2 = X9ObjectIdentifiers.CTwoCurve.Branch("12");

	/* Two Curve c2tnb239v3, OID: 1.2.840.10045.3.0.13 */
	public static readonly DerObjectIdentifier C2Tnb239v3 = X9ObjectIdentifiers.CTwoCurve.Branch("13");

	/* Two Curve c2onb239v4, OID: 1.2.840.10045.3.0.14 */
	public static readonly DerObjectIdentifier C2Onb239v4 = X9ObjectIdentifiers.CTwoCurve.Branch("14");

	/* Two Curve c2onb239v5, OID: 1.2.840.10045.3.0.15 */
	public static readonly DerObjectIdentifier C2Onb239v5 = X9ObjectIdentifiers.CTwoCurve.Branch("15");

	/* Two Curve c2pnb272w1, OID: 1.2.840.10045.3.0.16 */
	public static readonly DerObjectIdentifier C2Pnb272w1 = X9ObjectIdentifiers.CTwoCurve.Branch("16");

	/* Two Curve c2pnb304w1, OID: 1.2.840.10045.3.0.17 */
	public static readonly DerObjectIdentifier C2Pnb304w1 = X9ObjectIdentifiers.CTwoCurve.Branch("17");

	/* Two Curve c2tnb359v1, OID: 1.2.840.10045.3.0.18 */
	public static readonly DerObjectIdentifier C2Tnb359v1 = X9ObjectIdentifiers.CTwoCurve.Branch("18");

	/* Two Curve c2pnb368w1, OID: 1.2.840.10045.3.0.19 */
	public static readonly DerObjectIdentifier C2Pnb368w1 = X9ObjectIdentifiers.CTwoCurve.Branch("19");

	/* Two Curve c2tnb431r1, OID: 1.2.840.10045.3.0.20 */
	public static readonly DerObjectIdentifier C2Tnb431r1 = X9ObjectIdentifiers.CTwoCurve.Branch("20");

	/*
	 * Prime Curves
	 * <p>
	 * OID: 1.2.840.10045.3.1
	 */
	public static readonly DerObjectIdentifier PrimeCurve = X9ObjectIdentifiers.EllipticCurve.Branch("1");

	/* Prime Curve prime192v1, OID: 1.2.840.10045.3.1.1 */
	public static readonly DerObjectIdentifier Prime192v1 = X9ObjectIdentifiers.PrimeCurve.Branch("1");

	/* Prime Curve prime192v2, OID: 1.2.840.10045.3.1.2 */
	public static readonly DerObjectIdentifier Prime192v2 = X9ObjectIdentifiers.PrimeCurve.Branch("2");

	/* Prime Curve prime192v3, OID: 1.2.840.10045.3.1.3 */
	public static readonly DerObjectIdentifier Prime192v3 = X9ObjectIdentifiers.PrimeCurve.Branch("3");

	/* Prime Curve prime239v1, OID: 1.2.840.10045.3.1.4 */
	public static readonly DerObjectIdentifier Prime239v1 = X9ObjectIdentifiers.PrimeCurve.Branch("4");

	/* Prime Curve prime239v2, OID: 1.2.840.10045.3.1.5 */
	public static readonly DerObjectIdentifier Prime239v2 = X9ObjectIdentifiers.PrimeCurve.Branch("5");

	/* Prime Curve prime239v3, OID: 1.2.840.10045.3.1.6 */
	public static readonly DerObjectIdentifier Prime239v3 = X9ObjectIdentifiers.PrimeCurve.Branch("6");

	/* Prime Curve prime256v1, OID: 1.2.840.10045.3.1.7 */
	public static readonly DerObjectIdentifier Prime256v1 = X9ObjectIdentifiers.PrimeCurve.Branch("7");

	/*
	 * DSA
	 * <pre>
	 * dsapublicnumber OBJECT IDENTIFIER ::= { iso(1) member-body(2)
	 *                                         us(840) ansi-x957(10040) number-type(4) 1 }
	 * </pre>
	 * Base OID: 1.2.840.10040.4.1
	 */
	public static readonly DerObjectIdentifier IdDsa = new DerObjectIdentifier("1.2.840.10040.4.1");

	/*
	 * <pre>
	 * id-dsa-with-sha1 OBJECT IDENTIFIER ::= {
	 *     iso(1) member-body(2) us(840) x9-57(10040) x9cm(4) 3 }
	 * </pre>
	 * OID: 1.2.840.10040.4.3
	 */
	public static readonly DerObjectIdentifier IdDsaWithSha1 = new DerObjectIdentifier("1.2.840.10040.4.3");

	/*
	 * X9.63 - Signature Specification
	 * <p>
	 * Base OID: 1.3.133.16.840.63.0
	 */
	// TODO Seems this ought to be be 1.3.133.16.840.9.63.0, but may be in common use
	public static readonly DerObjectIdentifier X9x63Scheme = new DerObjectIdentifier("1.3.133.16.840.63.0");

	/* OID: 1.3.133.16.840.63.0.2 */
	public static readonly DerObjectIdentifier DHSinglePassStdDHSha1KdfScheme = X9ObjectIdentifiers.X9x63Scheme.Branch("2");

	/* OID: 1.3.133.16.840.63.0.3 */
	public static readonly DerObjectIdentifier DHSinglePassCofactorDHSha1KdfScheme = X9ObjectIdentifiers.X9x63Scheme.Branch("3");

	/* OID: 1.3.133.16.840.63.0.16 */
	public static readonly DerObjectIdentifier MqvSinglePassSha1KdfScheme = X9ObjectIdentifiers.X9x63Scheme.Branch("16");

	/*
	 * X9.42
	 */
	public static readonly DerObjectIdentifier ansi_x9_42 = new DerObjectIdentifier("1.2.840.10046");

	/*
	 * Diffie-Hellman
	 * <pre>
	 * dhpublicnumber OBJECT IDENTIFIER ::= {
	 *    iso(1) member-body(2)  us(840) ansi-x942(10046) number-type(2) 1
	 * }
	 * </pre>
	 * OID: 1.2.840.10046.2.1
	 */
	public static readonly DerObjectIdentifier DHPublicNumber = X9ObjectIdentifiers.ansi_x9_42.Branch("2.1");

	/* X9.42 schemas base OID: 1.2.840.10046.3 */
	public static readonly DerObjectIdentifier X9x42Schemes = X9ObjectIdentifiers.ansi_x9_42.Branch("3");

	/* X9.42 dhStatic OID: 1.2.840.10046.3.1 */
	public static readonly DerObjectIdentifier DHStatic = X9ObjectIdentifiers.X9x42Schemes.Branch("1");

	/* X9.42 dhEphem OID: 1.2.840.10046.3.2 */
	public static readonly DerObjectIdentifier DHEphem = X9ObjectIdentifiers.X9x42Schemes.Branch("2");

	/* X9.42 dhOneFlow OID: 1.2.840.10046.3.3 */
	public static readonly DerObjectIdentifier DHOneFlow = X9ObjectIdentifiers.X9x42Schemes.Branch("3");

	/* X9.42 dhHybrid1 OID: 1.2.840.10046.3.4 */
	public static readonly DerObjectIdentifier DHHybrid1 = X9ObjectIdentifiers.X9x42Schemes.Branch("4");

	/* X9.42 dhHybrid2 OID: 1.2.840.10046.3.5 */
	public static readonly DerObjectIdentifier DHHybrid2 = X9ObjectIdentifiers.X9x42Schemes.Branch("5");

	/* X9.42 dhHybridOneFlow OID: 1.2.840.10046.3.6 */
	public static readonly DerObjectIdentifier DHHybridOneFlow = X9ObjectIdentifiers.X9x42Schemes.Branch("6");

	/* X9.42 MQV2 OID: 1.2.840.10046.3.7 */
	public static readonly DerObjectIdentifier Mqv2 = X9ObjectIdentifiers.X9x42Schemes.Branch("7");

	/* X9.42 MQV1 OID: 1.2.840.10046.3.8 */
	public static readonly DerObjectIdentifier Mqv1 = X9ObjectIdentifiers.X9x42Schemes.Branch("8");

	/*
	 * X9.44
	 * <pre>
	 *    x9-44 OID ::= {
	 *      iso(1) identified-organization(3) tc68(133) country(16) x9(840)
	 *      x9Standards(9) x9-44(44)
	 *   }
	 * </pre>
	 */
	public static readonly DerObjectIdentifier x9_44 = new DerObjectIdentifier("1.3.133.16.840.9.44");

	public static readonly DerObjectIdentifier x9_44_components = X9ObjectIdentifiers.x9_44.Branch("1");

	public static readonly DerObjectIdentifier id_kdf_kdf2 = X9ObjectIdentifiers.x9_44_components.Branch("1");

	public static readonly DerObjectIdentifier id_kdf_kdf3 = X9ObjectIdentifiers.x9_44_components.Branch("2");
}

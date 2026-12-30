namespace Org.BouncyCastle.Asn1.Sec;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using X9ObjectIdentifiers = Org.BouncyCastle.Asn1.X9.X9ObjectIdentifiers;

/*
 * Certicom object identifiers
 * <pre>
 *  ellipticCurve OBJECT IDENTIFIER ::= {
 *        iso(1) identified-organization(3) certicom(132) curve(0)
 *  }
 *  secg-scheme OBJECT IDENTIFIER ::= {
 *     iso(1) identified-organization(3) certicom(132) schemes(1) }
 * </pre>
 */
public partial interface SecObjectIdentifiers {
	public static readonly DerObjectIdentifier certicom = new DerObjectIdentifier("1.3.132");

	public static readonly DerObjectIdentifier EllipticCurve = SecObjectIdentifiers.certicom.Branch("0");

	/*  sect163k1 OID: 1.3.132.0.1 */
	public static readonly DerObjectIdentifier SecT163k1 = SecObjectIdentifiers.EllipticCurve.Branch("1");

	/*  sect163r1 OID: 1.3.132.0.2 */
	public static readonly DerObjectIdentifier SecT163r1 = SecObjectIdentifiers.EllipticCurve.Branch("2");

	/*  sect239k1 OID: 1.3.132.0.3 */
	public static readonly DerObjectIdentifier SecT239k1 = SecObjectIdentifiers.EllipticCurve.Branch("3");

	/*  sect113r1 OID: 1.3.132.0.4 */
	public static readonly DerObjectIdentifier SecT113r1 = SecObjectIdentifiers.EllipticCurve.Branch("4");

	/*  sect113r2 OID: 1.3.132.0.5 */
	public static readonly DerObjectIdentifier SecT113r2 = SecObjectIdentifiers.EllipticCurve.Branch("5");

	/*  secp112r1 OID: 1.3.132.0.6 */
	public static readonly DerObjectIdentifier SecP112r1 = SecObjectIdentifiers.EllipticCurve.Branch("6");

	/*  secp112r2 OID: 1.3.132.0.7 */
	public static readonly DerObjectIdentifier SecP112r2 = SecObjectIdentifiers.EllipticCurve.Branch("7");

	/*  secp160r1 OID: 1.3.132.0.8 */
	public static readonly DerObjectIdentifier SecP160r1 = SecObjectIdentifiers.EllipticCurve.Branch("8");

	/*  secp160k1 OID: 1.3.132.0.9 */
	public static readonly DerObjectIdentifier SecP160k1 = SecObjectIdentifiers.EllipticCurve.Branch("9");

	/*  secp256k1 OID: 1.3.132.0.10 */
	public static readonly DerObjectIdentifier SecP256k1 = SecObjectIdentifiers.EllipticCurve.Branch("10");

	/*  sect163r2 OID: 1.3.132.0.15 */
	public static readonly DerObjectIdentifier SecT163r2 = SecObjectIdentifiers.EllipticCurve.Branch("15");

	/*  sect283k1 OID: 1.3.132.0.16 */
	public static readonly DerObjectIdentifier SecT283k1 = SecObjectIdentifiers.EllipticCurve.Branch("16");

	/*  sect283r1 OID: 1.3.132.0.17 */
	public static readonly DerObjectIdentifier SecT283r1 = SecObjectIdentifiers.EllipticCurve.Branch("17");

	/*  sect131r1 OID: 1.3.132.0.22 */
	public static readonly DerObjectIdentifier SecT131r1 = SecObjectIdentifiers.EllipticCurve.Branch("22");

	/*  sect131r2 OID: 1.3.132.0.23 */
	public static readonly DerObjectIdentifier SecT131r2 = SecObjectIdentifiers.EllipticCurve.Branch("23");

	/*  sect193r1 OID: 1.3.132.0.24 */
	public static readonly DerObjectIdentifier SecT193r1 = SecObjectIdentifiers.EllipticCurve.Branch("24");

	/*  sect193r2 OID: 1.3.132.0.25 */
	public static readonly DerObjectIdentifier SecT193r2 = SecObjectIdentifiers.EllipticCurve.Branch("25");

	/*  sect233k1 OID: 1.3.132.0.26 */
	public static readonly DerObjectIdentifier SecT233k1 = SecObjectIdentifiers.EllipticCurve.Branch("26");

	/*  sect233r1 OID: 1.3.132.0.27 */
	public static readonly DerObjectIdentifier SecT233r1 = SecObjectIdentifiers.EllipticCurve.Branch("27");

	/*  secp128r1 OID: 1.3.132.0.28 */
	public static readonly DerObjectIdentifier SecP128r1 = SecObjectIdentifiers.EllipticCurve.Branch("28");

	/*  secp128r2 OID: 1.3.132.0.29 */
	public static readonly DerObjectIdentifier SecP128r2 = SecObjectIdentifiers.EllipticCurve.Branch("29");

	/*  secp160r2 OID: 1.3.132.0.30 */
	public static readonly DerObjectIdentifier SecP160r2 = SecObjectIdentifiers.EllipticCurve.Branch("30");

	/*  secp192k1 OID: 1.3.132.0.31 */
	public static readonly DerObjectIdentifier SecP192k1 = SecObjectIdentifiers.EllipticCurve.Branch("31");

	/*  secp224k1 OID: 1.3.132.0.32 */
	public static readonly DerObjectIdentifier SecP224k1 = SecObjectIdentifiers.EllipticCurve.Branch("32");

	/*  secp224r1 OID: 1.3.132.0.33 */
	public static readonly DerObjectIdentifier SecP224r1 = SecObjectIdentifiers.EllipticCurve.Branch("33");

	/*  secp384r1 OID: 1.3.132.0.34 */
	public static readonly DerObjectIdentifier SecP384r1 = SecObjectIdentifiers.EllipticCurve.Branch("34");

	/*  secp521r1 OID: 1.3.132.0.35 */
	public static readonly DerObjectIdentifier SecP521r1 = SecObjectIdentifiers.EllipticCurve.Branch("35");

	/*  sect409k1 OID: 1.3.132.0.36 */
	public static readonly DerObjectIdentifier SecT409k1 = SecObjectIdentifiers.EllipticCurve.Branch("36");

	/*  sect409r1 OID: 1.3.132.0.37 */
	public static readonly DerObjectIdentifier SecT409r1 = SecObjectIdentifiers.EllipticCurve.Branch("37");

	/*  sect571k1 OID: 1.3.132.0.38 */
	public static readonly DerObjectIdentifier SecT571k1 = SecObjectIdentifiers.EllipticCurve.Branch("38");

	/*  sect571r1 OID: 1.3.132.0.39 */
	public static readonly DerObjectIdentifier SecT571r1 = SecObjectIdentifiers.EllipticCurve.Branch("39");

	/*  secp192r1 OID: 1.3.132.0.prime192v1 */
	public static readonly DerObjectIdentifier SecP192r1 = X9ObjectIdentifiers.Prime192v1;

	/*  secp256r1 OID: 1.3.132.0.prime256v1 */
	public static readonly DerObjectIdentifier SecP256r1 = X9ObjectIdentifiers.Prime256v1;

	public static readonly DerObjectIdentifier secg_scheme = SecObjectIdentifiers.certicom.Branch("1");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_recommendedKDF = SecObjectIdentifiers.secg_scheme.Branch("1");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_specifiedKDF = SecObjectIdentifiers.secg_scheme.Branch("2");

	public static readonly DerObjectIdentifier mqvSinglePass_recommendedKDF = SecObjectIdentifiers.secg_scheme.Branch("3");

	public static readonly DerObjectIdentifier mqvSinglePass_specifiedKDF = SecObjectIdentifiers.secg_scheme.Branch("4");

	public static readonly DerObjectIdentifier mqvFull_recommendedKDF = SecObjectIdentifiers.secg_scheme.Branch("5");

	public static readonly DerObjectIdentifier mqvFull_specifiedKDF = SecObjectIdentifiers.secg_scheme.Branch("6");

	public static readonly DerObjectIdentifier ecies_recommendedParameters = SecObjectIdentifiers.secg_scheme.Branch("7");

	public static readonly DerObjectIdentifier ecies_specifiedParameters = SecObjectIdentifiers.secg_scheme.Branch("8");

	public static readonly DerObjectIdentifier dhSinglePass_stdDH_kdf_schemes = SecObjectIdentifiers.secg_scheme.Branch("11");

	public static readonly DerObjectIdentifier dhSinglePass_stdDH_sha224kdf_scheme = SecObjectIdentifiers.dhSinglePass_stdDH_kdf_schemes.Branch("0");

	public static readonly DerObjectIdentifier dhSinglePass_stdDH_sha256kdf_scheme = SecObjectIdentifiers.dhSinglePass_stdDH_kdf_schemes.Branch("1");

	public static readonly DerObjectIdentifier dhSinglePass_stdDH_sha384kdf_scheme = SecObjectIdentifiers.dhSinglePass_stdDH_kdf_schemes.Branch("2");

	public static readonly DerObjectIdentifier dhSinglePass_stdDH_sha512kdf_scheme = SecObjectIdentifiers.dhSinglePass_stdDH_kdf_schemes.Branch("3");

	public static readonly DerObjectIdentifier ecdh = SecObjectIdentifiers.secg_scheme.Branch("12");

	public static readonly DerObjectIdentifier ecmqv = SecObjectIdentifiers.secg_scheme.Branch("13");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_kdf_schemes = SecObjectIdentifiers.secg_scheme.Branch("14");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_sha224kdf_scheme = SecObjectIdentifiers.dhSinglePass_cofactorDH_kdf_schemes.Branch("0");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_sha256kdf_scheme = SecObjectIdentifiers.dhSinglePass_cofactorDH_kdf_schemes.Branch("1");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_sha384kdf_scheme = SecObjectIdentifiers.dhSinglePass_cofactorDH_kdf_schemes.Branch("2");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_sha512kdf_scheme = SecObjectIdentifiers.dhSinglePass_cofactorDH_kdf_schemes.Branch("3");

	public static readonly DerObjectIdentifier mqvSinglePass_kdf_schemes = SecObjectIdentifiers.secg_scheme.Branch("15");

	public static readonly DerObjectIdentifier mqvSinglePass_sha224kdf_scheme = SecObjectIdentifiers.mqvSinglePass_kdf_schemes.Branch("0");

	public static readonly DerObjectIdentifier mqvSinglePass_sha256kdf_scheme = SecObjectIdentifiers.mqvSinglePass_kdf_schemes.Branch("1");

	public static readonly DerObjectIdentifier mqvSinglePass_sha384kdf_scheme = SecObjectIdentifiers.mqvSinglePass_kdf_schemes.Branch("2");

	public static readonly DerObjectIdentifier mqvSinglePass_sha512kdf_scheme = SecObjectIdentifiers.mqvSinglePass_kdf_schemes.Branch("3");

	public static readonly DerObjectIdentifier mqvFull_kdf_schemes = SecObjectIdentifiers.secg_scheme.Branch("16");

	public static readonly DerObjectIdentifier mqvFull_sha224kdf_scheme = SecObjectIdentifiers.mqvFull_kdf_schemes.Branch("0");

	public static readonly DerObjectIdentifier mqvFull_sha256kdf_scheme = SecObjectIdentifiers.mqvFull_kdf_schemes.Branch("1");

	public static readonly DerObjectIdentifier mqvFull_sha384kdf_scheme = SecObjectIdentifiers.mqvFull_kdf_schemes.Branch("2");

	public static readonly DerObjectIdentifier mqvFull_sha512kdf_scheme = SecObjectIdentifiers.mqvFull_kdf_schemes.Branch("3");

	public static readonly DerObjectIdentifier kdf_algorithms = SecObjectIdentifiers.secg_scheme.Branch("17");

	public static readonly DerObjectIdentifier x9_63_kdf = SecObjectIdentifiers.kdf_algorithms.Branch("0");

	public static readonly DerObjectIdentifier nist_concatenation_kdf = SecObjectIdentifiers.kdf_algorithms.Branch("1");

	public static readonly DerObjectIdentifier tls_kdf = SecObjectIdentifiers.kdf_algorithms.Branch("2");

	public static readonly DerObjectIdentifier ikev2_kdf = SecObjectIdentifiers.kdf_algorithms.Branch("3");
}

namespace Org.BouncyCastle.Asn1.Sec;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IX9ObjectIdentifiers = Org.BouncyCastle.Asn1.X9.IX9ObjectIdentifiers;

/// <summary>Certicom object identifiers</summary>
/// <remarks>
/// <code>
///  ellipticCurve OBJECT IDENTIFIER ::= {
///        iso(1) identified-organization(3) certicom(132) curve(0)
///  }
///  secg-scheme OBJECT IDENTIFIER ::= {
///     iso(1) identified-organization(3) certicom(132) schemes(1) }
/// </code>
/// </remarks>
public partial interface ISecObjectIdentifiers {
	public static readonly DerObjectIdentifier certicom = new DerObjectIdentifier("1.3.132");

	public static readonly DerObjectIdentifier EllipticCurve = ISecObjectIdentifiers.certicom.Branch("0");

	/// <summary>sect163k1 OID: 1.3.132.0.1</summary>
	public static readonly DerObjectIdentifier SecT163k1 = ISecObjectIdentifiers.EllipticCurve.Branch("1");

	/// <summary>sect163r1 OID: 1.3.132.0.2</summary>
	public static readonly DerObjectIdentifier SecT163r1 = ISecObjectIdentifiers.EllipticCurve.Branch("2");

	/// <summary>sect239k1 OID: 1.3.132.0.3</summary>
	public static readonly DerObjectIdentifier SecT239k1 = ISecObjectIdentifiers.EllipticCurve.Branch("3");

	/// <summary>sect113r1 OID: 1.3.132.0.4</summary>
	public static readonly DerObjectIdentifier SecT113r1 = ISecObjectIdentifiers.EllipticCurve.Branch("4");

	/// <summary>sect113r2 OID: 1.3.132.0.5</summary>
	public static readonly DerObjectIdentifier SecT113r2 = ISecObjectIdentifiers.EllipticCurve.Branch("5");

	/// <summary>secp112r1 OID: 1.3.132.0.6</summary>
	public static readonly DerObjectIdentifier SecP112r1 = ISecObjectIdentifiers.EllipticCurve.Branch("6");

	/// <summary>secp112r2 OID: 1.3.132.0.7</summary>
	public static readonly DerObjectIdentifier SecP112r2 = ISecObjectIdentifiers.EllipticCurve.Branch("7");

	/// <summary>secp160r1 OID: 1.3.132.0.8</summary>
	public static readonly DerObjectIdentifier SecP160r1 = ISecObjectIdentifiers.EllipticCurve.Branch("8");

	/// <summary>secp160k1 OID: 1.3.132.0.9</summary>
	public static readonly DerObjectIdentifier SecP160k1 = ISecObjectIdentifiers.EllipticCurve.Branch("9");

	/// <summary>secp256k1 OID: 1.3.132.0.10</summary>
	public static readonly DerObjectIdentifier SecP256k1 = ISecObjectIdentifiers.EllipticCurve.Branch("10");

	/// <summary>sect163r2 OID: 1.3.132.0.15</summary>
	public static readonly DerObjectIdentifier SecT163r2 = ISecObjectIdentifiers.EllipticCurve.Branch("15");

	/// <summary>sect283k1 OID: 1.3.132.0.16</summary>
	public static readonly DerObjectIdentifier SecT283k1 = ISecObjectIdentifiers.EllipticCurve.Branch("16");

	/// <summary>sect283r1 OID: 1.3.132.0.17</summary>
	public static readonly DerObjectIdentifier SecT283r1 = ISecObjectIdentifiers.EllipticCurve.Branch("17");

	/// <summary>sect131r1 OID: 1.3.132.0.22</summary>
	public static readonly DerObjectIdentifier SecT131r1 = ISecObjectIdentifiers.EllipticCurve.Branch("22");

	/// <summary>sect131r2 OID: 1.3.132.0.23</summary>
	public static readonly DerObjectIdentifier SecT131r2 = ISecObjectIdentifiers.EllipticCurve.Branch("23");

	/// <summary>sect193r1 OID: 1.3.132.0.24</summary>
	public static readonly DerObjectIdentifier SecT193r1 = ISecObjectIdentifiers.EllipticCurve.Branch("24");

	/// <summary>sect193r2 OID: 1.3.132.0.25</summary>
	public static readonly DerObjectIdentifier SecT193r2 = ISecObjectIdentifiers.EllipticCurve.Branch("25");

	/// <summary>sect233k1 OID: 1.3.132.0.26</summary>
	public static readonly DerObjectIdentifier SecT233k1 = ISecObjectIdentifiers.EllipticCurve.Branch("26");

	/// <summary>sect233r1 OID: 1.3.132.0.27</summary>
	public static readonly DerObjectIdentifier SecT233r1 = ISecObjectIdentifiers.EllipticCurve.Branch("27");

	/// <summary>secp128r1 OID: 1.3.132.0.28</summary>
	public static readonly DerObjectIdentifier SecP128r1 = ISecObjectIdentifiers.EllipticCurve.Branch("28");

	/// <summary>secp128r2 OID: 1.3.132.0.29</summary>
	public static readonly DerObjectIdentifier SecP128r2 = ISecObjectIdentifiers.EllipticCurve.Branch("29");

	/// <summary>secp160r2 OID: 1.3.132.0.30</summary>
	public static readonly DerObjectIdentifier SecP160r2 = ISecObjectIdentifiers.EllipticCurve.Branch("30");

	/// <summary>secp192k1 OID: 1.3.132.0.31</summary>
	public static readonly DerObjectIdentifier SecP192k1 = ISecObjectIdentifiers.EllipticCurve.Branch("31");

	/// <summary>secp224k1 OID: 1.3.132.0.32</summary>
	public static readonly DerObjectIdentifier SecP224k1 = ISecObjectIdentifiers.EllipticCurve.Branch("32");

	/// <summary>secp224r1 OID: 1.3.132.0.33</summary>
	public static readonly DerObjectIdentifier SecP224r1 = ISecObjectIdentifiers.EllipticCurve.Branch("33");

	/// <summary>secp384r1 OID: 1.3.132.0.34</summary>
	public static readonly DerObjectIdentifier SecP384r1 = ISecObjectIdentifiers.EllipticCurve.Branch("34");

	/// <summary>secp521r1 OID: 1.3.132.0.35</summary>
	public static readonly DerObjectIdentifier SecP521r1 = ISecObjectIdentifiers.EllipticCurve.Branch("35");

	/// <summary>sect409k1 OID: 1.3.132.0.36</summary>
	public static readonly DerObjectIdentifier SecT409k1 = ISecObjectIdentifiers.EllipticCurve.Branch("36");

	/// <summary>sect409r1 OID: 1.3.132.0.37</summary>
	public static readonly DerObjectIdentifier SecT409r1 = ISecObjectIdentifiers.EllipticCurve.Branch("37");

	/// <summary>sect571k1 OID: 1.3.132.0.38</summary>
	public static readonly DerObjectIdentifier SecT571k1 = ISecObjectIdentifiers.EllipticCurve.Branch("38");

	/// <summary>sect571r1 OID: 1.3.132.0.39</summary>
	public static readonly DerObjectIdentifier SecT571r1 = ISecObjectIdentifiers.EllipticCurve.Branch("39");

	/// <summary>secp192r1 OID: 1.3.132.0.prime192v1</summary>
	public static readonly DerObjectIdentifier SecP192r1 = IX9ObjectIdentifiers.Prime192v1;

	/// <summary>secp256r1 OID: 1.3.132.0.prime256v1</summary>
	public static readonly DerObjectIdentifier SecP256r1 = IX9ObjectIdentifiers.Prime256v1;

	public static readonly DerObjectIdentifier secg_scheme = ISecObjectIdentifiers.certicom.Branch("1");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_recommendedKDF = ISecObjectIdentifiers.secg_scheme.Branch("1");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_specifiedKDF = ISecObjectIdentifiers.secg_scheme.Branch("2");

	public static readonly DerObjectIdentifier mqvSinglePass_recommendedKDF = ISecObjectIdentifiers.secg_scheme.Branch("3");

	public static readonly DerObjectIdentifier mqvSinglePass_specifiedKDF = ISecObjectIdentifiers.secg_scheme.Branch("4");

	public static readonly DerObjectIdentifier mqvFull_recommendedKDF = ISecObjectIdentifiers.secg_scheme.Branch("5");

	public static readonly DerObjectIdentifier mqvFull_specifiedKDF = ISecObjectIdentifiers.secg_scheme.Branch("6");

	public static readonly DerObjectIdentifier ecies_recommendedParameters = ISecObjectIdentifiers.secg_scheme.Branch("7");

	public static readonly DerObjectIdentifier ecies_specifiedParameters = ISecObjectIdentifiers.secg_scheme.Branch("8");

	public static readonly DerObjectIdentifier dhSinglePass_stdDH_kdf_schemes = ISecObjectIdentifiers.secg_scheme.Branch("11");

	public static readonly DerObjectIdentifier dhSinglePass_stdDH_sha224kdf_scheme = ISecObjectIdentifiers.dhSinglePass_stdDH_kdf_schemes.Branch("0");

	public static readonly DerObjectIdentifier dhSinglePass_stdDH_sha256kdf_scheme = ISecObjectIdentifiers.dhSinglePass_stdDH_kdf_schemes.Branch("1");

	public static readonly DerObjectIdentifier dhSinglePass_stdDH_sha384kdf_scheme = ISecObjectIdentifiers.dhSinglePass_stdDH_kdf_schemes.Branch("2");

	public static readonly DerObjectIdentifier dhSinglePass_stdDH_sha512kdf_scheme = ISecObjectIdentifiers.dhSinglePass_stdDH_kdf_schemes.Branch("3");

	public static readonly DerObjectIdentifier ecdh = ISecObjectIdentifiers.secg_scheme.Branch("12");

	public static readonly DerObjectIdentifier ecmqv = ISecObjectIdentifiers.secg_scheme.Branch("13");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_kdf_schemes = ISecObjectIdentifiers.secg_scheme.Branch("14");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_sha224kdf_scheme = ISecObjectIdentifiers.dhSinglePass_cofactorDH_kdf_schemes.Branch("0");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_sha256kdf_scheme = ISecObjectIdentifiers.dhSinglePass_cofactorDH_kdf_schemes.Branch("1");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_sha384kdf_scheme = ISecObjectIdentifiers.dhSinglePass_cofactorDH_kdf_schemes.Branch("2");

	public static readonly DerObjectIdentifier dhSinglePass_cofactorDH_sha512kdf_scheme = ISecObjectIdentifiers.dhSinglePass_cofactorDH_kdf_schemes.Branch("3");

	public static readonly DerObjectIdentifier mqvSinglePass_kdf_schemes = ISecObjectIdentifiers.secg_scheme.Branch("15");

	public static readonly DerObjectIdentifier mqvSinglePass_sha224kdf_scheme = ISecObjectIdentifiers.mqvSinglePass_kdf_schemes.Branch("0");

	public static readonly DerObjectIdentifier mqvSinglePass_sha256kdf_scheme = ISecObjectIdentifiers.mqvSinglePass_kdf_schemes.Branch("1");

	public static readonly DerObjectIdentifier mqvSinglePass_sha384kdf_scheme = ISecObjectIdentifiers.mqvSinglePass_kdf_schemes.Branch("2");

	public static readonly DerObjectIdentifier mqvSinglePass_sha512kdf_scheme = ISecObjectIdentifiers.mqvSinglePass_kdf_schemes.Branch("3");

	public static readonly DerObjectIdentifier mqvFull_kdf_schemes = ISecObjectIdentifiers.secg_scheme.Branch("16");

	public static readonly DerObjectIdentifier mqvFull_sha224kdf_scheme = ISecObjectIdentifiers.mqvFull_kdf_schemes.Branch("0");

	public static readonly DerObjectIdentifier mqvFull_sha256kdf_scheme = ISecObjectIdentifiers.mqvFull_kdf_schemes.Branch("1");

	public static readonly DerObjectIdentifier mqvFull_sha384kdf_scheme = ISecObjectIdentifiers.mqvFull_kdf_schemes.Branch("2");

	public static readonly DerObjectIdentifier mqvFull_sha512kdf_scheme = ISecObjectIdentifiers.mqvFull_kdf_schemes.Branch("3");

	public static readonly DerObjectIdentifier kdf_algorithms = ISecObjectIdentifiers.secg_scheme.Branch("17");

	public static readonly DerObjectIdentifier x9_63_kdf = ISecObjectIdentifiers.kdf_algorithms.Branch("0");

	public static readonly DerObjectIdentifier nist_concatenation_kdf = ISecObjectIdentifiers.kdf_algorithms.Branch("1");

	public static readonly DerObjectIdentifier tls_kdf = ISecObjectIdentifiers.kdf_algorithms.Branch("2");

	public static readonly DerObjectIdentifier ikev2_kdf = ISecObjectIdentifiers.kdf_algorithms.Branch("3");
}

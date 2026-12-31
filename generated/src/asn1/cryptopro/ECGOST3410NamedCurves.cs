namespace Org.BouncyCastle.Asn1.CryptoPro;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using FpCurve = Org.BouncyCastle.Math.EC.FpCurve;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using IRosstandartObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Rosstandart.IRosstandartObjectIdentifiers;
using WNafUtilities = Org.BouncyCastle.Math.EC.Multiplier.WNafUtilities;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;
using X9ECParametersHolder = Org.BouncyCastle.Asn1.X9.X9ECParametersHolder;
using X9ECPoint = Org.BouncyCastle.Asn1.X9.X9ECPoint;

/// <summary>table of the available named parameters for GOST 3410-2001 / 2012.</summary>
public partial class ECGost3410NamedCurves {
	private static X9ECPoint ConfigureBasepoint(ECCurve curve, BigInteger x, BigInteger y) {
		ECPoint G = curve.CreatePoint(x, y);
		WNafUtilities.ConfigureBasepoint(G);
		return new X9ECPoint(G, false);
	}

	private static ECCurve ConfigureCurve(ECCurve curve) {
		return curve;
	}

	private static BigInteger FromHex(string hex) {
		return new BigInteger(1, Hex.DecodeStrict(hex));
	}

	internal sealed class X9ECParametersHolder_1 : X9ECParametersHolder {
		internal X9ECParametersHolder_1() {
		}

		protected override ECCurve CreateCurve() {
			BigInteger mod_p = ECGost3410NamedCurves.FromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97");
			BigInteger mod_q = ECGost3410NamedCurves.FromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6C611070995AD10045841B09B761B893");
			return ECGost3410NamedCurves.ConfigureCurve(new FpCurve(mod_p, ECGost3410NamedCurves.FromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD94"), ECGost3410NamedCurves.FromHex("A6"), mod_q, IECConstants.One, true));
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = ECGost3410NamedCurves.ConfigureBasepoint(curve, IECConstants.One, ECGost3410NamedCurves.FromHex("8D91E471E0989CDA27DF505A453F2B7635294F2DDF23E3B122ACC99C9E9F1E14"));
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * GostR3410-2001-CryptoPro-A (and GostR3410-2001-CryptoPro-XchA)
	 */
	internal static X9ECParametersHolder gostR3410_2001_CryptoPro_A;

	internal sealed class X9ECParametersHolder_2 : X9ECParametersHolder {
		internal X9ECParametersHolder_2() {
		}

		protected override ECCurve CreateCurve() {
			BigInteger mod_p = ECGost3410NamedCurves.FromHex("8000000000000000000000000000000000000000000000000000000000000C99");
			BigInteger mod_q = ECGost3410NamedCurves.FromHex("800000000000000000000000000000015F700CFFF1A624E5E497161BCC8A198F");
			return ECGost3410NamedCurves.ConfigureCurve(new FpCurve(mod_p, ECGost3410NamedCurves.FromHex("8000000000000000000000000000000000000000000000000000000000000C96"), ECGost3410NamedCurves.FromHex("3E1AF419A269A5F866A7D3C25C3DF80AE979259373FF2B182F49D4CE7E1BBC8B"), mod_q, IECConstants.One, true));
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = ECGost3410NamedCurves.ConfigureBasepoint(curve, IECConstants.One, ECGost3410NamedCurves.FromHex("3FA8124359F96680B83D1C3EB2C070E5C545C9858D03ECFB744BF8D717717EFC"));
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * GostR3410-2001-CryptoPro-B
	 */
	internal static X9ECParametersHolder gostR3410_2001_CryptoPro_B;

	internal sealed class X9ECParametersHolder_3 : X9ECParametersHolder {
		internal X9ECParametersHolder_3() {
		}

		protected override ECCurve CreateCurve() {
			BigInteger mod_p = ECGost3410NamedCurves.FromHex("9B9F605F5A858107AB1EC85E6B41C8AACF846E86789051D37998F7B9022D759B");
			BigInteger mod_q = ECGost3410NamedCurves.FromHex("9B9F605F5A858107AB1EC85E6B41C8AA582CA3511EDDFB74F02F3A6598980BB9");
			return ECGost3410NamedCurves.ConfigureCurve(new FpCurve(mod_p, ECGost3410NamedCurves.FromHex("9B9F605F5A858107AB1EC85E6B41C8AACF846E86789051D37998F7B9022D7598"), ECGost3410NamedCurves.FromHex("805A"), mod_q, IECConstants.One, true));
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = ECGost3410NamedCurves.ConfigureBasepoint(curve, IECConstants.Zero, ECGost3410NamedCurves.FromHex("41ECE55743711A8C3CBF3783CD08C0EE4D4DC440D4641A8F366E550DFDB3BB67"));
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * GostR3410-2001-CryptoPro-C
	 */
	internal static X9ECParametersHolder gostR3410_2001_CryptoPro_C;

	internal sealed class X9ECParametersHolder_4 : X9ECParametersHolder {
		internal X9ECParametersHolder_4() {
		}

		protected override ECCurve CreateCurve() {
			BigInteger mod_p = ECGost3410NamedCurves.FromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97");
			BigInteger mod_q = ECGost3410NamedCurves.FromHex("400000000000000000000000000000000FD8CDDFC87B6635C115AF556C360C67");
			return ECGost3410NamedCurves.ConfigureCurve(new FpCurve(mod_p, ECGost3410NamedCurves.FromHex("C2173F1513981673AF4892C23035A27CE25E2013BF95AA33B22C656F277E7335"), ECGost3410NamedCurves.FromHex("295F9BAE7428ED9CCC20E7C359A9D41A22FCCD9108E17BF7BA9337A6F8AE9513"), mod_q, IECConstants.Four, true));
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = ECGost3410NamedCurves.ConfigureBasepoint(curve, ECGost3410NamedCurves.FromHex("91E38443A5E82C0D880923425712B2BB658B9196932E02C78B2582FE742DAA28"), ECGost3410NamedCurves.FromHex("32879423AB1A0375895786C4BB46E9565FDE0B5344766740AF268ADB32322E5C"));
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * Tc26-Gost-3410-12-256-paramSetA
	 */
	internal static X9ECParametersHolder id_tc26_gost_3410_12_256_paramSetA;

	internal sealed class X9ECParametersHolder_5 : X9ECParametersHolder {
		internal X9ECParametersHolder_5() {
		}

		protected override ECCurve CreateCurve() {
			BigInteger mod_p = ECGost3410NamedCurves.FromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC7");
			BigInteger mod_q = ECGost3410NamedCurves.FromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF27E69532F48D89116FF22B8D4E0560609B4B38ABFAD2B85DCACDB1411F10B275");
			return ECGost3410NamedCurves.ConfigureCurve(new FpCurve(mod_p, ECGost3410NamedCurves.FromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC4"), ECGost3410NamedCurves.FromHex("E8C2505DEDFC86DDC1BD0B2B6667F1DA34B82574761CB0E879BD081CFD0B6265EE3CB090F30D27614CB4574010DA90DD862EF9D4EBEE4761503190785A71C760"), mod_q, IECConstants.One, true));
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = ECGost3410NamedCurves.ConfigureBasepoint(curve, IECConstants.Three, ECGost3410NamedCurves.FromHex("7503CFE87A836AE3A61B8816E25450E6CE5E1C93ACF1ABC1778064FDCBEFA921DF1626BE4FD036E93D75E6A50E3A41E98028FE5FC235F5B889A589CB5215F2A4"));
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * Tc26-Gost-3410-12-512-paramSetA
	 */
	internal static X9ECParametersHolder id_tc26_gost_3410_12_512_paramSetA;

	internal sealed class X9ECParametersHolder_6 : X9ECParametersHolder {
		internal X9ECParametersHolder_6() {
		}

		protected override ECCurve CreateCurve() {
			BigInteger mod_p = ECGost3410NamedCurves.FromHex("8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006F");
			BigInteger mod_q = ECGost3410NamedCurves.FromHex("800000000000000000000000000000000000000000000000000000000000000149A1EC142565A545ACFDB77BD9D40CFA8B996712101BEA0EC6346C54374F25BD");
			return ECGost3410NamedCurves.ConfigureCurve(new FpCurve(mod_p, ECGost3410NamedCurves.FromHex("8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006C"), ECGost3410NamedCurves.FromHex("687D1B459DC841457E3E06CF6F5E2517B97C7D614AF138BCBF85DC806C4B289F3E965D2DB1416D217F8B276FAD1AB69C50F78BEE1FA3106EFB8CCBC7C5140116"), mod_q, IECConstants.One, true));
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = ECGost3410NamedCurves.ConfigureBasepoint(curve, IECConstants.Two, ECGost3410NamedCurves.FromHex("1A8F7EDA389B094C2C071E3647A8940F3C123B697578C213BE6DD9E6C8EC7335DCB228FD1EDF4A39152CBCAAF8C0398828041055F94CEEEC7E21340780FE41BD"));
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * Tc26-Gost-3410-12-512-paramSetB
	 */
	internal static X9ECParametersHolder id_tc26_gost_3410_12_512_paramSetB;

	internal sealed class X9ECParametersHolder_7 : X9ECParametersHolder {
		internal X9ECParametersHolder_7() {
		}

		protected override ECCurve CreateCurve() {
			BigInteger mod_p = ECGost3410NamedCurves.FromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC7");
			BigInteger mod_q = ECGost3410NamedCurves.FromHex("3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC98CDBA46506AB004C33A9FF5147502CC8EDA9E7A769A12694623CEF47F023ED");
			return ECGost3410NamedCurves.ConfigureCurve(new FpCurve(mod_p, ECGost3410NamedCurves.FromHex("DC9203E514A721875485A529D2C722FB187BC8980EB866644DE41C68E143064546E861C0E2C9EDD92ADE71F46FCF50FF2AD97F951FDA9F2A2EB6546F39689BD3"), ECGost3410NamedCurves.FromHex("B4C4EE28CEBC6C2C8AC12952CF37F16AC7EFB6A9F69F4B57FFDA2E4F0DE5ADE038CBC2FFF719D2C18DE0284B8BFEF3B52B8CC7A5F5BF0A3C8D2319A5312557E1"), mod_q, IECConstants.Four, true));
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = ECGost3410NamedCurves.ConfigureBasepoint(curve, ECGost3410NamedCurves.FromHex("E2E31EDFC23DE7BDEBE241CE593EF5DE2295B7A9CBAEF021D385F7074CEA043AA27272A7AE602BF2A7B9033DB9ED3610C6FB85487EAE97AAC5BC7928C1950148"), ECGost3410NamedCurves.FromHex("F5CE40D95B5EB899ABBCCFF5911CB8577939804D6527378B8C108C3D2090FF9BE18E2D33E3021ED2EF32D85822423B6304F726AA854BAE07D0396E9A9ADDC40F"));
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * Tc26-Gost-3410-12-512-paramSetC
	 */
	internal static X9ECParametersHolder id_tc26_gost_3410_12_512_paramSetC;

	internal static readonly Hashtable<object, object> objIds;

	internal static readonly Hashtable<object, object> curves;

	internal static readonly Hashtable<object, object> names;

	internal static void DefineCurve(string name, DerObjectIdentifier oid, X9ECParametersHolder holder) {
		objIds.Put(name, oid);
		names.Put(oid, name);
		curves.Put(oid, holder);
	}

	public static X9ECParameters GetByNameX9(string name) {
		DerObjectIdentifier oid = GetOid(name);
		return oid == null ? null : GetByOIDX9(oid);
	}

	public static X9ECParametersHolder GetByNameLazy(string name) {
		DerObjectIdentifier oid = GetOid(name);
		return oid == null ? null : GetByOidLazy(oid);
	}

	public static X9ECParameters GetByOIDX9(DerObjectIdentifier oid) {
		X9ECParametersHolder holder = GetByOidLazy(oid);
		return holder == null ? null : holder.Parameters;
	}

	public static X9ECParametersHolder GetByOidLazy(DerObjectIdentifier oid) {
		return (X9ECParametersHolder)curves.Get(oid);
	}

	public static DerObjectIdentifier GetOid(string name) {
		return (DerObjectIdentifier)objIds.Get(name);
	}

	/// <summary>return the named curve name represented by the given object identifier.</summary>
	public static string GetName(DerObjectIdentifier oid) {
		return (string)names.Get(oid);
	}

	/// <summary>
	/// returns an enumeration containing the name strings for parameters
	/// contained in this structure.
	/// </summary>
	public static System.Collections.Generic.IEnumerable<System.String> Names {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.String>(names.Elements());
		}
	}

	static ECGost3410NamedCurves() {
		gostR3410_2001_CryptoPro_A = new X9ECParametersHolder_1();
		gostR3410_2001_CryptoPro_B = new X9ECParametersHolder_2();
		gostR3410_2001_CryptoPro_C = new X9ECParametersHolder_3();
		id_tc26_gost_3410_12_256_paramSetA = new X9ECParametersHolder_4();
		id_tc26_gost_3410_12_512_paramSetA = new X9ECParametersHolder_5();
		id_tc26_gost_3410_12_512_paramSetB = new X9ECParametersHolder_6();
		id_tc26_gost_3410_12_512_paramSetC = new X9ECParametersHolder_7();
		objIds = new Hashtable<object, object>();
		curves = new Hashtable<object, object>();
		names = new Hashtable<object, object>();
		{
			DefineCurve("GostR3410-2001-CryptoPro-A", ICryptoProObjectIdentifiers.GostR3410x2001CryptoProA, gostR3410_2001_CryptoPro_A);
			DefineCurve("GostR3410-2001-CryptoPro-B", ICryptoProObjectIdentifiers.GostR3410x2001CryptoProB, gostR3410_2001_CryptoPro_B);
			DefineCurve("GostR3410-2001-CryptoPro-C", ICryptoProObjectIdentifiers.GostR3410x2001CryptoProC, gostR3410_2001_CryptoPro_C);
			DefineCurve("GostR3410-2001-CryptoPro-XchA", ICryptoProObjectIdentifiers.GostR3410x2001CryptoProXchA, gostR3410_2001_CryptoPro_A);
			DefineCurve("GostR3410-2001-CryptoPro-XchB", ICryptoProObjectIdentifiers.GostR3410x2001CryptoProXchB, gostR3410_2001_CryptoPro_C);
			DefineCurve("Tc26-Gost-3410-12-256-paramSetA", IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_256_paramSetA, id_tc26_gost_3410_12_256_paramSetA);
			DefineCurve("Tc26-Gost-3410-12-256-paramSetB", IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_256_paramSetB, gostR3410_2001_CryptoPro_A);
			DefineCurve("Tc26-Gost-3410-12-256-paramSetC", IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_256_paramSetC, gostR3410_2001_CryptoPro_B);
			DefineCurve("Tc26-Gost-3410-12-256-paramSetD", IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_256_paramSetD, gostR3410_2001_CryptoPro_C);
			DefineCurve("Tc26-Gost-3410-12-512-paramSetA", IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_512_paramSetA, id_tc26_gost_3410_12_512_paramSetA);
			DefineCurve("Tc26-Gost-3410-12-512-paramSetB", IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_512_paramSetB, id_tc26_gost_3410_12_512_paramSetB);
			DefineCurve("Tc26-Gost-3410-12-512-paramSetC", IRosstandartObjectIdentifiers.id_tc26_gost_3410_12_512_paramSetC, id_tc26_gost_3410_12_512_paramSetC);
		}
	}
}

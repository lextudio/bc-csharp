namespace Org.BouncyCastle.Asn1.GM;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using FpCurve = Org.BouncyCastle.Math.EC.FpCurve;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using Strings = Org.BouncyCastle.Utilities.Strings;
using WNafUtilities = Org.BouncyCastle.Math.EC.Multiplier.WNafUtilities;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;
using X9ECParametersHolder = Org.BouncyCastle.Asn1.X9.X9ECParametersHolder;
using X9ECPoint = Org.BouncyCastle.Asn1.X9.X9ECPoint;

/// <summary>Chinese standard GM named curves.</summary>
public partial class GMNamedCurves {
	private static X9ECPoint ConfigureBasepoint(ECCurve curve, string encoding) {
		X9ECPoint G = new X9ECPoint(curve, Hex.DecodeStrict(encoding));
		WNafUtilities.ConfigureBasepoint(G.Point);
		return G;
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
			BigInteger p = GMNamedCurves.FromHex("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF");
			BigInteger a = GMNamedCurves.FromHex("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC");
			BigInteger b = GMNamedCurves.FromHex("28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93");
			BigInteger n = GMNamedCurves.FromHex("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123");
			BigInteger h = BigInteger.ValueOf(1);
			return GMNamedCurves.ConfigureCurve(new FpCurve(p, a, b, n, h, true));
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = GMNamedCurves.ConfigureBasepoint(curve, "0432C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * SM2SysParams
	 */
	internal static X9ECParametersHolder sm2p256v1;

	internal sealed class X9ECParametersHolder_2 : X9ECParametersHolder {
		internal X9ECParametersHolder_2() {
		}

		protected override ECCurve CreateCurve() {
			BigInteger p = GMNamedCurves.FromHex("BDB6F4FE3E8B1D9E0DA8C0D46F4C318CEFE4AFE3B6B8551F");
			BigInteger a = GMNamedCurves.FromHex("BB8E5E8FBC115E139FE6A814FE48AAA6F0ADA1AA5DF91985");
			BigInteger b = GMNamedCurves.FromHex("1854BEBDC31B21B7AEFC80AB0ECD10D5B1B3308E6DBF11C1");
			BigInteger n = GMNamedCurves.FromHex("BDB6F4FE3E8B1D9E0DA8C0D40FC962195DFAE76F56564677");
			BigInteger h = BigInteger.ValueOf(1);
			return GMNamedCurves.ConfigureCurve(new FpCurve(p, a, b, n, h, true));
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = Curve;
			X9ECPoint G = GMNamedCurves.ConfigureBasepoint(curve, "044AD5F7048DE709AD51236DE65E4D4B482C836DC6E410664002BB3A02D4AAADACAE24817A4CA3A1B014B5270432DB27D2");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	internal static X9ECParametersHolder wapip192v1;

	internal static readonly Hashtable<object, object> objIds;

	internal static readonly Hashtable<object, object> curves;

	internal static readonly Hashtable<object, object> names;

	internal static void DefineCurve(string name, DerObjectIdentifier oid, X9ECParametersHolder holder) {
		objIds.Put(Strings.ToLowerCase(name), oid);
		names.Put(oid, name);
		curves.Put(oid, holder);
	}

	public static X9ECParameters GetByName(string name) {
		DerObjectIdentifier oid = GetOid(name);
		return oid == null ? null : GetByOid(oid);
	}

	public static X9ECParametersHolder GetByNameLazy(string name) {
		DerObjectIdentifier oid = GetOid(name);
		return oid == null ? null : GetByOidLazy(oid);
	}

	/// <summary>
	/// return the X9ECParameters object for the named curve represented by
	/// the passed in object identifier. Null if the curve isn't present.
	/// </summary>
	/// <param name="oid">an object identifier representing a named curve, if present.</param>
	public static X9ECParameters GetByOid(DerObjectIdentifier oid) {
		X9ECParametersHolder holder = GetByOidLazy(oid);
		return holder == null ? null : holder.Parameters;
	}

	public static X9ECParametersHolder GetByOidLazy(DerObjectIdentifier oid) {
		return (X9ECParametersHolder)curves.Get(oid);
	}

	/// <summary>
	/// return the object identifier signified by the passed in name. Null
	/// if there is no object identifier associated with name.
	/// </summary>
	/// <returns>the object identifier associated with name, if present.</returns>
	public static DerObjectIdentifier GetOid(string name) {
		return (DerObjectIdentifier)objIds.Get(Strings.ToLowerCase(name));
	}

	/// <summary>return the named curve name represented by the given object identifier.</summary>
	public static string GetName(DerObjectIdentifier oid) {
		return (string)names.Get(oid);
	}

	/// <summary>
	/// returns an enumeration containing the name strings for curves
	/// contained in this structure.
	/// </summary>
	public static System.Collections.Generic.IEnumerable<System.String> Names {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.String>(names.Elements());
		}
	}

	static GMNamedCurves() {
		sm2p256v1 = new X9ECParametersHolder_1();
		wapip192v1 = new X9ECParametersHolder_2();
		objIds = new Hashtable<object, object>();
		curves = new Hashtable<object, object>();
		names = new Hashtable<object, object>();
		{
			DefineCurve("wapip192v1", IGMObjectIdentifiers.wapip192v1, wapip192v1);
			DefineCurve("wapi192v1", IGMObjectIdentifiers.wapi192v1, wapip192v1);
			DefineCurve("sm2p256v1", IGMObjectIdentifiers.sm2p256v1, sm2p256v1);
		}
	}
}

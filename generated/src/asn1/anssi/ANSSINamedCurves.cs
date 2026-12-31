namespace Org.BouncyCastle.Asn1.Anssi;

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

/// <summary>ANSSI Elliptic curve table.</summary>
public partial class AnssiNamedCurves {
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
			BigInteger p = AnssiNamedCurves.FromHex("F1FD178C0B3AD58F10126DE8CE42435B3961ADBCABC8CA6DE8FCF353D86E9C03");
			BigInteger a = AnssiNamedCurves.FromHex("F1FD178C0B3AD58F10126DE8CE42435B3961ADBCABC8CA6DE8FCF353D86E9C00");
			BigInteger b = AnssiNamedCurves.FromHex("EE353FCA5428A9300D4ABA754A44C00FDFEC0C9AE4B1A1803075ED967B7BB73F");
			BigInteger n = AnssiNamedCurves.FromHex("F1FD178C0B3AD58F10126DE8CE42435B53DC67E140D2BF941FFDD459C6D655E1");
			BigInteger h = BigInteger.ValueOf(1);
			return AnssiNamedCurves.ConfigureCurve(new FpCurve(p, a, b, n, h, true));
		}

		protected override X9ECParameters CreateParameters() {
			byte[] S = null;
			ECCurve curve = CreateCurve();
			X9ECPoint G = AnssiNamedCurves.ConfigureBasepoint(curve, "04B6B3D4C356C139EB31183D4749D423958C27D2DCAF98B70164C97A2DD98F5CFF6142E0F7C8B204911F9271F0F3ECEF8C2701C307E8E4C9E183115A1554062CFB");
			return new X9ECParameters(curve, G, curve.Order, curve.Cofactor, S);
		}
	}

	/*
	 * FRP256v1
	 */
	internal static X9ECParametersHolder FRP256v1;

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

	static AnssiNamedCurves() {
		FRP256v1 = new X9ECParametersHolder_1();
		objIds = new Hashtable<object, object>();
		curves = new Hashtable<object, object>();
		names = new Hashtable<object, object>();
		{
			DefineCurve("FRP256v1", IAnssiObjectIdentifiers.FRP256v1, FRP256v1);
		}
	}
}

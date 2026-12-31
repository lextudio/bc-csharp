namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using AnssiNamedCurves = Org.BouncyCastle.Asn1.Anssi.AnssiNamedCurves;
using CryptlibObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Cryptlib.CryptlibObjectIdentifiers;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECGost3410NamedCurves = Org.BouncyCastle.Asn1.CryptoPro.ECGost3410NamedCurves;
using GMNamedCurves = Org.BouncyCastle.Asn1.GM.GMNamedCurves;
using NistNamedCurves = Org.BouncyCastle.Asn1.Nist.NistNamedCurves;
using SecNamedCurves = Org.BouncyCastle.Asn1.Sec.SecNamedCurves;
using TeleTrusTNamedCurves = Org.BouncyCastle.Asn1.TeleTrust.TeleTrusTNamedCurves;

/// <summary>A general class that reads all X9.62 style EC curve tables.</summary>
public partial class ECNamedCurveTable {
	/// <summary>
	/// return a X9ECParameters object representing the passed in named
	/// curve. The routine returns null if the curve is not present.
	/// </summary>
	/// <param name="name">the name of the curve requested</param>
	/// <returns>an X9ECParameters object or null if the curve is not available.</returns>
	public static X9ECParameters GetByName(string name) {
		X9ECParameters ecP = X962NamedCurves.GetByName(name);
		if (ecP == null) {
			ecP = SecNamedCurves.GetByName(name);
		}
		if (ecP == null) {
			ecP = NistNamedCurves.GetByName(name);
		}
		if (ecP == null) {
			ecP = TeleTrusTNamedCurves.GetByName(name);
		}
		if (ecP == null) {
			ecP = AnssiNamedCurves.GetByName(name);
		}
		if (ecP == null) {
			ecP = ECGost3410NamedCurves.GetByNameX9(name);
		}
		if (ecP == null) {
			ecP = GMNamedCurves.GetByName(name);
		}
		return ecP;
	}

	public static X9ECParametersHolder GetByNameLazy(string name) {
		X9ECParametersHolder holder = X962NamedCurves.GetByNameLazy(name);
		if (null == holder) {
			holder = SecNamedCurves.GetByNameLazy(name);
		}
		if (null == holder) {
			holder = NistNamedCurves.GetByNameLazy(name);
		}
		if (null == holder) {
			holder = TeleTrusTNamedCurves.GetByNameLazy(name);
		}
		if (null == holder) {
			holder = AnssiNamedCurves.GetByNameLazy(name);
		}
		if (null == holder) {
			holder = ECGost3410NamedCurves.GetByNameLazy(name);
		}
		if (null == holder) {
			holder = GMNamedCurves.GetByNameLazy(name);
		}
		return holder;
	}

	/// <summary>
	/// return the object identifier signified by the passed in name. Null
	/// if there is no object identifier associated with name.
	/// </summary>
	/// <returns>the object identifier associated with name, if present.</returns>
	public static DerObjectIdentifier GetOid(string name) {
		DerObjectIdentifier oid = X962NamedCurves.GetOid(name);
		if (oid == null) {
			oid = SecNamedCurves.GetOid(name);
		}
		if (oid == null) {
			oid = NistNamedCurves.GetOid(name);
		}
		if (oid == null) {
			oid = TeleTrusTNamedCurves.GetOid(name);
		}
		if (oid == null) {
			oid = AnssiNamedCurves.GetOid(name);
		}
		if (oid == null) {
			oid = ECGost3410NamedCurves.GetOid(name);
		}
		if (oid == null) {
			oid = GMNamedCurves.GetOid(name);
		}
		if (oid == null && name.Equals("curve25519")) {
			oid = CryptlibObjectIdentifiers.curvey25519;
		}
		return oid;
	}

	/// <summary>
	/// return a X9ECParameters object representing the passed in named
	/// curve.
	/// </summary>
	/// <param name="oid">the object id of the curve requested</param>
	/// <returns>a standard name for the curve.</returns>
	public static string GetName(DerObjectIdentifier oid) {
		string name = X962NamedCurves.GetName(oid);
		if (name == null) {
			name = SecNamedCurves.GetName(oid);
		}
		if (name == null) {
			name = NistNamedCurves.GetName(oid);
		}
		if (name == null) {
			name = TeleTrusTNamedCurves.GetName(oid);
		}
		if (name == null) {
			name = AnssiNamedCurves.GetName(oid);
		}
		if (name == null) {
			name = ECGost3410NamedCurves.GetName(oid);
		}
		if (name == null) {
			name = GMNamedCurves.GetName(oid);
		}
		if (name == null) {
			name = CustomNamedCurves.GetName(oid);
		}
		return name;
	}

	/// <summary>
	/// return a X9ECParameters object representing the passed in named
	/// curve.
	/// </summary>
	/// <param name="oid">the object id of the curve requested</param>
	/// <returns>an X9ECParameters object or null if the curve is not available.</returns>
	public static X9ECParameters GetByOid(DerObjectIdentifier oid) {
		X9ECParameters ecP = X962NamedCurves.GetByOid(oid);
		if (ecP == null) {
			ecP = SecNamedCurves.GetByOid(oid);
		}
		// NOTE: All the NIST curves are currently from SEC, so no point in redundant OID lookup
		if (ecP == null) {
			ecP = TeleTrusTNamedCurves.GetByOid(oid);
		}
		if (ecP == null) {
			ecP = AnssiNamedCurves.GetByOid(oid);
		}
		if (ecP == null) {
			ecP = ECGost3410NamedCurves.GetByOIDX9(oid);
		}
		if (ecP == null) {
			ecP = GMNamedCurves.GetByOid(oid);
		}
		return ecP;
	}

	public static X9ECParametersHolder GetByOidLazy(DerObjectIdentifier oid) {
		X9ECParametersHolder holder = X962NamedCurves.GetByOidLazy(oid);
		if (null == holder) {
			holder = SecNamedCurves.GetByOidLazy(oid);
		}
		// NOTE: All the NIST curves are currently from SEC, so no point in redundant OID lookup
		if (null == holder) {
			holder = TeleTrusTNamedCurves.GetByOidLazy(oid);
		}
		if (null == holder) {
			holder = AnssiNamedCurves.GetByOidLazy(oid);
		}
		if (null == holder) {
			holder = ECGost3410NamedCurves.GetByOidLazy(oid);
		}
		if (null == holder) {
			holder = GMNamedCurves.GetByOidLazy(oid);
		}
		return holder;
	}

	/// <summary>return an enumeration of the names of the available curves.</summary>
	/// <returns>an enumeration of the names of the available curves.</returns>
	public static System.Collections.Generic.IEnumerable<System.String> Names {
		get {
			Vector<object> v = new Vector<object>();
			AddEnumeration(v, Org.BouncyCastle.Sharpen.NetCollections.From(X962NamedCurves.Names, (Enumeration<object>)null));
			AddEnumeration(v, Org.BouncyCastle.Sharpen.NetCollections.From(SecNamedCurves.Names, (Enumeration<object>)null));
			AddEnumeration(v, Org.BouncyCastle.Sharpen.NetCollections.From(NistNamedCurves.Names, (Enumeration<object>)null));
			AddEnumeration(v, Org.BouncyCastle.Sharpen.NetCollections.From(TeleTrusTNamedCurves.Names, (Enumeration<object>)null));
			AddEnumeration(v, Org.BouncyCastle.Sharpen.NetCollections.From(AnssiNamedCurves.Names, (Enumeration<object>)null));
			AddEnumeration(v, Org.BouncyCastle.Sharpen.NetCollections.From(ECGost3410NamedCurves.Names, (Enumeration<object>)null));
			AddEnumeration(v, Org.BouncyCastle.Sharpen.NetCollections.From(GMNamedCurves.Names, (Enumeration<object>)null));
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.String>(v.Elements());
		}
	}

	private static void AddEnumeration(Vector<object> v, Enumeration<object> e) {
		while (e.HasMoreElements()) {
			v.AddElement(e.NextElement());
		}
	}
}

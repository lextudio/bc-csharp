namespace Org.BouncyCastle.Asn1.Nist;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using SecNamedCurves = Org.BouncyCastle.Asn1.Sec.SecNamedCurves;
using ISecObjectIdentifiers = Org.BouncyCastle.Asn1.Sec.ISecObjectIdentifiers;
using Strings = Org.BouncyCastle.Utilities.Strings;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;
using X9ECParametersHolder = Org.BouncyCastle.Asn1.X9.X9ECParametersHolder;

/// <summary>Utility class for fetching curves using their NIST names as published in FIPS-PUB 186-3</summary>
public partial class NistNamedCurves {
	internal static readonly Hashtable<object, object> objIds;

	internal static readonly Hashtable<object, object> names;

	internal static void DefineCurve(string name, DerObjectIdentifier oid) {
		objIds.Put(name, oid);
		names.Put(oid, name);
	}

	public static X9ECParameters GetByName(string name) {
		DerObjectIdentifier oid = GetOid(name);
		return null != oid ? SecNamedCurves.GetByOid(oid) : null;
	}

	public static X9ECParametersHolder GetByNameLazy(string name) {
		DerObjectIdentifier oid = GetOid(name);
		return null != oid ? SecNamedCurves.GetByOidLazy(oid) : null;
	}

	/// <summary>
	/// return the X9ECParameters object for the named curve represented by
	/// the passed in object identifier. Null if the curve isn't present.
	/// </summary>
	/// <param name="oid">an object identifier representing a named curve, if present.</param>
	public static X9ECParameters GetByOid(DerObjectIdentifier oid) {
		return names.ContainsKey(oid) ? SecNamedCurves.GetByOid(oid) : null;
	}

	public static X9ECParametersHolder GetByOidLazy(DerObjectIdentifier oid) {
		return names.ContainsKey(oid) ? SecNamedCurves.GetByOidLazy(oid) : null;
	}

	/// <summary>
	/// return the object identifier signified by the passed in name. Null
	/// if there is no object identifier associated with name.
	/// </summary>
	/// <returns>the object identifier associated with name, if present.</returns>
	public static DerObjectIdentifier GetOid(string name) {
		return (DerObjectIdentifier)objIds.Get(Strings.ToUpperCase(name));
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
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.String>(objIds.Keys());
		}
	}

	static NistNamedCurves() {
		objIds = new Hashtable<object, object>();
		names = new Hashtable<object, object>();
		{
			DefineCurve("B-571", ISecObjectIdentifiers.SecT571r1);
			DefineCurve("B-409", ISecObjectIdentifiers.SecT409r1);
			DefineCurve("B-283", ISecObjectIdentifiers.SecT283r1);
			DefineCurve("B-233", ISecObjectIdentifiers.SecT233r1);
			DefineCurve("B-163", ISecObjectIdentifiers.SecT163r2);
			DefineCurve("K-571", ISecObjectIdentifiers.SecT571k1);
			DefineCurve("K-409", ISecObjectIdentifiers.SecT409k1);
			DefineCurve("K-283", ISecObjectIdentifiers.SecT283k1);
			DefineCurve("K-233", ISecObjectIdentifiers.SecT233k1);
			DefineCurve("K-163", ISecObjectIdentifiers.SecT163k1);
			DefineCurve("P-521", ISecObjectIdentifiers.SecP521r1);
			DefineCurve("P-384", ISecObjectIdentifiers.SecP384r1);
			DefineCurve("P-256", ISecObjectIdentifiers.SecP256r1);
			DefineCurve("P-224", ISecObjectIdentifiers.SecP224r1);
			DefineCurve("P-192", ISecObjectIdentifiers.SecP192r1);
		}
	}
}

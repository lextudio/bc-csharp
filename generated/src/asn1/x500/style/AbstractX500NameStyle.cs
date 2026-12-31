namespace Org.BouncyCastle.Asn1.X500.Style;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1ParsingException = Org.BouncyCastle.Asn1.Asn1ParsingException;
using AttributeTypeAndValue = Org.BouncyCastle.Asn1.X500.AttributeTypeAndValue;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;
using IX500NameStyle = Org.BouncyCastle.Asn1.X500.IX500NameStyle;
using Rdn = Org.BouncyCastle.Asn1.X500.Rdn;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>
/// This class provides some default behavior and common implementation for a
/// X500NameStyle. It should be easily extendable to support implementing the
/// desired X500NameStyle.
/// </summary>
public abstract partial class AbstractX500NameStyle : IX500NameStyle {
	/// <summary>Tool function to shallow copy a Hashtable.</summary>
	/// <param name="paramsMap">table to copy</param>
	/// <returns>the copy of the table</returns>
	public static Hashtable<object, object> CopyHashTable(Hashtable<object, object> paramsMap) {
		Hashtable<object, object> newTable = new Hashtable<object, object>();
		Enumeration<object> keys = paramsMap.Keys();
		while (keys.HasMoreElements()) {
			object key = keys.NextElement();
			newTable.Put(key, paramsMap.Get(key));
		}
		return newTable;
	}

	private int CalcHashCode(Asn1Encodable enc) {
		string value = IetfUtilities.CanonicalString(enc);
		return value.GetHashCode();
	}

	public virtual int CalculateHashCode(X500Name name) {
		int hashCodeValue = 0;
		Rdn[] rdns = name.RDNs;
		// this needs to be order independent, like equals
		for (int i = 0; i != rdns.Length; i++) {
			if (rdns[i].IsMultiValued) {
				AttributeTypeAndValue[] atv = rdns[i].TypesAndValues;
				for (int j = 0; j != atv.Length; j++) {
					hashCodeValue ^= atv[j].Type.GetHashCode();
					hashCodeValue ^= CalcHashCode(atv[j].Value);
				}
			}
			else {
				// an RDN decoded from an empty SET has no first element - areEqual below and
				// IETFUtils.appendRDN both guard for that, this was the one copy of the check
				// that did not, so hashCode() was the only one of the three that threw
				AttributeTypeAndValue first = rdns[i].First;
				if (first != null) {
					hashCodeValue ^= first.Type.GetHashCode();
					hashCodeValue ^= CalcHashCode(first.Value);
				}
			}
		}
		return hashCodeValue;
	}

	/// <summary>
	/// For all string values starting with '#' is assumed, that these are
	/// already valid ASN.1 objects encoded in hex.
	/// </summary>
	/// <param name="oid">the DN name of the value.</param>
	/// <param name="value">the String representation of the value.</param>
	/// <remarks>
	/// <para>
	/// All other string values are send to
	/// <see cref="AbstractX500NameStyle.EncodeStringValue"/>.
	/// </para>
	/// Subclasses should overwrite
	/// <see cref="AbstractX500NameStyle.EncodeStringValue"/>
	/// to change the encoding of specific types.
	/// </remarks>
	public virtual Asn1Encodable StringToValue(DerObjectIdentifier oid, string value) {
		if (value.Length != 0 && value[0] == '#') {
			try {
				return IetfUtilities.ValueFromHexString(value, 1);
			}
			catch (System.IO.IOException e) {
				throw new Asn1ParsingException("can't recode value for oid " + oid.Id);
			}
		}
		if (value.Length != 0 && value[0] == '\\') {
			value = value.Substring(1);
		}
		return EncodeStringValue(oid, value);
	}

	/// <summary>Encoded every value into a UTF8String.</summary>
	/// <param name="oid">the DN oid of the value</param>
	/// <param name="value">the String representation of the value</param>
	/// <returns>a the value encoded into a ASN.1 object. Never returns <c>null</c>.</returns>
	/// <remarks>
	/// Subclasses should overwrite
	/// this method to change the encoding of specific types.
	/// </remarks>
	protected virtual Asn1Encodable EncodeStringValue(DerObjectIdentifier oid, string value) {
		return new DerUtf8String(value);
	}

	/// <summary>
	/// Two names are equal when they carry the same multiset of RDNs, each RDN compared by
	/// <see cref="AbstractX500NameStyle.RdnAreEqual"/>. The RDNs are first compared position by position, in the
	/// order they appear or, when the first attribute types differ, in reverse (the usual two
	/// encodings of one name); only when that fails are the two multisets compared, by sorting
	/// the canonical form of every RDN once, so a name reached from untrusted data costs
	/// n log n in its number of RDNs rather than the n squared of a pairwise search. A subclass
	/// that overrides rdnAreEqual is consulted on the positional pass; the multiset pass compares
	/// the canonical forms of <see cref="IetfUtilities.CanonicalString"/>.
	/// </summary>
	public virtual bool AreEqual(X500Name name1, X500Name name2) {
		if (name1.Size() != name2.Size()) {
			return false;
		}
		Rdn[] rdns1 = name1.RDNs;
		Rdn[] rdns2 = name2.RDNs;
		int count = rdns1.Length;
		if (count == 0) {
			return true;
		}
		bool reverse = false;
		AttributeTypeAndValue first1 = rdns1[0].First;
		AttributeTypeAndValue first2 = rdns2[0].First;
		if (first1 != null && first2 != null) {
			reverse = !first1.Type.Equals(first2.Type);
			// guess forward
		}
		bool positional = true;
		for (int i = 0; i != count && positional; i++) {
			positional = RdnAreEqual(rdns1[i], rdns2[reverse ? count - 1 - i : i]);
		}
		if (positional) {
			return true;
		}
		// the same RDNs in some other order: sort each side's canonical forms and compare in step
		AbstractX500NameStyle.RdnKey[] keys1 = CanonicalKeys(rdns1);
		AbstractX500NameStyle.RdnKey[] keys2 = CanonicalKeys(rdns2);
		Arrays.Sort(keys1);
		Arrays.Sort(keys2);
		for (int i = 0; i != count; i++) {
			if (keys1[i].CompareTo(keys2[i]) != 0) {
				return false;
			}
		}
		return true;
	}

	private static AbstractX500NameStyle.RdnKey[] CanonicalKeys(Rdn[] rdns) {
		AbstractX500NameStyle.RdnKey[] keys = new AbstractX500NameStyle.RdnKey[rdns.Length];
		for (int i = 0; i != rdns.Length; i++) {
			keys[i] = new AbstractX500NameStyle.RdnKey(rdns[i]);
		}
		return keys;
	}

	/// <summary>
	/// The canonical form of one RDN: its attribute types and canonical values in order, the
	/// relation IETFUtils.rDNAreEqual applies, held as separate strings so no delimiter can be
	/// confused with value content.
	/// </summary>
	internal sealed partial class RdnKey : Comparable<object> {
		internal readonly string[] types;

		internal readonly string[] values;

		internal RdnKey(Rdn rdn) {
			AttributeTypeAndValue[] atvs = rdn.TypesAndValues;
			types = new string[atvs.Length];
			values = new string[atvs.Length];
			for (int i = 0; i != atvs.Length; i++) {
				types[i] = atvs[i].Type.Id;
				values[i] = IetfUtilities.CanonicalString(atvs[i].Value);
			}
		}

		public int CompareTo(object o) {
			AbstractX500NameStyle.RdnKey other = (AbstractX500NameStyle.RdnKey)o;
			if (types.Length != other.types.Length) {
				return types.Length < other.types.Length ? -1 : 1;
			}
			for (int i = 0; i != types.Length; i++) {
				int cmp = types[i].CompareToOrdinal(other.types[i]);
				if (cmp != 0) {
					return cmp;
				}
				cmp = values[i].CompareToOrdinal(other.values[i]);
				if (cmp != 0) {
					return cmp;
				}
			}
			return 0;
		}
	}

	protected virtual bool RdnAreEqual(Rdn rdn1, Rdn rdn2) {
		return IetfUtilities.RdnAreEqual(rdn1, rdn2);
	}

	public abstract DerObjectIdentifier AttrNameToOID(string a0);

	public abstract Rdn[] FromString(string a0);

	public abstract string[] OidToAttrNames(DerObjectIdentifier a0);

	public abstract string OidToDisplayName(DerObjectIdentifier a0);

	public abstract string ToString(X500Name a0);
}

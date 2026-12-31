namespace Org.BouncyCastle.Asn1.X500;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSet = Org.BouncyCastle.Asn1.DerSet;

/// <summary>Holding class for a single Relative Distinguished Name (RDN).</summary>
public partial class Rdn : Asn1Encodable {
	private Asn1Set values;

	private Rdn(Asn1Set values) {
		// TODO Require minimum size of 1?
		this.values = values;
	}

	/// <summary>Create a single valued RDN.</summary>
	/// <param name="oid">RDN type.</param>
	/// <param name="value">RDN value.</param>
	public Rdn(DerObjectIdentifier oid, Asn1Encodable value) : this(new AttributeTypeAndValue(oid, value)) {
	}

	public Rdn(AttributeTypeAndValue attrTAndV) {
		this.values = new DerSet(attrTAndV);
	}

	/// <summary>Create a multi-valued RDN.</summary>
	/// <param name="aAndVs">attribute type/value pairs making up the RDN</param>
	public Rdn(AttributeTypeAndValue[] aAndVs) {
		this.values = new DerSet(aAndVs);
	}

	public static Rdn GetInstance(object obj) {
		if (obj is Rdn) {
			return (Rdn)obj;
		}
		else if (obj != null) {
			return new Rdn(Asn1Set.GetInstance(obj));
		}
		return null;
	}

	public static Rdn GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new Rdn(Asn1Set.GetInstance(taggedObject, declaredExplicit));
	}

	public virtual bool IsMultiValued {
		get {
			return this.values.Count > 1;
		}
	}

	/// <summary>Return the number of AttributeTypeAndValue objects in this RDN,</summary>
	/// <returns>size of RDN, greater than 1 if multi-valued.</returns>
	public virtual int Count {
		get {
			return this.values.Count;
		}
	}

	public virtual AttributeTypeAndValue First {
		get {
			if (this.values.Count == 0) {
				return null;
			}
			return AttributeTypeAndValue.GetInstance(this.values.GetObjectAt(0));
		}
	}

	public virtual AttributeTypeAndValue[] TypesAndValues {
		get {
			AttributeTypeAndValue[] tmp = new AttributeTypeAndValue[values.Count];
			for (int i = 0; i != tmp.Length; i++) {
				tmp[i] = AttributeTypeAndValue.GetInstance(values.GetObjectAt(i));
			}
			return tmp;
		}
	}

	internal virtual int CollectAttributeTypes(DerObjectIdentifier[] oids, int oidsOff) {
		int count = values.Count;
		for (int i = 0; i < count; ++i) {
			AttributeTypeAndValue attr = AttributeTypeAndValue.GetInstance(values.GetObjectAt(i));
			oids[oidsOff + i] = attr.Type;
		}
		return count;
	}

	internal virtual bool ContainsAttributeType(DerObjectIdentifier attributeType) {
		int count = values.Count;
		for (int i = 0; i < count; ++i) {
			AttributeTypeAndValue attr = AttributeTypeAndValue.GetInstance(values.GetObjectAt(i));
			if (attr.Type.Equals(attributeType)) {
				return true;
			}
		}
		return false;
	}

	/// <summary>
	/// <code>
	/// RelativeDistinguishedName ::=
	///                     SET OF AttributeTypeAndValue
	///
	/// AttributeTypeAndValue ::= SEQUENCE {
	///        type     AttributeType,
	///        value    AttributeValue }
	/// </code>
	/// </summary>
	/// <returns>this object as its ASN1Primitive type</returns>
	public override Asn1Object ToAsn1Object() {
		return values;
	}
}

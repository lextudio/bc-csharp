namespace Org.BouncyCastle.Asn1.X500;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using BCStyle = Org.BouncyCastle.Asn1.X500.Style.BCStyle;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>A builder class for making X.500 Name objects.</summary>
public partial class X500NameBuilder {
	private IX500NameStyle style;

	private Vector<object> rdns = new Vector<object>();

	/// <summary>Constructor using the default style (BCStyle).</summary>
	public X500NameBuilder() : this(BCStyle.INSTANCE) {
	}

	/// <summary>Constructor using a specified style.</summary>
	/// <param name="style">the X500NameStyle for string to DN conversion.</param>
	public X500NameBuilder(IX500NameStyle style) {
		this.style = style;
	}

	public virtual IX500NameStyle Style {
		get {
			return style;
		}
	}

	/// <summary>Add an RDN based on a single OID and a string representation of its value.</summary>
	/// <param name="oid">the OID for this RDN.</param>
	/// <param name="value">the string representation of the value the OID refers to.</param>
	/// <returns>the current builder instance.</returns>
	public virtual X500NameBuilder AddRDN(DerObjectIdentifier oid, string value) {
		this.AddRDN(oid, style.StringToValue(oid, value));
		return this;
	}

	/// <summary>Add an RDN based on a single OID and an ASN.1 value.</summary>
	/// <param name="oid">the OID for this RDN.</param>
	/// <param name="value">the ASN.1 value the OID refers to.</param>
	/// <returns>the current builder instance.</returns>
	public virtual X500NameBuilder AddRDN(DerObjectIdentifier oid, Asn1Encodable value) {
		rdns.AddElement(new Rdn(oid, value));
		return this;
	}

	/// <summary>Add an RDN based on the passed in AttributeTypeAndValue.</summary>
	/// <param name="attrTAndV">the AttributeTypeAndValue to build the RDN from.</param>
	/// <returns>the current builder instance.</returns>
	public virtual X500NameBuilder AddRDN(AttributeTypeAndValue attrTAndV) {
		rdns.AddElement(new Rdn(attrTAndV));
		return this;
	}

	/// <summary>Add a multi-valued RDN made up of the passed in OIDs and associated string values.</summary>
	/// <param name="oids">the OIDs making up the RDN.</param>
	/// <param name="values">the string representation of the values the OIDs refer to.</param>
	/// <returns>the current builder instance.</returns>
	public virtual X500NameBuilder AddMultiValuedRDN(DerObjectIdentifier[] oids, string[] values) {
		Asn1Encodable[] vals = new Asn1Encodable[values.Length];
		for (int i = 0; i != vals.Length; i++) {
			vals[i] = style.StringToValue(oids[i], values[i]);
		}
		return AddMultiValuedRDN(oids, vals);
	}

	/// <summary>Add a multi-valued RDN made up of the passed in OIDs and associated ASN.1 values.</summary>
	/// <param name="oids">the OIDs making up the RDN.</param>
	/// <param name="values">the ASN.1 values the OIDs refer to.</param>
	/// <returns>the current builder instance.</returns>
	public virtual X500NameBuilder AddMultiValuedRDN(DerObjectIdentifier[] oids, Asn1Encodable[] values) {
		AttributeTypeAndValue[] avs = new AttributeTypeAndValue[oids.Length];
		for (int i = 0; i != oids.Length; i++) {
			avs[i] = new AttributeTypeAndValue(oids[i], values[i]);
		}
		return AddMultiValuedRDN(avs);
	}

	/// <summary>Add an RDN based on the passed in AttributeTypeAndValues.</summary>
	/// <param name="attrTAndVs">the AttributeTypeAndValues to build the RDN from.</param>
	/// <returns>the current builder instance.</returns>
	public virtual X500NameBuilder AddMultiValuedRDN(AttributeTypeAndValue[] attrTAndVs) {
		rdns.AddElement(new Rdn(attrTAndVs));
		return this;
	}

	/// <summary>Build an X.500 name for the current builder state.</summary>
	/// <returns>a new X.500 name.</returns>
	public virtual X500Name Build() {
		return new X500Name(style, BuildRDNs());
	}

	public virtual Rdn[] BuildRDNs() {
		Rdn[] vals = new Rdn[rdns.Size()];
		for (int i = 0; i != vals.Length; i++) {
			vals[i] = (Rdn)rdns.ElementAt(i);
		}
		return vals;
	}
}

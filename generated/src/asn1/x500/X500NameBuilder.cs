namespace Org.BouncyCastle.Asn1.X500;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using BCStyle = Org.BouncyCastle.Asn1.X500.Style.BCStyle;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * A builder class for making X.500 Name objects.
 */
public partial class X500NameBuilder {
	private IX500NameStyle style;

	private Vector<object> rdns = new Vector<object>();

	/*
	 * Constructor using the default style (BCStyle).
	 */
	public X500NameBuilder() : this(BCStyle.INSTANCE) {
	}

	/*
	 * Constructor using a specified style.
	 *
	 * @param style the X500NameStyle for string to DN conversion.
	 */
	public X500NameBuilder(IX500NameStyle style) {
		this.style = style;
	}

	public virtual IX500NameStyle GetStyle() {
		return style;
	}

	/*
	 * Add an RDN based on a single OID and a string representation of its value.
	 *
	 * @param oid the OID for this RDN.
	 * @param value the string representation of the value the OID refers to.
	 * @return the current builder instance.
	 */
	public virtual X500NameBuilder AddRDN(DerObjectIdentifier oid, string value) {
		this.AddRDN(oid, style.StringToValue(oid, value));
		return this;
	}

	/*
	 * Add an RDN based on a single OID and an ASN.1 value.
	 *
	 * @param oid the OID for this RDN.
	 * @param value the ASN.1 value the OID refers to.
	 * @return the current builder instance.
	 */
	public virtual X500NameBuilder AddRDN(DerObjectIdentifier oid, Asn1Encodable value) {
		rdns.AddElement(new Rdn(oid, value));
		return this;
	}

	/*
	 * Add an RDN based on the passed in AttributeTypeAndValue.
	 *
	 * @param attrTAndV the AttributeTypeAndValue to build the RDN from.
	 * @return the current builder instance.
	 */
	public virtual X500NameBuilder AddRDN(AttributeTypeAndValue attrTAndV) {
		rdns.AddElement(new Rdn(attrTAndV));
		return this;
	}

	/*
	 * Add a multi-valued RDN made up of the passed in OIDs and associated string values.
	 *
	 * @param oids the OIDs making up the RDN.
	 * @param values the string representation of the values the OIDs refer to.
	 * @return the current builder instance.
	 */
	public virtual X500NameBuilder AddMultiValuedRDN(DerObjectIdentifier[] oids, string[] values) {
		Asn1Encodable[] vals = new Asn1Encodable[values.Length];
		for (int i = 0; i != vals.Length; i++) {
			vals[i] = style.StringToValue(oids[i], values[i]);
		}
		return AddMultiValuedRDN(oids, vals);
	}

	/*
	 * Add a multi-valued RDN made up of the passed in OIDs and associated ASN.1 values.
	 *
	 * @param oids the OIDs making up the RDN.
	 * @param values the ASN.1 values the OIDs refer to.
	 * @return the current builder instance.
	 */
	public virtual X500NameBuilder AddMultiValuedRDN(DerObjectIdentifier[] oids, Asn1Encodable[] values) {
		AttributeTypeAndValue[] avs = new AttributeTypeAndValue[oids.Length];
		for (int i = 0; i != oids.Length; i++) {
			avs[i] = new AttributeTypeAndValue(oids[i], values[i]);
		}
		return AddMultiValuedRDN(avs);
	}

	/*
	 * Add an RDN based on the passed in AttributeTypeAndValues.
	 *
	 * @param attrTAndVs the AttributeTypeAndValues to build the RDN from.
	 * @return the current builder instance.
	 */
	public virtual X500NameBuilder AddMultiValuedRDN(AttributeTypeAndValue[] attrTAndVs) {
		rdns.AddElement(new Rdn(attrTAndVs));
		return this;
	}

	/*
	 * Build an X.500 name for the current builder state.
	 *
	 * @return a new X.500 name.
	 */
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

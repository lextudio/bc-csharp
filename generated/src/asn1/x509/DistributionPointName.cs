namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/// <summary>The DistributionPointName object.</summary>
/// <remarks>
/// <code>
/// DistributionPointName ::= CHOICE {
///     fullName                 [0] GeneralNames,
///     nameRelativeToCRLIssuer  [1] RelativeDistinguishedName
/// }
///
/// RelativeDistinguishedName ::= SET SIZE (1..MAX) OF AttributeTypeAndValue
/// </code>
/// Per RFC 5280 sec. 4.2.1.13, <c>nameRelativeToCRLIssuer</c> is a single
/// RelativeDistinguishedName (a SET of one or more attribute-type-and-value
/// pairs) — never a sequence of RDNs. When two attributes need to be carried
/// here they share one multi-valued RDN (e.g. <c>O=Bouncy+OU=Test</c>), not
/// two adjacent RDNs (e.g. <c>O=Bouncy,OU=Test</c>); the CHOICE branch is
/// decoded as an <see cref="Asn1Set"/> and a sequence-shaped
/// input is rejected. The full DN of the distribution point is formed by
/// appending this single RDN to the CRL issuer's RDNSequence (RFC 5280
/// sec. 5.2.5).
/// </remarks>
public partial class DistributionPointName : Asn1Encodable, IAsn1Choice {
	public const int FullName = 0;

	public const int NameRelativeToCrlIssuer = 1;

	public static DistributionPointName GetInstance(object obj) {
		if (obj == null || obj is DistributionPointName) {
			return (DistributionPointName)obj;
		}
		else if (obj is Asn1TaggedObject) {
			return new DistributionPointName((Asn1TaggedObject)obj);
		}
		throw new System.ArgumentException("unknown object in factory: " + obj.GetType().GetName());
	}

	public static DistributionPointName GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return GetInstance(Asn1Utilities.GetInstanceChoiceBaseObject(taggedObject, declaredExplicit, "DistributionPointName"));
	}

	public static DistributionPointName GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return GetInstance(Asn1Utilities.GetTaggedChoiceBaseObject(taggedObject, declaredExplicit, "DistributionPointName"));
	}

	private readonly Asn1Encodable name;

	private readonly int type;

	public DistributionPointName(int type, Asn1Encodable name) {
		this.type = type;
		this.name = name;
	}

	public DistributionPointName(GeneralNames name) : this(FullName, name) {
	}

	public DistributionPointName(Asn1TaggedObject obj) {
		this.type = obj.TagNo;
		if (obj.HasContextTag(FullName)) {
			this.name = GeneralNames.GetInstance(obj, false);
		}
		else if (obj.HasContextTag(NameRelativeToCrlIssuer)) {
			this.name = Asn1Set.GetInstance(obj, false);
		}
		else {
			throw new System.ArgumentException("unknown tag: " + Asn1Utilities.GetTagText(obj));
		}
	}

	/// <summary>Return the tag number applying to the underlying choice.</summary>
	/// <returns>the tag number for this point name.</returns>
	public virtual int Type {
		get {
			return this.type;
		}
	}

	/// <summary>Return the tagged object inside the distribution point name.</summary>
	/// <returns>the underlying choice item.</returns>
	public virtual Asn1Encodable Name {
		get {
			return (Asn1Encodable)name;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerTaggedObject(false, type, name);
	}

	public override string ToString() {
		string sep = global::Org.BouncyCastle.Utilities.Strings.LineSeparator();
		StringBuilder buf = new StringBuilder();
		buf.Append("DistributionPointName: [");
		buf.Append(sep);
		if (type == FullName) {
			AppendObject(buf, sep, "fullName", name.ToString());
		}
		else {
			AppendObject(buf, sep, "nameRelativeToCRLIssuer", name.ToString());
		}
		buf.Append("]");
		buf.Append(sep);
		return buf.ToString();
	}

	private void AppendObject(StringBuilder buf, string sep, string name, string value) {
		string indent = "    ";
		buf.Append(indent);
		buf.Append(name);
		buf.Append(":");
		buf.Append(sep);
		buf.Append(indent);
		buf.Append(indent);
		buf.Append(value);
		buf.Append(sep);
	}
}

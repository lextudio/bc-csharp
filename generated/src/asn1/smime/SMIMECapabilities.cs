namespace Org.BouncyCastle.Asn1.Smime;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Attribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;

/// <summary>Handler class for dealing with S/MIME Capabilities</summary>
public partial class SmimeCapabilities : Asn1Encodable {
	/// <summary>general preferences</summary>
	public static readonly DerObjectIdentifier PreferSignedData = IPkcsObjectIdentifiers.PreferSignedData;

	public static readonly DerObjectIdentifier CannotDecryptAny = IPkcsObjectIdentifiers.CannotDecryptAny;

	public static readonly DerObjectIdentifier SmimeCapabilitesVersions = IPkcsObjectIdentifiers.SmimeCapabilitiesVersions;

	/// <summary>encryption algorithms preferences</summary>
	public static readonly DerObjectIdentifier Aes256Cbc = INistObjectIdentifiers.IdAes256Cbc;

	public static readonly DerObjectIdentifier Aes192Cbc = INistObjectIdentifiers.IdAes192Cbc;

	public static readonly DerObjectIdentifier Aes128Cbc = INistObjectIdentifiers.IdAes128Cbc;

	public static readonly DerObjectIdentifier IdeaCbc = new DerObjectIdentifier("1.3.6.1.4.1.188.7.1.1.2");

	public static readonly DerObjectIdentifier Cast5Cbc = new DerObjectIdentifier("1.2.840.113533.7.66.10");

	public static readonly DerObjectIdentifier DesCbc = new DerObjectIdentifier("1.3.14.3.2.7");

	public static readonly DerObjectIdentifier DesEde3Cbc = IPkcsObjectIdentifiers.DesEde3Cbc;

	public static readonly DerObjectIdentifier RC2Cbc = IPkcsObjectIdentifiers.RC2Cbc;

	private Asn1Sequence capabilities;

	/// <summary>return an Attribute object from the given object.</summary>
	/// <param name="o">the object we want converted.</param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</remarks>
	public static SmimeCapabilities GetInstance(object o) {
		if (o == null || o is SmimeCapabilities) {
			return (SmimeCapabilities)o;
		}
		if (o is Asn1Sequence) {
			return new SmimeCapabilities((Asn1Sequence)o);
		}
		if (o is Attribute) {
			return new SmimeCapabilities((Asn1Sequence)((Attribute)o).AttrValues.GetObjectAt(0));
		}
		throw new System.ArgumentException("unknown object in factory: " + o.GetType().GetName());
	}

	public SmimeCapabilities(Asn1Sequence seq) {
		capabilities = seq;
	}

	/// <summary>
	/// returns a vector with 0 or more objects of all the capabilities
	/// matching the passed in capability OID. If the OID passed is null the
	/// entire set is returned.
	/// </summary>
	public virtual Vector<object> GetCapabilities(DerObjectIdentifier capability) {
		Enumeration<object> e = capabilities.Objects;
		Vector<object> list = new Vector<object>();
		if (capability == null) {
			while (e.HasMoreElements()) {
				SmimeCapability cap = SmimeCapability.GetInstance(e.NextElement());
				list.AddElement(cap);
			}
		}
		else {
			while (e.HasMoreElements()) {
				SmimeCapability cap = SmimeCapability.GetInstance(e.NextElement());
				if (capability.Equals(cap.CapabilityID)) {
					list.AddElement(cap);
				}
			}
		}
		return list;
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// SMIMECapabilities ::= SEQUENCE OF SMIMECapability
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return capabilities;
	}
}

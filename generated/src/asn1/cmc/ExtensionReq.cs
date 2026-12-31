namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using Extension = Org.BouncyCastle.Asn1.X509.Extension;

/// <summary>
/// <code>
///   ExtensionReq ::= SEQUENCE SIZE (1..MAX) OF Extension
/// </code>
/// </summary>
public partial class ExtensionReq : Asn1Encodable {
	private readonly Extension[] extensions;

	public static ExtensionReq GetInstance(object obj) {
		if (obj is ExtensionReq) {
			return (ExtensionReq)obj;
		}
		if (obj != null) {
			return new ExtensionReq(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static ExtensionReq GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Construct a ExtensionReq object containing one Extension.</summary>
	/// <param name="Extension">the Extension to be contained.</param>
	public ExtensionReq(Extension Extension) {
		this.extensions = new Extension[] { Extension };
	}

	public ExtensionReq(Extension[] extensions) {
		this.extensions = Utils.Clone(extensions);
	}

	private ExtensionReq(Asn1Sequence seq) {
		this.extensions = new Extension[seq.Count];
		for (int i = 0; i != seq.Count; i++) {
			extensions[i] = Extension.GetInstance(seq.GetObjectAt(i));
		}
	}

	public virtual Extension[] GetExtensions() {
		return Utils.Clone(extensions);
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(extensions);
	}
}

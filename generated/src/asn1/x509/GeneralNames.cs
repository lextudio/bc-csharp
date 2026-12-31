namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using Strings = Org.BouncyCastle.Utilities.Strings;

public partial class GeneralNames : Asn1Encodable {
	private readonly GeneralName[] names;

	private static GeneralName[] Copy(GeneralName[] names) {
		GeneralName[] result = new GeneralName[names.Length];
		JavaSystem.Arraycopy(names, 0, result, 0, names.Length);
		return result;
	}

	public static GeneralNames GetInstance(object obj) {
		if (obj is GeneralNames) {
			return (GeneralNames)obj;
		}
		if (obj != null) {
			return new GeneralNames(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static GeneralNames GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return new GeneralNames(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static GeneralNames FromExtensions(global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions, DerObjectIdentifier extOID) {
		Extensions extensions_ = Extensions.GetInstance(extensions);
		return GetInstance(Extensions.GetExtensionParsedValue(extensions_, extOID));
	}

	/// <summary>Construct a GeneralNames object containing one GeneralName.</summary>
	/// <param name="name">the name to be contained.</param>
	public GeneralNames(GeneralName name) {
		this.names = new GeneralName[] { name };
	}

	public GeneralNames(GeneralName[] names) {
		this.names = Copy(names);
	}

	private GeneralNames(Asn1Sequence seq) {
		this.names = new GeneralName[seq.Count];
		for (int i = 0; i != seq.Count; i++) {
			names[i] = GeneralName.GetInstance(seq.GetObjectAt(i));
		}
	}

	public virtual GeneralName[] Names {
		get {
			return Copy(names);
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// GeneralNames ::= SEQUENCE SIZE {1..MAX} OF GeneralName
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(names);
	}

	public override string ToString() {
		StringBuilder buf = new StringBuilder();
		string sep = Strings.LineSeparator();
		buf.Append("GeneralNames:");
		buf.Append(sep);
		for (int i = 0; i != names.Length; i++) {
			buf.Append("    ");
			buf.Append(names[i]);
			buf.Append(sep);
		}
		return buf.ToString();
	}
}

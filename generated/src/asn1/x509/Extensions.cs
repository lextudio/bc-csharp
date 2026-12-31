namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using Properties = Org.BouncyCastle.Utilities.Properties;

/// <summary>
/// <code>
///     Extensions        ::=   SEQUENCE SIZE (1..MAX) OF Extension
///
///     Extension         ::=   SEQUENCE {
///        extnId            EXTENSION.&amp;id ({ExtensionSet}),
///        critical          BOOLEAN DEFAULT FALSE,
///        extnValue         OCTET STRING }
/// </code>
/// </summary>
public partial class Extensions : Asn1Encodable {
	// keyed on the OID's string form: an ordered map keeps a block of extensions whose OIDs share a hash code linear to index
	private Map<object, object> extensions = new TreeMap<object, object>();

	private Vector<object> ordering = new Vector<object>();

	public static Extension GetExtension(Extensions extensions, DerObjectIdentifier oid) {
		return null == extensions ? null : extensions.GetExtension(oid);
	}

	public static global::Org.BouncyCastle.Asn1.Asn1Object GetExtensionParsedValue(Extensions extensions, DerObjectIdentifier oid) {
		return (global::Org.BouncyCastle.Asn1.Asn1Object)(null == extensions ? null : extensions.GetExtensionParsedValue(oid));
	}

	public static Asn1OctetString GetExtensionValue(Extensions extensions, DerObjectIdentifier oid) {
		return null == extensions ? null : extensions.GetExtensionValue(oid);
	}

	public static Extensions GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static Extensions GetInstance(object obj) {
		if (obj is Extensions) {
			return (Extensions)obj;
		}
		else if (obj != null) {
			return new Extensions(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>Constructor from ASN1Sequence.</summary>
	/// <remarks>
	/// The extensions are a list of constructed sequences, either with (OID, OctetString) or (OID, Boolean, OctetString)
	/// </remarks>
	private Extensions() {
		// used by reviewStructure() to drive parse() in collect-all mode;
		// the resulting instance is never published.
	}

	private Extensions(Asn1Sequence seq) {
		Parse(seq, null);
	}

	/// <summary>Base Constructor</summary>
	/// <param name="extension">a single extension.</param>
	public Extensions(Extension extension) {
		this.ordering.AddElement(extension.ExtnID);
		this.extensions.Put(extension.ExtnID.Id, extension);
	}

	/// <summary>Base Constructor</summary>
	/// <param name="extensions">an array of extensions.</param>
	public Extensions(Extension[] extensions) {
		if (extensions == null || extensions.Length == 0) {
			throw new System.ArgumentException("extension array cannot be null or empty");
		}
		for (int i = 0; i != extensions.Length; i++) {
			Extension ext = extensions[i];
			this.ordering.AddElement(ext.ExtnID);
			this.extensions.Put(ext.ExtnID.Id, ext);
		}
	}

	/// <summary>
	/// Re-run the parse of a candidate Extensions SEQUENCE collecting every problem the strict
	/// <c>getInstance(...)</c> path would have thrown (e.g. repeated extensions), instead of
	/// stopping at the first. The strict path and this share one parse method (see
	/// <c>parse</c>); only the error sink differs. Intended for diagnostic/reporting tooling
	/// (github #1508); it does not relax the repeated-extension rule (the
	/// "org.bouncycastle.x509.ignore_repeated_extensions" property still governs whether a
	/// repeat is a problem at all).
	/// </summary>
	/// <param name="seq">the candidate Extensions SEQUENCE.</param>
	/// <returns>
	/// the exceptions the strict path would have thrown, one per problem, in parse
	///         order (empty if none).
	/// </returns>
	public static List<object> ReviewStructure(Asn1Sequence seq) {
		List<object> errors = new ArrayList<object>();
		try {
			(new Extensions()).Parse(seq, errors);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			errors.Add(e);
		}
		return errors;
	}

	private void Parse(Asn1Sequence seq, List<object> errors) {
		// it's tempting to check there's at least one entry in the sequence. Don't!
		// It turns out there's quite a few empty extension blocks out there...
		Enumeration<object> e = seq.Objects;
		while (e.HasMoreElements()) {
			Extension ext = Extension.GetInstance(e.NextElement());
			if (extensions.ContainsKey(ext.ExtnID.Id)) {
				if (!Properties.IsOverrideSet("org.bouncycastle.x509.ignore_repeated_extensions")) {
					ReportProblem(errors, "repeated extension found: " + ext.ExtnID);
					// collecting only: skip the duplicate, keeping the first occurrence.
					continue;
				}
			}
			extensions.Put(ext.ExtnID.Id, ext);
			ordering.AddElement(ext.ExtnID);
		}
	}

	private static void ReportProblem(List<object> errors, string message) {
		System.ArgumentException problem = new System.ArgumentException(message);
		if (errors == null) {
			throw problem;
		}
		errors.Add(problem);
	}

	/// <summary>return an Enumeration of the extension field's object ids.</summary>
	public virtual Enumeration<object> Oids() {
		return ordering.Elements();
	}

	/// <summary>
	/// return the extension represented by the object identifier
	/// passed in.
	/// </summary>
	/// <returns>the extension if it's present, null otherwise.</returns>
	public virtual Extension GetExtension(DerObjectIdentifier oid) {
		return (Extension)extensions.Get(oid.Id);
	}

	/// <summary>
	/// return the parsed value of the extension represented by the object identifier
	/// passed in.
	/// </summary>
	/// <returns>the parsed value of the extension if it's present, null otherwise.</returns>
	public virtual global::Org.BouncyCastle.Asn1.Asn1Object GetExtensionParsedValue(DerObjectIdentifier oid) {
		Extension ext = GetExtension(oid);
		return (global::Org.BouncyCastle.Asn1.Asn1Object)(ext == null ? null : ext.ParsedValue);
	}

	/// <summary>return the value of the extension represented by the object identifier passed in.</summary>
	/// <returns>the value of the extension if it's present, null otherwise.</returns>
	public virtual Asn1OctetString GetExtensionValue(DerObjectIdentifier oid) {
		Extension ext = GetExtension(oid);
		return ext == null ? null : ext.ExtnValue;
	}

	/// <summary>
	/// <code>
	///     Extensions        ::=   SEQUENCE SIZE (1..MAX) OF Extension
	///
	///     Extension         ::=   SEQUENCE {
	///        extnId            EXTENSION.&amp;id ({ExtensionSet}),
	///        critical          BOOLEAN DEFAULT FALSE,
	///        extnValue         OCTET STRING }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector vec = new Asn1EncodableVector(ordering.Size());
		Enumeration<object> e = ordering.Elements();
		while (e.HasMoreElements()) {
			DerObjectIdentifier oid = (DerObjectIdentifier)e.NextElement();
			Extension ext = (Extension)extensions.Get(oid.Id);
			vec.Add(ext);
		}
		return new DerSequence(vec);
	}

	public virtual bool Equivalent(Extensions other) {
		if (extensions.Size() != other.extensions.Size()) {
			return false;
		}
		Iterator<object> e1 = extensions.KeySet().Iterator();
		while (e1.HasNext()) {
			object key = e1.Next();
			if (!extensions.Get(key).Equals(other.extensions.Get(key))) {
				return false;
			}
		}
		return true;
	}

	public virtual DerObjectIdentifier[] ExtensionOids {
		get {
			return ToOidArray(ordering);
		}
	}

	public virtual DerObjectIdentifier[] NonCriticalExtensionOids {
		get {
			return GetExtensionOids(false);
		}
	}

	public virtual DerObjectIdentifier[] CriticalExtensionOids {
		get {
			return GetExtensionOids(true);
		}
	}

	public virtual bool HasAnyCriticalExtensions() {
		for (int i = 0; i != ordering.Size(); i++) {
			DerObjectIdentifier oid = (DerObjectIdentifier)ordering.ElementAt(i);
			if (((Extension)extensions.Get(oid.Id)).Critical) {
				return true;
			}
		}
		return false;
	}

	private DerObjectIdentifier[] GetExtensionOids(bool isCritical) {
		Vector<object> oidVec = new Vector<object>();
		for (int i = 0; i != ordering.Size(); i++) {
			DerObjectIdentifier oid = (DerObjectIdentifier)ordering.ElementAt(i);
			if (((Extension)extensions.Get(oid.Id)).Critical == isCritical) {
				oidVec.AddElement(oid);
			}
		}
		return ToOidArray(oidVec);
	}

	private DerObjectIdentifier[] ToOidArray(Vector<object> oidVec) {
		DerObjectIdentifier[] oids = new DerObjectIdentifier[oidVec.Size()];
		for (int i = 0; i != oids.Length; i++) {
			oids[i] = (DerObjectIdentifier)oidVec.ElementAt(i);
		}
		return oids;
	}
}

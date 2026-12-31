namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1ParsingException = Org.BouncyCastle.Asn1.Asn1ParsingException;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;

/// <summary>Generator for X.509 extensions</summary>
public partial class ExtensionsGenerator {
	private Hashtable<object, object> extensions = new Hashtable<object, object>();

	private Vector<object> extOrdering = new Vector<object>();

	private static readonly Set<object> dupsAllowed;

	/// <summary>Reset the generator</summary>
	public virtual void Reset() {
		extensions = new Hashtable<object, object>();
		extOrdering = new Vector<object>();
	}

	/// <summary>
	/// Add an extension with the given oid and the passed in value to be included
	/// in the OCTET STRING associated with the extension.
	/// </summary>
	/// <param name="oid">OID for the extension.</param>
	/// <param name="critical">true if critical, false otherwise.</param>
	/// <param name="value">the ASN.1 object to be included in the extension.</param>
	public virtual void AddExtension(DerObjectIdentifier oid, bool critical, Asn1Encodable value) {
		Extension existingExtension = (Extension)extensions.Get(oid);
		if (existingExtension != null) {
			ImplAddExtensionDup(existingExtension, critical, value.ToAsn1Object().GetEncoded(IAsn1Encoding.Der));
		}
		else {
			ImplAddExtension(new Extension(oid, critical, new DerOctetString(value)));
		}
	}

	/// <summary>
	/// Add an extension with the given oid and the passed in byte array to be wrapped in the
	/// OCTET STRING associated with the extension.
	/// </summary>
	/// <param name="oid">OID for the extension.</param>
	/// <param name="critical">true if critical, false otherwise.</param>
	/// <param name="value">the byte array to be wrapped.</param>
	public virtual void AddExtension(DerObjectIdentifier oid, bool critical, byte[] value) {
		Extension existingExtension = (Extension)extensions.Get(oid);
		if (existingExtension != null) {
			ImplAddExtensionDup(existingExtension, critical, value);
		}
		else {
			ImplAddExtension(new Extension(oid, critical, value));
		}
	}

	/// <summary>Add a given extension.</summary>
	/// <param name="extension">the full extension value.</param>
	public virtual void AddExtension(Extension extension) {
		if (HasExtension(extension.ExtnID)) {
			throw new System.ArgumentException("extension " + extension.ExtnID + " already added");
		}
		ImplAddExtension(extension);
	}

	/// <remarks>Deprecated. Use addExtensions instead.</remarks>
	public virtual void AddExtension(Extensions extensions) {
		AddExtensions(extensions);
	}

	public virtual void AddExtensions(Extensions extensions) {
		DerObjectIdentifier[] oids = extensions.ExtensionOids;
		for (int i = 0; i != oids.Length; i++) {
			DerObjectIdentifier ident = oids[i];
			Extension ext = extensions.GetExtension(ident);
			AddExtension(DerObjectIdentifier.GetInstance(ident), ext.Critical, ext.ExtnValue.GetOctets());
		}
	}

	/// <summary>
	/// Replace an extension with the given oid and the passed in value to be included
	/// in the OCTET STRING associated with the extension.
	/// </summary>
	/// <param name="oid">OID for the extension.</param>
	/// <param name="critical">true if critical, false otherwise.</param>
	/// <param name="value">the ASN.1 object to be included in the extension.</param>
	public virtual void ReplaceExtension(DerObjectIdentifier oid, bool critical, Asn1Encodable value) {
		ReplaceExtension(new Extension(oid, critical, new DerOctetString(value)));
	}

	/// <summary>
	/// Replace an extension with the given oid and the passed in byte array to be wrapped in the
	/// OCTET STRING associated with the extension.
	/// </summary>
	/// <param name="oid">OID for the extension.</param>
	/// <param name="critical">true if critical, false otherwise.</param>
	/// <param name="value">the byte array to be wrapped.</param>
	public virtual void ReplaceExtension(DerObjectIdentifier oid, bool critical, byte[] value) {
		ReplaceExtension(new Extension(oid, critical, value));
	}

	/// <summary>Replace a given extension.</summary>
	/// <param name="extension">the full extension value.</param>
	public virtual void ReplaceExtension(Extension extension) {
		if (!HasExtension(extension.ExtnID)) {
			throw new System.ArgumentException("extension " + extension.ExtnID + " not present");
		}
		extensions.Put(extension.ExtnID, extension);
	}

	/// <summary>Remove a given extension.</summary>
	/// <param name="oid">OID for the extension to remove.</param>
	public virtual void RemoveExtension(DerObjectIdentifier oid) {
		if (!HasExtension(oid)) {
			throw new System.ArgumentException("extension " + oid + " not present");
		}
		extOrdering.RemoveElement(oid);
		extensions.Remove(oid);
	}

	/// <summary>Return if the extension indicated by OID is present.</summary>
	/// <param name="oid">the OID for the extension of interest.</param>
	/// <returns>true if a matching extension is present, false otherwise.</returns>
	public virtual bool HasExtension(DerObjectIdentifier oid) {
		return extensions.ContainsKey(oid);
	}

	/// <summary>Return the current value of the extension for OID.</summary>
	/// <param name="oid">the OID for the extension we want to fetch.</param>
	/// <returns>the Extension, or null if it is not present.</returns>
	public virtual Extension GetExtension(DerObjectIdentifier oid) {
		return (Extension)extensions.Get(oid);
	}

	/// <summary>Return true if there are no extension present in this generator.</summary>
	/// <value>true if empty, false otherwise</value>
	public virtual bool IsEmpty {
		get {
			return extOrdering.IsEmpty();
		}
	}

	/// <summary>Generate an Extensions object based on the current state of the generator.</summary>
	/// <returns>an X09Extensions object.</returns>
	public virtual Extensions Generate() {
		Extension[] exts = new Extension[extOrdering.Size()];
		for (int i = 0; i != extOrdering.Size(); i++) {
			exts[i] = (Extension)extensions.Get(extOrdering.ElementAt(i));
		}
		return new Extensions(exts);
	}

	private void ImplAddExtension(Extension extension) {
		extOrdering.AddElement(extension.ExtnID);
		extensions.Put(extension.ExtnID, extension);
	}

	private void ImplAddExtensionDup(Extension existingExtension, bool critical, byte[] value) {
		DerObjectIdentifier oid = existingExtension.ExtnID;
		if (!dupsAllowed.Contains(oid)) {
			throw new System.ArgumentException("extension " + oid + " already added");
		}
		Asn1Sequence seq1 = Asn1Sequence.GetInstance(Asn1OctetString.GetInstance(existingExtension.ExtnValue).GetOctets());
		Asn1Sequence seq2 = Asn1Sequence.GetInstance(value);
		Asn1EncodableVector items = new Asn1EncodableVector(seq1.Count + seq2.Count);
		for (Enumeration<object> en = seq1.Objects; en.HasMoreElements(); ) {
			items.Add((Asn1Encodable)en.NextElement());
		}
		for (Enumeration<object> en = seq2.Objects; en.HasMoreElements(); ) {
			items.Add((Asn1Encodable)en.NextElement());
		}
		try {
			extensions.Put(oid, new Extension(oid, critical, new DerOctetString(new DerSequence(items))));
		}
		catch (System.IO.IOException e) {
			throw new Asn1ParsingException(e.Message, e);
		}
	}

	static ExtensionsGenerator() {
		{
			Set<object> dups = new HashSet<object>();
			dups.Add(Extension.subjectAlternativeName);
			dups.Add(Extension.issuerAlternativeName);
			dups.Add(Extension.subjectDirectoryAttributes);
			dups.Add(Extension.certificateIssuer);
			dupsAllowed = Collections.UnmodifiableSet(dups);
		}
	}
}

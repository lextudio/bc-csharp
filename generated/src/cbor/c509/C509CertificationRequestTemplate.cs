namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CborDecoder = Org.BouncyCastle.Cbor.CborDecoder;
using CborEncoder = Org.BouncyCastle.Cbor.CborEncoder;
using CborType = Org.BouncyCastle.Cbor.CborType;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Longs = Org.BouncyCastle.Utilities.Longs;

/// <summary>
/// A C509 certification request template (Section 4.4 of
/// draft-ietf-cose-cbor-encoded-cert-21), returned by an EST server in response to a
/// GET /csrattrs request to tell the client what its certification request should
/// contain:
/// </summary>
/// <remarks>
/// <code>
/// C509CertificationRequestTemplate = [
///    c509CertificationRequestTemplateType: int,
///    c509CertificationRequestType: [+ int] / undefined,
///    subjectSignatureAlgorithm: [+ AlgorithmIdentifier] / undefined,
///    subject: NameTemplate / undefined,
///    subjectPublicKeyAlgorithm: [+ AlgorithmIdentifier] / undefined,
///    subjectPublicKey: undefined,
///    extensionsRequest: ExtensionsTemplate / undefined,
/// ]
/// </code>
/// The CBOR simple value undefined marks the fields the client is expected to fill
/// in - represented here as null returns from the accessors.
/// </remarks>
public partial class C509CertificationRequestTemplate {
	/// <summary>Simple C509 Certification Request Template (Section 8.5).</summary>
	public const int TypeSimple = 0;

	/// <summary>
	/// An RDNAttributeTemplate group (Section 4.4): an attribute type with its minimum
	/// and maximum number of occurrences and an optional prescribed value. A null
	/// value encoding stands for the CBOR undefined - the client provides the value.
	/// </summary>
	public partial class RdnAttributeTemplate {
		internal readonly long? registryValue;

		internal readonly DerObjectIdentifier oid;

		internal readonly long minOccurs;

		internal readonly long maxOccurs;

		internal readonly byte[] valueEncoding;

		public RdnAttributeTemplate(long registryValue, long minOccurs, long maxOccurs, byte[] valueEncoding) : this(C509CertificationRequestTemplate.CheckRegistryValue(registryValue, 0), null, minOccurs, maxOccurs, valueEncoding) {
		}

		public RdnAttributeTemplate(DerObjectIdentifier oid, long minOccurs, long maxOccurs, byte[] valueEncoding) : this(null, oid, minOccurs, maxOccurs, valueEncoding) {
		}

		internal RdnAttributeTemplate(long? registryValue, DerObjectIdentifier oid, long minOccurs, long maxOccurs, byte[] valueEncoding) {
			if (minOccurs < 0) {
				throw new System.ArgumentException("minOccurs cannot be negative");
			}
			if (maxOccurs < minOccurs || maxOccurs < 1) {
				throw new System.ArgumentException("maxOccurs must be positive and not less than minOccurs");
			}
			this.registryValue = registryValue;
			this.oid = oid;
			this.minOccurs = minOccurs;
			this.maxOccurs = maxOccurs;
			this.valueEncoding = valueEncoding;
		}

		/// <summary>Return the registered attribute value, or null for the ~oid form.</summary>
		public virtual long? RegistryValue {
			get {
				return registryValue;
			}
		}

		/// <summary>Return the attribute type OID for the ~oid form, or null for the int form.</summary>
		public virtual DerObjectIdentifier AttrType {
			get {
				return oid;
			}
		}

		public virtual long MinOccurs {
			get {
				return minOccurs;
			}
		}

		public virtual long MaxOccurs {
			get {
				return maxOccurs;
			}
		}

		/// <summary>
		/// Return the CBOR encoding of the prescribed attribute value, or null when
		/// the template leaves it undefined for the client to fill in.
		/// </summary>
		public virtual byte[] ValueEncoding {
			get {
				return valueEncoding == null ? null : Arrays.Clone(valueEncoding);
			}
		}
	}

	/// <summary>
	/// An ExtensionTemplate group (Section 4.4): an extension with an "optional" flag
	/// and a prescribed or partial value. A null value encoding stands for the CBOR
	/// undefined.
	/// </summary>
	public partial class ExtensionTemplate {
		internal readonly long? registryValue;

		internal readonly DerObjectIdentifier oid;

		internal readonly bool optional;

		internal readonly byte[] valueEncoding;

		public ExtensionTemplate(long registryValue, bool optional, byte[] valueEncoding) {
			// the C509 Extensions registry starts at 1 (Section 8.8)
			this.registryValue = C509CertificationRequestTemplate.CheckRegistryValue(registryValue, 1);
			this.oid = null;
			this.optional = optional;
			this.valueEncoding = valueEncoding;
		}

		public ExtensionTemplate(DerObjectIdentifier oid, bool optional, byte[] valueEncoding) {
			this.registryValue = null;
			this.oid = oid;
			this.optional = optional;
			this.valueEncoding = valueEncoding;
		}

		/// <summary>Return the registered extension value, or null for the ~oid form.</summary>
		public virtual long? RegistryValue {
			get {
				return registryValue;
			}
		}

		/// <summary>Return the extension OID for the ~oid form, or null for the int form.</summary>
		public virtual DerObjectIdentifier ExtnId {
			get {
				return oid;
			}
		}

		public virtual bool IsOptional {
			get {
				return optional;
			}
		}

		/// <summary>
		/// Return the CBOR encoding of the prescribed extension value, or null when
		/// the template leaves it undefined.
		/// </summary>
		public virtual byte[] ValueEncoding {
			get {
				return valueEncoding == null ? null : Arrays.Clone(valueEncoding);
			}
		}
	}

	private readonly int templateType;

	private readonly int[] requestTypes;

	private readonly C509AlgorithmIdentifier[] signatureAlgorithms;

	private readonly C509CertificationRequestTemplate.RdnAttributeTemplate[] subjectTemplate;

	private readonly C509AlgorithmIdentifier[] publicKeyAlgorithms;

	private readonly C509CertificationRequestTemplate.ExtensionTemplate[] extensionsTemplate;

	/// <summary>
	/// Base constructor. Null array arguments stand for the CBOR undefined - fields
	/// the client is expected to provide.
	/// </summary>
	public C509CertificationRequestTemplate(int templateType, int[] requestTypes, C509AlgorithmIdentifier[] signatureAlgorithms, C509CertificationRequestTemplate.RdnAttributeTemplate[] subjectTemplate, C509AlgorithmIdentifier[] publicKeyAlgorithms, C509CertificationRequestTemplate.ExtensionTemplate[] extensionsTemplate) {
		this.templateType = templateType;
		this.requestTypes = requestTypes == null ? null : (int[])((int[])requestTypes.Clone());
		this.signatureAlgorithms = signatureAlgorithms == null ? null : (C509AlgorithmIdentifier[])((C509AlgorithmIdentifier[])signatureAlgorithms.Clone());
		this.subjectTemplate = subjectTemplate == null ? null : (C509CertificationRequestTemplate.RdnAttributeTemplate[])((C509CertificationRequestTemplate.RdnAttributeTemplate[])subjectTemplate.Clone());
		this.publicKeyAlgorithms = publicKeyAlgorithms == null ? null : (C509AlgorithmIdentifier[])((C509AlgorithmIdentifier[])publicKeyAlgorithms.Clone());
		this.extensionsTemplate = extensionsTemplate == null ? null : (C509CertificationRequestTemplate.ExtensionTemplate[])((C509CertificationRequestTemplate.ExtensionTemplate[])extensionsTemplate.Clone());
	}

	/// <summary>Parse a C509 certification request template from its CBOR encoding.</summary>
	public static C509CertificationRequestTemplate GetInstance(byte[] encoding) {
		CborDecoder @in = new CborDecoder(encoding);
		int count = @in.ReadArrayHeader();
		if (count != 7) {
			throw new System.IO.IOException("C509CertificationRequestTemplate array must have 7 elements");
		}
		int templateType = @in.ReadInt();
		if (templateType != TypeSimple) {
			throw new System.IO.IOException("unsupported c509CertificationRequestTemplateType: " + templateType);
		}
		int[] requestTypes = null;
		if (!ConsumeUndefined(@in)) {
			int typeCount = @in.ReadArrayHeader();
			if (typeCount == 0) {
				throw new System.IO.IOException("c509CertificationRequestType array cannot be empty");
			}
			requestTypes = new int[typeCount];
			for (int i = 0; i != typeCount; i++) {
				requestTypes[i] = @in.ReadInt();
			}
		}
		C509AlgorithmIdentifier[] signatureAlgorithms = null;
		if (!ConsumeUndefined(@in)) {
			signatureAlgorithms = ReadAlgorithms(@in, true);
		}
		C509CertificationRequestTemplate.RdnAttributeTemplate[] subjectTemplate = null;
		if (!ConsumeUndefined(@in)) {
			subjectTemplate = ReadNameTemplate(@in);
		}
		C509AlgorithmIdentifier[] publicKeyAlgorithms = null;
		if (!ConsumeUndefined(@in)) {
			publicKeyAlgorithms = ReadAlgorithms(@in, false);
		}
		// subjectPublicKey always has the value undefined in the template
		@in.ReadUndefined();
		C509CertificationRequestTemplate.ExtensionTemplate[] extensionsTemplate = null;
		if (!ConsumeUndefined(@in)) {
			extensionsTemplate = ReadExtensionsTemplate(@in);
		}
		@in.ExpectEnd();
		return new C509CertificationRequestTemplate(templateType, requestTypes, signatureAlgorithms, subjectTemplate, publicKeyAlgorithms, extensionsTemplate);
	}

	private static bool ConsumeUndefined(CborDecoder @in) {
		if (@in.NextIsUndefined()) {
			@in.ReadUndefined();
			return true;
		}
		return false;
	}

	// template registry values are never negative: the sign carries no meaning there (Section 4.4)
	private static long? CheckRegistryValue(long registryValue, long minimum) {
		if (registryValue < minimum) {
			throw new System.ArgumentException("registryValue must be at least " + minimum);
		}
		return Longs.ValueOf(registryValue);
	}

	private static C509AlgorithmIdentifier[] ReadAlgorithms(CborDecoder @in, bool signatureRegistry) {
		int count = @in.ReadArrayHeader();
		if (count == 0) {
			throw new System.IO.IOException("AlgorithmIdentifier array cannot be empty");
		}
		C509AlgorithmIdentifier[] algorithms = new C509AlgorithmIdentifier[count];
		for (int i = 0; i != count; i++) {
			algorithms[i] = signatureRegistry ? C509AlgorithmIdentifier.ParseSignatureAlgorithm(@in) : C509AlgorithmIdentifier.ParsePublicKeyAlgorithm(@in);
		}
		return algorithms;
	}

	private static C509CertificationRequestTemplate.RdnAttributeTemplate[] ReadNameTemplate(CborDecoder @in) {
		int count = @in.ReadArrayHeader();
		if (count % 4 != 0) {
			throw new System.IO.IOException("C509 NameTemplate must hold groups of 4 elements");
		}
		C509CertificationRequestTemplate.RdnAttributeTemplate[] attributes = new C509CertificationRequestTemplate.RdnAttributeTemplate[count / 4];
		for (int i = 0; i != attributes.Length; i++) {
			long? registryValue = null;
			DerObjectIdentifier oid = null;
			if (@in.PeekMajorType() == CborType.ByteString) {
				oid = C509Oids.FromContents(@in.ReadByteString());
			}
			else {
				// negative attributeType is not allowed in a template (Section 4.4)
				// a template is not tied to a request type, so an unregistered value is carried as it is
				long value = @in.ReadUnsignedInteger();
				registryValue = Longs.ValueOf(value);
			}
			long minOccurs = @in.ReadUnsignedInteger();
			long maxOccurs = @in.ReadUnsignedInteger();
			if (maxOccurs < minOccurs || maxOccurs < 1) {
				throw new System.IO.IOException("C509 RDNAttributeTemplate occurrence bounds out of order");
			}
			byte[] valueEncoding = null;
			if (!ConsumeUndefined(@in)) {
				valueEncoding = @in.ReadEncodedItem();
			}
			attributes[i] = new C509CertificationRequestTemplate.RdnAttributeTemplate(registryValue, oid, minOccurs, maxOccurs, valueEncoding);
		}
		return attributes;
	}

	private static C509CertificationRequestTemplate.ExtensionTemplate[] ReadExtensionsTemplate(CborDecoder @in) {
		int count = @in.ReadArrayHeader();
		if (count % 3 != 0) {
			throw new System.IO.IOException("C509 ExtensionsTemplate must hold groups of 3 elements");
		}
		C509CertificationRequestTemplate.ExtensionTemplate[] extensions = new C509CertificationRequestTemplate.ExtensionTemplate[count / 3];
		for (int i = 0; i != extensions.Length; i++) {
			long? registryValue = null;
			DerObjectIdentifier oid = null;
			if (@in.PeekMajorType() == CborType.ByteString) {
				oid = C509Oids.FromContents(@in.ReadByteString());
			}
			else {
				// negative extensionID is not allowed in a template (Section 4.4), and the
				// C509 Extensions registry starts at 1 (Section 8.8)
				long value = @in.ReadUnsignedInteger();
				if (value == 0) {
					throw new System.IO.IOException("C509 extensionID cannot be 0");
				}
				registryValue = Longs.ValueOf(value);
			}
			bool optional = @in.ReadBoolean();
			byte[] valueEncoding = null;
			if (!ConsumeUndefined(@in)) {
				valueEncoding = @in.ReadEncodedItem();
			}
			if (registryValue != null) {
				extensions[i] = new C509CertificationRequestTemplate.ExtensionTemplate(registryValue.LongValue(), optional, valueEncoding);
			}
			else {
				extensions[i] = new C509CertificationRequestTemplate.ExtensionTemplate(oid, optional, valueEncoding);
			}
		}
		return extensions;
	}

	/// <summary>Return the complete CBOR encoding of this template.</summary>
	public virtual byte[] Encoded {
		get {
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			CborEncoder @out = new CborEncoder(bOut);
			@out.WriteArrayHeader(7);
			@out.WriteInteger(templateType);
			if (requestTypes == null) {
				@out.WriteUndefined();
			}
			else {
				@out.WriteArrayHeader(requestTypes.Length);
				for (int i = 0; i != requestTypes.Length; i++) {
					@out.WriteInteger(requestTypes[i]);
				}
			}
			WriteAlgorithms(@out, signatureAlgorithms);
			if (subjectTemplate == null) {
				@out.WriteUndefined();
			}
			else {
				@out.WriteArrayHeader(4 * subjectTemplate.Length);
				for (int i = 0; i != subjectTemplate.Length; i++) {
					C509CertificationRequestTemplate.RdnAttributeTemplate attribute = subjectTemplate[i];
					if (attribute.registryValue != null) {
						@out.WriteInteger(attribute.registryValue.LongValue());
					}
					else {
						@out.WriteByteString(C509Oids.ToContents(attribute.oid));
					}
					@out.WriteUnsignedInteger(attribute.minOccurs);
					@out.WriteUnsignedInteger(attribute.maxOccurs);
					if (attribute.valueEncoding == null) {
						@out.WriteUndefined();
					}
					else {
						@out.WriteEncoded(attribute.valueEncoding);
					}
				}
			}
			WriteAlgorithms(@out, publicKeyAlgorithms);
			@out.WriteUndefined();
			if (extensionsTemplate == null) {
				@out.WriteUndefined();
			}
			else {
				@out.WriteArrayHeader(3 * extensionsTemplate.Length);
				for (int i = 0; i != extensionsTemplate.Length; i++) {
					C509CertificationRequestTemplate.ExtensionTemplate extension = extensionsTemplate[i];
					if (extension.registryValue != null) {
						@out.WriteInteger(extension.registryValue.LongValue());
					}
					else {
						@out.WriteByteString(C509Oids.ToContents(extension.oid));
					}
					@out.WriteBoolean(extension.optional);
					if (extension.valueEncoding == null) {
						@out.WriteUndefined();
					}
					else {
						@out.WriteEncoded(extension.valueEncoding);
					}
				}
			}
			return bOut.ToByteArray();
		}
	}

	private static void WriteAlgorithms(CborEncoder @out, C509AlgorithmIdentifier[] algorithms) {
		if (algorithms == null) {
			@out.WriteUndefined();
			return;
		}
		@out.WriteArrayHeader(algorithms.Length);
		for (int i = 0; i != algorithms.Length; i++) {
			algorithms[i].EncodeTo(@out);
		}
	}

	public virtual int TemplateType {
		get {
			return templateType;
		}
	}

	/// <summary>
	/// Return the certification request types the server accepts, or null when the
	/// client chooses.
	/// </summary>
	public virtual int[] CertificationRequestTypes {
		get {
			return requestTypes == null ? null : (int[])((int[])requestTypes.Clone());
		}
	}

	/// <summary>
	/// Return the subject signature algorithms the server accepts, or null when the
	/// client chooses.
	/// </summary>
	public virtual C509AlgorithmIdentifier[] SubjectSignatureAlgorithms {
		get {
			return signatureAlgorithms == null ? null : (C509AlgorithmIdentifier[])((C509AlgorithmIdentifier[])signatureAlgorithms.Clone());
		}
	}

	/// <summary>Return the subject name template, or null when the client provides the subject.</summary>
	public virtual C509CertificationRequestTemplate.RdnAttributeTemplate[] SubjectTemplate {
		get {
			return subjectTemplate == null ? null : (C509CertificationRequestTemplate.RdnAttributeTemplate[])((C509CertificationRequestTemplate.RdnAttributeTemplate[])subjectTemplate.Clone());
		}
	}

	/// <summary>
	/// Return the subject public key algorithms the server accepts, or null when the
	/// client chooses.
	/// </summary>
	public virtual C509AlgorithmIdentifier[] SubjectPublicKeyAlgorithms {
		get {
			return publicKeyAlgorithms == null ? null : (C509AlgorithmIdentifier[])((C509AlgorithmIdentifier[])publicKeyAlgorithms.Clone());
		}
	}

	/// <summary>
	/// Return the extensions template, or null when the client chooses the extension
	/// request.
	/// </summary>
	public virtual C509CertificationRequestTemplate.ExtensionTemplate[] ExtensionsTemplate {
		get {
			return extensionsTemplate == null ? null : (C509CertificationRequestTemplate.ExtensionTemplate[])((C509CertificationRequestTemplate.ExtensionTemplate[])extensionsTemplate.Clone());
		}
	}
}

namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1PrintableString = Org.BouncyCastle.Asn1.Asn1PrintableString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using Attribute = Org.BouncyCastle.Asn1.Pkcs.Attribute;
using CborDecoder = Org.BouncyCastle.Cbor.CborDecoder;
using CborEncoder = Org.BouncyCastle.Cbor.CborEncoder;
using CborType = Org.BouncyCastle.Cbor.CborType;
using CertificationRequest = Org.BouncyCastle.Asn1.Pkcs.CertificationRequest;
using CertificationRequestInfo = Org.BouncyCastle.Asn1.Pkcs.CertificationRequestInfo;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerPrintableString = Org.BouncyCastle.Asn1.DerPrintableString;
using DerSet = Org.BouncyCastle.Asn1.DerSet;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Extension = Org.BouncyCastle.Asn1.X509.Extension;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using IX509AttributeIdentifiers = Org.BouncyCastle.Asn1.X509.IX509AttributeIdentifiers;
using Longs = Org.BouncyCastle.Utilities.Longs;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;
using PrivateKeyPossessionStatement = Org.BouncyCastle.Asn1.X509.PrivateKeyPossessionStatement;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/*
 * A C509 certification request (Section 4 of draft-ietf-cose-cbor-encoded-cert-21):
 * <pre>
 * C509CertificationRequest = [ TBSCertificationRequest, subjectSignatureValue: any ]
 * </pre>
 * where the six elements of the TBSCertificationRequest group are inlined into the
 * array. As with certificates, type 2 is natively signed (the signature covers the
 * TBSCertificationRequest CBOR sequence) and type 3 is an invertible re-encoding of a
 * DER RFC 2986 certification request whose signature is copied and remains verifiable
 * over the reconstructed DER.
 */
public partial class C509CertificationRequest {
	/* Natively signed C509 certification request (c509CertificationRequestType = 2). */
	public const int TYPE_NATIVE = 2;

	/* CBOR re-encoding of an RFC 2986 certification request (c509CertificationRequestType = 3). */
	public const int TYPE_REENCODED_PKCS10 = 3;

	/* CBOR tag 121 marking a challengePassword carried as a PrintableString (Section 4.3.2). */
	private const long TAG_PRINTABLE_STRING = 121;

	private static readonly DerObjectIdentifier pkcs_9_at_extensionRequest = PkcsObjectIdentifiers.Pkcs9AtExtensionRequest;

	private static readonly DerObjectIdentifier pkcs_9_at_challengePassword = PkcsObjectIdentifiers.Pkcs9AtChallengePassword;

	private static readonly DerObjectIdentifier id_aa_privateKeyPossessionStatement = IX509AttributeIdentifiers.id_at_statementOfPossession;

	private readonly int requestType;

	private readonly C509AlgorithmIdentifier subjectSignatureAlgorithm;

	private readonly C509Name subject;

	private readonly C509AlgorithmIdentifier subjectPublicKeyAlgorithm;

	private readonly byte[] subjectPublicKeyItem;

	private readonly SubjectPublicKeyInfo subjectPublicKeyInfo;

	private readonly C509Attribute[] attributes;

	private readonly byte[] signatureValueItem;

	private readonly byte[] signature;

	private C509CertificationRequest(int requestType, C509AlgorithmIdentifier subjectSignatureAlgorithm, C509Name subject, C509AlgorithmIdentifier subjectPublicKeyAlgorithm, byte[] subjectPublicKeyItem, SubjectPublicKeyInfo subjectPublicKeyInfo, C509Attribute[] attributes, byte[] signatureValueItem, byte[] signature) {
		this.requestType = requestType;
		this.subjectSignatureAlgorithm = subjectSignatureAlgorithm;
		this.subject = subject;
		this.subjectPublicKeyAlgorithm = subjectPublicKeyAlgorithm;
		this.subjectPublicKeyItem = subjectPublicKeyItem;
		this.subjectPublicKeyInfo = subjectPublicKeyInfo;
		this.attributes = attributes;
		this.signatureValueItem = signatureValueItem;
		this.signature = signature;
	}

	/*
	 * Parse a C509 certification request from its CBOR encoding.
	 */
	public static C509CertificationRequest GetInstance(byte[] encoding) {
		CborDecoder @in = new CborDecoder(encoding);
		int count = @in.ReadArrayHeader();
		if (count != 7) {
			throw new System.IO.IOException("C509CertificationRequest array must have 7 elements");
		}
		C509CertificationRequest.Fields fields = ParseTBSFields(@in);
		byte[] signatureValueItem = @in.ReadEncodedItem();
		CborDecoder valueIn = new CborDecoder(signatureValueItem);
		byte[] signature = C509SignatureValueCodec.DecodeSignatureValue(fields.requestType == TYPE_NATIVE, fields.subjectSignatureAlgorithm, valueIn);
		valueIn.ExpectEnd();
		@in.ExpectEnd();
		return fields.Build(signatureValueItem, signature);
	}

	/*
	 * Assemble a certification request from an encoded TBSCertificationRequest (see
	 * {@link #createTBSCertificationRequest}) and the newly created signature over it.
	 */
	public static C509CertificationRequest Create(byte[] tbsCertificationRequest, byte[] signature) {
		return Create(tbsCertificationRequest, signature, C509ConversionOptions.DEFAULT);
	}

	/*
	 * Assemble a certification request from an encoded TBSCertificationRequest and
	 * the newly created signature over it, with the options controlling the ECDSA
	 * signature component width.
	 */
	public static C509CertificationRequest Create(byte[] tbsCertificationRequest, byte[] signature, C509ConversionOptions options) {
		CborDecoder tbsIn = new CborDecoder(tbsCertificationRequest);
		C509CertificationRequest.Fields fields = ParseTBSFields(tbsIn);
		tbsIn.ExpectEnd();
		byte[] signatureValueItem = C509SignatureValueCodec.EncodeSignatureValue(fields.requestType == TYPE_NATIVE, fields.subjectSignatureAlgorithm, signature, options.GetEcdsaSignatureValueWidth());
		return fields.Build(signatureValueItem, signature);
	}

	internal partial class Fields {
		internal int requestType;

		internal C509AlgorithmIdentifier subjectSignatureAlgorithm;

		internal C509Name subject;

		internal C509AlgorithmIdentifier subjectPublicKeyAlgorithm;

		internal byte[] subjectPublicKeyItem;

		internal SubjectPublicKeyInfo subjectPublicKeyInfo;

		internal C509Attribute[] attributes;

		internal virtual C509CertificationRequest Build(byte[] signatureValueItem, byte[] signature) {
			return new C509CertificationRequest(requestType, subjectSignatureAlgorithm, subject, subjectPublicKeyAlgorithm, subjectPublicKeyItem, subjectPublicKeyInfo, attributes, signatureValueItem, signature);
		}
	}

	private static C509CertificationRequest.Fields ParseTBSFields(CborDecoder @in) {
		C509CertificationRequest.Fields fields = new C509CertificationRequest.Fields();
		fields.requestType = @in.ReadInt();
		if (fields.requestType != TYPE_NATIVE && fields.requestType != TYPE_REENCODED_PKCS10) {
			throw new System.IO.IOException("unsupported c509CertificationRequestType: " + fields.requestType);
		}
		fields.subjectSignatureAlgorithm = C509AlgorithmIdentifier.ParseSignatureAlgorithm(@in);
		// an unregistered int code has a meaning only where there is no RFC 2986 form to reconstruct
		bool nativeForm = fields.requestType == TYPE_NATIVE;
		fields.subject = C509Name.Parse(nativeForm, @in);
		fields.subjectPublicKeyAlgorithm = C509AlgorithmIdentifier.ParsePublicKeyAlgorithm(@in);
		fields.subjectPublicKeyItem = @in.ReadEncodedItem();
		fields.subjectPublicKeyInfo = C509PublicKeyCodec.DecodeSubjectPublicKey(fields.subjectPublicKeyAlgorithm, fields.subjectPublicKeyItem);
		int attributeCount = @in.ReadArrayHeader();
		if ((attributeCount & 1) != 0) {
			throw new System.IO.IOException("C509 CRAttributes array must hold (attributeType, attributeValue) pairs");
		}
		fields.attributes = new C509Attribute[attributeCount / 2];
		for (int i = 0; i != fields.attributes.Length; i++) {
			fields.attributes[i] = ParseAttribute(nativeForm, @in);
		}
		return fields;
	}

	private static C509Attribute ParseAttribute(bool nativeForm, CborDecoder @in) {
		int major = @in.PeekMajorType();
		if (major == CborType.UNSIGNED_INTEGER || major == CborType.NEGATIVE_INTEGER) {
			long registryValue = @in.ReadInteger();
			DerObjectIdentifier oid;
			byte[] value;
			if (registryValue == C509Attribute.EXTENSION_REQUEST) {
				oid = pkcs_9_at_extensionRequest;
				// the value has type Extensions (Section 4.3.1); validate it fully
				value = @in.ReadEncodedItem();
				CborDecoder valueIn = new CborDecoder(value);
				C509Extensions.Parse(nativeForm, valueIn);
				valueIn.ExpectEnd();
			}
			else if (registryValue == C509Attribute.CHALLENGE_PASSWORD) {
				oid = pkcs_9_at_challengePassword;
				value = @in.ReadEncodedItem();
				CborDecoder valueIn = new CborDecoder(value);
				ReadChallengePassword(valueIn);
				valueIn.ExpectEnd();
			}
			else if (registryValue == C509Attribute.PRIVATE_KEY_POSSESSION_STATEMENT) {
				oid = id_aa_privateKeyPossessionStatement;
				// the value has type PrivateKeyPossessionStatement (Section 4.3.3)
				value = @in.ReadEncodedItem();
				CborDecoder valueIn = new CborDecoder(value);
				C509PrivateKeyPossessionStatement.Parse(nativeForm, valueIn);
				valueIn.ExpectEnd();
			}
			else if (nativeForm) {
				// an unregistered attribute: the value is carried as the CBOR item it is
				oid = C509UnregisteredCodes.ToOID(C509UnregisteredCodes.CR_ATTRIBUTE, registryValue);
				value = @in.ReadEncodedItem();
			}
			else {
				throw new System.IO.IOException("unknown C509 CR attribute value: " + registryValue);
			}
			return new C509Attribute(Longs.ValueOf(registryValue), oid, value);
		}
		if (major == CborType.BYTE_STRING) {
			DerObjectIdentifier oid = C509Oids.FromContents(@in.ReadByteString());
			C509UnregisteredCodes.CheckNotStandIn(nativeForm, oid);
			byte[] value = @in.ReadEncodedItem();
			CborDecoder valueIn = new CborDecoder(value);
			byte[] derValue = valueIn.ReadByteString();
			valueIn.ExpectEnd();
			// the byte string is the DER-encoded attribute values SET (Section 4.3)
			ParseAttributeValues(derValue);
			return new C509Attribute(null, oid, value);
		}
		throw new System.IO.IOException("C509 CR attributeType expected, found major type " + major);
	}

	private static Asn1Set ParseAttributeValues(byte[] derValues) {
		Asn1Set values;
		try {
			values = Asn1Set.GetInstance(Asn1Object.FromByteArray(derValues));
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new System.IO.IOException("malformed C509 CR attribute value");
		}
		if (values.Count == 0) {
			throw new System.IO.IOException("C509 CR attribute values cannot be empty");
		}
		return values;
	}

	private static string ReadChallengePassword(CborDecoder @in) {
		if (@in.PeekMajorType() == CborType.TAG) {
			long tag = @in.ReadTag();
			if (tag != TAG_PRINTABLE_STRING) {
				throw new System.IO.IOException("C509 ChallengePassword with unsupported tag " + tag);
			}
			return @in.ReadTextString();
		}
		return @in.ReadTextString();
	}

	/*
	 * Encode the TBSCertificationRequest group for a request about to be signed. For
	 * a natively signed request the returned encoding is exactly the byte string the
	 * signature is computed over.
	 *
	 * @param requestType {@link #TYPE_NATIVE} or {@link #TYPE_REENCODED_PKCS10}.
	 * @param subjectSignatureAlgorithm the X.509 signature (or RFC 6955
	 *        proof-of-possession) algorithm.
	 * @param subject the subject name.
	 * @param subjectPublicKeyInfo the subject public key.
	 * @param extensionRequest extensions requested of the CA (RFC 2985
	 *        extensionRequest), or null for none.
	 * @param challengePassword a challenge password (RFC 2985), or null for none.
	 */
	public static byte[] CreateTBSCertificationRequest(int requestType, AlgorithmIdentifier subjectSignatureAlgorithm, X500Name subject, SubjectPublicKeyInfo subjectPublicKeyInfo, Extensions extensionRequest, string challengePassword, C509ConversionOptions options) {
		return CreateTBSCertificationRequest(requestType, subjectSignatureAlgorithm, subject, subjectPublicKeyInfo, extensionRequest, challengePassword, null, options);
	}

	/*
	 * Encode the TBSCertificationRequest group for a request about to be signed,
	 * optionally carrying an RFC 9883 private key possession statement. For a
	 * natively signed request the returned encoding is exactly the byte string the
	 * signature is computed over.
	 *
	 * @param requestType {@link #TYPE_NATIVE} or {@link #TYPE_REENCODED_PKCS10}.
	 * @param subjectSignatureAlgorithm the X.509 signature (or RFC 6955
	 *        proof-of-possession) algorithm.
	 * @param subject the subject name.
	 * @param subjectPublicKeyInfo the subject public key.
	 * @param extensionRequest extensions requested of the CA (RFC 2985
	 *        extensionRequest), or null for none.
	 * @param challengePassword a challenge password (RFC 2985), or null for none.
	 * @param possessionStatement a private key possession statement (RFC 9883,
	 *        Section 4.3.3), or null for none.
	 */
	public static byte[] CreateTBSCertificationRequest(int requestType, AlgorithmIdentifier subjectSignatureAlgorithm, X500Name subject, SubjectPublicKeyInfo subjectPublicKeyInfo, Extensions extensionRequest, string challengePassword, C509PrivateKeyPossessionStatement possessionStatement, C509ConversionOptions options) {
		if (requestType != TYPE_NATIVE && requestType != TYPE_REENCODED_PKCS10) {
			throw new System.IO.IOException("unsupported c509CertificationRequestType: " + requestType);
		}
		C509AlgorithmIdentifier sigAlg = C509AlgorithmIdentifier.ForSignatureAlgorithm(subjectSignatureAlgorithm);
		C509AlgorithmIdentifier pkAlg = C509AlgorithmIdentifier.ForPublicKeyAlgorithm(subjectPublicKeyInfo.Algorithm);
		bool nativeForm = requestType == TYPE_NATIVE;
		C509Name subjectName;
		try {
			subjectName = C509Name.FromX500Name(nativeForm, subject);
		}
		catch (System.ArgumentException e) {
			throw Exceptions.IoException(e.Message, e);
		}
		byte[] subjectPublicKeyItem = C509PublicKeyCodec.EncodeSubjectPublicKey(pkAlg, subjectPublicKeyInfo, options.IsPointCompression(), requestType == TYPE_NATIVE);
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		CborEncoder @out = new CborEncoder(bOut);
		@out.WriteInteger(requestType);
		sigAlg.EncodeTo(@out);
		subjectName.EncodeTo(@out);
		pkAlg.EncodeTo(@out);
		@out.WriteEncoded(subjectPublicKeyItem);
		int attributeCount = (extensionRequest != null ? 1 : 0) + (challengePassword != null ? 1 : 0) + (possessionStatement != null ? 1 : 0);
		@out.WriteArrayHeader(2 * attributeCount);
		if (extensionRequest != null) {
			C509Extensions c509Extensions = C509Extensions.FromX509Extensions(nativeForm, extensionRequest);
			if (requestType == TYPE_NATIVE) {
				for (int i = 0; i != c509Extensions.Size(); i++) {
					C509Extension ext = c509Extensions.GetExtension(i);
					if (ext.GetRegistryValue() == null && C509ExtensionType.GetValue(ext.GetExtnId()) != null) {
						throw new System.IO.IOException("extension " + ext.GetExtnId() + " cannot use its specific CBOR encoding and so cannot appear in a natively signed request");
					}
				}
			}
			@out.WriteInteger(C509Attribute.EXTENSION_REQUEST);
			c509Extensions.EncodeTo(@out);
		}
		if (challengePassword != null) {
			@out.WriteInteger(C509Attribute.CHALLENGE_PASSWORD);
			@out.WriteTextString(challengePassword);
		}
		if (possessionStatement != null) {
			@out.WriteInteger(C509Attribute.PRIVATE_KEY_POSSESSION_STATEMENT);
			possessionStatement.EncodeTo(nativeForm, @out);
		}
		return bOut.ToByteArray();
	}

	/*
	 * Convert a DER-encoded RFC 2986 certification request to a CBOR re-encoded C509
	 * certification request (type 3) using the default conversion options.
	 */
	public static C509CertificationRequest FromCertificationRequest(byte[] derEncoding) {
		try {
			return FromCertificationRequest(CertificationRequest.GetInstance(Asn1Sequence.GetInstance(derEncoding)), C509ConversionOptions.DEFAULT);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw Exceptions.IoException("malformed certification request", e);
		}
	}

	/*
	 * Convert a DER-encoded RFC 2986 certification request to a CBOR re-encoded C509
	 * certification request (type 3). As with certificates the conversion is gated on
	 * exact invertibility - if re-encoding the result does not reproduce the input
	 * DER byte for byte, the conversion is refused.
	 */
	public static C509CertificationRequest FromCertificationRequest(CertificationRequest request, C509ConversionOptions options) {
		try {
			return ConvertFromCertificationRequest(request, options);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw Exceptions.IoException("certification request cannot be re-encoded as C509: " + e.Message, e);
		}
	}

	private static C509CertificationRequest ConvertFromCertificationRequest(CertificationRequest request, C509ConversionOptions options) {
		CertificationRequestInfo info = request.GetCertificationRequestInfo();
		if (!info.Version.HasValue(0)) {
			throw new System.IO.IOException("only version 1 certification requests can be re-encoded as C509");
		}
		if (request.Signature.PadBits != 0) {
			throw new System.IO.IOException("C509 subjectSignatureValue BIT STRING must have zero unused bits");
		}
		Extensions extensionRequest = null;
		string challengePassword = null;
		bool challengePasswordPrintable = false;
		Asn1Set attributeSet = info.Attributes;
		ByteArrayOutputStream attrOut = new ByteArrayOutputStream();
		CborEncoder attrEnc = new CborEncoder(attrOut);
		int attributeCount = attributeSet == null ? 0 : attributeSet.Count;
		attrEnc.WriteArrayHeader(2 * attributeCount);
		for (int i = 0; i != attributeCount; i++) {
			Attribute attribute = Attribute.GetInstance(attributeSet.GetObjectAt(i));
			Asn1Set values = attribute.GetAttrValues();
			C509Extensions extensionRequestValue = null;
			C509PrivateKeyPossessionStatement possessionStatement = null;
			if (pkcs_9_at_extensionRequest.Equals(attribute.GetAttrType()) && values.Count == 1) {
				try {
					extensionRequestValue = C509Extensions.FromX509Extensions(Extensions.GetInstance(values.GetObjectAt(0)));
				}
				catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
					// not a well-formed Extensions value; carry it in the generic form
				}
			}
			if (id_aa_privateKeyPossessionStatement.Equals(attribute.GetAttrType()) && values.Count == 1) {
				try {
					possessionStatement = C509PrivateKeyPossessionStatement.FromPrivateKeyPossessionStatement(PrivateKeyPossessionStatement.GetInstance(values.GetObjectAt(0)), options);
				}
				catch (System.IO.IOException e) {
					// the name or the certificate cannot be represented in C509; carry it in the generic form
				}
				catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
					// not a well-formed PrivateKeyPossessionStatement; carry it in the generic form
				}
			}
			if (extensionRequestValue != null) {
				attrEnc.WriteInteger(C509Attribute.EXTENSION_REQUEST);
				extensionRequestValue.EncodeTo(attrEnc);
			}
			else if (possessionStatement != null) {
				attrEnc.WriteInteger(C509Attribute.PRIVATE_KEY_POSSESSION_STATEMENT);
				possessionStatement.EncodeTo(false, attrEnc);
			}
			else if (pkcs_9_at_challengePassword.Equals(attribute.GetAttrType()) && values.Count == 1 && (values.GetObjectAt(0) is Asn1utf8String || values.GetObjectAt(0) is Asn1PrintableString)) {
				attrEnc.WriteInteger(C509Attribute.CHALLENGE_PASSWORD);
				if (values.GetObjectAt(0) is Asn1PrintableString) {
					attrEnc.WriteTag(TAG_PRINTABLE_STRING);
					attrEnc.WriteTextString(((Asn1PrintableString)values.GetObjectAt(0)).GetString());
				}
				else {
					attrEnc.WriteTextString(((Asn1utf8String)values.GetObjectAt(0)).GetString());
				}
			}
			else if (values.Count == 0) {
				throw new System.IO.IOException("certification request attribute with no values cannot be re-encoded as C509");
			}
			else {
				// generic form: the DER-encoded attribute values SET (Section 4.3)
				attrEnc.WriteByteString(C509Oids.ToContents(attribute.GetAttrType()));
				attrEnc.WriteByteString(values.GetEncoded(IAsn1Encoding.DER));
			}
		}
		C509AlgorithmIdentifier sigAlg = C509AlgorithmIdentifier.ForSignatureAlgorithm(request.SignatureAlgorithm);
		C509AlgorithmIdentifier pkAlg = C509AlgorithmIdentifier.ForPublicKeyAlgorithm(info.SubjectPublicKeyInfo.Algorithm);
		C509Name subjectName;
		try {
			subjectName = C509Name.FromX500Name(X500Name.GetInstance(X500Name.GetInstance(info.Subject)));
		}
		catch (System.ArgumentException e) {
			throw Exceptions.IoException(e.Message, e);
		}
		byte[] subjectPublicKeyItem = C509PublicKeyCodec.EncodeSubjectPublicKey(pkAlg, info.SubjectPublicKeyInfo, options.IsPointCompression(), false);
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		CborEncoder @out = new CborEncoder(bOut);
		@out.WriteInteger(TYPE_REENCODED_PKCS10);
		sigAlg.EncodeTo(@out);
		subjectName.EncodeTo(@out);
		pkAlg.EncodeTo(@out);
		@out.WriteEncoded(subjectPublicKeyItem);
		@out.WriteEncoded(attrOut.ToByteArray());
		C509CertificationRequest c509 = Create(bOut.ToByteArray(), request.Signature.GetBytes(), options);
		byte[] rebuilt = c509.ToCertificationRequest().GetEncoded(IAsn1Encoding.DER);
		byte[] original = request.GetEncoded(IAsn1Encoding.DER);
		if (!Arrays.AreEqual(rebuilt, original)) {
			throw new System.IO.IOException("certification request cannot be losslessly re-encoded as C509 - it is not DER or uses a construct outside the C509 profile");
		}
		return c509;
	}

	/*
	 * Reconstruct the RFC 2986 certification request a CBOR re-encoded C509
	 * certification request stands for.
	 *
	 * @throws IllegalStateException if this is a natively signed request.
	 * @throws IOException if an attribute has no DER reconstruction - a
	 *         privateKeyPossessionStatement carrying a natively signed certificate.
	 */
	public virtual CertificationRequest ToCertificationRequest() {
		if (requestType != TYPE_REENCODED_PKCS10) {
			throw new System.InvalidOperationException("a natively signed C509 certification request has no RFC 2986 form - its signature covers the CBOR encoding");
		}
		Asn1Encodable[] attributeElements = new Asn1Encodable[attributes.Length];
		for (int i = 0; i != attributes.Length; i++) {
			attributeElements[i] = ToPKCS10Attribute(attributes[i]);
		}
		CertificationRequestInfo info = new CertificationRequestInfo(subject.ToX500Name(), subjectPublicKeyInfo, new DerSet(attributeElements));
		return new CertificationRequest(info, subjectSignatureAlgorithm.ToX509AlgorithmIdentifier(), new DerBitString(signature));
	}

	private static Attribute ToPKCS10Attribute(C509Attribute attribute) {
		long? registryValue = attribute.GetRegistryValue();
		CborDecoder valueIn = new CborDecoder(attribute.GetValueEncoding());
		if (registryValue == null) {
			byte[] derValue = valueIn.ReadByteString();
			valueIn.ExpectEnd();
			return new Attribute(attribute.GetAttrType(), ParseAttributeValues(derValue));
		}
		switch (registryValue.IntValue()) {
		case C509Attribute.EXTENSION_REQUEST:
			{
				C509Extensions extensions = C509Extensions.Parse(false, valueIn);
				valueIn.ExpectEnd();
				Extensions x509Extensions = extensions.ToX509Extensions();
				if (x509Extensions == null) {
					x509Extensions = new Extensions(new Extension[0]);
				}
				return new Attribute(attribute.GetAttrType(), new DerSet(x509Extensions));
			}
		case C509Attribute.CHALLENGE_PASSWORD:
			{
				bool printable = valueIn.PeekMajorType() == CborType.TAG;
				string password = ReadChallengePassword(valueIn);
				valueIn.ExpectEnd();
				return new Attribute(attribute.GetAttrType(), new DerSet(printable ? (Asn1Encodable)(new DerPrintableString(password)) : new DerUtf8String(password)));
			}
		case C509Attribute.PRIVATE_KEY_POSSESSION_STATEMENT:
			{
				C509PrivateKeyPossessionStatement statement = C509PrivateKeyPossessionStatement.Parse(false, valueIn);
				valueIn.ExpectEnd();
				return new Attribute(attribute.GetAttrType(), new DerSet(statement.ToPrivateKeyPossessionStatement()));
			}
		default:
			throw new System.IO.IOException("C509 CR attribute " + Strings.Of(registryValue) + " has no RFC 2986 reconstruction");
		}
	}

	/*
	 * Return the complete CBOR encoding of this certification request.
	 */
	public virtual byte[] GetEncoded() {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		CborEncoder @out = new CborEncoder(bOut);
		@out.WriteArrayHeader(7);
		EncodeTBSTo(@out);
		@out.WriteEncoded(signatureValueItem);
		return bOut.ToByteArray();
	}

	/*
	 * Return the encoding of the TBSCertificationRequest group as a CBOR sequence -
	 * for a natively signed request, the exact bytes the signature covers.
	 */
	public virtual byte[] GetTBSCertificationRequestEncoded() {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		EncodeTBSTo(new CborEncoder(bOut));
		return bOut.ToByteArray();
	}

	private void EncodeTBSTo(CborEncoder @out) {
		@out.WriteInteger(requestType);
		subjectSignatureAlgorithm.EncodeTo(@out);
		subject.EncodeTo(@out);
		subjectPublicKeyAlgorithm.EncodeTo(@out);
		@out.WriteEncoded(subjectPublicKeyItem);
		@out.WriteArrayHeader(2 * attributes.Length);
		for (int i = 0; i != attributes.Length; i++) {
			C509Attribute attribute = attributes[i];
			if (attribute.GetRegistryValue() != null) {
				@out.WriteInteger(attribute.GetRegistryValue().LongValue());
			}
			else {
				@out.WriteByteString(C509Oids.ToContents(attribute.GetAttrType()));
			}
			@out.WriteEncoded(attribute.GetValueEncoding());
		}
	}

	/*
	 * Return the request type ({@link #TYPE_NATIVE} or {@link #TYPE_REENCODED_PKCS10}).
	 */
	public virtual int GetRequestType() {
		return requestType;
	}

	/*
	 * Return the subject signature algorithm.
	 */
	public virtual C509AlgorithmIdentifier GetSubjectSignatureAlgorithm() {
		return subjectSignatureAlgorithm;
	}

	/*
	 * Return the subject name.
	 */
	public virtual X500Name GetSubject() {
		return subject.ToX500Name();
	}

	/*
	 * Return the subject public key algorithm.
	 */
	public virtual C509AlgorithmIdentifier GetSubjectPublicKeyAlgorithm() {
		return subjectPublicKeyAlgorithm;
	}

	/*
	 * Return the subject public key.
	 */
	public virtual SubjectPublicKeyInfo GetSubjectPublicKeyInfo() {
		return subjectPublicKeyInfo;
	}

	/*
	 * Return the request attributes.
	 */
	public virtual C509Attribute[] GetAttributes() {
		C509Attribute[] result = new C509Attribute[attributes.Length];
		JavaSystem.Arraycopy(attributes, 0, result, 0, attributes.Length);
		return result;
	}

	/*
	 * Return the signature value in its X.509 form: for an ECDSA style algorithm the
	 * DER SEQUENCE of the two INTEGERs, for an RFC 6955 proof-of-possession algorithm
	 * the DER DhSigStatic, otherwise the BIT STRING value field unchanged.
	 */
	public virtual byte[] GetSignature() {
		return Arrays.Clone(signature);
	}
}

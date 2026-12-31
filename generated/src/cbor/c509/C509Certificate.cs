namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CborDecoder = Org.BouncyCastle.Cbor.CborDecoder;
using CborEncoder = Org.BouncyCastle.Cbor.CborEncoder;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;
using TbsCertificateStructure = Org.BouncyCastle.Asn1.X509.TbsCertificateStructure;
using Time = Org.BouncyCastle.Asn1.X509.Time;
using V3TbsCertificateGenerator = Org.BouncyCastle.Asn1.X509.V3TbsCertificateGenerator;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;
using X509CertificateStructure = Org.BouncyCastle.Asn1.X509.X509CertificateStructure;

/// <summary>A C509 certificate (Section 3 of draft-ietf-cose-cbor-encoded-cert-21):</summary>
/// <remarks>
/// <code>
/// C509Certificate = [ TBSCertificate, issuerSignatureValue: any ]
/// </code>
/// where the ten elements of the TBSCertificate group are inlined into the array, and
/// for a natively signed certificate the signature is computed over their encoding as
/// a CBOR sequence (RFC 8742).
/// <para>
/// Two certificate types are supported: natively signed C509 certificates
/// (<see cref="C509Certificate.TypeNative"/>), where the signature covers the CBOR itself, and CBOR
/// re-encoded X.509 v3 DER certificates (<see cref="C509Certificate.TypeReencodedX509"/>), where the
/// signature is copied from the DER encoding and remains verifiable only over the
/// reconstructed DER, available from <see cref="C509Certificate.ToX509Certificate"/>.
/// </para><para>
/// All fields are validated and their X.509 views materialized at parse time, and only
/// deterministically encoded input in the forms this class itself produces is
/// accepted, so for every accepted encoding <c>getInstance(enc).getEncoded()</c> is
/// byte identical to <c>enc</c>. Conversion from X.509 with
/// <see cref="C509Certificate.FromX509Certificate"/> is gated on exact
/// invertibility: if re-encoding the resulting C509 certificate does not reproduce the
/// input DER byte for byte, the conversion is refused rather than allowed to produce a
/// certificate whose signature could never verify.</para>
/// </remarks>
public partial class C509Certificate {
	/// <summary>Natively signed C509 certificate (c509CertificateType = 2).</summary>
	public const int TypeNative = 2;

	/// <summary>CBOR re-encoded X.509 v3 DER certificate (c509CertificateType = 3).</summary>
	public const int TypeReencodedX509 = 3;

	/// <summary>
	/// The validityNotAfter value standing for the GeneralizedTime 99991231235959Z,
	/// "no well-defined expiration date" (RFC 5280 Section 4.1.2.5), carried in C509 as
	/// the CBOR simple value null.
	/// </summary>
	public const long NoExpirationDate = 253402300799L;

	private readonly int certificateType;

	private readonly byte[] serialNumber;

	private readonly C509AlgorithmIdentifier issuerSignatureAlgorithm;

	private readonly C509Name issuer;

	private readonly long notBefore;

	private readonly long notAfter;

	private readonly C509Name subject;

	private readonly C509AlgorithmIdentifier subjectPublicKeyAlgorithm;

	private readonly byte[] subjectPublicKeyItem;

	private readonly SubjectPublicKeyInfo subjectPublicKeyInfo;

	private readonly C509Extensions extensions;

	private readonly byte[] signatureValueItem;

	private readonly byte[] signature;

	private C509Certificate(int certificateType, byte[] serialNumber, C509AlgorithmIdentifier issuerSignatureAlgorithm, C509Name issuer, long notBefore, long notAfter, C509Name subject, C509AlgorithmIdentifier subjectPublicKeyAlgorithm, byte[] subjectPublicKeyItem, SubjectPublicKeyInfo subjectPublicKeyInfo, C509Extensions extensions, byte[] signatureValueItem, byte[] signature) {
		this.certificateType = certificateType;
		this.serialNumber = serialNumber;
		this.issuerSignatureAlgorithm = issuerSignatureAlgorithm;
		this.issuer = issuer;
		this.notBefore = notBefore;
		this.notAfter = notAfter;
		this.subject = subject;
		this.subjectPublicKeyAlgorithm = subjectPublicKeyAlgorithm;
		this.subjectPublicKeyItem = subjectPublicKeyItem;
		this.subjectPublicKeyInfo = subjectPublicKeyInfo;
		this.extensions = extensions;
		this.signatureValueItem = signatureValueItem;
		this.signature = signature;
	}

	/// <summary>Parse a C509 certificate from its CBOR encoding.</summary>
	public static C509Certificate GetInstance(byte[] encoding) {
		CborDecoder @in = new CborDecoder(encoding);
		int count = @in.ReadArrayHeader();
		if (count != 11) {
			throw new System.IO.IOException("C509Certificate array must have 11 elements");
		}
		C509Certificate cert = ParseFields(@in);
		@in.ExpectEnd();
		return cert;
	}

	/// <summary>
	/// Assemble a certificate from an encoded TBSCertificate (see
	/// <see cref="C509Certificate.CreateTBSCertificate"/>) and the newly created signature over it.
	/// </summary>
	/// <param name="tbsCertificate">the encoding of the TBSCertificate CBOR sequence.</param>
	/// <param name="signature">
	/// the signature value in its X.509 form (for ECDSA the DER
	///        SEQUENCE of the two INTEGERs, as produced by a ContentSigner).
	/// </param>
	public static C509Certificate Create(byte[] tbsCertificate, byte[] signature) {
		return Create(tbsCertificate, signature, C509ConversionOptions.Default);
	}

	/// <summary>
	/// Assemble a certificate from an encoded TBSCertificate and the newly created
	/// signature over it, with the options controlling the ECDSA signature component
	/// width.
	/// </summary>
	public static C509Certificate Create(byte[] tbsCertificate, byte[] signature, C509ConversionOptions options) {
		CborDecoder tbsIn = new CborDecoder(tbsCertificate);
		C509Certificate.Fields fields = ParseTBSFields(tbsIn);
		tbsIn.ExpectEnd();
		byte[] signatureValueItem = C509SignatureValueCodec.EncodeSignatureValue(fields.certificateType == TypeNative, fields.issuerSignatureAlgorithm, signature, options.GetEcdsaSignatureValueWidth());
		return fields.Build(signatureValueItem, signature);
	}

	private static C509Certificate ParseFields(CborDecoder @in) {
		C509Certificate.Fields fields = ParseTBSFields(@in);
		byte[] signatureValueItem = @in.ReadEncodedItem();
		CborDecoder valueIn = new CborDecoder(signatureValueItem);
		byte[] signature = C509SignatureValueCodec.DecodeSignatureValue(fields.certificateType == TypeNative, fields.issuerSignatureAlgorithm, valueIn);
		valueIn.ExpectEnd();
		return fields.Build(signatureValueItem, signature);
	}

	internal partial class Fields {
		internal int certificateType;

		internal byte[] serialNumber;

		internal C509AlgorithmIdentifier issuerSignatureAlgorithm;

		internal C509Name issuer;

		internal long notBefore;

		internal long notAfter;

		internal C509Name subject;

		internal C509AlgorithmIdentifier subjectPublicKeyAlgorithm;

		internal byte[] subjectPublicKeyItem;

		internal SubjectPublicKeyInfo subjectPublicKeyInfo;

		internal C509Extensions extensions;

		internal virtual C509Certificate Build(byte[] signatureValueItem, byte[] signature) {
			return new C509Certificate(certificateType, serialNumber, issuerSignatureAlgorithm, issuer, notBefore, notAfter, subject, subjectPublicKeyAlgorithm, subjectPublicKeyItem, subjectPublicKeyInfo, extensions, signatureValueItem, signature);
		}
	}

	private static C509Certificate.Fields ParseTBSFields(CborDecoder @in) {
		C509Certificate.Fields fields = new C509Certificate.Fields();
		fields.certificateType = @in.ReadInt();
		if (fields.certificateType != TypeNative && fields.certificateType != TypeReencodedX509) {
			throw new System.IO.IOException("unsupported c509CertificateType: " + fields.certificateType);
		}
		// an unregistered int code has a meaning only where there is no X.509 form to reconstruct
		bool nativeForm = fields.certificateType == TypeNative;
		fields.serialNumber = ReadSerialNumber(@in);
		fields.issuerSignatureAlgorithm = C509AlgorithmIdentifier.ParseSignatureAlgorithm(@in);
		if (@in.NextIsNull()) {
			@in.ReadNull();
			fields.issuer = null;
		}
		else {
			fields.issuer = C509Name.Parse(nativeForm, @in);
		}
		fields.notBefore = CheckValiditySeconds(@in.ReadUnsignedInteger(), "validityNotBefore");
		if (@in.NextIsNull()) {
			@in.ReadNull();
			fields.notAfter = NoExpirationDate;
		}
		else {
			fields.notAfter = CheckValiditySeconds(@in.ReadUnsignedInteger(), "validityNotAfter");
			if (fields.notAfter == NoExpirationDate) {
				throw new System.IO.IOException("validityNotAfter of 99991231235959Z must be encoded as null");
			}
		}
		fields.subject = C509Name.Parse(nativeForm, @in);
		if (fields.issuer != null && fields.issuer.Equals(fields.subject)) {
			throw new System.IO.IOException("C509 issuer identical to the subject must be encoded as null");
		}
		fields.subjectPublicKeyAlgorithm = C509AlgorithmIdentifier.ParsePublicKeyAlgorithm(@in);
		fields.subjectPublicKeyItem = @in.ReadEncodedItem();
		fields.subjectPublicKeyInfo = C509PublicKeyCodec.DecodeSubjectPublicKey(fields.subjectPublicKeyAlgorithm, fields.subjectPublicKeyItem);
		fields.extensions = C509Extensions.Parse(nativeForm, @in);
		return fields;
	}

	/// <summary>
	/// Check a validity value read from an encoding lies in the X.509 time domain. The
	/// C509 validity fields are unbounded CBOR unsigned integers, but the X.509 view of
	/// them, a Time, reaches no further than <see cref="C509Certificate.NoExpirationDate"/>, so a larger
	/// value has no X.509 meaning to agree on: converting it to milliseconds overflows,
	/// and the reconstructed date it lands on collides with that of a legitimate value.
	/// Values are rejected here rather than clamped so that the encoding a certificate
	/// was accepted from stays the encoding its X.509 view was built from.
	/// </summary>
	private static long CheckValiditySeconds(long seconds, string @field) {
		// CBORDecoder.readUnsignedInteger() has already excluded negative values
		if (seconds > NoExpirationDate) {
			throw new System.IO.IOException(@field + " is after 99991231235959Z: " + seconds);
		}
		return seconds;
	}

	/// <summary>
	/// Convert a C509 validity value in POSIX seconds, as returned by
	/// <see cref="C509Certificate.NotBefore"/> and <see cref="C509Certificate.NotAfter"/>, to a Date.
	/// </summary>
	/// <param name="seconds">a validity value in POSIX seconds.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the value lies outside the X.509 time domain,
	///         which the validity values of a parsed or generated certificate cannot.
	/// </remarks>
	public static Date ToDate(long seconds) {
		if (seconds < 0 || seconds > NoExpirationDate) {
			throw new System.ArgumentException("validity value outside the X.509 time domain: " + seconds);
		}
		return new Date(seconds * 1000);
	}

	/// <summary>
	/// Encode the TBSCertificate group for a certificate about to be signed. For a
	/// natively signed certificate the returned encoding is exactly the byte string
	/// the signature is computed over.
	/// </summary>
	/// <param name="certificateType">
	/// <see cref="C509Certificate.TypeNative"/> or <see cref="C509Certificate.TypeReencodedX509"/>.
	/// </param>
	/// <param name="serialNumber">the certificate serial number, which must not be negative.</param>
	/// <param name="issuerSignatureAlgorithm">the X.509 signature algorithm.</param>
	/// <param name="issuer">
	/// the issuer name, or null when identical to the subject. An issuer is
	///        carried as null only when its DER encoding is identical to the subject's.
	/// </param>
	/// <param name="notBefore">start of validity.</param>
	/// <param name="notAfter">end of validity, null standing for no well-defined expiration.</param>
	/// <param name="subject">the subject name.</param>
	/// <param name="subjectPublicKeyInfo">the subject public key.</param>
	/// <param name="extensions">the certificate extensions, or null for none.</param>
	public static byte[] CreateTBSCertificate(int certificateType, BigInteger serialNumber, AlgorithmIdentifier issuerSignatureAlgorithm, X500Name issuer, Date notBefore, Date notAfter, X500Name subject, SubjectPublicKeyInfo subjectPublicKeyInfo, Extensions extensions, C509ConversionOptions options) {
		if (certificateType != TypeNative && certificateType != TypeReencodedX509) {
			throw new System.IO.IOException("unsupported c509CertificateType: " + certificateType);
		}
		CheckSerialNumber(serialNumber);
		C509AlgorithmIdentifier sigAlg = C509AlgorithmIdentifier.ForSignatureAlgorithm(issuerSignatureAlgorithm);
		C509AlgorithmIdentifier pkAlg = C509AlgorithmIdentifier.ForPublicKeyAlgorithm(subjectPublicKeyInfo.Algorithm);
		bool nativeForm = certificateType == TypeNative;
		C509Name subjectName = FromX500NameChecked(nativeForm, subject);
		C509Name issuerName = null;
		// null only for an octet-for-octet identical issuer (Section 3.1.4); X500Name.equals is too lenient
		if (issuer != null && !Arrays.AreEqual(issuer.GetEncoded(IAsn1Encoding.Der), subject.GetEncoded(IAsn1Encoding.Der))) {
			issuerName = FromX500NameChecked(nativeForm, issuer);
		}
		byte[] subjectPublicKeyItem = C509PublicKeyCodec.EncodeSubjectPublicKey(pkAlg, subjectPublicKeyInfo, options.IsPointCompression(), certificateType == TypeNative);
		C509Extensions c509Extensions = C509Extensions.FromX509Extensions(nativeForm, extensions);
		if (certificateType == TypeNative) {
			CheckNativeExtensions(c509Extensions);
		}
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		CborEncoder @out = new CborEncoder(bOut);
		@out.WriteInteger(certificateType);
		WriteSerialNumber(@out, serialNumber);
		sigAlg.EncodeTo(@out);
		if (issuerName == null) {
			@out.WriteNull();
		}
		else {
			issuerName.EncodeTo(@out);
		}
		@out.WriteUnsignedInteger(ToEpochSeconds(notBefore, "validityNotBefore"));
		if (notAfter == null) {
			@out.WriteNull();
		}
		else {
			long notAfterSeconds = ToEpochSeconds(notAfter, "validityNotAfter");
			if (notAfterSeconds == NoExpirationDate) {
				@out.WriteNull();
			}
			else {
				@out.WriteUnsignedInteger(notAfterSeconds);
			}
		}
		subjectName.EncodeTo(@out);
		pkAlg.EncodeTo(@out);
		@out.WriteEncoded(subjectPublicKeyItem);
		c509Extensions.EncodeTo(@out);
		return bOut.ToByteArray();
	}

	private static C509Name FromX500NameChecked(bool nativeForm, X500Name name) {
		try {
			return C509Name.FromX500Name(nativeForm, name);
		}
		catch (System.ArgumentException e) {
			throw Exceptions.IoException(e.Message, e);
		}
	}

	/// <summary>
	/// A natively signed certificate must use only specific CBOR encodings
	/// (Section 3.7); a registered extension that fell back to the generic ~oid form
	/// cannot be part of one.
	/// </summary>
	private static void CheckNativeExtensions(C509Extensions extensions) {
		for (int i = 0; i != extensions.Size(); i++) {
			C509Extension ext = extensions.GetExtension(i);
			if (ext.RegistryValue == null && C509ExtensionType.GetValue(ext.ExtnId) != null) {
				throw new System.IO.IOException("extension " + ext.ExtnId + " cannot use its specific CBOR encoding and so cannot appear in a natively signed certificate");
			}
		}
	}

	private static long ToEpochSeconds(Date date, string @field) {
		long millis = date.GetTime();
		if (millis % 1000 != 0) {
			throw new System.IO.IOException(@field + " must be a whole number of seconds");
		}
		long seconds = millis / 1000;
		if (seconds < 0) {
			throw new System.IO.IOException(@field + " must not be before 1970-01-01T00:00:00Z");
		}
		if (seconds > NoExpirationDate) {
			throw new System.IO.IOException(@field + " must not be after 9999-12-31T23:59:59Z");
		}
		return seconds;
	}

	/// <summary>
	/// Convert a DER-encoded X.509 v3 certificate to a CBOR re-encoded C509
	/// certificate (type 3) using the default conversion options.
	/// </summary>
	public static C509Certificate FromX509Certificate(byte[] derEncoding) {
		return FromX509Certificate(ParseX509(derEncoding), C509ConversionOptions.Default);
	}

	/// <summary>
	/// Convert a DER-encoded X.509 v3 certificate to a CBOR re-encoded C509
	/// certificate (type 3).
	/// </summary>
	/// <remarks>
	/// The conversion is gated on exact invertibility: after converting, the X.509
	/// certificate is reconstructed and compared byte for byte with the input, and any
	/// difference (a certificate that is not DER, or uses a construct the C509 profile
	/// cannot carry, such as a multi-valued RDN) fails the conversion with an
	/// IOException rather than producing a certificate whose copied signature could
	/// never verify.
	/// </remarks>
	public static C509Certificate FromX509Certificate(X509CertificateStructure x509Certificate, C509ConversionOptions options) {
		try {
			return ConvertFromX509(x509Certificate, options);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			// lazily decoded components of a malformed certificate surface unchecked
			// exceptions from their accessors; the conversion boundary reports them all
			// as conversion failures
			throw Exceptions.IoException("X.509 certificate cannot be re-encoded as C509: " + e.Message, e);
		}
	}

	private static C509Certificate ConvertFromX509(X509CertificateStructure x509Certificate, C509ConversionOptions options) {
		TbsCertificateStructure tbs = x509Certificate.TbsCertificate;
		if (tbs.Version != 3) {
			throw new System.IO.IOException("only X.509 v3 certificates can be re-encoded as C509");
		}
		if (!x509Certificate.SignatureAlgorithm.Equals(tbs.Signature)) {
			throw new System.IO.IOException("signatureAlgorithm does not match the TBSCertificate signature field");
		}
		if (tbs.IssuerUniqueID != null || tbs.SubjectUniqueID != null) {
			throw new System.IO.IOException("issuerUniqueID and subjectUniqueID are not supported by C509");
		}
		if (tbs.SerialNumber.Value.Signum() < 0) {
			throw new System.IO.IOException("certificateSerialNumber must not be negative");
		}
		if (x509Certificate.Signature.PadBits != 0) {
			throw new System.IO.IOException("C509 signatureValue BIT STRING must have zero unused bits");
		}
		byte[] tbsEncoding = CreateTBSCertificate(TypeReencodedX509, tbs.SerialNumber.Value, tbs.Signature, X500Name.GetInstance(tbs.Issuer), tbs.StartDate.GetDate(), tbs.EndDate.GetDate(), X500Name.GetInstance(tbs.Subject), tbs.SubjectPublicKeyInfo, Extensions.GetInstance(tbs.Extensions), options);
		C509Certificate c509 = Create(tbsEncoding, x509Certificate.Signature.Bytes, options);
		// the invertibility gate: re-encoding must reproduce the input exactly, or the
		// copied signature could never be verified again
		byte[] rebuilt = c509.ToX509Certificate().GetEncoded(IAsn1Encoding.Der);
		byte[] original = x509Certificate.GetEncoded(IAsn1Encoding.Der);
		if (!Arrays.AreEqual(rebuilt, original)) {
			throw new System.IO.IOException("X.509 certificate cannot be losslessly re-encoded as C509 - it is not DER or uses a construct outside the C509 profile");
		}
		return c509;
	}

	/// <summary>
	/// Read a CertificateSerialNumber (Section 3.1.2 - the unsigned magnitude as a byte
	/// string), returning the magnitude.
	/// </summary>
	internal static byte[] ReadSerialNumber(CborDecoder @in) {
		byte[] serialMagnitude = @in.ReadByteString();
		if (serialMagnitude.Length > 0 && serialMagnitude[0] == 0) {
			throw new System.IO.IOException("C509 certificateSerialNumber with leading zero octet");
		}
		return serialMagnitude;
	}

	internal static void CheckSerialNumber(BigInteger serialNumber) {
		if (serialNumber.Signum() < 0) {
			throw new System.IO.IOException("certificateSerialNumber must not be negative");
		}
	}

	/// <summary>
	/// Write a CertificateSerialNumber, which must already have been checked with
	/// <c>checkSerialNumber</c>.
	/// </summary>
	internal static void WriteSerialNumber(CborEncoder @out, BigInteger serialNumber) {
		@out.WriteByteString(BigIntegers.AsUnsignedByteArray(serialNumber));
	}

	private static X509CertificateStructure ParseX509(byte[] derEncoding) {
		try {
			return X509CertificateStructure.GetInstance(Asn1Sequence.GetInstance(derEncoding));
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw Exceptions.IoException("malformed X.509 certificate", e);
		}
	}

	/// <summary>
	/// Reconstruct the X.509 certificate a CBOR re-encoded C509 certificate stands
	/// for. For a type 3 certificate the result is byte for byte the DER certificate
	/// that was re-encoded, and its signature verifies in the usual X.509 way.
	/// </summary>
	/// <remarks>
	/// Throws <c>IllegalStateException</c> if this is a natively signed certificate - its
	///         signature only covers the CBOR encoding, so no verifiable X.509 view of
	///         it exists.
	/// </remarks>
	public virtual X509CertificateStructure ToX509Certificate() {
		if (certificateType != TypeReencodedX509) {
			throw new System.InvalidOperationException("a natively signed C509 certificate has no X.509 form - its signature covers the CBOR encoding");
		}
		V3TbsCertificateGenerator tbsGen = new V3TbsCertificateGenerator();
		tbsGen.SetSerialNumber(new DerInteger(SerialNumber));
		tbsGen.SetSignature(issuerSignatureAlgorithm.ToX509AlgorithmIdentifier());
		X500Name issuerName = issuer == null ? subject.ToX500Name() : issuer.ToX500Name();
		tbsGen.SetIssuer(global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(issuerName));
		tbsGen.SetStartDate(new Time(ToDate(notBefore), Locale.US));
		tbsGen.SetEndDate(new Time(ToDate(notAfter), Locale.US));
		tbsGen.SetSubject(global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(subject.ToX500Name()));
		tbsGen.SetSubjectPublicKeyInfo(subjectPublicKeyInfo);
		Extensions x509Extensions = extensions.ToX509Extensions();
		if (x509Extensions != null) {
			tbsGen.SetExtensions(global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(x509Extensions));
		}
		TbsCertificateStructure tbs = tbsGen.GenerateTbsCertificate();
		return X509CertificateStructure.GetInstance(new DerSequence(new Asn1Encodable[] { tbs, issuerSignatureAlgorithm.ToX509AlgorithmIdentifier(), new DerBitString(signature) }));
	}

	/// <summary>Return the complete CBOR encoding of this certificate.</summary>
	public virtual byte[] Encoded {
		get {
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			CborEncoder @out = new CborEncoder(bOut);
			@out.WriteArrayHeader(11);
			EncodeTBSTo(@out);
			@out.WriteEncoded(signatureValueItem);
			return bOut.ToByteArray();
		}
	}

	/// <summary>
	/// Return the encoding of the TBSCertificate group as a CBOR sequence - for a
	/// natively signed certificate, the exact bytes the signature covers.
	/// </summary>
	public virtual byte[] TBSCertificateEncoded {
		get {
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			EncodeTBSTo(new CborEncoder(bOut));
			return bOut.ToByteArray();
		}
	}

	private void EncodeTBSTo(CborEncoder @out) {
		@out.WriteInteger(certificateType);
		@out.WriteByteString(serialNumber);
		issuerSignatureAlgorithm.EncodeTo(@out);
		if (issuer == null) {
			@out.WriteNull();
		}
		else {
			issuer.EncodeTo(@out);
		}
		@out.WriteUnsignedInteger(notBefore);
		if (notAfter == NoExpirationDate) {
			@out.WriteNull();
		}
		else {
			@out.WriteUnsignedInteger(notAfter);
		}
		subject.EncodeTo(@out);
		subjectPublicKeyAlgorithm.EncodeTo(@out);
		@out.WriteEncoded(subjectPublicKeyItem);
		extensions.EncodeTo(@out);
	}

	/// <summary>
	/// Return the certificate type (<see cref="C509Certificate.TypeNative"/> or <see cref="C509Certificate.TypeReencodedX509"/>).
	/// </summary>
	public virtual int CertificateType {
		get {
			return certificateType;
		}
	}

	/// <summary>Return the certificate serial number.</summary>
	public virtual BigInteger SerialNumber {
		get {
			return new BigInteger(1, serialNumber);
		}
	}

	/// <summary>Return the issuer signature algorithm.</summary>
	public virtual C509AlgorithmIdentifier IssuerSignatureAlgorithm {
		get {
			return issuerSignatureAlgorithm;
		}
	}

	/// <summary>
	/// Return the issuer name. In the C509 encoding an issuer octet-for-octet identical
	/// to the subject is carried as null; this accessor resolves that back to the subject name.
	/// </summary>
	public virtual X500Name Issuer {
		get {
			return issuer == null ? subject.ToX500Name() : issuer.ToX500Name();
		}
	}

	/// <summary>
	/// Return true if the issuer field is carried as null, standing for an issuer
	/// octet-for-octet identical to the subject (Section 3.1.4).
	/// </summary>
	public virtual bool IsSelfIssued {
		get {
			return issuer == null;
		}
	}

	/// <summary>Return the start of validity, in POSIX seconds.</summary>
	public virtual long NotBefore {
		get {
			return notBefore;
		}
	}

	/// <summary>
	/// Return the end of validity, in POSIX seconds; <see cref="C509Certificate.NoExpirationDate"/>
	/// stands for no well-defined expiration date.
	/// </summary>
	public virtual long NotAfter {
		get {
			return notAfter;
		}
	}

	/// <summary>Return the subject name.</summary>
	public virtual X500Name Subject {
		get {
			return subject.ToX500Name();
		}
	}

	/// <summary>Return the subject public key algorithm.</summary>
	public virtual C509AlgorithmIdentifier SubjectPublicKeyAlgorithm {
		get {
			return subjectPublicKeyAlgorithm;
		}
	}

	/// <summary>
	/// Return the subject public key. For a re-encoded certificate whose point was
	/// compressed with the 0xfe/0xfd markers, the point has been expanded back to the
	/// uncompressed form the DER encoding held.
	/// </summary>
	public virtual SubjectPublicKeyInfo SubjectPublicKeyInfo {
		get {
			return subjectPublicKeyInfo;
		}
	}

	/// <summary>Return the extensions.</summary>
	public virtual C509Extensions GetExtensions() {
		return extensions;
	}

	/// <summary>
	/// Return the signature value in its X.509 form: for an ECDSA style algorithm the
	/// DER SEQUENCE of the two INTEGERs, for an RFC 6955 proof-of-possession algorithm
	/// the DER DhSigStatic, otherwise the BIT STRING value field unchanged. This is the
	/// form a ContentVerifier checks.
	/// </summary>
	public virtual byte[] Signature {
		get {
			return Arrays.Clone(signature);
		}
	}

	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (!(o is C509Certificate)) {
			return false;
		}
		try {
			return Arrays.AreEqual(Encoded, ((C509Certificate)o).Encoded);
		}
		catch (System.IO.IOException e) {
			return false;
		}
	}

	public override int GetHashCode() {
		try {
			return Arrays.HashCode(Encoded);
		}
		catch (System.IO.IOException e) {
			return 0;
		}
	}
}

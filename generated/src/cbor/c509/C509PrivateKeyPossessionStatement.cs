namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CborDecoder = Org.BouncyCastle.Cbor.CborDecoder;
using CborEncoder = Org.BouncyCastle.Cbor.CborEncoder;
using CborType = Org.BouncyCastle.Cbor.CborType;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IssuerAndSerialNumber = Org.BouncyCastle.Asn1.Pkcs.IssuerAndSerialNumber;
using PrivateKeyPossessionStatement = Org.BouncyCastle.Asn1.X509.PrivateKeyPossessionStatement;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;
using X509CertificateStructure = Org.BouncyCastle.Asn1.X509.X509CertificateStructure;

/*
 * The C509 form of the RFC 9883 privateKeyPossessionStatement certification request
 * attribute (Section 4.3.3 of draft-ietf-cose-cbor-encoded-cert-21):
 * <pre>
 * PrivateKeyPossessionStatement = [
 *   issuer: Name,
 *   certificateSerialNumber: CertificateSerialNumber,
 *   cert: C509CertData / null,
 * ]
 * </pre>
 * The issuer and serial number name the signature certificate whose holder vouches
 * for possession of the key-establishment private key; the certificate itself may be
 * carried alongside, as a C509 certificate of either type. In a CBOR re-encoded
 * (type 3) request the certificate must itself be a re-encoded (type 3) C509
 * certificate, or the RFC 2986 request cannot be reconstructed.
 */
public partial class C509PrivateKeyPossessionStatement {
	private readonly X500Name issuer;

	private readonly BigInteger serialNumber;

	private readonly C509Certificate certificate;

	/*
	 * A statement naming the signature certificate without carrying it.
	 */
	public C509PrivateKeyPossessionStatement(X500Name issuer, BigInteger serialNumber) : this(issuer, serialNumber, null) {
	}

	/*
	 * A statement carrying the signature certificate, named by its own issuer and
	 * serial number.
	 */
	public C509PrivateKeyPossessionStatement(C509Certificate certificate) : this(certificate.GetIssuer(), certificate.GetSerialNumber(), certificate) {
	}

	/*
	 * A statement naming the signature certificate, optionally carrying it.
	 *
	 * @param certificate the signature certificate, or null to omit it.
	 */
	public C509PrivateKeyPossessionStatement(X500Name issuer, BigInteger serialNumber, C509Certificate certificate) {
		if (issuer == null || serialNumber == null) {
			throw new System.ArgumentNullException(null, "issuer and serialNumber are required");
		}
		this.issuer = issuer;
		this.serialNumber = serialNumber;
		this.certificate = certificate;
	}

	/*
	 * Parse a statement from the CBOR encoding of the attribute value (the array).
	 */
	public static C509PrivateKeyPossessionStatement GetInstance(byte[] cborEncoding) {
		CborDecoder @in = new CborDecoder(cborEncoding);
		C509PrivateKeyPossessionStatement statement = Parse(false, @in);
		@in.ExpectEnd();
		return statement;
	}

	internal static C509PrivateKeyPossessionStatement Parse(bool nativeForm, CborDecoder @in) {
		if (@in.ReadArrayHeader() != 3) {
			throw new System.IO.IOException("C509 PrivateKeyPossessionStatement array must have 3 elements");
		}
		X500Name issuer = C509Name.Parse(nativeForm, @in).ToX500Name();
		BigInteger serialNumber = new BigInteger(1, C509Certificate.ReadSerialNumber(@in));
		C509Certificate certificate = null;
		if (@in.NextIsNull()) {
			@in.ReadNull();
		}
		else if (@in.PeekMajorType() == CborType.BYTE_STRING) {
			certificate = C509Certificate.GetInstance(@in.ReadByteString());
		}
		else {
			throw new System.IO.IOException("C509 PrivateKeyPossessionStatement cert must be C509CertData or null");
		}
		return new C509PrivateKeyPossessionStatement(issuer, serialNumber, certificate);
	}

	/*
	 * Build the C509 form of an RFC 9883 statement, re-encoding any certificate it
	 * carries as a type 3 C509 certificate.
	 *
	 * @throws IOException if the issuer name or the certificate cannot be represented in C509.
	 */
	public static C509PrivateKeyPossessionStatement FromPrivateKeyPossessionStatement(PrivateKeyPossessionStatement statement, C509ConversionOptions options) {
		IssuerAndSerialNumber signer = statement.GetSigner();
		C509Certificate certificate = null;
		if (statement.GetCert() != null) {
			certificate = C509Certificate.FromX509Certificate(statement.GetCert(), options);
		}
		C509PrivateKeyPossessionStatement c509 = new C509PrivateKeyPossessionStatement(X500Name.GetInstance(signer.Name), signer.CertificateSerialNumber.Value, certificate);
		// the name conversion is what can fail; do it now rather than at encoding time
		c509.GetEncoded();
		return c509;
	}

	/*
	 * Return the RFC 9883 form of this statement.
	 *
	 * @throws IOException if the certificate carried is natively signed (type 2) and
	 *         so has no X.509 form.
	 */
	public virtual PrivateKeyPossessionStatement ToPrivateKeyPossessionStatement() {
		X509CertificateStructure cert = null;
		if (certificate != null) {
			if (certificate.GetCertificateType() != C509Certificate.TYPE_REENCODED_X509) {
				throw new System.IO.IOException("C509 PrivateKeyPossessionStatement carries a natively signed certificate, which has no X.509 form");
			}
			cert = certificate.ToX509Certificate();
		}
		return new PrivateKeyPossessionStatement(new IssuerAndSerialNumber(global::Org.BouncyCastle.Asn1.X509.X509Name.GetInstance(issuer), serialNumber), cert);
	}

	/*
	 * Return the issuer name of the signature certificate.
	 */
	public virtual X500Name GetIssuer() {
		return issuer;
	}

	/*
	 * Return the serial number of the signature certificate.
	 */
	public virtual BigInteger GetSerialNumber() {
		return serialNumber;
	}

	/*
	 * Return the signature certificate, or null if the statement only names it.
	 */
	public virtual C509Certificate GetCertificate() {
		return certificate;
	}

	/*
	 * Return the CBOR encoding of the attribute value.
	 */
	public virtual byte[] GetEncoded() {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		EncodeTo(false, new CborEncoder(bOut));
		return bOut.ToByteArray();
	}

	internal virtual void EncodeTo(bool nativeForm, CborEncoder @out) {
		C509Name issuerName;
		try {
			issuerName = C509Name.FromX500Name(nativeForm, issuer);
		}
		catch (System.ArgumentException e) {
			throw Exceptions.IoException("PrivateKeyPossessionStatement issuer " + e.Message, e);
		}
		C509Certificate.CheckSerialNumber(serialNumber);
		@out.WriteArrayHeader(3);
		issuerName.EncodeTo(@out);
		C509Certificate.WriteSerialNumber(@out, serialNumber);
		if (certificate == null) {
			@out.WriteNull();
		}
		else {
			@out.WriteByteString(certificate.GetEncoded());
		}
	}
}

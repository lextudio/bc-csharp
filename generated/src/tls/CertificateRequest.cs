namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using X500Name = Org.BouncyCastle.Asn1.X509.X509Name;

/*
 * Parsing and encoding of a <i>CertificateRequest</i> struct from RFC 4346:
 * <pre>
 * struct {
 *     ClientCertificateType certificate_types&lt;1..2^8-1&gt;;
 *     DistinguishedName certificate_authorities&lt;3..2^16-1&gt;;
 * } CertificateRequest;
 * </pre>
 * Updated for RFC 5246:
 * <pre>
 * struct {
 *     ClientCertificateType certificate_types&lt;1..2^8-1&gt;;
 *     SignatureAndHashAlgorithm supported_signature_algorithms&lt;2^16-1&gt;;
 *     DistinguishedName certificate_authorities&lt;0..2^16-1&gt;;
 * } CertificateRequest;
 * </pre>
 * Revised for RFC 8446:
 * <pre>
 * struct {
 *     opaque certificate_request_context&lt;0..2^8-1&gt;;
 *     Extension extensions&lt;2..2^16-1&gt;;
 * } CertificateRequest;
 * </pre>
 *
 * @see ClientCertificateType
 * @see X500Name
 */
public partial class CertificateRequest {
	private static Vector<object> CheckSupportedSignatureAlgorithms(Vector<object> supportedSignatureAlgorithms, short alertDescription) {
		if (null == supportedSignatureAlgorithms) {
			throw new TlsFatalAlert(alertDescription, "'signature_algorithms' is required");
		}
		return supportedSignatureAlgorithms;
	}

	protected readonly byte[] certificateRequestContext;

	protected readonly short[] certificateTypes;

	protected readonly Vector<object> supportedSignatureAlgorithms;

	protected readonly Vector<object> supportedSignatureAlgorithmsCert;

	protected readonly Vector<object> certificateAuthorities;

	/*
	 * @param certificateTypes       see {@link ClientCertificateType} for valid constants.
	 * @param certificateAuthorities a {@link Vector} of {@link X500Name}.
	 */
	public CertificateRequest(short[] certificateTypes, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> supportedSignatureAlgorithms, System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.X509.X509Name> certificateAuthorities) : this(null, certificateTypes, Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithms, (Vector<object>)null), null, Org.BouncyCastle.Sharpen.NetCollections.From(certificateAuthorities, (Vector<object>)null)) {
		Vector<object> supportedSignatureAlgorithms_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithms, (Vector<object>)null);
		Vector<object> certificateAuthorities_ = Org.BouncyCastle.Sharpen.NetCollections.From(certificateAuthorities, (Vector<object>)null);
	}

	// TODO[tls13] Prefer to manage the certificateRequestContext internally only?
	public CertificateRequest(byte[] certificateRequestContext, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> supportedSignatureAlgorithms, System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> supportedSignatureAlgorithmsCert, System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.X509.X509Name> certificateAuthorities) : this(certificateRequestContext, null, CheckSupportedSignatureAlgorithms(Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithms, (Vector<object>)null), AlertDescription.internal_error), Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithmsCert, (Vector<object>)null), Org.BouncyCastle.Sharpen.NetCollections.From(certificateAuthorities, (Vector<object>)null)) {
		Vector<object> supportedSignatureAlgorithms_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithms, (Vector<object>)null);
		Vector<object> supportedSignatureAlgorithmsCert_ = Org.BouncyCastle.Sharpen.NetCollections.From(supportedSignatureAlgorithmsCert, (Vector<object>)null);
		Vector<object> certificateAuthorities_ = Org.BouncyCastle.Sharpen.NetCollections.From(certificateAuthorities, (Vector<object>)null);
		/*
		 * TODO[tls13] Removed certificateTypes, added certificate_request_context, added extensions
		 * (required: signature_algorithms, optional: status_request, signed_certificate_timestamp,
		 * certificate_authorities, oid_filters, signature_algorithms_cert)
		 */
	}

	private CertificateRequest(byte[] certificateRequestContext, short[] certificateTypes, Vector<object> supportedSignatureAlgorithms, Vector<object> supportedSignatureAlgorithmsCert, Vector<object> certificateAuthorities) {
		if (null != certificateRequestContext && !TlsUtilities.IsValidUint8(certificateRequestContext.Length)) {
			throw new System.ArgumentException("'certificateRequestContext' cannot be longer than 255");
		}
		if (null != certificateTypes && (certificateTypes.Length < 1 || !TlsUtilities.IsValidUint8(certificateTypes.Length))) {
			throw new System.ArgumentException("'certificateTypes' should have length from 1 to 255");
		}
		this.certificateRequestContext = TlsUtilities.Clone(certificateRequestContext);
		this.certificateTypes = certificateTypes;
		this.supportedSignatureAlgorithms = supportedSignatureAlgorithms;
		this.supportedSignatureAlgorithmsCert = supportedSignatureAlgorithmsCert;
		this.certificateAuthorities = certificateAuthorities;
	}

	public virtual byte[] GetCertificateRequestContext() {
		return TlsUtilities.Clone(certificateRequestContext);
	}

	/*
	 * @return an array of certificate types
	 * @see ClientCertificateType
	 */
	public virtual short[] CertificateTypes {
		get {
			return certificateTypes;
		}
	}

	/*
	 * @return a {@link Vector} of {@link SignatureAndHashAlgorithm} (or null before TLS 1.2).
	 */
	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> SupportedSignatureAlgorithms {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithms);
		}
	}

	/*
	 * @return an optional {@link Vector} of {@link SignatureAndHashAlgorithm}. May be non-null from
	 *         TLS 1.3 onwards.
	 */
	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> SupportedSignatureAlgorithmsCert {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithmsCert);
		}
	}

	/*
	 * @return a {@link Vector} of {@link X500Name}
	 */
	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.X509.X509Name> CertificateAuthorities {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.X509.X509Name>(certificateAuthorities);
		}
	}

	public virtual bool HasCertificateRequestContext(byte[] certificateRequestContext) {
		return Arrays.AreEqual(this.certificateRequestContext, certificateRequestContext);
	}

	/*
	 * Encode this {@link CertificateRequest} to an {@link OutputStream}.
	 *
	 * @param context
	 *            the {@link TlsContext} of the current connection.
	 * @param output the {@link OutputStream} to encode to.
	 * @throws IOException
	 */
	public virtual void Encode(TlsContext context, System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		ProtocolVersion negotiatedVersion = context.ServerVersion;
		bool isTLSv12 = TlsUtilities.IsTlsV12(negotiatedVersion);
		bool isTLSv13 = TlsUtilities.IsTlsV13(negotiatedVersion);
		if (isTLSv13 != (null != certificateRequestContext) || isTLSv13 != (null == certificateTypes) || isTLSv12 != (null != supportedSignatureAlgorithms) || (!isTLSv13 && (null != supportedSignatureAlgorithmsCert))) {
			throw new System.InvalidOperationException();
		}
		if (isTLSv13) {
			TlsUtilities.WriteOpaque8(certificateRequestContext, output_);
			byte[] extEncoding = TlsProtocol.WriteExtensionsData(CreateExtensions13());
			TlsUtilities.WriteOpaque16(extEncoding, output_);
			return;
		}
		TlsUtilities.WriteUint8ArrayWithUint8Length(certificateTypes, output_);
		if (isTLSv12) {
			TlsUtilities.EncodeSupportedSignatureAlgorithms(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithms), output_);
		}
		if (certificateAuthorities == null || certificateAuthorities.IsEmpty()) {
			TlsUtilities.WriteUint16(0, output_);
		}
		else {
			Vector<object> derEncodings = new Vector<object>(certificateAuthorities.Size());
			int totalLength = 0;
			for (int i = 0; i < certificateAuthorities.Size(); ++i) {
				X500Name certificateAuthority = (X500Name)certificateAuthorities.ElementAt(i);
				byte[] derEncoding = certificateAuthority.GetEncoded(IAsn1Encoding.DER);
				derEncodings.AddElement(derEncoding);
				totalLength += derEncoding.Length + 2;
			}
			TlsUtilities.CheckUint16(totalLength);
			TlsUtilities.WriteUint16(totalLength, output_);
			for (int i = 0; i < derEncodings.Size(); ++i) {
				byte[] derEncoding = (byte[])derEncodings.ElementAt(i);
				TlsUtilities.WriteOpaque16(derEncoding, output_);
			}
		}
	}

	/*
	 * The extensions of this (TLS 1.3) CertificateRequest, as {@link #encode(TlsContext, OutputStream)}
	 * sends them.
	 */
	internal virtual Hashtable<object, object> CreateExtensions13() {
		Hashtable<object, object> extensions = new Hashtable<object, object>();
		TlsExtensionsUtilities.AddSignatureAlgorithmsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithms));
		if (null != supportedSignatureAlgorithmsCert) {
			TlsExtensionsUtilities.AddSignatureAlgorithmsCertExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithmsCert));
		}
		if (null != certificateAuthorities) {
			TlsExtensionsUtilities.AddCertificateAuthoritiesExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.X509.X509Name>(certificateAuthorities));
		}
		return extensions;
	}

	/*
	 * Parse a {@link CertificateRequest} from an {@link InputStream}.
	 *
	 * @param context
	 *            the {@link TlsContext} of the current connection.
	 * @param input
	 *            the {@link InputStream} to parse from.
	 * @return a {@link CertificateRequest} object.
	 * @throws IOException
	 */
	public static CertificateRequest Parse(TlsContext context, System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		ProtocolVersion negotiatedVersion = context.ServerVersion;
		bool isTLSv13 = TlsUtilities.IsTlsV13(negotiatedVersion);
		if (isTLSv13) {
			byte[] certificateRequestContext = TlsUtilities.ReadOpaque8(input_);
			/*
			 * TODO[tls13] required: signature_algorithms; optional: status_request,
			 * signed_certificate_timestamp, certificate_authorities, oid_filters,
			 * signature_algorithms_cert
			 */
			byte[] extEncoding = TlsUtilities.ReadOpaque16(input_);
			Hashtable<object, object> extensions = TlsProtocol.ReadExtensionsData13(HandshakeType.certificate_request, extEncoding);
			Vector<object> supportedSignatureAlgorithms = CheckSupportedSignatureAlgorithms(Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetSignatureAlgorithmsExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions)), (Vector<object>)null), AlertDescription.missing_extension);
			Vector<object> supportedSignatureAlgorithmsCert = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetSignatureAlgorithmsCertExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions)), (Vector<object>)null);
			Vector<object> certificateAuthorities = Org.BouncyCastle.Sharpen.NetCollections.From(TlsExtensionsUtilities.GetCertificateAuthoritiesExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions)), (Vector<object>)null);
			return new CertificateRequest(certificateRequestContext, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithms), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithmsCert), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.X509.X509Name>(certificateAuthorities));
		}
		bool isTLSv12 = TlsUtilities.IsTlsV12(negotiatedVersion);
		short[] certificateTypes = TlsUtilities.ReadUint8ArrayWithUint8Length(input_, 1);
		Vector<object> supportedSignatureAlgorithms_1 = null;
		if (isTLSv12) {
			supportedSignatureAlgorithms_1 = Org.BouncyCastle.Sharpen.NetCollections.From(TlsUtilities.ParseSupportedSignatureAlgorithms(input_), (Vector<object>)null);
		}
		Vector<object> certificateAuthorities_1 = null;
		{
			byte[] certAuthData = TlsUtilities.ReadOpaque16(input_);
			if (certAuthData.Length > 0) {
				certificateAuthorities_1 = new Vector<object>();
				ByteArrayInputStream bis = new ByteArrayInputStream(certAuthData);
				do {
					byte[] derEncoding = TlsUtilities.ReadOpaque16(bis, 1);
					Asn1Object asn1 = TlsUtilities.ReadAsn1Object(derEncoding);
					X500Name ca = X500Name.GetInstance(asn1);
					TlsUtilities.RequireDerEncoding(ca, derEncoding);
					certificateAuthorities_1.AddElement(ca);
				} while (bis.Available() > 0);
			}
		}
		return new CertificateRequest(certificateTypes, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithms_1), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.X509.X509Name>(certificateAuthorities_1));
	}
}

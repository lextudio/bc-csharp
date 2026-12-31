namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using X500Name = Org.BouncyCastle.Asn1.X509.X509Name;

/// <summary>Parsing and encoding of a CertificateRequest struct from RFC 4346:</summary>
/// <seealso cref="ClientCertificateType"/>
/// <seealso cref="X500Name"/>
/// <remarks>
/// <code>
/// struct {
///     ClientCertificateType certificate_types&lt;1..2^8-1&gt;;
///     DistinguishedName certificate_authorities&lt;3..2^16-1&gt;;
/// } CertificateRequest;
/// </code>
/// Updated for RFC 5246:
/// <code>
/// struct {
///     ClientCertificateType certificate_types&lt;1..2^8-1&gt;;
///     SignatureAndHashAlgorithm supported_signature_algorithms&lt;2^16-1&gt;;
///     DistinguishedName certificate_authorities&lt;0..2^16-1&gt;;
/// } CertificateRequest;
/// </code>
/// Revised for RFC 8446:
/// <code>
/// struct {
///     opaque certificate_request_context&lt;0..2^8-1&gt;;
///     Extension extensions&lt;2..2^16-1&gt;;
/// } CertificateRequest;
/// </code>
/// </remarks>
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

	/// <param name="certificateTypes">see <see cref="ClientCertificateType"/> for valid constants.</param>
	/// <param name="certificateAuthorities">a <c>Vector</c> of <see cref="X500Name"/>.</param>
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

	public virtual byte[] CertificateRequestContext {
		get {
			return TlsUtilities.Clone(certificateRequestContext);
		}
	}

	/// <returns>an array of certificate types</returns>
	/// <seealso cref="ClientCertificateType"/>
	public virtual short[] CertificateTypes {
		get {
			return certificateTypes;
		}
	}

	/// <returns>a <c>Vector</c> of <see cref="SignatureAndHashAlgorithm"/> (or null before TLS 1.2).</returns>
	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> SupportedSignatureAlgorithms {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithms);
		}
	}

	/// <returns>
	/// an optional <c>Vector</c> of <see cref="SignatureAndHashAlgorithm"/>. May be non-null from
	///         TLS 1.3 onwards.
	/// </returns>
	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm> SupportedSignatureAlgorithmsCert {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm>(supportedSignatureAlgorithmsCert);
		}
	}

	/// <returns>a <c>Vector</c> of <see cref="X500Name"/></returns>
	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.X509.X509Name> CertificateAuthorities {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.X509.X509Name>(certificateAuthorities);
		}
	}

	public virtual bool HasCertificateRequestContext(byte[] certificateRequestContext) {
		return Arrays.AreEqual(this.certificateRequestContext, certificateRequestContext);
	}

	/// <summary>Encode this <see cref="CertificateRequest"/> to an <c>OutputStream</c>.</summary>
	/// <param name="context">the <see cref="ITlsContext"/> of the current connection.</param>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(ITlsContext context, System.IO.Stream output) {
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
				byte[] derEncoding = certificateAuthority.GetEncoded(IAsn1Encoding.Der);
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

	/// <summary>
	/// The extensions of this (TLS 1.3) CertificateRequest, as <see cref="CertificateRequest.Encode"/>
	/// sends them.
	/// </summary>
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

	/// <summary>Parse a <see cref="CertificateRequest"/> from an <c>InputStream</c>.</summary>
	/// <param name="context">the <see cref="ITlsContext"/> of the current connection.</param>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="CertificateRequest"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static CertificateRequest Parse(ITlsContext context, System.IO.Stream input) {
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

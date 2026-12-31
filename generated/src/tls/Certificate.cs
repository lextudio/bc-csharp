namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCertificate = Org.BouncyCastle.Tls.Crypto.ITlsCertificate;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;
using X509CertificateStructure = Org.BouncyCastle.Asn1.X509.X509CertificateStructure;

/// <summary>Parsing and encoding of a Certificate struct from RFC 4346.</summary>
/// <seealso cref="X509CertificateStructure"/>
/// <remarks>
/// <code>
/// opaque ASN.1Cert&lt;2^24-1&gt;;
///
/// struct {
///     ASN.1Cert certificate_list&lt;0..2^24-1&gt;;
/// } Certificate;
/// </code>
/// </remarks>
public partial class Certificate {
	private static readonly ITlsCertificate[] EMPTY_CERTS = new ITlsCertificate[0];

	private static readonly CertificateEntry[] EMPTY_CERT_ENTRIES = new CertificateEntry[0];

	public static readonly Certificate EmptyChain = new Certificate(EMPTY_CERTS);

	public static readonly Certificate EmptyChainTls13 = new Certificate(TlsUtilities.EmptyBytes, EMPTY_CERT_ENTRIES);

	public partial class ParseOptions {
		internal int maxChainLength = Integer.MAX_VALUE;

		internal short certificateType = global::Org.BouncyCastle.Tls.CertificateType.X509;

		public virtual int MaxChainLength {
			get {
				return maxChainLength;
			}
		}

		public virtual Certificate.ParseOptions SetMaxChainLength(int maxChainLength) {
			this.maxChainLength = maxChainLength;
			return this;
		}

		public virtual short CertificateType {
			get {
				return certificateType;
			}
		}

		/// <summary>
		/// Set the <see cref="global::Org.BouncyCastle.Tls.CertificateType"/> according to the IANA TLS Certificate Types registry
		/// </summary>
		public virtual Certificate.ParseOptions SetCertificateType(short certificateType) {
			this.certificateType = certificateType;
			return this;
		}
	}

	private static CertificateEntry[] Convert(ITlsCertificate[] certificateList) {
		if (TlsUtilities.IsNullOrContainsNull(certificateList)) {
			throw new System.ArgumentNullException(null, "'certificateList' cannot be null or contain any nulls");
		}
		int count = certificateList.Length;
		CertificateEntry[] result = new CertificateEntry[count];
		for (int i = 0; i < count; ++i) {
			result[i] = new CertificateEntry(certificateList[i], null);
		}
		return result;
	}

	protected readonly byte[] certificateRequestContext;

	protected readonly CertificateEntry[] certificateEntryList;

	protected readonly short certificateType;

	public Certificate(ITlsCertificate[] certificateList) : this(global::Org.BouncyCastle.Tls.CertificateType.X509, certificateList) {
	}

	public Certificate(short certificateType, ITlsCertificate[] certificateList) : this(certificateType, null, Convert(certificateList)) {
	}

	public Certificate(byte[] certificateRequestContext, CertificateEntry[] certificateEntryList) : this(global::Org.BouncyCastle.Tls.CertificateType.X509, certificateRequestContext, certificateEntryList) {
	}

	// TODO[tls13] Prefer to manage the certificateRequestContext internally only?
	public Certificate(short certificateType, byte[] certificateRequestContext, CertificateEntry[] certificateEntryList) {
		if (null != certificateRequestContext && !TlsUtilities.IsValidUint8(certificateRequestContext.Length)) {
			throw new System.ArgumentException("'certificateRequestContext' cannot be longer than 255");
		}
		if (TlsUtilities.IsNullOrContainsNull(certificateEntryList)) {
			throw new System.ArgumentNullException(null, "'certificateEntryList' cannot be null or contain any nulls");
		}
		this.certificateRequestContext = TlsUtilities.Clone(certificateRequestContext);
		this.certificateEntryList = certificateEntryList;
		this.certificateType = certificateType;
	}

	public virtual byte[] CertificateRequestContext {
		get {
			return TlsUtilities.Clone(certificateRequestContext);
		}
	}

	/// <value>
	/// an array of <see cref="X509CertificateStructure"/> representing a certificate
	///         chain.
	/// </value>
	public virtual ITlsCertificate[] CertificateList {
		get {
			return CloneCertificateList();
		}
	}

	public virtual ITlsCertificate GetCertificateAt(int index) {
		return certificateEntryList[index].Certificate;
	}

	public virtual CertificateEntry GetCertificateEntryAt(int index) {
		return certificateEntryList[index];
	}

	public virtual CertificateEntry[] CertificateEntryList {
		get {
			return CloneCertificateEntryList();
		}
	}

	public virtual short CertificateType {
		get {
			return certificateType;
		}
	}

	public virtual int Length {
		get {
			return certificateEntryList.Length;
		}
	}

	/// <returns>
	/// <c>true</c> if this certificate chain contains no certificates, or
	///         <c>false</c> otherwise.
	/// </returns>
	public virtual bool IsEmpty {
		get {
			return certificateEntryList.Length == 0;
		}
	}

	/// <summary>
	/// Encode this <see cref="Certificate"/> to an <c>OutputStream</c>, and optionally calculate the
	/// "end point hash" (per RFC 5929's tls-server-end-point binding).
	/// </summary>
	/// <param name="messageOutput">the <c>OutputStream</c> to encode to.</param>
	/// <param name="endPointHashOutput">the <c>OutputStream</c> to write the "end point hash" (or null).</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(ITlsContext context, System.IO.Stream messageOutput, System.IO.Stream endPointHashOutput) {
		OutputStream messageOutput_ = Org.BouncyCastle.Sharpen.OutputStream.From(messageOutput);
		OutputStream endPointHashOutput_ = Org.BouncyCastle.Sharpen.OutputStream.From(endPointHashOutput);
		bool isTLSv13 = TlsUtilities.IsTlsV13(context);
		if ((null != certificateRequestContext) != isTLSv13) {
			throw new System.InvalidOperationException();
		}
		if (isTLSv13) {
			TlsUtilities.WriteOpaque8(certificateRequestContext, messageOutput_);
		}
		int count = certificateEntryList.Length;
		Vector<object> certEncodings = new Vector<object>(count);
		Vector<object> extEncodings = isTLSv13 ? new Vector<object>(count) : null;
		long totalLength = 0;
		for (int i = 0; i < count; ++i) {
			CertificateEntry entry = certificateEntryList[i];
			ITlsCertificate cert = entry.Certificate;
			byte[] derEncoding = cert.Encoded;
			if (i == 0 && endPointHashOutput_ != null) {
				CalculateEndPointHash(context, cert, derEncoding, endPointHashOutput_);
			}
			certEncodings.AddElement(derEncoding);
			totalLength += derEncoding.Length;
			totalLength += 3;
			if (isTLSv13) {
				Hashtable<object, object> extensions = Org.BouncyCastle.Sharpen.NetCollections.From(entry.Extensions, (Hashtable<object, object>)null);
				byte[] extEncoding = (null == extensions) ? TlsUtilities.EmptyBytes : TlsProtocol.WriteExtensionsData(extensions);
				extEncodings.AddElement(extEncoding);
				totalLength += extEncoding.Length;
				totalLength += 2;
			}
		}
		// RFC 7250 indicates the raw key is not wrapped in a cert list like X509 is
		// but RFC 8446 wraps it in a CertificateEntry, which is inside certificate_list
		if (isTLSv13 || certificateType != global::Org.BouncyCastle.Tls.CertificateType.RawPublicKey) {
			TlsUtilities.CheckUint24(totalLength);
			TlsUtilities.WriteUint24((int)totalLength, messageOutput_);
		}
		for (int i = 0; i < count; ++i) {
			byte[] certEncoding = (byte[])certEncodings.ElementAt(i);
			TlsUtilities.WriteOpaque24(certEncoding, messageOutput_);
			if (isTLSv13) {
				byte[] extEncoding = (byte[])extEncodings.ElementAt(i);
				TlsUtilities.WriteOpaque16(extEncoding, messageOutput_);
			}
		}
	}

	/// <summary>Parse a <see cref="Certificate"/> from an <c>InputStream</c>.</summary>
	/// <param name="context">the <see cref="ITlsContext"/> of the current connection.</param>
	/// <param name="messageInput">the <c>InputStream</c> to parse from.</param>
	/// <param name="endPointHashOutput">the <c>OutputStream</c> to write the "end point hash" (or null).</param>
	/// <returns>a <see cref="Certificate"/> object.</returns>
	/// <remarks>
	/// <para>Throws <c>IOException</c> </para><para>Deprecated. Use version taking a <see cref="Certificate.ParseOptions"/> argument instead.</para>
	/// </remarks>
	public static Certificate Parse(ITlsContext context, InputStream messageInput, OutputStream endPointHashOutput) {
		return Parse(new Certificate.ParseOptions(), context, messageInput, endPointHashOutput);
	}

	/// <summary>Parse a <see cref="Certificate"/> from an <c>InputStream</c>.</summary>
	/// <param name="options">the <see cref="Certificate.ParseOptions"/> to apply during parsing.</param>
	/// <param name="context">the <see cref="ITlsContext"/> of the current connection.</param>
	/// <param name="messageInput">the <c>InputStream</c> to parse from.</param>
	/// <param name="endPointHashOutput">the <c>OutputStream</c> to write the "end point hash" (or null).</param>
	/// <returns>a <see cref="Certificate"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static Certificate Parse(Certificate.ParseOptions options, ITlsContext context, System.IO.Stream messageInput, System.IO.Stream endPointHashOutput) {
		InputStream messageInput_ = Org.BouncyCastle.Sharpen.InputStream.From(messageInput);
		OutputStream endPointHashOutput_ = Org.BouncyCastle.Sharpen.OutputStream.From(endPointHashOutput);
		SecurityParameters securityParameters = context.SecurityParameters;
		bool isTLSv13 = TlsUtilities.IsTlsV13(securityParameters.NegotiatedVersion);
		short certType = options.CertificateType;
		byte[] certificateRequestContext = null;
		if (isTLSv13) {
			certificateRequestContext = TlsUtilities.ReadOpaque8(messageInput_);
		}
		int totalLength = TlsUtilities.ReadUint24(messageInput_);
		if (totalLength == 0) {
			return !isTLSv13 ? EmptyChain : certificateRequestContext.Length < 1 ? EmptyChainTls13 : new Certificate(certType, certificateRequestContext, EMPTY_CERT_ENTRIES);
		}
		byte[] certListData = TlsUtilities.ReadFully(totalLength, messageInput_);
		ByteArrayInputStream buf = new ByteArrayInputStream(certListData);
		ITlsCrypto crypto = context.Crypto;
		int maxChainLength = JavaMath.Max(1, options.MaxChainLength);
		Vector<object> certificate_list = new Vector<object>();
		while (buf.Available() > 0) {
			if (certificate_list.Size() >= maxChainLength) {
				throw new TlsFatalAlert(AlertDescription.internal_error, "Certificate chain longer than maximum (" + maxChainLength + ")");
			}
			// RFC 7250 indicates the raw key is not wrapped in a cert list like X509 is
			// but RFC 8446 wraps it in a CertificateEntry, which is inside certificate_list
			byte[] derEncoding;
			if (isTLSv13 || certType != global::Org.BouncyCastle.Tls.CertificateType.RawPublicKey) {
				derEncoding = TlsUtilities.ReadOpaque24(buf, 1);
			}
			else {
				derEncoding = certListData;
				buf.Skip(totalLength);
			}
			ITlsCertificate cert = crypto.CreateCertificate(certType, derEncoding);
			if (certificate_list.IsEmpty() && endPointHashOutput_ != null) {
				CalculateEndPointHash(context, cert, derEncoding, endPointHashOutput_);
			}
			Hashtable<object, object> extensions = null;
			if (isTLSv13) {
				byte[] extEncoding = TlsUtilities.ReadOpaque16(buf);
				extensions = TlsProtocol.ReadExtensionsData13(HandshakeType.certificate, extEncoding);
			}
			certificate_list.AddElement(new CertificateEntry(cert, Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(extensions)));
		}
		CertificateEntry[] certificateList = new CertificateEntry[certificate_list.Size()];
		for (int i = 0; i < certificate_list.Size(); i++) {
			certificateList[i] = (CertificateEntry)certificate_list.ElementAt(i);
		}
		return new Certificate(certType, certificateRequestContext, certificateList);
	}

	protected static void CalculateEndPointHash(ITlsContext context, ITlsCertificate cert, byte[] encoding, OutputStream output) {
		byte[] endPointHash = TlsUtilities.CalculateEndPointHash(context, cert, encoding);
		if (endPointHash != null && endPointHash.Length > 0) {
			output.Write(endPointHash);
		}
	}

	protected virtual ITlsCertificate[] CloneCertificateList() {
		int count = certificateEntryList.Length;
		if (0 == count) {
			return EMPTY_CERTS;
		}
		ITlsCertificate[] result = new ITlsCertificate[count];
		for (int i = 0; i < count; ++i) {
			result[i] = certificateEntryList[i].Certificate;
		}
		return result;
	}

	protected virtual CertificateEntry[] CloneCertificateEntryList() {
		int count = certificateEntryList.Length;
		if (0 == count) {
			return EMPTY_CERT_ENTRIES;
		}
		CertificateEntry[] result = new CertificateEntry[count];
		JavaSystem.Arraycopy(certificateEntryList, 0, result, 0, count);
		return result;
	}
}

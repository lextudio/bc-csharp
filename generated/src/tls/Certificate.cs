namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCertificate = Org.BouncyCastle.Tls.Crypto.TlsCertificate;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;

/*
 * Parsing and encoding of a <i>Certificate</i> struct from RFC 4346.
 * <pre>
 * opaque ASN.1Cert&lt;2^24-1&gt;;
 *
 * struct {
 *     ASN.1Cert certificate_list&lt;0..2^24-1&gt;;
 * } Certificate;
 * </pre>
 *
 * @see org.bouncycastle.asn1.x509.Certificate
 */
public partial class Certificate {
	private static readonly TlsCertificate[] EMPTY_CERTS = new TlsCertificate[0];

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

		/*
		 * Set the {@link CertificateType} according to the IANA TLS Certificate Types registry
		 */
		public virtual Certificate.ParseOptions SetCertificateType(short certificateType) {
			this.certificateType = certificateType;
			return this;
		}
	}

	private static CertificateEntry[] Convert(TlsCertificate[] certificateList) {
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

	public Certificate(TlsCertificate[] certificateList) : this(global::Org.BouncyCastle.Tls.CertificateType.X509, certificateList) {
	}

	public Certificate(short certificateType, TlsCertificate[] certificateList) : this(certificateType, null, Convert(certificateList)) {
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

	public virtual byte[] GetCertificateRequestContext() {
		return TlsUtilities.Clone(certificateRequestContext);
	}

	/*
	 * @return an array of {@link org.bouncycastle.asn1.x509.Certificate} representing a certificate
	 *         chain.
	 */
	public virtual TlsCertificate[] GetCertificateList() {
		return CloneCertificateList();
	}

	public virtual TlsCertificate GetCertificateAt(int index) {
		return certificateEntryList[index].Certificate;
	}

	public virtual CertificateEntry GetCertificateEntryAt(int index) {
		return certificateEntryList[index];
	}

	public virtual CertificateEntry[] GetCertificateEntryList() {
		return CloneCertificateEntryList();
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

	/*
	 * @return <code>true</code> if this certificate chain contains no certificates, or
	 *         <code>false</code> otherwise.
	 */
	public virtual bool IsEmpty {
		get {
			return certificateEntryList.Length == 0;
		}
	}

	/*
	 * Encode this {@link Certificate} to an {@link OutputStream}, and optionally calculate the
	 * "end point hash" (per RFC 5929's tls-server-end-point binding).
	 *
	 * @param messageOutput the {@link OutputStream} to encode to.
	 * @param endPointHashOutput the {@link OutputStream} to write the "end point hash" (or null).
	 * @throws IOException
	 */
	public virtual void Encode(TlsContext context, System.IO.Stream messageOutput, System.IO.Stream endPointHashOutput) {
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
			TlsCertificate cert = entry.Certificate;
			byte[] derEncoding = cert.GetEncoded();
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

	/*
	 * Parse a {@link Certificate} from an {@link InputStream}.
	 *
	 * @param context
	 *            the {@link TlsContext} of the current connection.
	 * @param messageInput
	 *            the {@link InputStream} to parse from.
	 * @param endPointHashOutput the {@link OutputStream} to write the "end point hash" (or null).
	 * @return a {@link Certificate} object.
	 * @throws IOException
	 * @deprecated Use version taking a {@link ParseOptions} argument instead.
	 */
	public static Certificate Parse(TlsContext context, InputStream messageInput, OutputStream endPointHashOutput) {
		return Parse(new Certificate.ParseOptions(), context, messageInput, endPointHashOutput);
	}

	/*
	 * Parse a {@link Certificate} from an {@link InputStream}.
	 *
	 * @param options
	 *            the {@link ParseOptions} to apply during parsing.
	 * @param context
	 *            the {@link TlsContext} of the current connection.
	 * @param messageInput
	 *            the {@link InputStream} to parse from.
	 * @param endPointHashOutput the {@link OutputStream} to write the "end point hash" (or null).
	 * @return a {@link Certificate} object.
	 * @throws IOException
	 */
	public static Certificate Parse(Certificate.ParseOptions options, TlsContext context, System.IO.Stream messageInput, System.IO.Stream endPointHashOutput) {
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
		TlsCrypto crypto = context.Crypto;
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
			TlsCertificate cert = crypto.CreateCertificate(certType, derEncoding);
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

	protected static void CalculateEndPointHash(TlsContext context, TlsCertificate cert, byte[] encoding, OutputStream output) {
		byte[] endPointHash = TlsUtilities.CalculateEndPointHash(context, cert, encoding);
		if (endPointHash != null && endPointHash.Length > 0) {
			output.Write(endPointHash);
		}
	}

	protected virtual TlsCertificate[] CloneCertificateList() {
		int count = certificateEntryList.Length;
		if (0 == count) {
			return EMPTY_CERTS;
		}
		TlsCertificate[] result = new TlsCertificate[count];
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

namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>Implementation of the RFC 6961 2.2. CertificateStatusRequestItemV2.</summary>
public partial class CertificateStatusRequestItemV2 {
	protected short statusType;

	protected object request;

	public CertificateStatusRequestItemV2(short statusType, object request) {
		if (!IsCorrectType(statusType, request)) {
			throw new System.ArgumentException("'request' is not an instance of the correct type");
		}
		this.statusType = statusType;
		this.request = request;
	}

	public virtual short StatusType {
		get {
			return statusType;
		}
	}

	public virtual object Request {
		get {
			return request;
		}
	}

	public virtual global::Org.BouncyCastle.Tls.OcspStatusRequest OcspStatusRequest {
		get {
			if (!(request is global::Org.BouncyCastle.Tls.OcspStatusRequest)) {
				throw new System.InvalidOperationException("'request' is not an OCSPStatusRequest");
			}
			return (global::Org.BouncyCastle.Tls.OcspStatusRequest)request;
		}
	}

	/// <summary>Encode this <see cref="CertificateStatusRequestItemV2"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint8(statusType, output_);
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		switch (statusType) {
		case CertificateStatusType.ocsp:
		case CertificateStatusType.ocsp_multi:
			((global::Org.BouncyCastle.Tls.OcspStatusRequest)request).Encode(buf);
			break;
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		byte[] requestBytes = buf.ToByteArray();
		TlsUtilities.WriteOpaque16(requestBytes, output_);
	}

	/// <summary>Parse a <see cref="CertificateStatusRequestItemV2"/> from an <c>InputStream</c>.</summary>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="CertificateStatusRequestItemV2"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static CertificateStatusRequestItemV2 Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		short status_type = TlsUtilities.ReadUint8(input_);
		object request;
		byte[] requestBytes = TlsUtilities.ReadOpaque16(input_);
		ByteArrayInputStream buf = new ByteArrayInputStream(requestBytes);
		switch (status_type) {
		case CertificateStatusType.ocsp:
		case CertificateStatusType.ocsp_multi:
			request = global::Org.BouncyCastle.Tls.OcspStatusRequest.Parse(buf);
			break;
		default:
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		TlsProtocol.AssertEmpty(buf);
		return new CertificateStatusRequestItemV2(status_type, request);
	}

	protected static bool IsCorrectType(short statusType, object request) {
		switch (statusType) {
		case CertificateStatusType.ocsp:
		case CertificateStatusType.ocsp_multi:
			return request is global::Org.BouncyCastle.Tls.OcspStatusRequest;
		default:
			throw new System.ArgumentException("'statusType' is an unsupported CertificateStatusType");
		}
	}
}

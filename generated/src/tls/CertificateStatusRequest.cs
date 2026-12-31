namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>Implementation of the RFC 3546 3.6. CertificateStatusRequest.</summary>
public partial class CertificateStatusRequest {
	protected short statusType;

	protected object request;

	public CertificateStatusRequest(short statusType, object request) {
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
			if (!IsCorrectType(CertificateStatusType.ocsp, request)) {
				throw new System.InvalidOperationException("'request' is not an OCSPStatusRequest");
			}
			return (global::Org.BouncyCastle.Tls.OcspStatusRequest)request;
		}
	}

	/// <summary>Encode this <see cref="CertificateStatusRequest"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint8(statusType, output_);
		switch (statusType) {
		case CertificateStatusType.ocsp:
			((global::Org.BouncyCastle.Tls.OcspStatusRequest)request).Encode(output_);
			break;
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	/// <summary>Parse a <see cref="CertificateStatusRequest"/> from an <c>InputStream</c>.</summary>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="CertificateStatusRequest"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static CertificateStatusRequest Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		short status_type = TlsUtilities.ReadUint8(input_);
		object request;
		switch (status_type) {
		case CertificateStatusType.ocsp:
			request = global::Org.BouncyCastle.Tls.OcspStatusRequest.Parse(input_);
			break;
		default:
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return new CertificateStatusRequest(status_type, request);
	}

	protected static bool IsCorrectType(short statusType, object request) {
		switch (statusType) {
		case CertificateStatusType.ocsp:
			return request is global::Org.BouncyCastle.Tls.OcspStatusRequest;
		default:
			throw new System.ArgumentException("'statusType' is an unsupported CertificateStatusType");
		}
	}
}

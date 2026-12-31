namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;

public partial class CertificateStatus {
	protected short statusType;

	protected object response;

	public CertificateStatus(short statusType, object response) {
		if (response is System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse> list) response = Org.BouncyCastle.Sharpen.NetCollections.From(list, (Vector<object>)null);
		if (!IsCorrectType(statusType, response)) {
			throw new System.ArgumentException("'response' is not an instance of the correct type");
		}
		this.statusType = statusType;
		this.response = response;
	}

	/// <summary>
	/// Whether there exists an OCSP response for certificate 0 of the chain this status answers for:
	/// always true for <see cref="CertificateStatusType.ocsp"/>, true for
	/// <see cref="CertificateStatusType.ocsp_multi"/> only when there was a non-empty response for
	/// position 0.
	/// </summary>
	internal virtual bool HasLeafResponse() {
		switch (statusType) {
		case CertificateStatusType.ocsp:
			return true;
		case CertificateStatusType.ocsp_multi:
			return null != ((Vector<object>)(object)response).ElementAt(0);
		default:
			throw new System.InvalidOperationException();
		}
	}

	public virtual short StatusType {
		get {
			return statusType;
		}
	}

	public virtual object Response {
		get {
			return response is Vector<object> list ? Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse>(list) : response;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse OcspResponse {
		get {
			if (!IsCorrectType(CertificateStatusType.ocsp, response)) {
				throw new System.InvalidOperationException("'response' is not an OCSPResponse");
			}
			return (global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse)response;
		}
	}

	/// <returns>
	/// a <c>Vector</c> of (possibly null) <see cref="global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse"/>.
	/// </returns>
	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse> OcspResponseList {
		get {
			if (!IsCorrectType(CertificateStatusType.ocsp_multi, response)) {
				throw new System.InvalidOperationException("'response' is not an OCSPResponseList");
			}
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse>((Vector<object>)(object)response);
		}
	}

	/// <summary>Encode this <see cref="CertificateStatus"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint8(statusType, output_);
		switch (statusType) {
		case CertificateStatusType.ocsp:
			{
				global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse ocspResponse = (global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse)response;
				byte[] derEncoding = ocspResponse.GetEncoded(IAsn1Encoding.Der);
				TlsUtilities.WriteOpaque24(derEncoding, output_);
				break;
			}
		case CertificateStatusType.ocsp_multi:
			{
				Vector<object> ocspResponseList = (Vector<object>)(object)response;
				int count = ocspResponseList.Size();
				Vector<object> derEncodings = new Vector<object>(count);
				long totalLength = 0;
				for (int i = 0; i < count; ++i) {
					global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse ocspResponse = (global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse)ocspResponseList.ElementAt(i);
					if (ocspResponse == null) {
						derEncodings.AddElement(TlsUtilities.EmptyBytes);
					}
					else {
						byte[] derEncoding = ocspResponse.GetEncoded(IAsn1Encoding.Der);
						derEncodings.AddElement(derEncoding);
						totalLength += derEncoding.Length;
					}
					totalLength += 3;
				}
				TlsUtilities.CheckUint24(totalLength);
				TlsUtilities.WriteUint24((int)totalLength, output_);
				for (int i = 0; i < count; ++i) {
					byte[] derEncoding = (byte[])derEncodings.ElementAt(i);
					TlsUtilities.WriteOpaque24(derEncoding, output_);
				}
				break;
			}
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	/// <summary>Parse a <see cref="CertificateStatus"/> from an <c>InputStream</c>.</summary>
	/// <param name="context">the <see cref="ITlsContext"/> of the current connection.</param>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="CertificateStatus"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static CertificateStatus Parse(ITlsContext context, System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		SecurityParameters securityParameters = context.SecurityParametersHandshake;
		Certificate peerCertificate = securityParameters.PeerCertificate;
		if (null == peerCertificate || peerCertificate.IsEmpty || CertificateType.X509 != peerCertificate.CertificateType) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		int certificateCount = peerCertificate.Length;
		int statusRequestVersion = securityParameters.StatusRequestVersion;
		short status_type = TlsUtilities.ReadUint8(input_);
		object response;
		switch (status_type) {
		case CertificateStatusType.ocsp:
			{
				CheckStatusType(status_type, 1, statusRequestVersion);
				byte[] derEncoding = TlsUtilities.ReadOpaque24(input_, 1);
				response = ParseOCSPResponse(derEncoding);
				break;
			}
		case CertificateStatusType.ocsp_multi:
			{
				CheckStatusType(status_type, 2, statusRequestVersion);
				byte[] ocsp_response_list = TlsUtilities.ReadOpaque24(input_, 1);
				ByteArrayInputStream buf = new ByteArrayInputStream(ocsp_response_list);
				Vector<object> ocspResponseList = new Vector<object>();
				while (buf.Available() > 0) {
					if (ocspResponseList.Size() >= certificateCount) {
						throw new TlsFatalAlert(AlertDescription.illegal_parameter);
					}
					int length = TlsUtilities.ReadUint24(buf);
					if (length < 1) {
						ocspResponseList.AddElement(null);
					}
					else {
						byte[] derEncoding = TlsUtilities.ReadFully(length, buf);
						ocspResponseList.AddElement(ParseOCSPResponse(derEncoding));
					}
				}
				ocspResponseList.TrimToSize();
				response = ocspResponseList;
				break;
			}
		default:
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return new CertificateStatus(status_type, response);
	}

	protected static bool IsCorrectType(short statusType, object response) {
		switch (statusType) {
		case CertificateStatusType.ocsp:
			return response is global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse;
		case CertificateStatusType.ocsp_multi:
			return IsOCSPResponseList(response);
		default:
			throw new System.ArgumentException("'statusType' is an unsupported CertificateStatusType");
		}
	}

	protected static bool IsOCSPResponseList(object response) {
		if (!(response is Vector<object>)) {
			return false;
		}
		Vector<object> v = (Vector<object>)(object)response;
		int count = v.Size();
		if (count < 1) {
			return false;
		}
		for (int i = 0; i < count; ++i) {
			object e = v.ElementAt(i);
			if (null != e && !(e is global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse)) {
				return false;
			}
		}
		return true;
	}

	protected static global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse ParseOCSPResponse(byte[] derEncoding) {
		Asn1Object asn1 = TlsUtilities.ReadAsn1Object(derEncoding);
		global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse ocspResponse = global::Org.BouncyCastle.Asn1.Ocsp.OcspResponse.GetInstance(asn1);
		TlsUtilities.RequireDerEncoding(ocspResponse, derEncoding);
		return ocspResponse;
	}

	protected static void CheckStatusType(short status_type, int minVersion, int statusRequestVersion) {
		if (statusRequestVersion < minVersion) {
			throw new TlsFatalAlert(AlertDescription.decode_error, "Invalid status_type " + CertificateStatusType.GetText(status_type));
		}
	}

	/// <remarks>Deprecated. Use <see cref="CertificateStatus.CheckStatusType"/> instead.</remarks>
	protected static void RequireStatusRequestVersion(int minVersion, int statusRequestVersion) {
		if (statusRequestVersion < minVersion) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
	}
}

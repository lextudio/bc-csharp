namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial class CertificateStatusType {
	/*
	 *  RFC 6066
	 */
	public const short ocsp = 1;

	/*
	 *  RFC 6961
	 */
	public const short ocsp_multi = 2;

	public static string GetName(short certificateStatusType) {
		switch (certificateStatusType) {
		case ocsp:
			return "ocsp";
		case ocsp_multi:
			return "ocsp_multi";
		default:
			return "UNKNOWN";
		}
	}

	public static string GetText(short certificateStatusType) {
		return GetName(certificateStatusType) + "(" + certificateStatusType + ")";
	}
}

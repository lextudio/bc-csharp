namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial class CachedInformationType {
	public const short cert = 1;

	public const short cert_req = 2;

	public static string GetName(short cachedInformationType) {
		switch (cachedInformationType) {
		case cert:
			return "cert";
		case cert_req:
			return "cert_req";
		default:
			return "UNKNOWN";
		}
	}

	public static string GetText(short cachedInformationType) {
		return GetName(cachedInformationType) + "(" + cachedInformationType + ")";
	}
}

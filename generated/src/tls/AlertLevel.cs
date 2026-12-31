namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>RFC 5246 7.2</summary>
public partial class AlertLevel {
	public const short warning = 1;

	public const short fatal = 2;

	public static string GetName(short alertDescription) {
		switch (alertDescription) {
		case warning:
			return "warning";
		case fatal:
			return "fatal";
		default:
			return "UNKNOWN";
		}
	}

	public static string GetText(short alertDescription) {
		return GetName(alertDescription) + "(" + alertDescription + ")";
	}
}

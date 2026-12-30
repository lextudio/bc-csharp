namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/*
 * RFC 2246 6.2.1
 */
public partial class ContentType {
	public const short change_cipher_spec = 20;

	public const short alert = 21;

	public const short handshake = 22;

	public const short application_data = 23;

	public const short heartbeat = 24;

	public const short tls12_cid = 25;

	/* RFC 9147 7.1 */
	public const short ack = 26;

	public static string GetName(short contentType) {
		switch (contentType) {
		case alert:
			return "alert";
		case application_data:
			return "application_data";
		case change_cipher_spec:
			return "change_cipher_spec";
		case handshake:
			return "handshake";
		case heartbeat:
			return "heartbeat";
		case tls12_cid:
			return "tls12_cid";
		case ack:
			return "ack";
		default:
			return "UNKNOWN";
		}
	}

	public static string GetText(short contentType) {
		return GetName(contentType) + "(" + contentType + ")";
	}
}

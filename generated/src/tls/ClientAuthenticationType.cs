namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial class ClientAuthenticationType {
	/*
	 * RFC 5077 4
	 */
	public const short anonymous = 0;

	public const short certificate_based = 1;

	public const short psk = 2;
}

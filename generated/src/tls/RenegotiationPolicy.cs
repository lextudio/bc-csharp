namespace Org.BouncyCastle.Tls;

using Sharpen;

/*
 * Note that the values here are implementation-specific and arbitrary. It is recommended not to
 * depend on the particular values (e.g. serialization).
 */
public partial class RenegotiationPolicy {
	public const int DENY = 0;

	public const int IGNORE = 1;

	public const int ACCEPT = 2;
}

namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public abstract partial class DtlsRecordFlags {
	public const int NONE = 0;

	/* The record is newer (by epoch and sequence number) than any record received previously. */
	public const int IS_NEWEST = 1;

	/* The record includes the (valid) connection ID (RFC 9146) for this connection. */
	public const int USES_CONNECTION_ID = 2;
}

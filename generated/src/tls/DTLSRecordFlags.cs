namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public abstract partial class DtlsRecordFlags {
	public const int None = 0;

	/// <summary>The record is newer (by epoch and sequence number) than any record received previously.</summary>
	public const int IsNewest = 1;

	/// <summary>The record includes the (valid) connection ID (RFC 9146) for this connection.</summary>
	public const int UsesConnectionId = 2;
}

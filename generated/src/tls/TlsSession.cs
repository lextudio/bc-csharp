namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>Base interface for a carrier object for a TLS session.</summary>
public partial interface ITlsSession {
	SessionParameters ExportSessionParameters();

	byte[] SessionID { get; }

	void Invalidate();

	bool IsResumable { get; }
}

namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/*
 * Base interface for a carrier object for a TLS session.
 */
public partial interface TlsSession {
	SessionParameters ExportSessionParameters();

	byte[] SessionID { get; }

	void Invalidate();

	bool IsResumable { get; }
}

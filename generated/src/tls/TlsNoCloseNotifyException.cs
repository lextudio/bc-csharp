namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// This exception will be thrown (only) when the connection is closed by the peer without sending a
/// <see cref="AlertDescription.close_notify">close_notify</see> warning alert. If this happens, the TLS
/// protocol cannot rule out truncation of the connection data (potentially malicious). It may be
/// possible to check for truncation via some property of a higher level protocol built upon TLS,
/// e.g. the Content-Length header for HTTPS.
/// </summary>
public partial class TlsNoCloseNotifyException : System.IO.EndOfStreamException {
	public TlsNoCloseNotifyException() : base("No close_notify alert received before connection closed") {
	}
}

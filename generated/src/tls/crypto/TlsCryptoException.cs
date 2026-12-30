namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using TlsException = Org.BouncyCastle.Tls.TlsException;

/*
 * Basic exception class for crypto services to pass back a cause.
 */
public partial class TlsCryptoException : TlsException {
	public TlsCryptoException(string msg) : base(msg) {
	}

	public TlsCryptoException(string msg, System.Exception cause) : base(msg, cause) {
	}
}

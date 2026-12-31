namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using TlsException = Org.BouncyCastle.Tls.TlsException;

/// <summary>Basic exception class for crypto services to pass back a cause.</summary>
public partial class TlsCryptoException : TlsException {
	public TlsCryptoException(string msg) : base(msg) {
	}

	public TlsCryptoException(string msg, System.Exception cause) : base(msg, cause) {
	}
}

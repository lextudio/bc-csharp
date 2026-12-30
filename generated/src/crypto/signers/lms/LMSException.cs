namespace Org.BouncyCastle.Crypto.Signers.Lms;

using Sharpen;

internal partial class LmsException : System.Exception {
	public LmsException() {
	}

	public LmsException(string message) : base(message) {
	}

	public LmsException(string message, System.Exception cause) : base(message, cause) {
	}

	public LmsException(System.Exception cause) : base(Throwables.TextOf(cause), cause) {
	}
}

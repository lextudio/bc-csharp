namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

public partial class MalformedPacketException : System.IO.IOException {
	public MalformedPacketException(string message) : base(message) {
	}

	public MalformedPacketException(System.Exception cause) : this(cause == null ? null : cause.Message, cause) {
	}

	public MalformedPacketException(string message, System.Exception cause) : base(message) {
		if (cause != null) {
			this.InitCause(cause);
		}
	}
}

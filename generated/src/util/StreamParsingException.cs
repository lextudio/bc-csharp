namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

public partial class StreamParsingException : System.Exception, Org.BouncyCastle.Sharpen.HasCause {
	internal System.Exception _e;

	public StreamParsingException(string message, System.Exception e) : base(message, e) {
		_e = e;
	}

	public virtual System.Exception GetCause() {
		return _e;
	}
}

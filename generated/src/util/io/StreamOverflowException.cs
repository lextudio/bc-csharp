namespace Org.BouncyCastle.Utilities.IO;

using Org.BouncyCastle.Sharpen;

/// <summary>Exception thrown when too much data is written to an InputStream</summary>
public partial class StreamOverflowException : System.IO.IOException {
	public StreamOverflowException(string msg) : base(msg) {
	}
}

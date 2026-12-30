namespace Org.BouncyCastle.Utilities.IO;

using Org.BouncyCastle.Sharpen;

/*
 * Exception thrown when too much data is written to an InputStream
 */
public partial class StreamOverflowException : System.IO.IOException {
	public StreamOverflowException(string msg) : base(msg) {
	}
}

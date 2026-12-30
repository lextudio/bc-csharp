namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

public partial class Exceptions {
	// initCause() (since Java 1.4) is used in preference to the (String, Throwable) constructors
	// so this single class works on every JDK the legacy builds target - IllegalArgumentException
	// and IllegalStateException only gained that constructor in Java 5, and IOException in Java 6.
	// Do not "simplify" these to the two-arg constructors; it would break the Java 4 build.
	public static System.ArgumentException IllegalArgumentException(string message, System.Exception cause) {
		return new System.ArgumentException(message, cause);
	}

	public static System.InvalidOperationException IllegalStateException(string message, System.Exception cause) {
		return new System.InvalidOperationException(message, cause);
	}

	public static System.IO.IOException IoException(string message, System.Exception cause) {
		return new System.IO.IOException(message, cause);
	}

	// InvalidObjectException has no (String, Throwable) constructor in any Java version.
	public static global::Org.BouncyCastle.Sharpen.InvalidObjectException InvalidObjectException(string message, System.Exception cause) {
		return (global::Org.BouncyCastle.Sharpen.InvalidObjectException)(new global::Org.BouncyCastle.Sharpen.InvalidObjectException(message)).InitCause(cause);
	}
}

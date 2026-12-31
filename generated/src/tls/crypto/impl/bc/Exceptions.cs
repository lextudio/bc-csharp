namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;

/// <summary>In earlier JDK's these do not allow nested exceptions</summary>
internal partial class Exceptions {
	internal static System.ArgumentException IllegalArgumentException(string message, System.Exception cause) {
		return new System.ArgumentException(message, cause);
	}
}

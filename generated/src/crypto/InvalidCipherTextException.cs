namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// this exception is thrown whenever we find something we don't expect in a
/// message.
/// </summary>
public partial class InvalidCipherTextException : CryptoException {
	/// <summary>base constructor.</summary>
	public InvalidCipherTextException() {
	}

	/// <summary>create a InvalidCipherTextException with the given message.</summary>
	/// <param name="message">the message to be carried with the exception.</param>
	public InvalidCipherTextException(string message) : base(message) {
	}

	/// <summary>create a InvalidCipherTextException with the given message.</summary>
	/// <param name="message">the message to be carried with the exception.</param>
	/// <param name="cause">the root cause of the exception.</param>
	public InvalidCipherTextException(string message, System.Exception cause) : base(message, cause) {
	}
}

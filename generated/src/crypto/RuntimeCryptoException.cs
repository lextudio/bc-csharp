namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>the foundation class for the exceptions thrown by the crypto packages.</summary>
public partial class RuntimeCryptoException : CryptoException {
	/// <summary>base constructor.</summary>
	public RuntimeCryptoException() {
	}

	/// <summary>create a RuntimeCryptoException with the given message.</summary>
	/// <param name="message">the message to be carried with the exception.</param>
	public RuntimeCryptoException(string message) : base(message) {
	}
}

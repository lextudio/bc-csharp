namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>the foundation class for the hard exceptions thrown by the crypto packages.</summary>
public partial class CryptoException : System.Exception, Org.BouncyCastle.Sharpen.HasCause {
	private System.Exception cause;

	/// <summary>base constructor.</summary>
	public CryptoException() {
	}

	/// <summary>create a CryptoException with the given message.</summary>
	/// <param name="message">the message to be carried with the exception.</param>
	public CryptoException(string message) : base(message) {
	}

	/// <summary>Create a CryptoException with the given message and underlying cause.</summary>
	/// <param name="message">message describing exception.</param>
	/// <param name="cause">the throwable that was the underlying cause.</param>
	public CryptoException(string message, System.Exception cause) : base(message, cause) {
		this.cause = cause;
	}

	public virtual System.Exception GetCause() {
		return cause;
	}
}

namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Exception thrown in cases of corrupted or unexpected data in a stream.</summary>
public partial class Asn1Exception : System.IO.IOException, Org.BouncyCastle.Sharpen.HasCause {
	private System.Exception cause;

	/// <summary>Base constructor</summary>
	/// <param name="message">a message concerning the exception.</param>
	internal Asn1Exception(string message) : base(message) {
	}

	/// <summary>Constructor when this exception is due to another one.</summary>
	/// <param name="message">a message concerning the exception.</param>
	/// <param name="cause">the exception that caused this exception to be thrown.</param>
	internal Asn1Exception(string message, System.Exception cause) : base(message, cause) {
		this.cause = cause;
	}

	/// <summary>Return the underlying cause of this exception, if any.</summary>
	/// <returns>the exception causing this one, null if there isn't one.</returns>
	public virtual System.Exception GetCause() {
		return cause;
	}
}

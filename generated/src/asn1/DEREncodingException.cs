namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Exception thrown when an ASN.1 primitive cannot be serialized as DER - typically because
/// its in-memory contents do not satisfy the DER restrictions of X.690 (e.g. a UTCTime /
/// GeneralizedTime parsed leniently from the wire that is then asked to round-trip through a
/// <c>DEROutputStream</c>).
/// </summary>
public partial class DerEncodingException : System.InvalidOperationException {
	/// <summary>Base constructor.</summary>
	/// <param name="message">a message concerning the exception.</param>
	public DerEncodingException(string message) : base(message) {
	}

	/// <summary>Constructor when this exception is due to another one.</summary>
	/// <param name="message">a message concerning the exception.</param>
	/// <param name="cause">the exception that caused this exception to be thrown.</param>
	public DerEncodingException(string message, System.Exception cause) : base(message) {
		this.InitCause(cause);
	}
}

namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/// <summary>Exception thrown if there's an issue doing a match in store.</summary>
public partial class StoreException : Org.BouncyCastle.Sharpen.RuntimeException, Org.BouncyCastle.Sharpen.HasCause {
	private System.Exception _e;

	/// <summary>Basic Constructor.</summary>
	/// <param name="msg">message to be associated with this exception.</param>
	/// <param name="cause">the throwable that caused this exception to be raised.</param>
	public StoreException(string msg, System.Exception cause) : base(msg, cause) {
		_e = cause;
	}

	public virtual System.Exception GetCause() {
		return _e;
	}
}

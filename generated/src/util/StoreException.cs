namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/*
 * Exception thrown if there's an issue doing a match in store.
 */
public partial class StoreException : Org.BouncyCastle.Sharpen.RuntimeException, Org.BouncyCastle.Sharpen.HasCause {
	private System.Exception _e;

	/*
	 * Basic Constructor.
	 *
	 * @param msg message to be associated with this exception.
	 * @param cause the throwable that caused this exception to be raised.
	 */
	public StoreException(string msg, System.Exception cause) : base(msg, cause) {
		_e = cause;
	}

	public virtual System.Exception GetCause() {
		return _e;
	}
}

namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/*
 * Exception to be thrown on a failure to reset an object implementing Memoable.
 * <p>
 * The exception extends ClassCastException to enable users to have a single handling case,
 * only introducing specific handling of this one if required.
 * </p>
 */
public partial class MemoableResetException : System.InvalidCastException {
	/*
	 * Basic Constructor.
	 *
	 * @param msg message to be associated with this exception.
	 */
	public MemoableResetException(string msg) : base(msg) {
	}
}

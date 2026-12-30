namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/*
 * A {@link RuntimeException} that carries several underlying exceptions rather than a single
 * cause - for example the complete set of problems found when reviewing a malformed structure,
 * where surfacing only the first would lose information.
 */
public partial class AggregateRuntimeException : Org.BouncyCastle.Sharpen.RuntimeException {
	private readonly List<object> exceptions;

	/*
	 * Base constructor.
	 *
	 * @param message a message concerning the exception.
	 * @param exceptions the underlying exceptions making up this aggregate (may be null or empty).
	 */
	public AggregateRuntimeException(string message, List<object> exceptions) : base(message) {
		this.exceptions = (exceptions == null) ? Org.BouncyCastle.Sharpen.Collections.EMPTY_LIST : Org.BouncyCastle.Sharpen.Collections.UnmodifiableList(new ArrayList<object>(exceptions));
	}

	/*
	 * Return the exceptions that make up this aggregate.
	 *
	 * @return an unmodifiable list of the aggregated exceptions, in the order supplied.
	 */
	public virtual List<object> GetExceptions() {
		return exceptions;
	}
}

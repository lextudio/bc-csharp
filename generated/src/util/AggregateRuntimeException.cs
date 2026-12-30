namespace Org.BouncyCastle.Utilities;

using Sharpen;

/*
 * A {@link RuntimeException} that carries several underlying exceptions rather than a single
 * cause - for example the complete set of problems found when reviewing a malformed structure,
 * where surfacing only the first would lose information.
 */
public partial class AggregateRuntimeException : Sharpen.RuntimeException {
	private readonly List<object> exceptions;

	/*
	 * Base constructor.
	 *
	 * @param message a message concerning the exception.
	 * @param exceptions the underlying exceptions making up this aggregate (may be null or empty).
	 */
	public AggregateRuntimeException(string message, List<object> exceptions) : base(message) {
		this.exceptions = (exceptions == null) ? Sharpen.Collections.EMPTY_LIST : Sharpen.Collections.UnmodifiableList(new ArrayList<object>(exceptions));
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

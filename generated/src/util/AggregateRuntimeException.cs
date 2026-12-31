namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// A <c>RuntimeException</c> that carries several underlying exceptions rather than a single
/// cause - for example the complete set of problems found when reviewing a malformed structure,
/// where surfacing only the first would lose information.
/// </summary>
public partial class AggregateRuntimeException : Org.BouncyCastle.Sharpen.RuntimeException {
	private readonly List<object> exceptions;

	/// <summary>Base constructor.</summary>
	/// <param name="message">a message concerning the exception.</param>
	/// <param name="exceptions">the underlying exceptions making up this aggregate (may be null or empty).</param>
	public AggregateRuntimeException(string message, List<object> exceptions) : base(message) {
		this.exceptions = (exceptions == null) ? Org.BouncyCastle.Sharpen.Collections.EMPTY_LIST : Org.BouncyCastle.Sharpen.Collections.UnmodifiableList(new ArrayList<object>(exceptions));
	}

	/// <summary>Return the exceptions that make up this aggregate.</summary>
	/// <value>an unmodifiable list of the aggregated exceptions, in the order supplied.</value>
	public virtual List<object> Exceptions {
		get {
			return exceptions;
		}
	}
}

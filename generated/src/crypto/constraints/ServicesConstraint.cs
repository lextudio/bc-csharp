namespace Org.BouncyCastle.Crypto.Constraints;

using Org.BouncyCastle.Sharpen;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using ICryptoServicesConstraints = Org.BouncyCastle.Crypto.ICryptoServicesConstraints;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>Base class for a constraint, serves to provide storage for the set of exceptions (if any).</summary>
public abstract partial class ServicesConstraint : ICryptoServicesConstraints {
	protected static readonly Logger Log = Logger.GetLogger((typeof(ServicesConstraint)).GetName());

	private readonly Set<string> exceptions;

	protected ServicesConstraint(Set<string> exceptions) {
		if (exceptions.IsEmpty()) {
			this.exceptions = Collections.EmptySet<string>();
		}
		else {
			this.exceptions = new HashSet<string>(exceptions.Size());
			for (Iterator<object> it = exceptions.Iterator(); it.HasNext(); ) {
				this.exceptions.Add(Strings.ToUpperCase(it.Next().ToString()));
			}
			Utils.AddAliases(this.exceptions);
		}
	}

	protected virtual bool IsException(string algorithm) {
		if (exceptions.IsEmpty()) {
			return false;
		}
		return exceptions.Contains(Strings.ToUpperCase(algorithm));
	}

	public abstract void Check(ICryptoServiceProperties a0);
}

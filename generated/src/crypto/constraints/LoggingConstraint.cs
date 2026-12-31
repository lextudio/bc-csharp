namespace Org.BouncyCastle.Crypto.Constraints;

using Org.BouncyCastle.Sharpen;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;

/// <summary>
/// A constraint that refuses nothing and logs every service checked against it, at level INFO,
/// with its name, bits of security and purpose. The log is written through the
/// <c>java.util.logging.Logger</c> named for <see cref="ServicesConstraint"/>.
/// </summary>
public partial class LoggingConstraint : ServicesConstraint {
	/// <summary>Log every service.</summary>
	public LoggingConstraint() : this(Collections.EmptySet<string>()) {
	}

	/// <summary>Log every service other than those named in the exceptions set.</summary>
	/// <param name="exceptions">set of service names which are not logged.</param>
	public LoggingConstraint(Set<string> exceptions) : base(exceptions) {
	}

	public override void Check(ICryptoServiceProperties service) {
		if (IsException(service.ServiceName)) {
			return;
		}
		if (ServicesConstraint.Log.IsLoggable(Level.INFO)) {
			ServicesConstraint.Log.Info("service " + service.ServiceName + " referenced [" + service.ServiceName + ", " + service.BitsOfSecurity() + ", " + service.Purpose + "]");
		}
	}
}

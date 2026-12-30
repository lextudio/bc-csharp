namespace Org.BouncyCastle.Crypto.Constraints;

using Org.BouncyCastle.Sharpen;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;

/*
 * A constraint that refuses nothing and logs every service checked against it, at level INFO,
 * with its name, bits of security and purpose. The log is written through the
 * {@link java.util.logging.Logger} named for {@link ServicesConstraint}.
 */
public partial class LoggingConstraint : ServicesConstraint {
	/*
	 * Log every service.
	 */
	public LoggingConstraint() : this(Collections.EmptySet<string>()) {
	}

	/*
	 * Log every service other than those named in the exceptions set.
	 *
	 * @param exceptions set of service names which are not logged.
	 */
	public LoggingConstraint(Set<string> exceptions) : base(exceptions) {
	}

	public override void Check(ICryptoServiceProperties service) {
		if (IsException(service.GetServiceName())) {
			return;
		}
		if (ServicesConstraint.LOG.IsLoggable(Level.INFO)) {
			ServicesConstraint.LOG.Info("service " + service.GetServiceName() + " referenced [" + service.GetServiceName() + ", " + service.BitsOfSecurity() + ", " + service.GetPurpose() + "]");
		}
	}
}

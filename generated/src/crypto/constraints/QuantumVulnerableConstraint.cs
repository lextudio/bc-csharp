namespace Org.BouncyCastle.Crypto.Constraints;

using Org.BouncyCastle.Sharpen;
using CryptoServiceConstraintsException = Org.BouncyCastle.Crypto.CryptoServiceConstraintsException;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * A constraint on the quantum-vulnerable public-key algorithms (RSA, DSA, DH, EC and the
 * Edwards/Montgomery curve schemes, and the KEMs and key agreements built on them) following
 * the transition timetable of NIST IR 8547: a quantum-vulnerable service is allowed until the
 * deprecation date, allowed but logged between the deprecation date and the disallow date, and
 * refused after the disallow date except for "legacy use" - verification and decryption of data
 * protected earlier, which SP 800-131A continues to permit.
 * <p>
 * The no-argument constructor applies the NIST dates: deprecated after 2030, disallowed after
 * 2035. Any other policy is expressed by passing the dates explicitly; a date in the past
 * deprecates or disallows the algorithms immediately, a date far in the future turns that step
 * off. Services named in the exceptions set are not checked at all.
 * </p>
 * <p>
 * Three fixed policies are available without dates: {@link #logOnly()} logs every use of a
 * quantum-vulnerable service and refuses nothing, {@link #legacyUseOnly()} refuses new protection
 * (key generation, signing, encryption and key agreement) while allowing verification and
 * decryption, and {@link #rejectAll()} refuses every use, legacy use included. One of them, or the
 * NIST timetable, can also be installed as the default constraint through the
 * {@link org.bouncycastle.util.Properties#CONSTRAINTS_QUANTUM_VULNERABLE} property; see
 * {@link #forPolicy(String)}.
 * </p>
 * <p>
 * Which services count as quantum-vulnerable is decided by
 * {@link ConstraintUtils#isQuantumVulnerable(CryptoServiceProperties)}; the post-quantum
 * algorithms (ML-KEM, ML-DSA, SLH-DSA, LMS/HSS, XMSS and the candidates) are never affected. Note
 * that a service reporting the purpose {@link CryptoServicePurpose#ANY} cannot be told from a
 * legacy use and is treated as one where legacy use is allowed.
 * </p>
 */
public partial class QuantumVulnerableConstraint : ServicesConstraint {
	/*
	 * 1 January 2031, 00:00 UTC: NIST IR 8547 deprecates the quantum-vulnerable public-key
	 * algorithms after 2030.
	 */
	public static readonly Date NIST_DEPRECATED_AFTER = StartOfYear(2031);

	/*
	 * 1 January 2036, 00:00 UTC: NIST IR 8547 disallows the quantum-vulnerable public-key
	 * algorithms after 2035.
	 */
	public static readonly Date NIST_DISALLOWED_AFTER = StartOfYear(2036);

	/*
	 * The policy name selecting the NIST IR 8547 timetable, {@link #QuantumVulnerableConstraint()}.
	 */
	public const string POLICY_NIST = "nist";

	/*
	 * The policy name selecting {@link #logOnly()}.
	 */
	public const string POLICY_LOG = "log";

	/*
	 * The policy name selecting {@link #legacyUseOnly()}.
	 */
	public const string POLICY_LEGACY = "legacy";

	/*
	 * The policy name selecting {@link #rejectAll()}.
	 */
	public const string POLICY_REJECT = "reject";

	/*
	 * The policy name selecting no constraint at all.
	 */
	public const string POLICY_NONE = "none";

	private static readonly Date ALWAYS = new Date(0L);

	private static readonly Date NEVER = new Date(Long.MAX_VALUE);

	private readonly Date deprecatedAfter;

	private readonly Date disallowedAfter;

	private readonly bool allowLegacyUse;

	private readonly bool timetabled;

	/*
	 * Apply the NIST IR 8547 timetable: deprecated after 2030, disallowed after 2035.
	 */
	public QuantumVulnerableConstraint() : this(NIST_DEPRECATED_AFTER, NIST_DISALLOWED_AFTER, Collections.EmptySet<string>()) {
	}

	/*
	 * Apply the NIST IR 8547 timetable with a set of service names that are not checked.
	 *
	 * @param exceptions set of service names which are exceptions to the rules.
	 */
	public QuantumVulnerableConstraint(Set<string> exceptions) : this(NIST_DEPRECATED_AFTER, NIST_DISALLOWED_AFTER, exceptions) {
	}

	/*
	 * Apply an explicit timetable.
	 *
	 * @param deprecatedAfter the instant from which use of a quantum-vulnerable service is logged.
	 * @param disallowedAfter the instant from which a quantum-vulnerable service is refused for
	 *                        anything other than legacy use.
	 */
	public QuantumVulnerableConstraint(Date deprecatedAfter, Date disallowedAfter) : this(deprecatedAfter, disallowedAfter, Collections.EmptySet<string>()) {
	}

	/*
	 * Apply an explicit timetable with a set of service names that are not checked.
	 *
	 * @param deprecatedAfter the instant from which use of a quantum-vulnerable service is logged.
	 * @param disallowedAfter the instant from which a quantum-vulnerable service is refused for
	 *                        anything other than legacy use.
	 * @param exceptions      set of service names which are exceptions to the rules.
	 */
	public QuantumVulnerableConstraint(Date deprecatedAfter, Date disallowedAfter, Set<string> exceptions) : this(deprecatedAfter, disallowedAfter, true, exceptions) {
	}

	/*
	 * Apply an explicit timetable, choosing whether legacy use survives the disallow date.
	 *
	 * @param deprecatedAfter the instant from which use of a quantum-vulnerable service is logged.
	 * @param disallowedAfter the instant from which a quantum-vulnerable service is refused.
	 * @param allowLegacyUse  true if verification and decryption are still allowed after the disallow
	 *                        date, false if they are refused along with everything else.
	 * @param exceptions      set of service names which are exceptions to the rules.
	 */
	public QuantumVulnerableConstraint(Date deprecatedAfter, Date disallowedAfter, bool allowLegacyUse, Set<string> exceptions) : this(deprecatedAfter, disallowedAfter, allowLegacyUse, exceptions, true) {
	}

	private QuantumVulnerableConstraint(Date deprecatedAfter, Date disallowedAfter, bool allowLegacyUse, Set<string> exceptions, bool timetabled) : base(exceptions) {
		if (deprecatedAfter == null || disallowedAfter == null) {
			throw new System.ArgumentNullException(null, "dates cannot be null");
		}
		if (disallowedAfter.Before(deprecatedAfter)) {
			throw new System.ArgumentException("disallowedAfter cannot precede deprecatedAfter");
		}
		this.deprecatedAfter = new Date(deprecatedAfter.GetTime());
		this.disallowedAfter = new Date(disallowedAfter.GetTime());
		this.allowLegacyUse = allowLegacyUse;
		this.timetabled = timetabled;
	}

	/*
	 * Return a constraint that logs every use of a quantum-vulnerable service, at level INFO, and
	 * refuses nothing.
	 *
	 * @return a log-only constraint.
	 */
	public static QuantumVulnerableConstraint LogOnly() {
		return LogOnly(Collections.EmptySet<string>());
	}

	/*
	 * Return a constraint that logs every use of a quantum-vulnerable service, at level INFO, and
	 * refuses nothing.
	 *
	 * @param exceptions set of service names which are not logged.
	 * @return a log-only constraint.
	 */
	public static QuantumVulnerableConstraint LogOnly(Set<string> exceptions) {
		return new QuantumVulnerableConstraint(ALWAYS, NEVER, true, exceptions, false);
	}

	/*
	 * Return a constraint that refuses a quantum-vulnerable service for key generation, signing,
	 * encryption and key agreement, and allows it, logged, for verification and decryption - the
	 * SP 800-131A "legacy use".
	 *
	 * @return a legacy-use-only constraint.
	 */
	public static QuantumVulnerableConstraint LegacyUseOnly() {
		return LegacyUseOnly(Collections.EmptySet<string>());
	}

	/*
	 * Return a constraint that refuses a quantum-vulnerable service for key generation, signing,
	 * encryption and key agreement, and allows it, logged, for verification and decryption - the
	 * SP 800-131A "legacy use".
	 *
	 * @param exceptions set of service names which are not checked.
	 * @return a legacy-use-only constraint.
	 */
	public static QuantumVulnerableConstraint LegacyUseOnly(Set<string> exceptions) {
		return new QuantumVulnerableConstraint(ALWAYS, ALWAYS, true, exceptions, false);
	}

	/*
	 * Return a constraint that refuses every use of a quantum-vulnerable service, verification
	 * and decryption included.
	 *
	 * @return a reject-all constraint.
	 */
	public static QuantumVulnerableConstraint RejectAll() {
		return RejectAll(Collections.EmptySet<string>());
	}

	/*
	 * Return a constraint that refuses every use of a quantum-vulnerable service, verification
	 * and decryption included.
	 *
	 * @param exceptions set of service names which are not checked.
	 * @return a reject-all constraint.
	 */
	public static QuantumVulnerableConstraint RejectAll(Set<string> exceptions) {
		return new QuantumVulnerableConstraint(ALWAYS, ALWAYS, false, exceptions, false);
	}

	/*
	 * Return the constraint a policy name selects: {@link #POLICY_NIST} for the NIST IR 8547
	 * timetable, {@link #POLICY_LOG} for {@link #logOnly()}, {@link #POLICY_LEGACY} for
	 * {@link #legacyUseOnly()}, {@link #POLICY_REJECT} for {@link #rejectAll()} and
	 * {@link #POLICY_NONE} for no constraint. The names are case-insensitive and surrounding white
	 * space is ignored. This is how the value of the
	 * {@link org.bouncycastle.util.Properties#CONSTRAINTS_QUANTUM_VULNERABLE} property is read.
	 *
	 * @param policy the policy name.
	 * @return the constraint, or null for {@link #POLICY_NONE}.
	 * @throws IllegalArgumentException if the name is not one of the above.
	 */
	public static QuantumVulnerableConstraint ForPolicy(string policy) {
		string name = Strings.ToLowerCase(policy.TrimAscii());
		if (name.Equals(POLICY_NIST)) {
			return new QuantumVulnerableConstraint();
		}
		if (name.Equals(POLICY_LOG)) {
			return LogOnly();
		}
		if (name.Equals(POLICY_LEGACY)) {
			return LegacyUseOnly();
		}
		if (name.Equals(POLICY_REJECT)) {
			return RejectAll();
		}
		if (name.Equals(POLICY_NONE)) {
			return null;
		}
		throw new System.ArgumentException("unknown quantum-vulnerable policy: " + policy);
	}

	public override void Check(ICryptoServiceProperties service) {
		if (!ConstraintUtils.IsQuantumVulnerable(service) || IsException(service.GetServiceName())) {
			return;
		}
		Date now = new Date();
		if (now.Before(deprecatedAfter)) {
			return;
		}
		if (now.Before(disallowedAfter)) {
			if (ServicesConstraint.LOG.IsLoggable(Level.INFO)) {
				ServicesConstraint.LOG.Info("usage of deprecated quantum-vulnerable service " + service.GetServiceName() + " for " + service.GetPurpose());
			}
			return;
		}
		// compared with == rather than switched on, so the jdk1.4 build compiles this unchanged
		CryptoServicePurpose purpose = service.GetPurpose();
		if (allowLegacyUse && (purpose == CryptoServicePurpose.ANY || purpose == CryptoServicePurpose.VERIFYING || purpose == CryptoServicePurpose.DECRYPTION || purpose == CryptoServicePurpose.VERIFICATION)) {
			if (ServicesConstraint.LOG.IsLoggable(Level.INFO)) {
				ServicesConstraint.LOG.Info("legacy use of disallowed quantum-vulnerable service " + service.GetServiceName() + " for " + purpose);
			}
			return;
		}
		throw new CryptoServiceConstraintsException("quantum-vulnerable service " + service.GetServiceName() + " is disallowed for " + purpose + (timetabled ? " after " + disallowedAfter : ""));
	}

	private static Date StartOfYear(int year) {
		Calendar calendar = Calendar.GetInstance(TimeZone.GetTimeZone("UTC"));
		calendar.Clear();
		calendar.Set(year, Calendar.JANUARY, 1);
		return calendar.GetTime();
	}
}

namespace Org.BouncyCastle.Crypto.Constraints;

using Org.BouncyCastle.Sharpen;
using CryptoServiceConstraintsException = Org.BouncyCastle.Crypto.CryptoServiceConstraintsException;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using Properties = Org.BouncyCastle.Utilities.Properties;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// A constraint on the quantum-vulnerable public-key algorithms (RSA, DSA, DH, EC and the
/// Edwards/Montgomery curve schemes, and the KEMs and key agreements built on them) following
/// the transition timetable of NIST IR 8547: a quantum-vulnerable service is allowed until the
/// deprecation date, allowed but logged between the deprecation date and the disallow date, and
/// refused after the disallow date except for "legacy use" - verification and decryption of data
/// protected earlier, which SP 800-131A continues to permit.
/// </summary>
/// <remarks>
/// <para>
/// The no-argument constructor applies the NIST dates: deprecated after 2030, disallowed after
/// 2035. Any other policy is expressed by passing the dates explicitly; a date in the past
/// deprecates or disallows the algorithms immediately, a date far in the future turns that step
/// off. Services named in the exceptions set are not checked at all.
/// </para>
/// <para>
/// Three fixed policies are available without dates: <see cref="QuantumVulnerableConstraint.LogOnly"/> logs every use of a
/// quantum-vulnerable service and refuses nothing, <see cref="QuantumVulnerableConstraint.LegacyUseOnly"/> refuses new protection
/// (key generation, signing, encryption and key agreement) while allowing verification and
/// decryption, and <see cref="QuantumVulnerableConstraint.RejectAll"/> refuses every use, legacy use included. One of them, or the
/// NIST timetable, can also be installed as the default constraint through the
/// <see cref="Properties.ConstraintsQuantumVulnerable"/> property; see
/// <see cref="QuantumVulnerableConstraint.ForPolicy"/>.
/// </para>
/// <para>
/// Which services count as quantum-vulnerable is decided by
/// <see cref="ConstraintUtils.IsQuantumVulnerable"/>; the post-quantum
/// algorithms (ML-KEM, ML-DSA, SLH-DSA, LMS/HSS, XMSS and the candidates) are never affected. Note
/// that a service reporting the purpose <see cref="CryptoServicePurpose.Any"/> cannot be told from a
/// legacy use and is treated as one where legacy use is allowed.
/// </para>
/// </remarks>
public partial class QuantumVulnerableConstraint : ServicesConstraint {
	/// <summary>
	/// 1 January 2031, 00:00 UTC: NIST IR 8547 deprecates the quantum-vulnerable public-key
	/// algorithms after 2030.
	/// </summary>
	public static readonly Date NistDeprecatedAfter = StartOfYear(2031);

	/// <summary>
	/// 1 January 2036, 00:00 UTC: NIST IR 8547 disallows the quantum-vulnerable public-key
	/// algorithms after 2035.
	/// </summary>
	public static readonly Date NistDisallowedAfter = StartOfYear(2036);

	/// <summary>
	/// The policy name selecting the NIST IR 8547 timetable, <see cref="QuantumVulnerableConstraint"/>.
	/// </summary>
	public const string PolicyNist = "nist";

	/// <summary>The policy name selecting <see cref="QuantumVulnerableConstraint.LogOnly"/>.</summary>
	public const string PolicyLog = "log";

	/// <summary>The policy name selecting <see cref="QuantumVulnerableConstraint.LegacyUseOnly"/>.</summary>
	public const string PolicyLegacy = "legacy";

	/// <summary>The policy name selecting <see cref="QuantumVulnerableConstraint.RejectAll"/>.</summary>
	public const string PolicyReject = "reject";

	/// <summary>The policy name selecting no constraint at all.</summary>
	public const string PolicyNone = "none";

	private static readonly Date ALWAYS = new Date(0L);

	private static readonly Date NEVER = new Date(Long.MAX_VALUE);

	private readonly Date deprecatedAfter;

	private readonly Date disallowedAfter;

	private readonly bool allowLegacyUse;

	private readonly bool timetabled;

	/// <summary>Apply the NIST IR 8547 timetable: deprecated after 2030, disallowed after 2035.</summary>
	public QuantumVulnerableConstraint() : this(NistDeprecatedAfter, NistDisallowedAfter, Collections.EmptySet<string>()) {
	}

	/// <summary>Apply the NIST IR 8547 timetable with a set of service names that are not checked.</summary>
	/// <param name="exceptions">set of service names which are exceptions to the rules.</param>
	public QuantumVulnerableConstraint(Set<string> exceptions) : this(NistDeprecatedAfter, NistDisallowedAfter, exceptions) {
	}

	/// <summary>Apply an explicit timetable.</summary>
	/// <param name="deprecatedAfter">the instant from which use of a quantum-vulnerable service is logged.</param>
	/// <param name="disallowedAfter">
	/// the instant from which a quantum-vulnerable service is refused for
	///                        anything other than legacy use.
	/// </param>
	public QuantumVulnerableConstraint(Date deprecatedAfter, Date disallowedAfter) : this(deprecatedAfter, disallowedAfter, Collections.EmptySet<string>()) {
	}

	/// <summary>Apply an explicit timetable with a set of service names that are not checked.</summary>
	/// <param name="deprecatedAfter">the instant from which use of a quantum-vulnerable service is logged.</param>
	/// <param name="disallowedAfter">
	/// the instant from which a quantum-vulnerable service is refused for
	///                        anything other than legacy use.
	/// </param>
	/// <param name="exceptions">set of service names which are exceptions to the rules.</param>
	public QuantumVulnerableConstraint(Date deprecatedAfter, Date disallowedAfter, Set<string> exceptions) : this(deprecatedAfter, disallowedAfter, true, exceptions) {
	}

	/// <summary>Apply an explicit timetable, choosing whether legacy use survives the disallow date.</summary>
	/// <param name="deprecatedAfter">the instant from which use of a quantum-vulnerable service is logged.</param>
	/// <param name="disallowedAfter">the instant from which a quantum-vulnerable service is refused.</param>
	/// <param name="allowLegacyUse">
	/// true if verification and decryption are still allowed after the disallow
	///                        date, false if they are refused along with everything else.
	/// </param>
	/// <param name="exceptions">set of service names which are exceptions to the rules.</param>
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

	/// <summary>
	/// Return a constraint that logs every use of a quantum-vulnerable service, at level INFO, and
	/// refuses nothing.
	/// </summary>
	/// <returns>a log-only constraint.</returns>
	public static QuantumVulnerableConstraint LogOnly() {
		return LogOnly(Collections.EmptySet<string>());
	}

	/// <summary>
	/// Return a constraint that logs every use of a quantum-vulnerable service, at level INFO, and
	/// refuses nothing.
	/// </summary>
	/// <param name="exceptions">set of service names which are not logged.</param>
	/// <returns>a log-only constraint.</returns>
	public static QuantumVulnerableConstraint LogOnly(Set<string> exceptions) {
		return new QuantumVulnerableConstraint(ALWAYS, NEVER, true, exceptions, false);
	}

	/// <summary>
	/// Return a constraint that refuses a quantum-vulnerable service for key generation, signing,
	/// encryption and key agreement, and allows it, logged, for verification and decryption - the
	/// SP 800-131A "legacy use".
	/// </summary>
	/// <returns>a legacy-use-only constraint.</returns>
	public static QuantumVulnerableConstraint LegacyUseOnly() {
		return LegacyUseOnly(Collections.EmptySet<string>());
	}

	/// <summary>
	/// Return a constraint that refuses a quantum-vulnerable service for key generation, signing,
	/// encryption and key agreement, and allows it, logged, for verification and decryption - the
	/// SP 800-131A "legacy use".
	/// </summary>
	/// <param name="exceptions">set of service names which are not checked.</param>
	/// <returns>a legacy-use-only constraint.</returns>
	public static QuantumVulnerableConstraint LegacyUseOnly(Set<string> exceptions) {
		return new QuantumVulnerableConstraint(ALWAYS, ALWAYS, true, exceptions, false);
	}

	/// <summary>
	/// Return a constraint that refuses every use of a quantum-vulnerable service, verification
	/// and decryption included.
	/// </summary>
	/// <returns>a reject-all constraint.</returns>
	public static QuantumVulnerableConstraint RejectAll() {
		return RejectAll(Collections.EmptySet<string>());
	}

	/// <summary>
	/// Return a constraint that refuses every use of a quantum-vulnerable service, verification
	/// and decryption included.
	/// </summary>
	/// <param name="exceptions">set of service names which are not checked.</param>
	/// <returns>a reject-all constraint.</returns>
	public static QuantumVulnerableConstraint RejectAll(Set<string> exceptions) {
		return new QuantumVulnerableConstraint(ALWAYS, ALWAYS, false, exceptions, false);
	}

	/// <summary>
	/// Return the constraint a policy name selects: <see cref="QuantumVulnerableConstraint.PolicyNist"/> for the NIST IR 8547
	/// timetable, <see cref="QuantumVulnerableConstraint.PolicyLog"/> for <see cref="QuantumVulnerableConstraint.LogOnly"/>, <see cref="QuantumVulnerableConstraint.PolicyLegacy"/> for
	/// <see cref="QuantumVulnerableConstraint.LegacyUseOnly"/>, <see cref="QuantumVulnerableConstraint.PolicyReject"/> for <see cref="QuantumVulnerableConstraint.RejectAll"/> and
	/// <see cref="QuantumVulnerableConstraint.PolicyNone"/> for no constraint. The names are case-insensitive and surrounding white
	/// space is ignored. This is how the value of the
	/// <see cref="Properties.ConstraintsQuantumVulnerable"/> property is read.
	/// </summary>
	/// <param name="policy">the policy name.</param>
	/// <returns>the constraint, or null for <see cref="QuantumVulnerableConstraint.PolicyNone"/>.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the name is not one of the above.</remarks>
	public static QuantumVulnerableConstraint ForPolicy(string policy) {
		string name = Strings.ToLowerCase(policy.TrimAscii());
		if (name.Equals(PolicyNist)) {
			return new QuantumVulnerableConstraint();
		}
		if (name.Equals(PolicyLog)) {
			return LogOnly();
		}
		if (name.Equals(PolicyLegacy)) {
			return LegacyUseOnly();
		}
		if (name.Equals(PolicyReject)) {
			return RejectAll();
		}
		if (name.Equals(PolicyNone)) {
			return null;
		}
		throw new System.ArgumentException("unknown quantum-vulnerable policy: " + policy);
	}

	public override void Check(ICryptoServiceProperties service) {
		if (!ConstraintUtils.IsQuantumVulnerable(service) || IsException(service.ServiceName)) {
			return;
		}
		Date now = new Date();
		if (now.Before(deprecatedAfter)) {
			return;
		}
		if (now.Before(disallowedAfter)) {
			if (ServicesConstraint.Log.IsLoggable(Level.INFO)) {
				ServicesConstraint.Log.Info("usage of deprecated quantum-vulnerable service " + service.ServiceName + " for " + service.Purpose);
			}
			return;
		}
		// compared with == rather than switched on, so the jdk1.4 build compiles this unchanged
		CryptoServicePurpose purpose = service.Purpose;
		if (allowLegacyUse && (purpose == CryptoServicePurpose.Any || purpose == CryptoServicePurpose.Verifying || purpose == CryptoServicePurpose.Decryption || purpose == CryptoServicePurpose.Verification)) {
			if (ServicesConstraint.Log.IsLoggable(Level.INFO)) {
				ServicesConstraint.Log.Info("legacy use of disallowed quantum-vulnerable service " + service.ServiceName + " for " + purpose);
			}
			return;
		}
		throw new CryptoServiceConstraintsException("quantum-vulnerable service " + service.ServiceName + " is disallowed for " + purpose + (timetabled ? " after " + disallowedAfter : ""));
	}

	private static Date StartOfYear(int year) {
		Calendar calendar = Calendar.GetInstance(TimeZone.GetTimeZone("UTC"));
		calendar.Clear();
		calendar.Set(year, Calendar.JANUARY, 1);
		return calendar.GetTime();
	}
}

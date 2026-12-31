namespace Org.BouncyCastle.Crypto.Constraints;

using Org.BouncyCastle.Sharpen;
using CryptoServiceConstraintsException = Org.BouncyCastle.Crypto.CryptoServiceConstraintsException;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;

/// <summary>
/// Legacy bits of security constraint. By default, legacy algorithms are all acceptable but can only
/// be used for decryption and verification tasks. Algorithms with the required bits of security can be
/// used for anything. If a minimum level of security is given for legacy algorithms, then anything below
/// that will be treated as an error unless it appears in the exception list.
/// </summary>
public partial class LegacyBitsOfSecurityConstraint : ServicesConstraint {
	private readonly int requiredBitsOfSecurity;

	private readonly int legacyRequiredBitsOfSecurity;

	/// <summary>Base constructor, legacy level is set to 0.</summary>
	/// <param name="requiredBitsOfSecurity">required bits of security for encryption and signing operations.</param>
	public LegacyBitsOfSecurityConstraint(int requiredBitsOfSecurity) : this(requiredBitsOfSecurity, 0) {
	}

	/// <summary>Provide required bits of security and legacy requirements.</summary>
	/// <param name="requiredBitsOfSecurity">required bits of security for encryption and signing operations.</param>
	/// <param name="legacyRequiredBitsOfSecurity">acceptable bits of security for decryption and verification operations.</param>
	public LegacyBitsOfSecurityConstraint(int requiredBitsOfSecurity, int legacyRequiredBitsOfSecurity) : base(Collections.EmptySet<string>()) {
		this.requiredBitsOfSecurity = requiredBitsOfSecurity;
		this.legacyRequiredBitsOfSecurity = legacyRequiredBitsOfSecurity;
	}

	/// <summary>
	/// Provide required bits of security, and a set of exceptions. Legacy requirement will default to 0.
	/// </summary>
	/// <param name="requiredBitsOfSecurity">required bits of security for encryption and signing operations.</param>
	/// <param name="exceptions">set service names which are exceptions to the above rules.</param>
	public LegacyBitsOfSecurityConstraint(int requiredBitsOfSecurity, Set<string> exceptions) : this(requiredBitsOfSecurity, 0, exceptions) {
	}

	/// <summary>Provide required bits of security, legacy requirements, and a set of exceptions.</summary>
	/// <param name="requiredBitsOfSecurity">required bits of security for encryption and signing operations.</param>
	/// <param name="legacyRequiredBitsOfSecurity">acceptable bits of security for decryption and verification operations.</param>
	/// <param name="exceptions">set service names which are exceptions to the above rules.</param>
	public LegacyBitsOfSecurityConstraint(int requiredBitsOfSecurity, int legacyRequiredBitsOfSecurity, Set<string> exceptions) : base(exceptions) {
		this.requiredBitsOfSecurity = requiredBitsOfSecurity;
		this.legacyRequiredBitsOfSecurity = legacyRequiredBitsOfSecurity;
	}

	public override void Check(ICryptoServiceProperties service) {
		if (IsException(service.ServiceName)) {
			return;
		}
		CryptoServicePurpose purpose = service.Purpose;
		// ALL is allowed as we assume verifying/encryption will be blocked later.
		switch (purpose.Ordinal()) {
		case 9 /* ANY */:
		case 5 /* VERIFYING */:
		case 2 /* DECRYPTION */:
		case 7 /* VERIFICATION */:
			if (service.BitsOfSecurity() < legacyRequiredBitsOfSecurity) {
				throw new CryptoServiceConstraintsException("service does not provide " + legacyRequiredBitsOfSecurity + " bits of security only " + service.BitsOfSecurity());
			}
			if (purpose != CryptoServicePurpose.Any && ServicesConstraint.Log.IsLoggable(Level.FINE)) {
				ServicesConstraint.Log.Fine("usage of legacy cryptography service for algorithm " + service.ServiceName);
			}
			return;
		}
		if (service.BitsOfSecurity() < requiredBitsOfSecurity) {
			throw new CryptoServiceConstraintsException("service does not provide " + requiredBitsOfSecurity + " bits of security only " + service.BitsOfSecurity());
		}
	}
}

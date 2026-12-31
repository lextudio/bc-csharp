namespace Org.BouncyCastle.Crypto.Constraints;

using Org.BouncyCastle.Sharpen;
using CryptoServiceConstraintsException = Org.BouncyCastle.Crypto.CryptoServiceConstraintsException;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;

/// <summary>
/// Basic bits of security constraint. Anything not of the required bits of security and
/// not in the exception list will be rejected.
/// </summary>
public partial class BitsOfSecurityConstraint : ServicesConstraint {
	private readonly int requiredBitsOfSecurity;

	public BitsOfSecurityConstraint(int requiredBitsOfSecurity) : base(Collections.EmptySet<string>()) {
		this.requiredBitsOfSecurity = requiredBitsOfSecurity;
	}

	public BitsOfSecurityConstraint(int requiredBitsOfSecurity, Set<string> exceptions) : base(exceptions) {
		this.requiredBitsOfSecurity = requiredBitsOfSecurity;
	}

	public override void Check(ICryptoServiceProperties service) {
		if (IsException(service.ServiceName)) {
			return;
		}
		if (service.BitsOfSecurity() < requiredBitsOfSecurity) {
			throw new CryptoServiceConstraintsException("service does not provide " + requiredBitsOfSecurity + " bits of security only " + service.BitsOfSecurity());
		}
	}
}

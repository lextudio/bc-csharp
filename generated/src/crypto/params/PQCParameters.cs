namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;

/// <summary>
/// Implemented by the parameter set classes of the post-quantum algorithms to report where a
/// parameter set sits in the NIST post-quantum security categories (NIST IR 8547, Table 1) and
/// the classical security strength NIST assigns to it (NIST IR 8547, Tables 3 and 5), so that
/// a policy such as "category 3 or better" can be applied without a per-algorithm table.
/// </summary>
/// <remarks>
/// The classical security strength is the value the constraints framework reports as
/// <see cref="ICryptoServiceProperties.BitsOfSecurity"/> for the algorithm.
/// </remarks>
public partial interface IPqcParameters {
	/// <summary>Return the NIST post-quantum security category (1 to 5) of this parameter set.</summary>
	/// <value>the security category, as given in NIST IR 8547 Tables 3 and 5.</value>
	int SecurityCategory { get; }

	/// <summary>Return the classical security strength, in bits, NIST assigns to this parameter set.</summary>
	/// <value>the classical security strength in bits.</value>
	int ClassicalSecurityStrength { get; }
}

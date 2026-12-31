namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsSrpConfig = Org.BouncyCastle.Tls.Crypto.TlsSrpConfig;

/// <summary>Interface for verifying SRP config needs to conform to.</summary>
public partial interface ITlsSrpConfigVerifier {
	/// <summary>Check whether the given SRP configuration is acceptable for use.</summary>
	/// <param name="srpConfig">the <see cref="TlsSrpConfig"/> to check.</param>
	/// <returns>true if (and only if) the specified configuration is acceptable.</returns>
	bool Accept(TlsSrpConfig srpConfig);
}

public sealed class TlsSrpConfigVerifierLambda(System.Func<TlsSrpConfig, bool> body) : ITlsSrpConfigVerifier {
	public bool Accept(TlsSrpConfig a0) {
		return body(a0);
	}
}

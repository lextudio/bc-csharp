namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsSrpConfig = Org.BouncyCastle.Tls.Crypto.TlsSrpConfig;

/*
 * Interface for verifying SRP config needs to conform to.
 */
public partial interface TlsSrpConfigVerifier {
	/*
	 * Check whether the given SRP configuration is acceptable for use.
	 *
	 * @param srpConfig the {@link TlsSRPConfig} to check.
	 * @return true if (and only if) the specified configuration is acceptable.
	 */
	bool Accept(TlsSrpConfig srpConfig);
}

public sealed class TlsSrpConfigVerifierLambda(System.Func<TlsSrpConfig, bool> body) : TlsSrpConfigVerifier {
	public bool Accept(TlsSrpConfig a0) {
		return body(a0);
	}
}

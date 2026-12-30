namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;

internal partial interface ISphincsPlusEngineProvider {
	int N { get; }

	SphincsPlusEngine Get();
}

namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Sharpen;

internal partial interface ISphincsPlusEngineProvider {
	int N { get; }

	SphincsPlusEngine Get();
}

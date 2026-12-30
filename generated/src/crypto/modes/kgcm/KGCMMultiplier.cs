namespace Org.BouncyCastle.Crypto.Modes.Kgcm;

using Org.BouncyCastle.Sharpen;

public partial interface IKgcmMultiplier {
	void Init(long[] H);

	void MultiplyH(long[] z);
}

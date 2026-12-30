namespace Org.BouncyCastle.Crypto.Modes.Kgcm;

using Sharpen;

public partial interface IKgcmMultiplier {
	void Init(long[] H);

	void MultiplyH(long[] z);
}

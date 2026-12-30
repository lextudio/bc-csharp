namespace Org.BouncyCastle.Crypto.Threshold;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class ShamirSplitSecretShare : ISecretShare {
	private readonly byte[] secretShare;

	internal readonly int r;

	// index of secretShare
	public ShamirSplitSecretShare(byte[] secretShare, int r) {
		this.secretShare = Arrays.Clone(secretShare);
		this.r = r;
	}

	public ShamirSplitSecretShare(byte[] secretShare) {
		this.secretShare = Arrays.Clone(secretShare);
		this.r = 1;
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(secretShare);
	}
}

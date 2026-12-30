namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;

/*
 * Zuc256 implementation.
 * Based on https://www.is.cas.cn/ztzl2016/zouchongzhi/201801/W020180126529970733243.pdf
 */
public sealed partial class Zuc128Engine : Zuc128CoreEngine {
	/*
	 * Constructor for streamCipher.
	 */
	public Zuc128Engine() {
	}

	/*
	 * Constructor for Memoable.
	 *
	 * @param pSource the source engine
	 */
	private Zuc128Engine(Zuc128Engine pSource) : base(pSource) {
	}

	/*
	 * Create a copy of the engine.
	 *
	 * @return the copy
	 */
	public override IMemoable Copy() {
		return new Zuc128Engine(this);
	}
}

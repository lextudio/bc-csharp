namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;

/*
 * Zuc256 implementation.
 * Based on https://www.is.cas.cn/ztzl2016/zouchongzhi/201801/W020180126529970733243.pdf
 */
public sealed partial class Zuc256Engine : Zuc256CoreEngine {
	/*
	 * Constructor for streamCipher.
	 */
	public Zuc256Engine() {
	}

	/*
	 * Constructor for Mac.
	 *
	 * @param pLength the Mac length
	 */
	public Zuc256Engine(int pLength) : base(pLength) {
	}

	/*
	 * Constructor for Memoable.
	 *
	 * @param pSource the source engine
	 */
	private Zuc256Engine(Zuc256Engine pSource) : base(pSource) {
	}

	/*
	 * Create a copy of the engine.
	 *
	 * @return the copy
	 */
	public override IMemoable Copy() {
		return new Zuc256Engine(this);
	}
}

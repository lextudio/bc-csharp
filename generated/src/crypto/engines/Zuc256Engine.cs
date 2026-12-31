namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;

/// <summary>
/// Zuc256 implementation.
/// Based on https://www.is.cas.cn/ztzl2016/zouchongzhi/201801/W020180126529970733243.pdf
/// </summary>
public sealed partial class Zuc256Engine : Zuc256CoreEngine {
	/// <summary>Constructor for streamCipher.</summary>
	public Zuc256Engine() {
	}

	/// <summary>Constructor for Mac.</summary>
	/// <param name="pLength">the Mac length</param>
	public Zuc256Engine(int pLength) : base(pLength) {
	}

	/// <summary>Constructor for Memoable.</summary>
	/// <param name="pSource">the source engine</param>
	private Zuc256Engine(Zuc256Engine pSource) : base(pSource) {
	}

	/// <summary>Create a copy of the engine.</summary>
	/// <returns>the copy</returns>
	public override IMemoable Copy() {
		return new Zuc256Engine(this);
	}
}

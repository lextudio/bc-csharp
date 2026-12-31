namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;

/// <summary>
/// Zuc256 implementation.
/// Based on https://www.is.cas.cn/ztzl2016/zouchongzhi/201801/W020180126529970733243.pdf
/// </summary>
public partial class Zuc256CoreEngine : Zuc128CoreEngine {
	/* the constants D */
	private static readonly byte[] EK_d = new byte[] { 0x22, 0x2f, 0x24, 0x2a, 0x6d, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30 };

	/* the constants D for 32 bit Mac*/
	private static readonly byte[] EK_d32 = new byte[] { 0x22, 0x2f, 0x25, 0x2a, 0x6d, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30 };

	/* the constants D for 64 bit Mac */
	private static readonly byte[] EK_d64 = new byte[] { 0x23, 0x2f, 0x24, 0x2a, 0x6d, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30 };

	/* the constants D for 128 bit Mac */
	private static readonly byte[] EK_d128 = new byte[] { 0x23, 0x2f, 0x25, 0x2a, 0x6d, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30 };

	/// <summary>The selected D constants.</summary>
	private byte[] theD;

	/// <summary>Constructor for streamCipher.</summary>
	protected Zuc256CoreEngine() {
		theD = EK_d;
	}

	/// <summary>Constructor for Mac.</summary>
	/// <param name="pLength">the Mac length</param>
	protected Zuc256CoreEngine(int pLength) {
		switch (pLength) {
		case 32:
			theD = EK_d32;
			break;
		case 64:
			theD = EK_d64;
			break;
		case 128:
			theD = EK_d128;
			break;
		default:
			throw new System.ArgumentException("Unsupported length: " + pLength);
		}
	}

	/// <summary>Constructor for Memoable.</summary>
	/// <param name="pSource">the source engine</param>
	protected Zuc256CoreEngine(Zuc256CoreEngine pSource) : base(pSource) {
	}

	/// <summary>Obtain Max iterations.</summary>
	/// <value>the maximum iterations</value>
	protected override int MaxIterations {
		get {
			return 625;
		}
	}

	/// <summary>Obtain Algorithm Name.</summary>
	/// <returns>the name</returns>
	public override string AlgorithmName {
		get {
			return "Zuc-256";
		}
	}

	/// <summary>Build a 31-bit integer from constituent parts.</summary>
	/// <param name="a">part A</param>
	/// <param name="b">part B</param>
	/// <param name="c">part C</param>
	/// <param name="d">part D</param>
	/// <returns>the built integer</returns>
	private static int MAKEU31(byte a, byte b, byte c, byte d) {
		return (((a & 0xFF) << 23) | ((b & 0xFF) << 16) | ((c & 0xFF) << 8) | (d & 0xFF));
	}

	/// <summary>Process key and IV into LFSR.</summary>
	/// <param name="pLFSR">the LFSR</param>
	/// <param name="k">the key</param>
	/// <param name="iv">the iv</param>
	protected override void SetKeyAndIV(int[] pLFSR, byte[] k, byte[] iv) {
		/* Check lengths */
		if (k == null || k.Length != 32) {
			throw new System.ArgumentException("A key of 32 bytes is needed");
		}
		if (iv == null || iv.Length != 25) {
			throw new System.ArgumentException("An IV of 25 bytes is needed");
		}
		/* expand key and IV */
		pLFSR[0] = MAKEU31(k[0], theD[0], k[21], k[16]);
		pLFSR[1] = MAKEU31(k[1], theD[1], k[22], k[17]);
		pLFSR[2] = MAKEU31(k[2], theD[2], k[23], k[18]);
		pLFSR[3] = MAKEU31(k[3], theD[3], k[24], k[19]);
		pLFSR[4] = MAKEU31(k[4], theD[4], k[25], k[20]);
		pLFSR[5] = MAKEU31(iv[0], (byte)((sbyte)theD[5] | (iv[17] & 0x3F)), k[5], k[26]);
		pLFSR[6] = MAKEU31(iv[1], (byte)((sbyte)theD[6] | (iv[18] & 0x3F)), k[6], k[27]);
		pLFSR[7] = MAKEU31(iv[10], (byte)((sbyte)theD[7] | (iv[19] & 0x3F)), k[7], iv[2]);
		pLFSR[8] = MAKEU31(k[8], (byte)((sbyte)theD[8] | (iv[20] & 0x3F)), iv[3], iv[11]);
		pLFSR[9] = MAKEU31(k[9], (byte)((sbyte)theD[9] | (iv[21] & 0x3F)), iv[12], iv[4]);
		pLFSR[10] = MAKEU31(iv[5], (byte)((sbyte)theD[10] | (iv[22] & 0x3F)), k[10], k[28]);
		pLFSR[11] = MAKEU31(k[11], (byte)((sbyte)theD[11] | (iv[23] & 0x3F)), iv[6], iv[13]);
		pLFSR[12] = MAKEU31(k[12], (byte)((sbyte)theD[12] | (iv[24] & 0x3F)), iv[7], iv[14]);
		pLFSR[13] = MAKEU31(k[13], theD[13], iv[15], iv[8]);
		pLFSR[14] = MAKEU31(k[14], (byte)((sbyte)theD[14] | (((sbyte)k[31] >>> 4) & 0xF)), iv[16], iv[9]);
		pLFSR[15] = MAKEU31(k[15], (byte)((sbyte)theD[15] | (k[31] & 0xF)), k[30], k[29]);
	}

	/// <summary>Create a copy of the engine.</summary>
	/// <returns>the copy</returns>
	public override IMemoable Copy() {
		return new Zuc256CoreEngine(this);
	}

	/// <summary>Reset from saved engine state.</summary>
	/// <param name="pState">the state to restore</param>
	public override void Reset(IMemoable pState) {
		Zuc256CoreEngine e = (Zuc256CoreEngine)pState;
		base.Reset(pState);
		theD = e.theD;
	}
}

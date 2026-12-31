namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using Zuc128CoreEngine = Org.BouncyCastle.Crypto.Engines.Zuc128CoreEngine;
using Zuc256CoreEngine = Org.BouncyCastle.Crypto.Engines.Zuc256CoreEngine;

/// <summary>
/// Zuc256 Mac implementation.
/// Based on https://www.is.cas.cn/ztzl2016/zouchongzhi/201801/W020180126529970733243.pdf
/// </summary>
public sealed partial class Zuc256Mac : IMac {
	/// <summary>The Zuc256 Engine.</summary>
	private readonly Zuc256Mac.InternalZuc256Engine theEngine;

	/// <summary>The mac length.</summary>
	private readonly int theMacLength;

	/// <summary>The calculated Mac in words.</summary>
	private readonly int[] theMac;

	/// <summary>The active keyStream.</summary>
	private readonly int[] theKeyStream;

	/// <summary>The initialised state.</summary>
	private Zuc256CoreEngine theState;

	/// <summary>The current word index.</summary>
	private int theWordIndex;

	/// <summary>The current byte index.</summary>
	private int theByteIndex;

	/// <summary>Constructor.</summary>
	/// <param name="pLength">the bit length of the Mac</param>
	public Zuc256Mac(int pLength) {
		theEngine = new Zuc256Mac.InternalZuc256Engine(pLength);
		theMacLength = pLength;
		int numWords = pLength / 32;
		// Integer.SIZE
		theMac = new int[numWords];
		theKeyStream = new int[numWords + 1];
	}

	/// <summary>Obtain Algorithm Name.</summary>
	/// <returns>the name</returns>
	public string AlgorithmName {
		get {
			return "Zuc256Mac-" + theMacLength;
		}
	}

	/// <summary>Obtain Mac Size.</summary>
	/// <returns>the size in Bytes</returns>
	public int GetMacSize() {
		return theMacLength / 8;
		//Byte.SIZE
	}

	/// <summary>Initialise the Mac.</summary>
	/// <param name="pParams">the parameters</param>
	public void Init(ICipherParameters pParams) {
		/* Initialise the engine */
		theEngine.Init(true, pParams);
		theState = (Zuc256CoreEngine)theEngine.Copy();
		InitKeyStream();
	}

	/// <summary>Initialise the keyStream.</summary>
	private void InitKeyStream() {
		/* Initialise the Mac */
		for (int i = 0; i < theMac.Length; i++) {
			theMac[i] = theEngine.CreateKeyStreamWord();
		}
		/* Initialise the KeyStream */
		for (int i = 0; i < theKeyStream.Length - 1; i++) {
			theKeyStream[i] = theEngine.CreateKeyStreamWord();
		}
		theWordIndex = theKeyStream.Length - 1;
		theByteIndex = 4 - 1;
		// Integer.SIZE
	}

	/// <summary>Update the mac with a single byte.</summary>
	/// <param name="in">the byte to update with</param>
	public void Update(byte @in) {
		/* shift for next byte */
		Shift4NextByte();
		/*
		 * Loop through the bits, accumulating each bit's contribution branchlessly:
		 * the mask -bit is all-ones for a set bit and zero for a clear one, so every
		 * mac word is XORed either way and the amount of work done does not depend on
		 * the message. Branching on the message bit made the time taken proportional
		 * to its Hamming weight.
		 */
		int bitBase = theByteIndex * 8;
		//Byte.SIZE;
		for (int bitNo = 0; bitNo < 8; bitNo++) {
			int mask = -(((sbyte)@in >>> (7 - bitNo)) & 1);
			for (int wordNo = 0; wordNo < theMac.Length; wordNo++) {
				theMac[wordNo] ^= GetKeyStreamWord(wordNo, bitBase + bitNo) & mask;
			}
		}
	}

	/// <summary>Shift for next byte.</summary>
	private void Shift4NextByte() {
		/* Adjust the byte index */
		theByteIndex = (theByteIndex + 1) % 4;
		//Integer.BYTES
		/* Adjust keyStream if required */
		if (theByteIndex == 0) {
			theKeyStream[theWordIndex] = theEngine.CreateKeyStreamWord();
			theWordIndex = (theWordIndex + 1) % theKeyStream.Length;
		}
	}

	/// <summary>Shift for final update.</summary>
	private void Shift4Final() {
		/* Adjust the byte index */
		theByteIndex = (theByteIndex + 1) % 4;
		//Integer.BYTES
		/* No need to read another word to the keyStream */
		if (theByteIndex == 0) {
			theWordIndex = (theWordIndex + 1) % theKeyStream.Length;
		}
	}

	/// <summary>Update the Mac.</summary>
	/// <param name="bitNo">the bit number</param>
	private void UpdateMac(int bitNo) {
		/* Loop through the Mac */
		for (int wordNo = 0; wordNo < theMac.Length; wordNo++) {
			theMac[wordNo] ^= GetKeyStreamWord(wordNo, bitNo);
		}
	}

	/// <summary>Obtain the keyStreamWord.</summary>
	/// <param name="wordNo">the wordNumber</param>
	/// <param name="bitNo">the bitNumber</param>
	/// <returns>the word</returns>
	private int GetKeyStreamWord(int wordNo, int bitNo) {
		/* Access the first word and return it if this is bit 0 */
		int myFirst = theKeyStream[(theWordIndex + wordNo) % theKeyStream.Length];
		if (bitNo == 0) {
			return myFirst;
		}
		/* Access the second word */
		int mySecond = theKeyStream[(theWordIndex + wordNo + 1) % theKeyStream.Length];
		return (myFirst << bitNo) | (mySecond >>> (32 - bitNo));
		//Integer.SIZE - bitNo
	}

	/// <summary>Update the mac.</summary>
	/// <param name="in">the input buffer</param>
	/// <param name="inOff">the starting offset in the input buffer</param>
	/// <param name="len">the length of data to process</param>
	public void BlockUpdate(byte[] @in, int inOff, int len) {
		for (int byteNo = 0; byteNo < len; byteNo++) {
			Update(@in[inOff + byteNo]);
		}
	}

	/// <summary>Finalize the mac.</summary>
	/// <param name="out">the output buffer</param>
	/// <param name="outOff">the starting offset in the output buffer</param>
	/// <returns>the size of the mac</returns>
	public int DoFinal(byte[] @out, int outOff) {
		/* shift for final update */
		Shift4Final();
		/* Finish the Mac and output it */
		UpdateMac(theByteIndex * 8);
		//Byte.SIZE)
		for (int i = 0; i < theMac.Length; i++) {
			Zuc128CoreEngine.Encode32be(theMac[i], @out, outOff + i * 4);
			//Integer.BYTES)
		}
		/* Reset the Mac */
		Reset();
		return GetMacSize();
	}

	/// <summary>Reset the Mac.</summary>
	public void Reset() {
		if (theState != null) {
			theEngine.Reset(theState);
		}
		InitKeyStream();
	}

	internal partial class InternalZuc256Engine : Zuc256CoreEngine {
		internal InternalZuc256Engine(int pLength) : base(pLength) {
		}

		internal virtual int CreateKeyStreamWord() {
			return base.MakeKeyStreamWord();
		}
	}
}

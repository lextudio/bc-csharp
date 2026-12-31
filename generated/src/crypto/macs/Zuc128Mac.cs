namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using Zuc128CoreEngine = Org.BouncyCastle.Crypto.Engines.Zuc128CoreEngine;

/// <summary>
/// Zuc128 Mac implementation.
/// Based on https://www.qtc.jp/3GPP/Specs/eea3eia3specificationv16.pdf
/// </summary>
public sealed partial class Zuc128Mac : IMac {
	/// <summary>The Zuc128 Engine.</summary>
	private readonly Zuc128Mac.InternalZuc128Engine theEngine;

	/// <summary>The calculated Mac in words.</summary>
	private int theMac;

	/// <summary>The active keyStream.</summary>
	private readonly int[] theKeyStream;

	/// <summary>The initialised state.</summary>
	private Zuc128CoreEngine theState;

	/// <summary>The current word index.</summary>
	private int theWordIndex;

	/// <summary>The current byte index.</summary>
	private int theByteIndex;

	/// <summary>Constructor.</summary>
	public Zuc128Mac() {
		theEngine = new Zuc128Mac.InternalZuc128Engine();
		theKeyStream = new int[2];
	}

	/// <summary>Obtain Algorithm Name.</summary>
	/// <returns>the name</returns>
	public string AlgorithmName {
		get {
			return "Zuc128Mac";
		}
	}

	/// <summary>Obtain Mac Size.</summary>
	/// <returns>the size in Bytes</returns>
	public int GetMacSize() {
		return 4;
		// Integer.Bytes
	}

	/// <summary>Initialise the Mac.</summary>
	/// <param name="pParams">the parameters</param>
	public void Init(ICipherParameters pParams) {
		/* Initialise the engine */
		theEngine.Init(true, pParams);
		theState = (Zuc128CoreEngine)theEngine.Copy();
		InitKeyStream();
	}

	/// <summary>Initialise the keyStream.</summary>
	private void InitKeyStream() {
		/* Initialise the Mac */
		theMac = 0;
		/* Initialise the KeyStream */
		for (int i = 0; i < theKeyStream.Length - 1; i++) {
			theKeyStream[i] = theEngine.CreateKeyStreamWord();
		}
		theWordIndex = theKeyStream.Length - 1;
		theByteIndex = 3;
		//Integer.BYTES - 1;
	}

	/// <summary>Update the mac with a single byte.</summary>
	/// <param name="in">the byte to update with</param>
	public void Update(byte @in) {
		/* shift for next byte */
		Shift4NextByte();
		/*
		 * Loop through the bits, accumulating each bit's contribution branchlessly:
		 * the mask -bit is all-ones for a set bit and zero for a clear one, so the
		 * keyStream window is XORed in either way and the amount of work done does
		 * not depend on the message. Branching on the message bit made the time taken
		 * proportional to its Hamming weight.
		 */
		int bitBase = theByteIndex * 8;
		//Byte.SIZE;
		int acc = 0;
		for (int bitNo = 0; bitNo < 8; bitNo++) {
			int bit = ((sbyte)@in >>> (7 - bitNo)) & 1;
			acc ^= GetKeyStreamWord(bitBase + bitNo) & -bit;
		}
		theMac ^= acc;
	}

	/// <summary>Shift for next byte.</summary>
	private void Shift4NextByte() {
		/* Adjust the byte index */
		theByteIndex = (theByteIndex + 1) % 4;
		//Integer.BYTES;
		/* Adjust keyStream if required */
		if (theByteIndex == 0) {
			theKeyStream[theWordIndex] = theEngine.CreateKeyStreamWord();
			theWordIndex = (theWordIndex + 1) % theKeyStream.Length;
		}
	}

	/// <summary>Obtain the keyStreamWord.</summary>
	/// <param name="bitNo">the bitNumber</param>
	/// <returns>the word</returns>
	private int GetKeyStreamWord(int bitNo) {
		/* Access the first word and return it if this is bit 0 */
		int myFirst = theKeyStream[theWordIndex];
		if (bitNo == 0) {
			return myFirst;
		}
		/* Access the second word */
		int mySecond = theKeyStream[(theWordIndex + 1) % theKeyStream.Length];
		return (myFirst << bitNo) | (mySecond >>> (32 - bitNo));
		// Integer.SIZE - bitNo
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

	/// <summary>Obtain the final word.</summary>
	/// <returns>the final word</returns>
	private int GetFinalWord() {
		if (theByteIndex != 0) {
			return theEngine.CreateKeyStreamWord();
		}
		theWordIndex = (theWordIndex + 1) % theKeyStream.Length;
		return theKeyStream[theWordIndex];
	}

	/// <summary>Finalize the mac.</summary>
	/// <param name="out">the output buffer</param>
	/// <param name="outOff">the starting offset in the input buffer</param>
	/// <returns>the size of the mac</returns>
	public int DoFinal(byte[] @out, int outOff) {
		/* Finish the Mac and output it */
		Shift4NextByte();
		theMac ^= GetKeyStreamWord(theByteIndex * 8);
		//Byte.SIZE
		theMac ^= GetFinalWord();
		Zuc128CoreEngine.Encode32be(theMac, @out, outOff);
		/* Reset the Mac */
		Reset();
		return GetMacSize();
	}

	public void Reset() {
		if (theState != null) {
			theEngine.Reset(theState);
		}
		InitKeyStream();
	}

	internal partial class InternalZuc128Engine : Zuc128CoreEngine {
		internal virtual int CreateKeyStreamWord() {
			return base.MakeKeyStreamWord();
		}
	}
}

namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using Zuc128CoreEngine = Org.BouncyCastle.Crypto.Engines.Zuc128CoreEngine;

/*
 * Zuc128 Mac implementation.
 * Based on https://www.qtc.jp/3GPP/Specs/eea3eia3specificationv16.pdf
 */
public sealed partial class Zuc128Mac : IMac {
	/*
	 * The Zuc128 Engine.
	 */
	private readonly Zuc128Mac.InternalZuc128Engine theEngine;

	/*
	 * The calculated Mac in words.
	 */
	private int theMac;

	/*
	 * The active keyStream.
	 */
	private readonly int[] theKeyStream;

	/*
	 * The initialised state.
	 */
	private Zuc128CoreEngine theState;

	/*
	 * The current word index.
	 */
	private int theWordIndex;

	/*
	 * The current byte index.
	 */
	private int theByteIndex;

	/*
	 * Constructor.
	 */
	public Zuc128Mac() {
		theEngine = new Zuc128Mac.InternalZuc128Engine();
		theKeyStream = new int[2];
	}

	/*
	 * Obtain Algorithm Name.
	 *
	 * @return the name
	 */
	public string AlgorithmName {
		get {
			return "Zuc128Mac";
		}
	}

	/*
	 * Obtain Mac Size.
	 *
	 * @return the size in Bytes
	 */
	public int GetMacSize() {
		return 4;
		// Integer.Bytes
	}

	/*
	 * Initialise the Mac.
	 *
	 * @param pParams the parameters
	 */
	public void Init(ICipherParameters pParams) {
		/* Initialise the engine */
		theEngine.Init(true, pParams);
		theState = (Zuc128CoreEngine)theEngine.Copy();
		InitKeyStream();
	}

	/*
	 * Initialise the keyStream.
	 */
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

	/*
	 * Update the mac with a single byte.
	 *
	 * @param in the byte to update with
	 */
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

	/*
	 * Shift for next byte.
	 */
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

	/*
	 * Obtain the keyStreamWord.
	 *
	 * @param bitNo the bitNumber
	 * @return the word
	 */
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

	/*
	 * Update the mac.
	 *
	 * @param in    the input buffer
	 * @param inOff the starting offset in the input buffer
	 * @param len   the length of data to process
	 */
	public void BlockUpdate(byte[] @in, int inOff, int len) {
		for (int byteNo = 0; byteNo < len; byteNo++) {
			Update(@in[inOff + byteNo]);
		}
	}

	/*
	 * Obtain the final word.
	 *
	 * @return the final word
	 */
	private int GetFinalWord() {
		if (theByteIndex != 0) {
			return theEngine.CreateKeyStreamWord();
		}
		theWordIndex = (theWordIndex + 1) % theKeyStream.Length;
		return theKeyStream[theWordIndex];
	}

	/*
	 * Finalize the mac.
	 *
	 * @param out    the output buffer
	 * @param outOff the starting offset in the input buffer
	 * @return the size of the mac
	 */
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

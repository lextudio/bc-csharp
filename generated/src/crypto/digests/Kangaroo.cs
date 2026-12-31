namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using IXof = Org.BouncyCastle.Crypto.IXof;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>Kangaroo.</summary>
public sealed partial class Kangaroo {
	/// <summary>Default digest length.</summary>
	private const int DIGESTLEN = 32;

	/// <summary>KangarooTwelve.</summary>
	public partial class KangarooTwelve : Kangaroo.KangarooBase {
		/// <summary>Constructor.</summary>
		public KangarooTwelve() : this(DIGESTLEN, CryptoServicePurpose.Any) {
		}

		/// <summary>Constructor.</summary>
		/// <param name="pLength">the digest length</param>
		public KangarooTwelve(int pLength, CryptoServicePurpose purpose) : base(128, 12, pLength, purpose) {
		}

		public KangarooTwelve(CryptoServicePurpose purpose) : this(DIGESTLEN, purpose) {
		}

		public override string AlgorithmName {
			get {
				return "KangarooTwelve";
			}
		}
	}

	/// <summary>MarsupilamiFourteen.</summary>
	public partial class MarsupilamiFourteen : Kangaroo.KangarooBase {
		/// <summary>Constructor.</summary>
		public MarsupilamiFourteen() : this(DIGESTLEN, CryptoServicePurpose.Any) {
		}

		/// <summary>Constructor.</summary>
		/// <param name="pLength">the digest length</param>
		public MarsupilamiFourteen(int pLength, CryptoServicePurpose purpose) : base(256, 14, pLength, purpose) {
		}

		public MarsupilamiFourteen(CryptoServicePurpose purpose) : this(DIGESTLEN, purpose) {
		}

		public override string AlgorithmName {
			get {
				return "MarsupilamiFourteen";
			}
		}
	}

	/// <summary>Kangaroo Parameters.</summary>
	public partial class KangarooParameters : ICipherParameters {
		/// <summary>The personalisation.</summary>
		internal byte[] thePersonal;

		/// <summary>Obtain the personalisation.</summary>
		/// <value>the personalisation</value>
		public virtual byte[] Personalisation {
			get {
				return Arrays.Clone(thePersonal);
			}
		}

		/// <summary>Parameter Builder.</summary>
		public partial class Builder {
			/// <summary>The personalisation.</summary>
			internal byte[] thePersonal;

			/// <summary>Set the personalisation.</summary>
			/// <param name="pPersonal">the personalisation</param>
			/// <returns>the Builder</returns>
			public virtual Kangaroo.KangarooParameters.Builder SetPersonalisation(byte[] pPersonal) {
				thePersonal = Arrays.Clone(pPersonal);
				return this;
			}

			/// <summary>Build the parameters.</summary>
			/// <returns>the parameters</returns>
			public virtual Kangaroo.KangarooParameters Build() {
				/* Create params */
				Kangaroo.KangarooParameters myParams = new Kangaroo.KangarooParameters();
				/* Record personalisation */
				if (thePersonal != null) {
					myParams.thePersonal = thePersonal;
				}
				/* Return the parameters */
				return myParams;
			}
		}
	}

	/// <summary>The Kangaroo Base.</summary>
	public abstract partial class KangarooBase : IExtendedDigest, IXof {
		/// <summary>Block Size.</summary>
		internal const int BLKSIZE = 8192;

		/// <summary>Single marker.</summary>
		internal static readonly byte[] SINGLE = new byte[] { 7 };

		/// <summary>Intermediate marker.</summary>
		internal static readonly byte[] INTERMEDIATE = new byte[] { 0xb };

		/// <summary>Final marker.</summary>
		internal static readonly byte[] FINAL = new byte[] { unchecked((byte)(-1)), unchecked((byte)(-1)), 6 };

		/// <summary>First marker.</summary>
		internal static readonly byte[] FIRST = new byte[] { 3, 0, 0, 0, 0, 0, 0, 0 };

		/// <summary>The single byte buffer.</summary>
		internal readonly byte[] singleByte = new byte[1];

		/// <summary>The Tree Sponge.</summary>
		internal readonly Kangaroo.KangarooSponge theTree;

		/// <summary>The Leaf Sponge.</summary>
		internal readonly Kangaroo.KangarooSponge theLeaf;

		/// <summary>The chain length.</summary>
		internal readonly int theChainLen;

		/// <summary>The personalisation.</summary>
		internal byte[] thePersonal;

		/// <summary>Are we squeezing?.</summary>
		internal bool squeezing;

		/// <summary>The current node.</summary>
		internal int theCurrNode;

		/// <summary>The data processed in the current node.</summary>
		internal int theProcessed;

		/// <summary>Constructor.</summary>
		/// <param name="pStrength">the strength</param>
		/// <param name="pRounds">the rounds.</param>
		/// <param name="pLength">the digest length</param>
		internal KangarooBase(int pStrength, int pRounds, int pLength, CryptoServicePurpose purpose) {
			/* Create underlying digests */
			theTree = new Kangaroo.KangarooSponge(pStrength, pRounds);
			theLeaf = new Kangaroo.KangarooSponge(pStrength, pRounds);
			theChainLen = pStrength >> 2;
			/* Build personalisation */
			BuildPersonal(null);
			CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, pStrength, purpose));
		}

		/// <summary>Constructor.</summary>
		/// <param name="pPersonal">the personalisation</param>
		internal void BuildPersonal(byte[] pPersonal) {
			/* Build personalisation */
			int myLen = pPersonal == null ? 0 : pPersonal.Length;
			byte[] myEnc = LengthEncode(myLen);
			thePersonal = pPersonal == null ? new byte[myLen + myEnc.Length] : Arrays.CopyOf(pPersonal, myLen + myEnc.Length);
			JavaSystem.Arraycopy(myEnc, 0, thePersonal, myLen, myEnc.Length);
		}

		public virtual int ByteLength {
			get {
				return theTree.theRateBytes;
			}
		}

		public virtual int GetDigestSize() {
			return theChainLen >> 1;
		}

		/// <summary>Initialise the digest.</summary>
		/// <param name="pParams">the parameters</param>
		public virtual void Init(Kangaroo.KangarooParameters pParams) {
			/* Build the new personalisation */
			BuildPersonal(pParams.Personalisation);
			/* Reset everything */
			Reset();
		}

		public virtual void Update(byte pIn) {
			singleByte[0] = pIn;
			BlockUpdate(singleByte, 0, 1);
		}

		public virtual void BlockUpdate(byte[] pIn, int pInOff, int pLen) {
			ProcessData(pIn, pInOff, pLen);
		}

		public virtual int DoFinal(byte[] pOut, int pOutOffset) {
			/* finalise the digest */
			return OutputFinal(pOut, pOutOffset, GetDigestSize());
		}

		public virtual int OutputFinal(byte[] pOut, int pOutOffset, int pOutLen) {
			/* Build the required output */
			int length = Output(pOut, pOutOffset, pOutLen);
			/* reset the underlying digest and return the length */
			Reset();
			return length;
		}

		public virtual int Output(byte[] pOut, int pOutOffset, int pOutLen) {
			/* If we are not currently squeezing, switch to squeezing */
			if (!squeezing) {
				SwitchToSqueezing();
			}
			/* Reject if length is invalid */
			if (pOutLen < 0) {
				throw new System.ArgumentException("Invalid output length");
			}
			/* Squeeze out the data and return the length */
			theTree.Squeeze(pOut, pOutOffset, pOutLen);
			return pOutLen;
		}

		/// <summary>Process data.</summary>
		/// <param name="pIn">the input buffer</param>
		/// <param name="pInOffSet">the starting offset in the input buffer</param>
		/// <param name="pLen">the length of data to process</param>
		internal void ProcessData(byte[] pIn, int pInOffSet, int pLen) {
			/* Check validity */
			if (squeezing) {
				throw new System.InvalidOperationException("attempt to absorb while squeezing");
			}
			/* Determine current sponge */
			Kangaroo.KangarooSponge mySponge = theCurrNode == 0 ? theTree : theLeaf;
			/* Determine space in current block */
			int mySpace = BLKSIZE - theProcessed;
			/* If all data can be processed by the current sponge*/
			if (mySpace >= pLen) {
				/* Absorb and return */
				mySponge.Absorb(pIn, pInOffSet, pLen);
				theProcessed += pLen;
				return;
			}
			/* Absorb as much as possible into current sponge */
			if (mySpace > 0) {
				mySponge.Absorb(pIn, pInOffSet, mySpace);
				theProcessed += mySpace;
			}
			/* Loop while we have data remaining */
			int myProcessed = mySpace;
			while (myProcessed < pLen) {
				/* Switch Leaf if the current sponge is full */
				if (theProcessed == BLKSIZE) {
					SwitchLeaf(true);
				}
				/* Process next block */
				int myDataLen = JavaMath.Min(pLen - myProcessed, BLKSIZE);
				theLeaf.Absorb(pIn, pInOffSet + myProcessed, myDataLen);
				theProcessed += myDataLen;
				myProcessed += myDataLen;
			}
		}

		public virtual void Reset() {
			theTree.InitSponge();
			theLeaf.InitSponge();
			theCurrNode = 0;
			theProcessed = 0;
			squeezing = false;
		}

		/// <summary>Complete Leaf.</summary>
		/// <param name="pMoreToCome">is there more data to come? true/false</param>
		internal void SwitchLeaf(bool pMoreToCome) {
			/* If we are the first node */
			if (theCurrNode == 0) {
				/* Absorb the padding */
				theTree.Absorb(FIRST, 0, FIRST.Length);
				/* else intermediate node */
			}
			else {
				/* Absorb intermediate node marker */
				theLeaf.Absorb(INTERMEDIATE, 0, INTERMEDIATE.Length);
				/* Complete the node */
				byte[] myHash = new byte[theChainLen];
				theLeaf.Squeeze(myHash, 0, theChainLen);
				theTree.Absorb(myHash, 0, theChainLen);
				/* Re-init the leaf */
				theLeaf.InitSponge();
			}
			/* Switch to next node */
			if (pMoreToCome) {
				theCurrNode++;
			}
			theProcessed = 0;
		}

		/// <summary>Switch to squeezing.</summary>
		internal void SwitchToSqueezing() {
			/* Absorb the personalisation */
			ProcessData(thePersonal, 0, thePersonal.Length);
			/* Complete the absorption */
			if (theCurrNode == 0) {
				SwitchSingle();
			}
			else {
				SwitchFinal();
			}
			/* Record that we are now squeezing. Without this doOutput() re-runs this method on
			 * every call and the second one fails absorbing into an already-squeezing sponge, so
			 * neither repeated doOutput() nor doFinal() after doOutput() was possible. */
			squeezing = true;
		}

		/// <summary>Switch single node to squeezing.</summary>
		internal void SwitchSingle() {
			/* Absorb single node marker */
			theTree.Absorb(SINGLE, 0, 1);
			/* Switch to squeezing */
			theTree.PadAndSwitchToSqueezingPhase();
		}

		/// <summary>Switch multiple node to squeezing.</summary>
		internal void SwitchFinal() {
			/* Complete the current leaf */
			SwitchLeaf(false);
			/* Absorb length */
			byte[] myLength = LengthEncode(theCurrNode);
			theTree.Absorb(myLength, 0, myLength.Length);
			/* Absorb final node marker */
			theTree.Absorb(FINAL, 0, FINAL.Length);
			/* Switch to squeezing */
			theTree.PadAndSwitchToSqueezingPhase();
		}

		/// <summary>right Encode a length.</summary>
		/// <param name="strLen">the length to encode</param>
		/// <returns>the encoded length</returns>
		internal static byte[] LengthEncode(long strLen) {
			/* Calculate # of bytes required to hold length */
			byte n = 0;
			long v = strLen;
			if (v != 0) {
				n = 1;
				while ((v >>= Bytes.Size) != 0) {
					n++;
				}
			}
			/* Allocate byte array and store length */
			byte[] b = new byte[(sbyte)n + 1];
			b[(sbyte)n] = n;
			/* Encode the length */
			for (int i = 0; i < (sbyte)n; i++) {
				b[i] = (byte)(strLen >> (Bytes.Size * ((sbyte)n - i - 1)));
			}
			/* Return the encoded length */
			return b;
		}

		public abstract string AlgorithmName { get; }
	}

	/// <summary>The Kangaroo Sponge.</summary>
	internal partial class KangarooSponge {
		/// <summary>The round constants.</summary>
		internal static readonly long[] KeccakRoundConstants = new long[] { 0x0000000000000001L, 0x0000000000008082L, unchecked((long)0x800000000000808aUL), unchecked((long)0x8000000080008000UL), 0x000000000000808bL, 0x0000000080000001L, unchecked((long)0x8000000080008081UL), unchecked((long)0x8000000000008009UL), 0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL, 0x000000008000808bL, unchecked((long)0x800000000000008bUL), unchecked((long)0x8000000000008089UL), unchecked((long)0x8000000000008003UL), unchecked((long)0x8000000000008002UL), unchecked((long)0x8000000000000080UL), 0x000000000000800aL, unchecked((long)0x800000008000000aUL), unchecked((long)0x8000000080008081UL), unchecked((long)0x8000000000008080UL), 0x0000000080000001L, unchecked((long)0x8000000080008008UL) };

		/// <summary>The number of rounds.</summary>
		internal readonly int theRounds;

		/// <summary>The rateBytes.</summary>
		internal readonly int theRateBytes;

		/// <summary>The state.</summary>
		internal readonly long[] theState = new long[25];

		/// <summary>The queue.</summary>
		internal readonly byte[] theQueue;

		/// <summary>The numnber of bytes in the queue.</summary>
		internal int bytesInQueue;

		/// <summary>Are we squeezing?</summary>
		internal bool squeezing;

		/// <summary>Constructor.</summary>
		/// <param name="pStrength">the strength</param>
		/// <param name="pRounds">the rounds.</param>
		internal KangarooSponge(int pStrength, int pRounds) {
			theRateBytes = (1600 - (pStrength << 1)) >> 3;
			theRounds = pRounds;
			theQueue = new byte[theRateBytes];
			InitSponge();
		}

		/// <summary>Initialise the sponge.</summary>
		internal void InitSponge() {
			Arrays.Fill((ulong[])(object)(theState), unchecked((ulong)(0L)));
			Arrays.Fill(theQueue, unchecked((byte)(0)));
			bytesInQueue = 0;
			squeezing = false;
		}

		/// <summary>Absorb data into sponge.</summary>
		/// <param name="data">the data buffer</param>
		/// <param name="off">the starting offset in the buffer.</param>
		/// <param name="len">the length of data to absorb</param>
		internal void Absorb(byte[] data, int off, int len) {
			/* Sanity checks */
			if (squeezing) {
				throw new System.InvalidOperationException("attempt to absorb while squeezing");
			}
			int count = 0;
			while (count < len) {
				if (bytesInQueue == theRateBytes) {
					KangarooAbsorb(theQueue, 0);
					bytesInQueue = 0;
				}
				if (bytesInQueue == 0 && count <= (len - theRateBytes)) {
					do {
						KangarooAbsorb(data, off + count);
						count += theRateBytes;
					} while (count <= (len - theRateBytes));
				}
				else {
					int partialBlock = JavaMath.Min(theRateBytes - bytesInQueue, len - count);
					JavaSystem.Arraycopy(data, off + count, theQueue, bytesInQueue, partialBlock);
					bytesInQueue += partialBlock;
					count += partialBlock;
				}
			}
		}

		/// <summary>Handle padding.</summary>
		internal void PadAndSwitchToSqueezingPhase() {
			/* Fill any remaining space in queue with zeroes */
			for (int i = bytesInQueue; i < theRateBytes; i++) {
				theQueue[i] = 0;
			}
			theQueue[theRateBytes - 1] = unchecked((byte)(theQueue[theRateBytes - 1] ^ (0x80)));
			KangarooAbsorb(theQueue, 0);
			KangarooExtract();
			bytesInQueue = theRateBytes;
			squeezing = true;
		}

		/// <summary>Squeeze data out.</summary>
		/// <param name="output">the output buffer</param>
		/// <param name="offset">the offset in the output buffer</param>
		/// <param name="outputLength">the output length</param>
		internal void Squeeze(byte[] output, int offset, int outputLength) {
			if (!squeezing) {
				PadAndSwitchToSqueezingPhase();
			}
			int i = 0;
			while (i < outputLength) {
				if (bytesInQueue == 0) {
					KangarooPermutation();
					KangarooExtract();
					bytesInQueue = theRateBytes;
				}
				int partialBlock = JavaMath.Min(bytesInQueue, outputLength - i);
				JavaSystem.Arraycopy(theQueue, theRateBytes - bytesInQueue, output, offset + i, partialBlock);
				bytesInQueue -= partialBlock;
				i += partialBlock;
			}
		}

		/// <summary>Absorb a block of data.</summary>
		/// <param name="data">the data to absorb</param>
		/// <param name="off">the starting offset in the data</param>
		internal void KangarooAbsorb(byte[] data, int off) {
			int count = theRateBytes >> 3;
			int offSet = off;
			for (int i = 0; i < count; ++i) {
				theState[i] ^= Pack.LittleEndianToLong(data, offSet);
				offSet += 8;
			}
			KangarooPermutation();
		}

		/// <summary>Extract a block of data to the queue.</summary>
		internal void KangarooExtract() {
			Pack.LongToLittleEndian(theState, 0, theRateBytes >> 3, theQueue, 0);
		}

		/// <summary>Permutation (KP).</summary>
		internal void KangarooPermutation() {
			long[] A = theState;
			long a00 = A[0];
			long a01 = A[1];
			long a02 = A[2];
			long a03 = A[3];
			long a04 = A[4];
			long a05 = A[5];
			long a06 = A[6];
			long a07 = A[7];
			long a08 = A[8];
			long a09 = A[9];
			long a10 = A[10];
			long a11 = A[11];
			long a12 = A[12];
			long a13 = A[13];
			long a14 = A[14];
			long a15 = A[15];
			long a16 = A[16];
			long a17 = A[17];
			long a18 = A[18];
			long a19 = A[19];
			long a20 = A[20];
			long a21 = A[21];
			long a22 = A[22];
			long a23 = A[23];
			long a24 = A[24];
			int myBase = KeccakRoundConstants.Length - theRounds;
			for (int i = 0; i < theRounds; i++) {
				// theta
				long c0 = a00 ^ a05 ^ a10 ^ a15 ^ a20;
				long c1 = a01 ^ a06 ^ a11 ^ a16 ^ a21;
				long c2 = a02 ^ a07 ^ a12 ^ a17 ^ a22;
				long c3 = a03 ^ a08 ^ a13 ^ a18 ^ a23;
				long c4 = a04 ^ a09 ^ a14 ^ a19 ^ a24;
				long d1 = (c1 << 1 | c1 >>> -1) ^ c4;
				long d2 = (c2 << 1 | c2 >>> -1) ^ c0;
				long d3 = (c3 << 1 | c3 >>> -1) ^ c1;
				long d4 = (c4 << 1 | c4 >>> -1) ^ c2;
				long d0 = (c0 << 1 | c0 >>> -1) ^ c3;
				a00 ^= d1;
				a05 ^= d1;
				a10 ^= d1;
				a15 ^= d1;
				a20 ^= d1;
				a01 ^= d2;
				a06 ^= d2;
				a11 ^= d2;
				a16 ^= d2;
				a21 ^= d2;
				a02 ^= d3;
				a07 ^= d3;
				a12 ^= d3;
				a17 ^= d3;
				a22 ^= d3;
				a03 ^= d4;
				a08 ^= d4;
				a13 ^= d4;
				a18 ^= d4;
				a23 ^= d4;
				a04 ^= d0;
				a09 ^= d0;
				a14 ^= d0;
				a19 ^= d0;
				a24 ^= d0;
				// rho/pi
				c1 = a01 << 1 | a01 >>> 63;
				a01 = a06 << 44 | a06 >>> 20;
				a06 = a09 << 20 | a09 >>> 44;
				a09 = a22 << 61 | a22 >>> 3;
				a22 = a14 << 39 | a14 >>> 25;
				a14 = a20 << 18 | a20 >>> 46;
				a20 = a02 << 62 | a02 >>> 2;
				a02 = a12 << 43 | a12 >>> 21;
				a12 = a13 << 25 | a13 >>> 39;
				a13 = a19 << 8 | a19 >>> 56;
				a19 = a23 << 56 | a23 >>> 8;
				a23 = a15 << 41 | a15 >>> 23;
				a15 = a04 << 27 | a04 >>> 37;
				a04 = a24 << 14 | a24 >>> 50;
				a24 = a21 << 2 | a21 >>> 62;
				a21 = a08 << 55 | a08 >>> 9;
				a08 = a16 << 45 | a16 >>> 19;
				a16 = a05 << 36 | a05 >>> 28;
				a05 = a03 << 28 | a03 >>> 36;
				a03 = a18 << 21 | a18 >>> 43;
				a18 = a17 << 15 | a17 >>> 49;
				a17 = a11 << 10 | a11 >>> 54;
				a11 = a07 << 6 | a07 >>> 58;
				a07 = a10 << 3 | a10 >>> 61;
				a10 = c1;
				// chi
				c0 = a00 ^ (~a01 & a02);
				c1 = a01 ^ (~a02 & a03);
				a02 ^= ~a03 & a04;
				a03 ^= ~a04 & a00;
				a04 ^= ~a00 & a01;
				a00 = c0;
				a01 = c1;
				c0 = a05 ^ (~a06 & a07);
				c1 = a06 ^ (~a07 & a08);
				a07 ^= ~a08 & a09;
				a08 ^= ~a09 & a05;
				a09 ^= ~a05 & a06;
				a05 = c0;
				a06 = c1;
				c0 = a10 ^ (~a11 & a12);
				c1 = a11 ^ (~a12 & a13);
				a12 ^= ~a13 & a14;
				a13 ^= ~a14 & a10;
				a14 ^= ~a10 & a11;
				a10 = c0;
				a11 = c1;
				c0 = a15 ^ (~a16 & a17);
				c1 = a16 ^ (~a17 & a18);
				a17 ^= ~a18 & a19;
				a18 ^= ~a19 & a15;
				a19 ^= ~a15 & a16;
				a15 = c0;
				a16 = c1;
				c0 = a20 ^ (~a21 & a22);
				c1 = a21 ^ (~a22 & a23);
				a22 ^= ~a23 & a24;
				a23 ^= ~a24 & a20;
				a24 ^= ~a20 & a21;
				a20 = c0;
				a21 = c1;
				// iota
				a00 ^= KeccakRoundConstants[myBase + i];
			}
			A[0] = a00;
			A[1] = a01;
			A[2] = a02;
			A[3] = a03;
			A[4] = a04;
			A[5] = a05;
			A[6] = a06;
			A[7] = a07;
			A[8] = a08;
			A[9] = a09;
			A[10] = a10;
			A[11] = a11;
			A[12] = a12;
			A[13] = a13;
			A[14] = a14;
			A[15] = a15;
			A[16] = a16;
			A[17] = a17;
			A[18] = a18;
			A[19] = a19;
			A[20] = a20;
			A[21] = a21;
			A[22] = a22;
			A[23] = a23;
			A[24] = a24;
		}
	}
}

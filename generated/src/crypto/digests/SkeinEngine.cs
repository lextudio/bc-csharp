namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using Integers = Org.BouncyCastle.Utilities.Integers;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SkeinMac = Org.BouncyCastle.Crypto.Macs.SkeinMac;
using SkeinParameters = Org.BouncyCastle.Crypto.Parameters.SkeinParameters;
using ThreefishEngine = Org.BouncyCastle.Crypto.Engines.ThreefishEngine;

/// <summary>
/// Implementation of the Skein family of parameterised hash functions in 256, 512 and 1024 bit block
/// sizes, based on the <see cref="ThreefishEngine">Threefish</see> tweakable block cipher.
/// </summary>
/// <seealso cref="SkeinParameters"/>
/// <remarks>
/// <para>
/// This is the 1.3 version of Skein defined in the Skein hash function submission to the NIST SHA-3
/// competition in October 2010.
/// </para><para>
/// Skein was designed by Niels Ferguson - Stefan Lucks - Bruce Schneier - Doug Whiting - Mihir
/// Bellare - Tadayoshi Kohno - Jon Callas - Jesse Walker.
/// </para><para>
/// This implementation is the basis for <see cref="SkeinDigest"/> and <see cref="SkeinMac"/>, implementing the
/// parameter based configuration system that allows Skein to be adapted to multiple applications.
/// Initialising the engine with <see cref="SkeinParameters"/> allows standard and arbitrary parameters to
/// be applied during the Skein hash function.
/// </para><para>
/// Implemented:
/// </para><list type="bullet">
/// <item><description>256, 512 and 1024 bit internal states.</description></item>
/// <item><description>Full 96 bit input length.</description></item>
/// <item><description>Parameters defined in the Skein specification, and arbitrary other pre and post message
/// parameters.</description></item>
/// <item><description>Arbitrary output size in 1 byte intervals.</description></item>
/// </list>
/// <para>
/// Not implemented:
/// </para><list type="bullet">
/// <item><description>Sub-byte length input (bit padding).</description></item>
/// <item><description>Tree hashing.</description></item>
/// </list>
/// </remarks>
public partial class SkeinEngine : IMemoable {
	/// <summary>256 bit block size - Skein 256</summary>
	public const int SKEIN_256 = ThreefishEngine.Blocksize256;

	/// <summary>512 bit block size - Skein 512</summary>
	public const int SKEIN_512 = ThreefishEngine.Blocksize512;

	/// <summary>1024 bit block size - Skein 1024</summary>
	public const int SKEIN_1024 = ThreefishEngine.Blocksize1024;

	// Minimal at present, but more complex when tree hashing is implemented
	internal partial class Configuration {
		internal byte[] bytes = new byte[32];

		internal Configuration(long outputSizeBits) {
			// 0..3 = ASCII SHA3
			bytes[0] = unchecked((byte)('S'));
			bytes[1] = unchecked((byte)('H'));
			bytes[2] = unchecked((byte)('A'));
			bytes[3] = unchecked((byte)('3'));
			// 4..5 = version number in LSB order
			bytes[4] = 1;
			bytes[5] = 0;
			// 8..15 = output length
			Pack.LongToLittleEndian(outputSizeBits, bytes, 8);
		}

		internal virtual byte[] Bytes {
			get {
				return bytes;
			}
		}
	}

	public partial class Parameter {
		internal int type;

		internal byte[] value;

		public Parameter(int type, byte[] value) {
			this.type = type;
			this.value = value;
		}

		public virtual int Type {
			get {
				return type;
			}
		}

		public virtual byte[] Value {
			get {
				return value;
			}
		}
	}

	/// <summary>The parameter type for the Skein key.</summary>
	private const int PARAM_TYPE_KEY = 0;

	/// <summary>The parameter type for the Skein configuration block.</summary>
	private const int PARAM_TYPE_CONFIG = 4;

	/// <summary>The parameter type for the message.</summary>
	private const int PARAM_TYPE_MESSAGE = 48;

	/// <summary>The parameter type for the output transformation.</summary>
	private const int PARAM_TYPE_OUTPUT = 63;

	/// <summary>
	/// Precalculated UBI(CFG) states for common state/output combinations without key or other
	/// pre-message params.
	/// </summary>
	private static readonly Hashtable<object, object> INITIAL_STATES;

	private static void InitialState(int blockSize, int outputSize, long[] state) {
		INITIAL_STATES.Put(VariantIdentifier(blockSize / 8, outputSize / 8), state);
	}

	private static int? VariantIdentifier(int blockSizeBytes, int outputSizeBytes) {
		return Integers.ValueOf((outputSizeBytes << 16) | blockSizeBytes);
	}

	internal partial class UbiTweak {
		/// <summary>Point at which position might overflow long, so switch to add with carry logic</summary>
		internal const long LOW_RANGE = Long.MAX_VALUE - Integer.MAX_VALUE;

		/// <summary>Bit 127 = final</summary>
		internal const long T1_FINAL = 1L << 63;

		/// <summary>Bit 126 = first</summary>
		internal const long T1_FIRST = 1L << 62;

		/// <summary>UBI uses a 128 bit tweak</summary>
		internal long[] tweak = new long[2];

		/// <summary>Whether 64 bit position exceeded</summary>
		internal bool extendedPosition;

		internal UbiTweak() {
			Reset();
		}

		internal virtual void Reset(SkeinEngine.UbiTweak tweak) {
			this.tweak = ((long[])(object)Arrays.Clone((ulong[])(object)(tweak.tweak), (ulong[])(object)(this.tweak)));
			this.extendedPosition = tweak.extendedPosition;
		}

		internal virtual void Reset() {
			tweak[0] = 0;
			tweak[1] = 0;
			extendedPosition = false;
			SetFirst(true);
		}

		internal virtual void SetType(int type) {
			// Bits 120..125 = type
			tweak[1] = (tweak[1] & unchecked((long)0xFFFFFFC000000000UL)) | ((type & 0x3FL) << 56);
		}

		internal virtual uint Type {
			get {
				return unchecked((uint)((int)((tweak[1] >>> 56) & 0x3FL)));
			}
		}

		internal virtual void SetFirst(bool first) {
			if (first) {
				tweak[1] |= T1_FIRST;
			}
			else {
				tweak[1] &= ~T1_FIRST;
			}
		}

		internal virtual bool First {
			get {
				return ((tweak[1] & T1_FIRST) != 0);
			}
		}

		internal virtual void SetFinal(bool last) {
			if (last) {
				tweak[1] |= T1_FINAL;
			}
			else {
				tweak[1] &= ~T1_FINAL;
			}
		}

		internal virtual bool Final {
			get {
				return ((tweak[1] & T1_FINAL) != 0);
			}
		}

		/// <summary>Advances the position in the tweak by the specified value.</summary>
		internal virtual void AdvancePosition(int advance) {
			// Bits 0..95 = position
			if (extendedPosition) {
				long[] parts = new long[3];
				parts[0] = tweak[0] & 0xFFFFFFFFL;
				parts[1] = (tweak[0] >>> 32) & 0xFFFFFFFFL;
				parts[2] = tweak[1] & 0xFFFFFFFFL;
				long carry = advance;
				for (int i = 0; i < parts.Length; i++) {
					carry += parts[i];
					parts[i] = carry;
					carry >>>= 32;
				}
				tweak[0] = ((parts[1] & 0xFFFFFFFFL) << 32) | (parts[0] & 0xFFFFFFFFL);
				tweak[1] = (tweak[1] & unchecked((long)0xFFFFFFFF00000000UL)) | (parts[2] & 0xFFFFFFFFL);
			}
			else {
				long position = tweak[0];
				position += advance;
				tweak[0] = position;
				if (position > LOW_RANGE) {
					extendedPosition = true;
				}
			}
		}

		internal virtual ulong[] GetWords() {
			return (ulong[])(object)(tweak);
		}

		public override string ToString() {
			return unchecked((int)(Type)) + " first: " + Strings.Of(First) + ", final: " + Strings.Of(Final);
		}
	}

	/// <summary>The Unique Block Iteration chaining mode.</summary>
	// TODO: This might be better as methods...
	internal partial class UBI {
		internal readonly SkeinEngine.UbiTweak tweak = new SkeinEngine.UbiTweak();

		/// <summary>Buffer for the current block of message data</summary>
		internal byte[] currentBlock;

		/// <summary>Offset into the current message block</summary>
		internal int currentOffset;

		/// <summary>Buffer for message words for feedback into encrypted block</summary>
		internal long[] message;

		internal UBI(SkeinEngine outer_, int blockSize) {
			this.outer_ = outer_;
			currentBlock = new byte[blockSize];
			message = new long[currentBlock.Length / 8];
		}

		internal virtual void Reset(SkeinEngine.UBI ubi) {
			currentBlock = Arrays.Clone(ubi.currentBlock, currentBlock);
			currentOffset = ubi.currentOffset;
			message = ((long[])(object)Arrays.Clone((ulong[])(object)(ubi.message), (ulong[])(object)(this.message)));
			tweak.Reset(ubi.tweak);
		}

		internal virtual void Reset(int type) {
			tweak.Reset();
			tweak.SetType(type);
			currentOffset = 0;
		}

		internal virtual void Update(byte[] value, int offset, int len, ulong[] output) {
			long[] output_ = ((long[])(object)output);
			/*
			 * Buffer complete blocks for the underlying Threefish cipher, only flushing when there
			 * are subsequent bytes (last block must be processed in doFinal() with final=true set).
			 */
			int copied = 0;
			while (len > copied) {
				if (currentOffset == currentBlock.Length) {
					ProcessBlock((ulong[])(object)(output_));
					tweak.SetFirst(false);
					currentOffset = 0;
				}
				int toCopy = JavaMath.Min((len - copied), currentBlock.Length - currentOffset);
				JavaSystem.Arraycopy(value, offset + copied, currentBlock, currentOffset, toCopy);
				copied += toCopy;
				currentOffset += toCopy;
				tweak.AdvancePosition(toCopy);
			}
		}

		internal void ProcessBlock(ulong[] output) {
			long[] output_ = ((long[])(object)output);
			outer_.threefish.Init(true, outer_.chain, ((long[])(object)tweak.GetWords()));
			Pack.LittleEndianToLong(currentBlock, 0, message);
			outer_.threefish.ProcessBlock(message, output_);
			for (int i = 0; i < output_.Length; i++) {
				output_[i] ^= message[i];
			}
		}

		internal virtual void DoFinal(ulong[] output) {
			long[] output_ = ((long[])(object)output);
			// Pad remainder of current block with zeroes
			for (int i = currentOffset; i < currentBlock.Length; i++) {
				currentBlock[i] = 0;
			}
			tweak.SetFinal(true);
			ProcessBlock((ulong[])(object)(output_));
		}

		internal readonly SkeinEngine outer_;
	}

	/// <summary>Underlying Threefish tweakable block cipher</summary>
	internal readonly ThreefishEngine threefish;

	/// <summary>Size of the digest output, in bytes</summary>
	private readonly int outputSizeBytes;

	/// <summary>The current chaining/state value</summary>
	internal long[] chain;

	/// <summary>The initial state value</summary>
	private long[] initialState;

	/// <summary>The (optional) key parameter</summary>
	private byte[] key;

	/// <summary>Parameters to apply prior to the message</summary>
	private SkeinEngine.Parameter[] preMessageParameters;

	/// <summary>Parameters to apply after the message, but prior to output</summary>
	private SkeinEngine.Parameter[] postMessageParameters;

	/// <summary>The current UBI operation</summary>
	private readonly SkeinEngine.UBI ubi;

	/// <summary>Buffer for single byte update method</summary>
	private readonly byte[] singleByte = new byte[1];

	/// <summary>Constructs a Skein engine.</summary>
	/// <param name="blockSizeBits">
	/// the internal state size in bits - one of <see cref="SkeinEngine.SKEIN_256"/>, <see cref="SkeinEngine.SKEIN_512"/> or
	///                       <see cref="SkeinEngine.SKEIN_1024"/>.
	/// </param>
	/// <param name="outputSizeBits">
	/// the output/digest size to produce in bits, which must be an integral number of
	///                       bytes.
	/// </param>
	public SkeinEngine(int blockSizeBits, int outputSizeBits) {
		if (outputSizeBits % 8 != 0) {
			throw new System.ArgumentException("Output size must be a multiple of 8 bits. :" + outputSizeBits);
		}
		// TODO: Prevent digest sizes > block size?
		this.outputSizeBytes = outputSizeBits / 8;
		this.threefish = new ThreefishEngine(blockSizeBits);
		this.ubi = new SkeinEngine.UBI(this, threefish.GetBlockSize());
	}

	/// <summary>Creates a SkeinEngine as an exact copy of an existing instance.</summary>
	public SkeinEngine(SkeinEngine engine) : this(engine.BlockSize * 8, engine.OutputSize * 8) {
		CopyIn(engine);
	}

	private void CopyIn(SkeinEngine engine) {
		this.ubi.Reset(engine.ubi);
		this.chain = ((long[])(object)Arrays.Clone((ulong[])(object)(engine.chain), (ulong[])(object)(this.chain)));
		this.initialState = ((long[])(object)Arrays.Clone((ulong[])(object)(engine.initialState), (ulong[])(object)(this.initialState)));
		this.key = Arrays.Clone(engine.key, this.key);
		this.preMessageParameters = Clone(engine.preMessageParameters, this.preMessageParameters);
		this.postMessageParameters = Clone(engine.postMessageParameters, this.postMessageParameters);
	}

	private static SkeinEngine.Parameter[] Clone(SkeinEngine.Parameter[] data, SkeinEngine.Parameter[] existing) {
		if (data == null) {
			return null;
		}
		if ((existing == null) || (existing.Length != data.Length)) {
			existing = new SkeinEngine.Parameter[data.Length];
		}
		JavaSystem.Arraycopy(data, 0, existing, 0, existing.Length);
		return existing;
	}

	public virtual IMemoable Copy() {
		return new SkeinEngine(this);
	}

	public virtual void Reset(IMemoable other) {
		SkeinEngine s = (SkeinEngine)other;
		if ((BlockSize != s.BlockSize) || (outputSizeBytes != s.outputSizeBytes)) {
			throw new System.ArgumentException("Incompatible parameters in provided SkeinEngine.");
		}
		CopyIn(s);
	}

	public virtual int OutputSize {
		get {
			return outputSizeBytes;
		}
	}

	public virtual int BlockSize {
		get {
			return threefish.GetBlockSize();
		}
	}

	/// <summary>
	/// Initialises the Skein engine with the provided parameters. See <see cref="SkeinParameters"/> for
	/// details on the parameterisation of the Skein hash function.
	/// </summary>
	/// <param name="params">the parameters to apply to this engine, or <c>null</c> to use no parameters.</param>
	public virtual void Init(SkeinParameters @params) {
		this.chain = null;
		this.key = null;
		this.preMessageParameters = null;
		this.postMessageParameters = null;
		if (@params != null) {
			byte[] key = @params.GetKey();
			if (key.Length < 16) {
				throw new System.ArgumentException("Skein key must be at least 128 bits.");
			}
			InitParams(Org.BouncyCastle.Sharpen.NetCollections.From(@params.GetParameters(), (Hashtable<object, object>)null));
		}
		CreateInitialState();
		// Initialise message block
		UbiInit(PARAM_TYPE_MESSAGE);
	}

	private void InitParams(Hashtable<object, object> parameters) {
		Enumeration<object> keys = parameters.Keys();
		Vector<object> pre = new Vector<object>();
		Vector<object> post = new Vector<object>();
		while (keys.HasMoreElements()) {
			int? type = (int?)keys.NextElement();
			byte[] value = (byte[])parameters.Get(type);
			if (type.IntValue() == PARAM_TYPE_KEY) {
				this.key = value;
			}
			else if (type.IntValue() < PARAM_TYPE_MESSAGE) {
				pre.AddElement(new SkeinEngine.Parameter(type.IntValue(), value));
			}
			else {
				post.AddElement(new SkeinEngine.Parameter(type.IntValue(), value));
			}
		}
		preMessageParameters = new SkeinEngine.Parameter[pre.Size()];
		pre.CopyInto(preMessageParameters);
		Sort(preMessageParameters);
		postMessageParameters = new SkeinEngine.Parameter[post.Size()];
		post.CopyInto(postMessageParameters);
		Sort(postMessageParameters);
	}

	private static void Sort(SkeinEngine.Parameter[] @params) {
		if (@params == null) {
			return;
		}
		// Insertion sort, for Java 1.1 compatibility
		for (int i = 1; i < @params.Length; i++) {
			SkeinEngine.Parameter param = @params[i];
			int hole = i;
			while (hole > 0 && param.Type < @params[hole - 1].Type) {
				@params[hole] = @params[hole - 1];
				hole = hole - 1;
			}
			@params[hole] = param;
		}
	}

	/// <summary>Calculate the initial (pre message block) chaining state.</summary>
	private void CreateInitialState() {
		long[] precalc = (long[])INITIAL_STATES.Get(VariantIdentifier(BlockSize, OutputSize));
		if ((key == null) && (precalc != null)) {
			// Precalculated UBI(CFG)
			chain = Arrays.Clone(precalc);
		}
		else {
			// Blank initial state
			chain = new long[BlockSize / 8];
			// Process key block
			if (key != null) {
				UbiComplete(SkeinParameters.ParamTypeKey, key);
			}
			// Process configuration block
			UbiComplete(PARAM_TYPE_CONFIG, (new SkeinEngine.Configuration(outputSizeBytes * 8L)).Bytes);
		}
		// Process additional pre-message parameters
		if (preMessageParameters != null) {
			for (int i = 0; i < preMessageParameters.Length; i++) {
				SkeinEngine.Parameter param = preMessageParameters[i];
				UbiComplete(param.Type, param.Value);
			}
		}
		initialState = Arrays.Clone(chain);
	}

	/// <summary>
	/// Reset the engine to the initial state (with the key and any pre-message parameters , ready to
	/// accept message input.
	/// </summary>
	public virtual void Reset() {
		JavaSystem.Arraycopy(initialState, 0, chain, 0, chain.Length);
		UbiInit(PARAM_TYPE_MESSAGE);
	}

	private void UbiComplete(int type, byte[] value) {
		UbiInit(type);
		this.ubi.Update(value, 0, value.Length, (ulong[])(object)(chain));
		UbiFinal();
	}

	private void UbiInit(int type) {
		this.ubi.Reset(type);
	}

	private void UbiFinal() {
		ubi.DoFinal((ulong[])(object)(chain));
	}

	private void CheckInitialised() {
		if (this.ubi == null) {
			throw new System.ArgumentException("Skein engine is not initialised.");
		}
	}

	public virtual void Update(byte @in) {
		singleByte[0] = @in;
		BlockUpdate(singleByte, 0, 1);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		CheckInitialised();
		ubi.Update(@in, inOff, len, (ulong[])(object)(chain));
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		CheckInitialised();
		if (@out.Length < (outOff + outputSizeBytes)) {
			throw new OutputLengthException("Output buffer is too short to hold output");
		}
		// Finalise message block
		UbiFinal();
		// Process additional post-message parameters
		if (postMessageParameters != null) {
			for (int i = 0; i < postMessageParameters.Length; i++) {
				SkeinEngine.Parameter param = postMessageParameters[i];
				UbiComplete(param.Type, param.Value);
			}
		}
		// Perform the output transform
		int blockSize = BlockSize;
		int blocksRequired = ((outputSizeBytes + blockSize - 1) / blockSize);
		for (int i = 0; i < blocksRequired; i++) {
			int toWrite = JavaMath.Min(blockSize, outputSizeBytes - (i * blockSize));
			Output(i, @out, outOff + (i * blockSize), toWrite);
		}
		Reset();
		return outputSizeBytes;
	}

	private void Output(long outputSequence, byte[] @out, int outOff, int outputBytes) {
		byte[] currentBytes = new byte[8];
		Pack.LongToLittleEndian(outputSequence, currentBytes, 0);
		// Output is a sequence of UBI invocations all of which use and preserve the pre-output
		// state
		long[] outputWords = new long[chain.Length];
		UbiInit(PARAM_TYPE_OUTPUT);
		this.ubi.Update(currentBytes, 0, currentBytes.Length, (ulong[])(object)(outputWords));
		ubi.DoFinal((ulong[])(object)(outputWords));
		int wordsRequired = ((outputBytes + 8 - 1) / 8);
		for (int i = 0; i < wordsRequired; i++) {
			int toWrite = JavaMath.Min(8, outputBytes - (i * 8));
			if (toWrite == 8) {
				Pack.LongToLittleEndian(outputWords[i], @out, outOff + (i * 8));
			}
			else {
				Pack.LongToLittleEndian(outputWords[i], currentBytes, 0);
				JavaSystem.Arraycopy(currentBytes, 0, @out, outOff + (i * 8), toWrite);
			}
		}
	}

	static SkeinEngine() {
		INITIAL_STATES = new Hashtable<object, object>();
		{
			// From Appendix C of the Skein 1.3 NIST submission
			InitialState(SKEIN_256, 128, new long[] { unchecked((long)0xe1111906964d7260UL), unchecked((long)0x883daaa77c8d811cUL), 0x10080df491960f7aL, unchecked((long)0xccf7dde5b45bc1c2UL) });
			InitialState(SKEIN_256, 160, new long[] { 0x1420231472825e98L, 0x2ac4e9a25a77e590L, unchecked((long)0xd47a58568838d63eUL), 0x2dd2e4968586ab7dL });
			InitialState(SKEIN_256, 224, new long[] { unchecked((long)0xc6098a8c9ae5ea0bUL), unchecked((long)0x876d568608c5191cUL), unchecked((long)0x99cb88d7d7f53884UL), 0x384bddb1aeddb5deL });
			InitialState(SKEIN_256, 256, new long[] { unchecked((long)0xfc9da860d048b449UL), 0x2fca66479fa7d833L, unchecked((long)0xb33bc3896656840fUL), 0x6a54e920fde8da69L });
			InitialState(SKEIN_512, 128, new long[] { unchecked((long)0xa8bc7bf36fbf9f52UL), 0x1e9872cebd1af0aaL, 0x309b1790b32190d3L, unchecked((long)0xbcfbb8543f94805cUL), 0x0da61bcd6e31b11bL, 0x1a18ebead46a32e3L, unchecked((long)0xa2cc5b18ce84aa82UL), 0x6982ab289d46982dL });
			InitialState(SKEIN_512, 160, new long[] { 0x28b81a2ae013bd91L, unchecked((long)0xc2f11668b5bdf78fUL), 0x1760d8f3f6a56f12L, 0x4fb747588239904fL, 0x21ede07f7eaf5056L, unchecked((long)0xd908922e63ed70b8UL), unchecked((long)0xb8ec76ffeccb52faUL), 0x01a47bb8a3f27a6eL });
			InitialState(SKEIN_512, 224, new long[] { unchecked((long)0xccd0616248677224UL), unchecked((long)0xcba65cf3a92339efUL), unchecked((long)0x8ccd69d652ff4b64UL), 0x398aed7b3ab890b4L, 0x0f59d1b1457d2bd0L, 0x6776fe6575d4eb3dL, unchecked((long)0x99fbc70e997413e9UL), unchecked((long)0x9e2cfccfe1c41ef7UL) });
			InitialState(SKEIN_512, 384, new long[] { unchecked((long)0xa3f6c6bf3a75ef5fUL), unchecked((long)0xb0fef9ccfd84faa4UL), unchecked((long)0x9d77dd663d770cfeUL), unchecked((long)0xd798cbf3b468fddaUL), 0x1bc4a6668a0e4465L, 0x7ed7d434e5807407L, 0x548fc1acd4ec44d6L, 0x266e17546aa18ff8L });
			InitialState(SKEIN_512, 512, new long[] { 0x4903adff749c51ceL, 0x0d95de399746df03L, unchecked((long)0x8fd1934127c79bceUL), unchecked((long)0x9a255629ff352cb1UL), 0x5db62599df6ca7b0L, unchecked((long)0xeabe394ca9d5c3f4UL), unchecked((long)0x991112c71a75b523UL), unchecked((long)0xae18a40b660fcc33UL) });
		}
	}
}

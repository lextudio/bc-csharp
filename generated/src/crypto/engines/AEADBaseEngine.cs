namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using AeadParameters = Org.BouncyCastle.Crypto.Parameters.AeadParameters;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsconAead128 = Org.BouncyCastle.Crypto.Modes.AsconAead128;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IAeadCipher = Org.BouncyCastle.Crypto.Modes.IAeadCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>
/// Common base for the NIST Lightweight-Cryptography AEAD engines (AsconAEAD128, Sparkle, Xoodyak,
/// Romulus, GIFT-COFB, PhotonBeetle, Elephant, ISAP, Grain-128AEAD).
/// </summary>
/// <remarks>
/// <para>
/// The AEAD usage rules below, from
/// <see href="https://www.rfc-editor.org/rfc/rfc9771.html">RFC 9771 (Properties of AEAD Algorithms)</see>
/// and
/// <see href="https://datatracker.ietf.org/doc/draft-irtf-cfrg-aead-limits/">draft-irtf-cfrg-aead-limits
/// (Usage Limits on AEAD Algorithms)</see>, are not all enforced by this base; the gaps below are
/// intentionally left to the caller (or to a future enhancement) and are flagged with TODO:
/// </para>
/// <list type="bullet">
/// <item><description>Nonce uniqueness (RFC 9771 sec. 3, MUST): a nonce MUST never repeat under a given key.
///     None of these modes is nonce-misuse resistant (none is an SIV mode), so reuse breaks both
///     confidentiality and integrity. This base neither tracks nor can detect a repeated nonce.
///     TODO: nonce uniqueness is the calling application's responsibility; not enforced here.</description></item>
/// <item><description>Per-key usage limits (aead-limits sec. 5/6): both the confidentiality limit (q —
///     bytes/messages protected) and the integrity limit (v — failed decryptions / forgery
///     attempts, which scales down with the authentication-tag length) are bounded per key, and
///     a key SHOULD be retired (rekeyed) before either limit is reached. Only <see cref="AsconAead128"/>
///     enforces these (mandated by NIST SP 800-232, via <see cref="AeadBaseEngine.DataLimitCounter"/> and
///     <see cref="AeadBaseEngine.DecryptionFailureCounter"/>). TODO: the other subclasses do not bound per-key usage or
///     count forgery attempts; their specifications do not mandate it, so today an application that
///     needs these limits must track them externally.</description></item>
/// <item><description>Release of unverified plaintext (RUP, RFC 9771 sec. 4.3.10): streaming decryption returns
///     plaintext from <see cref="AeadBaseEngine.ProcessBytes"/> before <see cref="AeadBaseEngine.DoFinal"/> verifies the tag. These
///     modes do not provide RUP integrity, so a caller MUST treat decrypted output as unverified until
///     <c>doFinal</c> returns without throwing. TODO: not documented on the individual engines.</description></item>
/// <item><description>Optional properties not provided (RFC 9771 sec. 4.3): these modes are not key- or
///     context-committing (sec. 4.3.2 / 4.3.3); apart from ISAP's leakage resistance they carry no
///     additional RFC 9771 property. An application requiring commitment or nonce-misuse resistance must
///     select a suitable construction itself. TODO: no committing-AEAD wrapper is offered.</description></item>
/// </list>
/// </remarks>
public abstract partial class AeadBaseEngine : IAeadCipher {
	protected internal partial class ProcessingBufferType {
		public const int BUFFERED = 0;

		// Store a (aad) block size of input and process after the input size exceeds the buffer size
		public const int IMMEDIATE = 1;

		//process the input immediately when the input size is equal or greater than the block size
		public static readonly AeadBaseEngine.ProcessingBufferType Buffered = new AeadBaseEngine.ProcessingBufferType(BUFFERED);

		public static readonly AeadBaseEngine.ProcessingBufferType Immediate = new AeadBaseEngine.ProcessingBufferType(IMMEDIATE);

		internal readonly int ord;

		internal ProcessingBufferType(int ord) {
			this.ord = ord;
		}
	}

	protected internal partial class AadOperatorType {
		public const int DEFAULT = 0;

		public const int COUNTER = 1;

		//add a counter to count the size of AAD
		public const int STREAM = 2;

		//process AAD data during the process data, used for elephant
		public const int DATA_LIMIT = 3;

		// count AAD data to the counter, used for AsconAEAD128
		public static readonly AeadBaseEngine.AadOperatorType Default = new AeadBaseEngine.AadOperatorType(DEFAULT);

		public static readonly AeadBaseEngine.AadOperatorType Counter = new AeadBaseEngine.AadOperatorType(COUNTER);

		public static readonly AeadBaseEngine.AadOperatorType Stream = new AeadBaseEngine.AadOperatorType(STREAM);

		public static readonly AeadBaseEngine.AadOperatorType DataLimit = new AeadBaseEngine.AadOperatorType(DATA_LIMIT);

		internal readonly int ord;

		internal AadOperatorType(int ord) {
			this.ord = ord;
		}
	}

	protected internal partial class DataOperatorType {
		public const int DEFAULT = 0;

		public const int COUNTER = 1;

		public const int STREAM = 2;

		public const int STREAM_CIPHER = 3;

		public const int DATA_LIMIT = 4;

		// count AAD data to the counter, used for AsconAEAD128
		public static readonly AeadBaseEngine.DataOperatorType Default = new AeadBaseEngine.DataOperatorType(DEFAULT);

		public static readonly AeadBaseEngine.DataOperatorType Counter = new AeadBaseEngine.DataOperatorType(COUNTER);

		public static readonly AeadBaseEngine.DataOperatorType Stream = new AeadBaseEngine.DataOperatorType(STREAM);

		public static readonly AeadBaseEngine.DataOperatorType StreamCipher = new AeadBaseEngine.DataOperatorType(STREAM_CIPHER);

		public static readonly AeadBaseEngine.DataOperatorType DataLimit = new AeadBaseEngine.DataOperatorType(DATA_LIMIT);

		internal readonly int ord;

		internal DataOperatorType(int ord) {
			this.ord = ord;
		}
	}

	protected internal partial class State {
		public const int UNINITIALIZED = 0;

		public const int ENC_INIT = 1;

		public const int ENC_AAD = 2;

		// can process AAD
		public const int ENC_DATA = 3;

		// cannot process AAD
		public const int ENC_FINAL = 4;

		public const int DEC_INIT = 5;

		public const int DEC_AAD = 6;

		// can process AAD
		public const int DEC_DATA = 7;

		// cannot process AAD
		public const int DEC_FINAL = 8;

		public static readonly AeadBaseEngine.State Uninitialized = new AeadBaseEngine.State(UNINITIALIZED);

		public static readonly AeadBaseEngine.State EncInit = new AeadBaseEngine.State(ENC_INIT);

		public static readonly AeadBaseEngine.State EncAad = new AeadBaseEngine.State(ENC_AAD);

		public static readonly AeadBaseEngine.State EncData = new AeadBaseEngine.State(ENC_DATA);

		public static readonly AeadBaseEngine.State EncFinal = new AeadBaseEngine.State(ENC_FINAL);

		public static readonly AeadBaseEngine.State DecInit = new AeadBaseEngine.State(DEC_INIT);

		public static readonly AeadBaseEngine.State DecAad = new AeadBaseEngine.State(DEC_AAD);

		public static readonly AeadBaseEngine.State DecData = new AeadBaseEngine.State(DEC_DATA);

		public static readonly AeadBaseEngine.State DecFinal = new AeadBaseEngine.State(DEC_FINAL);

		internal readonly int ord;

		internal State(int ord) {
			this.ord = ord;
		}
	}

	protected bool forEncryption;

	protected string algorithmName;

	protected int KEY_SIZE;

	protected int IV_SIZE;

	protected int MAC_SIZE;

	protected int macSizeLowerBound = 0;

	protected byte[] initialAssociatedText;

	protected byte[] mac;

	protected byte[] m_buf;

	protected byte[] m_aad;

	protected int m_bufPos;

	protected int m_aadPos;

	protected int AADBufferSize;

	protected int BlockSize;

	protected AeadBaseEngine.State m_state = AeadBaseEngine.State.Uninitialized;

	protected int m_bufferSizeDecrypt;

	protected AeadBaseEngine.IAadProcessingBuffer processor;

	protected AeadBaseEngine.IAadOperator aadOperator;

	protected AeadBaseEngine.IDataOperator dataOperator;

	//Only AsconAEAD128 uses this counter;
	protected AeadBaseEngine.DecryptionFailureCounter decryptionFailureCounter = null;

	protected AeadBaseEngine.DataLimitCounter dataLimitCounter = null;

	public virtual string AlgorithmName {
		get {
			return algorithmName;
		}
	}

	public virtual int KeyBytesSize {
		get {
			return KEY_SIZE;
		}
	}

	public virtual int IVBytesSize {
		get {
			return IV_SIZE;
		}
	}

	public virtual byte[] Mac {
		get {
			return mac;
		}
	}

	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		this.forEncryption = forEncryption;
		KeyParameter key;
		byte[] npub;
		byte[] k;
		if (@params is AeadParameters) {
			AeadParameters aeadParameters = (AeadParameters)@params;
			key = aeadParameters.Key;
			npub = aeadParameters.Nonce;
			initialAssociatedText = aeadParameters.AssociatedText;
			int macSizeBits = aeadParameters.MacSize;
			if (macSizeLowerBound == 0) {
				if (macSizeBits != (MAC_SIZE << 3)) {
					throw new System.ArgumentException("Invalid value for MAC size: " + macSizeBits);
				}
			}
			else {
				//TODO: set macSizeUpperBound instead of 128 fix value if necessary
				if (macSizeBits > 128 || macSizeBits < (macSizeLowerBound << 3) || (macSizeBits & 7) != 0) {
					throw new System.ArgumentException("MAC size must be between " + (macSizeLowerBound << 3) + " and 128 bits for " + algorithmName);
				}
				MAC_SIZE = macSizeBits >>> 3;
			}
		}
		else if (@params is ParametersWithIV) {
			ParametersWithIV withIV = (ParametersWithIV)@params;
			key = (KeyParameter)withIV.Parameters;
			npub = withIV.IV;
			initialAssociatedText = null;
		}
		else {
			throw new System.ArgumentException(algorithmName + " Init parameters must include an IV");
		}
		if (key == null) {
			throw new System.ArgumentException(algorithmName + " Init parameters must include a key");
		}
		if (npub == null || npub.Length != IV_SIZE) {
			throw new System.ArgumentException(algorithmName + " requires exactly " + IV_SIZE + " bytes of IV");
		}
		k = key.Key;
		if (k.Length != KEY_SIZE) {
			throw new System.ArgumentException(algorithmName + " key must be " + KEY_SIZE * 8 + " bits long");
		}
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(this.AlgorithmName, 128, @params, Utils.GetPurpose(forEncryption)));
		m_state = forEncryption ? AeadBaseEngine.State.EncInit : AeadBaseEngine.State.DecInit;
		Init(k, npub);
		if (dataLimitCounter != null) {
			dataLimitCounter.Increment(npub.Length);
		}
		Reset(true);
		// a zeroed tag of the right length until doFinal() computes the real one, so that
		// getMac() reports the tag length from init onwards as the other AEAD ciphers do
		mac = new byte[MAC_SIZE];
		if (initialAssociatedText != null) {
			ProcessAadBytes(initialAssociatedText, 0, initialAssociatedText.Length);
		}
	}

	void AddInitialText() {
		if (m_state == AeadBaseEngine.State.DecInit && initialAssociatedText != null) {
			ProcessAadBytes(initialAssociatedText, 0, initialAssociatedText.Length);
		}
	}

	public virtual void Reset() {
		Reset(true);
		AddInitialText();
	}

	protected virtual void Reset(bool clearMac) {
		EnsureInitialized();
		if (clearMac) {
			mac = null;
		}
		if (m_buf != null) {
			Arrays.Fill(m_buf, unchecked((byte)(0)));
			m_bufPos = 0;
		}
		if (m_aad != null) {
			Arrays.Fill(m_aad, unchecked((byte)(0)));
			m_aadPos = 0;
		}
		switch (m_state.ord) {
		case AeadBaseEngine.State.DEC_INIT:
		case AeadBaseEngine.State.ENC_INIT:
			break;
		case AeadBaseEngine.State.DEC_AAD:
		case AeadBaseEngine.State.DEC_DATA:
		case AeadBaseEngine.State.DEC_FINAL:
			// decryption may go on with the same key and nonce
			m_state = AeadBaseEngine.State.DecInit;
			break;
		case AeadBaseEngine.State.ENC_AAD:
		case AeadBaseEngine.State.ENC_DATA:
		case AeadBaseEngine.State.ENC_FINAL:
			m_state = AeadBaseEngine.State.EncFinal;
			return;
		default:
			throw new System.InvalidOperationException(AlgorithmName + " needs to be initialized");
		}
		aadOperator.Reset();
		dataOperator.Reset();
	}

	protected virtual void SetInnerMembers(AeadBaseEngine.ProcessingBufferType type, AeadBaseEngine.AadOperatorType aadOperatorType, AeadBaseEngine.DataOperatorType dataOperatorType) {
		switch (type.ord) {
		case AeadBaseEngine.ProcessingBufferType.BUFFERED:
			processor = new AeadBaseEngine.BufferedAadProcessor(this);
			break;
		case AeadBaseEngine.ProcessingBufferType.IMMEDIATE:
			processor = new AeadBaseEngine.ImmediateAadProcessor(this);
			break;
		}
		m_bufferSizeDecrypt = BlockSize + MAC_SIZE;
		switch (aadOperatorType.ord) {
		case AeadBaseEngine.AadOperatorType.DEFAULT:
			m_aad = new byte[AADBufferSize];
			aadOperator = new AeadBaseEngine.DefaultAadOperator(this);
			break;
		case AeadBaseEngine.AadOperatorType.COUNTER:
			m_aad = new byte[AADBufferSize];
			aadOperator = new AeadBaseEngine.CounterAadOperator(this);
			break;
		case AeadBaseEngine.AadOperatorType.STREAM:
			AADBufferSize = 0;
			aadOperator = new AeadBaseEngine.StreamAadOperator();
			break;
		case AeadBaseEngine.AadOperatorType.DATA_LIMIT:
			m_aad = new byte[AADBufferSize];
			dataLimitCounter = new AeadBaseEngine.DataLimitCounter();
			aadOperator = new AeadBaseEngine.DataLimitAadOperator(this);
			break;
		}
		switch (dataOperatorType.ord) {
		case AeadBaseEngine.DataOperatorType.DEFAULT:
			m_buf = new byte[m_bufferSizeDecrypt];
			dataOperator = new AeadBaseEngine.DefaultDataOperator(this);
			break;
		case AeadBaseEngine.DataOperatorType.COUNTER:
			m_buf = new byte[m_bufferSizeDecrypt];
			dataOperator = new AeadBaseEngine.CounterDataOperator(this);
			break;
		case AeadBaseEngine.DataOperatorType.STREAM:
			m_buf = new byte[MAC_SIZE];
			dataOperator = new AeadBaseEngine.StreamDataOperator(this);
			break;
		case AeadBaseEngine.DataOperatorType.STREAM_CIPHER:
			BlockSize = 0;
			m_buf = new byte[m_bufferSizeDecrypt];
			dataOperator = new AeadBaseEngine.StreamCipherOperator(this);
			break;
		case AeadBaseEngine.DataOperatorType.DATA_LIMIT:
			m_buf = new byte[m_bufferSizeDecrypt];
			dataOperator = new AeadBaseEngine.DataLimitDataOperator(this);
			break;
		}
	}

	protected internal partial interface IAadProcessingBuffer {
		void ProcessAADByte(byte input);

		int ProcessByte(byte input, byte[] output, int outOff);

		int GetUpdateOutputSize(int len);

		bool IsLengthWithinAvailableSpace(int len, int available);

		bool IsLengthExceedingBlockSize(int len, int size);
	}

	internal partial class BufferedAadProcessor : AeadBaseEngine.IAadProcessingBuffer {
		public virtual void ProcessAADByte(byte input) {
			if (outer_.m_aadPos == outer_.AADBufferSize) {
				outer_.ProcessBufferAAD(outer_.m_aad, 0);
				outer_.m_aadPos = 0;
			}
			outer_.m_aad[outer_.m_aadPos++] = input;
		}

		public virtual int ProcessByte(byte input, byte[] output, int outOff) {
			outer_.CheckData(false);
			int rlt = outer_.ProcessEncDecByte(output, outOff);
			outer_.m_buf[outer_.m_bufPos++] = input;
			return rlt;
		}

		public virtual bool IsLengthWithinAvailableSpace(int len, int available) {
			return len <= available;
		}

		public virtual bool IsLengthExceedingBlockSize(int len, int size) {
			return len > size;
		}

		public virtual int GetUpdateOutputSize(int len) {
			// The -1 is to account for the lazy processing of a full buffer
			return JavaMath.Max(0, len) - 1;
		}

		public BufferedAadProcessor(AeadBaseEngine outer_) {
			this.outer_ = outer_;
		}

		internal readonly AeadBaseEngine outer_;
	}

	internal partial class ImmediateAadProcessor : AeadBaseEngine.IAadProcessingBuffer {
		public virtual void ProcessAADByte(byte input) {
			outer_.m_aad[outer_.m_aadPos++] = input;
			if (outer_.m_aadPos == outer_.AADBufferSize) {
				outer_.ProcessBufferAAD(outer_.m_aad, 0);
				outer_.m_aadPos = 0;
			}
		}

		public virtual int ProcessByte(byte input, byte[] output, int outOff) {
			outer_.CheckData(false);
			outer_.m_buf[outer_.m_bufPos++] = input;
			return outer_.ProcessEncDecByte(output, outOff);
		}

		public virtual int GetUpdateOutputSize(int len) {
			return JavaMath.Max(0, len);
		}

		public virtual bool IsLengthWithinAvailableSpace(int len, int available) {
			return len < available;
		}

		public virtual bool IsLengthExceedingBlockSize(int len, int size) {
			return len >= size;
		}

		public ImmediateAadProcessor(AeadBaseEngine outer_) {
			this.outer_ = outer_;
		}

		internal readonly AeadBaseEngine outer_;
	}

	protected internal partial interface IAadOperator {
		void ProcessAADByte(byte input);

		void ProcessAADBytes(byte[] input, int inOff, int len);

		void Reset();

		int Len { get; }
	}

	internal partial class DefaultAadOperator : AeadBaseEngine.IAadOperator {
		public virtual void ProcessAADByte(byte input) {
			outer_.processor.ProcessAADByte(input);
		}

		public virtual void ProcessAADBytes(byte[] input, int inOff, int len) {
			outer_.ProcessAadBuffer(input, inOff, len);
		}

		public virtual void Reset() {
		}

		public virtual int Len {
			get {
				return outer_.m_aadPos;
			}
		}

		public DefaultAadOperator(AeadBaseEngine outer_) {
			this.outer_ = outer_;
		}

		internal readonly AeadBaseEngine outer_;
	}

	internal partial class CounterAadOperator : AeadBaseEngine.IAadOperator {
		internal int aadLen;

		public virtual void ProcessAADByte(byte input) {
			aadLen++;
			outer_.processor.ProcessAADByte(input);
		}

		public virtual void ProcessAADBytes(byte[] input, int inOff, int len) {
			aadLen += len;
			outer_.ProcessAadBuffer(input, inOff, len);
		}

		public virtual int Len {
			get {
				return aadLen;
			}
		}

		public virtual void Reset() {
			aadLen = 0;
		}

		public CounterAadOperator(AeadBaseEngine outer_) {
			this.outer_ = outer_;
		}

		internal readonly AeadBaseEngine outer_;
	}

	protected internal partial class StreamAadOperator : AeadBaseEngine.IAadOperator {
		internal readonly AeadBaseEngine.ErasableOutputStream stream = new AeadBaseEngine.ErasableOutputStream();

		public virtual void ProcessAADByte(byte input) {
			stream.Write((sbyte)input);
		}

		public virtual void ProcessAADBytes(byte[] input, int inOff, int len) {
			stream.Write(input, inOff, len);
		}

		public virtual byte[] Bytes {
			get {
				return stream.Buf;
			}
		}

		public virtual void Reset() {
			stream.Reset();
		}

		public virtual int Len {
			get {
				return stream.Size();
			}
		}
	}

	internal partial class DataLimitAadOperator : AeadBaseEngine.IAadOperator {
		public virtual void ProcessAADByte(byte input) {
			outer_.dataLimitCounter.Increment();
			outer_.processor.ProcessAADByte(input);
		}

		public virtual void ProcessAADBytes(byte[] input, int inOff, int len) {
			outer_.dataLimitCounter.Increment(len);
			outer_.ProcessAadBuffer(input, inOff, len);
		}

		public virtual void Reset() {
		}

		public virtual int Len {
			get {
				return outer_.m_aadPos;
			}
		}

		public DataLimitAadOperator(AeadBaseEngine outer_) {
			this.outer_ = outer_;
		}

		internal readonly AeadBaseEngine outer_;
	}

	protected internal partial interface IDataOperator {
		int ProcessByte(byte input, byte[] output, int outOff);

		int ProcessBytes(byte[] input, int inOff, int len, byte[] output, int outOff);

		int Len { get; }

		void Reset();
	}

	internal partial class DefaultDataOperator : AeadBaseEngine.IDataOperator {
		public virtual int ProcessByte(byte input, byte[] output, int outOff) {
			return outer_.processor.ProcessByte(input, output, outOff);
		}

		public virtual int ProcessBytes(byte[] input, int inOff, int len, byte[] output, int outOff) {
			return outer_.ProcessEncDecBytes(input, inOff, len, output, outOff);
		}

		public virtual int Len {
			get {
				return outer_.m_bufPos;
			}
		}

		public virtual void Reset() {
		}

		public DefaultDataOperator(AeadBaseEngine outer_) {
			this.outer_ = outer_;
		}

		internal readonly AeadBaseEngine outer_;
	}

	internal partial class CounterDataOperator : AeadBaseEngine.IDataOperator {
		internal int messegeLen;

		public virtual int ProcessByte(byte input, byte[] output, int outOff) {
			messegeLen++;
			return outer_.processor.ProcessByte(input, output, outOff);
		}

		public virtual int ProcessBytes(byte[] input, int inOff, int len, byte[] output, int outOff) {
			messegeLen += len;
			return outer_.ProcessEncDecBytes(input, inOff, len, output, outOff);
		}

		public virtual int Len {
			get {
				return messegeLen;
			}
		}

		public virtual void Reset() {
			messegeLen = 0;
		}

		public CounterDataOperator(AeadBaseEngine outer_) {
			this.outer_ = outer_;
		}

		internal readonly AeadBaseEngine outer_;
	}

	protected internal partial class StreamDataOperator : AeadBaseEngine.IDataOperator {
		internal readonly AeadBaseEngine.ErasableOutputStream stream = new AeadBaseEngine.ErasableOutputStream();

		public virtual int ProcessByte(byte input, byte[] output, int outOff) {
			outer_.CheckData(false);
			outer_.EnsureInitialized();
			stream.Write((sbyte)input);
			outer_.m_bufPos = stream.Size();
			return 0;
		}

		public virtual int ProcessBytes(byte[] input, int inOff, int len, byte[] output, int outOff) {
			outer_.CheckData(false);
			outer_.EnsureInitialized();
			stream.Write(input, inOff, len);
			outer_.m_bufPos = stream.Size();
			return 0;
		}

		public virtual byte[] Bytes {
			get {
				return stream.Buf;
			}
		}

		public virtual int Len {
			get {
				return stream.Size();
			}
		}

		public virtual void Reset() {
			stream.Reset();
		}

		public StreamDataOperator(AeadBaseEngine outer_) {
			this.outer_ = outer_;
		}

		internal readonly AeadBaseEngine outer_;
	}

	internal partial class StreamCipherOperator : AeadBaseEngine.IDataOperator {
		//TODO: shift index instead of arraycopy
		internal readonly byte[] singleByte = new byte[1];

		internal int len;

		public virtual int ProcessByte(byte input, byte[] output, int outOff) {
			bool forEncryption = outer_.CheckData(false);
			if (forEncryption) {
				outer_.EnsureSufficientOutputBuffer(output, outOff, 1);
				this.len = 1;
				singleByte[0] = input;
				outer_.ProcessBufferEncrypt(singleByte, 0, output, outOff);
				return 1;
			}
			else {
				if (outer_.m_bufPos == outer_.MAC_SIZE) {
					outer_.EnsureSufficientOutputBuffer(output, outOff, 1);
					this.len = 1;
					outer_.ProcessBufferDecrypt(outer_.m_buf, 0, output, outOff);
					JavaSystem.Arraycopy(outer_.m_buf, 1, outer_.m_buf, 0, outer_.m_bufPos - 1);
					outer_.m_buf[outer_.m_bufPos - 1] = input;
					return 1;
				}
				else {
					outer_.m_buf[outer_.m_bufPos++] = input;
					return 0;
				}
			}
		}

		public virtual int ProcessBytes(byte[] input, int inOff, int len, byte[] output, int outOff) {
			if (input == output && Arrays.SegmentsOverlap(inOff, len, outOff, outer_.processor.GetUpdateOutputSize(len))) {
				input = new byte[len];
				JavaSystem.Arraycopy(output, inOff, input, 0, len);
				inOff = 0;
			}
			bool forEncryption = outer_.CheckData(false);
			if (forEncryption) {
				if (len > 0) {
					outer_.EnsureSufficientOutputBuffer(output, outOff, len);
				}
				this.len = len;
				outer_.ProcessBufferEncrypt(input, inOff, output, outOff);
				return len;
			}
			else {
				// keep last mac size bytes
				int available = JavaMath.Max(outer_.m_bufPos + len - outer_.MAC_SIZE, 0);
				// checked before anything is written or buffered, and only when there is output
				if (available > 0) {
					outer_.EnsureSufficientOutputBuffer(output, outOff, available);
				}
				int rlt = 0;
				if (outer_.m_bufPos > 0) {
					this.len = JavaMath.Min(available, outer_.m_bufPos);
					rlt = this.len;
					outer_.ProcessBufferDecrypt(outer_.m_buf, 0, output, outOff);
					available -= rlt;
					outer_.m_bufPos -= rlt;
					JavaSystem.Arraycopy(outer_.m_buf, rlt, outer_.m_buf, 0, outer_.m_bufPos);
				}
				if (available > 0) {
					this.len = available;
					outer_.ProcessBufferDecrypt(input, inOff, output, outOff + rlt);
					rlt += available;
					len -= available;
					inOff += available;
				}
				JavaSystem.Arraycopy(input, inOff, outer_.m_buf, outer_.m_bufPos, len);
				outer_.m_bufPos += len;
				return rlt;
			}
		}

		public virtual int Len {
			get {
				return len;
			}
		}

		public virtual void Reset() {
		}

		public StreamCipherOperator(AeadBaseEngine outer_) {
			this.outer_ = outer_;
		}

		internal readonly AeadBaseEngine outer_;
	}

	internal partial class DataLimitDataOperator : AeadBaseEngine.IDataOperator {
		public virtual int ProcessByte(byte input, byte[] output, int outOff) {
			outer_.dataLimitCounter.Increment();
			return outer_.processor.ProcessByte(input, output, outOff);
		}

		public virtual int ProcessBytes(byte[] input, int inOff, int len, byte[] output, int outOff) {
			outer_.dataLimitCounter.Increment(len);
			return outer_.ProcessEncDecBytes(input, inOff, len, output, outOff);
		}

		public virtual int Len {
			get {
				return outer_.m_bufPos;
			}
		}

		public virtual void Reset() {
		}

		public DataLimitDataOperator(AeadBaseEngine outer_) {
			this.outer_ = outer_;
		}

		internal readonly AeadBaseEngine outer_;
	}

	/// <summary>
	/// Enforces the AEAD integrity limit (v) of draft-irtf-cfrg-aead-limits sec. 5/6: it bounds the
	/// number of failed decryptions (forgery attempts) permitted under one key, with the bound derived
	/// from the authentication-tag length (a shorter tag lowers the limit). Reset only on key change.
	/// TODO: currently wired only by <see cref="AsconAead128"/> (NIST SP 800-232); the other AEADBaseEngine
	/// subclasses neither count nor bound forgery attempts.
	/// </summary>
	protected internal partial class DecryptionFailureCounter {
		internal int n;

		internal int[] counter;

		public virtual void Init(int n) {
			if (this.n != n) {
				this.n = n;
				int len = (n + 31) >>> 5;
				if (counter == null || len != counter.Length) {
					counter = new int[len];
				}
				else {
					Reset();
				}
			}
		}

		public virtual bool Increment() {
			int i = counter.Length;
			while (--i >= 0) {
				if (++counter[i] != 0) {
					break;
				}
			}
			int r = n & 31;
			return i <= 0 && counter[0] == (r == 0 ? 0 : (1 << r));
		}

		// In case when we need to use this counter to count data limit
		//        public boolean increment(int delta)
		//        {
		//            // Convert to long to handle unsigned arithmetic
		//            long carry = delta & 0xFFFFFFFFL;
		//            // Process each word starting from LSB
		//            int i = counter.length;
		//            while (carry != 0 && --i >= 0)
		//            {
		//                long sum = (counter[i] & 0xFFFFFFFFL) + carry;
		//                counter[i] = (int)sum;
		//                carry = sum >>> 32;
		//            }
		//
		//            // Final limit check if we didn't overflow
		//            return carry != 0 || checkLimit();
		//        }
		//
		//        private boolean checkLimit()
		//        {
		//            int bitIndex = ((n - 1) & 31) + 1;
		//            long bound = 1L << bitIndex;
		//            long val = counter[0] & 0xFFFFFFFFL;
		//            if (val > bound)
		//            {
		//                return true;
		//            }
		//            if (val < bound)
		//            {
		//                return false;
		//            }
		//            // Check if we've reached/exceeded 2^n
		//            for (int i = 1; i < counter.length; ++i)
		//            {
		//                val = counter[i] & 0xFFFFFFFFL;
		//                if (val > 0)
		//                {
		//                    return true;
		//                }
		//            }
		//            return true;  // Exactly equal to 2^n
		//        }
		public virtual void Reset() {
			Arrays.Fill(counter, 0);
		}
	}

	/// <summary>
	/// Enforces the AEAD confidentiality / data limit (q) of draft-irtf-cfrg-aead-limits sec. 5/6: it
	/// bounds the total bytes processed under one key (nonce + AAD + message), throwing once 2^n is
	/// exceeded. Reset only on key change.
	/// TODO: currently wired only by <see cref="AsconAead128"/> (NIST SP 800-232); the other AEADBaseEngine
	/// subclasses do not bound per-key data volume.
	/// </summary>
	protected internal partial class DataLimitCounter {
		//if the maximum exceed Long.MAX_VALUE, Improve DecryptionFailureCounter and use it instead
		internal long count;

		internal long max;

		internal int n;

		public virtual void Init(int n) {
			this.n = n;
			this.max = 1L << n;
		}

		public virtual void Increment() {
			if (++count > max) {
				throw new System.InvalidOperationException("Total data limit exceeded: maximum 2^" + n + " bytes per key (including nonce, AAD, and message)");
			}
		}

		public virtual void Increment(int n) {
			count += n;
			if (count > max) {
				throw new System.InvalidOperationException("Total data limit exceeded: maximum 2^" + n + " bytes per key (including nonce, AAD, and message)");
			}
		}

		public virtual void Reset() {
			count = 0;
		}
	}

	public virtual void ProcessAadByte(byte input) {
		CheckAAD();
		aadOperator.ProcessAADByte(input);
	}

	public virtual void ProcessAadBytes(byte[] input, int inOff, int len) {
		EnsureSufficientInputBuffer(input, inOff, len);
		// Don't enter AAD state until we actually get input
		if (len <= 0) {
			return;
		}
		CheckAAD();
		aadOperator.ProcessAADBytes(input, inOff, len);
	}

	private void ProcessAadBuffer(byte[] input, int inOff, int len) {
		if (m_aadPos > 0) {
			int available = AADBufferSize - m_aadPos;
			if (processor.IsLengthWithinAvailableSpace(len, available)) {
				JavaSystem.Arraycopy(input, inOff, m_aad, m_aadPos, len);
				m_aadPos += len;
				return;
			}
			JavaSystem.Arraycopy(input, inOff, m_aad, m_aadPos, available);
			inOff += available;
			len -= available;
			ProcessBufferAAD(m_aad, 0);
		}
		while (processor.IsLengthExceedingBlockSize(len, AADBufferSize)) {
			ProcessBufferAAD(input, inOff);
			inOff += AADBufferSize;
			len -= AADBufferSize;
		}
		JavaSystem.Arraycopy(input, inOff, m_aad, 0, len);
		m_aadPos = len;
	}

	public virtual int ProcessByte(byte @in, byte[] @out, int outOff) {
		return dataOperator.ProcessByte(@in, @out, outOff);
	}

	protected virtual int ProcessEncDecByte(byte[] output, int outOff) {
		int rlt = 0;
		int available = (forEncryption ? BlockSize : m_bufferSizeDecrypt) - m_bufPos;
		if (available == 0) {
			EnsureSufficientOutputBuffer(output, outOff, BlockSize);
			if (forEncryption) {
				ProcessBufferEncrypt(m_buf, 0, output, outOff);
			}
			else {
				ProcessBufferDecrypt(m_buf, 0, output, outOff);
				JavaSystem.Arraycopy(m_buf, BlockSize, m_buf, 0, m_bufPos - BlockSize);
			}
			m_bufPos -= BlockSize;
			rlt = BlockSize;
		}
		return rlt;
	}

	public virtual int ProcessBytes(byte[] input, int inOff, int len, byte[] output, int outOff) {
		EnsureSufficientInputBuffer(input, inOff, len);
		return dataOperator.ProcessBytes(input, inOff, len, output, outOff);
	}

	protected virtual int ProcessEncDecBytes(byte[] input, int inOff, int len, byte[] output, int outOff) {
		bool forEncryption = CheckData(false);
		int available;
		int resultLength;
		available = (forEncryption ? BlockSize : m_bufferSizeDecrypt) - m_bufPos;
		// The function is just an operator < or <=
		if (processor.IsLengthWithinAvailableSpace(len, available)) {
			JavaSystem.Arraycopy(input, inOff, m_buf, m_bufPos, len);
			m_bufPos += len;
			return 0;
		}
		int length = processor.GetUpdateOutputSize(len);
		resultLength = length + m_bufPos - (forEncryption ? 0 : MAC_SIZE);
		EnsureSufficientOutputBuffer(output, outOff, resultLength - resultLength % BlockSize);
		resultLength = 0;
		if (input == output && Arrays.SegmentsOverlap(inOff, len, outOff, length + m_bufPos)) {
			input = new byte[len];
			JavaSystem.Arraycopy(output, inOff, input, 0, len);
			inOff = 0;
		}
		if (forEncryption) {
			if (m_bufPos > 0) {
				JavaSystem.Arraycopy(input, inOff, m_buf, m_bufPos, available);
				inOff += available;
				len -= available;
				ProcessBufferEncrypt(m_buf, 0, output, outOff);
				resultLength = BlockSize;
			}
			// The function is just an operator >= or >
			while (processor.IsLengthExceedingBlockSize(len, BlockSize)) {
				ProcessBufferEncrypt(input, inOff, output, outOff + resultLength);
				inOff += BlockSize;
				len -= BlockSize;
				resultLength += BlockSize;
			}
		}
		else {
			// loop will run more than once for the following situation: pb128, ascon80pq, ascon128, ISAP_A_128(A)
			while (processor.IsLengthExceedingBlockSize(m_bufPos, BlockSize) && processor.IsLengthExceedingBlockSize(len + m_bufPos, m_bufferSizeDecrypt)) {
				ProcessBufferDecrypt(m_buf, resultLength, output, outOff + resultLength);
				m_bufPos -= BlockSize;
				resultLength += BlockSize;
			}
			if (m_bufPos > 0) {
				JavaSystem.Arraycopy(m_buf, resultLength, m_buf, 0, m_bufPos);
				if (processor.IsLengthWithinAvailableSpace(m_bufPos + len, m_bufferSizeDecrypt)) {
					JavaSystem.Arraycopy(input, inOff, m_buf, m_bufPos, len);
					m_bufPos += len;
					return resultLength;
				}
				available = JavaMath.Max(BlockSize - m_bufPos, 0);
				JavaSystem.Arraycopy(input, inOff, m_buf, m_bufPos, available);
				inOff += available;
				len -= available;
				ProcessBufferDecrypt(m_buf, 0, output, outOff + resultLength);
				resultLength += BlockSize;
			}
			while (processor.IsLengthExceedingBlockSize(len, m_bufferSizeDecrypt)) {
				ProcessBufferDecrypt(input, inOff, output, outOff + resultLength);
				inOff += BlockSize;
				len -= BlockSize;
				resultLength += BlockSize;
			}
		}
		JavaSystem.Arraycopy(input, inOff, m_buf, 0, len);
		m_bufPos = len;
		return resultLength;
	}

	public virtual int DoFinal(byte[] output, int outOff) {
		bool forEncryption = CheckData(true);
		int resultLength;
		if (forEncryption) {
			resultLength = m_bufPos + MAC_SIZE;
		}
		else {
			if (m_bufPos < MAC_SIZE) {
				throw new InvalidCipherTextException("data too short");
			}
			m_bufPos -= MAC_SIZE;
			resultLength = m_bufPos;
		}
		EnsureSufficientOutputBuffer(output, outOff, resultLength);
		mac = new byte[MAC_SIZE];
		ProcessFinalBlock(output, outOff);
		if (forEncryption) {
			JavaSystem.Arraycopy(mac, 0, output, outOff + resultLength - MAC_SIZE, MAC_SIZE);
		}
		else {
			if (!Arrays.ConstantTimeAreEqual(MAC_SIZE, mac, 0, m_buf, m_bufPos)) {
				// getMac() must not return the expected tag: it is a valid tag for the rejected input
				mac = null;
				if (decryptionFailureCounter != null && decryptionFailureCounter.Increment()) {
					throw new InvalidCipherTextException(algorithmName + " decryption failure limit exceeded");
				}
				throw new InvalidCipherTextException(algorithmName + " mac does not match");
			}
		}
		Reset(!forEncryption);
		AddInitialText();
		return resultLength;
	}

	public int GetBlockSize() {
		return BlockSize;
	}

	public virtual int GetUpdateOutputSize(int len) {
		int total = GetTotalBytesForUpdate(len);
		return total - total % BlockSize;
	}

	protected virtual int GetTotalBytesForUpdate(int len) {
		int total = processor.GetUpdateOutputSize(len);
		switch (m_state.ord) {
		case AeadBaseEngine.State.DEC_INIT:
		case AeadBaseEngine.State.DEC_AAD:
		case AeadBaseEngine.State.DEC_DATA:
		case AeadBaseEngine.State.DEC_FINAL:
			total = JavaMath.Max(0, total + m_bufPos - MAC_SIZE);
			break;
		case AeadBaseEngine.State.ENC_DATA:
		case AeadBaseEngine.State.ENC_FINAL:
			total = JavaMath.Max(0, total + m_bufPos);
			break;
		default:
			break;
		}
		return total;
	}

	public virtual int GetOutputSize(int len) {
		int total = JavaMath.Max(0, len);
		switch (m_state.ord) {
		case AeadBaseEngine.State.DEC_INIT:
		case AeadBaseEngine.State.DEC_AAD:
		case AeadBaseEngine.State.DEC_DATA:
		case AeadBaseEngine.State.DEC_FINAL:
			return JavaMath.Max(0, total + m_bufPos - MAC_SIZE);
		case AeadBaseEngine.State.ENC_DATA:
		case AeadBaseEngine.State.ENC_FINAL:
			return total + m_bufPos + MAC_SIZE;
		default:
			return total + MAC_SIZE;
		}
	}

	protected virtual void CheckAAD() {
		switch (m_state.ord) {
		case AeadBaseEngine.State.DEC_INIT:
			m_state = AeadBaseEngine.State.DecAad;
			break;
		case AeadBaseEngine.State.ENC_INIT:
			m_state = AeadBaseEngine.State.EncAad;
			break;
		case AeadBaseEngine.State.DEC_AAD:
		case AeadBaseEngine.State.ENC_AAD:
			break;
		case AeadBaseEngine.State.ENC_FINAL:
			throw new System.InvalidOperationException(AlgorithmName + " cannot be reused for encryption");
		case AeadBaseEngine.State.DEC_DATA:
		case AeadBaseEngine.State.ENC_DATA:
			throw new System.InvalidOperationException(AlgorithmName + " associated data must be added before plaintext/ciphertext");
		default:
			throw new System.InvalidOperationException(AlgorithmName + " needs to be initialized");
		}
	}

	protected virtual bool CheckData(bool isDoFinal) {
		switch (m_state.ord) {
		case AeadBaseEngine.State.DEC_INIT:
		case AeadBaseEngine.State.DEC_AAD:
			FinishAAD(AeadBaseEngine.State.DecData, isDoFinal);
			return false;
		case AeadBaseEngine.State.ENC_INIT:
		case AeadBaseEngine.State.ENC_AAD:
			FinishAAD(AeadBaseEngine.State.EncData, isDoFinal);
			return true;
		case AeadBaseEngine.State.DEC_DATA:
			return false;
		case AeadBaseEngine.State.ENC_DATA:
			return true;
		case AeadBaseEngine.State.ENC_FINAL:
			throw new System.InvalidOperationException(AlgorithmName + " cannot be reused for encryption");
		default:
			throw new System.InvalidOperationException(AlgorithmName + " needs to be initialized");
		}
	}

	protected void EnsureSufficientOutputBuffer(byte[] output, int outOff, int len) {
		if (outOff + len > output.Length) {
			throw new OutputLengthException("output buffer too short");
		}
	}

	protected void EnsureSufficientInputBuffer(byte[] input, int inOff, int len) {
		if (inOff + len > input.Length) {
			throw new DataLengthException("input buffer too short");
		}
	}

	protected void EnsureInitialized() {
		if (m_state == AeadBaseEngine.State.Uninitialized) {
			throw new System.InvalidOperationException("Need to call init function before operation");
		}
	}

	// Used for Grain128 AEAD and Romulus Engine
	protected virtual void FinishAAD1(AeadBaseEngine.State nextState) {
		switch (m_state.ord) {
		case AeadBaseEngine.State.DEC_INIT:
		case AeadBaseEngine.State.DEC_AAD:
		case AeadBaseEngine.State.ENC_INIT:
		case AeadBaseEngine.State.ENC_AAD:
			{
				ProcessFinalAAD();
				break;
			}
		default:
			break;
		}
		m_state = nextState;
	}

	// Use for Elephant and Sparkle
	protected virtual void FinishAAD2(AeadBaseEngine.State nextState) {
		// State indicates whether we ever received AAD
		switch (m_state.ord) {
		case AeadBaseEngine.State.DEC_AAD:
		case AeadBaseEngine.State.ENC_AAD:
			{
				ProcessFinalAAD();
				break;
			}
		default:
			break;
		}
		m_aadPos = 0;
		m_state = nextState;
	}

	// Used for Gift-Cofb, ISAP, PhotonBeetle and Xoodyak
	protected virtual void FinishAAD3(AeadBaseEngine.State nextState, bool isDoFinal) {
		// State indicates whether we ever received AAD
		switch (m_state.ord) {
		case AeadBaseEngine.State.DEC_INIT:
		case AeadBaseEngine.State.DEC_AAD:
			if (!isDoFinal && dataOperator.Len <= MAC_SIZE) {
				return;
			}
			goto case AeadBaseEngine.State.ENC_INIT;
		case AeadBaseEngine.State.ENC_INIT:
		case AeadBaseEngine.State.ENC_AAD:
			ProcessFinalAAD();
			break;
		}
		m_aadPos = 0;
		m_state = nextState;
	}

	protected abstract void FinishAAD(AeadBaseEngine.State nextState, bool isDoFinal);

	protected abstract void Init(byte[] key, byte[] iv);

	protected abstract void ProcessFinalBlock(byte[] output, int outOff);

	protected abstract void ProcessBufferAAD(byte[] input, int inOff);

	protected abstract void ProcessFinalAAD();

	protected abstract void ProcessBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff);

	protected abstract void ProcessBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff);

	protected internal sealed partial class ErasableOutputStream : ByteArrayOutputStream {
		public ErasableOutputStream() {
		}

		public byte[] Buf {
			get {
				return buf;
			}
		}
	}
}

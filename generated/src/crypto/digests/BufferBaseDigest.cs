namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

public abstract partial class BufferBaseDigest : IExtendedDigest {
	protected internal partial class ProcessingBufferType {
		public const int BUFFERED = 0;

		public const int IMMEDIATE = 1;

		public static readonly BufferBaseDigest.ProcessingBufferType Buffered = new BufferBaseDigest.ProcessingBufferType(BUFFERED);

		public static readonly BufferBaseDigest.ProcessingBufferType Immediate = new BufferBaseDigest.ProcessingBufferType(IMMEDIATE);

		internal readonly int ord;

		internal ProcessingBufferType(int ord) {
			this.ord = ord;
		}
	}

	protected int DigestSize;

	protected int BlockSize;

	protected byte[] m_buf;

	protected int m_bufPos;

	protected string algorithmName;

	protected BufferBaseDigest.IProcessingBuffer processor;

	protected BufferBaseDigest(BufferBaseDigest.ProcessingBufferType type, int BlockSize) {
		this.BlockSize = BlockSize;
		m_buf = new byte[BlockSize];
		switch (type.ord) {
		case BufferBaseDigest.ProcessingBufferType.BUFFERED:
			processor = new BufferBaseDigest.BufferedProcessor(this);
			break;
		case BufferBaseDigest.ProcessingBufferType.IMMEDIATE:
			processor = new BufferBaseDigest.ImmediateProcessor(this);
			break;
		}
	}

	protected internal partial interface IProcessingBuffer {
		void Update(byte input);

		bool IsLengthWithinAvailableSpace(int len, int available);

		bool IsLengthExceedingBlockSize(int len, int size);
	}

	internal partial class BufferedProcessor : BufferBaseDigest.IProcessingBuffer {
		public virtual void Update(byte input) {
			if (outer_.m_bufPos == outer_.BlockSize) {
				outer_.ProcessBytes(outer_.m_buf, 0);
				outer_.m_bufPos = 0;
			}
			outer_.m_buf[outer_.m_bufPos++] = input;
		}

		public virtual bool IsLengthWithinAvailableSpace(int len, int available) {
			return len <= available;
		}

		public virtual bool IsLengthExceedingBlockSize(int len, int size) {
			return len > size;
		}

		public BufferedProcessor(BufferBaseDigest outer_) {
			this.outer_ = outer_;
		}

		internal readonly BufferBaseDigest outer_;
	}

	internal partial class ImmediateProcessor : BufferBaseDigest.IProcessingBuffer {
		public virtual void Update(byte input) {
			outer_.m_buf[outer_.m_bufPos] = input;
			if (++outer_.m_bufPos == outer_.BlockSize) {
				outer_.ProcessBytes(outer_.m_buf, 0);
				outer_.m_bufPos = 0;
			}
		}

		public virtual bool IsLengthWithinAvailableSpace(int len, int available) {
			return len < available;
		}

		public virtual bool IsLengthExceedingBlockSize(int len, int size) {
			return len >= size;
		}

		public ImmediateProcessor(BufferBaseDigest outer_) {
			this.outer_ = outer_;
		}

		internal readonly BufferBaseDigest outer_;
	}

	public virtual string AlgorithmName {
		get {
			return algorithmName;
		}
	}

	public virtual int GetDigestSize() {
		return DigestSize;
	}

	public virtual int ByteLength {
		get {
			return BlockSize;
		}
	}

	public virtual void Update(byte @in) {
		processor.Update(@in);
	}

	public virtual void BlockUpdate(byte[] input, int inOff, int len) {
		EnsureSufficientInputBuffer(input, inOff, len);
		int available = BlockSize - m_bufPos;
		if (processor.IsLengthWithinAvailableSpace(len, available)) {
			JavaSystem.Arraycopy(input, inOff, m_buf, m_bufPos, len);
			m_bufPos += len;
			return;
		}
		if (m_bufPos > 0) {
			JavaSystem.Arraycopy(input, inOff, m_buf, m_bufPos, available);
			inOff += available;
			len -= available;
			ProcessBytes(m_buf, 0);
		}
		while (processor.IsLengthExceedingBlockSize(len, BlockSize)) {
			ProcessBytes(input, inOff);
			inOff += BlockSize;
			len -= BlockSize;
		}
		JavaSystem.Arraycopy(input, inOff, m_buf, 0, len);
		m_bufPos = len;
	}

	public virtual int DoFinal(byte[] output, int outOff) {
		EnsureSufficientOutputBuffer(output, outOff);
		Finish(output, outOff);
		Reset();
		return DigestSize;
	}

	public virtual void Reset() {
		Arrays.Clear(m_buf);
		m_bufPos = 0;
	}

	protected virtual void EnsureSufficientInputBuffer(byte[] input, int inOff, int len) {
		if (inOff + len > input.Length) {
			throw new DataLengthException("input buffer too short");
		}
	}

	protected virtual void EnsureSufficientOutputBuffer(byte[] output, int outOff) {
		if (DigestSize + outOff > output.Length) {
			throw new OutputLengthException("output buffer is too short");
		}
	}

	protected abstract void ProcessBytes(byte[] input, int inOff);

	protected abstract void Finish(byte[] output, int outOff);
}

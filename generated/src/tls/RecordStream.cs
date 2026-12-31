namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCipher = Org.BouncyCastle.Tls.Crypto.ITlsCipher;
using TlsDecodeResult = Org.BouncyCastle.Tls.Crypto.TlsDecodeResult;
using TlsEncodeResult = Org.BouncyCastle.Tls.Crypto.TlsEncodeResult;
using TlsNullNullCipher = Org.BouncyCastle.Tls.Crypto.TlsNullNullCipher;

/// <summary>An implementation of the TLS 1.0/1.1/1.2 record layer.</summary>
internal partial class RecordStream {
	private static int DefaultPlaintextLimit = (1 << 14);

	private readonly RecordStream.Record m_inputRecord = new RecordStream.Record();

	private readonly RecordStream.SequenceNumber m_readSeqNo = new RecordStream.SequenceNumber();

	private readonly RecordStream.SequenceNumber m_writeSeqNo = new RecordStream.SequenceNumber();

	private TlsProtocol m_handler;

	private InputStream m_input;

	private OutputStream m_output;

	private ITlsCipher m_pendingCipher = null;

	private ITlsCipher m_readCipher = TlsNullNullCipher.Instance;

	private ITlsCipher m_readCipherDeferred = null;

	private ITlsCipher m_writeCipher = TlsNullNullCipher.Instance;

	private ProtocolVersion m_writeVersion = null;

	private int m_plaintextLimit = DefaultPlaintextLimit;

	private int m_ciphertextLimit = DefaultPlaintextLimit;

	private bool m_ignoreChangeCipherSpec = false;

	internal RecordStream(TlsProtocol handler, System.IO.Stream input, System.IO.Stream output) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		this.m_handler = handler;
		this.m_input = input_;
		this.m_output = output_;
	}

	internal virtual int PlaintextLimit {
		get {
			return m_plaintextLimit;
		}
	}

	internal virtual void SetPlaintextLimit(int plaintextLimit) {
		this.m_plaintextLimit = plaintextLimit;
		this.m_ciphertextLimit = m_readCipher.GetCiphertextDecodeLimit(plaintextLimit);
	}

	internal virtual void SetWriteVersion(ProtocolVersion writeVersion) {
		this.m_writeVersion = writeVersion;
	}

	internal virtual void SetIgnoreChangeCipherSpec(bool ignoreChangeCipherSpec) {
		this.m_ignoreChangeCipherSpec = ignoreChangeCipherSpec;
	}

	internal virtual void SetPendingCipher(ITlsCipher tlsCipher) {
		this.m_pendingCipher = tlsCipher;
	}

	internal virtual void NotifyChangeCipherSpecReceived() {
		if (m_pendingCipher == null) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message, "No pending cipher");
		}
		EnablePendingCipherRead(false);
	}

	internal virtual void EnablePendingCipherRead(bool deferred) {
		if (m_pendingCipher == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (m_readCipherDeferred != null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (deferred) {
			this.m_readCipherDeferred = m_pendingCipher;
		}
		else {
			this.m_readCipher = m_pendingCipher;
			this.m_ciphertextLimit = m_readCipher.GetCiphertextDecodeLimit(m_plaintextLimit);
			m_readSeqNo.Reset();
		}
	}

	internal virtual void EnablePendingCipherWrite() {
		if (m_pendingCipher == null) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		this.m_writeCipher = this.m_pendingCipher;
		m_writeSeqNo.Reset();
	}

	internal virtual void FinaliseHandshake() {
		if (m_readCipher != m_pendingCipher || m_writeCipher != m_pendingCipher) {
			throw new TlsFatalAlert(AlertDescription.handshake_failure);
		}
		this.m_pendingCipher = null;
	}

	internal virtual bool NeedsKeyUpdate() {
		return m_writeSeqNo.CurrentValue >= (1L << 20);
	}

	internal virtual void NotifyKeyUpdateReceived() {
		m_readCipher.RekeyDecoder();
		m_readSeqNo.Reset();
	}

	internal virtual void NotifyKeyUpdateSent() {
		m_writeCipher.RekeyEncoder();
		m_writeSeqNo.Reset();
	}

	internal virtual RecordPreview PreviewRecordHeader(byte[] recordHeader) {
		short recordType = CheckRecordType(recordHeader, RecordFormat.TypeOffset);
		//        ProtocolVersion recordVersion = TlsUtils.readVersion(recordHeader, RecordFormat.VERSION_OFFSET);
		int length = TlsUtilities.ReadUint16(recordHeader, RecordFormat.LengthOffset);
		CheckLength(length, m_ciphertextLimit, AlertDescription.record_overflow);
		int recordSize = RecordFormat.FragmentOffset + length;
		int applicationDataLimit = 0;
		// NOTE: For TLS 1.3, this only MIGHT be application data
		if (ContentType.application_data == recordType && m_handler.IsApplicationDataReady()) {
			int plaintextDecodeLimit = m_readCipher.GetPlaintextDecodeLimit(length);
			applicationDataLimit = JavaMath.Max(0, JavaMath.Min(m_plaintextLimit, plaintextDecodeLimit));
		}
		return new RecordPreview(recordSize, applicationDataLimit);
	}

	internal virtual RecordPreview PreviewOutputRecord(int contentLength) {
		int contentLimit = JavaMath.Max(0, JavaMath.Min(m_plaintextLimit, contentLength));
		int recordSize = PreviewOutputRecordSize(contentLimit);
		return new RecordPreview(recordSize, contentLimit);
	}

	internal virtual int PreviewOutputRecordSize(int contentLength) {
		//        assert contentLength <= plaintextLimit
		return RecordFormat.FragmentOffset + m_writeCipher.GetCiphertextEncodeLimit(contentLength);
	}

	internal virtual bool ReadFullRecord(byte[] input, int inputOff, int inputLen) {
		if (inputLen < RecordFormat.FragmentOffset) {
			return false;
		}
		int length = TlsUtilities.ReadUint16(input, inputOff + RecordFormat.LengthOffset);
		if (inputLen != (RecordFormat.FragmentOffset + length)) {
			return false;
		}
		short recordType = CheckRecordType(input, inputOff + RecordFormat.TypeOffset);
		ProtocolVersion recordVersion = TlsUtilities.ReadVersion(input, inputOff + RecordFormat.VersionOffset);
		CheckLength(length, m_ciphertextLimit, AlertDescription.record_overflow);
		if (m_ignoreChangeCipherSpec && ContentType.change_cipher_spec == recordType) {
			CheckChangeCipherSpec(input, inputOff + RecordFormat.FragmentOffset, length);
			return true;
		}
		TlsDecodeResult decoded = DecodeAndVerify(recordType, recordVersion, input, inputOff + RecordFormat.FragmentOffset, length);
		m_handler.ProcessRecord(decoded.contentType, decoded.buf, decoded.off, decoded.len);
		return true;
	}

	internal virtual bool ReadRecord() {
		if (!m_inputRecord.ReadHeader(m_input)) {
			return false;
		}
		short recordType = CheckRecordType(m_inputRecord.m_buf, RecordFormat.TypeOffset);
		ProtocolVersion recordVersion = TlsUtilities.ReadVersion(m_inputRecord.m_buf, RecordFormat.VersionOffset);
		int length = TlsUtilities.ReadUint16(m_inputRecord.m_buf, RecordFormat.LengthOffset);
		CheckLength(length, m_ciphertextLimit, AlertDescription.record_overflow);
		m_inputRecord.ReadFragment(m_input, length);
		TlsDecodeResult decoded;
		try {
			if (m_ignoreChangeCipherSpec && ContentType.change_cipher_spec == recordType) {
				CheckChangeCipherSpec(m_inputRecord.m_buf, RecordFormat.FragmentOffset, length);
				return true;
			}
			decoded = DecodeAndVerify(recordType, recordVersion, m_inputRecord.m_buf, RecordFormat.FragmentOffset, length);
		}
		finally {
			m_inputRecord.Reset();
		}
		m_handler.ProcessRecord(decoded.contentType, decoded.buf, decoded.off, decoded.len);
		return true;
	}

	internal virtual TlsDecodeResult DecodeAndVerify(short recordType, ProtocolVersion recordVersion, byte[] ciphertext, int off, int len) {
		long seqNo = m_readSeqNo.NextValue(AlertDescription.unexpected_message);
		TlsDecodeResult decoded = m_readCipher.DecodeCiphertext(seqNo, recordType, recordVersion, ciphertext, off, len);
		CheckLength(decoded.len, m_plaintextLimit, AlertDescription.record_overflow);
		/*
		 * RFC 5246 6.2.1 Implementations MUST NOT send zero-length fragments of Handshake, Alert,
		 * or ChangeCipherSpec content types.
		 */
		if (decoded.len < 1 && decoded.contentType != ContentType.application_data) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		return decoded;
	}

	internal virtual void WriteRecord(short contentType, byte[] plaintext, int plaintextOffset, int plaintextLength) {
		// Never send anything until a valid ClientHello has been received
		if (m_writeVersion == null) {
			return;
		}
		/*
		 * RFC 5246 6.2.1 The length should not exceed 2^14.
		 */
		CheckLength(plaintextLength, m_plaintextLimit, AlertDescription.internal_error);
		/*
		 * RFC 5246 6.2.1 Implementations MUST NOT send zero-length fragments of Handshake, Alert,
		 * or ChangeCipherSpec content types.
		 */
		if (plaintextLength < 1 && contentType != ContentType.application_data) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		long seqNo = m_writeSeqNo.NextValue(AlertDescription.internal_error);
		ProtocolVersion recordVersion = m_writeVersion;
		TlsEncodeResult encoded = m_writeCipher.EncodePlaintext(seqNo, contentType, recordVersion, RecordFormat.FragmentOffset, plaintext, plaintextOffset, plaintextLength);
		int ciphertextLength = encoded.len - RecordFormat.FragmentOffset;
		TlsUtilities.CheckUint16(ciphertextLength);
		TlsUtilities.WriteUint8(encoded.recordType, encoded.buf, encoded.off + RecordFormat.TypeOffset);
		TlsUtilities.WriteVersion(recordVersion, encoded.buf, encoded.off + RecordFormat.VersionOffset);
		TlsUtilities.WriteUint16(ciphertextLength, encoded.buf, encoded.off + RecordFormat.LengthOffset);
		try {
			m_output.Write(encoded.buf, encoded.off, encoded.len);
		}
		catch (InterruptedIOException e) {
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
		m_output.Flush();
	}

	internal virtual void Close() {
		m_inputRecord.Reset();
		System.IO.IOException io = null;
		try {
			m_input.Close();
		}
		catch (System.IO.IOException e) {
			io = e;
		}
		try {
			m_output.Close();
		}
		catch (System.IO.IOException e) {
			if (io == null) {
				io = e;
			}
			else {
				// TODO[tls] Available from JDK 7
				//                io.addSuppressed(e);
			}
		}
		if (io != null) {
			throw io;
		}
	}

	private void CheckChangeCipherSpec(byte[] buf, int off, int len) {
		if (1 != len || unchecked((byte)ChangeCipherSpec.change_cipher_spec) != buf[off]) {
			throw new TlsFatalAlert(AlertDescription.unexpected_message, "Malformed " + ContentType.GetText(ContentType.change_cipher_spec));
		}
	}

	private short CheckRecordType(byte[] buf, int off) {
		short recordType = TlsUtilities.ReadUint8(buf, off);
		if (null != m_readCipherDeferred && recordType == ContentType.application_data) {
			this.m_readCipher = m_readCipherDeferred;
			this.m_readCipherDeferred = null;
			this.m_ciphertextLimit = m_readCipher.GetCiphertextDecodeLimit(m_plaintextLimit);
			m_readSeqNo.Reset();
		}
		else if (m_readCipher.UsesOpaqueRecordTypeDecode()) {
			if (ContentType.application_data != recordType) {
				if (m_ignoreChangeCipherSpec && ContentType.change_cipher_spec == recordType) {
					// See RFC 8446 D.4.
				}
				else {
					throw new TlsFatalAlert(AlertDescription.unexpected_message, "Opaque " + ContentType.GetText(recordType));
				}
			}
		}
		else {
			switch (recordType) {
			case ContentType.application_data:
				{
					if (!m_handler.IsApplicationDataReady()) {
						throw new TlsFatalAlert(AlertDescription.unexpected_message, "Not ready for " + ContentType.GetText(ContentType.application_data));
					}
					break;
				}
			case ContentType.alert:
			case ContentType.change_cipher_spec:
			case ContentType.handshake:
				//        case ContentType.heartbeat:
				break;
			default:
				throw new TlsFatalAlert(AlertDescription.unexpected_message, "Unsupported " + ContentType.GetText(recordType));
			}
		}
		return recordType;
	}

	private static void CheckLength(int length, int limit, short alertDescription) {
		if (length > limit) {
			throw new TlsFatalAlert(alertDescription);
		}
	}

	internal partial class Record {
		internal readonly byte[] m_header = new byte[RecordFormat.FragmentOffset];

		internal volatile byte[] m_buf;

		internal volatile int m_pos = 0;

		internal virtual void FillTo(System.IO.Stream input, int length) {
			InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
			while (m_pos < length) {
				try {
					int numRead = input_.ReadInto(m_buf, m_pos, length - m_pos);
					if (numRead < 0) {
						break;
					}
					m_pos += numRead;
				}
				catch (InterruptedIOException e) {
					/*
					 * Although modifying the bytesTransferred doesn't seem ideal, it's the simplest
					 * way to make sure we don't break client code that depends on the exact type,
					 * e.g. in Apache's httpcomponents-core-4.4.9, BHttpConnectionBase.isStale
					 * depends on the exception type being SocketTimeoutException (or a subclass).
					 *
					 * We can set to 0 here because the only relevant callstack (via
					 * TlsProtocol.readApplicationData) only ever processes one non-empty record (so
					 * interruption after partial output cannot occur).
					 */
					m_pos += e.bytesTransferred;
					e.bytesTransferred = 0;
					throw e;
				}
			}
		}

		internal virtual void ReadFragment(System.IO.Stream input, int fragmentLength) {
			InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
			int recordLength = RecordFormat.FragmentOffset + fragmentLength;
			Resize(recordLength);
			FillTo(input_, recordLength);
			if (m_pos < recordLength) {
				throw new System.IO.EndOfStreamException();
			}
		}

		internal virtual bool ReadHeader(System.IO.Stream input) {
			InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
			FillTo(input_, RecordFormat.FragmentOffset);
			if (m_pos == 0) {
				return false;
			}
			if (m_pos < RecordFormat.FragmentOffset) {
				throw new System.IO.EndOfStreamException();
			}
			return true;
		}

		internal virtual void Reset() {
			m_buf = m_header;
			m_pos = 0;
		}

		internal void Resize(int length) {
			if (m_buf.Length < length) {
				byte[] tmp = new byte[length];
				JavaSystem.Arraycopy(m_buf, 0, tmp, 0, m_pos);
				m_buf = tmp;
			}
		}

		public Record() {
			Init_();
		}

		private void Init_() {
			m_buf = m_header;
		}
	}

	internal partial class SequenceNumber {
		internal long m_value = 0L;

		internal bool m_exhausted = false;

		internal virtual long CurrentValue {
			get {
				lock (this) {
					return m_value;
				}
			}
		}

		internal virtual long NextValue(short alertDescription) {
			lock (this) {
				if (m_exhausted) {
					throw new TlsFatalAlert(alertDescription, "Sequence numbers exhausted");
				}
				long result = m_value;
				if (++m_value == 0) {
					m_exhausted = true;
				}
				return result;
			}
		}

		internal virtual void Reset() {
			lock (this) {
				this.m_value = 0L;
				this.m_exhausted = false;
			}
		}
	}
}

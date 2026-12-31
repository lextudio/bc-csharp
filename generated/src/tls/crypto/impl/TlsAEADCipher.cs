namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ContentType = Org.BouncyCastle.Tls.ContentType;
using ITlsDtls13Cipher = Org.BouncyCastle.Tls.Crypto.ITlsDtls13Cipher;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;
using SecurityParameters = Org.BouncyCastle.Tls.SecurityParameters;
using ITlsCipher = Org.BouncyCastle.Tls.Crypto.ITlsCipher;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsCryptoUtilities = Org.BouncyCastle.Tls.Crypto.TlsCryptoUtilities;
using TlsDecodeResult = Org.BouncyCastle.Tls.Crypto.TlsDecodeResult;
using TlsEncodeResult = Org.BouncyCastle.Tls.Crypto.TlsEncodeResult;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;

/// <summary>A generic AEAD cipher, covering TLS 1.2, TLS 1.3 and DTLS 1.3 record protection.</summary>
public sealed partial class TlsAeadCipher : ITlsCipher, ITlsDtls13Cipher {
	public const int AeadCcm = 1;

	public const int AeadChacha20Poly1305 = 2;

	public const int AeadGcm = 3;

	private const int NONCE_RFC5288 = 1;

	private const int NONCE_RFC7905 = 2;

	private const long SEQUENCE_NUMBER_PLACEHOLDER = -1L;

	private static readonly byte[] EPOCH_1 = new byte[] { 0x00, 0x01 };

	private const int DTLS13_FIXED_BITS = 0x20;

	private const int DTLS13_FIXED_BITS_MASK = 0xE0;

	private const int DTLS13_FLAG_CID = 0x10;

	private const int DTLS13_FLAG_SEQ16 = 0x08;

	private const int DTLS13_FLAG_LENGTH = 0x04;

	private const int DTLS13_MIN_CIPHERTEXT_LENGTH = 16;

	private readonly TlsCryptoParameters m_cryptoParams;

	private readonly int m_keySize;

	private readonly int m_macSize;

	private readonly int m_fixed_iv_length;

	private readonly int m_record_iv_length;

	private readonly ITlsAeadCipherImpl m_decryptCipher;

	private readonly ITlsAeadCipherImpl m_encryptCipher;

	private readonly byte[] m_decryptNonce;

	private readonly byte[] m_encryptNonce;

	private readonly byte[] m_decryptConnectionID;

	private readonly byte[] m_encryptConnectionID;

	private readonly bool m_decryptUseInnerPlaintext;

	private readonly bool m_encryptUseInnerPlaintext;

	private readonly bool isTLSv13;

	private readonly int m_nonceMode;

	private readonly IAeadNonceGenerator nonceGenerator;

	private readonly bool isDTLSv13;

	private readonly ITlsRecordNumberMask decryptMask;

	private readonly ITlsRecordNumberMask encryptMask;

	/// <remarks>Deprecated. Use version with extra 'nonceGeneratorFactory' parameter</remarks>
	public TlsAeadCipher(TlsCryptoParameters cryptoParams, ITlsAeadCipherImpl encryptCipher, ITlsAeadCipherImpl decryptCipher, int keySize, int macSize, int aeadType) : this(cryptoParams, encryptCipher, decryptCipher, keySize, macSize, aeadType, null) {
	}

	public TlsAeadCipher(TlsCryptoParameters cryptoParams, ITlsAeadCipherImpl encryptCipher, ITlsAeadCipherImpl decryptCipher, int keySize, int macSize, int aeadType, IAeadNonceGeneratorFactory nonceGeneratorFactory) : this(cryptoParams, encryptCipher, decryptCipher, keySize, macSize, aeadType, nonceGeneratorFactory, null, null) {
	}

	/// <param name="encryptMask">
	/// record number encryption mask for the sending direction (DTLS 1.3 only, may be null
	///        when DTLS 1.3 will not be negotiated).
	/// </param>
	/// <param name="decryptMask">record number encryption mask for the receiving direction (DTLS 1.3 only).</param>
	public TlsAeadCipher(TlsCryptoParameters cryptoParams, ITlsAeadCipherImpl encryptCipher, ITlsAeadCipherImpl decryptCipher, int keySize, int macSize, int aeadType, IAeadNonceGeneratorFactory nonceGeneratorFactory, ITlsRecordNumberMask encryptMask, ITlsRecordNumberMask decryptMask) {
		/*
		 * The parameters in force, not specifically the handshake ones: a DTLS 1.3 key update builds a
		 * cipher after the handshake has completed, when only the connection parameters remain. During a
		 * handshake this returns the same object getSecurityParametersHandshake() did, so no (D)TLS 1.2 or
		 * TLS 1.3 caller sees any difference.
		 */
		SecurityParameters securityParameters = cryptoParams.SecurityParameters;
		ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
		if (!TlsImplUtilities.IsTlsV12(negotiatedVersion)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		this.isTLSv13 = TlsImplUtilities.IsTlsV13(negotiatedVersion);
		this.isDTLSv13 = isTLSv13 && negotiatedVersion.IsDtls;
		this.m_nonceMode = GetNonceMode(isTLSv13, aeadType);
		this.encryptMask = encryptMask;
		this.decryptMask = decryptMask;
		m_decryptConnectionID = securityParameters.ConnectionIDPeer;
		m_encryptConnectionID = securityParameters.ConnectionIDLocal;
		m_decryptUseInnerPlaintext = isTLSv13 || !Arrays.IsNullOrEmpty(m_decryptConnectionID);
		m_encryptUseInnerPlaintext = isTLSv13 || !Arrays.IsNullOrEmpty(m_encryptConnectionID);
		switch (m_nonceMode) {
		case NONCE_RFC5288:
			this.m_fixed_iv_length = 4;
			this.m_record_iv_length = 8;
			break;
		case NONCE_RFC7905:
			this.m_fixed_iv_length = 12;
			this.m_record_iv_length = 0;
			break;
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		this.m_cryptoParams = cryptoParams;
		this.m_keySize = keySize;
		this.m_macSize = macSize;
		this.m_decryptCipher = decryptCipher;
		this.m_encryptCipher = encryptCipher;
		this.m_decryptNonce = new byte[m_fixed_iv_length];
		this.m_encryptNonce = new byte[m_fixed_iv_length];
		bool isServer = cryptoParams.IsServer;
		if (isTLSv13) {
			nonceGenerator = null;
			RekeyCipher(securityParameters, decryptCipher, m_decryptNonce, decryptMask, !isServer);
			RekeyCipher(securityParameters, encryptCipher, m_encryptNonce, encryptMask, isServer);
			return;
		}
		int keyBlockSize = (2 * keySize) + (2 * m_fixed_iv_length);
		byte[] keyBlock = TlsImplUtilities.CalculateKeyBlock(cryptoParams, keyBlockSize);
		int pos = 0;
		if (isServer) {
			decryptCipher.SetKey(keyBlock, pos, keySize);
			pos += keySize;
			encryptCipher.SetKey(keyBlock, pos, keySize);
			pos += keySize;
			JavaSystem.Arraycopy(keyBlock, pos, m_decryptNonce, 0, m_fixed_iv_length);
			pos += m_fixed_iv_length;
			JavaSystem.Arraycopy(keyBlock, pos, m_encryptNonce, 0, m_fixed_iv_length);
			pos += m_fixed_iv_length;
		}
		else {
			encryptCipher.SetKey(keyBlock, pos, keySize);
			pos += keySize;
			decryptCipher.SetKey(keyBlock, pos, keySize);
			pos += keySize;
			JavaSystem.Arraycopy(keyBlock, pos, m_encryptNonce, 0, m_fixed_iv_length);
			pos += m_fixed_iv_length;
			JavaSystem.Arraycopy(keyBlock, pos, m_decryptNonce, 0, m_fixed_iv_length);
			pos += m_fixed_iv_length;
		}
		if (keyBlockSize != pos) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (AeadGcm == aeadType && nonceGeneratorFactory != null) {
			int nonceLength = m_fixed_iv_length + m_record_iv_length;
			byte[] baseNonce = Arrays.CopyOf(m_encryptNonce, nonceLength);
			int counterSizeInBits;
			if (negotiatedVersion.IsDtls) {
				counterSizeInBits = (m_record_iv_length - 2) * 8;
				// 48
				baseNonce[baseNonce.Length - 8] ^= EPOCH_1[0];
				baseNonce[baseNonce.Length - 7] ^= EPOCH_1[1];
			}
			else {
				counterSizeInBits = m_record_iv_length * 8;
				// 64
			}
			nonceGenerator = nonceGeneratorFactory.Create(baseNonce, counterSizeInBits);
		}
		else {
			nonceGenerator = null;
		}
	}

	public int GetCiphertextDecodeLimit(int plaintextLimit) {
		int innerPlaintextLimit = plaintextLimit + (m_decryptUseInnerPlaintext ? 1 : 0);
		return innerPlaintextLimit + m_macSize + m_record_iv_length;
	}

	public int GetCiphertextEncodeLimit(int plaintextLimit) {
		int innerPlaintextLimit = plaintextLimit + (m_encryptUseInnerPlaintext ? 1 : 0);
		return innerPlaintextLimit + m_macSize + m_record_iv_length;
	}

	public int GetPlaintextDecodeLimit(int ciphertextLimit) {
		int innerPlaintextLimit = ciphertextLimit - m_macSize - m_record_iv_length;
		return innerPlaintextLimit - (m_decryptUseInnerPlaintext ? 1 : 0);
	}

	public int GetPlaintextEncodeLimit(int ciphertextLimit) {
		int innerPlaintextLimit = ciphertextLimit - m_macSize - m_record_iv_length;
		return innerPlaintextLimit - (m_encryptUseInnerPlaintext ? 1 : 0);
	}

	public TlsEncodeResult EncodePlaintext(long seqNo, short contentType, ProtocolVersion recordVersion, int headerAllocation, byte[] plaintext, int plaintextOffset, int plaintextLength) {
		byte[] nonce = new byte[m_encryptNonce.Length + m_record_iv_length];
		if (null != nonceGenerator) {
			nonceGenerator.GenerateNonce(nonce);
		}
		else {
			switch (m_nonceMode) {
			case NONCE_RFC5288:
				JavaSystem.Arraycopy(m_encryptNonce, 0, nonce, 0, m_encryptNonce.Length);
				// RFC 5288/6655: The nonce_explicit MAY be the 64-bit sequence number.
				TlsUtilities.WriteUint64(seqNo, nonce, m_encryptNonce.Length);
				break;
			case NONCE_RFC7905:
				TlsUtilities.WriteUint64(seqNo, nonce, nonce.Length - 8);
				for (int i = 0; i < m_encryptNonce.Length; ++i) {
					nonce[i] ^= m_encryptNonce[i];
				}
				break;
			default:
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
		}
		// TODO[tls13, cid] If we support adding padding to (D)TLSInnerPlaintext, this will need review
		int innerPlaintextLength = plaintextLength + (m_encryptUseInnerPlaintext ? 1 : 0);
		m_encryptCipher.Init(nonce, m_macSize);
		int encryptionLength = m_encryptCipher.GetOutputSize(innerPlaintextLength);
		int ciphertextLength = m_record_iv_length + encryptionLength;
		byte[] output = new byte[headerAllocation + ciphertextLength];
		int outputPos = headerAllocation;
		if (m_record_iv_length != 0) {
			JavaSystem.Arraycopy(nonce, nonce.Length - m_record_iv_length, output, outputPos, m_record_iv_length);
			outputPos += m_record_iv_length;
		}
		short recordType = contentType;
		if (m_encryptUseInnerPlaintext) {
			recordType = isTLSv13 ? ContentType.application_data : ContentType.tls12_cid;
		}
		byte[] additionalData = GetAdditionalData(seqNo, recordType, recordVersion, ciphertextLength, innerPlaintextLength, m_encryptConnectionID);
		try {
			JavaSystem.Arraycopy(plaintext, plaintextOffset, output, outputPos, plaintextLength);
			if (m_encryptUseInnerPlaintext) {
				output[outputPos + plaintextLength] = (byte)contentType;
			}
			outputPos += m_encryptCipher.DoFinal(additionalData, output, outputPos, innerPlaintextLength, output, outputPos);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
		if (outputPos != output.Length) {
			// NOTE: The additional data mechanism for AEAD ciphers requires exact output size prediction.
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return new TlsEncodeResult(output, 0, output.Length, recordType);
	}

	public TlsDecodeResult DecodeCiphertext(long seqNo, short recordType, ProtocolVersion recordVersion, byte[] ciphertext, int ciphertextOffset, int ciphertextLength) {
		if (GetPlaintextDecodeLimit(ciphertextLength) < 0) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		byte[] nonce = new byte[m_decryptNonce.Length + m_record_iv_length];
		switch (m_nonceMode) {
		case NONCE_RFC5288:
			JavaSystem.Arraycopy(m_decryptNonce, 0, nonce, 0, m_decryptNonce.Length);
			JavaSystem.Arraycopy(ciphertext, ciphertextOffset, nonce, nonce.Length - m_record_iv_length, m_record_iv_length);
			break;
		case NONCE_RFC7905:
			TlsUtilities.WriteUint64(seqNo, nonce, nonce.Length - 8);
			for (int i = 0; i < m_decryptNonce.Length; ++i) {
				nonce[i] ^= m_decryptNonce[i];
			}
			break;
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		m_decryptCipher.Init(nonce, m_macSize);
		int encryptionOffset = ciphertextOffset + m_record_iv_length;
		int encryptionLength = ciphertextLength - m_record_iv_length;
		int innerPlaintextLength = m_decryptCipher.GetOutputSize(encryptionLength);
		byte[] additionalData = GetAdditionalData(seqNo, recordType, recordVersion, ciphertextLength, innerPlaintextLength, m_decryptConnectionID);
		int outputPos;
		try {
			outputPos = m_decryptCipher.DoFinal(additionalData, ciphertext, encryptionOffset, encryptionLength, ciphertext, encryptionOffset);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new TlsFatalAlert(AlertDescription.bad_record_mac, e);
		}
		if (outputPos != innerPlaintextLength) {
			// NOTE: The additional data mechanism for AEAD ciphers requires exact output size prediction.
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		short contentType = recordType;
		int plaintextLength = innerPlaintextLength;
		if (m_decryptUseInnerPlaintext) {
			// Strip padding and read true content type from TLSInnerPlaintext
			for (; ; ) {
				if (--plaintextLength < 0) {
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				byte octet = ciphertext[encryptionOffset + plaintextLength];
				if (0 != octet) {
					contentType = (short)(octet & 0xFF);
					break;
				}
			}
		}
		return new TlsDecodeResult(ciphertext, encryptionOffset, plaintextLength, contentType);
	}

	public TlsEncodeResult EncodeDTLS13Plaintext(long seqNo, short contentType, byte[] header, int headerOff, int headerLen, byte[] plaintext, int plaintextOffset, int plaintextLength) {
		if (!isDTLSv13) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		int firstByte = header[headerOff] & 0xFF;
		int cidLength = GetDTLS13HeaderConnectionIDLength(firstByte, m_encryptConnectionID);
		int seqNumOff = 1 + cidLength;
		int seqNumLen = GetDTLS13SequenceNumberLength(firstByte);
		bool hasLength = (firstByte & DTLS13_FLAG_LENGTH) != 0;
		int expectedHeaderLen = seqNumOff + seqNumLen + (hasLength ? 2 : 0);
		if (headerLen != expectedHeaderLen) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		/*
		 * RFC 9147 4.2.3. Senders MUST pad short plaintexts out [...] in order to make a suitable-length
		 * ciphertext (at least 16 bytes, for record number encryption).
		 */
		int innerPlaintextLength = plaintextLength + 1;
		int minInnerPlaintextLength = DTLS13_MIN_CIPHERTEXT_LENGTH - m_macSize;
		if (innerPlaintextLength < minInnerPlaintextLength) {
			innerPlaintextLength = minInnerPlaintextLength;
		}
		byte[] nonce = CreateDTLS13Nonce(m_encryptNonce, seqNo);
		m_encryptCipher.Init(nonce, m_macSize);
		int ciphertextLength = m_encryptCipher.GetOutputSize(innerPlaintextLength);
		TlsUtilities.CheckUint16(ciphertextLength);
		byte[] output = new byte[headerLen + ciphertextLength];
		JavaSystem.Arraycopy(header, headerOff, output, 0, headerLen);
		if (hasLength) {
			TlsUtilities.WriteUint16(ciphertextLength, output, headerLen - 2);
		}
		// RFC 9147 4. The entire header (prior to record number encryption) is the additional data.
		byte[] additionalData = Arrays.CopyOfRange(output, 0, headerLen);
		int outputPos = headerLen;
		try {
			JavaSystem.Arraycopy(plaintext, plaintextOffset, output, outputPos, plaintextLength);
			output[outputPos + plaintextLength] = (byte)contentType;
			// NOTE: Any padding bytes after the content type are already zero
			outputPos += m_encryptCipher.DoFinal(additionalData, output, outputPos, innerPlaintextLength, output, outputPos);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new TlsFatalAlert(AlertDescription.internal_error, e);
		}
		if (outputPos != output.Length) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ApplyDTLS13RecordNumberMask(encryptMask, output, seqNumOff, seqNumLen, headerLen);
		return new TlsEncodeResult(output, 0, output.Length, (short)firstByte);
	}

	public void DecryptDTLS13RecordNumber(byte[] record, int recordOff, int recordLen) {
		if (!isDTLSv13) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (recordLen < 1 || (record[recordOff] & DTLS13_FIXED_BITS_MASK) != DTLS13_FIXED_BITS) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		int firstByte = record[recordOff] & 0xFF;
		int cidLength = GetDTLS13HeaderConnectionIDLength(firstByte, m_decryptConnectionID);
		int seqNumOff = 1 + cidLength;
		int seqNumLen = GetDTLS13SequenceNumberLength(firstByte);
		int headerLen = seqNumOff + seqNumLen + ((firstByte & DTLS13_FLAG_LENGTH) != 0 ? 2 : 0);
		if (recordLen < headerLen + DTLS13_MIN_CIPHERTEXT_LENGTH) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		ApplyDTLS13RecordNumberMask(decryptMask, record, recordOff + seqNumOff, seqNumLen, recordOff + headerLen);
	}

	public TlsDecodeResult DecodeDTLS13Ciphertext(long seqNo, byte[] record, int recordOff, int headerLen, int ciphertextLen) {
		if (!isDTLSv13) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (ciphertextLen < DTLS13_MIN_CIPHERTEXT_LENGTH || GetPlaintextDecodeLimit(ciphertextLen) < 0) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		byte[] nonce = CreateDTLS13Nonce(m_decryptNonce, seqNo);
		m_decryptCipher.Init(nonce, m_macSize);
		int encryptionOffset = recordOff + headerLen;
		int innerPlaintextLength = m_decryptCipher.GetOutputSize(ciphertextLen);
		byte[] additionalData = Arrays.CopyOfRange(record, recordOff, recordOff + headerLen);
		int outputPos;
		try {
			outputPos = m_decryptCipher.DoFinal(additionalData, record, encryptionOffset, ciphertextLen, record, encryptionOffset);
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new TlsFatalAlert(AlertDescription.bad_record_mac, e);
		}
		if (outputPos != innerPlaintextLength) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		// Strip padding and read true content type from DTLSInnerPlaintext
		short contentType;
		int plaintextLength = innerPlaintextLength;
		for (; ; ) {
			if (--plaintextLength < 0) {
				// NOTE: The DTLS record layer deliberately converts this alert into a silent discard
				throw new TlsFatalAlert(AlertDescription.unexpected_message);
			}
			byte octet = record[encryptionOffset + plaintextLength];
			if (0 != octet) {
				contentType = (short)(octet & 0xFF);
				break;
			}
		}
		return new TlsDecodeResult(record, encryptionOffset, plaintextLength, contentType);
	}

	private static void ApplyDTLS13RecordNumberMask(ITlsRecordNumberMask mask, byte[] record, int seqNumOff, int seqNumLen, int ciphertextOff) {
		if (null == mask) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		byte[] maskBytes = new byte[16];
		mask.GenerateMask(record, ciphertextOff, maskBytes, 0);
		for (int i = 0; i < seqNumLen; ++i) {
			record[seqNumOff + i] ^= maskBytes[i];
		}
	}

	private byte[] CreateDTLS13Nonce(byte[] fixedNonce, long seqNo) {
		/*
		 * RFC 9147 4. In DTLS 1.3 the 64-bit sequence_number is used as the sequence number for the AEAD
		 * computation; unlike DTLS 1.2, the epoch is not included.
		 */
		byte[] nonce = new byte[fixedNonce.Length];
		TlsUtilities.WriteUint64(seqNo, nonce, nonce.Length - 8);
		for (int i = 0; i < fixedNonce.Length; ++i) {
			nonce[i] ^= fixedNonce[i];
		}
		return nonce;
	}

	private static int GetDTLS13HeaderConnectionIDLength(int firstByte, byte[] connectionID) {
		int cidLength = Arrays.IsNullOrEmpty(connectionID) ? 0 : connectionID.Length;
		bool hasCID = (firstByte & DTLS13_FLAG_CID) != 0;
		if (hasCID != (cidLength > 0)) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		return cidLength;
	}

	private static int GetDTLS13SequenceNumberLength(int firstByte) {
		return (firstByte & DTLS13_FLAG_SEQ16) != 0 ? 2 : 1;
	}

	public void RekeyDecoder() {
		RekeyCipher(m_cryptoParams.SecurityParametersConnection, m_decryptCipher, m_decryptNonce, decryptMask, !m_cryptoParams.IsServer);
	}

	public void RekeyEncoder() {
		RekeyCipher(m_cryptoParams.SecurityParametersConnection, m_encryptCipher, m_encryptNonce, encryptMask, m_cryptoParams.IsServer);
	}

	public bool UsesOpaqueRecordTypeDecode() {
		return m_decryptUseInnerPlaintext;
	}

	public bool UsesOpaqueRecordTypeEncode() {
		return m_encryptUseInnerPlaintext;
	}

	private byte[] GetAdditionalData(long seqNo, short recordType, ProtocolVersion recordVersion, int ciphertextLength, int plaintextLength, byte[] connectionID) {
		if (!Arrays.IsNullOrEmpty(connectionID)) {
			/*
			 * seq_num_placeholder + tls12_cid + cid_length + tls12_cid + DTLSCiphertext.version + epoch
			 *     + sequence_number + cid + length_of_DTLSInnerPlaintext
			 */
			int cidLength = connectionID.Length;
			byte[] additional_data = new byte[23 + cidLength];
			TlsUtilities.WriteUint64(SEQUENCE_NUMBER_PLACEHOLDER, additional_data, 0);
			TlsUtilities.WriteUint8(ContentType.tls12_cid, additional_data, 8);
			TlsUtilities.WriteUint8(cidLength, additional_data, 9);
			TlsUtilities.WriteUint8(ContentType.tls12_cid, additional_data, 10);
			TlsUtilities.WriteVersion(recordVersion, additional_data, 11);
			TlsUtilities.WriteUint64(seqNo, additional_data, 13);
			JavaSystem.Arraycopy(connectionID, 0, additional_data, 21, cidLength);
			TlsUtilities.WriteUint16(plaintextLength, additional_data, 21 + cidLength);
			return additional_data;
		}
		else if (isTLSv13) {
			/*
			 * TLSCiphertext.opaque_type || TLSCiphertext.legacy_record_version || TLSCiphertext.length
			 */
			byte[] additional_data = new byte[5];
			TlsUtilities.WriteUint8(recordType, additional_data, 0);
			TlsUtilities.WriteVersion(recordVersion, additional_data, 1);
			TlsUtilities.WriteUint16(ciphertextLength, additional_data, 3);
			return additional_data;
		}
		else {
			/*
			 * seq_num + TLSCompressed.type + TLSCompressed.version + TLSCompressed.length
			 */
			byte[] additional_data = new byte[13];
			TlsUtilities.WriteUint64(seqNo, additional_data, 0);
			TlsUtilities.WriteUint8(recordType, additional_data, 8);
			TlsUtilities.WriteVersion(recordVersion, additional_data, 9);
			TlsUtilities.WriteUint16(plaintextLength, additional_data, 11);
			return additional_data;
		}
	}

	private void RekeyCipher(SecurityParameters securityParameters, ITlsAeadCipherImpl cipher, byte[] nonce, ITlsRecordNumberMask mask, bool serverSecret) {
		if (!isTLSv13) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		ITlsSecret secret = serverSecret ? securityParameters.TrafficSecretServer : securityParameters.TrafficSecretClient;
		// TODO[tls13] For early data, have to disable server->client
		if (null == secret) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		Setup13Cipher(cipher, nonce, mask, secret, securityParameters.PrfCryptoHashAlgorithm);
	}

	private void Setup13Cipher(ITlsAeadCipherImpl cipher, byte[] nonce, ITlsRecordNumberMask mask, ITlsSecret secret, int cryptoHashAlgorithm) {
		// RFC 9147 5.9. DTLS 1.3 derives with the "dtls13" label prefix rather than TLS 1.3's "tls13 ".
		byte[] key = HkdfExpandLabel(secret, cryptoHashAlgorithm, "key", m_keySize, isDTLSv13).Extract();
		byte[] iv = HkdfExpandLabel(secret, cryptoHashAlgorithm, "iv", m_fixed_iv_length, isDTLSv13).Extract();
		cipher.SetKey(key, 0, m_keySize);
		JavaSystem.Arraycopy(iv, 0, nonce, 0, m_fixed_iv_length);
		if (isDTLSv13) {
			/*
			 * RFC 9147 4.2.3. [sender]_sn_key = HKDF-Expand-Label(Secret, "sn", "", key_length)
			 */
			if (null == mask) {
				throw new TlsFatalAlert(AlertDescription.internal_error, "No record number mask for DTLS 1.3");
			}
			byte[] snKey = HkdfExpandLabel(secret, cryptoHashAlgorithm, "sn", m_keySize, true).Extract();
			mask.SetKey(snKey, 0, m_keySize);
		}
	}

	private static int GetNonceMode(bool isTLSv13, int aeadType) {
		switch (aeadType) {
		case AeadCcm:
		case AeadGcm:
			return isTLSv13 ? NONCE_RFC7905 : NONCE_RFC5288;
		case AeadChacha20Poly1305:
			return NONCE_RFC7905;
		default:
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	private static ITlsSecret HkdfExpandLabel(ITlsSecret secret, int cryptoHashAlgorithm, string label, int length, bool isDTLS) {
		return TlsCryptoUtilities.HkdfExpandLabel(secret, cryptoHashAlgorithm, label, TlsUtilities.EmptyBytes, length, isDTLS);
	}
}

namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ContentType = Org.BouncyCastle.Tls.ContentType;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;
using SecurityParameters = Org.BouncyCastle.Tls.SecurityParameters;
using TlsCipher = Org.BouncyCastle.Tls.Crypto.TlsCipher;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsDecodeResult = Org.BouncyCastle.Tls.Crypto.TlsDecodeResult;
using TlsEncodeResult = Org.BouncyCastle.Tls.Crypto.TlsEncodeResult;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using TlsHmac = Org.BouncyCastle.Tls.Crypto.TlsHmac;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;

/*
 * A generic TLS 1.0-1.2 block cipher. This can be used for AES or 3DES for example.
 */
public sealed partial class TlsBlockCipher : TlsCipher {
	private readonly TlsCryptoParameters m_cryptoParams;

	private readonly byte[] m_randomData;

	private readonly bool encryptThenMAC;

	private readonly bool m_useExplicitIV;

	private readonly bool m_acceptExtraPadding;

	private readonly bool m_useExtraPadding;

	private readonly TlsBlockCipherImpl m_decryptCipher;

	private readonly TlsBlockCipherImpl m_encryptCipher;

	private readonly TlsSuiteMac m_readMac;

	private readonly TlsSuiteMac m_writeMac;

	private readonly byte[] m_decryptConnectionID;

	private readonly byte[] m_encryptConnectionID;

	private readonly bool m_decryptUseInnerPlaintext;

	private readonly bool m_encryptUseInnerPlaintext;

	public TlsBlockCipher(TlsCryptoParameters cryptoParams, TlsBlockCipherImpl encryptCipher, TlsBlockCipherImpl decryptCipher, TlsHmac clientMac, TlsHmac serverMac, int cipherKeySize) {
		SecurityParameters securityParameters = cryptoParams.GetSecurityParametersHandshake();
		ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
		if (TlsImplUtilities.IsTlsV13(negotiatedVersion)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		this.m_decryptConnectionID = securityParameters.ConnectionIDPeer;
		this.m_encryptConnectionID = securityParameters.ConnectionIDLocal;
		this.m_decryptUseInnerPlaintext = !Arrays.IsNullOrEmpty(m_decryptConnectionID);
		this.m_encryptUseInnerPlaintext = !Arrays.IsNullOrEmpty(m_encryptConnectionID);
		this.m_cryptoParams = cryptoParams;
		this.m_randomData = cryptoParams.NonceGenerator.GenerateNonce(256);
		this.encryptThenMAC = securityParameters.IsEncryptThenMac;
		this.m_useExplicitIV = TlsImplUtilities.IsTlsV11(negotiatedVersion);
		this.m_acceptExtraPadding = !negotiatedVersion.IsSsl;
		/*
		 * Don't use variable-length padding with truncated MACs.
		 *
		 * See "Tag Size Does Matter: Attacks and Proofs for the TLS Record Protocol", Paterson,
		 * Ristenpart, Shrimpton.
		 *
		 * TODO[DTLS] Consider supporting in DTLS (without exceeding send limit though)
		 */
		this.m_useExtraPadding = securityParameters.IsExtendedPadding && ProtocolVersion.TLSv10.IsEqualOrEarlierVersionOf(negotiatedVersion) && (encryptThenMAC || !securityParameters.IsTruncatedHmac);
		this.m_encryptCipher = encryptCipher;
		this.m_decryptCipher = decryptCipher;
		TlsBlockCipherImpl clientCipher;
		TlsBlockCipherImpl serverCipher;
		if (cryptoParams.IsServer) {
			clientCipher = decryptCipher;
			serverCipher = encryptCipher;
		}
		else {
			clientCipher = encryptCipher;
			serverCipher = decryptCipher;
		}
		int key_block_size = (2 * cipherKeySize) + clientMac.MacLength + serverMac.MacLength;
		// From TLS 1.1 onwards, block ciphers don't need IVs from the key_block
		if (!m_useExplicitIV) {
			key_block_size += clientCipher.GetBlockSize() + serverCipher.GetBlockSize();
		}
		byte[] key_block = TlsImplUtilities.CalculateKeyBlock(cryptoParams, key_block_size);
		int offset = 0;
		clientMac.SetKey(key_block, offset, clientMac.MacLength);
		offset += clientMac.MacLength;
		serverMac.SetKey(key_block, offset, serverMac.MacLength);
		offset += serverMac.MacLength;
		clientCipher.SetKey(key_block, offset, cipherKeySize);
		offset += cipherKeySize;
		serverCipher.SetKey(key_block, offset, cipherKeySize);
		offset += cipherKeySize;
		int clientIVLength = clientCipher.GetBlockSize();
		int serverIVLength = serverCipher.GetBlockSize();
		if (m_useExplicitIV) {
			clientCipher.Init(new byte[clientIVLength], 0, clientIVLength);
			serverCipher.Init(new byte[serverIVLength], 0, serverIVLength);
		}
		else {
			clientCipher.Init(key_block, offset, clientIVLength);
			offset += clientIVLength;
			serverCipher.Init(key_block, offset, serverIVLength);
			offset += serverIVLength;
		}
		if (offset != key_block_size) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (cryptoParams.IsServer) {
			this.m_writeMac = new TlsSuiteHmac(cryptoParams, serverMac);
			this.m_readMac = new TlsSuiteHmac(cryptoParams, clientMac);
		}
		else {
			this.m_writeMac = new TlsSuiteHmac(cryptoParams, clientMac);
			this.m_readMac = new TlsSuiteHmac(cryptoParams, serverMac);
		}
	}

	public int GetCiphertextDecodeLimit(int plaintextLimit) {
		int blockSize = m_decryptCipher.GetBlockSize();
		int macSize = m_readMac.Size;
		int maxPadding = 256;
		int innerPlaintextLimit = plaintextLimit + (m_decryptUseInnerPlaintext ? 1 : 0);
		return GetCiphertextLength(blockSize, macSize, maxPadding, innerPlaintextLimit);
	}

	public int GetCiphertextEncodeLimit(int plaintextLimit) {
		int blockSize = m_encryptCipher.GetBlockSize();
		int macSize = m_writeMac.Size;
		int maxPadding = m_useExtraPadding ? 256 : blockSize;
		int innerPlaintextLimit = plaintextLimit + (m_encryptUseInnerPlaintext ? 1 : 0);
		return GetCiphertextLength(blockSize, macSize, maxPadding, innerPlaintextLimit);
	}

	public int GetPlaintextDecodeLimit(int ciphertextLimit) {
		int blockSize = m_decryptCipher.GetBlockSize();
		int macSize = m_readMac.Size;
		int innerPlaintextLimit = GetPlaintextLength(blockSize, macSize, ciphertextLimit);
		return innerPlaintextLimit - (m_decryptUseInnerPlaintext ? 1 : 0);
	}

	public int GetPlaintextEncodeLimit(int ciphertextLimit) {
		int blockSize = m_encryptCipher.GetBlockSize();
		int macSize = m_writeMac.Size;
		int innerPlaintextLimit = GetPlaintextLength(blockSize, macSize, ciphertextLimit);
		return innerPlaintextLimit - (m_encryptUseInnerPlaintext ? 1 : 0);
	}

	public TlsEncodeResult EncodePlaintext(long seqNo, short contentType, ProtocolVersion recordVersion, int headerAllocation, byte[] plaintext, int offset, int len) {
		int blockSize = m_encryptCipher.GetBlockSize();
		int macSize = m_writeMac.Size;
		// TODO[cid] If we support adding padding to DTLSInnerPlaintext, this will need review
		int innerPlaintextLength = len + (m_encryptUseInnerPlaintext ? 1 : 0);
		int enc_input_length = innerPlaintextLength;
		if (!encryptThenMAC) {
			enc_input_length += macSize;
		}
		int padding_length = blockSize - (enc_input_length % blockSize);
		if (m_useExtraPadding) {
			// Add a random number of extra blocks worth of padding
			int maxExtraPadBlocks = (256 - padding_length) / blockSize;
			int actualExtraPadBlocks = ChooseExtraPadBlocks(maxExtraPadBlocks);
			padding_length += actualExtraPadBlocks * blockSize;
		}
		int totalSize = innerPlaintextLength + macSize + padding_length;
		if (m_useExplicitIV) {
			totalSize += blockSize;
		}
		byte[] outBuf = new byte[headerAllocation + totalSize];
		int outOff = headerAllocation;
		if (m_useExplicitIV) {
			// Technically the explicit IV will be the encryption of this nonce
			byte[] explicitIV = m_cryptoParams.NonceGenerator.GenerateNonce(blockSize);
			JavaSystem.Arraycopy(explicitIV, 0, outBuf, outOff, blockSize);
			outOff += blockSize;
		}
		int innerPlaintextOffset = outOff;
		JavaSystem.Arraycopy(plaintext, offset, outBuf, outOff, len);
		outOff += len;
		short recordType = contentType;
		if (m_encryptUseInnerPlaintext) {
			outBuf[outOff++] = (byte)contentType;
			recordType = ContentType.tls12_cid;
		}
		if (!encryptThenMAC) {
			byte[] mac = m_writeMac.CalculateMac(seqNo, recordType, m_encryptConnectionID, outBuf, innerPlaintextOffset, innerPlaintextLength);
			JavaSystem.Arraycopy(mac, 0, outBuf, outOff, mac.Length);
			outOff += mac.Length;
		}
		byte padByte = (byte)(padding_length - 1);
		for (int i = 0; i < padding_length; ++i) {
			outBuf[outOff++] = padByte;
		}
		m_encryptCipher.DoFinal(outBuf, headerAllocation, outOff - headerAllocation, outBuf, headerAllocation);
		if (encryptThenMAC) {
			byte[] mac = m_writeMac.CalculateMac(seqNo, recordType, m_encryptConnectionID, outBuf, headerAllocation, outOff - headerAllocation);
			JavaSystem.Arraycopy(mac, 0, outBuf, outOff, mac.Length);
			outOff += mac.Length;
		}
		if (outOff != outBuf.Length) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		return new TlsEncodeResult(outBuf, 0, outBuf.Length, recordType);
	}

	public TlsDecodeResult DecodeCiphertext(long seqNo, short recordType, ProtocolVersion recordVersion, byte[] ciphertext, int offset, int len) {
		int blockSize = m_decryptCipher.GetBlockSize();
		int macSize = m_readMac.Size;
		int minLen = blockSize;
		if (encryptThenMAC) {
			minLen += macSize;
		}
		else {
			minLen = JavaMath.Max(minLen, macSize + 1);
		}
		if (m_useExplicitIV) {
			minLen += blockSize;
		}
		if (len < minLen) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		int blocks_length = len;
		if (encryptThenMAC) {
			blocks_length -= macSize;
		}
		if (blocks_length % blockSize != 0) {
			throw new TlsFatalAlert(AlertDescription.decryption_failed);
		}
		if (encryptThenMAC) {
			byte[] expectedMac = m_readMac.CalculateMac(seqNo, recordType, m_decryptConnectionID, ciphertext, offset, len - macSize);
			bool checkMac = TlsUtilities.ConstantTimeAreEqual(macSize, expectedMac, 0, ciphertext, offset + len - macSize);
			if (!checkMac) {
				/*
				 * RFC 7366 3. The MAC SHALL be evaluated before any further processing such as
				 * decryption is performed, and if the MAC verification fails, then processing SHALL
				 * terminate immediately. For TLS, a fatal bad_record_mac MUST be generated [2]. For
				 * DTLS, the record MUST be discarded, and a fatal bad_record_mac MAY be generated
				 * [4]. This immediate response to a bad MAC eliminates any timing channels that may
				 * be available through the use of manipulated packet data.
				 */
				throw new TlsFatalAlert(AlertDescription.bad_record_mac);
			}
		}
		m_decryptCipher.DoFinal(ciphertext, offset, blocks_length, ciphertext, offset);
		if (m_useExplicitIV) {
			offset += blockSize;
			blocks_length -= blockSize;
		}
		// If there's anything wrong with the padding, this will return zero
		int totalPad = CheckPaddingConstantTime(ciphertext, offset, blocks_length, blockSize, encryptThenMAC ? 0 : macSize);
		bool badMac = (totalPad == 0);
		int innerPlaintextLength = blocks_length - totalPad;
		if (!encryptThenMAC) {
			innerPlaintextLength -= macSize;
			byte[] expectedMac = m_readMac.CalculateMacConstantTime(seqNo, recordType, m_decryptConnectionID, ciphertext, offset, innerPlaintextLength, blocks_length - macSize, m_randomData);
			badMac |= !TlsUtilities.ConstantTimeAreEqual(macSize, expectedMac, 0, ciphertext, offset + innerPlaintextLength);
		}
		if (badMac) {
			throw new TlsFatalAlert(AlertDescription.bad_record_mac);
		}
		short contentType = recordType;
		int plaintextLength = innerPlaintextLength;
		if (m_decryptUseInnerPlaintext) {
			// Strip padding and read true content type from DTLSInnerPlaintext
			for (; ; ) {
				if (--plaintextLength < 0) {
					throw new TlsFatalAlert(AlertDescription.unexpected_message);
				}
				byte octet = ciphertext[offset + plaintextLength];
				if (0 != octet) {
					contentType = (short)(octet & 0xFF);
					break;
				}
			}
		}
		return new TlsDecodeResult(ciphertext, offset, plaintextLength, contentType);
	}

	public void RekeyDecoder() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public void RekeyEncoder() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public bool UsesOpaqueRecordTypeDecode() {
		return m_decryptUseInnerPlaintext;
	}

	public bool UsesOpaqueRecordTypeEncode() {
		return m_encryptUseInnerPlaintext;
	}

	private int CheckPaddingConstantTime(byte[] buf, int off, int len, int blockSize, int macSize) {
		int end = off + len;
		byte lastByte = buf[end - 1];
		int padlen = lastByte & 0xff;
		int totalPad = padlen + 1;
		int dummyIndex = 0;
		byte padDiff = 0;
		int totalPadLimit = JavaMath.Min(m_acceptExtraPadding ? 256 : blockSize, len - macSize);
		if (totalPad > totalPadLimit) {
			totalPad = 0;
		}
		else {
			int padPos = end - totalPad;
			do {
				padDiff = unchecked((byte)(padDiff | (((sbyte)buf[padPos++] ^ (sbyte)lastByte))));
			} while (padPos < end);
			dummyIndex = totalPad;
			if (padDiff != 0) {
				totalPad = 0;
			}
		}
		// Run some extra dummy checks so the number of checks is always constant
		{
			byte[] dummyPad = m_randomData;
			while (dummyIndex < 256) {
				padDiff = unchecked((byte)(padDiff | (((sbyte)dummyPad[dummyIndex++] ^ (sbyte)lastByte))));
			}
			// Ensure the above loop is not eliminated
			dummyPad[0] ^= padDiff;
		}
		return totalPad;
	}

	private int ChooseExtraPadBlocks(int max) {
		byte[] random = m_cryptoParams.NonceGenerator.GenerateNonce(4);
		int x = Pack.LittleEndianToInt(random, 0);
		int n = Integers.NumberOfTrailingZeros(x);
		return JavaMath.Min(n, max);
	}

	private int GetCiphertextLength(int blockSize, int macSize, int maxPadding, int plaintextLength) {
		int ciphertextLength = plaintextLength;
		// An explicit IV consumes 1 block
		if (m_useExplicitIV) {
			ciphertextLength += blockSize;
		}
		// Leave room for the MAC and (block-aligning) padding
		ciphertextLength += maxPadding;
		if (encryptThenMAC) {
			ciphertextLength -= (ciphertextLength % blockSize);
			ciphertextLength += macSize;
		}
		else {
			ciphertextLength += macSize;
			ciphertextLength -= (ciphertextLength % blockSize);
		}
		return ciphertextLength;
	}

	private int GetPlaintextLength(int blockSize, int macSize, int ciphertextLength) {
		int plaintextLength = ciphertextLength;
		// Leave room for the MAC, and require block-alignment
		if (encryptThenMAC) {
			plaintextLength -= macSize;
			plaintextLength -= plaintextLength % blockSize;
		}
		else {
			plaintextLength -= plaintextLength % blockSize;
			plaintextLength -= macSize;
		}
		// Minimum 1 byte of padding
		--plaintextLength;
		// An explicit IV consumes 1 block
		if (m_useExplicitIV) {
			plaintextLength -= blockSize;
		}
		return plaintextLength;
	}
}

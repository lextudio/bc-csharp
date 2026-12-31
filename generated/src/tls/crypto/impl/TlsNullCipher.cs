namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ContentType = Org.BouncyCastle.Tls.ContentType;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;
using SecurityParameters = Org.BouncyCastle.Tls.SecurityParameters;
using ITlsCipher = Org.BouncyCastle.Tls.Crypto.ITlsCipher;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsDecodeResult = Org.BouncyCastle.Tls.Crypto.TlsDecodeResult;
using TlsEncodeResult = Org.BouncyCastle.Tls.Crypto.TlsEncodeResult;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using ITlsHmac = Org.BouncyCastle.Tls.Crypto.ITlsHmac;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;

/// <summary>The NULL cipher.</summary>
public sealed partial class TlsNullCipher : ITlsCipher {
	private readonly TlsSuiteHmac m_readMac;

	private readonly TlsSuiteHmac m_writeMac;

	private readonly byte[] m_decryptConnectionID;

	private readonly byte[] m_encryptConnectionID;

	private readonly bool m_decryptUseInnerPlaintext;

	private readonly bool m_encryptUseInnerPlaintext;

	public TlsNullCipher(TlsCryptoParameters cryptoParams, ITlsHmac clientMac, ITlsHmac serverMac) {
		SecurityParameters securityParameters = cryptoParams.SecurityParametersHandshake;
		ProtocolVersion negotiatedVersion = securityParameters.NegotiatedVersion;
		if (TlsImplUtilities.IsTlsV13(negotiatedVersion)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		this.m_decryptConnectionID = securityParameters.ConnectionIDPeer;
		this.m_encryptConnectionID = securityParameters.ConnectionIDLocal;
		this.m_decryptUseInnerPlaintext = !Arrays.IsNullOrEmpty(m_decryptConnectionID);
		this.m_encryptUseInnerPlaintext = !Arrays.IsNullOrEmpty(m_encryptConnectionID);
		int key_block_size = clientMac.MacLength + serverMac.MacLength;
		byte[] key_block = TlsImplUtilities.CalculateKeyBlock(cryptoParams, key_block_size);
		int offset = 0;
		clientMac.SetKey(key_block, offset, clientMac.MacLength);
		offset += clientMac.MacLength;
		serverMac.SetKey(key_block, offset, serverMac.MacLength);
		offset += serverMac.MacLength;
		if (offset != key_block_size) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		if (cryptoParams.IsServer) {
			m_writeMac = new TlsSuiteHmac(cryptoParams, serverMac);
			m_readMac = new TlsSuiteHmac(cryptoParams, clientMac);
		}
		else {
			m_writeMac = new TlsSuiteHmac(cryptoParams, clientMac);
			m_readMac = new TlsSuiteHmac(cryptoParams, serverMac);
		}
	}

	public int GetCiphertextDecodeLimit(int plaintextLimit) {
		int innerPlaintextLimit = plaintextLimit + (m_decryptUseInnerPlaintext ? 1 : 0);
		return innerPlaintextLimit + m_readMac.Size;
	}

	public int GetCiphertextEncodeLimit(int plaintextLimit) {
		int innerPlaintextLimit = plaintextLimit + (m_encryptUseInnerPlaintext ? 1 : 0);
		return innerPlaintextLimit + m_writeMac.Size;
	}

	public int GetPlaintextDecodeLimit(int ciphertextLimit) {
		int innerPlaintextLimit = ciphertextLimit - m_readMac.Size;
		return innerPlaintextLimit - (m_decryptUseInnerPlaintext ? 1 : 0);
	}

	public int GetPlaintextEncodeLimit(int ciphertextLimit) {
		int innerPlaintextLimit = ciphertextLimit - m_writeMac.Size;
		return innerPlaintextLimit - (m_encryptUseInnerPlaintext ? 1 : 0);
	}

	public TlsEncodeResult EncodePlaintext(long seqNo, short contentType, ProtocolVersion recordVersion, int headerAllocation, byte[] plaintext, int offset, int len) {
		int macSize = m_writeMac.Size;
		// TODO[cid] If we support adding padding to DTLSInnerPlaintext, this will need review
		int innerPlaintextLength = len + (m_encryptUseInnerPlaintext ? 1 : 0);
		byte[] ciphertext = new byte[headerAllocation + innerPlaintextLength + macSize];
		JavaSystem.Arraycopy(plaintext, offset, ciphertext, headerAllocation, len);
		short recordType = contentType;
		if (m_encryptUseInnerPlaintext) {
			ciphertext[headerAllocation + len] = (byte)contentType;
			recordType = ContentType.tls12_cid;
		}
		byte[] mac = m_writeMac.CalculateMac(seqNo, recordType, m_encryptConnectionID, ciphertext, headerAllocation, innerPlaintextLength);
		JavaSystem.Arraycopy(mac, 0, ciphertext, headerAllocation + innerPlaintextLength, mac.Length);
		return new TlsEncodeResult(ciphertext, 0, ciphertext.Length, recordType);
	}

	public TlsDecodeResult DecodeCiphertext(long seqNo, short recordType, ProtocolVersion recordVersion, byte[] ciphertext, int offset, int len) {
		int macSize = m_readMac.Size;
		int innerPlaintextLength = len - macSize;
		if (innerPlaintextLength < (m_decryptUseInnerPlaintext ? 1 : 0)) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		byte[] expectedMac = m_readMac.CalculateMac(seqNo, recordType, m_decryptConnectionID, ciphertext, offset, innerPlaintextLength);
		bool badMac = !TlsUtilities.ConstantTimeAreEqual(macSize, expectedMac, 0, ciphertext, offset + innerPlaintextLength);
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
}

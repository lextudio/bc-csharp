namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;
using AlertDescription = Org.BouncyCastle.Tls.AlertDescription;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using ContentType = Org.BouncyCastle.Tls.ContentType;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;
using SecurityParameters = Org.BouncyCastle.Tls.SecurityParameters;
using ITlsCipher = Org.BouncyCastle.Tls.Crypto.ITlsCipher;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsCryptoUtilities = Org.BouncyCastle.Tls.Crypto.TlsCryptoUtilities;
using TlsDecodeResult = Org.BouncyCastle.Tls.Crypto.TlsDecodeResult;
using TlsEncodeResult = Org.BouncyCastle.Tls.Crypto.TlsEncodeResult;
using TlsFatalAlert = Org.BouncyCastle.Tls.TlsFatalAlert;
using ITlsHmac = Org.BouncyCastle.Tls.Crypto.ITlsHmac;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;

/// <summary>A generic TLS 1.3 "integrity-only" cipher.</summary>
public sealed partial class Tls13NullCipher : ITlsCipher {
	private readonly TlsCryptoParameters cryptoParams;

	private readonly ITlsHmac readHMAC;

	private readonly ITlsHmac writeHMAC;

	private readonly byte[] readNonce;

	private readonly byte[] writeNonce;

	public Tls13NullCipher(TlsCryptoParameters cryptoParams, ITlsHmac readHMAC, ITlsHmac writeHMAC) {
		SecurityParameters securityParameters = cryptoParams.SecurityParameters;
		if (!TlsImplUtilities.IsTlsV13(securityParameters.NegotiatedVersion)) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		this.cryptoParams = cryptoParams;
		this.readHMAC = readHMAC;
		this.writeHMAC = writeHMAC;
		this.readNonce = new byte[readHMAC.MacLength];
		this.writeNonce = new byte[writeHMAC.MacLength];
		bool isServer = cryptoParams.IsServer;
		RekeyHmac(securityParameters, readHMAC, readNonce, !isServer);
		RekeyHmac(securityParameters, writeHMAC, writeNonce, isServer);
	}

	public int GetCiphertextDecodeLimit(int plaintextLimit) {
		return plaintextLimit + 1 + readHMAC.MacLength;
	}

	public int GetCiphertextEncodeLimit(int plaintextLimit) {
		return plaintextLimit + 1 + writeHMAC.MacLength;
	}

	public int GetPlaintextDecodeLimit(int ciphertextLimit) {
		return ciphertextLimit - readHMAC.MacLength - 1;
	}

	public int GetPlaintextEncodeLimit(int ciphertextLimit) {
		return ciphertextLimit - writeHMAC.MacLength - 1;
	}

	public TlsEncodeResult EncodePlaintext(long seqNo, short contentType, ProtocolVersion recordVersion, int headerAllocation, byte[] plaintext, int plaintextOffset, int plaintextLength) {
		int macLength = writeHMAC.MacLength;
		// TODO Possibly redundant if we reset after any failures (i.e. DTLS)
		writeHMAC.Reset();
		byte[] nonce = CreateRecordNonce(writeNonce, seqNo);
		writeHMAC.Update(nonce, 0, nonce.Length);
		// TODO[tls13, cid] If we support adding padding to (D)TLSInnerPlaintext, this will need review
		int innerPlaintextLength = plaintextLength + 1;
		int ciphertextLength = innerPlaintextLength + macLength;
		byte[] output = new byte[headerAllocation + ciphertextLength];
		int outputPos = headerAllocation;
		short recordType = ContentType.application_data;
		byte[] additionalData = GetAdditionalData(seqNo, recordType, recordVersion, ciphertextLength);
		try {
			JavaSystem.Arraycopy(plaintext, plaintextOffset, output, outputPos, plaintextLength);
			output[outputPos + plaintextLength] = (byte)contentType;
			writeHMAC.Update(additionalData, 0, additionalData.Length);
			writeHMAC.Update(output, outputPos, innerPlaintextLength);
			writeHMAC.CalculateMac(output, outputPos + innerPlaintextLength);
			outputPos += innerPlaintextLength + macLength;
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
		int macLength = readHMAC.MacLength;
		int innerPlaintextLength = ciphertextLength - macLength;
		if (innerPlaintextLength < 1) {
			throw new TlsFatalAlert(AlertDescription.decode_error);
		}
		// TODO Possibly redundant if we reset after any failures (i.e. DTLS)
		readHMAC.Reset();
		byte[] nonce = CreateRecordNonce(readNonce, seqNo);
		readHMAC.Update(nonce, 0, nonce.Length);
		byte[] additionalData = GetAdditionalData(seqNo, recordType, recordVersion, ciphertextLength);
		try {
			readHMAC.Update(additionalData, 0, additionalData.Length);
			readHMAC.Update(ciphertext, ciphertextOffset, innerPlaintextLength);
			byte[] calculated = readHMAC.CalculateMac();
			if (!Arrays.ConstantTimeAreEqual(macLength, calculated, 0, ciphertext, ciphertextOffset + innerPlaintextLength)) {
				throw new TlsFatalAlert(AlertDescription.bad_record_mac);
			}
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new TlsFatalAlert(AlertDescription.bad_record_mac, e);
		}
		short contentType = recordType;
		int plaintextLength = innerPlaintextLength;
		// Strip padding and read true content type from TLSInnerPlaintext
		for (; ; ) {
			if (--plaintextLength < 0) {
				throw new TlsFatalAlert(AlertDescription.unexpected_message);
			}
			byte octet = ciphertext[ciphertextOffset + plaintextLength];
			if (0 != octet) {
				contentType = (short)(octet & 0xFF);
				break;
			}
		}
		return new TlsDecodeResult(ciphertext, ciphertextOffset, plaintextLength, contentType);
	}

	public void RekeyDecoder() {
		RekeyHmac(cryptoParams.SecurityParametersConnection, readHMAC, readNonce, !cryptoParams.IsServer);
	}

	public void RekeyEncoder() {
		RekeyHmac(cryptoParams.SecurityParametersConnection, writeHMAC, writeNonce, cryptoParams.IsServer);
	}

	public bool UsesOpaqueRecordTypeDecode() {
		return true;
	}

	public bool UsesOpaqueRecordTypeEncode() {
		return true;
	}

	private void RekeyHmac(SecurityParameters securityParameters, ITlsHmac hmac, byte[] nonce, bool serverSecret) {
		ITlsSecret secret = serverSecret ? securityParameters.TrafficSecretServer : securityParameters.TrafficSecretClient;
		// TODO[tls13] For early data, have to disable server->client
		if (null == secret) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		// RFC 9147 5.9. DTLS 1.3 derives with the "dtls13" label prefix rather than TLS 1.3's "tls13 ".
		bool isDTLS = securityParameters.NegotiatedVersion.IsDtls;
		SetupHmac(hmac, nonce, secret, securityParameters.PrfCryptoHashAlgorithm, isDTLS);
	}

	private void SetupHmac(ITlsHmac hmac, byte[] nonce, ITlsSecret secret, int cryptoHashAlgorithm, bool isDTLS) {
		int length = hmac.MacLength;
		byte[] key = HkdfExpandLabel(secret, cryptoHashAlgorithm, "key", length, isDTLS).Extract();
		byte[] iv = HkdfExpandLabel(secret, cryptoHashAlgorithm, "iv", length, isDTLS).Extract();
		hmac.SetKey(key, 0, length);
		JavaSystem.Arraycopy(iv, 0, nonce, 0, length);
	}

	private static byte[] CreateRecordNonce(byte[] fixedNonce, long seqNo) {
		int nonceLength = fixedNonce.Length;
		byte[] nonce = new byte[nonceLength];
		TlsUtilities.WriteUint64(seqNo, nonce, nonceLength - 8);
		Bytes.XorTo(nonceLength, fixedNonce, nonce);
		return nonce;
	}

	private static byte[] GetAdditionalData(long seqNo, short recordType, ProtocolVersion recordVersion, int ciphertextLength) {
		/*
		 * TLSCiphertext.opaque_type || TLSCiphertext.legacy_record_version || TLSCiphertext.length
		 */
		byte[] additional_data = new byte[5];
		TlsUtilities.WriteUint8(recordType, additional_data, 0);
		TlsUtilities.WriteVersion(recordVersion, additional_data, 1);
		TlsUtilities.WriteUint16(ciphertextLength, additional_data, 3);
		return additional_data;
	}

	private static ITlsSecret HkdfExpandLabel(ITlsSecret secret, int cryptoHashAlgorithm, string label, int length, bool isDTLS) {
		return TlsCryptoUtilities.HkdfExpandLabel(secret, cryptoHashAlgorithm, label, TlsUtilities.EmptyBytes, length, isDTLS);
	}
}
